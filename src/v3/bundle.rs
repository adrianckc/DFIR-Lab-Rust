use super::*;
use crate::journal::{is_reparse, new_file};
use std::fs::{self, File};
use std::io::Write;

const MANIFEST: &str = "manifest.json";
const RAW: &str = "evidence.raw";
const OUTPUTS: [&str; 3] = ["report.json", "report.csv", "report.html"];
const MAX_MANIFEST: u64 = 4096;
const MAX_OUTPUT: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 48 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    created_utc_micros: i64,
    capture: Context,
    files: std::collections::BTreeMap<String, String>,
}

fn check_directory(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.is_symlink() || is_reparse(&meta) {
        return Err(Error::other("Expected a stable non-reparse directory."));
    }
    Ok(())
}

fn private_file(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    new_file(path)
}

fn valid_name(path: &Path) -> Result<()> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(usage)?;
    if name.contains(':') || name.ends_with(['.', ' ']) {
        return Err(usage());
    }
    Ok(())
}

pub(super) fn outside(case: &Path, path: &Path) -> Result<File> {
    valid_name(path)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    check_directory(parent)?;
    let parent = parent.canonicalize()?;
    let sealed = case.canonicalize()?;
    if parent.starts_with(&sealed)
        || (cfg!(windows)
            && parent.ancestors().any(|ancestor| {
                ancestor.to_string_lossy().to_lowercase() == sealed.to_string_lossy().to_lowercase()
            }))
    {
        return Err(Error::other("Choose an output outside the sealed case."));
    }
    private_file(path)
}

fn inventory(case: &Path) -> Result<()> {
    check_directory(case)?;
    let mut count = 0;
    for entry in fs::read_dir(case)? {
        let name = entry?.file_name();
        if name != MANIFEST && name != RAW && !OUTPUTS.iter().any(|s| name == *s) {
            return Err(Error::other("Unexpected case entry."));
        }
        count += 1;
    }
    if count != OUTPUTS.len() + 2 {
        return Err(Error::other("Missing case entry."));
    }
    Ok(())
}

fn check_total(total: u64) -> Result<()> {
    if total > MAX_TOTAL {
        return Err(Error::other("Case exceeds 48 MiB."));
    }
    Ok(())
}

pub(super) fn seal(
    case: &Path,
    raw: &[u8],
    capture: Context,
    report: &Report,
    receipt: Option<&Path>,
) -> Result<()> {
    valid_name(case)?;
    let directory = fs::DirBuilder::new();
    #[cfg(unix)]
    let directory = {
        use std::os::unix::fs::DirBuilderExt;
        let mut directory = directory;
        directory.mode(0o700);
        directory
    };
    directory.create(case)?;
    check_directory(case)?;
    let mut sidecar = receipt.map(|path| outside(case, path)).transpose()?;
    let mut manifest = Manifest {
        schema: SCHEMA.to_owned(),
        created_utc_micros: (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000) as i64,
        capture,
        files: std::collections::BTreeMap::new(),
    };
    private_file(&case.join(RAW))?.write_all(raw)?;
    manifest
        .files
        .insert(RAW.into(), report.source_sha256.clone());
    let mut total = raw.len() as u64;
    let mut bytes = Vec::new();
    for name in OUTPUTS {
        bytes.clear();
        report::render(name, report, &mut bytes, MAX_OUTPUT)?;
        total += bytes.len() as u64;
        check_total(total)?;
        new_file(&case.join(name))?.write_all(&bytes)?;
        manifest.files.insert(name.into(), digest(&bytes));
    }
    let data = serde_json::to_vec(&manifest)?;
    if data.len() as u64 > MAX_MANIFEST {
        return Err(Error::other("Manifest too large."));
    }
    check_total(total + data.len() as u64)?;
    new_file(&case.join(MANIFEST))?.write_all(&data)?;
    inventory(case)?;
    if let Some(file) = sidecar.as_mut() {
        writeln!(file, "{}", digest(&data))?;
    }
    Ok(())
}

pub(super) fn verify(case: &Path, receipt: Option<&Path>) -> Result<(Report, String)> {
    inventory(case)?;
    let data = read_file(&case.join(MANIFEST), MAX_MANIFEST)?;
    let hash = digest(&data);
    if let Some(file) = receipt {
        if read_file(file, 65)? != format!("{hash}\n").as_bytes() {
            return Err(Error::other("Independent manifest receipt mismatch."));
        }
    }
    let manifest: Manifest = serde_json::from_slice(&data)?;
    // Exact writer encoding rejects duplicate keys, positional structs and extra fields.
    if manifest.schema != SCHEMA
        || manifest.files.len() != OUTPUTS.len() + 1
        || !(0..=253_402_300_799_999_999).contains(&manifest.created_utc_micros)
        || serde_json::to_vec(&manifest)? != data
    {
        return Err(Error::other("Invalid v0.3 manifest."));
    }
    manifest.capture.validate()?;
    let mut total = data.len() as u64;
    let mut load = |name: &str, limit: u64| -> Result<(Vec<u8>, String)> {
        let bytes = read_file(&case.join(name), limit.min(MAX_TOTAL - total))?;
        total += bytes.len() as u64;
        let actual = digest(&bytes);
        if manifest.files.get(name) != Some(&actual) {
            return Err(Error::other(format!("Hash mismatch: {name}")));
        }
        Ok((bytes, actual))
    };
    let (raw, source) = load(RAW, MAX_INPUT)?;
    let report = parse::analyze(&raw, &manifest.capture, source)?;
    drop(raw);
    let mut expected = Vec::new();
    for name in OUTPUTS {
        let (bytes, _) = load(name, MAX_OUTPUT)?;
        expected.clear();
        report::render(name, &report, &mut expected, MAX_OUTPUT)?;
        if bytes != expected {
            return Err(Error::other("Report does not match replayed evidence."));
        }
    }
    Ok((report, hash))
}
