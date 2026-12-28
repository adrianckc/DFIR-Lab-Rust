use super::*;
use crate::journal::{is_reparse, new_file, open_file};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};

const MANIFEST: &str = "manifest.json";
const RAW: &str = "evidence.raw";
const OUTPUTS: [&str; 3] = ["report.json", "report.csv", "report.html"];
const MAX_MANIFEST: u64 = 4096;
const MAX_OUTPUT: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 48 * 1024 * 1024;
const REPORT_BUFFER: usize = 64 * 1024;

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

// Buffer renderer fragments before writing/hashing to limit both syscall and hash overhead.
struct HashedWriter<W> {
    inner: W,
    hash: Sha256,
    count: u64,
}

impl<W: Write> Write for HashedWriter<W> {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        let n = self.inner.write(data)?;
        self.hash.update(&data[..n]);
        self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }
}

// Compare exact bytes from the already-checked handle while hashing the same bytes.
// Never return early for a mismatch: finish reading up to the bounded EOF, so an
// invalid manifest digest takes precedence over a replay mismatch.
struct Replay<R> {
    actual: R,
    hash: Sha256,
    count: u64,
    equal: bool,
}

impl<R: Read> Replay<R> {
    fn read_actual(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = loop {
            match self.actual.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        self.count += n as u64;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn finish(mut self) -> Result<(u64, String, bool)> {
        let mut buf = [0u8; REPORT_BUFFER];
        loop {
            let n = self.read_actual(&mut buf)?;
            if n == 0 {
                break;
            }
            self.equal = false;
        }
        Ok((
            self.count,
            format!("{:x}", self.hash.finalize()),
            self.equal,
        ))
    }
}

impl<R: Read> Write for Replay<R> {
    fn write(&mut self, mut expected: &[u8]) -> Result<usize> {
        let len = expected.len();
        let mut buf = [0u8; REPORT_BUFFER];
        while !expected.is_empty() {
            let chunk = expected.len().min(buf.len());
            let n = self.read_actual(&mut buf[..chunk])?;
            if n == 0 {
                self.equal = false;
                break;
            }
            if buf[..n] != expected[..n] {
                self.equal = false;
            }
            expected = &expected[n..];
        }
        Ok(len)
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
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
    for name in OUTPUTS {
        let mut out = BufWriter::with_capacity(
            REPORT_BUFFER,
            HashedWriter {
                inner: new_file(&case.join(name))?,
                hash: Sha256::new(),
                count: 0,
            },
        );
        report::render(name, report, &mut out, MAX_OUTPUT.min(MAX_TOTAL - total))?;
        out.flush()?;
        let written = out.into_inner().map_err(|e| e.into_error())?;
        total += written.count;
        check_total(total)?;
        manifest
            .files
            .insert(name.into(), format!("{:x}", written.hash.finalize()));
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
    let raw = read_file(&case.join(RAW), MAX_INPUT.min(MAX_TOTAL - total))?;
    total += raw.len() as u64;
    let source = digest(&raw);
    if manifest.files.get(RAW) != Some(&source) {
        return Err(Error::other(format!("Hash mismatch: {RAW}")));
    }
    let report = parse::analyze(&raw, &manifest.capture, source)?;
    drop(raw);
    for name in OUTPUTS {
        let limit = MAX_OUTPUT.min(MAX_TOTAL - total);
        let file = open_file(&case.join(name), limit)?;
        let mut out = BufWriter::with_capacity(
            REPORT_BUFFER,
            Replay {
                actual: file.take(limit + 1),
                hash: Sha256::new(),
                count: 0,
                equal: true,
            },
        );
        report::render(name, &report, &mut out, MAX_OUTPUT)?;
        let replay = out.into_inner().map_err(|e| e.into_error())?;
        let (count, actual, equal) = replay.finish()?;
        if count > limit {
            return Err(Error::other("File exceeds size limit."));
        }
        total += count;
        if manifest.files.get(name) != Some(&actual) {
            return Err(Error::other(format!("Hash mismatch: {name}")));
        }
        if !equal {
            return Err(Error::other("Report does not match replayed evidence."));
        }
    }
    Ok((report, hash))
}

#[cfg(test)]
mod streaming_tests {
    use super::*;

    #[test]
    fn replay_compares_and_hashes_all_bytes_across_chunks() {
        struct ShortRead<'a>(&'a [u8]);
        impl Read for ShortRead<'_> {
            fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
                let n = self.0.len().min(buf.len()).min(7);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }

        let actual = vec![b'x'; REPORT_BUFFER + 11];
        let mut changed = actual.clone();
        changed[REPORT_BUFFER - 1] = b'y';
        for (expected, matches) in [
            (actual.as_slice(), true),
            (changed.as_slice(), false),
            (&actual[..actual.len() - 1], false),
            (&[b'x'; REPORT_BUFFER + 12][..], false),
        ] {
            let mut replay = Replay {
                actual: ShortRead(&actual),
                hash: Sha256::new(),
                count: 0,
                equal: true,
            };
            replay.write_all(expected).unwrap();
            let (count, hash, equal) = replay.finish().unwrap();
            assert_eq!(count, actual.len() as u64);
            assert_eq!(hash, digest(&actual));
            assert_eq!(equal, matches);
        }
    }

    #[test]
    fn exact_file_limit_and_growth_bound() {
        let input = vec![b'x'; REPORT_BUFFER + 1];
        for limit in [REPORT_BUFFER as u64, REPORT_BUFFER as u64 + 1] {
            let mut replay = Replay {
                actual: input.as_slice().take(limit + 1),
                hash: Sha256::new(),
                count: 0,
                equal: true,
            };
            replay.write_all(&input).unwrap();
            let (count, _, _) = replay.finish().unwrap();
            assert_eq!(count > limit, limit == REPORT_BUFFER as u64);
        }
    }
}
