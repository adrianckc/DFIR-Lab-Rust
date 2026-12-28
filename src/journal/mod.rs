//! Offline case creation and integrity checks for a single journal export.
mod parser;

use parser::{iso_utc, review, timeline, Review};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use time::OffsetDateTime;

const MAX_INPUT: u64 = 8 * 1024 * 1024;
const MAX_ARTIFACT: u64 = 64 * 1024 * 1024;
const DEMO: &[u8] = include_bytes!("../../fixtures/demo.jsonl");
const EVIDENCE: &str = "evidence.journal.jsonl";
const TIMELINE: &str = "timeline.json";
const REVIEW: &str = "review.json";
const REPORT: &str = "report.md";
const MANIFEST: &str = "manifest.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hashes {
    #[serde(rename = "evidence.journal.jsonl")]
    evidence: String,
    #[serde(rename = "report.md")]
    report: String,
    #[serde(rename = "review.json")]
    review: String,
    #[serde(rename = "timeline.json")]
    timeline: String,
}

#[derive(Serialize)]
struct Manifest<'a> {
    created_utc: String,
    files: Hashes,
    mode: &'a str,
}

// As in the baseline, only the inventory and digests are trusted for comparison.
#[derive(Deserialize)]
struct Inventory {
    files: Hashes,
}

#[cfg(any(windows, test))]
fn reparse_attribute(attributes: u32) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(windows)]
fn is_reparse(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    reparse_attribute(meta.file_attributes())
}

#[test]
fn reparse_bit_is_independent_of_other_windows_attributes() {
    assert!(!reparse_attribute(0x80));
    assert!(!reparse_attribute(0x21));
    assert!(reparse_attribute(0x400));
    assert!(reparse_attribute(0x421));
}

#[cfg(not(windows))]
fn is_reparse(_: &Metadata) -> bool {
    false
}

fn check_file(meta: &Metadata, limit: u64) -> io::Result<()> {
    if !meta.is_file() || meta.is_symlink() || is_reparse(meta) || meta.len() > limit {
        return Err(io::Error::other(
            "Regular non-reparse file within size limit required.",
        ));
    }
    Ok(())
}

fn read_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    check_file(&fs::symlink_metadata(path)?, limit)?;
    let file = File::open(path)?;
    check_file(&file.metadata()?, limit)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("File exceeds size limit."));
    }
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create_new(true).write(true).open(path)
}

// Hash the exact serialized bytes as they go to disk, including the final LF.
struct HashedFile {
    file: File,
    hash: Sha256,
}

impl Write for HashedFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.file.write(bytes)?;
        self.hash.update(&bytes[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> io::Result<String> {
    let mut out = BufWriter::new(HashedFile {
        file: new_file(path)?,
        hash: Sha256::new(),
    });
    serde_json::to_writer_pretty(&mut out, value)?;
    out.write_all(b"\n")?;
    let written = out.into_inner().map_err(|err| err.into_error())?;
    Ok(format!("{:x}", written.hash.finalize()))
}

fn report(review: &Review<'_>, parsed: usize, sha: &str) -> String {
    let mut lines = vec![
        "# Offline Linux DFIR lab".to_owned(),
        String::new(),
        format!("Input: {}.", review.mode),
        String::new(),
        format!("SHA-256: {sha}"),
        format!(
            "Parsed: {parsed}; rejected nonblank lines: {}.",
            review.parse_issues.len()
        ),
        format!("Review candidates: {}.", review.triage_candidates.len()),
        String::new(),
        "## Observations and questions".to_owned(),
        String::new(),
        "Indicators are not proof of compromise. Log fields are claims, not authenticated identities.".to_owned(),
        "A sudo command log does not establish command completion or tie SSH to sudo.".to_owned(),
        String::new(),
    ];
    for candidate in &review.triage_candidates {
        lines.push(format!(
            "- Review candidate: {} IDs: {}",
            candidate.basis,
            candidate.evidence.join(", ")
        ));
    }
    lines.extend([
        String::new(),
        "Use the L-number to locate the exact line of evidence.journal.jsonl.".to_owned(),
        "Original source not modified. Manifest alone does not prove original acquisition or chain of custody.".to_owned(),
        "No network use or automated response. Human verification required.".to_owned(),
    ]);
    lines.join("\n") + "\n"
}

fn collect(case: &Path, raw: &[u8], mode: &str) -> io::Result<()> {
    let (events, issues) = timeline(raw);
    let review = review(&events, issues, mode);
    fs::create_dir(case)?;
    new_file(&case.join(EVIDENCE))?.write_all(raw)?;
    let evidence = digest(raw);
    let text = report(&review, events.len(), &evidence);
    let timeline = write_json(&case.join(TIMELINE), &events)?;
    let review = write_json(&case.join(REVIEW), &review)?;
    new_file(&case.join(REPORT))?.write_all(text.as_bytes())?;
    let files = Hashes {
        evidence,
        report: digest(text.as_bytes()),
        review,
        timeline,
    };
    let manifest = Manifest {
        created_utc: iso_utc(OffsetDateTime::now_utc()),
        files,
        mode,
    };
    write_json(&case.join(MANIFEST), &manifest)?;
    Ok(())
}

pub fn demo(case: &Path) -> io::Result<()> {
    collect(case, DEMO, "demo")
}

pub fn ingest(case: &Path, export: &Path) -> io::Result<()> {
    collect(case, &read_file(export, MAX_INPUT)?, "ingest")
}

pub fn verify(case: &Path) -> io::Result<()> {
    let raw = read_file(&case.join(MANIFEST), MAX_INPUT)?;
    let shape: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| io::Error::other("Manifest inventory mismatch."))?;
    if !shape["files"].is_object() {
        return Err(io::Error::other("Manifest inventory mismatch."));
    }
    let Inventory { files } = serde_json::from_slice(&raw)
        .map_err(|_| io::Error::other("Manifest inventory mismatch."))?;
    for (name, expected) in [
        (EVIDENCE, files.evidence),
        (REPORT, files.report),
        (REVIEW, files.review),
        (TIMELINE, files.timeline),
    ] {
        if digest(&read_file(&case.join(name), MAX_ARTIFACT)?) != expected {
            return Err(io::Error::other(format!("Hash mismatch: {name}")));
        }
    }
    Ok(())
}
