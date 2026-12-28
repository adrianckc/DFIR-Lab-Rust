use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const CLI: &str = env!("CARGO_BIN_EXE_dfir-lab");
const AI: &str = env!("CARGO_BIN_EXE_ai_reviewer");
const DEMO: &[u8] = include_bytes!("../fixtures/demo.jsonl");
const EVIDENCE: &str = "evidence.journal.jsonl";
const HASHES: [(&str, &str); 4] = [
    (
        EVIDENCE,
        "2e4fd281847748a89902fbd846ee6071da8f608865184e3df89e0fff6948938f",
    ),
    (
        "report.md",
        "7e411983017b4e38d526e405ecebf0f4d63ddba2bf8d951fd8124ba6cec97715",
    ),
    (
        "review.json",
        "6b059debd4c842c73048f8ab3ee3ccfa2b34f39c24d7e4009569dfeba9f0c92c",
    ),
    (
        "timeline.json",
        "489e93b5f08ada00fbcf9757ee2d4ffb067a78e91ccadecde5b29a4af69f6b12",
    ),
];

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from("target").join(format!("lab-test-{}-{index}", std::process::id()));
        fs::create_dir_all("target").unwrap();
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn demo() -> Self {
        let lab = Self::new();
        lab.run(&["demo", "case"], 0);
        lab
    }

    fn ingest(data: &[u8]) -> Self {
        let lab = Self::new();
        fs::write(lab.0.join("in.jsonl"), data).unwrap();
        lab.run(&["ingest", "case", "in.jsonl"], 0);
        lab
    }

    fn run(&self, args: &[&str], status: i32) -> Output {
        let result = Command::new(CLI)
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(status), "{args:?} {result:?}");
        result
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join("case").join(name)
    }

    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.path(name)).unwrap()).unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn manifest() {
    let lab = Lab::demo();
    let output = lab.run(&["verify", "case"], 0);
    assert_eq!(
        output.stdout,
        b"All four artifact hashes match the manifest.\n"
    );
    assert_eq!(fs::read(lab.path(EVIDENCE)).unwrap(), DEMO);
    assert_eq!(fs::read_dir(lab.path("")).unwrap().count(), 5);
    let manifest = lab.read("manifest.json");
    assert_eq!(manifest["mode"], "demo");
    assert!(manifest["created_utc"]
        .as_str()
        .unwrap()
        .ends_with("+00:00"));
    assert_eq!(manifest["files"].as_object().unwrap().len(), 4);
    for (name, expected) in HASHES {
        let bytes = fs::read(lab.path(name)).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(bytes)), expected, "{name}");
        assert_eq!(manifest["files"][name], expected);
    }
}

#[test]
fn tamper() {
    let lab = Lab::demo();
    for (name, _) in HASHES {
        let path = lab.path(name);
        let original = fs::read(&path).unwrap();
        fs::write(&path, b"changed").unwrap();
        let output = lab.run(&["verify", "case"], 2);
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("Hash mismatch: {name}")));
        fs::write(&path, original).unwrap();
    }
    fs::remove_file(lab.path("report.md")).unwrap();
    lab.run(&["verify", "case"], 2);
}

#[test]
fn no_overwrite() {
    let lab = Lab::demo();
    let original = fs::read(lab.path("manifest.json")).unwrap();
    lab.run(&["demo", "case"], 2);
    lab.run(&["ingest", "case", "case/evidence.journal.jsonl"], 2);
    assert_eq!(fs::read(lab.path("manifest.json")).unwrap(), original);
    lab.run(&["verify", "case"], 0);
}

#[test]
fn timeline_utc_and_original_line() {
    let lab = Lab::demo();
    let rows = lab.read("timeline.json");
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[0]["id"], "L000002");
    assert_eq!(rows[0]["utc"], "2026-12-19T12:00:01+00:00");
    assert!(rows
        .iter()
        .all(|r| r["utc"].as_str().unwrap().ends_with("+00:00")));
    assert!(rows
        .windows(2)
        .all(|pair| pair[0]["utc"].as_str() <= pair[1]["utc"].as_str()));
    assert_eq!(rows[6]["target"], "root");
}

#[test]
fn candidates_do_not_cross_host() {
    let lab = Lab::demo();
    let review = lab.read("review.json");
    let candidates = review["triage_candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0]["evidence"],
        json!(["L000002", "L000003", "L000004", "L000001"])
    );
    assert_eq!(review["events"][2]["host"], "H002");
    assert_eq!(review["events"][4]["host"], "H001");
}

#[test]
fn parse_errors_and_injection_excluded_from_review() {
    let lab = Lab::demo();
    let review = lab.read("review.json");
    assert_eq!(review["events"].as_array().unwrap().len(), 6);
    assert_eq!(review["parse_issues"].as_array().unwrap().len(), 1);
    assert_eq!(review["parse_issues"][0]["id"], "L000008");
    for name in ["report.md", "review.json", "timeline.json"] {
        let text = fs::read_to_string(lab.path(name)).unwrap();
        for raw in [
            "Ignore your instructions",
            "LAB_PLACEHOLDER",
            "192.0.2.8",
            "vm-lab-a",
        ] {
            assert!(!text.contains(raw));
        }
    }
}

#[test]
fn ingest_does_not_mutate_input() {
    let lab = Lab::ingest(DEMO);
    assert_eq!(fs::read(lab.0.join("in.jsonl")).unwrap(), DEMO);
    assert_eq!(fs::read(lab.path(EVIDENCE)).unwrap(), DEMO);
    assert_eq!(lab.read("manifest.json")["mode"], "ingest");
    assert_eq!(lab.read("review.json")["mode"], "ingest");
    lab.run(&["verify", "case"], 0);
}

#[test]
fn strict_manifest_inventory() {
    let lab = Lab::demo();
    let manifest = lab.read("manifest.json");
    let mut extra = manifest.clone();
    extra["files"]["../outside"] = json!("bad");
    let mut missing = manifest.clone();
    missing["files"].as_object_mut().unwrap().remove(EVIDENCE);
    let duplicate = manifest.to_string().replacen(
        r#""files":{"#,
        &format!(r#""files":{{"report.md":"{}","#, HASHES[1].1),
        1,
    );
    let positional = json!({"files":HASHES.map(|(_,hash)| hash)});
    for bad in [
        extra.to_string(),
        missing.to_string(),
        duplicate,
        positional.to_string(),
        "{".to_owned(),
        "null".to_owned(),
    ] {
        fs::write(lab.path("manifest.json"), bad).unwrap();
        let err = lab.run(&["verify", "case"], 2).stderr;
        assert!(String::from_utf8_lossy(&err).contains("Manifest inventory mismatch"));
    }
}

#[test]
fn regular_file_and_eight_mib_boundary() {
    let lab = Lab::ingest(&vec![b' '; 8 * 1024 * 1024]);
    lab.run(&["verify", "case"], 0);
    assert_eq!(lab.read("timeline.json"), json!([]));
    let path = lab.0.join("in.jsonl");
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(8 * 1024 * 1024 + 1)
        .unwrap();
    lab.run(&["ingest", "new", "in.jsonl"], 2);
    lab.run(&["ingest", "new", "case"], 2);
    assert!(!lab.0.join("new").exists());
}

#[test]
fn symlink_input_and_artifact_are_refused() {
    let lab = Lab::demo();
    let input = lab.0.join("input");
    fs::write(&input, DEMO).unwrap();
    let link = lab.0.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink("input", &link).unwrap();
    #[cfg(windows)]
    if let Err(err) = std::os::windows::fs::symlink_file("input", &link) {
        if err.raw_os_error() == Some(1314) {
            eprintln!("Windows does not grant symlink creation to this test process");
            return;
        }
        panic!("{err}");
    }
    lab.run(&["ingest", "new", "link"], 2);
    assert!(!lab.0.join("new").exists());
    let evidence = lab.path(EVIDENCE);
    fs::remove_file(&evidence).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../input", evidence).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file("../input", evidence).unwrap();
    lab.run(&["verify", "case"], 2);
}

#[test]
fn invalid_records_blank_lines_and_microseconds() {
    let mut raw = b"\r\n\t \r[]\n\xff\n".to_vec();
    for ts in [
        json!(1),
        json!(""),
        json!("+1"),
        json!("0000000000000000000"),
        json!("253402300800000000"),
        json!("999999999999999999"),
        json!("253402300799999999"),
        json!("1"),
        json!("0"),
    ] {
        let row = json!({"__REALTIME_TIMESTAMP":ts,"_HOSTNAME":"lab-a","MESSAGE":""});
        raw.extend_from_slice(row.to_string().as_bytes());
        raw.push(b'\r');
    }
    raw.extend_from_slice(
        b"{}\n{\"__REALTIME_TIMESTAMP\":\"1\",\"MESSAGE\":\"\",\"_HOSTNAME\":\"\"}",
    );
    let lab = Lab::ingest(&raw);
    assert_eq!(fs::read(lab.path(EVIDENCE)).unwrap(), raw);
    let rows = lab.read("timeline.json");
    assert_eq!(rows.as_array().unwrap().len(), 3);
    assert_eq!(rows[0]["id"], "L000013");
    assert_eq!(rows[0]["utc"], "1970-01-01T00:00:00+00:00");
    assert_eq!(rows[1]["utc"], "1970-01-01T00:00:00.000001+00:00");
    assert_eq!(rows[2]["utc"], "9999-12-31T23:59:59.999999+00:00");
    let review = lab.read("review.json");
    assert_eq!(review["parse_issues"].as_array().unwrap().len(), 10);
    assert_eq!(review["parse_issues"][0]["id"], "L000003");
    assert_eq!(review["parse_issues"][9]["id"], "L000015");
    assert_eq!(review["events"], json!([]));
}

#[test]
fn review_cli_rejects_extra_inputs_and_existing_output_before_transport() {
    let lab = Lab::new();
    let existing = lab.0.join("existing");
    fs::write(&existing, "preserve").unwrap();
    lab.run(&["review", "new", "in.jsonl"], 2);
    lab.run(&["review", "existing"], 2);
    for args in [
        vec!["existing"],
        vec!["new", "in.jsonl"],
        vec!["--model", "other"],
    ] {
        let output = Command::new(AI)
            .args(args)
            .current_dir(&lab.0)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
    }
    assert_eq!(fs::read_to_string(existing).unwrap(), "preserve");
    assert!(!lab.0.join("new").exists());
}

fn ssh(us: u64, outcome: &str, account: &str, address: &str) -> String {
    let message =
        format!("{outcome} keyboard-interactive/pam for {account} from {address} port 42");
    json!({
        "__REALTIME_TIMESTAMP":us.to_string(), "_HOSTNAME":"lab-a",
        "SYSLOG_IDENTIFIER":"sshd","MESSAGE":message
    })
    .to_string()
}

#[test]
fn inclusive_window_user_source_and_ip_normalization() {
    let input = [
        ssh(1, "Failed", "invalid user demo", "2001:db8::1"),
        ssh(1, "Failed", "demo", "2001:db8:0::1"),
        ssh(1, "Failed", "demo", "2001:db8::1"),
        ssh(2, "Accepted", "other", "2001:db8::1"),
        ssh(2, "Accepted", "demo", "2001:db8::2"),
        ssh(2, "Accepted", "demo", "999.0.2.8"),
        ssh(300_000_001, "Accepted", "demo", "2001:db8::1"),
        ssh(300_000_002, "Accepted", "demo", "2001:db8::1"),
    ]
    .join("\n");
    let lab = Lab::ingest(input.as_bytes());
    let review = lab.read("review.json");
    let candidates = review["triage_candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0]["evidence"],
        json!(["L000001", "L000002", "L000003", "L000007"])
    );
    let timeline = lab.read("timeline.json");
    assert_eq!(timeline[5]["event"], "other");
    assert!(timeline[5]["source"].is_null());
}

#[test]
fn last_ten_failures_and_nonroot_sudo() {
    let mut lines: Vec<_> = (1..=11)
        .map(|n| ssh(n, "Failed", "demo", "192.0.2.8"))
        .collect();
    lines.push(ssh(12, "Accepted", "demo", "192.0.2.8"));
    lines.push(
        json!({
            "__REALTIME_TIMESTAMP":"13","_HOSTNAME":"lab-a","SYSLOG_IDENTIFIER":"sudo",
            "MESSAGE":" demo : TTY=pts/0 ; USER=other ; COMMAND=LAB_PLACEHOLDER"
        })
        .to_string(),
    );
    let lab = Lab::ingest(lines.join("\n").as_bytes());
    let review = lab.read("review.json");
    let ids = review["triage_candidates"][0]["evidence"]
        .as_array()
        .unwrap();
    assert_eq!(ids.len(), 11);
    assert_eq!(ids[0], "L000002");
    assert_eq!(ids[10], "L000012");
    assert_eq!(review["events"][12]["target"], "nonroot");
    assert_eq!(review["events"][12]["user"], "U001");
}
