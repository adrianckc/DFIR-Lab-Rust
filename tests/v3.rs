use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const JOURNAL: &str = include_str!("../fixtures/v3-journal.jsonl");
const AUTH: &str = include_str!("../fixtures/v3-auth.txt");
const AUDIT: &str = include_str!("../fixtures/v3-audit.txt");

struct Lab(PathBuf);

impl Lab {
    fn new(input: impl AsRef<[u8]>) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from("target").join(format!("v3-{}-{n}", std::process::id()));
        fs::create_dir_all("target").unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(root.join("input"), input).unwrap();
        Self(root)
    }

    fn run(&self, args: &[&str], code: i32) {
        let output = Command::new(env!("CARGO_BIN_EXE_dfir-lab"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
    }

    fn report(&self) -> Value {
        serde_json::from_slice(&fs::read(self.0.join("case/report.json")).unwrap()).unwrap()
    }

    fn analyze(&self, format: &str, options: &[&str]) -> Value {
        let mut args = vec!["analyze", "case", format, "input"];
        args.extend_from_slice(options);
        self.run(&args, 0);
        self.run(&["verify-v3", "case"], 0);
        self.report()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn journal_dashboard_counts_privacy_and_no_overwrite() {
    let lab = Lab::new(JOURNAL);
    let r = lab.analyze("journal", &["--receipt", "receipt"]);
    assert_eq!(r["lines"], 8);
    assert_eq!(r["observations"].as_array().unwrap().len(), 6);
    assert_eq!(r["issues"].as_array().unwrap().len(), 2);
    assert_eq!(r["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(r["observations"][5]["kind"], "sudo_command_logged");
    assert_eq!(
        r["candidates"][1]["evidence"],
        json!(["L000004", "L000005"])
    );
    let case = lab.0.join("case");
    for name in ["manifest.json", "report.html", "report.json", "report.csv"] {
        let text = fs::read_to_string(case.join(name)).unwrap();
        for raw in [
            "synthetic-fox",
            "demofox",
            "192.0.2.",
            "placeholder",
            "NeverEmit",
        ] {
            assert!(!text.contains(raw), "{name}");
        }
    }
    let html = fs::read_to_string(case.join("report.html")).unwrap();
    for value in [
        "Observed 6",
        "Candidates 2",
        "Issues 2",
        "href=\"#L000004\"",
    ] {
        assert!(html.contains(value));
    }
    for value in ["http:", "https:", "<script", "src=", "<link"] {
        assert!(!html.contains(value));
    }
    let csv = fs::read_to_string(case.join("report.csv")).unwrap();
    assert_eq!(csv.lines().count(), 11);
    lab.run(&["analyze", "case", "journal", "input"], 2);
    lab.run(
        &["analyze", "new", "journal", "input", "--receipt", "input"],
        2,
    );
    lab.run(&["verify-v3", "case", "--receipt", "receipt"], 0);
    assert_eq!(fs::read(lab.0.join("input")).unwrap(), JOURNAL.as_bytes());
    assert_eq!(
        fs::read(case.join("evidence.raw")).unwrap(),
        JOURNAL.as_bytes()
    );
}

#[test]
fn explicit_time_context_and_no_pid_pairing() {
    let lab = Lab::new(AUTH);
    lab.run(&["analyze", "bad", "auth", "input"], 2);
    lab.run(&["analyze", "bad", "auth", "input", "--year", "2025"], 2);
    let r = lab.analyze(
        "auth",
        &["--year", "2025", "--offset", "+08:00", "--boot", "b1"],
    );
    let obs = &r["observations"];
    assert_eq!(obs[0]["utc"], "2025-01-01T00:00:00+00:00");
    assert_eq!(obs[2]["utc"], "2025-01-01T00:00:02.012000+00:00");
    assert_eq!(obs[2]["kind"], "account_added");
    assert_eq!(obs[3]["kind"], "account_deleted");
    assert_eq!(obs[4]["kind"], "reboot");
    assert_eq!(r["issues"].as_array().unwrap().len(), 2);
    assert_eq!(r["candidates"], json!([]));
    assert_eq!(obs[0]["missing"], json!(["session"]));
}

#[test]
fn audit_scope_serial_and_exact_fields() {
    let lab = Lab::new(AUDIT);
    let r = lab.analyze("audit", &["--boot", "boot-a"]);
    assert_eq!(r["observations"].as_array().unwrap().len(), 8);
    assert_eq!(r["observations"][0]["session"], Value::Null);
    assert_eq!(r["issues"].as_array().unwrap().len(), 2);
    assert_eq!(
        r["candidates"][0]["evidence"],
        json!(["L000002", "L000003"])
    );
    assert_eq!(r["observations"][5]["kind"], "account_management");
    assert_eq!(r["observations"][7]["kind"], "reboot");
    let no_ses = AUDIT.replace("ses=27 ", "").replace(":13)", ":12)");
    let lab = Lab::new(no_ses);
    let r = lab.analyze("audit", &["--boot", "boot-a"]);
    assert_eq!(r["candidates"], json!([]));
    let lab = Lab::new(AUDIT.replace("node=synthetic-fox ", ""));
    let r = lab.analyze("audit", &[]);
    assert_eq!(r["observations"][1]["host"], Value::Null);
    assert_eq!(r["candidates"], json!([]));
    let lab = Lab::new(AUDIT.replace("node=synthetic-fox ", ""));
    let r = lab.analyze("audit", &["--host", "fox", "--boot", "b"]);
    assert_eq!(r["candidates"].as_array().unwrap().len(), 1);
}

#[test]
fn no_cross_scope_time_reversal_or_address_confusion() {
    let rows: Vec<_> = JOURNAL.lines().collect();
    for (from, to) in [
        ("synthetic-fox", "other"),
        ("boot-fox", "other"),
        ("session-fox", "other"),
        ("session-fox", "4294967295"),
        ("demofox", "other"),
        ("1735689901000000", "1735689899000000"),
        ("1735689901000000", "1735689900000000"),
    ] {
        assert!(rows[4].contains(from));
        let lab = Lab::new(format!("{}\n{}", rows[3], rows[4].replace(from, to)));
        assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
    }
    for (from, to) in [
        ("192.0.2.70", "192.0.2.71"),
        ("192.0.2.70", "999.0.2.1"),
        ("synthetic-fox", "other"),
        ("demofox", "other"),
        ("1735689900000000", "1735689900000001"),
    ] {
        let input = format!("{}\n{}", rows[..3].join("\n"), rows[3].replace(from, to));
        let lab = Lab::new(input);
        assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
    }
    let input = rows[..4].join("\n").replace("192.0.2.70", "2001:db8::1");
    let lab = Lab::new(input.replacen("2001:db8::1", "2001:db8:0::1", 1));
    let r = lab.analyze("journal", &[]);
    assert_eq!(r["candidates"][0]["rule"], "ssh_failures_then_accept");
}

#[test]
fn reboot_close_or_conflicting_address_interrupts_pairing() {
    let rows: Vec<_> = AUDIT.lines().collect();
    for stop in [rows[3], rows[7]] {
        let stop = stop
            .replace("1735689603", "1735689602")
            .replace("1735689607", "1735689602");
        let stop = stop.replace(".113:", ".010:");
        let input = [rows[1], &stop, rows[2]].join("\n");
        let lab = Lab::new(input);
        let r = lab.analyze("audit", &["--boot", "b"]);
        assert_eq!(r["observations"].as_array().unwrap().len(), 3);
        assert_eq!(r["candidates"], json!([]));
    }
    let other = rows[2].replace("192.0.2.70", "192.0.2.71");
    let lab = Lab::new([rows[1], &other].join("\n"));
    let r = lab.analyze("audit", &["--boot", "b"]);
    assert_eq!(r["candidates"], json!([]));
}

#[test]
fn audit_event_identity_and_malformed_tokens() {
    let row = AUDIT.lines().next().unwrap();
    let input = [
        row.to_owned(),
        row.to_owned(),
        row.replace("synthetic-fox", "different"),
        row.replace("1735689600", "1735689601"),
        row.replace("res=failed", "res=failed_more"),
        row.replace("res=failed", "result=failed"),
        row.replace("res=failed", "res=failed'junk"),
        row.replace("res=failed", "res=failed ses=3"),
    ];
    let lab = Lab::new(input.join("\n"));
    let r = lab.analyze("audit", &["--boot", "b"]);
    assert_eq!(r["observations"].as_array().unwrap().len(), 3);
    assert_eq!(r["issues"].as_array().unwrap().len(), 5);
    assert_eq!(r["issues"][0]["reason"], "duplicate_audit_record");
}

#[test]
fn invalid_metadata_and_exact_input_limit() {
    let lab = Lab::new(JOURNAL);
    lab.run(
        &["analyze", "bad", "journal", "input", "--host", "other"],
        2,
    );
    lab.run(
        &["analyze", "bad", "journal", "input", "--boot", "other"],
        2,
    );
    lab.run(
        &["analyze", "bad", "journal", "input", "--boot", "unknown"],
        2,
    );
    for offset in ["Z", "-00:00", "+24:00", "+00:60", "+0:00"] {
        lab.run(
            &[
                "analyze", "bad", "auth", "input", "--year", "2025", "--offset", offset,
            ],
            2,
        );
    }
    assert!(!lab.0.join("bad").exists());
    fs::File::create(lab.0.join("input"))
        .unwrap()
        .set_len(8_388_608)
        .unwrap();
    let r = lab.analyze("journal", &[]);
    assert_eq!(r["issues"][0]["reason"], "line_too_long");
    assert_eq!(r["observations"], json!([]));
}

#[test]
fn bounded_evidence_and_physical_lines() {
    let rows: Vec<_> = JOURNAL.lines().collect();
    let input = format!(
        "\r\nbad\r{}{}",
        format!("{}\n", rows[0]).repeat(11),
        format!("{}\n", rows[3]).repeat(514)
    );
    let lab = Lab::new(input);
    let r = lab.analyze("journal", &[]);
    assert_eq!(r["issues"][1]["id"], "L000002");
    assert_eq!(r["observations"][0]["id"], "L000003");
    assert_eq!(r["candidates"][0]["evidence"][0], "L000004");
    assert_eq!(r["candidates"][0]["evidence"].as_array().unwrap().len(), 11);
    assert_eq!(r["candidates"].as_array().unwrap().len(), 512);
    assert_eq!(r["omitted_candidates"], 2);
}

#[test]
fn inventory_hashes_replay_and_receipt() {
    let lab = Lab::new(JOURNAL);
    lab.analyze("journal", &["--receipt", "receipt"]);
    let case = lab.0.join("case");
    let verify = || lab.run(&["verify-v3", "case"], 2);
    for name in [
        "report.csv",
        "report.html",
        "report.json",
        "evidence.raw",
        "manifest.json",
    ] {
        let path = case.join(name);
        let data = fs::read(&path).unwrap();
        fs::write(&path, "tamper").unwrap();
        verify();
        fs::remove_file(&path).unwrap();
        verify();
        fs::write(&path, data).unwrap();
    }
    fs::write(case.join("extra"), "").unwrap();
    verify();
    fs::remove_file(case.join("extra")).unwrap();
    let path = case.join("manifest.json");
    let data = fs::read(&path).unwrap();
    let mut m: Value = serde_json::from_slice(&data).unwrap();
    let changed = String::from_utf8(data.clone())
        .unwrap()
        .replace("0.3.0", "0.3.1");
    fs::write(&path, changed).unwrap();
    verify();
    m["files"]["../bad"] = json!("fake");
    fs::write(&path, m.to_string()).unwrap();
    verify();
    let data = String::from_utf8(data).unwrap();
    let time = m["created_utc_micros"].as_i64().unwrap();
    fs::write(
        &path,
        data.replace(&time.to_string(), &(time - 1).to_string()),
    )
    .unwrap();
    lab.run(&["verify-v3", "case"], 0);
    lab.run(&["verify-v3", "case", "--receipt", "receipt"], 2);
    let sha = format!("{:x}", Sha256::digest(b"changed"));
    let old = m["files"]["report.json"].as_str().unwrap();
    fs::write(&path, data.replace(old, &sha)).unwrap();
    fs::write(case.join("report.json"), "changed").unwrap();
    verify();
}

#[test]
fn size_row_and_legacy_expansion_limits() {
    let lab = Lab::new("\n".repeat(30_001));
    lab.run(&["analyze", "too-many", "journal", "input"], 2);
    let path = lab.0.join("input");
    fs::write(&path, "!\n".repeat(750_000)).unwrap();
    lab.run(&["ingest", "legacy", "input"], 2);
    assert!(!lab.0.join("legacy/manifest.json").exists());
    fs::File::create(&path).unwrap().set_len(8_388_609).unwrap();
    lab.run(&["analyze", "too-large", "journal", "input"], 2);
    lab.run(&["analyze", "too-large", "journal", "."], 2);
    fs::write(&path, JOURNAL).unwrap();
    lab.analyze("journal", &[]);
    fs::File::create(lab.0.join("case/report.html"))
        .unwrap()
        .set_len(16_777_217)
        .unwrap();
    lab.run(&["verify-v3", "case"], 2);
}

#[test]
fn reject_symlink_input_and_output_artifact() {
    let lab = Lab::new(JOURNAL);
    let link = lab.0.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink("input", &link).unwrap();
    #[cfg(windows)]
    if let Err(err) = std::os::windows::fs::symlink_file("input", &link) {
        if err.raw_os_error() == Some(1314) {
            eprintln!("Skipping symlink creation without Windows privilege");
            return;
        }
        panic!("{err}");
    }
    lab.run(&["analyze", "no", "journal", "link"], 2);
    lab.analyze("journal", &[]);
    let path = lab.0.join("case/evidence.raw");
    fs::remove_file(&path).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../input", path).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file("../input", path).unwrap();
    lab.run(&["verify-v3", "case"], 2);
}

#[test]
fn independent_cross_boot_failure_history_and_namespace_boundaries() {
    let rows: Vec<_> = JOURNAL.lines().collect();
    let replaced = rows[3].replace("boot-fox", "new-boot");
    let lab = Lab::new(format!("{}\n{}", rows[..3].join("\n"), replaced));
    assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
    // Exact textual session ID from distinct journal namespaces is not sufficient.
    let start = rows[3].replace("_SYSTEMD_SESSION", "_AUDIT_SESSION");
    let open = rows[4];
    let lab = Lab::new(format!("{start}\n{open}"));
    assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
    let end = rows[4].replace("_SYSTEMD_SESSION", "_AUDIT_SESSION");
    let lab = Lab::new(format!("{start}\n{end}"));
    assert_eq!(
        lab.analyze("journal", &[])["candidates"][0]["evidence"],
        json!(["L000001", "L000002"])
    );
    let delayed = rows[4].replace("1735689901000000", "1735690201000000");
    let lab = Lab::new(format!("{}\n{}", rows[3], delayed));
    assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
}

#[test]
fn sudo_and_account_change_context_requires_known_open_session() {
    let rows: Vec<_> = JOURNAL.lines().collect();
    let mut sudo: Value = serde_json::from_str(rows[5]).unwrap();
    sudo["_SYSTEMD_SESSION"] = json!("session-fox");
    let account = json!({
        "__REALTIME_TIMESTAMP":"1735689903000000",
        "_HOSTNAME":"synthetic-fox",
        "_BOOT_ID":"boot-fox",
        "_SYSTEMD_SESSION":"session-fox",
        "SYSLOG_IDENTIFIER":"useradd",
        "MESSAGE":"new user: name=another, UID=1001, GID=1001, home=/home/another, shell=/bin/sh"
    });
    let joined = format!("{}\n{}\n{}", rows[4], sudo, account);
    let lab = Lab::new(joined);
    let r = lab.analyze("journal", &[]);
    assert_eq!(r["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(r["candidates"][0]["rule"], "same_session_sudo_claim");
    assert_eq!(
        r["candidates"][0]["evidence"],
        json!(["L000001", "L000002"])
    );
    assert_eq!(
        r["candidates"][1]["rule"],
        "same_session_account_change_claim"
    );
    assert_eq!(
        r["candidates"][1]["evidence"],
        json!(["L000001", "L000003"])
    );
    // Different boot, missing scope, or session closure must break association.
    let mut wrong = sudo.clone();
    wrong["_BOOT_ID"] = json!("different");
    let lab = Lab::new(format!("{}\n{}", rows[4], wrong));
    assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
    let mut wrong = sudo.clone();
    wrong.as_object_mut().unwrap().remove("_SYSTEMD_SESSION");
    let lab = Lab::new(format!("{}\n{}", rows[4], wrong));
    assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
    let close = rows[4]
        .replace("session opened", "session closed")
        .replace("1735689901000000", "1735689901500000");
    let lab = Lab::new(format!("{}\n{}\n{}\n{}", rows[4], close, sudo, account));
    assert_eq!(lab.analyze("journal", &[])["candidates"], json!([]));
}
