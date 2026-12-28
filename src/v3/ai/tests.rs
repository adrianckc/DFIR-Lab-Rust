use super::*;
use ollama::Request;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

const TAG: &str = "huihui_ai/Qwen3.8-abliterated:latest";

struct Lab(std::path::PathBuf);

impl Lab {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = Path::new("target").join(format!("mock-{}-{id}", std::process::id()));
        fs::create_dir_all("target").unwrap();
        fs::create_dir(&root).unwrap();
        analyze(
            &root.join("case"),
            &"journal".into(),
            Path::new("fixtures/v3-journal.jsonl"),
            &[],
        )
        .unwrap();
        Self(root)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn bytes(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn verified_mock_and_no_raw_content_or_mutation() {
    let lab = Lab::new();
    let case = lab.0.join("case");
    let output = lab.0.join("result.md");
    let (_, before) = bundle::verify(&case, None).unwrap();
    let mut calls = 0;
    let ok = review(&case, &output, TAG, None, |request| {
        calls += 1;
        Ok(match request {
            Request::Tags => bytes(json!({"models":[{"name":TAG,"size":123}]})),
            Request::Chat(body) => {
                assert_eq!(body["model"], TAG);
                let wire = body.to_string();
                for forbidden in [
                    "demofox",
                    "synthetic-fox",
                    "192.0.2.",
                    "placeholder",
                    "NeverEmit",
                    "session-fox",
                    "boot-fox",
                    "2025-01",
                    "fixtures",
                ] {
                    assert!(!wire.contains(forbidden));
                }
                let payload: Value =
                    serde_json::from_str(body["messages"][1]["content"].as_str().unwrap()).unwrap();
                assert_eq!(payload["case"], before);
                let mut answer = payload["allowed"][1].clone();
                answer.as_object_mut().unwrap().remove("kind");
                answer["case"] = json!(before);
                bytes(json!({
                    "model":TAG,"done":true,"done_reason":"stop",
                    "message":{"role":"assistant","content":answer.to_string()}
                }))
            }
        })
    })
    .unwrap();
    assert!(ok);
    assert_eq!(calls, 2);
    let text = fs::read_to_string(&output).unwrap();
    assert!(text.contains("accepted_and_opened · L000004, L000005"));
    assert!(!text.contains("ssh_failures_then_accept"));
    for path in [output, case.join("extra.md")] {
        assert!(review(&case, &path, TAG, None, |_| panic!()).is_err());
    }
    assert_eq!(bundle::verify(&case, None).unwrap().1, before);
    fs::write(case.join("report.html"), "changed").unwrap();
    assert!(review(&case, &lab.0.join("bad"), TAG, None, |_| panic!()).is_err());
}

#[test]
fn refuse_uninstalled_remote_and_invalid_completions() {
    let lab = Lab::new();
    let case = lab.0.join("case");
    for tag in [
        "missing",
        "x:cloud",
        "remote:y",
        "a/b/c:d",
        "http://x:y",
        "x:",
    ] {
        assert!(!local_tag(tag));
    }
    assert!(local_tag(TAG));
    for i in 0..10 {
        let output = lab.0.join(i.to_string());
        let accepted = review(&case, &output, TAG, None, |request| {
            Ok(match request {
                Request::Tags => {
                    let mut tags = json!({"models":[{"name":TAG,"size":1}]});
                    match i {
                        0 => tags["models"] = json!([]),
                        1 => tags["models"][0]["remote_host"] = json!("elsewhere"),
                        2 => tags["models"][0]["remote_model"] = json!("other"),
                        3 => tags["models"][0]["size"] = json!(0),
                        4 => return Err(Failure::Timeout),
                        _ => (),
                    }
                    bytes(tags)
                }
                Request::Chat(body) => {
                    assert!(i >= 5);
                    let raw = body["messages"][1]["content"].as_str().unwrap();
                    let payload: Value = serde_json::from_str(raw).unwrap();
                    let mut result = payload["allowed"][0].clone();
                    result.as_object_mut().unwrap().remove("kind");
                    result["case"] = payload["case"].clone();
                    if i == 9 {
                        result["finding"] = json!("forbidden prose");
                    }
                    let mut reply = json!({
                        "model":TAG,"done":true,"done_reason":"stop",
                        "message":{"role":"assistant","content":result.to_string()}
                    });
                    match i {
                        5 => reply["done"] = json!(false),
                        6 => reply["done_reason"] = json!("length"),
                        7 => reply["model"] = json!("other"),
                        8 => reply["message"]["tool_calls"] = json!([]),
                        _ => (),
                    }
                    bytes(reply)
                }
            })
        })
        .unwrap();
        assert!(!accepted);
        let text = fs::read_to_string(output).unwrap();
        assert!(text.contains("PARSER_ONLY"));
        assert!(!text.contains("forbidden"));
    }
}

#[test]
fn evidence_and_question_are_bound_to_one_allowed_item() {
    let choices = [Choice {
        id: "C0001",
        kind: "accepted_and_opened",
        evidence: vec!["L000001", "L000002"],
        question: "verify_authorization",
    }];
    let answer = json!({
        "case":"hash","id":"C0001","evidence":["L000001","L000002"],
        "question":"verify_authorization"
    });
    assert_eq!(validate(&answer.to_string(), "hash", &choices), Some(0));
    for (key, value) in [
        ("case", json!("elsewhere")),
        ("id", json!("C0002")),
        ("evidence", json!(["L000002", "L000001"])),
        ("evidence", json!(["L000001", "L000001"])),
        ("evidence", json!(["L000001", "L999999"])),
        ("question", json!("verify_coverage")),
        ("finding", json!("compromise")),
    ] {
        let mut bad = answer.clone();
        bad[key] = value;
        assert!(validate(&bad.to_string(), "hash", &choices).is_none());
    }
    assert!(validate(&format!("{answer} prose"), "hash", &choices).is_none());
}
