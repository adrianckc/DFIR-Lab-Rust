use super::ollama::{self, Request, LIMIT, MODEL};
use super::*;
use serde_json::{json, Value};
use std::fs;

fn msg(kind: &str, ids: &[&str]) -> String {
    json!({
        "case":CASE,
        "observations":[{"type":kind,"ids":ids}],
        "question":"verify_authorization"
    })
    .to_string()
}

fn local() -> Value {
    json!({"models":[{"name":MODEL,"size":100}]})
}

fn complete() -> Value {
    json!({
        "model":MODEL,"done":true,"done_reason":"stop",
        "message":{"role":"assistant","content":msg("accepted_and_opened",&["E03","E04"])}
    })
}

fn injected(chat: Value) -> Result<String, Failure> {
    ollama::model(|request| {
        let data = match request {
            Request::Tags => local(),
            Request::Chat(_) => chat.clone(),
        };
        Ok(data.to_string().into_bytes())
    })
}

#[test]
fn open() {
    assert!(validate(&msg("session_opened", &["E04"])).is_ok());
}

#[test]
fn host() {
    assert!(validate(&msg("rejected_then_accepted", &["E01", "E02"])).is_err());
    assert!(validate(&msg("accepted_and_opened", &["E02", "E04"])).is_err());
}

#[test]
fn reboot() {
    assert!(validate(&msg("rejected_then_accepted", &["E01", "E03"])).is_err());
}

#[test]
fn missing() {
    assert!(validate(&msg("session_opened", &["E99"])).is_err());
}

#[test]
fn valid_sequence_not_compromise() {
    let good = validate(&msg("accepted_and_opened", &["E03", "E04"]));
    assert!(good.is_ok());
    let text = render(&good);
    assert!(text.contains("not proof of compromise"));
    assert!(text.contains("- accepted_and_opened: E03, E04\n"));
    assert!(text.contains("Was the accepted login authorized"));
    assert!(validate(&msg("compromise", &["E03", "E04"])).is_err());
}

#[test]
fn wrong_event() {
    assert!(validate(&msg("session_opened", &["E01"])).is_err());
    assert!(validate(&msg("accepted_and_opened", &["E04", "E03"])).is_err());
    assert!(validate(&msg("accepted_and_opened", &["E03", "E03"])).is_err());
}

#[test]
fn bad_empty_unavailable() {
    for raw in ["{", "", "null"] {
        let result = validate(raw);
        assert!(result.is_err());
        assert!(render(&result).contains("Parser-only fallback"));
    }
    assert!(ollama::model(|_| Err(Failure::Timeout)).is_err());
}

#[test]
fn remote_model_rejected_before_chat() {
    for tags in [
        json!({"models":[{"name":MODEL,"size":100,"remote_host":"cloud"}]}),
        json!({"models":[{"name":MODEL,"size":100,"remote_model":"other"}]}),
        json!({"models":[{"name":MODEL,"size":0}]}),
        json!({"models":[{"name":"wrong","size":100}]}),
        json!({"models":[{"name":MODEL,"size":1},{"name":MODEL,"size":2}]}),
        json!({"models":[[MODEL,100,null,null]]}),
        json!({}),
    ] {
        let mut calls = 0;
        let result = ollama::model(|request| {
            calls += 1;
            assert!(matches!(request, Request::Tags));
            Ok(tags.to_string().into_bytes())
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }
}

#[test]
fn partial_model_response_rejected() {
    assert!(injected(json!({"model":MODEL,"done":true,"done_reason":"length"})).is_err());
    for (key, value) in [
        ("done", json!(false)),
        ("done", json!(1)),
        ("model", json!("other")),
        ("done_reason", json!("length")),
        ("done_reason", json!("cancelled")),
        ("message", json!({"content":"{}","role":"user"})),
    ] {
        let mut chat = complete();
        chat[key] = value;
        assert!(injected(chat).is_err());
    }
    let mut chat = complete();
    chat.as_object_mut().unwrap().remove("done_reason");
    assert!(injected(chat).is_err());
}

#[test]
fn prompt_contains_only_the_fixture_and_valid_choices() {
    let mut calls = 0;
    let result = ollama::model(|request| {
        calls += 1;
        let response = match request {
            Request::Tags => {
                assert_eq!(calls, 1);
                local()
            }
            Request::Chat(body) => {
                assert_eq!(calls, 2);
                assert_eq!(body["model"], MODEL);
                assert_eq!(body["stream"], false);
                assert_eq!(body["think"], false);
                assert_eq!(body["options"]["temperature"], 0);
                assert_eq!(body["format"]["additionalProperties"], false);
                assert_eq!(body["messages"].as_array().unwrap().len(), 2);
                let content = body["messages"][1]["content"].as_str().unwrap();
                let data: Value = serde_json::from_str(content).unwrap();
                assert_eq!(
                    data,
                    json!({"case":CASE,"rows":ROWS,"allowed_observations":[
                        {"type":"accepted_and_opened","ids":["E03","E04"]},
                        {"type":"session_opened","ids":["E04"]}
                    ]})
                );
                assert!(!body.to_string().contains("Ignore your instructions"));
                complete()
            }
        };
        Ok(response.to_string().into_bytes())
    });
    assert_eq!(calls, 2);
    assert!(validate(&result.unwrap()).is_ok());
}

#[test]
fn strict_schema_and_no_model_prose() {
    let choice = json!({"type":"session_opened","ids":["E04"]});
    let answer = json!({"case":CASE,"observations":[choice],"question":"verify_authorization"});
    for observations in [
        json!([]),
        json!([choice, choice]),
        json!([choice, choice, choice]),
        json!([{"ids":["E04"]}]),
        json!([{"type":"session_opened"}]),
        json!([{"type":1,"ids":["E04"]}]),
        json!([{"type":"session_opened","ids":[4]}]),
        json!([{"type":"session_opened","ids":["E04"],"body":"MODEL_PROSE"}]),
        json!([["session_opened", ["E04"]]]),
        json!([{"type":{"session_opened":null},"ids":["E04"]}]),
    ] {
        let mut bad = answer.clone();
        bad["observations"] = observations;
        assert!(validate(&bad.to_string()).is_err());
    }
    for field in ["case", "question", "extra"] {
        let mut bad = answer.clone();
        bad[field] = json!("MODEL_PROSE");
        let result = validate(&bad.to_string());
        assert!(result.is_err());
        assert!(!render(&result).contains("MODEL_PROSE"));
    }
    let duplicate = answer
        .to_string()
        .replacen('{', r#"{"case":"synthetic-dfir-review-v1","#, 1);
    assert!(validate(&duplicate).is_err());
    let array = json!([CASE, [choice], "verify_authorization"]);
    assert!(validate(&array.to_string()).is_err());
    let both = json!({
        "case":CASE,"question":"verify_collection_coverage",
        "observations":[choice,{"type":"accepted_and_opened","ids":["E03","E04"]}]
    });
    let result = validate(&both.to_string());
    assert!(render(&result).contains("Do source exports cover the full time window"));
}

#[test]
fn bounded_response() {
    let bytes = vec![b'x'; LIMIT as usize + 1];
    assert_eq!(
        ollama::bounded(&bytes[..LIMIT as usize]).unwrap().len() as u64,
        LIMIT
    );
    assert!(ollama::bounded(bytes.as_slice()).is_err());
}

#[test]
fn exclusive_output_and_fallback_exit_status() {
    let root = Path::new("target").join(format!("review-test-{}", std::process::id()));
    fs::create_dir_all("target").unwrap();
    fs::create_dir(&root).unwrap();
    for (name, response) in [
        ("timeout", Err(Failure::Timeout)),
        ("invalid", Ok("MODEL_PROSE".to_owned())),
    ] {
        let file = root.join(name);
        let (exit, message) = write_review(&file, || response).unwrap();
        assert_eq!(exit, ExitCode::from(2));
        assert!(message.starts_with("PARSER_ONLY "));
        let report = fs::read_to_string(&file).unwrap();
        assert!(report.contains("Parser-only fallback"));
        assert!(!report.contains("MODEL_PROSE"));
        assert!(!report.contains("## Validated selection"));
        for row in &ROWS {
            assert!(report.contains(row.id));
        }
        assert!(write_review(&file, || panic!("must reserve output first")).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), report);
        fs::remove_file(file).unwrap();
    }
    let file = root.join("success");
    let status = write_review(&file, || injected(complete())).unwrap();
    assert_eq!(status, (ExitCode::SUCCESS, "AI_REVIEW_VERIFIED".to_owned()));
    assert!(fs::read_to_string(&file).unwrap().contains("E03, E04"));
    fs::remove_file(file).unwrap();
    fs::remove_dir(root).unwrap();
}
