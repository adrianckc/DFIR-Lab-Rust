use super::{supported_choices, Failure, CASE, ROWS};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, Read};
use std::time::Duration;

pub(super) const MODEL: &str = "qwen3:1.7b";
const URL: &str = "http://127.0.0.1:11434";
pub(super) const LIMIT: u64 = 524_288;

const SYSTEM: &str = concat!(
    "Select supported observations only. Use exact evidence IDs and reply as JSON. ",
    "Choose observations only from allowed_observations, copying them verbatim. ",
    "Before selecting any pair, compare its host, boot and session fields separately. ",
    "Every field must match exactly. If unsure, prefer a single session_opened fact; ",
    "it needs only one session_opened row. Never infer compromise. ",
    "Prefer accepted_and_opened when both events share the same scope. ",
    "The question should help verify whether the accepted login was authorized."
);

fn chat_body() -> Value {
    let schema = json!({
        "type":"object", "additionalProperties":false,
        "required":["case","observations","question"],
        "properties":{
            "case":{"type":"string","enum":[CASE]},
            "observations":{"type":"array","minItems":1,"maxItems":2,"items":{
                "type":"object","additionalProperties":false,"required":["type","ids"],
                "properties":{
                    "type":{"type":"string","enum":[
                        "accepted_and_opened","rejected_then_accepted","session_opened"
                    ]},
                    "ids":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"string"}}
                }
            }},
            "question":{"type":"string","enum":[
                "verify_authorization","verify_collection_coverage"
            ]}
        }
    });
    let fixture = json!({"case":CASE,"rows":ROWS,"allowed_observations":supported_choices()});
    json!({
        "model":MODEL, "stream":false, "think":false, "format":schema,
        "options":{"temperature":0,"num_predict":420,"num_ctx":4096},
        "messages":[
            {"role":"system","content":SYSTEM},
            {"role":"user","content":fixture.to_string()}
        ]
    })
}

pub(crate) enum Request {
    Tags,
    Chat(Value),
}

pub(super) fn bounded(reader: impl Read) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    reader
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => Failure::Timeout,
            _ => Failure::Unavailable,
        })?;
    if bytes.len() as u64 > LIMIT {
        return Err(Failure::Invalid);
    }
    Ok(bytes)
}

pub(crate) fn request(request: Request) -> Result<Vec<u8>, Failure> {
    let seconds = match &request {
        Request::Tags => 10,
        Request::Chat(_) => 65,
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(seconds)))
        .build()
        .into();
    let mut response = match request {
        Request::Tags => agent
            .get(format!("{URL}/api/tags"))
            .header("Content-Type", "application/json")
            .call(),
        Request::Chat(body) => agent
            .post(format!("{URL}/api/chat"))
            .header("Content-Type", "application/json")
            .send(body.to_string().as_bytes()),
    }
    .map_err(|e| match e {
        ureq::Error::Timeout(_) => Failure::Timeout,
        _ => Failure::Unavailable,
    })?;
    if !response.status().is_success() {
        return Err(Failure::Unavailable);
    }
    bounded(response.body_mut().as_reader())
}

#[derive(Deserialize)]
struct Tags {
    models: Vec<Tag>,
}

#[derive(Deserialize)]
struct Tag {
    name: Option<String>,
    size: Option<u64>,
    remote_host: Option<String>,
    remote_model: Option<String>,
}

#[derive(Deserialize)]
struct Completion {
    model: String,
    done: bool,
    done_reason: String,
    message: Message,
}

#[derive(Deserialize)]
struct Message {
    content: String,
    role: Option<String>,
}

pub(super) fn model(
    api: impl FnMut(Request) -> Result<Vec<u8>, Failure>,
) -> Result<String, Failure> {
    select(api, MODEL, chat_body(), false)
}

pub(crate) fn select(
    mut api: impl FnMut(Request) -> Result<Vec<u8>, Failure>,
    name: &str,
    body: Value,
    strict: bool,
) -> Result<String, Failure> {
    let bytes = api(Request::Tags)?;
    let tags: Tags = serde_json::from_slice(&bytes).map_err(|_| Failure::Json)?;
    let shape: Value = serde_json::from_slice(&bytes).map_err(|_| Failure::Json)?;
    if !shape["models"]
        .as_array()
        .is_some_and(|m| m.iter().all(Value::is_object))
    {
        return Err(Failure::Invalid);
    }
    let mut matches = tags
        .models
        .iter()
        .filter(|t| t.name.as_deref() == Some(name));
    let tag = matches.next().ok_or(Failure::Invalid)?;
    if matches.next().is_some()
        || tag.size.unwrap_or(0) == 0
        || !tag.remote_host.as_deref().unwrap_or_default().is_empty()
        || !tag.remote_model.as_deref().unwrap_or_default().is_empty()
    {
        return Err(Failure::Invalid);
    }

    if strict {
        let entry = shape["models"]
            .as_array()
            .and_then(|models| models.iter().find(|m| m["name"] == name))
            .ok_or(Failure::Invalid)?;
        if entry.get("model").is_some_and(|model| model != name)
            || entry.get("remote_host").is_some()
            || entry.get("remote_model").is_some()
        {
            return Err(Failure::Invalid);
        }
    }
    let bytes = api(Request::Chat(body))?;
    let reply: Completion = serde_json::from_slice(&bytes).map_err(|_| Failure::Json)?;
    let shape: Value = serde_json::from_slice(&bytes).map_err(|_| Failure::Json)?;
    if !shape["message"].is_object()
        || !reply.done
        || reply.model != name
        || (strict
            && (reply.message.role.as_deref() != Some("assistant")
                || shape.get("error").is_some()
                || shape["message"].as_object().is_none_or(|obj| {
                    obj.keys()
                        .any(|key| !matches!(key.as_str(), "role" | "content"))
                })))
        || reply.done_reason != "stop"
        || reply
            .message
            .role
            .as_deref()
            .is_some_and(|r| r != "assistant")
    {
        return Err(Failure::Invalid);
    }
    Ok(reply.message.content)
}
