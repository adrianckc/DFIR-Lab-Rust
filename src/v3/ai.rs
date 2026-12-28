use super::*;
use crate::reviewer::{ollama, Failure};
use serde_json::{json, Value};
use std::io::Write;

fn local_tag(name: &str) -> bool {
    let Some((model, tag)) = name.split_once(':') else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let valid = |s: &str| {
        s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    name.len() <= 128
        && !lower.contains("cloud")
        && !lower.contains("remote")
        && !name.contains("..")
        && valid(tag)
        && valid(model.rsplit('/').next().unwrap_or(""))
        && model.split_once('/').is_none_or(|(namespace, rest)| {
            valid(namespace) && !namespace.contains('.') && !rest.contains('/')
        })
}

#[derive(Serialize)]
struct Choice<'a> {
    id: &'a str,
    kind: &'a str,
    evidence: Vec<&'a str>,
    question: &'static str,
}

fn choices(report: &Report) -> Vec<Choice<'_>> {
    let mut allowed = Vec::new();
    for c in report.candidates.iter().take(6) {
        allowed.push(Choice {
            id: &c.id,
            kind: c.rule,
            evidence: c.evidence.iter().map(String::as_str).collect(),
            question: "verify_authorization",
        });
    }
    for e in report.observations.iter().take(4) {
        allowed.push(Choice {
            id: &e.id,
            kind: e.kind,
            evidence: vec![&e.id],
            question: "verify_coverage",
        });
    }
    allowed
}

fn body(tag: &str, hash: &str, choices: &[Choice<'_>]) -> Value {
    let ids: Vec<_> = choices.iter().map(|c| c.id).collect();
    let prompt = json!({"case": hash, "allowed": choices});
    json!({
        "model":tag, "stream":false, "think":false, "keep_alive":0,
        "options":{"temperature":0,"num_predict":320,"num_ctx":4096},
        "format":{
            "type":"object","additionalProperties":false,
            "required":["case","id","evidence","question"],
            "properties":{
                "case":{"type":"string","enum":[hash]},
                "id":{"type":"string","enum":ids},
                "evidence":{"type":"array","minItems":1,"maxItems":11,"items":{"type":"string"}},
                "question":{"type":"string","enum":["verify_authorization","verify_coverage"]}
            }
        },
        "messages":[
            {"role":"system","content":concat!(
                "Select one allowed item for human review. Prefer a candidate. ",
                "Copy case, id, ordered evidence and question exactly. No kind or prose."
            )},
            {"role":"user","content":prompt.to_string()}
        ]
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    case: String,
    id: String,
    evidence: Vec<String>,
    question: String,
}

fn validate(raw: &str, hash: &str, choices: &[Choice<'_>]) -> Option<usize> {
    if raw.len() > 2048 || !raw.trim_start().starts_with('{') {
        return None;
    }
    let answer: Answer = serde_json::from_str(raw).ok()?;
    if answer.case != hash {
        return None;
    }
    choices.iter().position(|choice| {
        choice.id == answer.id
            && choice.question == answer.question
            && choice.evidence == answer.evidence
    })
}

pub(super) fn review(
    case: &Path,
    output: &Path,
    tag: &str,
    receipt: Option<&Path>,
    api: impl FnMut(ollama::Request) -> std::result::Result<Vec<u8>, Failure>,
) -> Result<bool> {
    let (report, hash) = bundle::verify(case, receipt)?;
    let mut file = bundle::outside(case, output)?;
    let allowed = choices(&report);
    let selected = if local_tag(tag) && !allowed.is_empty() {
        ollama::select(api, tag, body(tag, &hash, &allowed), true)
            .ok()
            .and_then(|raw| validate(&raw, &hash, &allowed))
    } else {
        None
    };
    let status = if selected.is_some() {
        "AI_REVIEW_VERIFIED"
    } else {
        "PARSER_ONLY"
    };
    writeln!(file, "# {status}\n\nManifest SHA-256 {hash}\n")?;
    writeln!(
        file,
        "{} observations, {} retained candidates, {} omitted, {} issues. Human review required.",
        report.observations.len(),
        report.candidates.len(),
        report.omitted_candidates,
        report.issues.len()
    )?;
    writeln!(
        file,
        "These claims cannot establish compromise or safety. See report.html for full coverage.\n"
    )?;
    for (index, choice) in allowed.iter().enumerate() {
        if selected.is_none_or(|n| n == index) {
            writeln!(
                file,
                "- {} · {} · {}",
                choice.id,
                choice.kind,
                choice.evidence.join(", ")
            )?;
            let question = match choice.question {
                "verify_authorization" => "Was the recorded access authorized?",
                _ => "Which records or scope fields are missing?",
            };
            writeln!(file, "  {question}")?;
        }
    }
    file.flush()?;
    println!("{status}");
    Ok(selected.is_some())
}

#[cfg(test)]
mod tests;
