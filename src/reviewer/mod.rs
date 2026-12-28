//! Independent four-row exercise. There is no parser, case or prompt input here.
pub(crate) mod ollama;

use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const CASE: &str = "synthetic-dfir-review-v1";

#[derive(Serialize)]
struct Row {
    id: &'static str,
    host: &'static str,
    boot: &'static str,
    session: &'static str,
    event: &'static str,
    utc: &'static str,
}

static ROWS: [Row; 4] = [
    Row {
        id: "E01",
        host: "lab-a",
        boot: "A1",
        session: "s1",
        event: "rejected",
        utc: "2026-12-19T12:00:00Z",
    },
    Row {
        id: "E02",
        host: "lab-b",
        boot: "B1",
        session: "s1",
        event: "accepted",
        utc: "2026-12-19T12:01:00Z",
    },
    Row {
        id: "E03",
        host: "lab-a",
        boot: "A2",
        session: "s1",
        event: "accepted",
        utc: "2026-12-19T12:02:00Z",
    },
    Row {
        id: "E04",
        host: "lab-a",
        boot: "A2",
        session: "s1",
        event: "session_opened",
        utc: "2026-12-19T12:03:00Z",
    },
];

#[derive(Clone, Copy, Debug)]
pub(crate) enum Failure {
    Invalid,
    Json,
    Unavailable,
    Timeout,
}

impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Invalid => "ValueError",
            Self::Json => "JSONDecodeError",
            Self::Unavailable => "URLError",
            Self::Timeout => "TimeoutError",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    AcceptedAndOpened,
    RejectedThenAccepted,
    SessionOpened,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::AcceptedAndOpened => "accepted_and_opened",
            Self::RejectedThenAccepted => "rejected_then_accepted",
            Self::SessionOpened => "session_opened",
        }
    }

    fn expected(self) -> &'static [&'static str] {
        match self {
            Self::AcceptedAndOpened => &["accepted", "session_opened"],
            Self::RejectedThenAccepted => &["rejected", "accepted"],
            Self::SessionOpened => &["session_opened"],
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Question {
    VerifyAuthorization,
    VerifyCollectionCoverage,
}

impl Question {
    fn text(&self) -> &'static str {
        match self {
            Self::VerifyAuthorization => {
                "Was the accepted login authorized for this host and time window?"
            }
            Self::VerifyCollectionCoverage => {
                "Do source exports cover the full time window for each host and boot?"
            }
        }
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Choice {
    #[serde(rename = "type")]
    kind: Kind,
    ids: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    case: String,
    observations: Vec<Choice>,
    question: Question,
}

struct Selection {
    observations: Vec<(Kind, Vec<&'static Row>)>,
    question: Question,
}

impl Choice {
    fn resolve(&self) -> Result<Vec<&'static Row>, Failure> {
        let expected = self.kind.expected();
        if self.ids.len() != expected.len() {
            return Err(Failure::Invalid);
        }
        let mut rows = Vec::new();
        for (id, event) in self.ids.iter().zip(expected) {
            let row = ROWS
                .iter()
                .find(|r| r.id == id.as_str())
                .ok_or(Failure::Invalid)?;
            if row.event != *event {
                return Err(Failure::Invalid);
            }
            rows.push(row);
        }
        if let [a, b] = rows.as_slice() {
            // Fixture timestamps are fixed-width UTC strings, so lexical order is chronological.
            if (a.host, a.boot, a.session) != (b.host, b.boot, b.session) || a.utc >= b.utc {
                return Err(Failure::Invalid);
            }
        }
        Ok(rows)
    }
}

fn supported_choices() -> Vec<Choice> {
    let mut choices = Vec::new();
    for kind in [
        Kind::AcceptedAndOpened,
        Kind::RejectedThenAccepted,
        Kind::SessionOpened,
    ] {
        for first in &ROWS {
            if kind.expected().len() == 1 {
                choices.push(Choice {
                    kind,
                    ids: vec![first.id.to_owned()],
                });
            } else {
                for second in &ROWS {
                    if first.id != second.id {
                        choices.push(Choice {
                            kind,
                            ids: vec![first.id.to_owned(), second.id.to_owned()],
                        });
                    }
                }
            }
        }
    }
    choices.retain(|c| c.resolve().is_ok());
    choices
}

fn validate(raw: &str) -> Result<Selection, Failure> {
    let answer: Answer = serde_json::from_str(raw).map_err(|err| {
        if err.is_data() {
            Failure::Invalid
        } else {
            Failure::Json
        }
    })?;
    // Serde also accepts positional arrays for structs and maps for unit enums.
    // Require the exact JSON shapes, while typed decoding above rejects duplicate fields.
    let original: serde_json::Value = serde_json::from_str(raw).map_err(|_| Failure::Json)?;
    if answer.case != CASE
        || !(1..=2).contains(&answer.observations.len())
        || serde_json::to_value(&answer).map_err(|_| Failure::Invalid)? != original
    {
        return Err(Failure::Invalid);
    }
    let mut observations = Vec::new();
    for (i, choice) in answer.observations.iter().enumerate() {
        if answer.observations[..i].contains(choice) {
            return Err(Failure::Invalid);
        }
        observations.push((choice.kind, choice.resolve()?));
    }
    Ok(Selection {
        observations,
        question: answer.question,
    })
}

fn render(result: &Result<Selection, Failure>) -> String {
    let status = match result {
        Ok(_) => "Evidence-validated model selection".to_owned(),
        Err(error) => format!(
            "Parser-only fallback (model output not accepted: {})",
            error.label()
        ),
    };
    let mut lines = vec![
        "# Linux DFIR local AI reviewer".to_owned(),
        String::new(),
        "Synthetic-only case. No real investigation or endpoint-host access.".to_owned(),
        String::new(),
        format!("Status: {status}"),
        String::new(),
        "## Baseline parsed facts (UTC)".to_owned(),
        String::new(),
    ];
    for row in &ROWS {
        lines.push(format!(
            "- {} | {} | {} / {} / {} | {}",
            row.id, row.utc, row.host, row.boot, row.session, row.event
        ));
    }
    if let Ok(selection) = result {
        lines.extend([
            String::new(),
            "## Validated selection (rendered from fixture, not model prose)".to_owned(),
            String::new(),
        ]);
        for (kind, rows) in &selection.observations {
            let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
            lines.push(format!("- {}: {}", kind.label(), ids.join(", ")));
        }
        lines.push(format!("- Next question: {}", selection.question.text()));
    }
    lines.extend([
        String::new(),
        "Coverage: four synthetic records only. No evidence of account ownership or authorization."
            .to_owned(),
        "An accepted login and opened session are not proof of compromise; no automatic response."
            .to_owned(),
    ]);
    lines.join("\n") + "\n"
}

fn write_review(
    output: &Path,
    getter: impl FnOnce() -> Result<String, Failure>,
) -> io::Result<(ExitCode, String)> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    let result = getter().and_then(|raw| validate(&raw));
    file.write_all(render(&result).as_bytes())?;
    file.flush()?;
    Ok(match result {
        Ok(_) => (ExitCode::SUCCESS, "AI_REVIEW_VERIFIED".to_owned()),
        Err(error) => (ExitCode::from(2), format!("PARSER_ONLY {}", error.label())),
    })
}

pub fn run(output: &Path) -> ExitCode {
    match write_review(output, || ollama::model(ollama::request)) {
        Ok((exit, message)) => {
            println!("{message}");
            exit
        }
        Err(err) => {
            eprintln!("DFIR error: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests;
