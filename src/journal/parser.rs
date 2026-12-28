use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::LazyLock;
use time::OffsetDateTime;

static SSH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(Accepted|Failed) (?:password|publickey|keyboard-interactive(?:/pam)?) ",
        r"for (?:invalid user )?([A-Za-z0-9_.@-]+) from ([0-9A-Fa-f.:]+) port [0-9]+(?:\s|$)"
    ))
    .unwrap()
});
static SUDO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z0-9_.@-]+)\s*:.*;\s*USER=([A-Za-z0-9_.@-]+)\s*;\s*COMMAND=").unwrap()
});

const WINDOW_US: i64 = 300_000_000;
const BASIS: &str =
    "At least 3 failures in 5 minutes on same host, account and source; not proof of compromise.";

// Keep serialized fields in Python sort_keys order. Never serialize the input object.
#[derive(Serialize)]
pub(super) struct Event {
    app: &'static str,
    event: &'static str,
    host: String,
    id: String,
    source: Option<String>,
    target: Option<&'static str>,
    user: Option<String>,
    utc: String,
    #[serde(skip)]
    us: i64,
}

#[derive(Serialize)]
pub(super) struct Issue {
    id: String,
    reason: &'static str,
}

#[derive(Serialize)]
pub(super) struct Candidate<'a> {
    pub basis: &'static str,
    pub evidence: Vec<&'a str>,
    rule: &'static str,
}

#[derive(Serialize)]
pub(super) struct Review<'a> {
    events: Vec<&'a Event>,
    pub mode: &'a str,
    pub parse_issues: Vec<Issue>,
    pub triage_candidates: Vec<Candidate<'a>>,
}

pub(crate) fn iso_utc(t: OffsetDateTime) -> String {
    let mut text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    if t.microsecond() != 0 {
        text.push_str(&format!(".{:06}", t.microsecond()));
    }
    text.push_str("+00:00");
    text
}

#[derive(Default)]
struct Labels {
    hosts: HashMap<String, String>,
    users: HashMap<String, String>,
    ips: HashMap<IpAddr, String>,
}

fn label<K: Eq + Hash>(map: &mut HashMap<K, String>, key: K, prefix: &str) -> String {
    let next = map.len() + 1;
    map.entry(key)
        .or_insert_with(|| format!("{prefix}{next:03}"))
        .clone()
}

fn parse_line(line: &[u8], id: &str, labels: &mut Labels) -> Option<Event> {
    let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
    let record: Value = serde_json::from_slice(line).ok()?;
    let digits = record.get("__REALTIME_TIMESTAMP")?.as_str()?;
    if !(1..=18).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let us = digits.parse::<i64>().ok()?;
    let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000).ok()?;
    if time.year() > 9999 {
        return None;
    }
    let host = record.get("_HOSTNAME")?.as_str()?;
    if host.is_empty() {
        return None;
    }
    let msg = record.get("MESSAGE")?.as_str()?;
    let mut event = Event {
        app: "other",
        event: "other",
        host: label(&mut labels.hosts, host.to_owned(), "H"),
        id: id.to_owned(),
        source: None,
        target: None,
        user: None,
        utc: iso_utc(time),
        us,
    };
    match record.get("SYSLOG_IDENTIFIER").and_then(Value::as_str) {
        Some("sshd") => {
            event.app = "sshd";
            if let Some(c) = SSH.captures(msg) {
                if let Ok(ip) = c[3].parse::<IpAddr>() {
                    event.event = if &c[1] == "Accepted" {
                        "ssh_accepted"
                    } else {
                        "ssh_failed"
                    };
                    event.user = Some(label(&mut labels.users, c[2].to_owned(), "U"));
                    event.source = Some(label(&mut labels.ips, ip, "IP"));
                }
            }
        }
        Some("sudo") => {
            event.app = "sudo";
            if let Some(c) = SUDO.captures(msg) {
                event.event = "sudo_command_logged";
                event.user = Some(label(&mut labels.users, c[1].to_owned(), "U"));
                event.target = Some(if &c[2] == "root" { "root" } else { "nonroot" });
            }
        }
        _ => {}
    }
    Some(event)
}

pub(super) fn timeline(mut raw: &[u8]) -> std::io::Result<(Vec<Event>, Vec<Issue>)> {
    let mut labels = Labels::default();
    let mut events = Vec::new();
    let mut issues = Vec::new();
    let mut number = 0;
    // bytes.splitlines() counts CRLF once and lone CR or LF once, even for blank lines.
    while !raw.is_empty() {
        number += 1;
        let end = raw.iter().position(|b| matches!(b, b'\r' | b'\n'));
        let line = match end {
            Some(i) => {
                let (line, rest) = raw.split_at(i);
                raw = &rest[if rest.starts_with(b"\r\n") { 2 } else { 1 }..];
                line
            }
            None => std::mem::take(&mut raw),
        };
        if line.iter().all(|b| b.is_ascii_whitespace() || *b == 11) {
            continue;
        }
        // Even the shortest pretty-printed rejection takes over 90 bytes.
        if issues.len() as u64 * 90 > super::MAX_ARTIFACT {
            return Err(std::io::Error::other("Review exceeds verification limit."));
        }
        let id = format!("L{number:06}");
        match parse_line(line, &id, &mut labels) {
            Some(event) => events.push(event),
            None => issues.push(Issue {
                id,
                reason: "Malformed record, missing fields or invalid UTC timestamp",
            }),
        }
    }
    events.sort_unstable_by(|a, b| (a.us, &a.id).cmp(&(b.us, &b.id)));
    Ok((events, issues))
}

pub(super) fn review<'a>(events: &'a [Event], issues: Vec<Issue>, mode: &'a str) -> Review<'a> {
    let mut failures = HashMap::new();
    let mut candidates = Vec::new();
    for e in events {
        let (Some(user), Some(source)) = (&e.user, &e.source) else {
            continue;
        };
        let queue = failures
            .entry((&e.host, user, source))
            .or_insert_with(VecDeque::<&Event>::new);
        while queue.front().is_some_and(|old| e.us - old.us > WINDOW_US) {
            queue.pop_front();
        }
        if e.event == "ssh_failed" {
            queue.push_back(e);
            if queue.len() > 10 {
                queue.pop_front();
            }
        } else if e.event == "ssh_accepted" && queue.len() >= 3 {
            let mut evidence: Vec<_> = queue.iter().map(|old| old.id.as_str()).collect();
            evidence.push(&e.id);
            candidates.push(Candidate {
                basis: BASIS,
                evidence,
                rule: "ssh_failures_then_accept",
            });
        }
    }
    Review {
        events: events.iter().filter(|e| e.event != "other").collect(),
        mode,
        parse_issues: issues,
        triage_candidates: candidates,
    }
}
