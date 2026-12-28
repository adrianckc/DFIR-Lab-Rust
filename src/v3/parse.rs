use super::*;
use regex::Regex;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;
use time::{Date, Month, UtcOffset};

mod audit;

const MAX_LINE: usize = 16 * 1024;

pub(super) fn identifier(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= 255
        && !matches!(value, "-" | "?" | "(null)" | "-1")
        && !["unknown", "unset", "none", "null"]
            .iter()
            .any(|word| value.eq_ignore_ascii_case(word))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b)))
    .then_some(value)
}

fn session(value: &str) -> Option<&str> {
    identifier(value).filter(|v| *v != "4294967295")
}

pub(super) fn offset(text: &str) -> Option<i16> {
    let [sign @ (b'+' | b'-'), a, b, b':', c, d] = *text.as_bytes() else {
        return None;
    };
    if ![a, b, c, d].iter().all(u8::is_ascii_digit) || text == "-00:00" {
        return None;
    }
    let h = i16::from((a - b'0') * 10 + (b - b'0'));
    let m = i16::from((c - b'0') * 10 + (d - b'0'));
    (h < 24 && m < 60).then_some((h * 60 + m) * if sign == b'-' { -1 } else { 1 })
}

fn epoch(micros: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1000).ok()
}

fn fraction(digits: &str) -> Option<u32> {
    if digits.is_empty() {
        return Some(0);
    }
    if digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(digits.parse::<u32>().ok()? * 10u32.pow(6 - digits.len() as u32))
}

struct Record {
    time: OffsetDateTime,
    kind: &'static str,
    host: Option<String>,
    boot: Option<String>,
    session: Option<String>,
    account: Option<String>,
    ip: Option<IpAddr>,
    audit: Option<(u64, String)>,
}

impl Record {
    fn new(time: OffsetDateTime, kind: &'static str) -> Self {
        Self {
            time,
            kind,
            host: None,
            boot: None,
            session: None,
            account: None,
            ip: None,
            audit: None,
        }
    }
}

static SSH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(Accepted|Failed) (?:password|publickey|keyboard-interactive(?:/pam)?) ",
        r"for (invalid user )?([a-zA-Z0-9_.@-]+) from ([0-9a-fA-F.:]+) port ([0-9]{1,5})",
        r"(?: ssh2(?:: [A-Za-z0-9@_.:+/=-]+ [A-Za-z0-9:+/=-]+)?)?(?: \[preauth\])?$"
    ))
    .unwrap()
});
static PAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^pam_unix\(sshd:session\): session (opened|closed) for user ([a-zA-Z0-9_.@-]+)",
        r"(?:\(uid=[0-9]+\))?(?: by [a-zA-Z0-9_.@-]*\(uid=[0-9]+\))?$"
    ))
    .unwrap()
});
static SUDO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^ *([a-zA-Z0-9_.@-]+) *: *(?:(?:TTY|PWD|GROUP)=[^;\r\n]+; *)*",
        r"USER=[a-zA-Z0-9_.@-]+ *; *COMMAND=\S[^\r\n]*$"
    ))
    .unwrap()
});
static ACCOUNT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:new user: name=([a-zA-Z0-9_.@-]+), UID=[0-9]+, GID=[0-9]+, ",
        r"home=[^,\r\n]+, shell=[^,\r\n]+|delete user '([a-zA-Z0-9_.@-]+)')$"
    ))
    .unwrap()
});

fn message(time: OffsetDateTime, app: &str, msg: &str) -> Option<Record> {
    let mut row = Record::new(time, "");
    match app {
        "sshd" | "sshd-session" => {
            if let Some(c) = SSH.captures(msg) {
                if c[5].parse::<u16>().ok()? == 0 {
                    return None;
                }
                row.kind = match &c[1] {
                    "Accepted" if c.get(2).is_none() && !msg.ends_with("[preauth]") => {
                        "ssh_accepted"
                    }
                    "Failed" => "ssh_failed",
                    _ => return None,
                };
                row.account = Some(identifier(&c[3])?.to_owned());
                row.ip = Some(c[4].parse().ok()?);
            } else {
                let c = PAM.captures(msg)?;
                row.kind = if &c[1] == "opened" {
                    "session_opened"
                } else {
                    "session_closed"
                };
                row.account = Some(identifier(&c[2])?.to_owned());
            }
        }
        "sudo" => {
            let c = SUDO.captures(msg)?;
            row.kind = "sudo_command_logged";
            row.account = Some(identifier(&c[1])?.to_owned());
        }
        "useradd" | "userdel" => {
            let c = ACCOUNT.captures(msg)?;
            let (kind, index) = if app == "useradd" {
                ("account_added", 1)
            } else {
                ("account_deleted", 2)
            };
            row.kind = kind;
            row.account = Some(identifier(c.get(index)?.as_str())?.to_owned());
        }
        "systemd" | "systemd-shutdown" if msg == "Rebooting." => row.kind = "reboot",
        _ => return None,
    }
    Some(row)
}

#[derive(Deserialize)]
struct Journal {
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    micros: String,
    #[serde(rename = "_HOSTNAME")]
    host: Option<String>,
    #[serde(rename = "_BOOT_ID")]
    boot: Option<String>,
    #[serde(rename = "_SYSTEMD_SESSION")]
    systemd_session: Option<String>,
    #[serde(rename = "_AUDIT_SESSION")]
    audit_session: Option<String>,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    app: String,
    #[serde(rename = "MESSAGE")]
    message: String,
}

fn journal(line: &str) -> Option<Record> {
    if !line.trim_start().starts_with('{') {
        return None;
    }
    let j: Journal = serde_json::from_str(line).ok()?;
    if j.micros.len() > 18 || !j.micros.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut row = message(epoch(j.micros.parse().ok()?)?, &j.app, &j.message)?;
    row.host = j.host;
    row.boot = j.boot;
    // Keep the journal session namespaces distinct; never equate both by text alone.
    row.session = j
        .systemd_session
        .as_deref()
        .and_then(session)
        .map(|s| format!("systemd@{s}"))
        .or_else(|| {
            j.audit_session
                .as_deref()
                .and_then(session)
                .map(|s| format!("audit@{s}"))
        });
    Some(row)
}

static AUTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:([A-Z][a-z]{2}) +([0-9]{1,2}) |([0-9]{4})-([0-9]{2})-([0-9]{2})T)",
        r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:[0-9]{2})?",
        r" ([^ ]+) ([a-zA-Z0-9_-]+)(?:\[[0-9]+\])?: (.+)$"
    ))
    .unwrap()
});

fn auth(line: &str, context: &Context) -> Result<Option<Record>> {
    let Some(c) = AUTH.captures(line) else {
        return Ok(None);
    };
    let short = c.get(1).is_some();
    if short && context.year.is_none() {
        return Err(Error::other("RFC3164 requires --year and --offset."));
    }
    let parse = || {
        let (year, month, day, minutes) = if short {
            if c.get(9).is_some() || c.get(10).is_some() {
                return None;
            }
            let months = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            let month = months.iter().position(|m| *m == &c[1])? as u8 + 1;
            (
                context.year?,
                month,
                c[2].parse().ok()?,
                context.offset_minutes?,
            )
        } else {
            let minutes = match c.get(10)?.as_str() {
                "Z" => 0,
                other => offset(other)?,
            };
            (
                c[3].parse().ok()?,
                c[4].parse().ok()?,
                c[5].parse().ok()?,
                minutes,
            )
        };
        let date = Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()?;
        let local = date
            .with_hms_micro(
                c[6].parse().ok()?,
                c[7].parse().ok()?,
                c[8].parse().ok()?,
                fraction(c.get(9).map_or("", |m| m.as_str()))?,
            )
            .ok()?;
        let zone = UtcOffset::from_whole_seconds(i32::from(minutes) * 60).ok()?;
        let utc = local
            .assume_offset(zone)
            .checked_to_offset(UtcOffset::UTC)?;
        let mut row = message(utc, &c[12], &c[13])?;
        row.host = Some(c[11].to_owned());
        Some(row)
    };
    Ok(parse())
}

#[derive(Default)]
struct Labels(HashMap<String, usize>);

impl Labels {
    fn assign(&mut self, value: Option<String>, prefix: &str) -> Option<String> {
        let next = self.0.len() + 1;
        let number = self.0.entry(value?).or_insert(next);
        Some(format!("{prefix}{number:03}"))
    }

    fn scope(
        &mut self,
        value: Option<String>,
        explicit: &Option<String>,
        hash: &str,
        field: &str,
    ) -> Result<Option<String>> {
        let prefix = if field == "host" { "H" } else { "B" };
        let value = value.filter(|v| {
            identifier(v).is_some() && !(field == "boot" && v.bytes().all(|b| b == b'0'))
        });
        if let Some(expected) = explicit {
            if value
                .as_ref()
                .is_some_and(|v| commitment(hash, field, v) != *expected)
            {
                return Err(Error::other("Source conflicts with explicit scope."));
            }
            return Ok(Some(format!("{prefix}001")));
        }
        Ok(self.assign(value, prefix))
    }
}

pub(super) fn analyze(mut raw: &[u8], context: &Context, hash: String) -> Result<Report> {
    let mut report = Report {
        source_sha256: hash,
        ..Report::default()
    };
    let mut hosts = Labels::default();
    let mut boots = Labels::default();
    let mut sessions = Labels::default();
    let mut accounts = Labels::default();
    let mut ips = Labels::default();
    let mut seen = HashSet::new();
    while !raw.is_empty() {
        report.lines += 1;
        if report.lines > MAX_LINES {
            return Err(Error::other("More than 30000 physical lines."));
        }
        let id = format!("L{:06}", report.lines);
        let end = raw.iter().position(|b| matches!(b, b'\r' | b'\n'));
        let line = if let Some(i) = end {
            let (line, rest) = raw.split_at(i);
            raw = &rest[if rest.starts_with(b"\r\n") { 2 } else { 1 }..];
            line
        } else {
            std::mem::take(&mut raw)
        };
        let line = if line.len() <= MAX_LINE {
            line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line)
        } else {
            line
        };
        let record = match std::str::from_utf8(line) {
            Ok(line) if line.len() <= MAX_LINE => match context.format {
                Format::Journal => journal(line),
                Format::Auth => auth(line, context)?,
                Format::Audit => audit::parse(line),
            },
            _ => None,
        };
        let Some(row) = record.filter(|r| r.time.year() > 0) else {
            let reason = if line.len() > MAX_LINE {
                "line_too_long"
            } else if line.iter().all(u8::is_ascii_whitespace) {
                "blank"
            } else {
                "unknown_or_malformed"
            };
            report.issues.push(Issue { id, reason });
            continue;
        };
        let hash = &report.source_sha256;
        let host = hosts.scope(row.host, &context.host_sha256, hash, "host")?;
        let boot = boots.scope(row.boot, &context.boot_sha256, hash, "boot")?;
        let session = sessions.assign(row.session.filter(|s| session(s).is_some()), "S");
        let account = accounts.assign(row.account, "U");
        let ip = ips.assign(row.ip.map(|ip| ip.to_string()), "IP");
        let micros = (row.time.unix_timestamp_nanos() / 1000) as i64;
        if let (Some(h), Some(b), Some(event)) = (&host, &boot, row.audit) {
            if !seen.insert((h.clone(), b.clone(), micros, event)) {
                report.issues.push(Issue {
                    id,
                    reason: "duplicate_audit_record",
                });
                continue;
            }
        }
        let mut missing = Vec::new();
        if host.is_none() {
            missing.push("host");
        }
        if boot.is_none() {
            missing.push("boot");
        }
        if session.is_none() && matches!(row.kind, "ssh_accepted" | "session_opened") {
            missing.push("session");
        }
        if account.is_none() && row.kind != "reboot" {
            missing.push("account");
        }
        if ip.is_none() && matches!(row.kind, "ssh_failed" | "ssh_accepted") {
            missing.push("ip");
        }
        report.observations.push(Observation {
            id,
            utc: iso_utc(row.time),
            micros,
            kind: row.kind,
            host,
            boot,
            session,
            account,
            ip,
            missing,
        });
    }
    report.correlate();
    Ok(report)
}
