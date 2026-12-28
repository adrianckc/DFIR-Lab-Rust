//! Bounded offline analysis of one synthetic export per case.
mod ai;
mod bundle;
mod parse;
mod report;

use crate::journal::{digest, iso_utc, read_file, MAX_INPUT};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, Error, Result};
use std::path::Path;
use std::time::Instant;
use time::OffsetDateTime;

const MAX_LINES: usize = 30_000;
const MAX_CANDIDATES: usize = 512;
const SCHEMA: &str = "dfir-lab/0.3.0";

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Format {
    Journal,
    Auth,
    Audit,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Context {
    format: Format,
    year: Option<i32>,
    offset_minutes: Option<i16>,
    host_sha256: Option<String>,
    boot_sha256: Option<String>,
}

fn commitment(source: &str, field: &str, value: &str) -> String {
    digest(format!("{source}:{field}:{value}").as_bytes())
}

impl Context {
    fn validate(&self) -> Result<()> {
        match (self.year, self.offset_minutes) {
            (None, None) => (),
            (Some(1..=9999), Some(-1439..=1439)) if self.format == Format::Auth => (),
            _ => return Err(Error::other("Use --year and --offset together for auth.")),
        }
        for hash in [&self.host_sha256, &self.boot_sha256].into_iter().flatten() {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::other("Invalid context digest."));
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Observation {
    id: String,
    utc: String,
    #[serde(skip)]
    micros: i64,
    kind: &'static str,
    host: Option<String>,
    boot: Option<String>,
    session: Option<String>,
    account: Option<String>,
    ip: Option<String>,
    missing: Vec<&'static str>,
}

#[derive(Serialize)]
struct Issue {
    id: String,
    reason: &'static str,
}

#[derive(Serialize)]
struct Candidate {
    id: String,
    rule: &'static str,
    evidence: Vec<String>,
}

#[derive(Serialize, Default)]
struct Report {
    source_sha256: String,
    lines: usize,
    observations: Vec<Observation>,
    issues: Vec<Issue>,
    candidates: Vec<Candidate>,
    omitted_candidates: usize,
}

impl Report {
    fn correlate(&mut self) {
        self.observations
            .sort_unstable_by(|a, b| (a.micros, &a.id).cmp(&(b.micros, &b.id)));
        let mut failures = HashMap::new();
        let mut accepted = HashMap::new();
        let mut opened = HashMap::<(&str, &String, &String, usize), &Observation>::new();
        let mut generation = HashMap::new();
        let mut add = |rule, prior: &mut dyn Iterator<Item = &Observation>, row: &Observation| {
            if self.candidates.len() == MAX_CANDIDATES {
                self.omitted_candidates += 1;
            } else {
                self.candidates.push(Candidate {
                    id: format!("C{:04}", self.candidates.len() + 1),
                    rule,
                    evidence: prior
                        .map(|e| e.id.clone())
                        .chain(std::iter::once(row.id.clone()))
                        .collect(),
                });
            }
        };
        for row in &self.observations {
            let Some(host) = row.host.as_deref() else {
                continue;
            };
            let epoch = generation.entry(host).or_insert(0usize);
            if row.kind == "reboot" {
                *epoch += 1;
                continue;
            }
            let Some(user) = row.account.as_deref() else {
                continue;
            };
            if let Some(ip) = row.ip.as_deref() {
                let queue = failures
                    .entry((host, user, ip, row.boot.as_deref(), *epoch))
                    .or_insert_with(VecDeque::<&Observation>::new);
                while queue
                    .front()
                    .is_some_and(|f| row.micros - f.micros > 300_000_000)
                {
                    queue.pop_front();
                }
                if row.kind == "ssh_failed" {
                    queue.push_back(row);
                    if queue.len() > 10 {
                        queue.pop_front();
                    }
                } else if row.kind == "ssh_accepted" && queue.len() >= 3 {
                    add("ssh_failures_then_accept", &mut queue.iter().copied(), row);
                }
            }
            let (Some(boot), Some(session)) = (&row.boot, &row.session) else {
                continue;
            };
            let key = (host, boot, session, user, *epoch);
            let scope = (host, boot, session, *epoch);
            match row.kind {
                "ssh_accepted" => {
                    accepted.insert(key, row);
                }
                "session_closed" => {
                    accepted.remove(&key);
                    opened.remove(&scope);
                }
                "session_opened" => {
                    opened.insert(scope, row);
                    if let Some(login) = accepted.remove(&key) {
                        if login.micros < row.micros
                            && row.micros - login.micros <= 300_000_000
                            && (row.ip.is_none() || login.ip == row.ip)
                        {
                            add("accepted_and_opened", &mut std::iter::once(login), row);
                        }
                    }
                }
                "sudo_command_logged" => {
                    if let Some(anchor) = opened.get(&scope).copied() {
                        if anchor.account.as_deref() == Some(user)
                            && anchor.micros < row.micros
                            && row.micros - anchor.micros <= 300_000_000
                        {
                            add("same_session_sudo_claim", &mut std::iter::once(anchor), row);
                        }
                    }
                }
                "account_added" | "account_deleted" | "account_management" => {
                    if let Some(anchor) = opened.get(&scope).copied() {
                        // Account field denotes the reported target, NOT an authenticated actor.
                        if anchor.micros < row.micros && row.micros - anchor.micros <= 300_000_000 {
                            add(
                                "same_session_account_change_claim",
                                &mut std::iter::once(anchor),
                                row,
                            );
                        }
                    }
                }
                _ => (),
            }
        }
    }
}

fn string(arg: &OsString) -> Result<&str> {
    arg.to_str()
        .ok_or_else(|| Error::other("UTF-8 option required."))
}

fn analyze(case: &Path, format: &OsString, input: &Path, mut args: &[OsString]) -> Result<()> {
    let start = Instant::now();
    let mut context = Context {
        format: match string(format)? {
            "journal" => Format::Journal,
            "auth" => Format::Auth,
            "audit" => Format::Audit,
            _ => return Err(Error::other("Expected journal, auth or audit.")),
        },
        year: None,
        offset_minutes: None,
        host_sha256: None,
        boot_sha256: None,
    };
    let mut receipt = None;
    let mut timings = false;
    let raw = read_file(input, MAX_INPUT)?;
    let hash = digest(&raw);
    while let Some((flag, rest)) = args.split_first() {
        if flag == "--timings" && !timings {
            timings = true;
            args = rest;
            continue;
        }
        let (value, rest) = rest.split_first().ok_or_else(usage)?;
        args = rest;
        match string(flag)? {
            "--receipt" if receipt.is_none() => receipt = Some(Path::new(value)),
            "--year" if context.year.is_none() => {
                let year = string(value)?;
                if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(usage());
                }
                context.year = Some(year.parse().map_err(|_| usage())?);
            }
            "--offset" if context.offset_minutes.is_none() => {
                context.offset_minutes = Some(parse::offset(string(value)?).ok_or_else(usage)?);
            }
            "--host" if context.host_sha256.is_none() => {
                let host = parse::identifier(string(value)?).ok_or_else(usage)?;
                context.host_sha256 = Some(commitment(&hash, "host", host));
            }
            "--boot" if context.boot_sha256.is_none() => {
                let boot = parse::identifier(string(value)?)
                    .filter(|v| !v.bytes().all(|b| b == b'0'))
                    .ok_or_else(usage)?;
                context.boot_sha256 = Some(commitment(&hash, "boot", boot));
            }
            _ => return Err(usage()),
        }
    }
    context.validate()?;
    let loaded = Instant::now();
    let report = parse::analyze(&raw, &context, hash)?;
    let parsed = Instant::now();
    bundle::seal(case, &raw, context, &report, receipt)?;
    if timings {
        let us = |a: Instant, b: Instant| b.duration_since(a).as_micros();
        eprintln!(
            "load_us={} parse_us={} write_us={}",
            us(start, loaded),
            us(loaded, parsed),
            parsed.elapsed().as_micros()
        );
    }
    println!(
        "Observed {} | candidates {} (+{} omitted) | issues {} | open report.html",
        report.observations.len(),
        report.candidates.len(),
        report.omitted_candidates,
        report.issues.len()
    );
    Ok(())
}

fn usage() -> Error {
    io::Error::other("Invalid or repeated argument. See dfir-lab --help.")
}

fn receipt(args: &[OsString]) -> Result<Option<&Path>> {
    match args {
        [] => Ok(None),
        [flag, file] if flag == "--receipt" => Ok(Some(Path::new(file))),
        _ => Err(usage()),
    }
}

pub fn run(command: &str, args: &[OsString]) -> Result<bool> {
    match (command, args) {
        ("analyze", [case, format, input, rest @ ..]) => {
            analyze(Path::new(case), format, Path::new(input), rest)?;
        }
        ("verify-v3", [case, rest @ ..]) => {
            let (_, hash) = bundle::verify(Path::new(case), receipt(rest)?)?;
            println!("Verified v0.3 case. Manifest SHA-256 {hash}");
        }
        ("review-case", [case, output, flag, model, rest @ ..]) if flag == "--model" => {
            return ai::review(
                Path::new(case),
                Path::new(output),
                string(model)?,
                receipt(rest)?,
                crate::reviewer::ollama::request,
            );
        }
        _ => return Err(usage()),
    }
    Ok(true)
}
