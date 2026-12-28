//! Parse complete tokens in one record. Never join fields across audit lines.
use super::*;

static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:node=([^ ]+) +)?type=([A-Z_]+) +msg=audit\(",
        r"([0-9]{1,12})(?:\.([0-9]{1,6}))?:([0-9]+)\): +(.+)$"
    ))
    .unwrap()
});

type Fields<'a> = HashMap<&'a str, &'a str>;

fn fields<'a>(mut text: &'a str, map: &mut Fields<'a>, outer: bool) -> Option<()> {
    while !text.is_empty() {
        let (key, rest) = text.split_once('=')?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || map.len() >= 64
        {
            return None;
        }
        let (value, tail) = match rest.as_bytes().first()? {
            b'"' | b'\'' => rest[1..].split_once(rest.as_bytes()[0] as char)?,
            _ => {
                let i = rest.find(' ').unwrap_or(rest.len());
                if rest[..i].contains(['"', '\'']) {
                    return None;
                }
                rest.split_at(i)
            }
        };
        if (!tail.is_empty() && !tail.starts_with(' '))
            || value.is_empty()
            || map.insert(key, value).is_some()
        {
            return None;
        }
        if key == "msg" {
            if !outer || !rest.starts_with('\'') || !tail.trim().is_empty() {
                return None;
            }
            fields(value, map, false)?;
        } else if matches!(key, "node" | "type" | "serial")
            || (!outer && matches!(key, "ses" | "pid" | "uid" | "auid"))
        {
            return None;
        }
        text = tail.trim_start_matches(' ');
    }
    Some(())
}

pub(super) fn parse(line: &str) -> Option<Record> {
    let c = HEADER.captures(line)?;
    let seconds: i64 = c[3].parse().ok()?;
    let frac = fraction(c.get(4).map_or("", |m| m.as_str()))?;
    let time = epoch(
        seconds
            .checked_mul(1_000_000)?
            .checked_add(i64::from(frac))?,
    )?;
    let serial = c[5].parse().ok()?;
    let mut map = Fields::new();
    fields(&c[6], &mut map, true)?;
    let get = |key: &str| map.get(key).copied();
    let success = match get("res")? {
        "success" => true,
        "failed" => false,
        _ => return None,
    };
    let ssh = matches!(
        get("exe"),
        Some("/usr/sbin/sshd" | "/usr/lib/openssh/sshd-session")
    );
    let op = get("op");
    let kind = match (&c[2], success) {
        ("USER_AUTH", false) if ssh && op == Some("PAM:authentication") => "ssh_failed",
        ("USER_AUTH", true) => "auth_success",
        ("USER_AUTH", false) => "auth_failed",
        ("USER_LOGIN", true) if ssh && op == Some("login") => "ssh_accepted",
        ("USER_LOGIN", true) => "login_success",
        ("USER_LOGIN", false) => "login_failed",
        ("USER_START", true) if ssh && op == Some("PAM:session_open") => "session_opened",
        ("USER_START", true) => "user_start",
        ("USER_END", true) if ssh && op == Some("PAM:session_close") => "session_closed",
        ("USER_END", true) => "user_end",
        ("ADD_USER", true) => "account_added",
        ("DEL_USER", true) => "account_deleted",
        ("USER_MGMT", true) => "account_management",
        ("SYSTEM_BOOT", true) => "reboot",
        _ => return None,
    };
    let mut row = Record::new(time, kind);
    row.host = c.get(1).map(|m| m.as_str().to_owned());
    if let Some(s) = get("ses") {
        let n = s.parse::<u32>().ok()?;
        if n != u32::MAX && s == n.to_string() {
            row.session = Some(s.to_owned());
        }
    }
    if let Some(account) = get("acct").filter(|v| !matches!(*v, "?" | "(null)" | "unknown")) {
        row.account = Some(identifier(account)?.to_owned());
    }
    if let Some(ip) = get("addr").filter(|v| !matches!(*v, "?" | "(null)" | "unknown")) {
        row.ip = Some(ip.parse().ok()?);
    }
    row.audit = Some((serial, c[2].to_owned()));
    Some(row)
}
