use super::*;
use std::io::Write;

struct Limited<'a, W> {
    out: &'a mut W,
    limit: u64,
}

impl<W: Write> Write for Limited<'_, W> {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        if data.len() as u64 > self.limit {
            return Err(Error::other("Report exceeds artifact limit."));
        }
        let n = self.out.write(data)?;
        self.limit -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> Result<()> {
        self.out.flush()
    }
}

pub(super) fn render(name: &str, report: &Report, out: &mut impl Write, limit: u64) -> Result<()> {
    let mut out = Limited { out, limit };
    match name {
        "report.json" => serde_json::to_writer(out, report)?,
        "report.csv" => csv(&mut out, report)?,
        "report.html" => html(&mut out, report)?,
        _ => return Err(usage()),
    }
    Ok(())
}

fn cell(out: &mut impl Write, value: &str) -> Result<()> {
    write!(out, "\"")?;
    if value.trim_start().starts_with(['=', '+', '-', '@']) || value.starts_with(['\t', '\r', '\n'])
    {
        write!(out, "'")?;
    }
    for (i, part) in value.split('"').enumerate() {
        if i > 0 {
            write!(out, "\"\"")?;
        }
        out.write_all(part.as_bytes())?;
    }
    write!(out, "\"")
}

fn csv(out: &mut impl Write, r: &Report) -> Result<()> {
    writeln!(
        out,
        "category,id,kind,utc,host,boot,session,account,ip,missing,evidence"
    )?;
    let mut row = |fields: [&str; 11]| -> Result<()> {
        for (i, value) in fields.into_iter().enumerate() {
            if i > 0 {
                write!(out, ",")?;
            }
            cell(out, value)?;
        }
        writeln!(out)
    };
    for e in &r.observations {
        row([
            "observed",
            &e.id,
            e.kind,
            &e.utc,
            e.host.as_deref().unwrap_or(""),
            e.boot.as_deref().unwrap_or(""),
            e.session.as_deref().unwrap_or(""),
            e.account.as_deref().unwrap_or(""),
            e.ip.as_deref().unwrap_or(""),
            &e.missing.join(" "),
            &e.id,
        ])?;
    }
    for c in &r.candidates {
        row([
            "candidate",
            &c.id,
            c.rule,
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            &c.evidence.join(" "),
        ])?;
    }
    for i in &r.issues {
        row(["issue", &i.id, i.reason, "", "", "", "", "", "", "", &i.id])?;
    }
    if r.omitted_candidates > 0 {
        row([
            "coverage",
            "",
            "omitted_candidates",
            "",
            "",
            "",
            "",
            "",
            "",
            &r.omitted_candidates.to_string(),
            "",
        ])?;
    }
    Ok(())
}

fn escape(s: &str) -> std::borrow::Cow<'_, str> {
    if s.contains(['&', '<', '>', '"', '\'']) {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
            .into()
    } else {
        s.into()
    }
}

const HEAD: &str = r#"<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DFIR Lab · Evidence review</title>
<style>
body{margin:3% auto;padding:0 1em;max-width:80em;color:#112b39;background:#f5f7f8;font:16px/1.5 system-ui}
h1,summary{letter-spacing:-.02em}summary{cursor:pointer;font-weight:700;font-size:1.25rem}
nav{display:flex;flex-wrap:wrap;gap:1em}nav a{border-left:5px solid #00756d;padding:.7em;background:white}
nav a:nth-child(2){border-color:#a35200}nav a:last-child{border-color:#994565}
a{color:#075887}details{margin:1.5em 0;overflow:auto}
table{font-size:.9rem;border-collapse:collapse;background:white;width:100%}
th,td{text-align:left;padding:.5em;border-bottom:1px solid #cdd9de}
tr:target{background:#ffea98}code{overflow-wrap:anywhere}
#scope:checked~table .complete{display:none}
</style>
<h1>DFIR Lab / Evidence review</h1>
<p>Claims require human review. Counts do not prove compromise, causation, command completion or safety.
L numbers refer to physical lines of the private evidence copy.</p>"#;

fn html(out: &mut impl Write, r: &Report) -> Result<()> {
    out.write_all(HEAD.as_bytes())?;
    writeln!(
        out,
        "<p>{} physical lines · SHA-256 <code>{}</code></p>\
         <nav><a href=\"#events\">Observed {}</a><a href=\"#review\">Candidates {}</a>\
         <a href=\"#issues\">Issues {}</a></nav>\
         <p>Missing scope or fields {} · Additional candidates omitted {}</p>",
        r.lines,
        escape(&r.source_sha256),
        r.observations.len(),
        r.candidates.len(),
        r.issues.len(),
        r.observations
            .iter()
            .filter(|e| !e.missing.is_empty())
            .count(),
        r.omitted_candidates
    )?;
    writeln!(
        out,
        "<details open id=\"review\"><summary>Review candidates</summary><ol>"
    )?;
    for c in &r.candidates {
        write!(out, "<li>{} · {}", escape(&c.id), escape(c.rule))?;
        for id in &c.evidence {
            let id = escape(id);
            write!(out, " <a href=\"#{id}\">{id}</a>")?;
        }
        writeln!(out, "</li>")?;
    }
    writeln!(
        out,
        "</ol></details><details open id=\"events\"><summary>Observations</summary>\
         <input type=\"checkbox\" id=\"scope\"><label for=\"scope\">Only rows with missing fields</label>\
         <table><thead><tr><th>Line</th><th>UTC</th><th>Claim</th><th>Host</th><th>Boot</th>\
         <th>Session</th><th>Account</th><th>IP</th><th>Missing</th></tr></thead><tbody>"
    )?;
    for e in &r.observations {
        let class = if e.missing.is_empty() {
            "complete"
        } else {
            "gap"
        };
        let id = escape(&e.id);
        write!(out, "<tr id=\"{id}\" class=\"{class}\"><th>{id}</th>")?;
        for value in [
            &e.utc[..],
            e.kind,
            e.host.as_deref().unwrap_or("—"),
            e.boot.as_deref().unwrap_or("—"),
            e.session.as_deref().unwrap_or("—"),
            e.account.as_deref().unwrap_or("—"),
            e.ip.as_deref().unwrap_or("—"),
            &e.missing.join(", "),
        ] {
            write!(out, "<td>{}</td>", escape(value))?;
        }
        writeln!(out, "</tr>")?;
    }
    writeln!(
        out,
        "</tbody></table></details><details open id=\"issues\"><summary>Coverage issues</summary><ul>"
    )?;
    for i in &r.issues {
        writeln!(out, "<li>{} · {}</li>", escape(&i.id), escape(i.reason))?;
    }
    writeln!(out, "</ul></details></html>")
}

#[test]
fn hostile_cells_and_limit() {
    assert_eq!(escape("<b>\"&'"), "&lt;b&gt;&quot;&amp;&#39;");
    for s in ["=1", " +2", "@cmd", "-3", "\ttext", "\ntext"] {
        let mut bytes = Vec::new();
        cell(&mut bytes, s).unwrap();
        assert!(bytes.starts_with(b"\"'"));
    }
    let mut bytes = Vec::new();
    cell(&mut bytes, "a\"b").unwrap();
    assert_eq!(bytes, b"\"a\"\"b\"");
    assert!(render("report.html", &Report::default(), &mut Vec::new(), 20).is_err());
}

#[test]
fn streamed_renderer_exact_limit() {
    for name in ["report.json", "report.csv", "report.html"] {
        let mut expected = Vec::new();
        render(name, &Report::default(), &mut expected, u64::MAX).unwrap();
        let mut actual = Vec::new();
        render(name, &Report::default(), &mut actual, expected.len() as u64).unwrap();
        assert_eq!(actual, expected);
        assert!(render(
            name,
            &Report::default(),
            &mut Vec::new(),
            expected.len() as u64 - 1
        )
        .is_err());
    }
}
