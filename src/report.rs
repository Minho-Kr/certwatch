//! Text output and the static HTML status page.

use crate::certinfo::{fmt_date, Level};
use crate::filescan::ScanResult;
use crate::tls::CheckResult;

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Sort soonest expiry first; failed connections (no expiry) go to the top.
pub fn sort_by_expiry(results: &mut [CheckResult]) {
    results.sort_by_key(|r| (r.days_left.unwrap_or(i64::MIN), r.target.clone()));
}

pub fn text_check(r: &CheckResult, show_chain: bool) -> String {
    let mut s = format!("{:<5} {}", r.level.label(), r.target);
    if let Some(p) = &r.peer {
        s.push_str(&format!("  ({p})"));
    }
    s.push('\n');
    if let Some(leaf) = r.leaf() {
        let days = r.days_left.unwrap_or(leaf.days_left);
        s.push_str(&format!("      subject:  {}\n", leaf.subject));
        s.push_str(&format!("      SANs:     {}\n", if leaf.sans.is_empty() { "(none)".into() } else { leaf.sans.join(", ") }));
        s.push_str(&format!("      issuer:   {}\n", leaf.issuer));
        s.push_str(&format!("      expires:  {} ({days} days left)\n", fmt_date(leaf.not_after)));
        s.push_str(&format!(
            "      chain:    {}   hostname: {}\n",
            r.chain_verdict.describe(),
            if r.hostname_match { "match" } else { "MISMATCH" }
        ));
        s.push_str(&format!(
            "      TLS:      {} {}   key: {} {} bits\n",
            r.tls_version.as_deref().unwrap_or("?"),
            r.cipher.as_deref().unwrap_or(""),
            leaf.key_type,
            leaf.key_bits
        ));
        if show_chain {
            for (i, c) in r.chain.iter().enumerate() {
                s.push_str(&format!("      [{i}] {} — expires {} ({} days)\n", c.subject, fmt_date(c.not_after), c.days_left));
            }
        }
    }
    for reason in &r.reasons {
        s.push_str(&format!("      ! {reason}\n"));
    }
    s
}

pub fn summary_line(levels: &[Level]) -> String {
    let n = |l| levels.iter().filter(|x| **x == l).count();
    format!("Summary: {} OK, {} WARN, {} CRIT", n(Level::Ok), n(Level::Warn), n(Level::Crit))
}

pub fn text_scan(r: &ScanResult) -> String {
    let mut s = String::new();
    for c in &r.certificates {
        s.push_str(&format!(
            "{:<5} {}#{}  {}\n      expires {} ({} days left), {} {} bits{}\n",
            c.level.label(),
            c.path,
            c.index,
            c.info.subject,
            fmt_date(c.info.not_after),
            c.info.days_left,
            c.info.key_type,
            c.info.key_bits,
            c.matching_key.as_ref().map_or(String::new(), |k| format!(", key: {k} ✓"))
        ));
        for reason in &c.reasons {
            s.push_str(&format!("      ! {reason}\n"));
        }
    }
    for k in &r.keys {
        match &k.matching_cert {
            Some(c) => s.push_str(&format!("KEY   {}  {} — matches {c}\n", k.path, k.key_type)),
            None => s.push_str(&format!("KEY   {}  {} — no matching certificate in scan\n", k.path, k.key_type)),
        }
    }
    for (p, e) in &r.errors {
        s.push_str(&format!("SKIP  {p}: {e}\n"));
    }
    s
}

/// Static status page, soonest expiry first, colored by level.
pub fn html_status(results: &[CheckResult], generated: i64) -> String {
    let mut sorted = results.to_vec();
    sort_by_expiry(&mut sorted);
    let levels: Vec<Level> = sorted.iter().map(|r| r.level).collect();
    let mut rows = String::new();
    for r in &sorted {
        let cls = r.level.label().to_ascii_lowercase();
        let (expires, issuer, subject) = match r.leaf() {
            Some(l) => (fmt_date(l.not_after), l.issuer.clone(), l.sans.first().cloned().unwrap_or(l.subject.clone())),
            None => ("—".into(), "—".into(), "—".into()),
        };
        let days = r.days_left.map_or("—".to_string(), |d| d.to_string());
        let detail = if r.reasons.is_empty() { "OK".to_string() } else { r.reasons.join("; ") };
        rows.push_str(&format!(
            "<tr class=\"{cls}\"><td><span class=\"badge\">{}</span></td><td>{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            r.level.label(),
            escape(&r.target),
            days,
            expires,
            escape(&subject),
            escape(&issuer),
            escape(&detail)
        ));
    }
    let worst = crate::certinfo::overall(levels.iter().copied());
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Certificate status</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}
h1 .worst{{font-size:.6em;padding:.2em .6em;border-radius:4px;vertical-align:middle}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{padding:7px 9px;border-bottom:1px solid #ddd;text-align:left;vertical-align:top}}
td.num{{text-align:right;font-variant-numeric:tabular-nums}}
.badge{{display:inline-block;min-width:3.2em;text-align:center;border-radius:4px;padding:2px 6px;color:#fff;font-weight:600}}
tr.ok .badge,.worst.ok{{background:#2e9d5b;color:#fff}}tr.warn .badge,.worst.warn{{background:#e0a100;color:#fff}}tr.crit .badge,.worst.crit{{background:#d9534f;color:#fff}}
tr.crit td{{background:#fdf0f0}}tr.warn td{{background:#fff8e6}}small{{color:#666}}
</style></head><body>
<h1>Certificate status <span class="worst {wcls}">{wlabel}</span></h1>
<p>{summary}</p>
<table><thead><tr><th>Status</th><th>Target</th><th>Days left</th><th>Expires (UTC)</th><th>Name</th><th>Issuer</th><th>Details</th></tr></thead>
<tbody>
{rows}</tbody></table>
<p><small>Generated {gen} UTC by certwatch {ver}. Sorted by soonest expiry.</small></p>
</body></html>
"#,
        wcls = worst.label().to_ascii_lowercase(),
        wlabel = worst.label(),
        summary = summary_line(&levels),
        gen = format!("{} {:02}:{:02}", fmt_date(generated), generated.rem_euclid(86_400) / 3600, generated.rem_euclid(3600) / 60),
        ver = env!("CARGO_PKG_VERSION"),
    )
}
