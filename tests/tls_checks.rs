mod common;

use certwatch::certinfo::{now_unix, overall, Level, Thresholds};
use certwatch::report;
use certwatch::targets::Target;
use certwatch::tls::{self, ChainVerdict};
use common::*;
use std::process::Command;
use std::time::Duration;

const T: Thresholds = Thresholds { warn_days: 30, crit_days: 7 };

fn target(port: u16, host: &str) -> Target {
    Target { host: host.into(), port, connect: Some("127.0.0.1".into()), thresholds: T }
}

#[test]
fn verdicts_against_local_tls_servers() {
    let ca1 = ca("certwatch Test CA");
    let roots = tls::root_store(false, &[ca1.cert.der().clone()]).0;
    let now = now_unix();
    let to = Duration::from_secs(5);

    let good = serve(&ca1, &leaf(&ca1, &["localhost"], -1, 200));
    let r = tls::check(&target(good, "localhost"), &roots, to, now);
    assert_eq!(r.level, Level::Ok, "{:?}", r.reasons);
    assert_eq!(r.chain_verdict, ChainVerdict::Valid);
    assert!(r.hostname_match);
    assert_eq!(r.tls_version.as_deref(), Some("TLS 1.3"));
    assert_eq!(r.leaf().unwrap().key_type, "EC P-256");
    assert_eq!(r.leaf().unwrap().sans, vec!["localhost".to_string()]);
    assert_eq!(r.chain.len(), 2);
    assert_eq!(r.days_left, Some(200));

    let soon = serve(&ca1, &leaf(&ca1, &["localhost"], -1, 12));
    let r_soon = tls::check(&target(soon, "localhost"), &roots, to, now);
    assert_eq!(r_soon.level, Level::Warn);
    assert!(r_soon.reasons[0].contains("expires in 12 day(s)"));

    let very_soon = serve(&ca1, &leaf(&ca1, &["localhost"], -1, 3));
    assert_eq!(tls::check(&target(very_soon, "localhost"), &roots, to, now).level, Level::Crit);

    let expired = serve(&ca1, &leaf(&ca1, &["localhost"], -60, -2));
    let r_exp = tls::check(&target(expired, "localhost"), &roots, to, now);
    assert_eq!(r_exp.level, Level::Crit);
    assert_eq!(r_exp.chain_verdict, ChainVerdict::Expired);
    assert!(r_exp.reasons[0].starts_with("expired"), "{:?}", r_exp.reasons);

    let wrong = serve(&ca1, &leaf(&ca1, &["other.example", "*.other.example"], -1, 200));
    let r_wrong = tls::check(&target(wrong, "localhost"), &roots, to, now);
    assert_eq!(r_wrong.level, Level::Crit);
    assert!(!r_wrong.hostname_match);
    assert_eq!(r_wrong.chain_verdict, ChainVerdict::ValidNameMismatch);
    let r_wild = tls::check(&target(wrong, "api.other.example"), &roots, to, now);
    assert_eq!(r_wild.level, Level::Ok, "{:?}", r_wild.reasons);

    // Same server, but trusting a different CA: untrusted issuer.
    let ca2 = ca("Some Other CA");
    let other_roots = tls::root_store(false, &[ca2.cert.der().clone()]).0;
    let r_untrusted = tls::check(&target(good, "localhost"), &other_roots, to, now);
    assert_eq!(r_untrusted.chain_verdict, ChainVerdict::UntrustedIssuer);
    assert_eq!(r_untrusted.level, Level::Crit);

    // Nothing listening.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let r_closed = tls::check(&target(closed, "localhost"), &roots, to, now);
    assert_eq!(r_closed.level, Level::Crit);
    assert!(r_closed.error.is_some());

    let all = vec![r.clone(), r_soon.clone(), r_exp.clone(), r_wrong, r_closed];
    assert_eq!(overall(all.iter().map(|x| x.level)), Level::Crit);
    assert_eq!(overall([r.level, r_soon.level]).exit_code(), 1);

    // Status page: soonest expiry first, colored rows.
    let html = report::html_status(&all, now);
    let p_closed = html.find(&format!("127.0.0.1:{closed}").replace("127.0.0.1", "localhost")).unwrap();
    let p_exp = html.find(&format!("localhost:{expired}@")).unwrap();
    let p_soon = html.find(&format!("localhost:{soon}@")).unwrap();
    let p_good = html.find(&format!("localhost:{good}@")).unwrap();
    assert!(p_closed < p_exp && p_exp < p_soon && p_soon < p_good);
    assert!(html.contains("<tr class=\"crit\">") && html.contains("<tr class=\"warn\">") && html.contains("<tr class=\"ok\">"));
    assert!(html.contains("Summary: 1 OK, 1 WARN, 3 CRIT"));
}

#[test]
fn binary_exit_codes_hosts_file_and_report() {
    let ca1 = ca("certwatch CLI CA");
    let dir = temp_dir("cli");
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca1.cert.pem()).unwrap();
    let good = serve(&ca1, &leaf(&ca1, &["localhost"], -1, 200));
    let soon = serve(&ca1, &leaf(&ca1, &["localhost"], -1, 20));
    let bin = env!("CARGO_BIN_EXE_certwatch");
    let run = |args: &[&str]| {
        let mut a = vec!["--no-system-roots", "--ca", ca_path.to_str().unwrap()];
        a.extend_from_slice(args);
        Command::new(bin).args(&a).output().unwrap()
    };
    let g = format!("localhost:{good}@127.0.0.1");
    let s = format!("localhost:{soon}@127.0.0.1");
    let out = run(&[&g]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stdout).contains("hostname: match"));
    assert_eq!(run(&[&g, &s]).status.code(), Some(1));
    assert_eq!(run(&["--crit", "25", &s]).status.code(), Some(2));

    let json = run(&["--json", &s]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v[0]["level"], "WARN");
    assert_eq!(v[0]["chain_verdict"], "valid");

    // YAML hosts file with a per-host threshold, then the HTML report.
    let hosts = dir.join("hosts.yaml");
    std::fs::write(
        &hosts,
        format!("warn_days: 10\nhosts:\n  - {g}\n  - name: localhost\n    port: {soon}\n    address: 127.0.0.1\n    crit_days: 25\n"),
    )
    .unwrap();
    let html = dir.join("status.html");
    let out = Command::new(bin)
        .args(["report", "-o", html.to_str().unwrap(), "-f", hosts.to_str().unwrap()])
        .args(["--no-system-roots", "--ca", ca_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let page = std::fs::read_to_string(&html).unwrap();
    assert!(page.contains("Certificate status") && page.contains("<tr class=\"crit\">"));

    assert_eq!(Command::new(bin).output().unwrap().status.code(), Some(3));
    assert_eq!(Command::new(bin).arg("--bogus").output().unwrap().status.code(), Some(3));
    let _ = std::fs::remove_dir_all(&dir);
}
