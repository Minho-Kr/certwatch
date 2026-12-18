//! Offline demo: generates a test CA and a few certificates, writes them to a
//! folder, and serves them over TLS on 127.0.0.1 for a while.
//!
//!   cargo run --example demo_server -- /tmp/certwatch-demo 120

#[path = "../tests/common/mod.rs"]
mod common;

use std::fs;

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(args.next().unwrap_or_else(|| "certwatch-demo".into()));
    let secs: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(120);
    fs::create_dir_all(&dir).unwrap();
    let ca = common::ca("Demo Internal CA");
    fs::write(dir.join("ca.pem"), ca.cert.pem()).unwrap();
    let mut hosts = String::new();
    for (name, sans, from, to) in [
        ("web", vec!["localhost", "web.demo.local"], -30, 200),
        ("bms", vec!["localhost", "bms.demo.local"], -300, 21),
        ("hmi", vec!["localhost", "hmi.demo.local"], -400, -3),
        ("cctv", vec!["nvr.demo.local"], -10, 365),
    ] {
        let l = common::leaf(&ca, &sans, from, to);
        fs::write(dir.join(format!("{name}.crt")), l.0.pem()).unwrap();
        fs::write(dir.join(format!("{name}.key")), l.1.serialize_pem()).unwrap();
        let port = common::serve(&ca, &l);
        hosts.push_str(&format!("localhost:{port} address=127.0.0.1   # {name}\n"));
    }
    fs::write(dir.join("hosts.txt"), &hosts).unwrap();
    print!("{hosts}");
    println!("CA: {}  (serving for {secs}s)", dir.join("ca.pem").display());
    std::thread::sleep(std::time::Duration::from_secs(secs));
}
