//! Target specs and hosts files (plain list, TOML or YAML).

use crate::certinfo::Thresholds;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    /// Name used for SNI and hostname matching.
    pub host: String,
    pub port: u16,
    /// Optional address to connect to instead of resolving `host`
    /// (check one backend behind a load balancer, or a device by IP).
    pub connect: Option<String>,
    pub thresholds: Thresholds,
}

impl Target {
    pub fn label(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        match &self.connect {
            Some(c) => format!("{h}:{}@{c}", self.port),
            None => format!("{h}:{}", self.port),
        }
    }
}

/// Parse `host`, `host:port`, `[v6]:port`, `https://host/path`, each with an
/// optional `@address` suffix.
pub fn parse_target(spec: &str, t: Thresholds) -> Result<Target, String> {
    let mut s = spec.trim();
    for scheme in ["https://", "tls://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest;
        }
    }
    let (hostport, connect) = match s.rsplit_once('@') {
        Some((a, b)) if !b.is_empty() => (a, Some(b.to_string())),
        _ => (s, None),
    };
    let hostport = hostport.split('/').next().unwrap_or("");
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or_else(|| format!("bad IPv6 target {spec:?}"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| format!("bad port in {spec:?}"))?,
            None => 443,
        };
        (h.to_string(), port)
    } else if hostport.matches(':').count() == 1 {
        let (h, p) = hostport.split_once(':').unwrap_or((hostport, "443"));
        (h.to_string(), p.parse().map_err(|_| format!("bad port in {spec:?}"))?)
    } else {
        (hostport.to_string(), 443)
    };
    if host.is_empty() {
        return Err(format!("empty host in {spec:?}"));
    }
    Ok(Target { host, port, connect, thresholds: t })
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Entry {
    Plain(String),
    Full {
        name: String,
        port: Option<u16>,
        address: Option<String>,
        warn_days: Option<i64>,
        crit_days: Option<i64>,
    },
}

#[derive(Debug, Deserialize)]
struct HostsDoc {
    warn_days: Option<i64>,
    crit_days: Option<i64>,
    #[serde(alias = "host", default)]
    hosts: Vec<Entry>,
}

fn from_doc(doc: HostsDoc, defaults: Thresholds) -> Result<Vec<Target>, String> {
    let base = Thresholds {
        warn_days: doc.warn_days.unwrap_or(defaults.warn_days),
        crit_days: doc.crit_days.unwrap_or(defaults.crit_days),
    };
    doc.hosts
        .into_iter()
        .map(|e| match e {
            Entry::Plain(s) => parse_target(&s, base),
            Entry::Full { name, port, address, warn_days, crit_days } => {
                let mut t = parse_target(&name, base)?;
                if let Some(p) = port {
                    t.port = p;
                }
                if address.is_some() {
                    t.connect = address;
                }
                t.thresholds = Thresholds {
                    warn_days: warn_days.unwrap_or(base.warn_days),
                    crit_days: crit_days.unwrap_or(base.crit_days),
                };
                Ok(t)
            }
        })
        .collect()
}

/// Plain list: one target per line, optional `warn=N crit=N address=IP`.
fn parse_plain(text: &str, defaults: Thresholds) -> Result<Vec<Target>, String> {
    let mut out = Vec::new();
    for (no, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let spec = parts.next().unwrap_or_default();
        let mut t = parse_target(spec, defaults).map_err(|e| format!("line {}: {e}", no + 1))?;
        for kv in parts {
            let (k, v) = kv.split_once('=').ok_or_else(|| format!("line {}: expected key=value, got {kv:?}", no + 1))?;
            let num = || v.parse::<i64>().map_err(|_| format!("line {}: {k} needs a number", no + 1));
            match k {
                "warn" | "warn_days" => t.thresholds.warn_days = num()?,
                "crit" | "crit_days" => t.thresholds.crit_days = num()?,
                "address" | "connect" => t.connect = Some(v.to_string()),
                _ => return Err(format!("line {}: unknown option {k:?}", no + 1)),
            }
        }
        out.push(t);
    }
    Ok(out)
}

/// Parse a hosts file; the format is chosen by extension (.toml, .yaml/.yml)
/// and otherwise treated as a plain list.
pub fn parse_hosts_file(name: &str, text: &str, defaults: Thresholds) -> Result<Vec<Target>, String> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".toml") {
        let doc: HostsDoc = toml::from_str(text).map_err(|e| format!("{name}: {e}"))?;
        from_doc(doc, defaults)
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        let doc: HostsDoc = serde_yaml::from_str(text).map_err(|e| format!("{name}: {e}"))?;
        from_doc(doc, defaults)
    } else {
        parse_plain(text, defaults).map_err(|e| format!("{name}: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const D: Thresholds = Thresholds { warn_days: 30, crit_days: 7 };

    #[test]
    fn target_specs() {
        let t = parse_target("https://Example.com/login", D).unwrap();
        assert_eq!((t.host.as_str(), t.port, t.connect.clone()), ("Example.com", 443, None));
        let t = parse_target("mail.example.com:993@10.0.0.9", D).unwrap();
        assert_eq!((t.port, t.connect.as_deref()), (993, Some("10.0.0.9")));
        assert_eq!(t.label(), "mail.example.com:993@10.0.0.9");
        let t = parse_target("[2001:db8::1]:8443", D).unwrap();
        assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 8443));
        assert_eq!(t.label(), "[2001:db8::1]:8443");
        assert!(parse_target("host:notaport", D).is_err());
        assert!(parse_target("", D).is_err());
    }

    #[test]
    fn plain_toml_yaml() {
        let plain = "# comment\nexample.com\nbms.local:8443 warn=60 crit=14 address=192.168.10.5\n";
        let v = parse_hosts_file("hosts.txt", plain, D).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].thresholds, Thresholds { warn_days: 60, crit_days: 14 });
        assert_eq!(v[1].connect.as_deref(), Some("192.168.10.5"));
        assert!(parse_hosts_file("h.txt", "a.com bogus", D).is_err());

        let toml = "warn_days = 45\n[[hosts]]\nname = \"a.example\"\n[[hosts]]\nname = \"b.example\"\nport = 8443\ncrit_days = 10\n";
        let v = parse_hosts_file("hosts.toml", toml, D).unwrap();
        assert_eq!(v[0].thresholds, Thresholds { warn_days: 45, crit_days: 7 });
        assert_eq!((v[1].port, v[1].thresholds.crit_days), (8443, 10));

        let yaml = "crit_days: 3\nhosts:\n  - example.org:8443\n  - name: gw.site\n    address: 10.1.1.1\n    warn_days: 90\n";
        let v = parse_hosts_file("hosts.yml", yaml, D).unwrap();
        assert_eq!((v[0].port, v[0].thresholds.crit_days), (8443, 3));
        assert_eq!(v[1].thresholds, Thresholds { warn_days: 90, crit_days: 3 });
        assert_eq!(v[1].connect.as_deref(), Some("10.1.1.1"));
    }
}
