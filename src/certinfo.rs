//! Certificate parsing (x509-parser), hostname matching and expiry levels.

use serde::Serialize;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub sans: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub days_left: i64,
    pub key_type: String,
    pub key_bits: usize,
    pub signature: String,
    pub self_signed: bool,
    pub is_ca: bool,
    /// Raw subject public key bits, used for key matching.
    #[serde(skip)]
    pub public_key: Vec<u8>,
}

pub fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Whole days from `now` until `not_after` (negative once expired).
pub fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(86_400)
}

fn sig_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.11" => "sha256WithRSA",
        "1.2.840.113549.1.1.12" => "sha384WithRSA",
        "1.2.840.113549.1.1.13" => "sha512WithRSA",
        "1.2.840.113549.1.1.5" => "sha1WithRSA (weak)",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        other => return other.to_string(),
    }
    .to_string()
}

pub fn parse_der(der: &[u8], now: i64) -> Result<CertInfo, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| format!("not an X.509 certificate: {e}"))?;
    Ok(from_cert(&cert, now))
}

pub fn from_cert(cert: &X509Certificate<'_>, now: i64) -> CertInfo {
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for n in &ext.value.general_names {
            match n {
                GeneralName::DNSName(d) => sans.push(d.to_string()),
                GeneralName::IPAddress(b) => {
                    let ip = match b.len() {
                        4 => Some(IpAddr::from(<[u8; 4]>::try_from(*b).unwrap_or_default())),
                        16 => Some(IpAddr::from(<[u8; 16]>::try_from(*b).unwrap_or_default())),
                        _ => None,
                    };
                    if let Some(ip) = ip {
                        sans.push(format!("IP:{ip}"));
                    }
                }
                _ => {}
            }
        }
    }
    let spki = cert.public_key();
    let (key_type, key_bits) = match spki.parsed() {
        Ok(PublicKey::RSA(r)) => ("RSA".to_string(), r.key_size()),
        Ok(PublicKey::EC(e)) => {
            let bits = e.key_size();
            let curve = match bits {
                256 => "EC P-256",
                384 => "EC P-384",
                521 | 528 => "EC P-521",
                _ => "EC",
            };
            (curve.to_string(), bits)
        }
        _ => match spki.algorithm.algorithm.to_id_string().as_str() {
            "1.3.101.112" => ("Ed25519".to_string(), 256),
            "1.3.101.113" => ("Ed448".to_string(), 456),
            o => (o.to_string(), spki.subject_public_key.data.len() * 8),
        },
    };
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let is_ca = cert.basic_constraints().ok().flatten().map(|b| b.value.ca).unwrap_or(false);
    CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: cert.raw_serial_as_string(),
        sans,
        not_before,
        not_after,
        days_left: days_left(not_after, now),
        key_type,
        key_bits,
        signature: sig_name(&cert.signature_algorithm.algorithm.to_id_string()),
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        is_ca,
        public_key: spki.subject_public_key.data.to_vec(),
    }
}

/// RFC 6125-style match: wildcard only as the whole leftmost label, and it
/// matches exactly one label.
pub fn name_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = p.strip_prefix("*.") {
        match h.split_once('.') {
            Some((first, tail)) => !first.is_empty() && tail == rest && rest.contains('.'),
            None => false,
        }
    } else {
        p == h
    }
}

/// Does the certificate cover `host` (a DNS name or an IP address)?
/// Falls back to the subject CN only when the certificate has no SANs.
pub fn hostname_ok(info: &CertInfo, host: &str) -> bool {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return info.sans.iter().any(|s| s.strip_prefix("IP:").and_then(|v| v.parse::<IpAddr>().ok()) == Some(ip));
    }
    if info.sans.is_empty() {
        return info
            .subject
            .split(", ")
            .filter_map(|p| p.strip_prefix("CN="))
            .any(|cn| name_matches(cn, host));
    }
    info.sans.iter().filter(|s| !s.starts_with("IP:")).any(|s| name_matches(s, host))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Level {
    Ok,
    Warn,
    Crit,
}

impl Level {
    pub fn exit_code(self) -> u8 {
        match self {
            Level::Ok => 0,
            Level::Warn => 1,
            Level::Crit => 2,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Level::Ok => "OK",
            Level::Warn => "WARN",
            Level::Crit => "CRIT",
        }
    }
}

/// Worst level across results; 0/1/2 like a Nagios plugin.
pub fn overall(levels: impl IntoIterator<Item = Level>) -> Level {
    levels.into_iter().max().unwrap_or(Level::Ok)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Thresholds {
    pub warn_days: i64,
    pub crit_days: i64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds { warn_days: 30, crit_days: 7 }
    }
}

/// Expiry and key-strength checks shared by server checks and file scans.
pub fn expiry_level(info: &CertInfo, now: i64, t: Thresholds, reasons: &mut Vec<String>) -> Level {
    let d = info.days_left;
    let mut level = if info.not_after < now {
        reasons.push(format!("expired {} day(s) ago on {}", -d, fmt_date(info.not_after)));
        Level::Crit
    } else if info.not_before > now {
        reasons.push(format!("not valid until {}", fmt_date(info.not_before)));
        Level::Crit
    } else if d <= t.crit_days {
        reasons.push(format!("expires in {d} day(s) (critical ≤ {})", t.crit_days));
        Level::Crit
    } else if d <= t.warn_days {
        reasons.push(format!("expires in {d} day(s) (warning ≤ {})", t.warn_days));
        Level::Warn
    } else {
        Level::Ok
    };
    if info.key_type == "RSA" && info.key_bits < 2048 {
        reasons.push(format!("weak key: RSA {} bits", info.key_bits));
        level = level.max(Level::Warn);
    }
    if info.signature.contains("weak") {
        reasons.push(format!("weak signature: {}", info.signature));
        level = level.max(Level::Warn);
    }
    level
}

/// Format a unix timestamp as YYYY-MM-DD (UTC).
pub fn fmt_date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(sans: &[&str], subject: &str) -> CertInfo {
        CertInfo {
            subject: subject.into(),
            issuer: String::new(),
            serial: String::new(),
            sans: sans.iter().map(|s| s.to_string()).collect(),
            not_before: 0,
            not_after: 100 * 86_400,
            days_left: 0,
            key_type: "RSA".into(),
            key_bits: 2048,
            signature: "sha256WithRSA".into(),
            self_signed: false,
            is_ca: false,
            public_key: vec![],
        }
    }

    #[test]
    fn wildcard_rules() {
        assert!(name_matches("*.example.com", "www.Example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(!name_matches("*.example.com", "a.b.example.com"));
        assert!(!name_matches("*.com", "example.com"));
        assert!(name_matches("example.com.", "EXAMPLE.com"));
    }

    #[test]
    fn hostname_with_ip_and_cn_fallback() {
        let i = info(&["example.com", "IP:10.0.0.5"], "CN=foo");
        assert!(hostname_ok(&i, "example.com"));
        assert!(hostname_ok(&i, "10.0.0.5"));
        assert!(!hostname_ok(&i, "10.0.0.6"));
        assert!(!hostname_ok(&i, "foo"));
        let legacy = info(&[], "O=Acme, CN=gw.local");
        assert!(hostname_ok(&legacy, "gw.local"));
    }

    #[test]
    fn expiry_levels() {
        let now = 1_000 * 86_400;
        let t = Thresholds { warn_days: 30, crit_days: 7 };
        let mut i = info(&[], "CN=x");
        let mut r = vec![];
        for (days, want) in [(90, Level::Ok), (30, Level::Warn), (7, Level::Crit), (-2, Level::Crit)] {
            i.not_after = now + days * 86_400 + 3600;
            i.days_left = days_left(i.not_after, now);
            assert_eq!(expiry_level(&i, now, t, &mut r), want, "days {days}");
        }
        assert!(r.last().unwrap().starts_with("expired 2 day(s) ago"));
        i.not_after = now + 90 * 86_400;
        i.days_left = 90;
        i.key_bits = 1024;
        assert_eq!(expiry_level(&i, now, t, &mut r), Level::Warn);
        assert_eq!(overall([Level::Ok, Level::Crit, Level::Warn]).exit_code(), 2);
        assert_eq!(overall([]).exit_code(), 0);
    }

    #[test]
    fn dates() {
        assert_eq!(fmt_date(0), "1970-01-01");
        assert_eq!(fmt_date(951_782_400), "2000-02-29");
        assert_eq!(fmt_date(1_797_552_000), "2026-12-18");
        assert_eq!(days_left(86_400 * 2 - 1, 0), 1);
        assert_eq!(days_left(-1, 0), -1);
    }
}
