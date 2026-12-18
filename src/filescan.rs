//! Scan local PEM/DER certificates and private keys: expiry and key match.

use crate::certinfo::{self, CertInfo, Level, Thresholds};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use serde::Serialize;
use std::path::{Path, PathBuf};
use x509_parser::pem::Pem;
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

const EXTS: &[&str] = &["pem", "crt", "cer", "der", "key", "cert"];

#[derive(Debug, Clone, Serialize)]
pub struct FileCert {
    pub path: String,
    /// Position of the certificate inside the file (0 = first/leaf).
    pub index: usize,
    pub info: CertInfo,
    pub level: Level,
    pub reasons: Vec<String>,
    /// Private key file found in the scan that matches this certificate.
    pub matching_key: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileKey {
    pub path: String,
    pub key_type: String,
    /// Certificate (path#index) whose public key matches.
    pub matching_cert: Option<String>,
    #[serde(skip)]
    public_key: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanResult {
    pub certificates: Vec<FileCert>,
    pub keys: Vec<FileKey>,
    pub errors: Vec<(String, String)>,
}

impl ScanResult {
    pub fn levels(&self) -> impl Iterator<Item = Level> + '_ {
        self.certificates
            .iter()
            .map(|c| c.level)
            .chain(self.errors.iter().map(|_| Level::Warn))
    }
}

/// Public key bits of a private key (PKCS#8, PKCS#1 or SEC1), via rustls/ring.
fn key_public_bits(der: PrivateKeyDer<'static>) -> Result<(String, Vec<u8>), String> {
    let kind = match &der {
        PrivateKeyDer::Pkcs1(_) => "PKCS#1",
        PrivateKeyDer::Sec1(_) => "SEC1",
        _ => "PKCS#8",
    };
    let signer = rustls::crypto::ring::sign::any_supported_type(&der).map_err(|e| format!("unsupported key: {e}"))?;
    let spki = signer.public_key().ok_or("cannot derive public key")?;
    let (_, parsed) = SubjectPublicKeyInfo::from_der(spki.as_ref()).map_err(|e| e.to_string())?;
    let algo = format!("{:?}", signer.algorithm());
    Ok((format!("{algo} {kind}"), parsed.subject_public_key.data.to_vec()))
}

enum Item {
    Cert(Vec<u8>),
    Key(PrivateKeyDer<'static>),
    Skipped(String),
}

fn read_items(data: &[u8]) -> Vec<Item> {
    let mut out = Vec::new();
    if data.windows(11).any(|w| w == b"-----BEGIN ") {
        for pem in Pem::iter_from_buffer(data).flatten() {
            let c = pem.contents;
            out.push(match pem.label.as_str() {
                "CERTIFICATE" | "TRUSTED CERTIFICATE" => Item::Cert(c),
                "PRIVATE KEY" => Item::Key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c))),
                "RSA PRIVATE KEY" => Item::Key(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(c))),
                "EC PRIVATE KEY" => Item::Key(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(c))),
                other => Item::Skipped(other.to_string()),
            });
        }
    } else if x509_parser::certificate::X509Certificate::from_der(data).is_ok() {
        out.push(Item::Cert(data.to_vec()));
    } else {
        // Binary key: try each encoding.
        for k in [
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(data.to_vec())),
            PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(data.to_vec())),
            PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(data.to_vec())),
        ] {
            if rustls::crypto::ring::sign::any_supported_type(&k).is_ok() {
                out.push(Item::Key(k));
                break;
            }
        }
    }
    out
}

fn collect_files(path: &Path, explicit: bool, out: &mut Vec<PathBuf>, depth: usize) {
    if path.is_dir() {
        if depth > 16 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(path) else { return };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            collect_files(&p, false, out, depth + 1);
        }
    } else if explicit
        || path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| EXTS.contains(&e.to_ascii_lowercase().as_str()))
    {
        out.push(path.to_path_buf());
    }
}

fn stem_key(p: &str) -> String {
    let path = Path::new(p);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let stem = stem.trim_end_matches(".cert").trim_end_matches(".key").trim_end_matches("-key").trim_end_matches("_key");
    path.with_file_name(stem).to_string_lossy().into_owned()
}

/// Scan files and folders (recursively) for certificates and keys.
pub fn scan(paths: &[PathBuf], t: Thresholds, now: i64) -> ScanResult {
    let mut files = Vec::new();
    let mut missing = Vec::new();
    for p in paths {
        if p.exists() {
            collect_files(p, true, &mut files, 0);
        } else {
            missing.push((p.display().to_string(), "no such file or directory".to_string()));
        }
    }
    let mut r = scan_files(&files, t, now);
    r.errors.extend(missing);
    r
}

fn scan_files(files: &[PathBuf], t: Thresholds, now: i64) -> ScanResult {
    let mut res = ScanResult::default();
    for f in files {
        let name = f.display().to_string();
        let data = match std::fs::read(f) {
            Ok(d) => d,
            Err(e) => {
                res.errors.push((name, e.to_string()));
                continue;
            }
        };
        let items = read_items(&data);
        if items.is_empty() {
            res.errors.push((name, "no certificate or key found".into()));
            continue;
        }
        let mut idx = 0;
        for it in items {
            match it {
                Item::Cert(der) => {
                    match certinfo::parse_der(&der, now) {
                        Ok(info) => {
                            let mut reasons = Vec::new();
                            let level = certinfo::expiry_level(&info, now, t, &mut reasons);
                            res.certificates.push(FileCert { path: name.clone(), index: idx, info, level, reasons, matching_key: None });
                        }
                        Err(e) => res.errors.push((format!("{name}#{idx}"), e)),
                    }
                    idx += 1;
                }
                Item::Key(k) => match key_public_bits(k) {
                    Ok((key_type, public_key)) => {
                        res.keys.push(FileKey { path: name.clone(), key_type, matching_cert: None, public_key })
                    }
                    Err(e) => res.errors.push((name.clone(), e)),
                },
                Item::Skipped(label) if label.contains("ENCRYPTED") => {
                    res.errors.push((name.clone(), "encrypted private key: cannot check match".into()))
                }
                Item::Skipped(_) => {}
            }
        }
    }
    // Key matching by public key.
    for k in &mut res.keys {
        for c in res.certificates.iter_mut().filter(|c| c.info.public_key == k.public_key) {
            if k.matching_cert.is_none() {
                k.matching_cert = Some(format!("{}#{}", c.path, c.index));
            }
            if c.matching_key.is_none() {
                c.matching_key = Some(k.path.clone());
            }
        }
    }
    // A key that sits next to a leaf certificate (same file, or same name stem
    // such as server.crt / server.key) but does not match it is a broken pair.
    for c in res.certificates.iter_mut().filter(|c| c.index == 0 && c.matching_key.is_none()) {
        let partner = res.keys.iter().find(|k| k.path == c.path || stem_key(&k.path) == stem_key(&c.path));
        if let Some(k) = partner {
            c.reasons.push(format!("private key {} does not match this certificate", k.path));
            c.level = Level::Crit;
        }
    }
    res
}
