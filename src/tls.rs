//! Connect with rustls, record the chain verdict instead of failing on it,
//! and evaluate the result.

use crate::certinfo::{self, CertInfo, Level};
use crate::targets::Target;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Serialize;
use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainVerdict {
    Valid,
    /// Chain is trusted but the name does not match (reported separately).
    ValidNameMismatch,
    Expired,
    NotYetValid,
    UntrustedIssuer,
    Revoked,
    Invalid(String),
    NotChecked,
}

impl ChainVerdict {
    pub fn trusted(&self) -> bool {
        matches!(self, ChainVerdict::Valid | ChainVerdict::ValidNameMismatch)
    }
    pub fn describe(&self) -> String {
        match self {
            ChainVerdict::Valid | ChainVerdict::ValidNameMismatch => "trusted".into(),
            ChainVerdict::Expired => "a certificate in the chain has expired".into(),
            ChainVerdict::NotYetValid => "a certificate in the chain is not yet valid".into(),
            ChainVerdict::UntrustedIssuer => "untrusted issuer (self-signed or unknown CA)".into(),
            ChainVerdict::Revoked => "revoked".into(),
            ChainVerdict::Invalid(e) => format!("invalid: {e}"),
            ChainVerdict::NotChecked => "not checked".into(),
        }
    }
}

fn verdict_from(err: &rustls::Error) -> ChainVerdict {
    match err {
        rustls::Error::InvalidCertificate(ce) => match ce {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => ChainVerdict::Expired,
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => ChainVerdict::NotYetValid,
            CertificateError::UnknownIssuer => ChainVerdict::UntrustedIssuer,
            CertificateError::Revoked => ChainVerdict::Revoked,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                ChainVerdict::ValidNameMismatch
            }
            other => ChainVerdict::Invalid(format!("{other:?}")),
        },
        other => ChainVerdict::Invalid(other.to_string()),
    }
}

/// Verifier that runs normal WebPKI verification, stores the outcome, and
/// lets the handshake continue so the certificate can still be inspected.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    verdict: Mutex<ChainVerdict>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let v = match &self.inner {
            Some(inner) => match inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
                Ok(_) => ChainVerdict::Valid,
                Err(e) => verdict_from(&e),
            },
            None => ChainVerdict::UntrustedIssuer,
        };
        if let Ok(mut g) = self.verdict.lock() {
            *g = v;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Trust anchors: the OS store plus any extra CA certificates (DER).
pub fn root_store(use_system: bool, extra: &[CertificateDer<'static>]) -> (Arc<RootCertStore>, Vec<String>) {
    let mut roots = RootCertStore::empty();
    let mut notes = Vec::new();
    if use_system {
        let res = rustls_native_certs::load_native_certs();
        if !res.errors.is_empty() {
            notes.push(format!("{} error(s) loading the system trust store", res.errors.len()));
        }
        roots.add_parsable_certificates(res.certs);
    }
    let (_, bad) = roots.add_parsable_certificates(extra.iter().cloned());
    if bad > 0 {
        notes.push(format!("{bad} extra CA certificate(s) could not be used"));
    }
    if roots.is_empty() {
        notes.push("no trust anchors found; every chain will show as untrusted".into());
    }
    (Arc::new(roots), notes)
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub peer: Option<String>,
    pub level: Level,
    pub reasons: Vec<String>,
    pub tls_version: Option<String>,
    pub cipher: Option<String>,
    pub chain_verdict: ChainVerdict,
    pub hostname_match: bool,
    /// Days until the first certificate in the presented chain expires.
    pub days_left: Option<i64>,
    pub chain: Vec<CertInfo>,
    pub error: Option<String>,
}

impl CheckResult {
    pub fn leaf(&self) -> Option<&CertInfo> {
        self.chain.first()
    }
}

fn resolve(t: &Target) -> Result<Vec<SocketAddr>, String> {
    let host = t.connect.as_deref().unwrap_or(&t.host);
    let host = host.trim_matches(['[', ']']);
    if let Ok(sa) = host.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    (host, t.port).to_socket_addrs().map(|i| i.collect()).map_err(|e| format!("cannot resolve {host}: {e}"))
}

/// Connect, handshake, and evaluate one target.
pub fn check(t: &Target, roots: &Arc<RootCertStore>, timeout: Duration, now: i64) -> CheckResult {
    let mut res = CheckResult {
        target: t.label(),
        host: t.host.clone(),
        port: t.port,
        peer: None,
        level: Level::Crit,
        reasons: vec![],
        tls_version: None,
        cipher: None,
        chain_verdict: ChainVerdict::NotChecked,
        hostname_match: false,
        days_left: None,
        chain: vec![],
        error: None,
    };
    if let Err(e) = handshake(t, roots, timeout, now, &mut res) {
        res.reasons.push(format!("connection failed: {e}"));
        res.error = Some(e);
        res.level = Level::Crit;
        return res;
    }
    evaluate(&mut res, t, now);
    res
}

fn handshake(t: &Target, roots: &Arc<RootCertStore>, timeout: Duration, now: i64, res: &mut CheckResult) -> Result<(), String> {
    // ring keeps the build pure Rust (no C/CMake toolchain); post-quantum key
    // exchange does not matter for reading certificates.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = if roots.is_empty() {
        None
    } else {
        Some(
            WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
                .build()
                .map_err(|e| e.to_string())?,
        )
    };
    let verifier = Arc::new(RecordingVerifier { inner, provider: provider.clone(), verdict: Mutex::new(ChainVerdict::NotChecked) });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(t.host.trim_matches(['[', ']']).to_string()).map_err(|e| format!("bad host name: {e}"))?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;

    let mut last_err = String::from("no addresses");
    let mut sock = None;
    for addr in resolve(t)? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                sock = Some((s, addr));
                break;
            }
            Err(e) => last_err = format!("{addr}: {e}"),
        }
    }
    let (mut sock, addr) = sock.ok_or(last_err)?;
    res.peer = Some(addr.to_string());
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| format!("TLS handshake: {e}"))?;
    }
    res.tls_version = conn.protocol_version().map(|v| match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
        other => format!("{other:?}"),
    });
    res.cipher = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));
    for der in conn.peer_certificates().unwrap_or_default() {
        res.chain.push(certinfo::parse_der(der, now)?);
    }
    res.chain_verdict = verifier.verdict.lock().map(|v| v.clone()).unwrap_or(ChainVerdict::NotChecked);
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
    Ok(())
}

/// Turn the raw facts into a level with reasons.
pub fn evaluate(res: &mut CheckResult, t: &Target, now: i64) {
    let Some(leaf) = res.chain.first().cloned() else {
        res.level = Level::Crit;
        res.reasons.push("server sent no certificate".into());
        return;
    };
    res.hostname_match = certinfo::hostname_ok(&leaf, &t.host);
    let mut level = certinfo::expiry_level(&leaf, now, t.thresholds, &mut res.reasons);
    let soonest = res.chain.iter().map(|c| c.days_left).min().unwrap_or(leaf.days_left);
    res.days_left = Some(soonest);
    if let Some(ic) = res.chain.iter().skip(1).find(|c| c.not_after < leaf.not_after && c.days_left <= t.thresholds.warn_days) {
        let mut r = Vec::new();
        let l = certinfo::expiry_level(ic, now, t.thresholds, &mut r);
        level = level.max(l);
        res.reasons.extend(r.into_iter().map(|s| format!("intermediate {}: {s}", ic.subject)));
    }
    if !res.hostname_match {
        res.reasons.push(format!("certificate does not cover {}", t.host));
        level = Level::Crit;
    }
    if !res.chain_verdict.trusted() && !(res.chain_verdict == ChainVerdict::Expired && level == Level::Crit) {
        res.reasons.push(format!("chain: {}", res.chain_verdict.describe()));
        level = Level::Crit;
    }
    res.level = level;
}
