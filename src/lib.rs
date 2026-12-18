//! certwatch: TLS certificate expiry checks for servers and local files.

pub mod certinfo;
pub mod filescan;
pub mod report;
pub mod targets;
pub mod tls;

use rustls::pki_types::CertificateDer;

/// Read every certificate from a PEM or DER file.
pub fn load_certs(data: &[u8]) -> Vec<CertificateDer<'static>> {
    if data.windows(11).any(|w| w == b"-----BEGIN ") {
        x509_parser::pem::Pem::iter_from_buffer(data)
            .flatten()
            .filter(|p| p.label == "CERTIFICATE")
            .map(|p| CertificateDer::from(p.contents))
            .collect()
    } else {
        vec![CertificateDer::from(data.to_vec())]
    }
}
