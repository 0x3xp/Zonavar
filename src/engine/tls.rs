use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use std::sync::Arc;

#[derive(Debug, Clone, serde::Serialize)]
pub struct TlsInfo {
    pub has_tls: bool,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_not_before: Option<String>,
    pub cert_not_after: Option<String>,
    pub cert_expired: bool,
    pub cert_mismatch: bool,
    pub cert_self_signed: bool,
    pub error: Option<String>,
}

impl TlsInfo {
    pub fn no_tls() -> Self {
        Self {
            has_tls: false,
            cert_subject: None,
            cert_issuer: None,
            cert_not_before: None,
            cert_not_after: None,
            cert_expired: false,
            cert_mismatch: false,
            cert_self_signed: false,
            error: None,
        }
    }

    pub fn error(msg: String) -> Self {
        Self {
            has_tls: false,
            error: Some(msg),
            ..Self::no_tls()
        }
    }
}

pub async fn check(host: &str) -> TlsInfo {
    let host = host.to_string();
    let connect_timeout = Duration::from_secs(5);
    let addr = format!("{host}:443");

    let tcp = match timeout(connect_timeout, TcpStream::connect(&addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return TlsInfo::error(format!("TCP connect: {e}")),
        Err(_) => return TlsInfo::error("TCP connect timeout".into()),
    };

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let server_name: tokio_rustls::rustls::pki_types::ServerName<'static> =
        match tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone()) {
            Ok(sn) => sn,
            Err(e) => return TlsInfo::error(format!("invalid server name: {e}")),
        };

    let strict_config = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            #[allow(deprecated)]
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth(),
    );

    let connector = TlsConnector::from(strict_config);
    let strict_result = timeout(
        Duration::from_secs(10),
        connector.connect(server_name.clone(), tcp),
    )
    .await;

    let (cert_mismatch, cert_expired, cert_self_signed) = {
        let err_str = match &strict_result {
            Ok(Ok(_)) => String::new(),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "timeout".into(),
        };
        if err_str.is_empty() {
            (false, false, false)
        } else {
            let mismatch = err_str.contains("CertNotValidForName")
                || err_str.contains("hostname mismatch")
                || err_str.contains("NotValidForName");
            let expired = err_str.contains("CertExpired")
                || err_str.contains("expired")
                || err_str.contains("not yet valid");
            let self_signed = err_str.contains("UnknownIssuer")
                || err_str.contains("self signed")
                || err_str.contains("self-signed");
            (mismatch, expired, self_signed)
        }
    };

    let permissive_config = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            #[allow(deprecated)]
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth(),
    );

    let tcp2 = match timeout(connect_timeout, TcpStream::connect(&addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return TlsInfo::error(format!("TCP reconnect: {e}")),
        Err(_) => return TlsInfo::error("TCP reconnect timeout".into()),
    };

    let connector2 = TlsConnector::from(permissive_config);

    let tls_stream = match timeout(
        Duration::from_secs(10),
        connector2.connect(server_name, tcp2),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return TlsInfo::error(format!("TLS handshake: {e}")),
        Err(_) => return TlsInfo::error("TLS handshake timeout".into()),
    };

    let (_, conn) = tls_stream.get_ref();
    let certs = conn.peer_certificates();

    let (subject, issuer, not_before, not_after) = if let Some(certs) = certs {
        if let Some(cert) = certs.first() {
            parse_cert_info(cert)
        } else {
            (None, None, None, None)
        }
    } else {
        (None, None, None, None)
    };

    TlsInfo {
        has_tls: true,
        cert_subject: subject,
        cert_issuer: issuer.clone(),
        cert_not_before: not_before,
        cert_not_after: not_after,
        cert_expired,
        cert_mismatch,
        cert_self_signed: cert_self_signed || is_self_signed_heuristic(&issuer),
        error: None,
    }
}

fn is_self_signed_heuristic(issuer: &Option<String>) -> bool {
    match issuer {
        Some(i) => i.contains("Self-Signed") || i.contains("self-signed"),
        None => false,
    }
}

fn parse_cert_info(
    cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    use x509_parser::prelude::*;
    match X509Certificate::from_der(cert.as_ref()) {
        Ok((_, x509)) => {
            let subject = x509.subject().to_string();
            let issuer = x509.issuer().to_string();
            let not_before = x509.validity().not_before.to_rfc2822().ok();
            let not_after = x509.validity().not_after.to_rfc2822().ok();
            (
                Some(subject),
                Some(issuer),
                not_before.or_else(|| Some(format!("{}", x509.validity().not_before))),
                not_after.or_else(|| Some(format!("{}", x509.validity().not_after))),
            )
        }
        Err(_) => (None, None, None, None),
    }
}

#[derive(Debug)]
struct NoVerify;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        vec![
            tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA256,
            tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA384,
            tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA512,
            tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA256,
            tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA384,
            tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA512,
            tokio_rustls::rustls::SignatureScheme::ED25519,
        ]
    }
}
