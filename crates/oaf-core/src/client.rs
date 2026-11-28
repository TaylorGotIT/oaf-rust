// SPDX-License-Identifier: MIT
//! Minimal blocking HTTP client (plain HTTP; HTTPS behind the `tls` feature).
//!
//! Shared by `oafctl` (signature sync / AI suggestions) and `oafsrv`
//! (server-side LLM analysis). No async runtime, no heavyweight dependencies.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use crate::{OafError, Result};

/// TLS knobs for HTTPS requests.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Skip certificate verification (danger; testing only).
    pub insecure: bool,
    /// Custom CA bundle in PEM format.
    pub ca_file: Option<PathBuf>,
}

/// Send an HTTP request and return the response body.
pub fn request(
    opts: &TlsOptions,
    method: &str,
    url: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> Result<Vec<u8>> {
    if url.starts_with("https://") {
        return https_request(opts, method, url, body, headers);
    }

    let (host, path) = if let Some(rest) = url.strip_prefix("http://") {
        let (h, p) = rest.split_once('/').unwrap_or((rest, ""));
        (h.to_string(), format!("/{p}"))
    } else {
        return Err(OafError::Net(
            "only http:// or https:// URLs are supported".into(),
        ));
    };
    let host_port = if host.contains(':') {
        host.clone()
    } else {
        format!("{host}:80")
    };

    let mut stream = TcpStream::connect(&host_port)?;
    stream.set_read_timeout(Some(Duration::from_secs(300)))?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
    let mut msg = head_string(method, &path, &host, body.len(), headers).into_bytes();
    msg.extend_from_slice(body);
    stream.write_all(&msg)?;
    read_response(BufReader::new(stream))
}

fn head_string(
    method: &str,
    path: &str,
    host: &str,
    body_len: usize,
    headers: &[(&str, &str)],
) -> String {
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {body_len}\r\nConnection: close\r\nUser-Agent: oaf/0.1\r\n"
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    head
}

fn read_response<R: BufRead>(mut reader: R) -> Result<Vec<u8>> {
    let mut status = String::new();
    reader.read_line(&mut status)?;
    if !status.contains("200") && !status.contains("201") {
        return Err(OafError::Net(format!(
            "HTTP request failed: {}",
            status.trim()
        )));
    }
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim().split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_ascii_lowercase();
            if k == "transfer-encoding" && v.contains("chunked") {
                chunked = true;
            } else if k == "content-length" {
                content_length = v.parse().ok();
            }
        }
    }
    let mut out = Vec::new();
    if chunked {
        // Decode the chunked transfer encoding.
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line)? == 0 {
                break;
            }
            let size_str = size_line.trim().split(';').next().unwrap_or("");
            let size = usize::from_str_radix(size_str, 16).unwrap_or(0);
            if size == 0 {
                // Consume optional trailers until the blank line.
                loop {
                    let mut t = String::new();
                    if reader.read_line(&mut t)? == 0 || t == "\r\n" || t == "\n" {
                        break;
                    }
                }
                break;
            }
            let mut chunk = vec![0u8; size];
            reader.read_exact(&mut chunk)?;
            out.extend_from_slice(&chunk);
            let mut crlf = String::new();
            reader.read_line(&mut crlf)?;
        }
    } else if let Some(n) = content_length {
        let mut buf = vec![0u8; n];
        reader.read_exact(&mut buf)?;
        out = buf;
    } else {
        reader.read_to_end(&mut out)?;
    }
    Ok(out)
}

#[cfg(feature = "tls")]
fn https_request(
    opts: &TlsOptions,
    method: &str,
    url: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> Result<Vec<u8>> {
    use std::sync::Arc;

    let rest = url.strip_prefix("https://").unwrap();
    let (host_port, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (host_port.to_string(), 443),
    };
    let path = format!("/{path}");

    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|_| OafError::Net(format!("invalid TLS server name: {host}")))?;
    let config = build_config(opts)?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| OafError::Net(format!("TLS handshake setup failed: {e}")))?;
    let sock = TcpStream::connect((host.as_str(), port))?;
    sock.set_read_timeout(Some(Duration::from_secs(300)))?;
    let _ = sock.set_write_timeout(Some(Duration::from_secs(300)));
    let mut tls = rustls::StreamOwned::new(conn, sock);

    let mut msg = head_string(method, &path, &host, body.len(), headers).into_bytes();
    msg.extend_from_slice(body);
    tls.write_all(&msg)?;
    tls.flush()?;
    read_response(BufReader::new(tls))
}

#[cfg(feature = "tls")]
fn build_config(opts: &TlsOptions) -> Result<rustls::ClientConfig> {
    use std::sync::Arc;

    if opts.insecure {
        return Ok(rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth());
    }
    if let Some(ca) = &opts.ca_file {
        let pem = std::fs::read(ca)?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(pem)) {
            let cert = cert.map_err(|e| OafError::Net(format!("bad CA cert: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| OafError::Net(format!("bad CA cert: {e}")))?;
        }
        return Ok(rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth());
    }
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[cfg(feature = "tls")]
#[derive(Debug)]
struct NoVerifier;

#[cfg(feature = "tls")]
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
        ]
    }
}

#[cfg(not(feature = "tls"))]
fn https_request(
    _opts: &TlsOptions,
    _method: &str,
    _url: &str,
    _body: &[u8],
    _headers: &[(&str, &str)],
) -> Result<Vec<u8>> {
    Err(OafError::Net(
        "HTTPS is unavailable in this build (enable the `tls` cargo feature)".into(),
    ))
}
