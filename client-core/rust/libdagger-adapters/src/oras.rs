#![forbid(unsafe_code)]
//! Native, zero-new-dependency CNSA 2.0 ORAS / OCI 1.1 client and offline image layout store.
//!
//! Replaces external plaintext HTTP/1.1 registry calls and removes any need to vendor
//! `tokio`/`reqwest`/`oci-client` into the air-gapped sovereign core:
//! - Enforces CNSA 2.0 `TLS 1.3` (`TLS_AES_256_GCM_SHA384`, `MLKEM1024` / `SecP384r1MLKEM1024`)
//!   with explicit internal CA pinning via [`TlsSessionClient`] for every `https://` endpoint.
//! - Permits plain `http://` strictly on loopback (`127.0.0.1`, `localhost`, `[::1]`) for local
//!   tests and sidecar loops; rejects any non-loopback `http://`, `tcp://`, `ws://`, `wss://`,
//!   or embedded-credential URLs fail-closed.
//! - Supports OCI 1.1 blobs, manifests, `subject` Referrers attach/discovery
//!   (`GET /v2/<repo>/referrers/<digest>?artifactType=...`), companion `ML-DSA-87` signed
//!   receipts, and air-gapped OCI Image Layout `1.0.0` (`oci-layout` + `index.json` + `blobs/`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use libdagger_domain::{DomainError, sha384_hex};
use serde::{Deserialize, Serialize};

use crate::http::{
    decode_chunked_body, has_crlf_or_nul, parse_content_length_digits, reject_bare_cr_or_lf,
    resolve_session_timeout, split_host_and_port,
};
use crate::receipt::{MlDsa87Signer, OFFLINE_BUNDLE_CONTEXT, SignedOfflineBundle};
use crate::tls::{Cnsa2TlsProfile, TlsSessionClient};

/// OCI Image Manifest v1 media type.
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI Image Index v1 media type.
pub const OCI_IMAGE_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
/// OCI empty config descriptor media type for non-image artifacts.
pub const OCI_EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
/// OCI Image Layout specification version.
pub const OCI_LAYOUT_VERSION: &str = "1.0.0";
/// CycloneDX SBOM artifactType media type.
pub const CYCLONEDX_ARTIFACT_TYPE: &str = "application/vnd.cyclonedx+json";
/// SPDX SBOM artifactType media type.
pub const SPDX_ARTIFACT_TYPE: &str = "application/spdx+json";
/// OSCAL document artifactType media type.
pub const OSCAL_ARTIFACT_TYPE: &str = "application/oscal+json";
/// CKODEX detached `ML-DSA-87` offline bundle receipt media type.
pub const MLDSA87_RECEIPT_ARTIFACT_TYPE: &str = "application/vnd.ckodex.mldsa87.receipt.v1+json";

/// Hard upper bound on OCI HTTP/1.1 response header blocks (64 KiB).
pub const MAX_OCI_HEADER_BYTES: usize = 64 * 1024;
/// Hard upper bound on OCI HTTP/1.1 response payloads (64 MiB).
pub const MAX_OCI_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// OCI Content Descriptor (`mediaType`, `digest`, `size`, optional `annotations` / `artifactType`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
    #[serde(rename = "artifactType", skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
}

/// OCI 1.1 Image / Artifact Manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    #[serde(rename = "artifactType", skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<OciDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// OCI 1.1 Image Index (used for `index.json` and `/referrers/` responses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciIndex {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub manifests: Vec<OciDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// Layer input payload for pushing or packing an OCI 1.1 artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciLayerInput {
    pub media_type: String,
    pub data: Vec<u8>,
    pub annotations: BTreeMap<String, String>,
}

/// Summary returned after pushing or packing an OCI 1.1 artifact or referrer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciAttachResult {
    pub manifest_digest: String,
    pub manifest_sha384: String,
    pub manifest_size: u64,
    pub layer_digests: Vec<String>,
    pub referrers_applied: bool,
}

/// Audit summary returned by [`OciLayoutStore::verify_all`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLayoutAudit {
    pub manifests_verified: usize,
    pub blobs_verified: usize,
    pub total_bytes: u64,
    pub manifest_digests: Vec<String>,
}

/// Transport configuration for [`Cnsa2OrasClient`].
#[derive(Debug, Clone)]
pub struct OciTransportConfig {
    pub endpoint: String,
    pub profile: Cnsa2TlsProfile,
    pub ca_path: Option<PathBuf>,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub server_name: Option<String>,
    pub bearer_token: Option<String>,
    pub timeout: Duration,
}

impl OciTransportConfig {
    /// Creates a CNSA 2.0 `https://` registry configuration with explicit internal CA pinning.
    #[must_use]
    pub fn https(endpoint: impl Into<String>, profile: Cnsa2TlsProfile, ca_path: PathBuf) -> Self {
        Self {
            endpoint: endpoint.into(),
            profile,
            ca_path: Some(ca_path),
            cert_path: None,
            key_path: None,
            server_name: None,
            bearer_token: None,
            timeout: resolve_session_timeout(),
        }
    }

    /// Creates a plain `http://` configuration restricted strictly to loopback endpoints.
    #[must_use]
    pub fn loopback_http(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            profile: Cnsa2TlsProfile::Strict,
            ca_path: None,
            cert_path: None,
            key_path: None,
            server_name: None,
            bearer_token: None,
            timeout: resolve_session_timeout(),
        }
    }
}

/// Computes `sha256:<64-lowercase-hex>` using `aws-lc-rs`.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(digest(&SHA256, bytes).as_ref()))
}

/// Computes `sha384:<96-lowercase-hex>` using the domain SHA-384 helper.
#[must_use]
pub fn sha384_digest(bytes: &[u8]) -> String {
    format!("sha384:{}", sha384_hex(bytes))
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    trimmed == "127.0.0.1" || trimmed == "localhost" || trimmed == "::1"
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    is_tls: bool,
    host: String,
    host_port: String,
    origin: String,
}

fn parse_endpoint(endpoint: &str) -> Result<ParsedEndpoint, DomainError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if has_crlf_or_nul(trimmed) {
        return Err(DomainError::InvalidArgument(
            "OCI registry endpoint contains CRLF or NUL".to_string(),
        ));
    }
    let (is_tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "unsupported OCI registry transport scheme in '{trimmed}' (use https:// or loopback http://)"
        )));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port) = split_host_and_port(authority, default_port)?;
    if !is_tls && !is_loopback_host(&host) {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "non-loopback plaintext http:// OCI registry '{host}' is forbidden; use CNSA 2.0 https://"
        )));
    }
    let scheme = if is_tls { "https" } else { "http" };
    let host_port = format!("{host}:{port}");
    let origin = if (is_tls && port == 443) || (!is_tls && port == 80) {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host_port}")
    };
    Ok(ParsedEndpoint {
        is_tls,
        host,
        host_port,
        origin,
    })
}

/// Validates an OCI repository path (rejects traversal, uppercase, empty segments, control chars).
pub fn validate_oci_repo(repo: &str) -> Result<(), DomainError> {
    if repo.is_empty()
        || repo.starts_with('/')
        || repo.ends_with('/')
        || repo.contains("//")
        || has_crlf_or_nul(repo)
    {
        return Err(DomainError::InvalidArgument(format!(
            "invalid OCI repository name '{repo}'"
        )));
    }
    for seg in repo.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(DomainError::InvalidArgument(format!(
                "OCI repository contains invalid segment '{seg}'"
            )));
        }
        if !seg.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(DomainError::InvalidArgument(format!(
                "OCI repository segment '{seg}' contains disallowed characters"
            )));
        }
    }
    Ok(())
}

/// Validates an OCI digest (`sha256:<64-hex>` or `sha384:<96-hex>`, lowercase only).
pub fn validate_oci_digest(digest: &str) -> Result<(&str, &str), DomainError> {
    let Some((alg, hex_part)) = digest.split_once(':') else {
        return Err(DomainError::InvalidArgument(format!(
            "OCI digest missing algorithm prefix: '{digest}'"
        )));
    };
    let expected_len = match alg {
        "sha256" => 64,
        "sha384" => 96,
        _ => {
            return Err(DomainError::InvalidArgument(format!(
                "unsupported OCI digest algorithm '{alg}'"
            )));
        }
    };
    if hex_part.len() != expected_len
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DomainError::InvalidArgument(format!(
            "invalid {alg} hex digest length or characters in '{digest}'"
        )));
    }
    Ok((alg, hex_part))
}

/// Validates an OCI manifest reference (digest or safe tag `[a-zA-Z0-9_.-]{1..=128}`).
pub fn validate_oci_reference(reference: &str) -> Result<(), DomainError> {
    if reference.contains(':') {
        validate_oci_digest(reference)?;
        return Ok(());
    }
    if reference.is_empty()
        || reference.len() > 128
        || reference.starts_with('.')
        || reference.starts_with('-')
        || !reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(DomainError::InvalidArgument(format!(
            "invalid OCI tag or digest reference '{reference}'"
        )));
    }
    Ok(())
}

/// Percent-encodes a query parameter value according to RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode_query_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for b in val.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn verify_payload_digest(expected_digest: &str, data: &[u8]) -> Result<(), DomainError> {
    let (alg, _) = validate_oci_digest(expected_digest)?;
    let actual = match alg {
        "sha256" => sha256_digest(data),
        "sha384" => sha384_digest(data),
        _ => {
            return Err(DomainError::InvalidArgument(format!(
                "unsupported OCI digest algorithm '{alg}'"
            )));
        }
    };
    if actual != expected_digest {
        return Err(DomainError::SlsaUnverified(format!(
            "OCI digest mismatch: expected {expected_digest}, got {actual}"
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct OciHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn parse_status_and_headers(
    head_bytes: &[u8],
) -> Result<(u16, BTreeMap<String, String>), DomainError> {
    reject_bare_cr_or_lf(head_bytes)?;
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| DomainError::Io("non-UTF-8 OCI HTTP response header".to_string()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| DomainError::Io("empty OCI HTTP response".to_string()))?;
    if !(status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ")) {
        return Err(DomainError::Io(format!(
            "unsupported or invalid HTTP version in status line '{status_line}'"
        )));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|c| (100..600).contains(c))
        .ok_or_else(|| DomainError::Io(format!("invalid HTTP status line '{status_line}'")))?;

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length_seen: Option<usize> = None;
    let mut transfer_encoding_seen = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(DomainError::Io(format!(
                "malformed HTTP header line '{line}'"
            )));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "content-length" {
            let parsed = parse_content_length_digits(&val)?;
            if let Some(prev) = content_length_seen
                && prev != parsed
            {
                return Err(DomainError::Io(
                    "conflicting duplicate Content-Length headers in OCI response".to_string(),
                ));
            }
            content_length_seen = Some(parsed);
        } else if key == "transfer-encoding" {
            if transfer_encoding_seen {
                return Err(DomainError::Io(
                    "duplicate Transfer-Encoding headers in OCI response".to_string(),
                ));
            }
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(DomainError::Io(format!(
                    "unsupported Transfer-Encoding '{val}' in OCI response"
                )));
            }
            transfer_encoding_seen = true;
        }
        headers.insert(key, val);
    }
    if transfer_encoding_seen && content_length_seen.is_some() {
        return Err(DomainError::Io(
            "ambiguous OCI response with both Transfer-Encoding and Content-Length".to_string(),
        ));
    }
    Ok((status, headers))
}

fn read_exact_bounded<S: Read>(
    stream: &mut S,
    mut buf: Vec<u8>,
    expected_len: usize,
) -> Result<Vec<u8>, DomainError> {
    if expected_len > MAX_OCI_RESPONSE_BYTES {
        return Err(DomainError::Io(format!(
            "OCI response exceeds maximum size ({MAX_OCI_RESPONSE_BYTES} bytes)"
        )));
    }
    if buf.len() > expected_len {
        buf.truncate(expected_len);
        return Ok(buf);
    }
    let mut chunk = [0u8; 8192];
    while buf.len() < expected_len {
        let need = (expected_len - buf.len()).min(chunk.len());
        let n = match stream.read(&mut chunk[..need]) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(DomainError::Io(format!("OCI HTTP body read error: {e}"))),
        };
        if n == 0 {
            return Err(DomainError::Io(format!(
                "premature EOF in OCI response (got {} of {expected_len} bytes)",
                buf.len()
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn read_to_eof_bounded<S: Read>(stream: &mut S, mut buf: Vec<u8>) -> Result<Vec<u8>, DomainError> {
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_OCI_RESPONSE_BYTES {
                    return Err(DomainError::Io(format!(
                        "OCI response exceeds maximum size ({MAX_OCI_RESPONSE_BYTES} bytes)"
                    )));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(DomainError::Io(format!("OCI HTTP body read error: {e}"))),
        }
    }
    Ok(buf)
}

fn execute_oci_http<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    method: &str,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
    bearer_token: Option<&str>,
    body: &[u8],
) -> Result<OciHttpResponse, DomainError> {
    if has_crlf_or_nul(method) || has_crlf_or_nul(path_and_query) || has_crlf_or_nul(host_header) {
        return Err(DomainError::InvalidArgument(
            "OCI HTTP request line or host contains CRLF or NUL".to_string(),
        ));
    }
    let mut req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
    );
    if let Some(tok) = bearer_token {
        if has_crlf_or_nul(tok) {
            return Err(DomainError::InvalidArgument(
                "OCI bearer token contains CRLF or NUL".to_string(),
            ));
        }
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        if has_crlf_or_nul(k) || has_crlf_or_nul(v) {
            return Err(DomainError::InvalidArgument(
                "OCI HTTP header contains CRLF or NUL".to_string(),
            ));
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "PUT" | "POST" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| DomainError::Io(format!("OCI HTTP write header error: {e}")))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| DomainError::Io(format!("OCI HTTP write body error: {e}")))?;
    }
    stream
        .flush()
        .map_err(|e| DomainError::Io(format!("OCI HTTP flush error: {e}")))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= MAX_OCI_HEADER_BYTES {
            return Err(DomainError::Io(
                "OCI HTTP response headers exceed maximum size".to_string(),
            ));
        }
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(DomainError::Io(format!("OCI HTTP header read error: {e}"))),
        };
        if n == 0 {
            return Err(DomainError::Io(
                "premature EOF reading OCI HTTP response headers".to_string(),
            ));
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let (status, headers) = parse_status_and_headers(&raw[..head_end - 4])?;
    let initial_body = raw[head_end..].to_vec();

    if method == "HEAD" || status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(OciHttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    let resp_body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        let full = read_to_eof_bounded(stream, initial_body)?;
        decode_chunked_body(&full)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let cl = parse_content_length_digits(cl_raw)?;
        read_exact_bounded(stream, initial_body, cl)?
    } else {
        read_to_eof_bounded(stream, initial_body)?
    };

    Ok(OciHttpResponse {
        status,
        headers,
        body: resp_body,
    })
}

/// Native CNSA 2.0 ORAS / OCI 1.1 registry client.
#[derive(Debug, Clone)]
pub struct Cnsa2OrasClient {
    config: OciTransportConfig,
    endpoint: ParsedEndpoint,
}

impl Cnsa2OrasClient {
    /// Constructs a validated client, rejecting non-loopback `http://`, `tcp://`, embedded
    /// credentials, or `https://` without an explicit internal CA PEM path.
    pub fn new(config: OciTransportConfig) -> Result<Self, DomainError> {
        let endpoint = parse_endpoint(&config.endpoint)?;
        if endpoint.is_tls && config.ca_path.is_none() {
            return Err(DomainError::CryptoPolicyViolation(
                "CNSA 2.0 https:// OCI registry requires explicit ca_path".to_string(),
            ));
        }
        if config.cert_path.is_some() != config.key_path.is_some() {
            return Err(DomainError::InvalidArgument(
                "mTLS OCI registry auth requires both cert_path and key_path".to_string(),
            ));
        }
        Ok(Self { config, endpoint })
    }

    /// Returns the normalized endpoint origin (e.g., `https://registry.internal.corp:5000`).
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.endpoint.origin
    }

    fn request(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<OciHttpResponse, DomainError> {
        if self.endpoint.is_tls {
            let sni = self
                .config
                .server_name
                .clone()
                .unwrap_or_else(|| self.endpoint.host.clone());
            let client = TlsSessionClient {
                config: crate::tls::TlsEngineConfig {
                    host_port: self.endpoint.host_port.clone(),
                    server_name: sni,
                    path: "/".to_string(),
                    ca_path: self.config.ca_path.clone(),
                    cert_path: self.config.cert_path.clone(),
                    key_path: self.config.key_path.clone(),
                },
                profile: self.config.profile,
                session_token: String::new().into(),
                timeout: self.config.timeout,
            };
            let (mut tls_stream, _info) = client.connect_verified()?;
            execute_oci_http(
                &mut tls_stream,
                &self.endpoint.host_port,
                method,
                path_and_query,
                headers,
                self.config.bearer_token.as_deref(),
                body,
            )
        } else {
            let mut tcp = TcpStream::connect(&self.endpoint.host_port).map_err(|e| {
                DomainError::Io(format!("connect {}: {e}", self.endpoint.host_port))
            })?;
            tcp.set_read_timeout(Some(self.config.timeout))
                .map_err(|e| DomainError::Io(e.to_string()))?;
            tcp.set_write_timeout(Some(self.config.timeout))
                .map_err(|e| DomainError::Io(e.to_string()))?;
            execute_oci_http(
                &mut tcp,
                &self.endpoint.host_port,
                method,
                path_and_query,
                headers,
                self.config.bearer_token.as_deref(),
                body,
            )
        }
    }

    fn resolve_upload_location(&self, location: &str) -> Result<String, DomainError> {
        let loc = location.trim();
        if loc.is_empty() || has_crlf_or_nul(loc) {
            return Err(DomainError::Io(
                "OCI upload Location header is empty or invalid".to_string(),
            ));
        }
        if loc.starts_with('/') {
            return Ok(loc.to_string());
        }
        if let Some(after_scheme) = loc.strip_prefix("https://") {
            let parsed = parse_endpoint(loc)?;
            if !self.endpoint.is_tls || parsed.origin != self.endpoint.origin {
                return Err(DomainError::CryptoPolicyViolation(format!(
                    "refusing cross-origin OCI upload Location '{loc}'"
                )));
            }
            let path = after_scheme
                .find('/')
                .map(|i| &after_scheme[i..])
                .unwrap_or("/");
            return Ok(path.to_string());
        }
        if let Some(after_scheme) = loc.strip_prefix("http://") {
            if self.endpoint.is_tls {
                return Err(DomainError::CryptoPolicyViolation(format!(
                    "refusing TLS downgrade in OCI upload Location '{loc}'"
                )));
            }
            let parsed = parse_endpoint(loc)?;
            if parsed.origin != self.endpoint.origin {
                return Err(DomainError::CryptoPolicyViolation(format!(
                    "refusing cross-origin OCI upload Location '{loc}'"
                )));
            }
            let path = after_scheme
                .find('/')
                .map(|i| &after_scheme[i..])
                .unwrap_or("/");
            return Ok(path.to_string());
        }
        Err(DomainError::Io(format!(
            "unsupported OCI upload Location '{loc}'"
        )))
    }

    /// Probes `/v2/` on the registry.
    pub fn ping(&self) -> Result<(), DomainError> {
        let resp = self.request("GET", "/v2/", &[], &[])?;
        if resp.status != 200 {
            return Err(DomainError::Io(format!(
                "OCI /v2/ ping returned HTTP {}",
                resp.status
            )));
        }
        Ok(())
    }

    /// Checks whether a blob exists (`HEAD /v2/<repo>/blobs/<digest>`).
    pub fn blob_exists(&self, repo: &str, digest: &str) -> Result<bool, DomainError> {
        validate_oci_repo(repo)?;
        validate_oci_digest(digest)?;
        let resp = self.request("HEAD", &format!("/v2/{repo}/blobs/{digest}"), &[], &[])?;
        match resp.status {
            200 => Ok(true),
            404 => Ok(false),
            other => Err(DomainError::Io(format!(
                "OCI HEAD blob returned HTTP {other}"
            ))),
        }
    }

    /// Uploads a content-addressed blob (`sha256:`), skipping upload if already present.
    pub fn push_blob(&self, repo: &str, data: &[u8]) -> Result<OciDescriptor, DomainError> {
        validate_oci_repo(repo)?;
        let dig = sha256_digest(data);
        if self.blob_exists(repo, &dig)? {
            return Ok(OciDescriptor {
                media_type: "application/octet-stream".to_string(),
                digest: dig,
                size: data.len() as u64,
                annotations: None,
                artifact_type: None,
            });
        }
        let init_resp = self.request("POST", &format!("/v2/{repo}/blobs/uploads/"), &[], &[])?;
        if !matches!(init_resp.status, 200..=202) {
            return Err(DomainError::Io(format!(
                "OCI blob upload init returned HTTP {}",
                init_resp.status
            )));
        }
        let loc = init_resp.headers.get("location").ok_or_else(|| {
            DomainError::Io("OCI registry did not return upload Location header".to_string())
        })?;
        let upload_path = self.resolve_upload_location(loc)?;
        let sep = if upload_path.contains('?') { '&' } else { '?' };
        let put_path = format!("{upload_path}{sep}digest={dig}");
        let put_resp = self.request(
            "PUT",
            &put_path,
            &[("Content-Type", "application/octet-stream")],
            data,
        )?;
        if !matches!(put_resp.status, 200..=202) {
            return Err(DomainError::Io(format!(
                "OCI blob upload PUT returned HTTP {}",
                put_resp.status
            )));
        }
        Ok(OciDescriptor {
            media_type: "application/octet-stream".to_string(),
            digest: dig,
            size: data.len() as u64,
            annotations: None,
            artifact_type: None,
        })
    }

    /// Pulls a blob and verifies its digest verbatim against `expected_digest`.
    pub fn pull_blob(&self, repo: &str, expected_digest: &str) -> Result<Vec<u8>, DomainError> {
        validate_oci_repo(repo)?;
        validate_oci_digest(expected_digest)?;
        let resp = self.request(
            "GET",
            &format!("/v2/{repo}/blobs/{expected_digest}"),
            &[],
            &[],
        )?;
        if resp.status != 200 {
            return Err(DomainError::Io(format!(
                "OCI blob pull returned HTTP {}",
                resp.status
            )));
        }
        verify_payload_digest(expected_digest, &resp.body)?;
        Ok(resp.body)
    }

    /// Pushes an OCI 1.1 manifest and validates `Docker-Content-Digest` if returned.
    pub fn push_manifest(
        &self,
        repo: &str,
        reference: &str,
        manifest: &OciManifest,
    ) -> Result<(String, String, u64, bool), DomainError> {
        validate_oci_repo(repo)?;
        validate_oci_reference(reference)?;
        let raw = serde_json::to_vec(manifest).map_err(|e| {
            DomainError::InvalidArgument(format!("serialize OCI manifest failed: {e}"))
        })?;
        let local_sha256 = sha256_digest(&raw);
        let local_sha384 = sha384_digest(&raw);
        let resp = self.request(
            "PUT",
            &format!("/v2/{repo}/manifests/{reference}"),
            &[("Content-Type", &manifest.media_type)],
            &raw,
        )?;
        if !matches!(resp.status, 200 | 201) {
            return Err(DomainError::Io(format!(
                "OCI manifest push returned HTTP {}",
                resp.status
            )));
        }
        if let Some(dcd) = resp.headers.get("docker-content-digest")
            && dcd != &local_sha256
        {
            return Err(DomainError::SlsaUnverified(format!(
                "registry Docker-Content-Digest mismatch: expected {local_sha256}, got {dcd}"
            )));
        }
        let referrers_applied = resp.headers.contains_key("oci-subject");
        Ok((
            local_sha256,
            local_sha384,
            raw.len() as u64,
            referrers_applied,
        ))
    }

    /// Pulls an OCI 1.1 manifest; verifies digest verbatim when `reference` is a digest.
    pub fn pull_manifest(
        &self,
        repo: &str,
        reference: &str,
    ) -> Result<(OciManifest, Vec<u8>, String), DomainError> {
        validate_oci_repo(repo)?;
        validate_oci_reference(reference)?;
        let accept = format!("{OCI_IMAGE_MANIFEST_MEDIA_TYPE}, {OCI_IMAGE_INDEX_MEDIA_TYPE}");
        let resp = self.request(
            "GET",
            &format!("/v2/{repo}/manifests/{reference}"),
            &[("Accept", &accept)],
            &[],
        )?;
        if resp.status != 200 {
            return Err(DomainError::Io(format!(
                "OCI manifest pull returned HTTP {}",
                resp.status
            )));
        }
        let actual_digest = sha256_digest(&resp.body);
        if reference.contains(':') {
            verify_payload_digest(reference, &resp.body)?;
        }
        let manifest: OciManifest = serde_json::from_slice(&resp.body).map_err(|e| {
            DomainError::InvalidArgument(format!("parse OCI manifest JSON failed: {e}"))
        })?;
        Ok((manifest, resp.body, actual_digest))
    }

    fn build_and_push_manifest(
        &self,
        repo: &str,
        reference_override: Option<&str>,
        artifact_type: &str,
        subject: Option<OciDescriptor>,
        layers: &[OciLayerInput],
        annotations: BTreeMap<String, String>,
    ) -> Result<OciAttachResult, DomainError> {
        validate_oci_repo(repo)?;
        if let Some(ref subj) = subject {
            validate_oci_digest(&subj.digest)?;
        }
        let cfg_bytes = b"{}";
        let mut cfg_desc = self.push_blob(repo, cfg_bytes)?;
        cfg_desc.media_type = OCI_EMPTY_CONFIG_MEDIA_TYPE.to_string();

        let mut layer_descs = Vec::with_capacity(layers.len());
        let mut layer_digests = Vec::with_capacity(layers.len());
        for layer in layers {
            let mut desc = self.push_blob(repo, &layer.data)?;
            desc.media_type = layer.media_type.clone();
            let mut anns = layer.annotations.clone();
            anns.insert(
                "org.ckodex.payload.sha384".to_string(),
                sha384_digest(&layer.data),
            );
            desc.annotations = Some(anns);
            layer_digests.push(desc.digest.clone());
            layer_descs.push(desc);
        }

        let manifest = OciManifest {
            schema_version: 2,
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            artifact_type: Some(artifact_type.to_string()),
            config: cfg_desc,
            layers: layer_descs,
            subject,
            annotations: if annotations.is_empty() {
                None
            } else {
                Some(annotations)
            },
        };
        let raw = serde_json::to_vec(&manifest).map_err(|e| {
            DomainError::InvalidArgument(format!("serialize OCI manifest failed: {e}"))
        })?;
        let computed_digest = sha256_digest(&raw);
        let reference = reference_override.unwrap_or(&computed_digest);
        let (manifest_digest, manifest_sha384, manifest_size, referrers_applied) =
            self.push_manifest(repo, reference, &manifest)?;
        Ok(OciAttachResult {
            manifest_digest,
            manifest_sha384,
            manifest_size,
            layer_digests,
            referrers_applied,
        })
    }

    /// Pushes an OCI 1.1 artifact manifest under the specified tag or digest reference.
    pub fn push_artifact(
        &self,
        repo: &str,
        reference: &str,
        artifact_type: &str,
        layers: &[OciLayerInput],
        annotations: BTreeMap<String, String>,
    ) -> Result<OciAttachResult, DomainError> {
        self.build_and_push_manifest(
            repo,
            Some(reference),
            artifact_type,
            None,
            layers,
            annotations,
        )
    }

    /// Attaches an OCI 1.1 Referrer manifest pointing to `subject` (pushed by manifest digest).
    pub fn attach_referrer(
        &self,
        repo: &str,
        subject: OciDescriptor,
        artifact_type: &str,
        layers: &[OciLayerInput],
        annotations: BTreeMap<String, String>,
    ) -> Result<OciAttachResult, DomainError> {
        self.build_and_push_manifest(
            repo,
            None,
            artifact_type,
            Some(subject),
            layers,
            annotations,
        )
    }

    /// Discovers OCI 1.1 referrers (`GET /v2/<repo>/referrers/<subject_digest>`), applying
    /// client-side `artifactType` filtering whenever the registry does not advertise
    /// `OCI-Filters-Applied: artifactType`.
    pub fn discover_referrers(
        &self,
        repo: &str,
        subject_digest: &str,
        artifact_type_filter: Option<&str>,
    ) -> Result<OciIndex, DomainError> {
        validate_oci_repo(repo)?;
        validate_oci_digest(subject_digest)?;
        let path = match artifact_type_filter {
            Some(at) => format!(
                "/v2/{repo}/referrers/{subject_digest}?artifactType={}",
                percent_encode_query_value(at)
            ),
            None => format!("/v2/{repo}/referrers/{subject_digest}"),
        };
        let resp = self.request("GET", &path, &[("Accept", OCI_IMAGE_INDEX_MEDIA_TYPE)], &[])?;
        if resp.status != 200 {
            return Err(DomainError::Io(format!(
                "OCI referrers discovery returned HTTP {}",
                resp.status
            )));
        }
        let mut index: OciIndex = serde_json::from_slice(&resp.body).map_err(|e| {
            DomainError::InvalidArgument(format!("parse OCI referrers index failed: {e}"))
        })?;
        if let Some(at) = artifact_type_filter {
            let applied = resp
                .headers
                .get("oci-filters-applied")
                .is_some_and(|v| v.contains("artifactType"));
            if !applied {
                index
                    .manifests
                    .retain(|d| d.artifact_type.as_deref() == Some(at));
            }
        }
        Ok(index)
    }

    /// Attaches a primary payload plus a companion `ML-DSA-87` signed [`SignedOfflineBundle`]
    /// receipt layer as an OCI 1.1 referrer pointing to `subject`.
    pub fn attach_signed_receipt(
        &self,
        repo: &str,
        subject: OciDescriptor,
        signer: &MlDsa87Signer,
        artifact_ref: &str,
        layer: &OciLayerInput,
        extra_annotations: BTreeMap<String, String>,
    ) -> Result<OciAttachResult, DomainError> {
        let payload_sha384 = sha384_hex(&layer.data);
        let msg = format!("{artifact_ref}|{payload_sha384}");
        let sig = signer.sign_with_context(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)?;
        let bundle = SignedOfflineBundle {
            artifact_digest_ref: artifact_ref.to_string(),
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384,
            verifying_key_hex: signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        };
        let bundle_bytes = serde_json::to_vec(&bundle).map_err(|e| {
            DomainError::InvalidArgument(format!("serialize SignedOfflineBundle failed: {e}"))
        })?;
        let layers = vec![
            layer.clone(),
            OciLayerInput {
                media_type: MLDSA87_RECEIPT_ARTIFACT_TYPE.to_string(),
                data: bundle_bytes,
                annotations: BTreeMap::from([(
                    "org.ckodex.receipt.algorithm".to_string(),
                    "ML-DSA-87".to_string(),
                )]),
            },
        ];
        self.attach_referrer(repo, subject, &layer.media_type, &layers, extra_annotations)
    }
}

/// Air-gapped OCI Image Layout `1.0.0` store (`oci-layout`, `index.json`, `blobs/<alg>/<hex>`).
#[derive(Debug, Clone)]
pub struct OciLayoutStore {
    root: PathBuf,
}

impl OciLayoutStore {
    /// Initializes a new empty OCI Image Layout `1.0.0` directory.
    pub fn init(dir: &Path) -> Result<Self, DomainError> {
        let blobs_dir = dir.join("blobs").join("sha256");
        fs::create_dir_all(&blobs_dir).map_err(|e| {
            DomainError::Io(format!("create OCI layout dir '{}': {e}", dir.display()))
        })?;
        let layout_json = serde_json::json!({ "imageLayoutVersion": OCI_LAYOUT_VERSION });
        fs::write(
            dir.join("oci-layout"),
            serde_json::to_vec_pretty(&layout_json)
                .map_err(|e| DomainError::InvalidArgument(e.to_string()))?,
        )
        .map_err(|e| DomainError::Io(format!("write oci-layout: {e}")))?;

        let index = OciIndex {
            schema_version: 2,
            media_type: OCI_IMAGE_INDEX_MEDIA_TYPE.to_string(),
            manifests: Vec::new(),
            annotations: None,
        };
        let store = Self {
            root: dir.to_path_buf(),
        };
        store.write_index(&index)?;
        Ok(store)
    }

    /// Opens an existing OCI Image Layout `1.0.0` directory after validating `oci-layout` and `index.json`.
    pub fn open(dir: &Path) -> Result<Self, DomainError> {
        let layout_bytes = fs::read(dir.join("oci-layout"))
            .map_err(|e| DomainError::Io(format!("read oci-layout: {e}")))?;
        let layout_val: serde_json::Value = serde_json::from_slice(&layout_bytes)
            .map_err(|e| DomainError::InvalidArgument(format!("parse oci-layout: {e}")))?;
        if layout_val["imageLayoutVersion"].as_str() != Some(OCI_LAYOUT_VERSION) {
            return Err(DomainError::InvalidArgument(format!(
                "unsupported imageLayoutVersion '{}' (expected '{OCI_LAYOUT_VERSION}')",
                layout_val["imageLayoutVersion"]
            )));
        }
        let store = Self {
            root: dir.to_path_buf(),
        };
        let _ = store.read_index()?;
        Ok(store)
    }

    fn blob_path(&self, digest: &str) -> Result<PathBuf, DomainError> {
        let (alg, hex_part) = validate_oci_digest(digest)?;
        Ok(self.root.join("blobs").join(alg).join(hex_part))
    }

    fn read_index(&self) -> Result<OciIndex, DomainError> {
        let bytes = fs::read(self.root.join("index.json"))
            .map_err(|e| DomainError::Io(format!("read index.json: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| DomainError::InvalidArgument(format!("parse index.json: {e}")))
    }

    fn write_index(&self, index: &OciIndex) -> Result<(), DomainError> {
        let bytes = serde_json::to_vec_pretty(index)
            .map_err(|e| DomainError::InvalidArgument(format!("serialize index.json: {e}")))?;
        fs::write(self.root.join("index.json"), bytes)
            .map_err(|e| DomainError::Io(format!("write index.json: {e}")))
    }

    /// Writes a content-addressed `sha256:` blob into `blobs/sha256/<hex>`.
    pub fn write_blob(&self, data: &[u8]) -> Result<OciDescriptor, DomainError> {
        let dig = sha256_digest(data);
        let p = self.blob_path(&dig)?;
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| DomainError::Io(format!("create blobs dir: {e}")))?;
        }
        fs::write(&p, data).map_err(|e| DomainError::Io(format!("write blob '{dig}': {e}")))?;
        Ok(OciDescriptor {
            media_type: "application/octet-stream".to_string(),
            digest: dig,
            size: data.len() as u64,
            annotations: None,
            artifact_type: None,
        })
    }

    /// Reads a blob by digest and verifies its content digest verbatim.
    pub fn read_blob_verified(&self, digest: &str) -> Result<Vec<u8>, DomainError> {
        let p = self.blob_path(digest)?;
        let bytes =
            fs::read(&p).map_err(|e| DomainError::Io(format!("read blob '{digest}': {e}")))?;
        verify_payload_digest(digest, &bytes)?;
        Ok(bytes)
    }

    /// Packs an OCI 1.1 artifact (and optional `subject` referrer) offline into the layout store.
    pub fn pack_artifact(
        &self,
        artifact_type: &str,
        subject: Option<OciDescriptor>,
        layers: &[OciLayerInput],
        annotations: BTreeMap<String, String>,
    ) -> Result<OciAttachResult, DomainError> {
        if let Some(ref subj) = subject {
            validate_oci_digest(&subj.digest)?;
        }
        let mut cfg_desc = self.write_blob(b"{}")?;
        cfg_desc.media_type = OCI_EMPTY_CONFIG_MEDIA_TYPE.to_string();

        let mut layer_descs = Vec::with_capacity(layers.len());
        let mut layer_digests = Vec::with_capacity(layers.len());
        for layer in layers {
            let mut desc = self.write_blob(&layer.data)?;
            desc.media_type = layer.media_type.clone();
            let mut anns = layer.annotations.clone();
            anns.insert(
                "org.ckodex.payload.sha384".to_string(),
                sha384_digest(&layer.data),
            );
            desc.annotations = Some(anns);
            layer_digests.push(desc.digest.clone());
            layer_descs.push(desc);
        }

        let manifest = OciManifest {
            schema_version: 2,
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            artifact_type: Some(artifact_type.to_string()),
            config: cfg_desc,
            layers: layer_descs,
            subject,
            annotations: if annotations.is_empty() {
                None
            } else {
                Some(annotations.clone())
            },
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|e| DomainError::InvalidArgument(format!("serialize manifest: {e}")))?;
        let manifest_sha384 = sha384_digest(&manifest_bytes);
        let mut mdesc = self.write_blob(&manifest_bytes)?;
        mdesc.media_type = OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string();
        mdesc.artifact_type = Some(artifact_type.to_string());
        if !annotations.is_empty() {
            mdesc.annotations = Some(annotations);
        }

        let mut index = self.read_index()?;
        let manifest_digest = mdesc.digest.clone();
        let manifest_size = mdesc.size;
        if !index.manifests.iter().any(|m| m.digest == manifest_digest) {
            index.manifests.push(mdesc);
            self.write_index(&index)?;
        }
        Ok(OciAttachResult {
            manifest_digest,
            manifest_sha384,
            manifest_size,
            layer_digests,
            referrers_applied: false,
        })
    }

    /// Verifies `oci-layout`, `index.json`, and every manifest/config/layer blob digest and size.
    pub fn verify_all(&self) -> Result<OciLayoutAudit, DomainError> {
        let index = self.read_index()?;
        let mut manifests_verified = 0usize;
        let mut blobs_verified = 0usize;
        let mut total_bytes = 0u64;
        let mut manifest_digests = Vec::new();

        for mdesc in &index.manifests {
            let mbytes = self.read_blob_verified(&mdesc.digest)?;
            if mbytes.len() as u64 != mdesc.size {
                return Err(DomainError::SlsaUnverified(format!(
                    "manifest size mismatch for {}: expected {}, got {}",
                    mdesc.digest,
                    mdesc.size,
                    mbytes.len()
                )));
            }
            total_bytes = total_bytes.saturating_add(mbytes.len() as u64);
            blobs_verified += 1;

            let manifest: OciManifest = serde_json::from_slice(&mbytes).map_err(|e| {
                DomainError::SlsaUnverified(format!("invalid manifest {}: {e}", mdesc.digest))
            })?;
            let cfg_bytes = self.read_blob_verified(&manifest.config.digest)?;
            if cfg_bytes.len() as u64 != manifest.config.size {
                return Err(DomainError::SlsaUnverified(format!(
                    "config size mismatch for {}",
                    manifest.config.digest
                )));
            }
            total_bytes = total_bytes.saturating_add(cfg_bytes.len() as u64);
            blobs_verified += 1;

            for layer in &manifest.layers {
                let lbytes = self.read_blob_verified(&layer.digest)?;
                if lbytes.len() as u64 != layer.size {
                    return Err(DomainError::SlsaUnverified(format!(
                        "layer size mismatch for {}",
                        layer.digest
                    )));
                }
                total_bytes = total_bytes.saturating_add(lbytes.len() as u64);
                blobs_verified += 1;
            }
            manifests_verified += 1;
            manifest_digests.push(mdesc.digest.clone());
        }

        Ok(OciLayoutAudit {
            manifests_verified,
            blobs_verified,
            total_bytes,
            manifest_digests,
        })
    }

    /// Verifies the layout offline, then pushes all blobs and manifests to `client`.
    pub fn push_to_registry(
        &self,
        client: &Cnsa2OrasClient,
        repo: &str,
    ) -> Result<Vec<String>, DomainError> {
        self.verify_all()?;
        let index = self.read_index()?;
        let mut pushed = Vec::new();
        for mdesc in &index.manifests {
            let mbytes = self.read_blob_verified(&mdesc.digest)?;
            let manifest: OciManifest = serde_json::from_slice(&mbytes)
                .map_err(|e| DomainError::InvalidArgument(format!("parse manifest: {e}")))?;
            let cfg_bytes = self.read_blob_verified(&manifest.config.digest)?;
            client.push_blob(repo, &cfg_bytes)?;
            for layer in &manifest.layers {
                let lbytes = self.read_blob_verified(&layer.digest)?;
                client.push_blob(repo, &lbytes)?;
            }
            let (dig, _, _, _) = client.push_manifest(repo, &mdesc.digest, &manifest)?;
            pushed.push(dig);
        }
        Ok(pushed)
    }

    /// Pulls a manifest (and optionally all OCI 1.1 referrers) into this local layout, verifying
    /// every blob digest verbatim before persisting.
    pub fn pull_from_registry(
        &self,
        client: &Cnsa2OrasClient,
        repo: &str,
        reference: &str,
        include_referrers: bool,
    ) -> Result<Vec<String>, DomainError> {
        let mut pulled = Vec::new();
        let (root_manifest, root_bytes, root_digest) = client.pull_manifest(repo, reference)?;
        self.store_manifest_and_blobs(client, repo, &root_manifest, &root_bytes)?;
        pulled.push(root_digest.clone());

        if include_referrers {
            let refs = client.discover_referrers(repo, &root_digest, None)?;
            for rdesc in &refs.manifests {
                let (rm, rb, rd) = client.pull_manifest(repo, &rdesc.digest)?;
                self.store_manifest_and_blobs(client, repo, &rm, &rb)?;
                pulled.push(rd);
            }
        }
        Ok(pulled)
    }

    fn store_manifest_and_blobs(
        &self,
        client: &Cnsa2OrasClient,
        repo: &str,
        manifest: &OciManifest,
        manifest_bytes: &[u8],
    ) -> Result<(), DomainError> {
        let cfg = client.pull_blob(repo, &manifest.config.digest)?;
        self.write_blob(&cfg)?;
        for layer in &manifest.layers {
            let data = client.pull_blob(repo, &layer.digest)?;
            self.write_blob(&data)?;
        }
        let mut mdesc = self.write_blob(manifest_bytes)?;
        mdesc.media_type = manifest.media_type.clone();
        mdesc.artifact_type = manifest.artifact_type.clone();
        mdesc.annotations = manifest.annotations.clone();
        let mut index = self.read_index()?;
        if !index.manifests.iter().any(|m| m.digest == mdesc.digest) {
            index.manifests.push(mdesc);
            self.write_index(&index)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::verify_offline_bundle_and_root_for_profile;
    use crate::tls::{Cnsa2TlsAcceptor, TlsServerConfigSpec};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P384_SHA384,
    };
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!(
                "ckx-oras-test-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|t| t.as_nanos())
                    .unwrap_or(0)
            ));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct MockState {
        blobs: BTreeMap<String, Vec<u8>>,
        manifests: BTreeMap<String, (Vec<u8>, String)>,
        referrers: BTreeMap<String, Vec<OciDescriptor>>,
        tamper_blob: Option<String>,
    }

    fn handle_oci_conn<S: Read + Write>(stream: &mut S, state: &Mutex<MockState>) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            let Ok(n) = stream.read(&mut buf) else { return };
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&raw[..head_end - 4]).into_owned();
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let mut cl = 0usize;
        let mut ct = String::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    cl = v.trim().parse::<usize>().unwrap_or(0);
                } else if k.trim().eq_ignore_ascii_case("content-type") {
                    ct = v.trim().to_string();
                }
            }
        }
        let mut body = raw[head_end..].to_vec();
        while body.len() < cl {
            let Ok(n) = stream.read(&mut buf) else { return };
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(cl);

        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let write_resp = |s: &mut S, status: &str, hdrs: &[(&str, String)], b: &[u8]| {
            let has_cl = hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
            let mut h = if has_cl {
                format!("HTTP/1.1 {status}\r\nConnection: close\r\n")
            } else {
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    b.len()
                )
            };
            for (k, v) in hdrs {
                h.push_str(&format!("{k}: {v}\r\n"));
            }
            h.push_str("\r\n");
            let _ = s.write_all(h.as_bytes());
            if method != "HEAD" && !b.is_empty() {
                let _ = s.write_all(b);
            }
            let _ = s.flush();
        };

        if method == "GET" && path == "/v2/" {
            write_resp(
                stream,
                "200 OK",
                &[("Docker-Distribution-Api-Version", "registry/2.0".into())],
                b"{}",
            );
            return;
        }
        if let Some((_, rest)) = path.split_once("/blobs/uploads/") {
            if method == "POST" && rest.is_empty() {
                write_resp(
                    stream,
                    "202 Accepted",
                    &[("Location", format!("{path}up-1"))],
                    b"",
                );
                return;
            }
            if method == "PUT" {
                let dig = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("digest="))
                    .unwrap_or("")
                    .to_string();
                let mut st = state.lock().unwrap();
                st.blobs.insert(dig.clone(), body);
                write_resp(
                    stream,
                    "201 Created",
                    &[("Docker-Content-Digest", dig)],
                    b"",
                );
                return;
            }
        }
        if let Some((_, dig)) = path.split_once("/blobs/") {
            let st = state.lock().unwrap();
            if let Some(data) = st.blobs.get(dig) {
                if method == "HEAD" {
                    write_resp(
                        stream,
                        "200 OK",
                        &[
                            ("Content-Length", data.len().to_string()),
                            ("Docker-Content-Digest", dig.to_string()),
                        ],
                        b"",
                    );
                } else {
                    let out = if st.tamper_blob.as_deref() == Some(dig) {
                        b"corrupted-payload".to_vec()
                    } else {
                        data.clone()
                    };
                    write_resp(
                        stream,
                        "200 OK",
                        &[
                            ("Content-Type", "application/octet-stream".into()),
                            ("Docker-Content-Digest", dig.to_string()),
                        ],
                        &out,
                    );
                }
            } else {
                write_resp(stream, "404 Not Found", &[], b"{}");
            }
            return;
        }
        if let Some((prefix, reference)) = path.split_once("/manifests/") {
            let repo = prefix.trim_start_matches("/v2/");
            if method == "PUT" {
                let dig = sha256_digest(&body);
                let mut st = state.lock().unwrap();
                let mut hdrs = vec![("Docker-Content-Digest", dig.clone())];
                st.manifests
                    .insert(format!("{repo}:{reference}"), (body.clone(), ct.clone()));
                st.manifests
                    .insert(format!("{repo}:{dig}"), (body.clone(), ct));
                if let Ok(m) = serde_json::from_slice::<OciManifest>(&body)
                    && let Some(subj) = m.subject
                {
                    let desc = OciDescriptor {
                        media_type: m.media_type,
                        digest: dig.clone(),
                        size: body.len() as u64,
                        annotations: m.annotations,
                        artifact_type: m.artifact_type,
                    };
                    st.referrers
                        .entry(format!("{repo}@{}", subj.digest))
                        .or_default()
                        .push(desc);
                    hdrs.push(("OCI-Subject", subj.digest));
                }
                write_resp(stream, "201 Created", &hdrs, b"");
                return;
            }
            if method == "GET" {
                let st = state.lock().unwrap();
                if let Some((mbytes, mct)) = st.manifests.get(&format!("{repo}:{reference}")) {
                    let dig = sha256_digest(mbytes);
                    write_resp(
                        stream,
                        "200 OK",
                        &[
                            ("Content-Type", mct.clone()),
                            ("Docker-Content-Digest", dig),
                        ],
                        mbytes,
                    );
                } else {
                    write_resp(stream, "404 Not Found", &[], b"{}");
                }
                return;
            }
        }
        if let Some((prefix, subj_digest)) = path.split_once("/referrers/") {
            let repo = prefix.trim_start_matches("/v2/");
            let st = state.lock().unwrap();
            let list = st
                .referrers
                .get(&format!("{repo}@{subj_digest}"))
                .cloned()
                .unwrap_or_default();
            let idx = OciIndex {
                schema_version: 2,
                media_type: OCI_IMAGE_INDEX_MEDIA_TYPE.to_string(),
                manifests: list,
                annotations: None,
            };
            let idx_bytes = serde_json::to_vec(&idx).unwrap();
            write_resp(
                stream,
                "200 OK",
                &[("Content-Type", OCI_IMAGE_INDEX_MEDIA_TYPE.into())],
                &idx_bytes,
            );
            return;
        }
        write_resp(stream, "404 Not Found", &[], b"{}");
    }

    #[test]
    fn cnsa2_oras_mtls_full_roundtrip_referrers_and_layout() {
        let dir = TestDir::new("mtls");
        let ca_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "CKX ORAS Test CA");
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);

        let srv_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "oras.internal");
        let srv_cert = srv_params.signed_by(&srv_kp, &ca_issuer).unwrap();

        let cli_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut cli_params = CertificateParams::new(vec!["runner".to_string()]).unwrap();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "runner.internal");
        let cli_cert = cli_params.signed_by(&cli_kp, &ca_issuer).unwrap();

        let ca_path = dir.0.join("ca.pem");
        let srv_cert_path = dir.0.join("srv.pem");
        let srv_key_path = dir.0.join("srv.key");
        let cli_cert_path = dir.0.join("cli.pem");
        let cli_key_path = dir.0.join("cli.key");
        fs::write(&ca_path, ca_cert.pem()).unwrap();
        fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
        fs::write(&srv_key_path, srv_kp.serialize_pem()).unwrap();
        fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        fs::write(&cli_key_path, cli_kp.serialize_pem()).unwrap();

        let acceptor = Arc::new(
            Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
                ca_path: ca_path.clone(),
                cert_path: srv_cert_path,
                key_path: srv_key_path,
                profile: Cnsa2TlsProfile::TransitionalX509,
                require_client_auth: true,
            })
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let state = Arc::new(Mutex::new(MockState::default()));
        let state_bg = Arc::clone(&state);

        let srv = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let acc = Arc::clone(&acceptor);
                        let st = Arc::clone(&state_bg);
                        workers.push(thread::spawn(move || {
                            if let Ok(mut tls) = acc.accept(tcp) {
                                handle_oci_conn(&mut tls, &st);
                                tls.close_gracefully();
                                let _ = tls.set_read_timeout(Some(Duration::from_millis(100)));
                                let mut drain = [0u8; 256];
                                let _ = tls.read(&mut drain);
                            }
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let mut cfg = OciTransportConfig::https(
            format!("https://{addr}"),
            Cnsa2TlsProfile::TransitionalX509,
            ca_path,
        );
        cfg.cert_path = Some(cli_cert_path);
        cfg.key_path = Some(cli_key_path);
        cfg.server_name = Some("localhost".to_string());
        let client = Cnsa2OrasClient::new(cfg).unwrap();

        client.ping().unwrap();

        let subject_res = client
            .push_artifact(
                "ckodex/platform",
                "v1.0.0",
                "application/vnd.ckodex.image.v1+json",
                &[OciLayerInput {
                    media_type: "application/octet-stream".to_string(),
                    data: b"binary-platform-payload".to_vec(),
                    annotations: BTreeMap::new(),
                }],
                BTreeMap::new(),
            )
            .unwrap();
        let subj_desc = OciDescriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            digest: subject_res.manifest_digest.clone(),
            size: subject_res.manifest_size,
            annotations: None,
            artifact_type: None,
        };

        let sbom_res = client
            .attach_referrer(
                "ckodex/platform",
                subj_desc.clone(),
                CYCLONEDX_ARTIFACT_TYPE,
                &[OciLayerInput {
                    media_type: CYCLONEDX_ARTIFACT_TYPE.to_string(),
                    data: br#"{"bomFormat":"CycloneDX","specVersion":"1.7"}"#.to_vec(),
                    annotations: BTreeMap::new(),
                }],
                BTreeMap::new(),
            )
            .unwrap();
        assert!(sbom_res.referrers_applied);

        let signer = MlDsa87Signer::from_seed([0x5A; 32]);
        let artifact_ref = format!("registry.internal/ckodex/platform@{}", subj_desc.digest);
        let receipt_res = client
            .attach_signed_receipt(
                "ckodex/platform",
                subj_desc.clone(),
                &signer,
                &artifact_ref,
                &OciLayerInput {
                    media_type: OSCAL_ARTIFACT_TYPE.to_string(),
                    data: b"oscal-1.2.3-results".to_vec(),
                    annotations: BTreeMap::new(),
                },
                BTreeMap::new(),
            )
            .unwrap();
        assert!(receipt_res.referrers_applied);

        // Unfiltered and client-filtered discovery
        let all_refs = client
            .discover_referrers("ckodex/platform", &subj_desc.digest, None)
            .unwrap();
        assert_eq!(all_refs.manifests.len(), 2);
        let cdx_only = client
            .discover_referrers(
                "ckodex/platform",
                &subj_desc.digest,
                Some(CYCLONEDX_ARTIFACT_TYPE),
            )
            .unwrap();
        assert_eq!(cdx_only.manifests.len(), 1);
        assert_eq!(cdx_only.manifests[0].digest, sbom_res.manifest_digest);

        // Pull signed receipt layer and verify offline against pinned root
        let (rm, _, _) = client
            .pull_manifest("ckodex/platform", &receipt_res.manifest_digest)
            .unwrap();
        let receipt_layer = rm
            .layers
            .iter()
            .find(|l| l.media_type == MLDSA87_RECEIPT_ARTIFACT_TYPE)
            .unwrap();
        let receipt_bytes = client
            .pull_blob("ckodex/platform", &receipt_layer.digest)
            .unwrap();
        let vk_bytes = hex::decode(signer.verifying_key_hex()).unwrap();
        let root_json = serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "profile": "CNSA2_TRANSITIONAL_X509_WITH_MLDSA87_AGILITY",
            "offlineOnly": true,
            "tufRequired": false,
            "tlogs": [{
                "baseUrl": "https://rekor.internal.corp",
                "hashAlgorithm": "SHA2_384",
                "publicKey": { "keyDetails": "PKIX_ECDSA_P384_SHA_384" }
            }],
            "certificateAuthorities": [{
                "uri": "https://fulcio.internal.corp",
                "subject": { "organization": "CKODEX Test", "commonName": "fulcio-test" }
            }],
            "timestampAuthorities": [{
                "uri": "https://tsa.internal.corp",
                "subject": { "organization": "CKODEX Test", "commonName": "tsa-test" }
            }],
            "trustedSigners": [{
                "algorithm": "ML-DSA-87",
                "verifyingKeySha384": sha384_hex(&vk_bytes)
            }]
        })
        .to_string();
        verify_offline_bundle_and_root_for_profile(
            &artifact_ref,
            &receipt_bytes,
            root_json.as_bytes(),
            true,
        )
        .unwrap();

        // Air-gapped OciLayoutStore pull -> verify -> pack -> push roundtrip
        let pulled_dir = dir.0.join("layout-pulled");
        let layout = OciLayoutStore::init(&pulled_dir).unwrap();
        let pulled = layout
            .pull_from_registry(&client, "ckodex/platform", &subj_desc.digest, true)
            .unwrap();
        assert_eq!(pulled.len(), 3);
        let audit = layout.verify_all().unwrap();
        assert_eq!(audit.manifests_verified, 3);

        // Tamper a blob inside the layout and assert verify_all fails closed
        let (_, hex_part) = validate_oci_digest(&subject_res.layer_digests[0]).unwrap();
        fs::write(pulled_dir.join("blobs/sha256").join(hex_part), b"tampered").unwrap();
        assert!(matches!(
            layout.verify_all(),
            Err(DomainError::SlsaUnverified(_))
        ));

        // Tampered blob on registry pull fails closed
        state.lock().unwrap().tamper_blob = Some(subject_res.layer_digests[0].clone());
        assert!(matches!(
            client.pull_blob("ckodex/platform", &subject_res.layer_digests[0]),
            Err(DomainError::SlsaUnverified(_))
        ));

        stop.store(true, Ordering::SeqCst);
        let _ = srv.join();
    }

    #[test]
    fn negative_transport_and_validation_checks_fail_closed() {
        assert!(matches!(
            Cnsa2OrasClient::new(OciTransportConfig::loopback_http(
                "http://registry.internal.corp:5000"
            )),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        assert!(matches!(
            Cnsa2OrasClient::new(OciTransportConfig::loopback_http("tcp://127.0.0.1:5000")),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        assert!(matches!(
            Cnsa2OrasClient::new(OciTransportConfig::loopback_http(
                "http://user:pass@127.0.0.1:5000"
            )),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        assert!(matches!(
            Cnsa2OrasClient::new(OciTransportConfig {
                endpoint: "https://registry.internal.corp:5000".to_string(),
                profile: Cnsa2TlsProfile::Strict,
                ca_path: None,
                cert_path: None,
                key_path: None,
                server_name: None,
                bearer_token: None,
                timeout: Duration::from_secs(5),
            }),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        assert!(validate_oci_repo("../escape").is_err());
        assert!(validate_oci_repo("BadUpper/repo").is_err());
        assert!(validate_oci_digest("sha256:../../etc/passwd").is_err());
        assert!(validate_oci_reference("bad\r\ntag").is_err());
        assert_eq!(
            percent_encode_query_value("application/vnd.cyclonedx+json"),
            "application%2Fvnd.cyclonedx%2Bjson"
        );
        for bad_head in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: +4".as_slice(),
            b"HTTP/1.1 200 OK\nContent-Length: 0".as_slice(),
            b"HTTP/1.1 200 OK\rContent-Length: 0".as_slice(),
            b"HTTP/2.0 200 OK\r\nContent-Length: 0".as_slice(),
            b"HTTP/1.1 20 OK\r\nContent-Length: 0".as_slice(),
        ] {
            assert!(
                parse_status_and_headers(bad_head).is_err(),
                "expected framing error for {:?}",
                String::from_utf8_lossy(bad_head)
            );
        }
    }
}
