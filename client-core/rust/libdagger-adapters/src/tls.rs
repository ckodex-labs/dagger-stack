#![forbid(unsafe_code)]
//! Real Sovereign CNSA 2.0 TLS 1.3 (`aws-lc-rs`) transport adapter.
//!
//! Enforces:
//! - Protocol: `TLSv1.3` ONLY (zero TLS 1.2)
//! - Cipher suite: `TLS_AES_256_GCM_SHA384` ONLY
//! - Key Exchange: `MLKEM1024` (strict) or `MLKEM1024` + `SecP384r1MLKEM1024` (transitional X.509)
//! - Signatures: `ML-DSA-87` (strict) or `ML-DSA-87` + `ECDSA-P384-SHA384` / `RSA-PSS-SHA384/512`
//! - Post-handshake assertions confirming negotiated protocol, cipher suite, and KEX group
//!   before transmitting any HTTP/GraphQL payload.

use std::collections::HashMap;
use std::io::{BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, ConnectionCommon, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};
use rustls_pki_types::pem::PemObject;

use crate::http::{
    CANCEL_POLL_SLICE, HttpCancel, HttpTarget, WireScopeHeaders, connect_tcp_bounded,
    execute_http1_graphql_scoped_with_deadline, execute_http1_graphql_with_deadline,
    has_crlf_or_nul, split_host_and_port,
};
use crate::pki_guard::TrustStoreGuard;
use libdagger_domain::DomainError;
use zeroize::Zeroizing;

/// Selects the active CNSA 2.0 TLS verification posture matching `dagger_crypto_profile_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cnsa2TlsProfile {
    /// Strict CNSA 2.0: `MLKEM1024` KEX and `ML-DSA-87` peer certificate signatures only.
    Strict,
    /// Transitional X.509 derogation: `MLKEM1024` / `SecP384r1MLKEM1024` + `ECDSA-P384-SHA384` / `RSA >= 3072`.
    TransitionalX509,
}

static STRICT_CIPHER_SUITES: &[rustls::SupportedCipherSuite] =
    &[rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];

static STRICT_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] =
    &[rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];

static TRANSITIONAL_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
    rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024,
];

static STRICT_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ML_DSA_87],
    mapping: &[(SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87])],
};

static TRANSITIONAL_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki::aws_lc_rs::ML_DSA_87,
        webpki::aws_lc_rs::ECDSA_P384_SHA384,
        webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    ],
    mapping: &[
        (SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87]),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
        ),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
    ],
};

/// Builds a custom `rustls` [`CryptoProvider`] backed by `aws-lc-rs` restricted exclusively
/// to CKODEX CNSA 2.0 primitives (zero `ring`, zero `TLS 1.2`, zero 256-bit ECC).
#[must_use]
pub fn cnsa2_crypto_provider(profile: Cnsa2TlsProfile) -> CryptoProvider {
    let base = rustls::crypto::aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: STRICT_CIPHER_SUITES.to_vec(),
        kx_groups: match profile {
            Cnsa2TlsProfile::Strict => STRICT_KX_GROUPS.to_vec(),
            Cnsa2TlsProfile::TransitionalX509 => TRANSITIONAL_KX_GROUPS.to_vec(),
        },
        signature_verification_algorithms: match profile {
            Cnsa2TlsProfile::Strict => STRICT_SIG_ALGS,
            Cnsa2TlsProfile::TransitionalX509 => TRANSITIONAL_SIG_ALGS,
        },
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    }
}

/// Parsed `tls://` or `https://` Dagger engine connection configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsEngineConfig {
    pub host_port: String,
    pub server_name: String,
    pub path: String,
    pub ca_path: Option<PathBuf>,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
}

impl TlsEngineConfig {
    /// Parses `tls://HOST:PORT?ca_path=...&cert_path=...&key_path=...&server_name=...`
    /// or `https://HOST:PORT/path?...`, rejecting plaintext `tcp://`.
    pub fn parse_uri(uri: &str, ca_pem_override: Option<&str>) -> Result<Self, DomainError> {
        if has_crlf_or_nul(uri) {
            return Err(DomainError::InvalidArgument(
                "TLS engine URI contains CRLF or NUL".to_string(),
            ));
        }
        if let Some(ov) = ca_pem_override
            && has_crlf_or_nul(ov)
        {
            return Err(DomainError::InvalidArgument(
                "ca_pem_override contains CRLF or NUL".to_string(),
            ));
        }
        if uri.starts_with("tcp://") {
            return Err(DomainError::CryptoPolicyViolation(
                "plaintext tcp:// transport is forbidden".to_string(),
            ));
        }

        let (rest, default_path) = if let Some(r) = uri.strip_prefix("tls://") {
            (r, "/query")
        } else if let Some(r) = uri.strip_prefix("https://") {
            (r, "/query")
        } else {
            return Err(DomainError::InvalidArgument(format!(
                "expected tls:// or https:// URI, got '{uri}'"
            )));
        };

        let (authority_and_path, query) = match rest.split_once('?') {
            Some((a, q)) => (a, q),
            None => (rest, ""),
        };

        let (host_port, path) = match authority_and_path.find('/') {
            Some(idx) => {
                let hp = &authority_and_path[..idx];
                let p = &authority_and_path[idx..];
                (hp, if p.is_empty() { default_path } else { p })
            }
            None => (authority_and_path, default_path),
        };

        let (host, port) = split_host_and_port(host_port, 0)?;
        if port == 0 {
            return Err(DomainError::InvalidArgument(format!(
                "TLS engine URI must contain host:port, got '{uri}'"
            )));
        }
        let host_only = host.trim_start_matches('[').trim_end_matches(']');

        let mut params = HashMap::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                return Err(DomainError::InvalidArgument(format!(
                    "malformed query parameter '{pair}' in TLS engine URI"
                )));
            };
            if k.is_empty() {
                return Err(DomainError::InvalidArgument(
                    "empty query parameter key in TLS engine URI".to_string(),
                ));
            }
            if params.insert(k.to_string(), v.to_string()).is_some() {
                return Err(DomainError::InvalidArgument(format!(
                    "duplicate query parameter '{k}' in TLS engine URI"
                )));
            }
        }

        let ca_path = ca_pem_override
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                params
                    .get("ca_path")
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });
        let cert_path = params
            .get("cert_path")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let key_path = params
            .get("key_path")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let server_name = params
            .get("server_name")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| host_only.to_string());

        Ok(Self {
            host_port: format!("{host}:{port}"),
            server_name,
            path: path.to_string(),
            ca_path,
            cert_path,
            key_path,
        })
    }
}

pub(crate) fn load_certs_from_bytes(
    bytes: &[u8],
    label: &str,
) -> Result<Vec<CertificateDer<'static>>, DomainError> {
    let mut rd = BufReader::new(bytes);
    let list = CertificateDer::pem_reader_iter(&mut rd)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DomainError::Io(format!("parse PEM certs '{label}': {e}")))?;
    if list.is_empty() {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "PEM certificate file '{label}' contained zero certificates"
        )));
    }
    Ok(list)
}

pub(crate) fn load_certs(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>, DomainError> {
    let bytes = std::fs::read(path)
        .map_err(|e| DomainError::Io(format!("open cert '{}': {e}", path.display())))?;
    load_certs_from_bytes(&bytes, &path.display().to_string())
}

pub(crate) fn load_private_key_from_bytes(
    bytes: &[u8],
    label: &str,
) -> Result<PrivateKeyDer<'static>, DomainError> {
    let mut rd = BufReader::new(bytes);
    PrivateKeyDer::from_pem_reader(&mut rd)
        .map(Some)
        .or_else(|e| {
            if matches!(e, rustls_pki_types::pem::Error::NoItemsFound) {
                Ok(None)
            } else {
                Err(e)
            }
        })
        .map_err(|e| DomainError::Io(format!("parse PEM key '{label}': {e}")))?
        .ok_or_else(|| {
            DomainError::CryptoPolicyViolation(format!("no private key found in '{label}'"))
        })
}

pub(crate) fn load_private_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>, DomainError> {
    let bytes = std::fs::read(path)
        .map_err(|e| DomainError::Io(format!("open key '{}': {e}", path.display())))?;
    load_private_key_from_bytes(&bytes, &path.display().to_string())
}

/// Negotiated TLS 1.3 telemetry returned after post-handshake validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedTlsInfo {
    pub protocol: ProtocolVersion,
    pub cipher_suite: CipherSuite,
    pub kx_group: NamedGroup,
}

/// Enforces CNSA 2.0 SubjectPublicKeyInfo (SPKI) algorithm and key-size requirements on a
/// DER-encoded X.509 certificate:
/// - `Strict`: ONLY `ML-DSA-87` (`2.16.840.1.101.3.4.3.19`).
/// - `TransitionalX509`: `ML-DSA-87`, `ECDSA` on `secp384r1` (`1.3.132.0.34`), or `RSA` with
///   modulus `>= 3072` bits. Rejects `P-256`, `Ed25519`, `X25519`, `RSA < 3072`, and all other keys.
pub fn verify_cert_spki_cnsa2(
    cert_der: &[u8],
    profile: Cnsa2TlsProfile,
) -> Result<(), DomainError> {
    const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

    let bad = |msg: &str| DomainError::CryptoPolicyViolation(format!("CNSA 2.0 SPKI check: {msg}"));
    let (cert_tag, cert_seq, _) = read_der_tlv(cert_der).ok_or_else(|| bad("invalid cert DER"))?;
    if cert_tag != 0x30 {
        return Err(bad("certificate is not a SEQUENCE"));
    }
    let (tbs_tag, mut cur, _) = read_der_tlv(cert_seq).ok_or_else(|| bad("invalid TBS DER"))?;
    if tbs_tag != 0x30 {
        return Err(bad("TBSCertificate is not a SEQUENCE"));
    }
    if let Some(&0xA0) = cur.first() {
        let (_, _, rest) = read_der_tlv(cur).ok_or_else(|| bad("invalid TBS version"))?;
        cur = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject.
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, rest) = read_der_tlv(cur).ok_or_else(|| bad("truncated TBSCertificate"))?;
        if tag != expected_tag {
            return Err(bad("unexpected TBSCertificate field tag"));
        }
        cur = rest;
    }
    let (spki_tag, spki_val, _) =
        read_der_tlv(cur).ok_or_else(|| bad("missing subjectPublicKeyInfo"))?;
    if spki_tag != 0x30 {
        return Err(bad("subjectPublicKeyInfo is not a SEQUENCE"));
    }
    let (alg_tag, alg_val, spki_rest) =
        read_der_tlv(spki_val).ok_or_else(|| bad("missing SPKI AlgorithmIdentifier"))?;
    if alg_tag != 0x30 {
        return Err(bad("SPKI AlgorithmIdentifier is not a SEQUENCE"));
    }
    let (oid_tag, oid_bytes, alg_params) =
        read_der_tlv(alg_val).ok_or_else(|| bad("missing SPKI algorithm OID"))?;
    if oid_tag != 0x06 {
        return Err(bad("SPKI algorithm identifier is not an OID"));
    }

    if oid_bytes == OID_ML_DSA_87 {
        return Ok(());
    }
    if profile == Cnsa2TlsProfile::Strict {
        return Err(bad(
            "strict CNSA 2.0 profile requires ML-DSA-87 certificate SPKI",
        ));
    }

    if oid_bytes == OID_EC_PUBLIC_KEY {
        let (curve_tag, curve_oid, _) =
            read_der_tlv(alg_params).ok_or_else(|| bad("EC SPKI missing named curve OID"))?;
        if curve_tag != 0x06 || curve_oid != OID_SECP384R1 {
            return Err(bad(
                "transitional CNSA 2.0 EC SPKI requires secp384r1 (P-384); other curves rejected",
            ));
        }
        return Ok(());
    }

    if oid_bytes == OID_RSA_ENCRYPTION || oid_bytes == OID_RSASSA_PSS {
        let (bit_tag, bit_val, _) =
            read_der_tlv(spki_rest).ok_or_else(|| bad("RSA SPKI missing BIT STRING key"))?;
        if bit_tag != 0x03 || bit_val.first() != Some(&0x00) {
            return Err(bad("invalid RSA subjectPublicKey BIT STRING"));
        }
        let (rsa_tag, rsa_seq, _) =
            read_der_tlv(&bit_val[1..]).ok_or_else(|| bad("invalid RSAPublicKey SEQUENCE"))?;
        if rsa_tag != 0x30 {
            return Err(bad("RSAPublicKey is not a SEQUENCE"));
        }
        let (mod_tag, mod_bytes, _) =
            read_der_tlv(rsa_seq).ok_or_else(|| bad("RSAPublicKey missing modulus"))?;
        if mod_tag != 0x02 {
            return Err(bad("RSAPublicKey modulus is not an INTEGER"));
        }
        let first_nz = mod_bytes.iter().position(|&b| b != 0);
        let Some(idx) = first_nz else {
            return Err(bad("RSA modulus is zero"));
        };
        let trimmed = &mod_bytes[idx..];
        let bits = (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize);
        if bits < 3072 {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "CNSA 2.0 SPKI check: RSA modulus {bits} bits < required 3072 bits"
            )));
        }
        return Ok(());
    }

    Err(bad("unsupported or forbidden SPKI algorithm OID"))
}

fn build_root_store(
    ca_certs: Vec<CertificateDer<'static>>,
    profile: Cnsa2TlsProfile,
) -> Result<RootCertStore, DomainError> {
    TrustStoreGuard::verify_der_certs(&ca_certs)?;
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        verify_cert_spki_cnsa2(cert.as_ref(), profile)?;
        root_store.add(cert).map_err(|e| {
            DomainError::CryptoPolicyViolation(format!("invalid CA certificate: {e}"))
        })?;
    }
    Ok(root_store)
}

fn verify_cnsa2_handshake(
    proto: Option<ProtocolVersion>,
    suite: Option<CipherSuite>,
    kx: Option<NamedGroup>,
    profile: Cnsa2TlsProfile,
) -> Result<NegotiatedTlsInfo, DomainError> {
    if proto != Some(ProtocolVersion::TLSv1_3) {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "negotiated TLS protocol {proto:?} != TLSv1_3"
        )));
    }
    if suite != Some(CipherSuite::TLS13_AES_256_GCM_SHA384) {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "negotiated cipher suite {suite:?} != TLS13_AES_256_GCM_SHA384"
        )));
    }
    let kx_ok = match profile {
        Cnsa2TlsProfile::Strict => kx == Some(NamedGroup::MLKEM1024),
        Cnsa2TlsProfile::TransitionalX509 => {
            matches!(
                kx,
                Some(NamedGroup::MLKEM1024 | NamedGroup::secp384r1MLKEM1024)
            )
        }
    };
    if !kx_ok {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "negotiated KEX group {kx:?} violates CNSA 2.0 policy"
        )));
    }
    let Some(kx_group) = kx else {
        return Err(DomainError::CryptoPolicyViolation(
            "missing negotiated KEX group".to_string(),
        ));
    };
    Ok(NegotiatedTlsInfo {
        protocol: ProtocolVersion::TLSv1_3,
        cipher_suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        kx_group,
    })
}

pub(crate) fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    // High-tag-number form is unused in standard X.509 TBS / SAN structures.
    if (tag & 0x1f) == 0x1f {
        return None;
    }
    let &len_byte = data.get(1)?;
    let (len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || data.len() < 2 + num_octets {
            return None;
        }
        let mut acc = 0usize;
        for &b in &data[2..2 + num_octets] {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    let val = data.get(header_len..end)?;
    let rest = data.get(end..)?;
    Some((tag, val, rest))
}

/// Strictly parses a DER-encoded X.509v3 certificate's `subjectAltName` (`2.5.29.17`)
/// extension and returns the SPIFFE URI SAN (`[6] IA5String`, tag `0x86`) ONLY if
/// exactly one `spiffe://` URI SAN is present. Never inspects CN/Org fields.
#[must_use]
pub fn extract_spiffe_uri_san(cert_der: &[u8]) -> Option<String> {
    let (cert_tag, cert_seq, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut cur, _) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional [0] EXPLICIT version
    if let Some(&0xA0) = cur.first() {
        let (_, _, rest) = read_der_tlv(cur)?;
        cur = rest;
    }

    // Required TBSCertificate fields before extensions:
    // serialNumber (0x02), signature (0x30), issuer (0x30), validity (0x30),
    // subject (0x30), subjectPublicKeyInfo (0x30).
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, rest) = read_der_tlv(cur)?;
        if tag != expected_tag {
            return None;
        }
        cur = rest;
    }

    let mut spiffe_uris: Vec<String> = Vec::new();
    while !cur.is_empty() {
        let (tag, val, rest) = read_der_tlv(cur)?;
        cur = rest;
        match tag {
            0x81 | 0x82 => {}
            0xA3 => {
                let (exts_tag, mut exts_cur, _) = read_der_tlv(val)?;
                if exts_tag != 0x30 {
                    return None;
                }
                while !exts_cur.is_empty() {
                    let (ext_tag, ext_val, exts_rest) = read_der_tlv(exts_cur)?;
                    exts_cur = exts_rest;
                    if ext_tag != 0x30 {
                        return None;
                    }
                    let (oid_tag, oid_bytes, mut ext_cur) = read_der_tlv(ext_val)?;
                    if oid_tag != 0x06 {
                        return None;
                    }
                    // id-ce-subjectAltName = 2.5.29.17 -> DER value 55 1D 11
                    if oid_bytes != [0x55, 0x1d, 0x11] {
                        continue;
                    }
                    if let Some(&0x01) = ext_cur.first() {
                        let (_, _, after_crit) = read_der_tlv(ext_cur)?;
                        ext_cur = after_crit;
                    }
                    let (oct_tag, oct_val, _) = read_der_tlv(ext_cur)?;
                    if oct_tag != 0x04 {
                        return None;
                    }
                    let (gn_tag, mut gn_cur, _) = read_der_tlv(oct_val)?;
                    if gn_tag != 0x30 {
                        return None;
                    }
                    while !gn_cur.is_empty() {
                        let (name_tag, name_val, gn_rest) = read_der_tlv(gn_cur)?;
                        gn_cur = gn_rest;
                        if name_tag == 0x86
                            && let Ok(uri) = std::str::from_utf8(name_val)
                            && uri.starts_with("spiffe://")
                        {
                            spiffe_uris.push(uri.to_string());
                        }
                    }
                }
            }
            _ => return None,
        }
    }

    if spiffe_uris.len() == 1 {
        spiffe_uris.pop()
    } else {
        None
    }
}

/// Filesystem PKI paths and profile for a CNSA 2.0 TLS 1.3 server acceptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsServerConfigSpec {
    pub ca_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub profile: Cnsa2TlsProfile,
    pub require_client_auth: bool,
}

fn drive_handshake_bounded<D>(
    conn: &mut ConnectionCommon<D>,
    sock: &mut TcpStream,
    hs_deadline: Instant,
    cancel: HttpCancel<'_>,
    label: &str,
) -> Result<(), DomainError> {
    let orig_read_timeout = sock.read_timeout().ok().flatten();
    let orig_write_timeout = sock.write_timeout().ok().flatten();
    let res = drive_handshake_bounded_inner(conn, sock, hs_deadline, cancel, label);
    let _ = sock.set_read_timeout(orig_read_timeout);
    let _ = sock.set_write_timeout(orig_write_timeout);
    res
}

fn drive_handshake_bounded_inner<D>(
    conn: &mut ConnectionCommon<D>,
    sock: &mut TcpStream,
    hs_deadline: Instant,
    cancel: HttpCancel<'_>,
    label: &str,
) -> Result<(), DomainError> {
    while conn.is_handshaking() || conn.wants_write() {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let remaining = hs_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DomainError::Io("TLS 1.3 handshake timed out".to_string()));
        }
        let slice = CANCEL_POLL_SLICE.min(remaining);
        sock.set_read_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        sock.set_write_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        if conn.wants_write() {
            match conn.write_tls(sock) {
                Ok(0) => {
                    return Err(DomainError::CryptoPolicyViolation(format!(
                        "{label} failed closed: write returned 0 bytes"
                    )));
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(e) => {
                    return Err(DomainError::CryptoPolicyViolation(format!(
                        "{label} failed closed: {e}"
                    )));
                }
            }
        }
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        if Instant::now() >= hs_deadline {
            return Err(DomainError::Io("TLS 1.3 handshake timed out".to_string()));
        }
        if conn.is_handshaking() && conn.wants_read() {
            match conn.read_tls(sock) {
                Ok(0) => {
                    return Err(DomainError::CryptoPolicyViolation(format!(
                        "{label} failed closed: unexpected EOF"
                    )));
                }
                Ok(_) => {
                    if let Err(e) = conn.process_new_packets() {
                        return Err(DomainError::CryptoPolicyViolation(format!(
                            "{label} failed closed: {e}"
                        )));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(DomainError::CryptoPolicyViolation(format!(
                        "{label} failed closed: {e}"
                    )));
                }
            }
        }
    }
    if cancel.is_cancelled() {
        return Err(DomainError::Cancelled);
    }
    if Instant::now() >= hs_deadline {
        return Err(DomainError::Io("TLS 1.3 handshake timed out".to_string()));
    }
    Ok(())
}

fn flush_close_notify_bounded<D>(conn: &mut ConnectionCommon<D>, sock: &mut TcpStream) {
    conn.send_close_notify();
    let dl = Instant::now() + Duration::from_millis(250);
    while conn.wants_write() {
        let rem = dl.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        if sock
            .set_write_timeout(Some(CANCEL_POLL_SLICE.min(rem)))
            .is_err()
        {
            break;
        }
        match conn.write_tls(sock) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
}

struct BoundedTlsStream<'a> {
    conn: ClientConnection,
    sock: TcpStream,
    cancel: HttpCancel<'a>,
    deadline: Option<Instant>,
}

impl<'a> BoundedTlsStream<'a> {
    fn from_stream_owned(
        stream: StreamOwned<ClientConnection, TcpStream>,
        cancel: HttpCancel<'a>,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            conn: stream.conn,
            sock: stream.sock,
            cancel,
            deadline,
        }
    }

    fn check_and_slice(&self) -> std::io::Result<Duration> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::new(ErrorKind::TimedOut, "cancelled"));
        }
        match self.deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        "deadline exceeded",
                    ));
                }
                Ok(CANCEL_POLL_SLICE.min(rem))
            }
            None => Ok(CANCEL_POLL_SLICE),
        }
    }

    fn flush_pending_tls(&mut self) -> std::io::Result<()> {
        while self.conn.wants_write() {
            let slice = self.check_and_slice()?;
            self.sock.set_write_timeout(Some(slice))?;
            match self.conn.write_tls(&mut self.sock) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        ErrorKind::WriteZero,
                        "TLS write returned 0 bytes",
                    ));
                }
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Read for BoundedTlsStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.conn.reader().read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            self.flush_pending_tls()?;
            let slice = self.check_and_slice()?;
            self.sock.set_read_timeout(Some(slice))?;
            match self.conn.read_tls(&mut self.sock) {
                Ok(0) => {
                    let _ = self.conn.process_new_packets();
                    return self.conn.reader().read(buf);
                }
                Ok(_) => {
                    self.conn
                        .process_new_packets()
                        .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Write for BoundedTlsStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.flush_pending_tls()?;
        let _ = self.check_and_slice()?;
        let n = self.conn.writer().write(buf)?;
        if let Err(e) = self.flush_pending_tls()
            && !matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
            )
        {
            return Err(e);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.conn.writer().flush()?;
        self.flush_pending_tls()?;
        self.sock.flush()
    }
}

fn stream_flush_pending_tls<D>(
    conn: &mut ConnectionCommon<D>,
    sock: &mut TcpStream,
) -> std::io::Result<()> {
    while conn.wants_write() {
        match conn.write_tls(sock) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "TLS write returned 0 bytes",
                ));
            }
            Ok(_) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn stream_read_nonblocking_safe<D>(
    conn: &mut ConnectionCommon<D>,
    sock: &mut TcpStream,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    loop {
        match conn.reader().read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        // Best-effort flush of queued TLS handshake/ticket/alert bytes without failing reads.
        if conn.wants_write() {
            let _ = stream_flush_pending_tls(conn, sock);
        }
        match conn.read_tls(sock) {
            Ok(0) => {
                let _ = conn.process_new_packets();
                return match conn.reader().read(buf) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => Err(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading TLS record",
                    )),
                    other => other,
                };
            }
            Ok(_) => {
                conn.process_new_packets()
                    .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
            }
            Err(e) => return Err(e),
        }
    }
}

fn stream_write_nonblocking_safe<D>(
    conn: &mut ConnectionCommon<D>,
    sock: &mut TcpStream,
    buf: &[u8],
) -> std::io::Result<usize> {
    // Drain previously buffered ciphertext before accepting new plaintext so a retry
    // after WouldBlock never duplicates records already inside `conn`.
    stream_flush_pending_tls(conn, sock)?;
    let n = conn.writer().write(buf)?;
    if let Err(e) = stream_flush_pending_tls(conn, sock)
        && !matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        )
    {
        return Err(e);
    }
    Ok(n)
}

fn stream_flush_nonblocking_safe<D>(
    conn: &mut ConnectionCommon<D>,
    sock: &mut TcpStream,
) -> std::io::Result<()> {
    conn.writer().flush()?;
    stream_flush_pending_tls(conn, sock)?;
    sock.flush()
}

/// Verified server-side CNSA 2.0 TLS 1.3 mTLS stream carrying negotiated parameters
/// and the single authenticated SPIFFE X.509-SVID URI SAN (if client auth presented one).
pub struct Cnsa2TlsServerStream {
    inner: StreamOwned<ServerConnection, TcpStream>,
    negotiated: NegotiatedTlsInfo,
    peer_spiffe_id: Option<String>,
}

impl Cnsa2TlsServerStream {
    #[must_use]
    pub fn negotiated(&self) -> NegotiatedTlsInfo {
        self.negotiated
    }

    #[must_use]
    pub fn peer_spiffe_id(&self) -> Option<&str> {
        self.peer_spiffe_id.as_deref()
    }

    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.conn.alpn_protocol()
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        self.inner.sock.set_nonblocking(nonblocking)
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        self.inner.sock.set_read_timeout(dur)
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        self.inner.sock.set_write_timeout(dur)
    }

    pub fn read_timeout(&self) -> std::io::Result<Option<Duration>> {
        self.inner.sock.read_timeout()
    }

    pub fn write_timeout(&self) -> std::io::Result<Option<Duration>> {
        self.inner.sock.write_timeout()
    }

    pub fn has_pending_write(&self) -> bool {
        self.inner.conn.wants_write()
    }

    pub fn close_gracefully(&mut self) {
        flush_close_notify_bounded(&mut self.inner.conn, &mut self.inner.sock);
    }
}

impl Read for Cnsa2TlsServerStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        stream_read_nonblocking_safe(&mut self.inner.conn, &mut self.inner.sock, buf)
    }
}

impl Write for Cnsa2TlsServerStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        stream_write_nonblocking_safe(&mut self.inner.conn, &mut self.inner.sock, buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        stream_flush_nonblocking_safe(&mut self.inner.conn, &mut self.inner.sock)
    }
}

pub(crate) fn build_server_config_from_der(
    ca_certs: Vec<CertificateDer<'static>>,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    profile: Cnsa2TlsProfile,
    require_client_auth: bool,
) -> Result<Arc<ServerConfig>, DomainError> {
    let root_store = build_root_store(ca_certs, profile)?;
    for cert in &cert_chain {
        verify_cert_spki_cnsa2(cert.as_ref(), profile)?;
    }
    let provider = Arc::new(cnsa2_crypto_provider(profile));
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| DomainError::CryptoPolicyViolation(format!("TLS 1.3 server error: {e}")))?;

    let mut cfg = if require_client_auth {
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| {
            DomainError::CryptoPolicyViolation(format!("mTLS client verifier error: {e}"))
        })?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, key)
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
    }
    .map_err(|e| DomainError::CryptoPolicyViolation(format!("server cert/key error: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Real CNSA 2.0 TLS 1.3 (`rustls` + `aws-lc-rs`) mTLS server acceptor.
pub struct Cnsa2TlsAcceptor {
    server_config: Arc<RwLock<Arc<ServerConfig>>>,
    profile: Cnsa2TlsProfile,
}

impl Cnsa2TlsAcceptor {
    pub fn from_spec(spec: &TlsServerConfigSpec) -> Result<Self, DomainError> {
        let ca_certs = load_certs(&spec.ca_path)?;
        let cert_chain = load_certs(&spec.cert_path)?;
        let key = load_private_key(&spec.key_path)?;
        Self::from_der(
            ca_certs,
            cert_chain,
            key,
            spec.profile,
            spec.require_client_auth,
        )
    }

    pub fn from_der(
        ca_certs: Vec<CertificateDer<'static>>,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        profile: Cnsa2TlsProfile,
        require_client_auth: bool,
    ) -> Result<Self, DomainError> {
        let cfg =
            build_server_config_from_der(ca_certs, cert_chain, key, profile, require_client_auth)?;
        Ok(Self {
            server_config: Arc::new(RwLock::new(cfg)),
            profile,
        })
    }

    /// Creates an acceptor wired to an atomically swappable `ServerConfig` lock
    /// (used by [`crate::spiffe::RotatingSvidSource`]).
    #[must_use]
    pub(crate) fn from_shared(
        server_config: Arc<RwLock<Arc<ServerConfig>>>,
        profile: Cnsa2TlsProfile,
    ) -> Self {
        Self {
            server_config,
            profile,
        }
    }

    /// Completes the TLS 1.3 handshake, enforces CNSA 2.0 protocol/cipher/KEX invariants,
    /// and extracts the leaf peer certificate's SPIFFE URI SAN.
    pub fn accept(&self, tcp: TcpStream) -> Result<Cnsa2TlsServerStream, DomainError> {
        let active_cfg = Arc::clone(
            &self
                .server_config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let conn = ServerConnection::new(active_cfg).map_err(|e| {
            DomainError::CryptoPolicyViolation(format!("TLS server init failed: {e}"))
        })?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        let hs_deadline = Instant::now() + Duration::from_secs(15);
        drive_handshake_bounded(
            &mut tls_stream.conn,
            &mut tls_stream.sock,
            hs_deadline,
            HttpCancel::default(),
            "TLS 1.3 accept",
        )?;

        let negotiated = verify_cnsa2_handshake(
            tls_stream.conn.protocol_version(),
            tls_stream.conn.negotiated_cipher_suite().map(|c| c.suite()),
            tls_stream
                .conn
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            self.profile,
        )?;

        if let Some(chain) = tls_stream.conn.peer_certificates() {
            for cert in chain {
                verify_cert_spki_cnsa2(cert.as_ref(), self.profile)?;
            }
        }

        let peer_spiffe_id = tls_stream
            .conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|leaf| extract_spiffe_uri_san(leaf.as_ref()));

        Ok(Cnsa2TlsServerStream {
            inner: tls_stream,
            negotiated,
            peer_spiffe_id,
        })
    }
}

/// Verified client-side CNSA 2.0 TLS 1.3 stream exposing ALPN & non-blocking duplex controls
/// without requiring downstream services to depend directly on `rustls`.
pub struct Cnsa2TlsClientStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
    negotiated: NegotiatedTlsInfo,
}

impl Cnsa2TlsClientStream {
    #[must_use]
    pub fn negotiated(&self) -> NegotiatedTlsInfo {
        self.negotiated
    }

    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.conn.alpn_protocol()
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        self.inner.sock.set_nonblocking(nonblocking)
    }

    pub fn has_pending_write(&self) -> bool {
        self.inner.conn.wants_write()
    }

    pub fn close_gracefully(&mut self) {
        flush_close_notify_bounded(&mut self.inner.conn, &mut self.inner.sock);
    }
}

impl Read for Cnsa2TlsClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        stream_read_nonblocking_safe(&mut self.inner.conn, &mut self.inner.sock, buf)
    }
}

impl Write for Cnsa2TlsClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        stream_write_nonblocking_safe(&mut self.inner.conn, &mut self.inner.sock, buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        stream_flush_nonblocking_safe(&mut self.inner.conn, &mut self.inner.sock)
    }
}

/// Real CNSA 2.0 TLS 1.3 (`rustls` + `aws-lc-rs`) GraphQL client.
#[derive(Debug, Clone)]
pub struct TlsSessionClient {
    pub config: TlsEngineConfig,
    pub profile: Cnsa2TlsProfile,
    pub session_token: Zeroizing<String>,
    pub timeout: Duration,
}

impl TlsSessionClient {
    pub fn from_uri(
        uri: &str,
        ca_pem_override: Option<&str>,
        profile: Cnsa2TlsProfile,
        session_token: impl Into<String>,
    ) -> Result<Self, DomainError> {
        let config = TlsEngineConfig::parse_uri(uri, ca_pem_override)?;
        Ok(Self {
            config,
            profile,
            session_token: Zeroizing::new(session_token.into()),
            timeout: crate::http::resolve_session_timeout(),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.clamp(Duration::from_secs(1), Duration::from_secs(86_400));
        self
    }

    /// Builds a strict CNSA 2.0 `rustls::ClientConfig` trusting ONLY the configured internal CA.
    pub fn build_client_config(&self) -> Result<Arc<ClientConfig>, DomainError> {
        self.build_client_config_with_alpn(&[])
    }

    /// Builds a strict CNSA 2.0 `rustls::ClientConfig` with optional RFC 7301 ALPN protocols.
    pub fn build_client_config_with_alpn(
        &self,
        alpn_protocols: &[&[u8]],
    ) -> Result<Arc<ClientConfig>, DomainError> {
        let ca_path = self.config.ca_path.as_ref().ok_or_else(|| {
            DomainError::CryptoPolicyViolation(
                "CNSA 2.0 TLS session requires explicit internal CA PEM path (ca_path)".to_string(),
            )
        })?;
        let ca_certs = load_certs(ca_path)?;
        let root_store = build_root_store(ca_certs, self.profile)?;

        let provider = Arc::new(cnsa2_crypto_provider(self.profile));
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| DomainError::CryptoPolicyViolation(format!("TLS 1.3 config error: {e}")))?
            .with_root_certificates(root_store);

        let mut cfg = match (&self.config.cert_path, &self.config.key_path) {
            (Some(cert_p), Some(key_p)) => {
                let chain = load_certs(cert_p)?;
                for cert in &chain {
                    verify_cert_spki_cnsa2(cert.as_ref(), self.profile)?;
                }
                let key = load_private_key(key_p)?;
                builder.with_client_auth_cert(chain, key).map_err(|e| {
                    DomainError::CryptoPolicyViolation(format!("invalid mTLS client identity: {e}"))
                })?
            }
            (None, None) => builder.with_no_client_auth(),
            _ => {
                return Err(DomainError::InvalidArgument(
                    "mTLS requires both cert_path and key_path".to_string(),
                ));
            }
        };
        if !alpn_protocols.is_empty() {
            cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
        }

        Ok(Arc::new(cfg))
    }

    /// Performs the TLS 1.3 handshake, validates post-handshake CNSA 2.0 invariants, and
    /// returns the verified stream + negotiated handshake parameters.
    pub fn connect_verified(
        &self,
    ) -> Result<(StreamOwned<ClientConnection, TcpStream>, NegotiatedTlsInfo), DomainError> {
        self.connect_verified_with_alpn_and_timeout(&[], self.timeout)
    }

    /// Performs the TLS 1.3 handshake with optional ALPN protocols and post-handshake validation.
    pub fn connect_verified_with_alpn(
        &self,
        alpn_protocols: &[&[u8]],
    ) -> Result<(StreamOwned<ClientConnection, TcpStream>, NegotiatedTlsInfo), DomainError> {
        self.connect_verified_with_alpn_and_timeout(alpn_protocols, self.timeout)
    }

    /// Performs the TLS 1.3 handshake with optional ALPN protocols and an explicit timeout
    /// (used to clamp handshakes to remaining Leased Scope deadlines).
    pub fn connect_verified_with_alpn_and_timeout(
        &self,
        alpn_protocols: &[&[u8]],
        io_timeout: Duration,
    ) -> Result<(StreamOwned<ClientConnection, TcpStream>, NegotiatedTlsInfo), DomainError> {
        let addrs: Vec<SocketAddr> = self
            .config
            .host_port
            .to_socket_addrs()
            .map_err(|e| DomainError::Io(format!("TLS resolve {}: {e}", self.config.host_port)))?
            .collect();
        self.connect_verified_addrs_with_alpn_and_timeout(&addrs, alpn_protocols, io_timeout)
    }

    /// Performs the TLS 1.3 handshake against caller-validated socket addresses (preventing
    /// DNS rebinding TOCTOU) with a bounded TCP connect timeout and post-handshake checks.
    pub fn connect_verified_addrs_with_alpn_and_timeout(
        &self,
        addrs: &[SocketAddr],
        alpn_protocols: &[&[u8]],
        io_timeout: Duration,
    ) -> Result<(StreamOwned<ClientConnection, TcpStream>, NegotiatedTlsInfo), DomainError> {
        let deadline = Instant::now().checked_add(io_timeout);
        self.connect_verified_addrs_with_alpn_timeout_and_cancel(
            addrs,
            alpn_protocols,
            io_timeout,
            deadline,
            HttpCancel::default(),
        )
    }

    fn connect_verified_addrs_with_alpn_timeout_and_cancel(
        &self,
        addrs: &[SocketAddr],
        alpn_protocols: &[&[u8]],
        io_timeout: Duration,
        deadline: Option<Instant>,
        cancel: HttpCancel<'_>,
    ) -> Result<(StreamOwned<ClientConnection, TcpStream>, NegotiatedTlsInfo), DomainError> {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let client_cfg = self.build_client_config_with_alpn(alpn_protocols)?;
        let server_name = ServerName::try_from(self.config.server_name.clone()).map_err(|_| {
            DomainError::InvalidArgument(format!(
                "invalid TLS server_name '{}'",
                self.config.server_name
            ))
        })?;

        if addrs.is_empty() {
            return Err(DomainError::Io(format!(
                "TLS resolve {}: no addresses returned",
                self.config.host_port
            )));
        }
        let hs_cap = Instant::now() + Duration::from_secs(15);
        let hs_deadline = match deadline {
            Some(dl) => dl.min(hs_cap),
            None => hs_cap,
        };
        let hs_timeout = hs_deadline.saturating_duration_since(Instant::now());
        if hs_timeout.is_zero() {
            return Err(DomainError::Io("TLS 1.3 handshake timed out".to_string()));
        }
        let mut connected = None;
        let mut last_err = None;
        for addr in addrs {
            match connect_tcp_bounded(*addr, Some(hs_deadline), hs_timeout, cancel) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(DomainError::Cancelled) => return Err(DomainError::Cancelled),
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = match connected {
            Some(stream) => stream,
            None => {
                if let Some(err) = last_err {
                    return Err(err);
                }
                return Err(DomainError::Io(format!(
                    "TLS connect {}: no reachable addresses",
                    self.config.host_port
                )));
            }
        };

        let conn = ClientConnection::new(client_cfg, server_name).map_err(|e| {
            DomainError::CryptoPolicyViolation(format!("TLS client init failed: {e}"))
        })?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        drive_handshake_bounded(
            &mut tls_stream.conn,
            &mut tls_stream.sock,
            hs_deadline,
            cancel,
            "TLS 1.3 handshake",
        )?;
        // Apply caller I/O timeout for subsequent GraphQL requests.
        tls_stream
            .sock
            .set_read_timeout(Some(io_timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        tls_stream
            .sock
            .set_write_timeout(Some(io_timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;

        let info = verify_cnsa2_handshake(
            tls_stream.conn.protocol_version(),
            tls_stream
                .conn
                .negotiated_cipher_suite()
                .map(|cs| cs.suite()),
            tls_stream
                .conn
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            self.profile,
        )?;
        if let Some(chain) = tls_stream.conn.peer_certificates() {
            for cert in chain {
                verify_cert_spki_cnsa2(cert.as_ref(), self.profile)?;
            }
        }

        Ok((tls_stream, info))
    }

    /// Performs the TLS 1.3 handshake with optional ALPN protocols and returns a [`Cnsa2TlsClientStream`].
    pub fn connect_verified_duplex_with_alpn(
        &self,
        alpn_protocols: &[&[u8]],
    ) -> Result<Cnsa2TlsClientStream, DomainError> {
        let (inner, negotiated) = self.connect_verified_with_alpn(alpn_protocols)?;
        Ok(Cnsa2TlsClientStream { inner, negotiated })
    }

    /// Executes a GraphQL query over a verified CNSA 2.0 TLS 1.3 session.
    pub fn execute_graphql(
        &self,
        graphql_query: &str,
        cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<(String, NegotiatedTlsInfo), DomainError> {
        self.execute_graphql_with_shutdown(graphql_query, cancel_flag, None)
    }

    /// Executes a GraphQL query over a verified CNSA 2.0 TLS 1.3 session while honoring
    /// both caller cancellation and client shutdown without truncating the TLS handshake timeout.
    pub fn execute_graphql_with_shutdown(
        &self,
        graphql_query: &str,
        cancel_flag: Option<&Arc<AtomicBool>>,
        shutdown_cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<(String, NegotiatedTlsInfo), DomainError> {
        let cancel = HttpCancel {
            caller: cancel_flag,
            shutdown: shutdown_cancel,
            scope: None,
        };
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let deadline = Instant::now().checked_add(self.timeout);
        let addrs: Vec<SocketAddr> = self
            .config
            .host_port
            .to_socket_addrs()
            .map_err(|e| DomainError::Io(format!("TLS resolve {}: {e}", self.config.host_port)))?
            .collect();
        let (tls_stream, info) = self.connect_verified_addrs_with_alpn_timeout_and_cancel(
            &addrs,
            &[],
            self.timeout,
            deadline,
            cancel,
        )?;
        let remaining = deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let mut bounded = BoundedTlsStream::from_stream_owned(tls_stream, cancel, deadline);
        let resp = execute_http1_graphql_with_deadline(
            &mut bounded,
            &self.config.host_port,
            &self.config.path,
            &self.session_token,
            graphql_query,
            cancel,
            deadline,
        )?;
        Ok((resp, info))
    }

    /// Executes a GraphQL query over a verified CNSA 2.0 TLS 1.3 session carrying
    /// [`WireScopeHeaders`] and clamping socket timeouts to the remaining scope deadline.
    pub fn execute_graphql_scoped(
        &self,
        graphql_query: &str,
        scope_headers: &WireScopeHeaders,
        cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<(String, NegotiatedTlsInfo), DomainError> {
        let eff_timeout = self
            .timeout
            .min(Duration::from_millis(scope_headers.deadline_remaining_ms));
        let deadline = Instant::now().checked_add(eff_timeout);
        self.execute_graphql_scoped_with_cancel_and_deadline(
            graphql_query,
            scope_headers,
            HttpCancel {
                caller: cancel_flag,
                shutdown: None,
                scope: None,
            },
            deadline,
        )
    }

    /// Executes a GraphQL query over a verified CNSA 2.0 TLS 1.3 session carrying
    /// [`WireScopeHeaders`] against an explicit monotonic [`Instant`] deadline and
    /// dual [`HttpCancel`] handle.
    pub fn execute_graphql_scoped_with_cancel_and_deadline(
        &self,
        graphql_query: &str,
        scope_headers: &WireScopeHeaders,
        cancel: HttpCancel<'_>,
        deadline: Option<Instant>,
    ) -> Result<(String, NegotiatedTlsInfo), DomainError> {
        if scope_headers.deadline_remaining_ms == 0 || cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let scope_dl = Instant::now()
            .checked_add(self.timeout)
            .map(|t| deadline.map_or(t, |d| d.min(t)))
            .or(deadline);
        let eff_timeout = scope_dl
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        if eff_timeout.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let addrs: Vec<SocketAddr> = self
            .config
            .host_port
            .to_socket_addrs()
            .map_err(|e| DomainError::Io(format!("TLS resolve {}: {e}", self.config.host_port)))?
            .collect();
        let (tls_stream, info) = self.connect_verified_addrs_with_alpn_timeout_and_cancel(
            &addrs,
            &[],
            eff_timeout,
            scope_dl,
            cancel,
        )?;
        let remaining = scope_dl
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(eff_timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let mut bounded = BoundedTlsStream::from_stream_owned(tls_stream, cancel, scope_dl);
        let resp = execute_http1_graphql_scoped_with_deadline(
            &mut bounded,
            HttpTarget {
                host_header: &self.config.host_port,
                path: &self.config.path,
                session_token: &self.session_token,
            },
            graphql_query,
            scope_headers,
            cancel,
            scope_dl,
        )?;
        Ok((resp, info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::ServerConfig;
    use rustls::crypto::SupportedKxGroup;
    use rustls::server::WebPkiClientVerifier;

    fn write_test_file(dir: &std::path::Path, name: &str, contents: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, contents).unwrap();
        p
    }

    struct PkiMaterial {
        _dir: PathBuf,
        ca_path: PathBuf,
        srv_cert: CertificateDer<'static>,
        srv_key: PrivateKeyDer<'static>,
        cli_cert_path: PathBuf,
        cli_key_path: PathBuf,
        ca_store: Arc<RootCertStore>,
    }

    fn generate_test_pki(tag: &str, sig_alg: &'static rcgen::SignatureAlgorithm) -> PkiMaterial {
        let dir = std::env::temp_dir().join(format!(
            "libdagger-tls-pki-{tag}-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ca_kp = KeyPair::generate_for(sig_alg).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "CKODEX Internal Test CA");
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);

        let srv_kp = KeyPair::generate_for(sig_alg).unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "dagger-engine.internal.corp");
        let srv_cert = srv_params.signed_by(&srv_kp, &ca_issuer).unwrap();

        let cli_kp = KeyPair::generate_for(sig_alg).unwrap();
        let mut cli_params = CertificateParams::new(vec!["runner".to_string()]).unwrap();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "runner.internal.corp");
        let cli_cert = cli_params.signed_by(&cli_kp, &ca_issuer).unwrap();

        let ca_path = write_test_file(&dir, "ca.pem", &ca_cert.pem());
        let cli_cert_path = write_test_file(&dir, "client.pem", &cli_cert.pem());
        let cli_key_path = write_test_file(&dir, "client.key", &cli_kp.serialize_pem());

        let mut ca_store = RootCertStore::empty();
        ca_store.add(ca_cert.der().clone()).unwrap();

        PkiMaterial {
            _dir: dir,
            ca_path,
            srv_cert: srv_cert.der().clone(),
            srv_key: PrivateKeyDer::Pkcs8(srv_kp.serialize_der().into()),
            cli_cert_path,
            cli_key_path,
            ca_store: Arc::new(ca_store),
        }
    }

    fn spawn_custom_tls_server(
        pki: &PkiMaterial,
        cipher_suites: Vec<rustls::SupportedCipherSuite>,
        kx_groups: Vec<&'static dyn SupportedKxGroup>,
        require_client_auth: bool,
    ) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
        let base = rustls::crypto::aws_lc_rs::default_provider();
        let srv_provider = Arc::new(CryptoProvider {
            cipher_suites,
            kx_groups,
            ..base
        });

        let builder = ServerConfig::builder_with_provider(Arc::clone(&srv_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap();

        let cfg = if require_client_auth {
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::clone(&pki.ca_store),
                Arc::clone(&srv_provider),
            )
            .build()
            .unwrap();
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![pki.srv_cert.clone()], pki.srv_key.clone_key())
                .unwrap()
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(vec![pki.srv_cert.clone()], pki.srv_key.clone_key())
                .unwrap()
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_arc = Arc::new(cfg);

        let handle = thread::spawn(move || {
            if let Ok((tcp, _)) = listener.accept() {
                let conn = match rustls::ServerConnection::new(cfg_arc) {
                    Ok(c) => c,
                    Err(_) => return,
                };
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                if drive_handshake_bounded(
                    &mut stream.conn,
                    &mut stream.sock,
                    Instant::now() + Duration::from_secs(5),
                    HttpCancel::default(),
                    "test TLS accept",
                )
                .is_err()
                {
                    return;
                }
                let mut raw_req = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break raw_req.len(),
                        Ok(n) => {
                            raw_req.extend_from_slice(&buf[..n]);
                            if let Some(pos) = raw_req.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                if !raw_req.is_empty() {
                    let head = String::from_utf8_lossy(&raw_req[..header_end]).into_owned();
                    let cl = head
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                        .and_then(|l| l.split_once(':'))
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    while raw_req.len().saturating_sub(header_end) < cl {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => raw_req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let req = String::from_utf8_lossy(&raw_req);
                    if req.contains("POST /query") {
                        let body = r#"{"data":{"tls":"cnsa2-mtls-ok"}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        flush_close_notify_bounded(&mut stream.conn, &mut stream.sock);
                        let _ = stream
                            .sock
                            .set_read_timeout(Some(Duration::from_millis(100)));
                        let mut drain = [0u8; 256];
                        let _ = stream.read(&mut drain);
                    }
                }
            }
        });

        (addr, handle)
    }

    #[test]
    fn tls13_mtls_p384_mlkem1024_succeeds() {
        let pki = generate_test_pki("p384-mlkem1024", &rcgen::PKCS_ECDSA_P384_SHA384);
        let (addr, handle) = spawn_custom_tls_server(
            &pki,
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
            true,
        );

        let uri = format!(
            "tls://{addr}?ca_path={}&cert_path={}&key_path={}&server_name=localhost",
            pki.ca_path.display(),
            pki.cli_cert_path.display(),
            pki.cli_key_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "tok")
                .unwrap();
        let (body, info) = client.execute_graphql("{version}", None).unwrap();
        assert_eq!(body, r#"{"data":{"tls":"cnsa2-mtls-ok"}}"#);
        assert_eq!(info.protocol, ProtocolVersion::TLSv1_3);
        assert_eq!(info.cipher_suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(info.kx_group, NamedGroup::MLKEM1024);

        handle.join().unwrap();
    }

    #[test]
    fn tls13_hybrid_secp384r1_mlkem1024_succeeds() {
        let pki = generate_test_pki("p384-hybrid", &rcgen::PKCS_ECDSA_P384_SHA384);
        let (addr, handle) = spawn_custom_tls_server(
            &pki,
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024],
            false,
        );

        let uri = format!(
            "https://{addr}/query?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "").unwrap();
        let (body, info) = client.execute_graphql("{version}", None).unwrap();
        assert_eq!(body, r#"{"data":{"tls":"cnsa2-mtls-ok"}}"#);
        assert_eq!(info.kx_group, NamedGroup::secp384r1MLKEM1024);

        handle.join().unwrap();
    }

    #[test]
    fn rejects_p256_certificate_fail_closed() {
        let pki = generate_test_pki("neg-p256", &rcgen::PKCS_ECDSA_P256_SHA256);
        let uri = format!(
            "tls://127.0.0.1:1?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "").unwrap();
        assert!(matches!(
            client.execute_graphql("{version}", None),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
    }

    #[test]
    fn rejects_ed25519_certificate_fail_closed() {
        let pki = generate_test_pki("neg-ed25519", &rcgen::PKCS_ED25519);
        let uri = format!(
            "tls://127.0.0.1:1?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "").unwrap();
        assert!(matches!(
            client.execute_graphql("{version}", None),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
    }

    #[test]
    fn rejects_x25519_and_x25519mlkem768_and_p256mlkem768_kex_fail_closed() {
        for (tag, kx) in [
            ("x25519", rustls::crypto::aws_lc_rs::kx_group::X25519),
            (
                "x25519mlkem768",
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            ),
            (
                "p256mlkem768",
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
            ),
        ] {
            let pki = generate_test_pki(tag, &rcgen::PKCS_ECDSA_P384_SHA384);
            let (addr, handle) = spawn_custom_tls_server(
                &pki,
                vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
                vec![kx],
                false,
            );
            let uri = format!(
                "tls://{addr}?ca_path={}&server_name=localhost",
                pki.ca_path.display()
            );
            let client =
                TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "")
                    .unwrap();
            assert!(
                matches!(
                    client.execute_graphql("{version}", None),
                    Err(DomainError::CryptoPolicyViolation(_))
                ),
                "expected forbidden KEX {tag} to fail closed"
            );
            handle.join().unwrap();
        }
    }

    #[test]
    fn rejects_aes128_cipher_suite_fail_closed() {
        let pki = generate_test_pki("neg-aes128", &rcgen::PKCS_ECDSA_P384_SHA384);
        let (addr, handle) = spawn_custom_tls_server(
            &pki,
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
            false,
        );
        let uri = format!(
            "tls://{addr}?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "").unwrap();
        assert!(matches!(
            client.execute_graphql("{version}", None),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        handle.join().unwrap();
    }

    #[test]
    fn rejects_raw_tls12_server_hello_fail_closed() {
        let pki = generate_test_pki("neg-tls12", &rcgen::PKCS_ECDSA_P384_SHA384);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut client_hello = [0u8; 512];
            let _ = sock.read(&mut client_hello);
            // Minimal TLS 1.2 handshake alert/ServerHello header forcing version mismatch
            let tls12_server_hello = [
                0x16, 0x03, 0x03, 0x00, 0x04, // TLS 1.2 Handshake record
                0x02, 0x00, 0x00, 0x00, // ServerHello (0x02) len 0
            ];
            let _ = sock.write_all(&tls12_server_hello);
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 128];
            let _ = sock.read(&mut drain);
        });

        let uri = format!(
            "tls://{addr}?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "").unwrap();
        assert!(matches!(
            client.execute_graphql("{version}", None),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        handle.join().unwrap();
    }

    #[test]
    fn extract_spiffe_uri_san_validates_strictly() {
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();

        // 1. Valid single SPIFFE URI SAN
        let mut p_ok = CertificateParams::new(Vec::<String>::new()).unwrap();
        p_ok.subject_alt_names = vec![rcgen::SanType::URI(
            "spiffe://ckodex.internal/ci/protected/main"
                .try_into()
                .unwrap(),
        )];
        let c_ok = p_ok.self_signed(&kp).unwrap();
        assert_eq!(
            extract_spiffe_uri_san(c_ok.der().as_ref()).as_deref(),
            Some("spiffe://ckodex.internal/ci/protected/main")
        );

        // 2. Spoofed CN with spiffe:// but no SAN URI must return None
        let mut p_cn = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        p_cn.distinguished_name.push(
            DnType::CommonName,
            "spiffe://ckodex.internal/ci/protected/main",
        );
        let c_cn = p_cn.self_signed(&kp).unwrap();
        assert_eq!(extract_spiffe_uri_san(c_cn.der().as_ref()), None);

        // 3. Ambiguous cert with two SPIFFE URIs must return None
        let mut p_dup = CertificateParams::new(Vec::<String>::new()).unwrap();
        p_dup.subject_alt_names = vec![
            rcgen::SanType::URI("spiffe://ckodex.internal/ci/a".try_into().unwrap()),
            rcgen::SanType::URI("spiffe://ckodex.internal/ci/b".try_into().unwrap()),
        ];
        let c_dup = p_dup.self_signed(&kp).unwrap();
        assert_eq!(extract_spiffe_uri_san(c_dup.der().as_ref()), None);
    }

    #[test]
    fn acceptor_accepts_cnsa2_mtls_with_spiffe_san_and_rejects_violations() {
        let dir = std::env::temp_dir().join(format!(
            "libdagger-acceptor-test-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sig = &rcgen::PKCS_ECDSA_P384_SHA384;
        let ca_kp = KeyPair::generate_for(sig).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);

        let srv_kp = KeyPair::generate_for(sig).unwrap();
        let srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let srv_cert = srv_params.signed_by(&srv_kp, &ca_issuer).unwrap();

        let cli_kp = KeyPair::generate_for(sig).unwrap();
        let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        cli_params.subject_alt_names = vec![rcgen::SanType::URI(
            "spiffe://ckodex.internal/ci/protected/main"
                .try_into()
                .unwrap(),
        )];
        let cli_cert = cli_params.signed_by(&cli_kp, &ca_issuer).unwrap();

        let ca_path = write_test_file(&dir, "ca.pem", &ca_cert.pem());
        let srv_cert_path = write_test_file(&dir, "srv.pem", &srv_cert.pem());
        let srv_key_path = write_test_file(&dir, "srv.key", &srv_kp.serialize_pem());
        let cli_cert_path = write_test_file(&dir, "cli.pem", &cli_cert.pem());
        let cli_key_path = write_test_file(&dir, "cli.key", &cli_kp.serialize_pem());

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
        let addr = listener.local_addr().unwrap();

        let acc_bg = Arc::clone(&acceptor);
        let srv_handle = thread::spawn(move || {
            // Connection 1: valid CNSA 2.0 mTLS client (scoped so s1 closes cleanly before conn 2)
            {
                let (sock1, _) = listener.accept().unwrap();
                let mut s1 = acc_bg.accept(sock1).unwrap();
                assert_eq!(
                    s1.peer_spiffe_id(),
                    Some("spiffe://ckodex.internal/ci/protected/main")
                );
                assert_eq!(s1.negotiated().kx_group, NamedGroup::MLKEM1024);
                let mut raw_req = Vec::new();
                let mut buf = [0u8; 2048];
                let header_end = loop {
                    match s1.read(&mut buf) {
                        Ok(0) | Err(_) => break raw_req.len(),
                        Ok(n) => {
                            raw_req.extend_from_slice(&buf[..n]);
                            if let Some(pos) = raw_req.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&raw_req[..header_end]).into_owned();
                let cl = head
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                    .and_then(|l| l.split_once(':'))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while raw_req.len().saturating_sub(header_end) < cl {
                    match s1.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw_req.extend_from_slice(&buf[..n]),
                    }
                }
                let body = r#"{"data":{"acceptor":"ok"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s1.write_all(resp.as_bytes()).unwrap();
                s1.flush().unwrap();
                s1.close_gracefully();
                let _ = s1.set_read_timeout(Some(Duration::from_millis(100)));
                let mut drain = [0u8; 256];
                let _ = s1.read(&mut drain);
            }

            // Connection 2: negative X25519-only client must fail closed
            let (sock2, _) = listener.accept().unwrap();
            assert!(matches!(
                acc_bg.accept(sock2),
                Err(DomainError::CryptoPolicyViolation(_))
            ));

            // Connection 3: negative no-client-cert client must fail closed
            let (sock3, _) = listener.accept().unwrap();
            assert!(matches!(
                acc_bg.accept(sock3),
                Err(DomainError::CryptoPolicyViolation(_))
            ));
        });

        let uri = format!(
            "tls://{addr}?ca_path={}&cert_path={}&key_path={}&server_name=localhost",
            ca_path.display(),
            cli_cert_path.display(),
            cli_key_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "tok")
                .unwrap();
        let (body, info) = client.execute_graphql("{version}", None).unwrap();
        assert_eq!(body, r#"{"data":{"acceptor":"ok"}}"#);
        assert_eq!(info.kx_group, NamedGroup::MLKEM1024);

        // Client 2: X25519-only client provider must fail handshake
        let x25519_provider = Arc::new(CryptoProvider {
            cipher_suites: vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let ca_store = build_root_store(
            vec![ca_cert.der().clone()],
            Cnsa2TlsProfile::TransitionalX509,
        )
        .unwrap();
        let cfg2 = ClientConfig::builder_with_provider(x25519_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(ca_store.clone())
            .with_client_auth_cert(
                vec![cli_cert.der().clone()],
                PrivateKeyDer::Pkcs8(cli_kp.serialize_der().into()),
            )
            .unwrap();
        let sock2 = TcpStream::connect(addr).unwrap();
        let conn2 =
            ClientConnection::new(Arc::new(cfg2), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ts2 = StreamOwned::new(conn2, sock2);
        assert!(
            drive_handshake_bounded(
                &mut ts2.conn,
                &mut ts2.sock,
                Instant::now() + Duration::from_secs(5),
                HttpCancel::default(),
                "test client2 handshake",
            )
            .is_err()
        );

        // Client 3: No client cert when mTLS is required must fail handshake
        let cfg3 = ClientConfig::builder_with_provider(Arc::new(cnsa2_crypto_provider(
            Cnsa2TlsProfile::TransitionalX509,
        )))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ca_store)
        .with_no_client_auth();
        let sock3 = TcpStream::connect(addr).unwrap();
        let conn3 =
            ClientConnection::new(Arc::new(cfg3), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ts3 = StreamOwned::new(conn3, sock3);
        let _ = drive_handshake_bounded(
            &mut ts3.conn,
            &mut ts3.sock,
            Instant::now() + Duration::from_secs(5),
            HttpCancel::default(),
            "test client3 handshake",
        );
        let mut dummy = [0u8; 64];
        assert!(ts3.read(&mut dummy).unwrap_or(0) == 0);

        srv_handle.join().unwrap();
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn synthetic_cert_with_spki(spki: &[u8]) -> Vec<u8> {
        let mut tbs = Vec::new();
        tbs.extend(der_tlv(0x02, &[0x01])); // serialNumber
        tbs.extend(der_tlv(0x30, &[])); // signature
        tbs.extend(der_tlv(0x30, &[])); // issuer
        tbs.extend(der_tlv(0x30, &[])); // validity
        tbs.extend(der_tlv(0x30, &[])); // subject
        tbs.extend_from_slice(spki);
        let tbs_seq = der_tlv(0x30, &tbs);
        der_tlv(0x30, &tbs_seq)
    }

    fn synthetic_rsa_cert(modulus_bits: usize) -> Vec<u8> {
        let byte_len = modulus_bits / 8;
        let mut modulus = vec![0x00u8]; // positive ASN.1 sign byte
        modulus.push(0x80u8); // top bit set => exact bit count
        modulus.resize(byte_len + 1, 0x01u8);
        let mut rsa_seq_body = der_tlv(0x02, &modulus);
        rsa_seq_body.extend(der_tlv(0x02, &[0x01, 0x00, 0x01]));
        let rsa_pub = der_tlv(0x30, &rsa_seq_body);
        let mut bit_str_body = vec![0x00u8];
        bit_str_body.extend(rsa_pub);
        let bit_str = der_tlv(0x03, &bit_str_body);
        let oid = der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        );
        let alg_id = der_tlv(0x30, &oid);
        let mut spki_body = alg_id;
        spki_body.extend(bit_str);
        synthetic_cert_with_spki(&der_tlv(0x30, &spki_body))
    }

    #[test]
    fn spki_cnsa2_enforces_strict_mldsa87_and_transitional_p384_or_rsa3072() {
        // Real P-384 cert: allowed in TransitionalX509, rejected in Strict.
        let pki = generate_test_pki("spki-p384", &rcgen::PKCS_ECDSA_P384_SHA384);
        assert!(
            verify_cert_spki_cnsa2(pki.srv_cert.as_ref(), Cnsa2TlsProfile::TransitionalX509)
                .is_ok()
        );
        assert!(verify_cert_spki_cnsa2(pki.srv_cert.as_ref(), Cnsa2TlsProfile::Strict).is_err());

        // RSA-2048 rejected; RSA-3072 accepted in TransitionalX509 and rejected in Strict.
        let rsa2048 = synthetic_rsa_cert(2048);
        assert!(verify_cert_spki_cnsa2(&rsa2048, Cnsa2TlsProfile::TransitionalX509).is_err());
        let rsa3072 = synthetic_rsa_cert(3072);
        assert!(verify_cert_spki_cnsa2(&rsa3072, Cnsa2TlsProfile::TransitionalX509).is_ok());
        assert!(verify_cert_spki_cnsa2(&rsa3072, Cnsa2TlsProfile::Strict).is_err());

        // EC 256-bit curve (OID 1.2.840.10045.3.1.7) rejected in both profiles.
        let mut ec_alg = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
        ec_alg.extend(der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        ));
        let mut ec_spki_body = der_tlv(0x30, &ec_alg);
        ec_spki_body.extend(der_tlv(0x03, &[0x00, 0x04]));
        let ec256_cert = synthetic_cert_with_spki(&der_tlv(0x30, &ec_spki_body));
        assert!(verify_cert_spki_cnsa2(&ec256_cert, Cnsa2TlsProfile::TransitionalX509).is_err());

        // Edwards 25519 OID (1.3.101.112) rejected in both profiles.
        let ed_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
        let mut ed_spki_body = ed_alg;
        ed_spki_body.extend(der_tlv(0x03, &[0x00; 33]));
        let ed_cert = synthetic_cert_with_spki(&der_tlv(0x30, &ed_spki_body));
        assert!(verify_cert_spki_cnsa2(&ed_cert, Cnsa2TlsProfile::TransitionalX509).is_err());
        assert!(verify_cert_spki_cnsa2(&ed_cert, Cnsa2TlsProfile::Strict).is_err());

        // ML-DSA-87 OID (2.16.840.1.101.3.4.3.19) accepted in both profiles.
        let mldsa87_alg = der_tlv(
            0x30,
            &der_tlv(
                0x06,
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
            ),
        );
        let mut mldsa87_spki_body = mldsa87_alg;
        mldsa87_spki_body.extend(der_tlv(0x03, &[0x00; 16]));
        let mldsa87_cert = synthetic_cert_with_spki(&der_tlv(0x30, &mldsa87_spki_body));
        assert!(verify_cert_spki_cnsa2(&mldsa87_cert, Cnsa2TlsProfile::Strict).is_ok());
        assert!(verify_cert_spki_cnsa2(&mldsa87_cert, Cnsa2TlsProfile::TransitionalX509).is_ok());
    }

    #[test]
    fn tls_uri_rejects_duplicate_params_crlf_and_handles_ipv6() {
        let v6 = TlsEngineConfig::parse_uri("tls://[::1]:443/query?server_name=localhost", None)
            .unwrap();
        assert_eq!(v6.host_port, "[::1]:443");
        assert_eq!(v6.server_name, "localhost");
        let v6_def = TlsEngineConfig::parse_uri("tls://[::1]:443/query", None).unwrap();
        assert_eq!(v6_def.server_name, "::1");
        assert!(
            TlsEngineConfig::parse_uri("tls://127.0.0.1:443?ca_path=a&ca_path=b", None).is_err()
        );
        assert!(TlsEngineConfig::parse_uri("tls://127.0.0.1:443?flagonly", None).is_err());
        assert!(TlsEngineConfig::parse_uri("tls://127.0.0.1:443\r\n/query", None).is_err());
        assert!(TlsEngineConfig::parse_uri("tls://127.0.0.1:443/query\0", None).is_err());
    }

    #[test]
    fn scoped_tls_enforces_client_timeout_when_scope_deadline_is_larger() {
        let pki = generate_test_pki("scoped-timeout", &rcgen::PKCS_ECDSA_P384_SHA384);
        let base = rustls::crypto::aws_lc_rs::default_provider();
        let srv_provider = Arc::new(CryptoProvider {
            cipher_suites: vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
            ..base
        });
        let cfg = ServerConfig::builder_with_provider(srv_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pki.srv_cert.clone()], pki.srv_key.clone_key())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_arc = Arc::new(cfg);
        let srv = thread::spawn(move || {
            if let Ok((tcp, _)) = listener.accept()
                && let Ok(conn) = ServerConnection::new(cfg_arc)
            {
                let mut stream = StreamOwned::new(conn, tcp);
                let _ = drive_handshake_bounded(
                    &mut stream.conn,
                    &mut stream.sock,
                    Instant::now() + Duration::from_secs(5),
                    HttpCancel::default(),
                    "test slow accept",
                );
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                thread::sleep(Duration::from_secs(3));
            }
        });

        let uri = format!(
            "tls://{addr}?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let mut client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "tok")
                .unwrap();
        client.timeout = Duration::from_millis(250);
        let hdrs = WireScopeHeaders {
            traceparent: String::new(),
            lease_id: "lease-timeout".to_string(),
            deadline_remaining_ms: 60_000,
            lease_token_b64: None,
        };
        let started = Instant::now();
        let res = client.execute_graphql_scoped("{stall}", &hdrs, None);
        let elapsed = started.elapsed();

        assert!(matches!(res, Err(DomainError::Io(_))), "got {res:?}");
        assert!(
            elapsed < Duration::from_millis(1500),
            "scoped TLS client timeout took too long: {elapsed:?}"
        );
        srv.join().unwrap();
    }

    #[test]
    fn stalling_tls_handshake_aborts_on_cancel_and_honors_timeout() {
        let pki = generate_test_pki("stall-hs", &rcgen::PKCS_ECDSA_P384_SHA384);

        // 1. Cancel aborts stalling handshake (TCP accepted, no ServerHello) in < 500 ms.
        let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let srv1 = thread::spawn(move || {
            if let Ok((sock, _)) = listener1.accept() {
                thread::sleep(Duration::from_secs(2));
                drop(sock);
            }
        });

        let uri1 = format!(
            "tls://{addr1}?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client1 =
            TlsSessionClient::from_uri(&uri1, None, Cnsa2TlsProfile::TransitionalX509, "tok")
                .unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let trigger = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            cancel_bg.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let started1 = Instant::now();
        let res1 = client1.execute_graphql("{stall}", Some(&cancel));
        let elapsed1 = started1.elapsed();
        assert!(matches!(res1, Err(DomainError::Cancelled)), "got {res1:?}");
        assert!(
            elapsed1 < Duration::from_millis(500),
            "cancel during TLS handshake took too long: {elapsed1:?}"
        );
        trigger.join().unwrap();
        srv1.join().unwrap();

        // 2. Handshake honors self.timeout = 250 ms.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = thread::spawn(move || {
            if let Ok((sock, _)) = listener2.accept() {
                thread::sleep(Duration::from_secs(2));
                drop(sock);
            }
        });

        let uri2 = format!(
            "tls://{addr2}?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let mut client2 =
            TlsSessionClient::from_uri(&uri2, None, Cnsa2TlsProfile::TransitionalX509, "tok")
                .unwrap();
        client2.timeout = Duration::from_millis(250);
        let started2 = Instant::now();
        let res2 = client2.execute_graphql("{stall}", None);
        let elapsed2 = started2.elapsed();
        assert!(matches!(res2, Err(DomainError::Io(_))), "got {res2:?}");
        assert!(
            elapsed2 < Duration::from_millis(800),
            "TLS handshake timeout took too long: {elapsed2:?}"
        );
        srv2.join().unwrap();
    }

    #[test]
    fn nonblocking_cnsa2_tls_duplex_flushes_without_duplication_or_eof_loss() {
        let pki = generate_test_pki("nb-duplex", &rcgen::PKCS_ECDSA_P384_SHA384);
        let acceptor = Cnsa2TlsAcceptor::from_der(
            load_certs(&pki.ca_path).unwrap(),
            vec![pki.srv_cert.clone()],
            pki.srv_key.clone_key(),
            Cnsa2TlsProfile::TransitionalX509,
            false,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected: Vec<u8> = (0..64 * 1024usize).map(|i| (i % 251) as u8).collect();
        let expected_srv = expected.clone();

        let srv = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut tls = acceptor.accept(sock).unwrap();
            tls.set_nonblocking(true).unwrap();
            let mut written = 0usize;
            while written < expected_srv.len() {
                match tls.write(&expected_srv[written..]) {
                    Ok(n) => written += n,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("server nonblocking write failed: {e}"),
                }
            }
            tls.set_nonblocking(false).unwrap();
            tls.flush().unwrap();
            tls.close_gracefully();
        });

        let uri = format!(
            "tls://{addr}?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "tok")
                .unwrap();
        let mut tls = client.connect_verified_duplex_with_alpn(&[b"h2"]).unwrap();
        tls.set_nonblocking(true).unwrap();
        let mut received = Vec::with_capacity(expected.len());
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.len() < expected.len() && Instant::now() < deadline {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("client nonblocking read failed: {e}"),
            }
        }
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        srv.join().unwrap();
    }

    #[test]
    fn acceptor_preserves_caller_socket_timeouts_after_handshake() {
        let pki = generate_test_pki("preserve-timeouts", &rcgen::PKCS_ECDSA_P384_SHA384);
        let acceptor = Cnsa2TlsAcceptor::from_der(
            load_certs(&pki.ca_path).unwrap(),
            vec![pki.srv_cert.clone()],
            pki.srv_key.clone_key(),
            Cnsa2TlsProfile::TransitionalX509,
            false,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(7))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(8)))
                .unwrap();
            let mut tls = acceptor.accept(sock).unwrap();
            assert_eq!(tls.read_timeout().unwrap(), Some(Duration::from_secs(7)));
            assert_eq!(tls.write_timeout().unwrap(), Some(Duration::from_secs(8)));
            tls.close_gracefully();
        });

        let uri = format!(
            "tls://{addr}?ca_path={}&server_name=localhost",
            pki.ca_path.display()
        );
        let client =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "tok")
                .unwrap();
        let _tls = client.connect_verified().unwrap();
        srv.join().unwrap();
    }
}
