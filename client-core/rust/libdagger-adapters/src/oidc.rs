#![forbid(unsafe_code)]
//! RFC 8615 `.well-known` OIDC & JWKS Air-Gap Discovery Client.
//!
//! Fetches `/.well-known/openid-configuration` and `jwks_uri` exclusively over verified
//! CNSA 2.0 TLS 1.3 (`TLS_AES_256_GCM_SHA384` + `MLKEM1024` / `SecP384r1MLKEM1024`), enforces
//! strict SSRF blocking on private/internal hosts unless explicitly opted in with a pinned CA,
//! validates all JWKs via [`validate_jwks_structured`] (zero `Ed25519`/`P-256`/`ES256`/`RS256`),
//! supports bounded `kid`-triggered refreshes, and fails over cleanly to signed/pinned
//! `offline_jwks_file` anchors when air-gapped HTTP discovery is unreachable.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libdagger_domain::DomainError;
use serde::{Deserialize, Serialize};

use crate::http::{has_crlf_or_nul, send_and_read_http1_response, split_host_and_port};
use crate::receipt::validate_jwks_structured;
use crate::tls::{Cnsa2TlsProfile, TlsEngineConfig, TlsSessionClient};

/// Configuration for RFC 8615 OIDC/JWKS discovery in air-gapped enclaves.
#[derive(Debug, Clone)]
pub struct OidcDiscoveryConfig {
    pub issuer_url: String,
    pub ca_path: Option<PathBuf>,
    pub tls_profile: Cnsa2TlsProfile,
    /// Must be explicitly `true` for RFC 1918 / loopback / `.internal` / `.corp` enclaves.
    pub allow_private_network_issuer: bool,
    /// Offline fallback JWKS path verified strictly through `validate_jwks_structured`.
    pub offline_jwks_file: Option<PathBuf>,
    pub min_refresh_interval: Duration,
    pub max_cache_ttl: Duration,
}

impl Default for OidcDiscoveryConfig {
    fn default() -> Self {
        Self {
            issuer_url: String::new(),
            ca_path: None,
            tls_profile: Cnsa2TlsProfile::Strict,
            allow_private_network_issuer: false,
            offline_jwks_file: None,
            min_refresh_interval: Duration::from_secs(60),
            max_cache_ttl: Duration::from_secs(24 * 60 * 60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcProviderMetadata {
    pub issuer: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkKey {
    pub kid: String,
    pub kty: String,
    #[serde(default)]
    pub crv: String,
    #[serde(default)]
    pub alg: String,
    #[serde(default, rename = "use")]
    pub key_use: String,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkKey>,
}

struct ParsedHttpsUrl {
    host: String,
    host_port: String,
    path: String,
}

fn is_private_v4(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    let is_test_net_1 = a == 192 && b == 0 && c == 2;
    let is_benchmarking = a == 198 && (b == 18 || b == 19);
    let is_test_net_2 = a == 198 && b == 51 && c == 100;
    let is_test_net_3 = a == 203 && b == 0 && c == 113;
    let is_reserved = a >= 240;
    a == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || is_cgnat
        || is_ietf_protocol
        || is_test_net_1
        || is_benchmarking
        || is_test_net_2
        || is_test_net_3
        || is_reserved
}

fn is_private_or_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6.is_multicast()
        }
    }
}

fn validate_resolved_addrs(
    addrs: &[SocketAddr],
    host: &str,
    allow_private_net: bool,
) -> Result<(), DomainError> {
    if addrs.is_empty() {
        return Err(DomainError::Io(format!(
            "OIDC DNS resolve '{host}': no addresses returned"
        )));
    }
    if !allow_private_net {
        for addr in addrs {
            if is_private_or_internal_ip(addr.ip()) {
                return Err(DomainError::OidcForbidden(format!(
                    "SSRF guard blocked resolved private/internal OIDC IP '{}' for host '{host}' without allow_private_network_issuer",
                    addr.ip()
                )));
            }
        }
    }
    Ok(())
}

fn is_private_or_internal_host(host: &str) -> bool {
    let low = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if low.is_empty()
        || low == "localhost"
        || low.ends_with(".localhost")
        || low.ends_with(".internal")
        || low.ends_with(".local")
        || low.contains(".internal.")
        || low.ends_with(".corp")
    {
        return true;
    }
    if let Ok(ip) = low.parse::<IpAddr>() {
        return is_private_or_internal_ip(ip);
    }
    false
}

fn parse_https_url(url: &str, allow_private_net: bool) -> Result<ParsedHttpsUrl, DomainError> {
    if has_crlf_or_nul(url) {
        return Err(DomainError::OidcForbidden(
            "OIDC/JWKS URL contains CRLF or NUL".to_string(),
        ));
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| DomainError::OidcForbidden("OIDC/JWKS URL must use HTTPS".to_string()))?;
    let (authority, path_raw) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = split_host_and_port(authority, 443)
        .map_err(|e| DomainError::OidcForbidden(format!("invalid OIDC URL authority: {e}")))?;

    if is_private_or_internal_host(&host) && !allow_private_net {
        return Err(DomainError::OidcForbidden(format!(
            "SSRF guard blocked private/internal OIDC host '{host}' without allow_private_network_issuer"
        )));
    }

    Ok(ParsedHttpsUrl {
        host: host.trim_matches(|c| c == '[' || c == ']').to_string(),
        host_port: format!("{host}:{port}"),
        path: path_raw,
    })
}

/// Shared SSRF & HTTPS check for OIDC issuer URLs.
pub fn validate_issuer_url_policy(
    issuer: &str,
    allow_private_net: bool,
) -> Result<(), DomainError> {
    let _ = parse_https_url(issuer, allow_private_net)?;
    Ok(())
}

struct CachedJwks {
    keys: HashMap<String, JwkKey>,
    fetched_at: Instant,
    used_offline_fallback: bool,
}

/// Thread-safe RFC 8615 `.well-known` discovery client with bounded JWKS caching.
pub struct OidcDiscoveryClient {
    config: OidcDiscoveryConfig,
    cache: Mutex<Option<CachedJwks>>,
}

impl OidcDiscoveryClient {
    #[must_use]
    pub fn new(config: OidcDiscoveryConfig) -> Self {
        Self {
            config,
            cache: Mutex::new(None),
        }
    }

    fn fetch_https_json(&self, url: &str) -> Result<String, DomainError> {
        let parsed = parse_https_url(url, self.config.allow_private_network_issuer)?;
        let ca_path = self.config.ca_path.clone().ok_or_else(|| {
            DomainError::OidcForbidden(
                "live RFC 8615 HTTPS discovery requires pinned internal ca_path".to_string(),
            )
        })?;
        let addrs: Vec<SocketAddr> = parsed
            .host_port
            .to_socket_addrs()
            .map_err(|e| DomainError::Io(format!("OIDC DNS resolve {}: {e}", parsed.host_port)))?
            .collect();
        validate_resolved_addrs(
            &addrs,
            &parsed.host,
            self.config.allow_private_network_issuer,
        )?;
        let timeout = Duration::from_secs(5);
        let client = TlsSessionClient {
            config: TlsEngineConfig {
                host_port: parsed.host_port.clone(),
                server_name: parsed.host.clone(),
                path: parsed.path.clone(),
                ca_path: Some(ca_path),
                cert_path: None,
                key_path: None,
            },
            profile: self.config.tls_profile,
            session_token: String::new().into(),
            timeout,
        };
        let (mut tls_stream, _) =
            client.connect_verified_addrs_with_alpn_and_timeout(&addrs, &[], timeout)?;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            parsed.path, parsed.host_port
        );
        let (status, body) = send_and_read_http1_response(&mut tls_stream, req.as_bytes(), None)?;
        if !(200..300).contains(&status) {
            return Err(DomainError::OidcForbidden(format!(
                "OIDC discovery endpoint '{url}' returned HTTP {status}"
            )));
        }
        Ok(body)
    }

    fn parse_and_validate_jwks(raw: &str) -> Result<HashMap<String, JwkKey>, DomainError> {
        validate_jwks_structured(raw)?;
        let doc: JwksDocument = serde_json::from_str(raw)
            .map_err(|e| DomainError::OidcForbidden(format!("invalid JWKS JSON: {e}")))?;
        let mut map = HashMap::with_capacity(doc.keys.len());
        for k in doc.keys {
            map.insert(k.kid.clone(), k);
        }
        Ok(map)
    }

    /// Queries `<issuer>/.well-known/openid-configuration`, validates issuer equality,
    /// fetches `jwks_uri`, verifies CNSA 2.0 JWKs, and refreshes cache (with offline JWKS fallback
    /// only when transport is unreachable).
    pub fn discover_and_refresh(
        &self,
    ) -> Result<(Option<OidcProviderMetadata>, usize), DomainError> {
        let issuer = self.config.issuer_url.trim_end_matches('/');
        let _ = parse_https_url(issuer, self.config.allow_private_network_issuer)?;
        let well_known_url = format!("{issuer}/.well-known/openid-configuration");

        match self.fetch_https_json(&well_known_url) {
            Ok(meta_raw) => {
                let meta: OidcProviderMetadata = serde_json::from_str(&meta_raw).map_err(|e| {
                    DomainError::OidcForbidden(format!("invalid openid-configuration JSON: {e}"))
                })?;
                if meta.issuer.trim_end_matches('/') != issuer {
                    return Err(DomainError::OidcForbidden(format!(
                        "OIDC issuer mismatch: expected '{issuer}', got '{}'",
                        meta.issuer
                    )));
                }
                let jwks_raw = self.fetch_https_json(&meta.jwks_uri)?;
                let keys = Self::parse_and_validate_jwks(&jwks_raw)?;
                let count = keys.len();
                *self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedJwks {
                    keys,
                    fetched_at: Instant::now(),
                    used_offline_fallback: false,
                });
                Ok((Some(meta), count))
            }
            Err(DomainError::Io(io_err)) => {
                if let Some(ref offline_path) = self.config.offline_jwks_file {
                    let raw = fs::read_to_string(offline_path).map_err(|e| {
                        DomainError::OidcForbidden(format!(
                            "live OIDC unreachable ({io_err}) and offline_jwks_file read failed: {e}"
                        ))
                    })?;
                    let keys = Self::parse_and_validate_jwks(&raw)?;
                    let count = keys.len();
                    *self
                        .cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedJwks {
                        keys,
                        fetched_at: Instant::now(),
                        used_offline_fallback: true,
                    });
                    Ok((None, count))
                } else {
                    Err(DomainError::Io(io_err))
                }
            }
            Err(hard_err) => Err(hard_err),
        }
    }

    /// Resolves a JWK by `kid`, honoring `max_cache_ttl` and triggering a rate-limited refresh
    /// (`min_refresh_interval`) on unknown keys.
    pub fn resolve_key(&self, kid: &str) -> Result<JwkKey, DomainError> {
        let now = Instant::now();
        let (cached_key, needs_refresh) = {
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*guard {
                Some(entry)
                    if now.duration_since(entry.fetched_at) <= self.config.max_cache_ttl =>
                {
                    if let Some(k) = entry.keys.get(kid) {
                        (Some(k.clone()), false)
                    } else {
                        (
                            None,
                            now.duration_since(entry.fetched_at)
                                >= self.config.min_refresh_interval,
                        )
                    }
                }
                _ => (None, true),
            }
        };

        if let Some(k) = cached_key {
            return Ok(k);
        }
        if needs_refresh {
            let _ = self.discover_and_refresh()?;
        }

        let guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .and_then(|c| c.keys.get(kid).cloned())
            .ok_or_else(|| DomainError::OidcForbidden(format!("unknown JWKS kid '{kid}'")))
    }

    #[must_use]
    pub fn used_offline_fallback(&self) -> bool {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|c| c.used_offline_fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{Cnsa2TlsAcceptor, TlsServerConfigSpec};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, RwLock};
    use std::thread::{self, JoinHandle};

    struct MockOidcTlsServer {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockOidcTlsServer {
        fn start(
            ca_path: PathBuf,
            cert_path: PathBuf,
            key_path: PathBuf,
            issuer_override: Arc<RwLock<String>>,
            jwks_json: Arc<RwLock<String>>,
        ) -> Self {
            let acceptor = Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
                ca_path,
                cert_path,
                key_path,
                profile: Cnsa2TlsProfile::TransitionalX509,
                require_client_auth: false,
            })
            .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);

            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((sock, _)) => {
                            let _ = sock.set_nonblocking(false);
                            if let Ok(mut tls) = acceptor.accept(sock) {
                                let mut raw_req = Vec::new();
                                let mut buf = [0u8; 4096];
                                let header_end = loop {
                                    match tls.read(&mut buf) {
                                        Ok(0) | Err(_) => break raw_req.len(),
                                        Ok(n) => {
                                            raw_req.extend_from_slice(&buf[..n]);
                                            if let Some(pos) =
                                                raw_req.windows(4).position(|w| w == b"\r\n\r\n")
                                            {
                                                break pos + 4;
                                            }
                                        }
                                    }
                                };
                                let req =
                                    String::from_utf8_lossy(&raw_req[..header_end]).into_owned();
                                let cl = req
                                    .lines()
                                    .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                                    .and_then(|l| l.split_once(':'))
                                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                while raw_req.len().saturating_sub(header_end) < cl {
                                    match tls.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => raw_req.extend_from_slice(&buf[..n]),
                                    }
                                }
                                let path = req
                                    .lines()
                                    .next()
                                    .and_then(|l| l.split_whitespace().nth(1))
                                    .unwrap_or("/");
                                let body = if path == "/.well-known/openid-configuration" {
                                    let iss = issuer_override.read().unwrap().clone();
                                    format!(
                                        "{{\"issuer\":\"{iss}\",\"jwks_uri\":\"https://localhost:{}/.well-known/keys\",\"id_token_signing_alg_values_supported\":[\"ES384\"]}}",
                                        addr.port()
                                    )
                                } else {
                                    jwks_json.read().unwrap().clone()
                                };
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = tls.write_all(resp.as_bytes());
                                let _ = tls.flush();
                                tls.close_gracefully();
                                let _ = tls.set_read_timeout(Some(Duration::from_millis(100)));
                                let mut drain = [0u8; 256];
                                let _ = tls.read(&mut drain);
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                addr,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MockOidcTlsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn oidc_discovery_enforces_ssrf_cnsa2_tls_issuer_match_jwks_and_offline_fallback() {
        let dir = std::env::temp_dir().join(format!("ckx-oidc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sig = &rcgen::PKCS_ECDSA_P384_SHA384;
        let ca_kp = KeyPair::generate_for(sig).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "CKODEX OIDC CA");
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);
        let ca_path = dir.join("ca.pem");
        fs::write(&ca_path, ca_cert.pem()).unwrap();

        let srv_kp = KeyPair::generate_for(sig).unwrap();
        let srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let srv_cert = srv_params.signed_by(&srv_kp, &ca_issuer).unwrap();
        let cert_path = dir.join("oidc.pem");
        let key_path = dir.join("oidc.key");
        fs::write(&cert_path, srv_cert.pem()).unwrap();
        fs::write(&key_path, srv_kp.serialize_pem()).unwrap();

        let iss_holder = Arc::new(RwLock::new(String::new()));
        let jwks_holder = Arc::new(RwLock::new(
            r#"{"keys":[{"kid":"k-v1","kty":"EC","crv":"P-384","alg":"ES384","use":"sig"}]}"#
                .to_string(),
        ));
        let srv = MockOidcTlsServer::start(
            ca_path.clone(),
            cert_path,
            key_path,
            Arc::clone(&iss_holder),
            Arc::clone(&jwks_holder),
        );
        let issuer_url = format!("https://localhost:{}", srv.addr.port());
        *iss_holder.write().unwrap() = issuer_url.clone();

        // 1. SSRF default block rejects private/localhost issuers
        let blocked = OidcDiscoveryClient::new(OidcDiscoveryConfig {
            issuer_url: issuer_url.clone(),
            ca_path: Some(ca_path.clone()),
            tls_profile: Cnsa2TlsProfile::TransitionalX509,
            allow_private_network_issuer: false,
            ..Default::default()
        });
        assert!(matches!(
            blocked.discover_and_refresh(),
            Err(DomainError::OidcForbidden(_))
        ));
        assert!(matches!(
            validate_issuer_url_policy("https://10.20.0.5:8200", false),
            Err(DomainError::OidcForbidden(_))
        ));
        for ssrf_url in [
            "https://[::ffff:127.0.0.1]:8443",
            "https://[fe80::1]:8443",
            "https://100.64.0.1:8443",
            "https://localhost.:8443",
            "https://vault.internal.:8443",
            "https://example.com/a\r\nX-Inject: 1",
            "https://example.com/a\0b",
        ] {
            assert!(
                matches!(
                    validate_issuer_url_policy(ssrf_url, false),
                    Err(DomainError::OidcForbidden(_))
                ),
                "expected SSRF/injection block for {ssrf_url}"
            );
        }

        // 2. Live RFC 8615 discovery + kid refresh over CNSA 2.0 TLS 1.3 succeeds
        let client = OidcDiscoveryClient::new(OidcDiscoveryConfig {
            issuer_url: issuer_url.clone(),
            ca_path: Some(ca_path.clone()),
            tls_profile: Cnsa2TlsProfile::TransitionalX509,
            allow_private_network_issuer: true,
            min_refresh_interval: Duration::from_millis(1),
            ..Default::default()
        });
        let (meta, count) = client.discover_and_refresh().unwrap();
        assert_eq!(count, 1);
        assert_eq!(meta.unwrap().issuer, issuer_url);
        assert_eq!(client.resolve_key("k-v1").unwrap().alg, "ES384");

        // Rotate JWKS to k-v2 and verify resolve_key triggers refresh cleanly
        *jwks_holder.write().unwrap() =
            r#"{"keys":[{"kid":"k-v2","kty":"EC","crv":"P-384","alg":"ES384","use":"sig"}]}"#
                .to_string();
        thread::sleep(Duration::from_millis(5));
        assert_eq!(client.resolve_key("k-v2").unwrap().kid, "k-v2");
        assert!(!client.used_offline_fallback());

        // 3. Issuer mismatch fails closed
        *iss_holder.write().unwrap() = "https://rogue.evil.example".to_string();
        assert!(matches!(
            client.discover_and_refresh(),
            Err(DomainError::OidcForbidden(_))
        ));

        // 4. Poisoned JWKS (ES256 / P-256) fails closed with CryptoPolicyViolation
        *iss_holder.write().unwrap() = issuer_url.clone();
        *jwks_holder.write().unwrap() =
            r#"{"keys":[{"kid":"k-p256","kty":"EC","crv":"P-256","alg":"ES256"}]}"#.to_string();
        assert!(matches!(
            client.discover_and_refresh(),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        // 5. Offline JWKS fallback succeeds when live endpoint stops, and rejects Ed25519
        drop(srv);
        let jwks_file = dir.join("offline-jwks.json");
        fs::write(
            &jwks_file,
            r#"{"keys":[{"kid":"k-offline","kty":"EC","crv":"P-384","alg":"ES384","use":"sig"}]}"#,
        )
        .unwrap();
        let offline_client = OidcDiscoveryClient::new(OidcDiscoveryConfig {
            issuer_url,
            ca_path: Some(ca_path),
            tls_profile: Cnsa2TlsProfile::TransitionalX509,
            allow_private_network_issuer: true,
            offline_jwks_file: Some(jwks_file.clone()),
            ..Default::default()
        });
        let (meta_off, off_count) = offline_client.discover_and_refresh().unwrap();
        assert!(meta_off.is_none());
        assert_eq!(off_count, 1);
        assert!(offline_client.used_offline_fallback());
        assert_eq!(
            offline_client.resolve_key("k-offline").unwrap().alg,
            "ES384"
        );

        fs::write(
            &jwks_file,
            r#"{"keys":[{"kid":"k-ed","kty":"OKP","crv":"Ed25519","alg":"EdDSA"}]}"#,
        )
        .unwrap();
        assert!(matches!(
            offline_client.discover_and_refresh(),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        // 6. Resolved-address SSRF guard blocks mixed public + private DNS records
        let mixed_addrs: Vec<SocketAddr> = [
            "93.184.216.34:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ]
        .into();
        assert!(matches!(
            validate_resolved_addrs(&mixed_addrs, "dual.example", false),
            Err(DomainError::OidcForbidden(_))
        ));
        let v4mapped_addrs: Vec<SocketAddr> =
            ["[::ffff:169.254.169.254]:443".parse().unwrap()].into();
        assert!(matches!(
            validate_resolved_addrs(&v4mapped_addrs, "meta.example", false),
            Err(DomainError::OidcForbidden(_))
        ));
        let public_addrs: Vec<SocketAddr> = ["93.184.216.34:443".parse().unwrap()].into();
        assert!(validate_resolved_addrs(&public_addrs, "public.example", false).is_ok());
        assert!(validate_resolved_addrs(&mixed_addrs, "dual.example", true).is_ok());
        assert!(matches!(
            validate_resolved_addrs(&[], "empty.example", false),
            Err(DomainError::Io(_))
        ));
        for blocked_ip in [
            "0.1.2.3",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
        ] {
            let v4: std::net::Ipv4Addr = blocked_ip.parse().unwrap();
            assert!(is_private_v4(v4), "expected {blocked_ip} to be rejected");
        }
        assert!(!is_private_v4("93.184.216.34".parse().unwrap()));

        let _ = fs::remove_dir_all(&dir);
    }
}
