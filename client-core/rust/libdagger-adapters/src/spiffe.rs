#![forbid(unsafe_code)]
//! Live SPIFFE X.509-SVID Hot-Rotation Source & Watcher.
//!
//! Reads CSI-mounted SPIRE SVID files (`ca_path`, `cert_path`, `key_path`),
//! verifies CA trust through Stage 5.2 [`TrustStoreGuard`] and extracts the leaf
//! `spiffe://` URI SAN before atomically swapping the active `rustls::ServerConfig`.
//! On any corrupt write, missing SPIFFE URI SAN, or compromised CA, rotation fails
//! closed while retaining the previous valid `ServerConfig` and SPIFFE identity.

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use libdagger_domain::{DomainError, WorkloadIdentityPort, sha384_hex};
use rustls::ServerConfig;

use crate::pki_guard::TrustStoreGuard;
use crate::tls::{
    Cnsa2TlsAcceptor, Cnsa2TlsProfile, TlsServerConfigSpec, build_server_config_from_der,
    extract_spiffe_uri_san, load_certs_from_bytes, load_private_key_from_bytes,
};

struct MaterialSnapshot {
    bundle_sha384: String,
    spiffe_id: String,
    server_config: Arc<ServerConfig>,
}

fn load_and_verify_material(spec: &TlsServerConfigSpec) -> Result<MaterialSnapshot, DomainError> {
    let ca_bytes = fs::read(&spec.ca_path)
        .map_err(|e| DomainError::Io(format!("read SVID CA '{}': {e}", spec.ca_path.display())))?;
    let cert_bytes = fs::read(&spec.cert_path).map_err(|e| {
        DomainError::Io(format!(
            "read SVID cert '{}': {e}",
            spec.cert_path.display()
        ))
    })?;
    let key_bytes = fs::read(&spec.key_path).map_err(|e| {
        DomainError::Io(format!("read SVID key '{}': {e}", spec.key_path.display()))
    })?;

    let mut digest_input =
        Vec::with_capacity(ca_bytes.len() + cert_bytes.len() + key_bytes.len() + 2);
    digest_input.extend_from_slice(&ca_bytes);
    digest_input.push(0);
    digest_input.extend_from_slice(&cert_bytes);
    digest_input.push(0);
    digest_input.extend_from_slice(&key_bytes);
    let bundle_sha384 = sha384_hex(&digest_input);

    let report = TrustStoreGuard::audit_pem_bundle(&ca_bytes)?;
    if !report.clean {
        return Err(DomainError::CryptoPolicyViolation(
            "compromised CA detected in SPIFFE X.509-SVID bundle".to_string(),
        ));
    }

    let ca_certs = load_certs_from_bytes(&ca_bytes, &spec.ca_path.display().to_string())?;
    let cert_chain = load_certs_from_bytes(&cert_bytes, &spec.cert_path.display().to_string())?;
    let leaf = cert_chain
        .first()
        .ok_or_else(|| DomainError::SpiffeUnavailable("SVID cert chain is empty".to_string()))?;
    let spiffe_id = extract_spiffe_uri_san(leaf.as_ref()).ok_or_else(|| {
        DomainError::SpiffeUnavailable(
            "X.509-SVID leaf certificate missing single spiffe:// URI SAN".to_string(),
        )
    })?;
    let key = load_private_key_from_bytes(&key_bytes, &spec.key_path.display().to_string())?;

    let server_config = build_server_config_from_der(
        ca_certs,
        cert_chain,
        key,
        spec.profile,
        spec.require_client_auth,
    )?;

    Ok(MaterialSnapshot {
        bundle_sha384,
        spiffe_id,
        server_config,
    })
}

/// Atomically reloading X.509-SVID store backing zero-downtime mTLS rotation.
pub struct RotatingSvidSource {
    spec: TlsServerConfigSpec,
    server_config: Arc<RwLock<Arc<ServerConfig>>>,
    active_spiffe_id: RwLock<String>,
    bundle_sha384: Mutex<String>,
    rotation_epoch: AtomicU64,
}

impl RotatingSvidSource {
    /// Loads and validates initial X.509-SVID material from `spec`.
    pub fn from_spec(spec: TlsServerConfigSpec) -> Result<Self, DomainError> {
        let initial = load_and_verify_material(&spec)?;
        Ok(Self {
            spec,
            server_config: Arc::new(RwLock::new(initial.server_config)),
            active_spiffe_id: RwLock::new(initial.spiffe_id),
            bundle_sha384: Mutex::new(initial.bundle_sha384),
            rotation_epoch: AtomicU64::new(1),
        })
    }

    /// Creates a [`Cnsa2TlsAcceptor`] whose TLS connections immediately pick up hot-rotated certs.
    #[must_use]
    pub fn acceptor(&self) -> Cnsa2TlsAcceptor {
        Cnsa2TlsAcceptor::from_shared(Arc::clone(&self.server_config), self.spec.profile)
    }

    #[must_use]
    pub fn profile(&self) -> Cnsa2TlsProfile {
        self.spec.profile
    }

    #[must_use]
    pub fn rotation_epoch(&self) -> u64 {
        self.rotation_epoch.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn active_spiffe_id(&self) -> String {
        self.active_spiffe_id
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn bundle_sha384(&self) -> String {
        self.bundle_sha384
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Checks on-disk SVID files and atomically swaps `ServerConfig` + SPIFFE ID if changed.
    ///
    /// Returns `Ok(true)` if rotated, `Ok(false)` if unchanged, or `Err(...)` if the candidate
    /// material failed validation (preserving the previous valid `ServerConfig`).
    pub fn reload_if_changed(&self) -> Result<bool, DomainError> {
        let candidate = load_and_verify_material(&self.spec)?;
        let mut guard = self
            .bundle_sha384
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == candidate.bundle_sha384 {
            return Ok(false);
        }

        *self
            .server_config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = candidate.server_config;
        *self
            .active_spiffe_id
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = candidate.spiffe_id;
        *guard = candidate.bundle_sha384;
        self.rotation_epoch.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    /// Starts a background daemon polling `reload_if_changed()` every `interval`.
    #[must_use]
    pub fn start_watcher(self: &Arc<Self>, interval: Duration) -> SvidWatcherHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let src = Arc::clone(self);
        let step = interval.max(Duration::from_millis(20));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                if let Err(err) = src.reload_if_changed() {
                    eprintln!("ckx-spiffe: SVID reload error: {err}");
                }
                let mut slept = Duration::ZERO;
                while slept < step && !stop_bg.load(Ordering::SeqCst) {
                    let chunk = step.saturating_sub(slept).min(Duration::from_millis(25));
                    thread::sleep(chunk);
                    slept = slept.saturating_add(chunk);
                }
            }
        });

        SvidWatcherHandle {
            stop,
            handle: Some(handle),
        }
    }
}

impl WorkloadIdentityPort for RotatingSvidSource {
    fn current_spiffe_id(&self) -> Result<String, DomainError> {
        let id = self.active_spiffe_id();
        if !id.starts_with("spiffe://") {
            return Err(DomainError::SpiffeUnavailable(
                "missing valid SPIFFE ID".to_string(),
            ));
        }
        Ok(id)
    }

    fn validate_oidc_issuer(
        &self,
        issuer: &str,
        allow_private_net: bool,
    ) -> Result<(), DomainError> {
        crate::oidc::validate_issuer_url_policy(issuer, allow_private_net)
    }
}

/// RAII handle stopping the SVID background watcher thread cleanly on drop.
pub struct SvidWatcherHandle {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for SvidWatcherHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{TlsEngineConfig, TlsSessionClient};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};

    fn issue(
        dir: &Path,
        tag: &str,
        spiffe_uri: &str,
        dns: Vec<String>,
        issuer: &Issuer<'static, KeyPair>,
    ) -> (PathBuf, PathBuf) {
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::new(dns).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::URI(spiffe_uri.try_into().unwrap()));
        let cert = params.signed_by(&kp, issuer).unwrap();
        let cp = dir.join(format!("{tag}.pem"));
        let kp_path = dir.join(format!("{tag}.key"));
        fs::write(&cp, cert.pem()).unwrap();
        fs::write(&kp_path, kp.serialize_pem()).unwrap();
        (cp, kp_path)
    }

    #[test]
    fn spiffe_svid_hot_rotates_live_and_retains_last_good_on_corrupt_write() {
        let dir = std::env::temp_dir().join(format!("ckx-spiffe-rot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ca_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "CKODEX SPIFFE CA");
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);
        let ca_path = dir.join("bundle.pem");
        fs::write(&ca_path, ca_cert.pem()).unwrap();

        let (srv_cert, srv_key) = issue(
            &dir,
            "srv-active",
            "spiffe://ckodex.internal/services/dagger-lb/epoch-1",
            vec!["localhost".to_string()],
            &ca_issuer,
        );
        let (cli_cert, cli_key) = issue(
            &dir,
            "client",
            "spiffe://ckodex.internal/ci/protected/main",
            Vec::new(),
            &ca_issuer,
        );

        let src = Arc::new(
            RotatingSvidSource::from_spec(TlsServerConfigSpec {
                ca_path: ca_path.clone(),
                cert_path: srv_cert.clone(),
                key_path: srv_key.clone(),
                profile: Cnsa2TlsProfile::TransitionalX509,
                require_client_auth: true,
            })
            .unwrap(),
        );
        assert_eq!(src.rotation_epoch(), 1);
        assert_eq!(
            src.current_spiffe_id().unwrap(),
            "spiffe://ckodex.internal/services/dagger-lb/epoch-1"
        );
        assert!(!src.reload_if_changed().unwrap());

        // Start a single-acceptor listener wired to RotatingSvidSource
        let acceptor = Arc::new(src.acceptor());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let acc_bg = Arc::clone(&acceptor);

        let srv_thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        if let Ok(mut tls) = acc_bg.accept(sock) {
                            use std::io::{Read, Write};
                            let _ = tls.set_read_timeout(Some(Duration::from_millis(100)));
                            let mut req_buf = Vec::new();
                            let mut tmp = [0u8; 2048];
                            while let Ok(n) = tls.read(&mut tmp) {
                                if n == 0 {
                                    break;
                                }
                                req_buf.extend_from_slice(&tmp[..n]);
                                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            let body = b"ok";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.write_all(body);
                            let _ = tls.flush();
                            tls.close_gracefully();
                            let mut drain = [0u8; 256];
                            let _ = tls.read(&mut drain);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let watcher = src.start_watcher(Duration::from_millis(25));

        // Rotate cert/key to epoch-2 on disk
        let (new_cert, new_key) = issue(
            &dir,
            "srv-next",
            "spiffe://ckodex.internal/services/dagger-lb/epoch-2",
            vec!["localhost".to_string()],
            &ca_issuer,
        );
        fs::copy(&new_cert, &srv_cert).unwrap();
        fs::copy(&new_key, &srv_key).unwrap();

        let mut rotated = false;
        for _ in 0..40 {
            if src.rotation_epoch() >= 2 {
                rotated = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(rotated, "watcher did not hot-rotate SVID");
        assert_eq!(
            src.current_spiffe_id().unwrap(),
            "spiffe://ckodex.internal/services/dagger-lb/epoch-2"
        );

        // Live TLS client verifies handshake still succeeds after rotation
        let client = TlsSessionClient {
            config: TlsEngineConfig {
                host_port: addr.to_string(),
                server_name: "localhost".to_string(),
                path: "/healthz".to_string(),
                ca_path: Some(ca_path.clone()),
                cert_path: Some(cli_cert),
                key_path: Some(cli_key),
            },
            profile: Cnsa2TlsProfile::TransitionalX509,
            session_token: String::new().into(),
            timeout: Duration::from_secs(3),
        };
        let (tls_conn, info) = client.connect_verified().unwrap();
        assert_eq!(info.protocol, rustls::ProtocolVersion::TLSv1_3);
        drop(tls_conn);

        // Poison CA bundle -> must fail closed and retain epoch >= 2
        let epoch_before = src.rotation_epoch();
        let bad_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut bad_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        bad_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        bad_params
            .distinguished_name
            .push(DnType::CommonName, "EM DV TLS CA - G3B");
        let bad_ca = bad_params.self_signed(&bad_kp).unwrap();
        fs::write(&ca_path, bad_ca.pem()).unwrap();
        assert!(src.reload_if_changed().is_err());
        assert_eq!(src.rotation_epoch(), epoch_before);
        assert_eq!(
            src.current_spiffe_id().unwrap(),
            "spiffe://ckodex.internal/services/dagger-lb/epoch-2"
        );

        drop(watcher);
        stop.store(true, Ordering::SeqCst);
        let _ = srv_thread.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
