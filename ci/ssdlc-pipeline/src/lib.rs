#![forbid(unsafe_code)]
//! Self-hosting SSDLC, SLSA Build Level 3, and Sovereign Release Pipeline (`ckx-release`).
//!
//! Dogfoods the repository's own `dagger-client` SDK (100%-generated GraphQL schema over Zone Z2
//! `libdagger-ffi`), embedded Microsoft `regorus` policy engine (`ckodex-gate`), AWS-LC FIPS 4.3.0
//! (NIST CMVP #5596 static reference, OE applicability under audit via POAM-2026-06) `aws-lc-rs`
//! hashing, FIPS 204 `ML-DSA-87` signing, and RFC 9162 Merkle Flight Recorder.

pub mod lifecycle_ci;

/// Consolidated hermetic CI policy invariants for the Rust SDK-only active CI workspace.
/// Replaces the retired Go CI modules under `ci/modules/` (ADR-0013).
pub mod policy {
    /// Hermetic Cargo and Git environment pins enforced on every enclave Rust build.
    pub const HERMETIC_ENV_PINS: &[(&str, &str)] = &[
        ("CARGO_NET_OFFLINE", "true"),
        ("CARGO_NET_GIT_FETCH_WITH_CLI", "false"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_ASKPASS", "/bin/false"),
        ("SSH_AUTH_SOCK", ""),
        ("CARGO_PROFILE_RELEASE_TRIM_PATHS", "object"),
    ];

    /// Required FIPS build flags across Rust, Zig, and Go polyglot SDK verification.
    pub const FIPS_BUILD_FLAGS: &[&str] = &[
        "GOFIPS140",
        "fips140=only",
        "--features",
        "fips",
        "-Dfips=true",
    ];

    /// Dagger 1.0 workspace and cache locking invariants carried forward into Rust CI.
    pub const DAGGER_WORKSPACE_INVARIANTS: &[&str] =
        &["WorkspaceDirectoryOpts", "CacheSharingModeLocked"];

    /// Offline supply-chain attestation commands verified by `ckx-verify slsa-verify`.
    pub const SUPPLY_CHAIN_MARKERS: &[&str] = &[
        "cdxgen --spec-version 1.7",
        "sbom-tools --offline validate",
        "oras attach",
        "cosign verify",
        "--offline=true",
    ];

    /// Pinned hardened Rust 1.100 toolchain image (matches `ci/dagger.toml` and `ci/dagger.lock`).
    pub const RUST_HARDENED_TOOLCHAIN_IMAGE: &str = "registry.internal.corp/toolchains/rust-hardened:1.100-bookworm@sha256:8c98557c192e5af26f32fc971516ebec17d9cf3e8ccfe7db3683ca34db8e1756";

    /// Toolchain qualification entrypoint specification for CKX-TSC-001.
    pub fn qualify_toolchain_spec() -> &'static str {
        "qualify_toolchain: verify default 1.100.1 rollback and offline locked builds across all 12 Rust workspaces"
    }
}

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::digest::{SHA256, digest};
use ckodex_gate::EmbeddedPolicyEngine;
use dagger_client::schema::query;
use dagger_client::{CryptoProfile, DaggerClient, DaggerRuntime};
use libdagger_adapters::oras::{
    CYCLONEDX_ARTIFACT_TYPE, MLDSA87_RECEIPT_ARTIFACT_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    OciDescriptor, OciLayerInput, OciLayoutStore, SPDX_ARTIFACT_TYPE,
};
use libdagger_adapters::receipt::{
    DSSE_PAYLOAD_TYPE_IN_TOTO, IN_TOTO_STATEMENT_TYPE, MlDsa87Signer, OFFLINE_BUNDLE_CONTEXT,
    SLSA_PROVENANCE_V1_PREDICATE, SLSA_VSA_V1_PREDICATE, SignedOfflineBundle, verify_dsse_slsa_v1,
    verify_dsse_slsa_vsa_v1,
};
use libdagger_domain::{
    Coherence, EvidenceStatus, LifecycleState, MerkleFlightRecorder, Presence, StateVector,
    Valence, format_rfc3339_utc, is_synthetic_digest, sha384_hex, verify_merkle_inclusion_proof,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn unique_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()))
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let dir = unique_temp_dir(prefix);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("create temp dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn read_release_version(repo_root: &Path) -> Result<String, String> {
    let path = repo_root.join("RELEASE_VERSION");
    let raw = fs::read_to_string(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("RELEASE_VERSION is empty".to_string());
    }
    Ok(trimmed.to_string())
}

pub(crate) fn read_upstream_tag(repo_root: &Path) -> Result<String, String> {
    let path = repo_root.join("specs/upstream/UPSTREAM_PROVENANCE.json");
    let raw = fs::read_to_string(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse '{}': {e}", path.display()))?;
    let tag = val["upstream_tag"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "UPSTREAM_PROVENANCE.json missing non-empty upstream_tag".to_string())?;
    Ok(tag.to_string())
}

pub(crate) fn git_commit_and_clean(repo_root: &Path) -> Result<(String, bool), String> {
    let rev = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("spawn git rev-parse: {e}"))?;
    if !rev.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed ({}): {}",
            rev.status,
            String::from_utf8_lossy(&rev.stderr).trim()
        ));
    }
    let commit = String::from_utf8_lossy(&rev.stdout).trim().to_string();
    if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid git HEAD commit '{commit}'"));
    }
    if commit.bytes().all(|b| b == b'0') {
        return Err("git HEAD commit must not be all-zero".to_string());
    }
    let st = Command::new("git")
        .args(["status", "--short"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("spawn git status: {e}"))?;
    if !st.status.success() {
        return Err(format!(
            "git status --short failed ({}): {}",
            st.status,
            String::from_utf8_lossy(&st.stderr).trim()
        ));
    }
    Ok((
        commit,
        String::from_utf8_lossy(&st.stdout).trim().is_empty(),
    ))
}

/// Configuration for running the governed 7-stage SSDLC/SLSA/Release pipeline.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub repo_root: PathBuf,
    pub out_dir: PathBuf,
    pub engine_uri: String,
    pub release_version: String,
    pub source_date_epoch: u64,
    pub expected_dagger_version: String,
    pub signer_spiffe_id: String,
    /// Release mode: `"local-dogfood"` (default) or `"enclave-release"`.
    pub release_mode: String,
    /// Optional external 32-byte ML-DSA-87 seed file for isolated key custody.
    pub signing_key_seed_file: Option<PathBuf>,
    /// Optional explicit repo-relative or absolute deliverable artifacts to inventory.
    pub extra_artifacts: Vec<String>,
    /// Optional deterministic ML-DSA-87 32-byte seed (for reproducible conformance tests).
    pub deterministic_seed: Option<[u8; 32]>,
}

impl PipelineConfig {
    /// Builds a pipeline configuration loading `RELEASE_VERSION` and `UPSTREAM_PROVENANCE.json`
    /// dynamically from `repo_root`.
    pub fn for_repo(repo_root: &Path) -> Result<Self, String> {
        let release_version = read_release_version(repo_root)?;
        let expected_dagger_version = read_upstream_tag(repo_root)?;
        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            out_dir: repo_root.join("artifacts/release"),
            engine_uri: "http://127.0.0.1:8080/query".to_string(),
            release_version,
            source_date_epoch: 1_735_689_600,
            expected_dagger_version,
            signer_spiffe_id: "spiffe://ckodex.internal/ci/signer/platform".to_string(),
            release_mode: "local-dogfood".to_string(),
            signing_key_seed_file: None,
            extra_artifacts: Vec::new(),
            deterministic_seed: None,
        })
    }
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            repo_root: PathBuf::from("."),
            out_dir: PathBuf::from("artifacts/release"),
            engine_uri: "http://127.0.0.1:8080/query".to_string(),
            release_version: String::new(),
            source_date_epoch: 1_735_689_600,
            expected_dagger_version: String::new(),
            signer_spiffe_id: "spiffe://ckodex.internal/ci/signer/platform".to_string(),
            release_mode: "local-dogfood".to_string(),
            signing_key_seed_file: None,
            extra_artifacts: Vec::new(),
            deterministic_seed: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoriedArtifact {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub sha384: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageProofRecord {
    pub stage_id: String,
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_hash_hex: String,
    pub audit_path_hex: Vec<String>,
    pub root_hex: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmittedFiles {
    pub cyclonedx_1_7: String,
    pub spdx_2_3: String,
    pub slsa_provenance_v1: String,
    pub dsse_provenance_intoto: String,
    pub dsse_vsa_intoto: String,
    pub mldsa87_bundle: String,
    pub trusted_root: String,
    pub release_manifest: String,
    pub oci_layout_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateVectorSnapshot {
    pub presence: String,
    pub valence: String,
    pub coherence: String,
    pub evidence_status: String,
    pub lifecycle: String,
    pub epoch: u64,
    pub conformant: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseReport {
    pub release_version: String,
    pub release_mode: String,
    pub git_commit: String,
    pub git_tree_clean: bool,
    pub achieved_slsa_build_level: u8,
    pub slsa_source_enforced_level: String,
    pub attestation_tier: String,
    pub ephemeral_local_key: bool,
    pub source_date_epoch: u64,
    pub dagger_engine_version: String,
    pub fips_module_name: String,
    pub fips_version: u32,
    pub signer_spiffe_id: String,
    pub artifact_digest_ref: String,
    pub provenance_sha384: String,
    pub provenance_size_bytes: i64,
    pub merkle_root_sha384: String,
    pub state_vector: StateVectorSnapshot,
    pub inventoried_artifacts: Vec<InventoriedArtifact>,
    pub regorus_policy_denies: usize,
    pub stage_receipts: Vec<StageProofRecord>,
    pub files: EmittedFiles,
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(digest(&SHA256, data).as_ref())
}

fn record_stage(
    recorder: &mut MerkleFlightRecorder,
    records: &mut Vec<(String, Vec<u8>, String)>,
    stage_id: &str,
    summary: String,
) {
    let payload = format!("stage={stage_id}|summary={summary}").into_bytes();
    recorder.append(&payload);
    records.push((stage_id.to_string(), payload, summary));
}

fn load_promoted_image_ref(repo_root: &Path, key: &str) -> Result<(String, String), String> {
    let lock_path = repo_root.join("deploy/image-digests.lock.json");
    let raw =
        fs::read_to_string(&lock_path).map_err(|e| format!("read {}: {e}", lock_path.display()))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", lock_path.display()))?;
    let entry = val
        .pointer(&format!("/images/{key}"))
        .ok_or_else(|| format!("missing image '{key}' in image-digests.lock.json"))?;
    let repo = entry["repository"].as_str().unwrap_or("");
    let tag = entry["tag"].as_str().unwrap_or("");
    let digest = entry["digest"].as_str().unwrap_or("");
    if repo.is_empty() || tag.is_empty() || is_synthetic_digest(digest) {
        return Err(format!(
            "image '{key}' has missing or synthetic digest in image-digests.lock.json"
        ));
    }
    Ok((format!("{repo}:{tag}@{digest}"), digest.to_string()))
}

fn build_cyclonedx_1_7(
    cfg: &PipelineConfig,
    artifacts: &[InventoriedArtifact],
    toolchain_digest: &str,
) -> Result<serde_json::Value, String> {
    const ORG_NAME: &str = "CKODEX Sovereign Platform Engineering";
    const ORG_EMAIL: &str = "security@ckodex.internal";
    const VCS_URL: &str = "https://git.internal.corp/ckodex/dagger-stack";
    let timestamp = format_rfc3339_utc(cfg.source_date_epoch);
    let root_ref = format!("pkg:ckodex/ckodex-dagger-stack@{}", cfg.release_version);

    let hash_for_manifest = |manifest_rel: &str| -> Result<(String, String), String> {
        let p = cfg.repo_root.join(manifest_rel);
        let bytes = fs::read(&p)
            .map_err(|e| format!("missing required SBOM manifest '{manifest_rel}': {e}"))?;
        Ok((sha256_hex(&bytes), sha384_hex(&bytes)))
    };

    let ver = cfg.release_version.as_str();
    let pkg_ref = |name: &str| format!("pkg:ckodex/{name}@{ver}");

    let internal_specs: &[(&str, &str, &str, &str)] = &[
        (
            "ckx-zygote",
            "Z1-runtime",
            "Apache-2.0",
            "runtime/rust/ckx-zygote/Cargo.toml",
        ),
        (
            "libdagger-domain",
            "Z2-client-core",
            "Apache-2.0",
            "client-core/rust/libdagger-domain/Cargo.toml",
        ),
        (
            "libdagger-adapters",
            "Z2-client-core",
            "Apache-2.0",
            "client-core/rust/libdagger-adapters/Cargo.toml",
        ),
        (
            "libdagger-ffi",
            "Z2-client-core",
            "Apache-2.0",
            "client-core/rust/libdagger-ffi/Cargo.toml",
        ),
        (
            "libdagger-zig",
            "Z2-client-core",
            "Apache-2.0",
            "client-core/zig/libdagger-zig/build.zig",
        ),
        (
            "dagger-client",
            "Z3-sdks-services",
            "Apache-2.0",
            "sdks/rust/dagger-client/Cargo.toml",
        ),
        (
            "DaggerClient-swift",
            "Z3-sdks-services",
            "Apache-2.0",
            "sdks/swift/Package.swift",
        ),
        (
            "Ckodex.Dagger",
            "Z3-sdks-services",
            "Apache-2.0",
            "sdks/csharp/src/Ckodex.Dagger/Ckodex.Dagger.csproj",
        ),
        (
            "go-purego",
            "Z3-sdks-services",
            "Apache-2.0",
            "sdks/go-purego/go.mod",
        ),
        (
            "dagger-wasm",
            "Z3-sdks-services",
            "Apache-2.0",
            "sdks/wasm-browser/kernel/Cargo.toml",
        ),
        (
            "ckodex-gate",
            "Z3-sdks-services",
            "Apache-2.0",
            "services/ckodex-gate/Cargo.toml",
        ),
        (
            "dagger-lb-rs",
            "Z3-sdks-services",
            "Apache-2.0",
            "services/dagger-lb-rs/Cargo.toml",
        ),
        (
            "dagger-lb-zig",
            "Z3-sdks-services",
            "Apache-2.0",
            "services/dagger-lb-zig/build.zig",
        ),
        (
            "ckx-cas-proxy",
            "Z3-sdks-services",
            "Apache-2.0",
            "services/ckx-cas-proxy/Cargo.toml",
        ),
        (
            "ckx-agent-sandbox",
            "Z3-sdks-services",
            "Apache-2.0",
            "services/ckx-agent-sandbox/Cargo.toml",
        ),
        (
            "ckx-dagger",
            "Z3-sdks-services",
            "Apache-2.0",
            "services/ckx-dagger/Cargo.toml",
        ),
        (
            "ckx-release",
            "Z4-ci-deploy",
            "Apache-2.0",
            "ci/ssdlc-pipeline/Cargo.toml",
        ),
    ];

    let mut components: Vec<serde_json::Value> = Vec::with_capacity(internal_specs.len() + 6);
    for (name, zone, lic, manifest_rel) in internal_specs {
        let (s256, s384) = hash_for_manifest(manifest_rel)?;
        let ref_id = pkg_ref(name);
        components.push(json!({
            "type": "library",
            "bom-ref": ref_id,
            "name": name,
            "version": ver,
            "purl": ref_id,
            "supplier": { "name": ORG_NAME },
            "licenses": [{ "license": { "id": lic } }],
            "hashes": [
                { "alg": "SHA-256", "content": s256 },
                { "alg": "SHA-384", "content": s384 }
            ],
            "externalReferences": [
                { "type": "vcs", "url": VCS_URL }
            ],
            "properties": [{ "name": "cdx:ckodex:zone", "value": zone }]
        }));
    }

    // Official CycloneDX 1.7 CBOM (Cryptographic Bill of Materials) entries
    let crypto_assets = [
        (
            "ML-KEM-1024",
            "kem",
            "1024",
            None,
            "2.16.840.1.101.3.4.4.3",
            "FIPS-203",
            256,
            5,
        ),
        (
            "ML-DSA-87",
            "signature",
            "87",
            None,
            "2.16.840.1.101.3.4.3.19",
            "FIPS-204",
            256,
            5,
        ),
        (
            "AES-256-GCM",
            "ae",
            "256",
            Some("gcm"),
            "2.16.840.1.101.3.4.1.46",
            "FIPS-197",
            256,
            1,
        ),
        (
            "SHA-384",
            "hash",
            "384",
            None,
            "2.16.840.1.101.3.4.2.2",
            "FIPS-180-4",
            192,
            1,
        ),
    ];
    for (name, primitive, param_set, mode_opt, oid, standard, sec_bits, quantum_bits) in
        crypto_assets
    {
        let mut alg_props = json!({
            "primitive": primitive,
            "parameterSetIdentifier": param_set,
            "classicalSecurityLevel": sec_bits,
            "nistQuantumSecurityLevel": quantum_bits
        });
        if let Some(m) = mode_opt {
            alg_props["mode"] = json!(m);
        }
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("cbom:{name}"),
            "name": name,
            "supplier": { "name": "National Institute of Standards and Technology" },
            "licenses": [{ "license": { "id": "Apache-2.0" } }],
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": alg_props,
                "oid": oid
            },
            "properties": [
                { "name": "cdx:ckodex:standard", "value": standard },
                { "name": "cdx:ckodex:profile", "value": "CNSA-2.0" }
            ]
        }));
    }
    let (fips_s256, fips_s384) = hash_for_manifest("third_party/aws-lc-fips/MANIFEST.json")?;
    components.push(json!({
        "type": "library",
        "bom-ref": "pkg:aws/aws-lc-fips@v3",
        "name": "AWS-LC-FIPS-v3",
        "version": "3.0.0",
        "purl": "pkg:generic/aws-lc-fips@3.0.0",
        "supplier": { "name": "Amazon Web Services" },
        "licenses": [{ "expression": "ISC AND (Apache-2.0 OR ISC) AND OpenSSL" }],
        "hashes": [
            { "alg": "SHA-256", "content": fips_s256 },
            { "alg": "SHA-384", "content": fips_s384 }
        ],
        "externalReferences": [
            { "type": "vcs", "url": "https://github.com/aws/aws-lc" }
        ],
        "properties": [
            { "name": "cdx:ckodex:fips-module", "value": "AWS-LC FIPS 4.3.0" },
            { "name": "cdx:ckodex:cmvp-certificate", "value": "5596-UNVERIFIED-OE" },
            { "name": "cdx:ckodex:standard", "value": "FIPS-140-3" }
        ]
    }));

    let mut root_depends_on: Vec<String> = internal_specs
        .iter()
        .map(|(name, _, _, _)| pkg_ref(name))
        .collect();
    root_depends_on.push("pkg:aws/aws-lc-fips@v3".to_string());

    for a in artifacts {
        let bom_ref = format!("file:{}", a.path);
        root_depends_on.push(bom_ref.clone());
        components.push(json!({
            "type": "file",
            "bom-ref": bom_ref,
            "name": a.path,
            "version": cfg.release_version,
            "purl": format!("pkg:generic/{}@{}", a.path.replace('/', "_"), cfg.release_version),
            "supplier": { "name": ORG_NAME },
            "licenses": [{ "license": { "id": "Apache-2.0" } }],
            "hashes": [
                { "alg": "SHA-256", "content": a.sha256 },
                { "alg": "SHA-384", "content": a.sha384 }
            ],
            "externalReferences": [
                { "type": "vcs", "url": VCS_URL }
            ]
        }));
    }

    let mut dependencies = vec![
        json!({
            "ref": root_ref,
            "dependsOn": root_depends_on
        }),
        json!({
            "ref": pkg_ref("libdagger-adapters"),
            "dependsOn": [
                pkg_ref("libdagger-domain"),
                "pkg:aws/aws-lc-fips@v3",
                "cbom:ML-KEM-1024",
                "cbom:ML-DSA-87",
                "cbom:AES-256-GCM",
                "cbom:SHA-384"
            ]
        }),
        json!({
            "ref": pkg_ref("libdagger-ffi"),
            "dependsOn": [pkg_ref("libdagger-adapters")]
        }),
        json!({
            "ref": pkg_ref("dagger-client"),
            "dependsOn": [pkg_ref("libdagger-ffi")]
        }),
        json!({
            "ref": pkg_ref("DaggerClient-swift"),
            "dependsOn": [pkg_ref("libdagger-ffi")]
        }),
        json!({
            "ref": pkg_ref("Ckodex.Dagger"),
            "dependsOn": [pkg_ref("libdagger-ffi")]
        }),
        json!({
            "ref": pkg_ref("go-purego"),
            "dependsOn": [pkg_ref("libdagger-ffi")]
        }),
        json!({
            "ref": pkg_ref("dagger-wasm"),
            "dependsOn": ["cbom:ML-DSA-87", "cbom:SHA-384"]
        }),
        json!({
            "ref": pkg_ref("ckodex-gate"),
            "dependsOn": [pkg_ref("libdagger-adapters")]
        }),
        json!({
            "ref": pkg_ref("dagger-lb-rs"),
            "dependsOn": [pkg_ref("libdagger-adapters"), pkg_ref("ckodex-gate")]
        }),
        json!({
            "ref": pkg_ref("ckx-release"),
            "dependsOn": [pkg_ref("dagger-client"), pkg_ref("ckodex-gate")]
        }),
    ];
    for leaf_ref in [
        pkg_ref("ckx-zygote"),
        pkg_ref("libdagger-domain"),
        pkg_ref("libdagger-zig"),
        pkg_ref("dagger-lb-zig"),
        pkg_ref("ckx-cas-proxy"),
        pkg_ref("ckx-agent-sandbox"),
        pkg_ref("ckx-dagger"),
        "pkg:aws/aws-lc-fips@v3".to_string(),
        "cbom:ML-KEM-1024".to_string(),
        "cbom:ML-DSA-87".to_string(),
        "cbom:AES-256-GCM".to_string(),
        "cbom:SHA-384".to_string(),
    ] {
        dependencies.push(json!({ "ref": leaf_ref, "dependsOn": [] }));
    }
    for a in artifacts {
        dependencies.push(json!({ "ref": format!("file:{}", a.path), "dependsOn": [] }));
    }

    let (root_s256, root_s384) = hash_for_manifest("RELEASE_VERSION")?;
    Ok(json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": format!("urn:uuid:00000000-0000-4000-8000-{:012x}", cfg.source_date_epoch),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "lifecycles": [{ "phase": "build" }],
            "authors": [{ "name": ORG_NAME, "email": ORG_EMAIL }],
            "manufacturer": {
                "name": ORG_NAME,
                "contact": [{ "email": ORG_EMAIL }]
            },
            "properties": [
                { "name": "cdx:ckodex:toolchain-digest", "value": toolchain_digest }
            ],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "tool:ckx-release",
                        "name": "ckx-release",
                        "version": cfg.release_version,
                        "supplier": { "name": ORG_NAME }
                    },
                    {
                        "type": "application",
                        "bom-ref": "tool:sbom-tools",
                        "name": "sbom-tools",
                        "version": "0.5.0",
                        "supplier": { "name": ORG_NAME }
                    }
                ]
            },
            "licenses": [{ "license": { "id": "CC0-1.0" } }],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "ckodex-dagger-stack",
                "version": cfg.release_version,
                "purl": root_ref,
                "supplier": { "name": ORG_NAME },
                "licenses": [{ "license": { "id": "Apache-2.0" } }],
                "hashes": [
                    { "alg": "SHA-256", "content": root_s256 },
                    { "alg": "SHA-384", "content": root_s384 }
                ],
                "externalReferences": [
                    { "type": "vcs", "url": VCS_URL },
                    { "type": "security-contact", "url": format!("mailto:{ORG_EMAIL}") },
                    { "type": "build-system", "url": "https://ci.internal.corp/ckodex/ssdlc-pipeline" }
                ]
            }
        },
        "components": components,
        "dependencies": dependencies,
        "compositions": [
            {
                "aggregate": "incomplete_first_party_only",
                "assemblies": [root_ref]
            }
        ]
    }))
}

fn build_spdx_2_3(cfg: &PipelineConfig, artifacts: &[InventoriedArtifact]) -> serde_json::Value {
    let packages = artifacts
        .iter()
        .enumerate()
        .map(|(idx, a)| {
            json!({
                "name": a.path,
                "SPDXID": format!("SPDXRef-Artifact-{idx}"),
                "versionInfo": cfg.release_version,
                "downloadLocation": "NOASSERTION",
                "licenseDeclared": "Apache-2.0",
                "licenseConcluded": "Apache-2.0",
                "checksums": [
                    { "algorithm": "SHA256", "checksumValue": a.sha256 },
                    { "algorithm": "SHA384", "checksumValue": a.sha384 }
                ]
            })
        })
        .collect::<Vec<_>>();

    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("ckodex-dagger-stack-{}", cfg.release_version),
        "documentNamespace": format!("https://ckodex.internal/spdx/dagger-stack/{}", cfg.release_version),
        "creationInfo": {
            "created": format_rfc3339_utc(cfg.source_date_epoch),
            "creators": [format!("Tool: ckx-release-{}", cfg.release_version)]
        },
        "packages": packages
    })
}

fn load_slsa_source_enforced_level(repo_root: &Path) -> Result<String, String> {
    let policy_path = repo_root.join("compliance/slsa-source-policy.json");
    let raw = fs::read_to_string(&policy_path)
        .map_err(|e| format!("read compliance/slsa-source-policy.json: {e}"))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("parse compliance/slsa-source-policy.json: {e}"))?;
    match val["current_enforced_level"].as_str().map(str::trim) {
        Some(lvl @ ("SLSA_SOURCE_LEVEL_2_BOOTSTRAP" | "SLSA_SOURCE_LEVEL_3")) => {
            Ok(lvl.to_string())
        }
        other => Err(format!(
            "compliance/slsa-source-policy.json invalid current_enforced_level: {other:?}"
        )),
    }
}

fn validate_cdx_with_sbom_tools(cdx_path: &Path, oscal_out: &Path) -> Result<(), String> {
    let ver = Command::new("sbom-tools")
        .arg("--version")
        .output()
        .map_err(|e| format!("sbom-tools binary required on PATH but unavailable: {e}"))?;
    if !ver.status.success() {
        return Err(format!("sbom-tools --version failed ({})", ver.status));
    }
    let val = Command::new("sbom-tools")
        .args([
            "--offline",
            "validate",
            "--standard",
            "cnsa2,pqc,cisa-2026,ntia,ssdf",
            "-o",
            "oscal-json",
            "-O",
        ])
        .arg(oscal_out)
        .arg(cdx_path)
        .output()
        .map_err(|e| format!("exec sbom-tools validate: {e}"))?;
    if !val.status.success() {
        return Err(format!(
            "sbom-tools validate failed on {} (exit {}): {}",
            cdx_path.display(),
            val.status,
            String::from_utf8_lossy(&val.stderr).trim()
        ));
    }
    for (profile, min_score) in [("standard", "80"), ("cbom", "85")] {
        let q = Command::new("sbom-tools")
            .args([
                "--offline",
                "quality",
                "--profile",
                profile,
                "--min-score",
                min_score,
                "-o",
                "summary",
            ])
            .arg(cdx_path)
            .output()
            .map_err(|e| format!("exec sbom-tools quality {profile}: {e}"))?;
        if !q.status.success() {
            return Err(format!(
                "sbom-tools quality ({profile} >= {min_score}) failed on {}",
                cdx_path.display()
            ));
        }
    }
    let ar_raw = fs::read_to_string(oscal_out)
        .map_err(|e| format!("read OSCAL output '{}': {e}", oscal_out.display()))?;
    let ar_val: serde_json::Value =
        serde_json::from_str(&ar_raw).map_err(|e| format!("parse OSCAL output: {e}"))?;
    if ar_val["assessment-results"]["metadata"]["oscal-version"].as_str() != Some("1.2.3") {
        return Err(format!(
            "sbom-tools OSCAL output '{}' missing oscal-version '1.2.3'",
            oscal_out.display()
        ));
    }
    Ok(())
}

fn inventory_workspace_files(
    repo_root: &Path,
    extra_artifacts: &[String],
) -> Result<Vec<InventoriedArtifact>, String> {
    let candidates = [
        "RELEASE_VERSION",
        "specs/abi/dagger.h",
        "specs/formal/manifest.sha384.json",
        "specs/formal/receipt.json",
        "specs/upstream/UPSTREAM_PROVENANCE.json",
        "deploy/image-digests.lock.json",
        "ci/dagger.toml",
        "ci/dagger.lock",
        "sdks/swift/Package.swift",
        "sdks/csharp/src/Ckodex.Dagger/Ckodex.Dagger.csproj",
    ];
    let mut out = Vec::new();
    for rel in candidates {
        let full = repo_root.join(rel);
        let bytes = fs::read(&full).map_err(|e| {
            format!(
                "failed reading required assurance input {}: {e}",
                full.display()
            )
        })?;
        out.push(InventoriedArtifact {
            path: rel.to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            sha384: sha384_hex(&bytes),
        });
    }

    for extra in extra_artifacts {
        let p = Path::new(extra);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        };
        let bytes = fs::read(&full)
            .map_err(|e| format!("failed reading explicit --artifact {}: {e}", full.display()))?;
        out.push(InventoriedArtifact {
            path: extra.clone(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            sha384: sha384_hex(&bytes),
        });
    }
    Ok(out)
}

/// Evaluates all 3 frozen Zone `Z0` Rego modules in-process via Microsoft `regorus`.
pub fn evaluate_release_rego_gates(
    policy_engine: &EmbeddedPolicyEngine,
    cdx_bom: &serde_json::Value,
    signer_spiffe_id: &str,
    fips_post_verified: bool,
    fips_version: u32,
) -> Result<(), String> {
    let mut crypto_obj = json!({
        "zone": "Z4-ci-deploy",
        "tls_version": "TLSv1.3",
        "tls_ciphers": ["TLS_AES_256_GCM_SHA384"],
        "kex_groups": ["MLKEM1024", "SecP384r1MLKEM1024"],
        "signature_entries": [
            { "algorithm": "ML-DSA-87", "usage": "slsa_provenance_and_receipt" }
        ],
        "hash_algorithms": ["SHA-384", "SHA-512", "HKDF-SHA384"],
        "dependencies": ["aws-lc-rs", "rustls", "ml-dsa", "ml-kem", "regorus"]
    });
    if (fips_post_verified || fips_version > 0)
        && let Some(map) = crypto_obj.as_object_mut()
    {
        map.insert("fips_post_verified".to_string(), json!(fips_post_verified));
        map.insert("fips_version".to_string(), json!(fips_version));
    }
    let crypto_input = crypto_obj.to_string();
    let crypto_denies = policy_engine
        .evaluate_fips_crypto(&crypto_input)
        .map_err(|e| format!("regorus crypto eval failed: {e}"))?;
    if !crypto_denies.is_empty() {
        return Err(format!("CNSA 2.0 policy denied release: {crypto_denies:?}"));
    }

    let zone_input = json!({
        "build_graph": {
            "edges": [
                { "source_zone": "Z4-ci-deploy", "target_zone": "Z3-sdks-services" },
                { "source_zone": "Z4-ci-deploy", "target_zone": "Z2-client-core" },
                { "source_zone": "Z4-ci-deploy", "target_zone": "Z1-runtime" },
                { "source_zone": "Z3-sdks-services", "target_zone": "Z2-client-core" },
                { "source_zone": "Z2-client-core", "target_zone": "Z0-specs" },
                { "source_zone": "Z1-runtime", "target_zone": "Z0-specs" }
            ]
        },
        "signing_claims": [
            { "zone": "Z4-ci-deploy", "spiffe_id": signer_spiffe_id }
        ]
    })
    .to_string();
    let zone_denies = policy_engine
        .evaluate_zone_boundaries(&zone_input)
        .map_err(|e| format!("regorus zone eval failed: {e}"))?;
    if !zone_denies.is_empty() {
        return Err(format!(
            "Zone/SPIFFE policy denied release: {zone_denies:?}"
        ));
    }

    let rego_components = cdx_bom["components"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|c| {
            let purl = c["purl"]
                .as_str()
                .unwrap_or("pkg:ckodex/unknown")
                .to_string();
            let lic_id = c["licenses"][0]["license"]["id"]
                .as_str()
                .unwrap_or("Apache-2.0")
                .to_string();
            json!({
                "purl": purl,
                "licenses": [{ "id": lic_id }]
            })
        })
        .collect::<Vec<_>>();

    let rust_hardened_digest = cdx_bom["metadata"]["properties"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|p| p["name"] == "cdx:ckodex:toolchain-digest")
        })
        .and_then(|p| p["value"].as_str())
        .filter(|d| !is_synthetic_digest(d))
        .ok_or_else(|| {
            "CycloneDX metadata missing non-synthetic 'cdx:ckodex:toolchain-digest' property"
                .to_string()
        })?;

    let sc_input = json!({
        "build": { "offline": true },
        "sbom": {
            "formats": ["spdx-2.3", "cyclonedx-1.7"],
            "components": rego_components
        },
        "dagger_lock": {
            "references": [{
                "name": "ckodex-release-toolchain",
                "digest": rust_hardened_digest
            }]
        },
        "anti_violations": []
    })
    .to_string();
    let sc_denies = policy_engine
        .evaluate_supply_chain(&sc_input)
        .map_err(|e| format!("regorus supply-chain eval failed: {e}"))?;
    if !sc_denies.is_empty() {
        return Err(format!("Supply-chain policy denied release: {sc_denies:?}"));
    }
    Ok(())
}

/// Executes the full 7-stage dogfooded SSDLC / SLSA Level 3 / Release Pipeline.
pub fn run_ssdlc_release_pipeline(cfg: &PipelineConfig) -> Result<ReleaseReport, String> {
    fs::create_dir_all(&cfg.out_dir)
        .map_err(|e| format!("failed to create out_dir {}: {e}", cfg.out_dir.display()))?;

    let mut recorder = MerkleFlightRecorder::new();
    let mut raw_stage_leaves: Vec<(String, Vec<u8>, String)> = Vec::new();
    let policy_engine = EmbeddedPolicyEngine::new();

    let is_enclave_release = cfg.release_mode == "enclave-release";
    if !matches!(
        cfg.release_mode.as_str(),
        "local-dogfood" | "enclave-release"
    ) {
        return Err(format!(
            "invalid release_mode '{}'; expected 'local-dogfood' or 'enclave-release'",
            cfg.release_mode
        ));
    }
    let release_version = if cfg.release_version.trim().is_empty() {
        read_release_version(&cfg.repo_root)?
    } else {
        cfg.release_version.clone()
    };
    let expected_dagger_version = if cfg.expected_dagger_version.trim().is_empty() {
        read_upstream_tag(&cfg.repo_root)?
    } else {
        cfg.expected_dagger_version.clone()
    };
    let (git_commit, git_tree_clean) = git_commit_and_clean(&cfg.repo_root)?;
    let external_key_used = cfg.signing_key_seed_file.is_some();
    let (rust_img_ref, rust_img_digest) = load_promoted_image_ref(&cfg.repo_root, "rust-hardened")?;

    // Stage 0: Proof-Before-Execution (FIPS 140-3 POST + Rego preflight)
    let require_live_fips = cfg!(feature = "fips") || is_enclave_release;
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, require_live_fips)
        .map_err(|e| format!("DaggerRuntime::init failed: {e}"))?;
    let fips_info = DaggerRuntime::fips_status()
        .map_err(|e| format!("DaggerRuntime::fips_status failed: {e}"))?;
    if require_live_fips && (!fips_info.post_verified || fips_info.fips_version == 0) {
        return Err("FIPS 140-3 POST self-test not verified".to_string());
    }
    let fips_enforced = fips_info.post_verified && fips_info.fips_version > 0;
    let empty_cdx = build_cyclonedx_1_7(cfg, &[], &rust_img_digest)?;
    evaluate_release_rego_gates(
        &policy_engine,
        &empty_cdx,
        &cfg.signer_spiffe_id,
        fips_info.post_verified,
        fips_info.fips_version,
    )?;
    record_stage(
        &mut recorder,
        &mut raw_stage_leaves,
        "stage-0-authority-and-policy",
        format!(
            "module={},fips_version={},regorus_denies=0",
            fips_info.module_name, fips_info.fips_version
        ),
    );

    // Stage 1: Connect using our own Rust SDK (`dagger-client`) & exercise Dagger Engine DAG
    let client = DaggerClient::open(&cfg.engine_uri)
        .map_err(|e| format!("DaggerClient::open failed: {e}"))?;
    let _signing_ctx_secret = client
        .set_secret(
            "env://CKX_RELEASE_SIGNING_CONTEXT",
            Some("ckx-release-ctx-v1"),
            OFFLINE_BUNDLE_CONTEXT,
        )
        .map_err(|e| format!("Dagger secret scrubbing gate failed: {e}"))?;

    let q = query(&client);
    let engine_ver = q
        .version()
        .map_err(|e| format!("Dagger query().version() failed: {e}"))?;
    if !engine_ver.starts_with(&expected_dagger_version) {
        return Err(format!(
            "unexpected Dagger engine version '{engine_ver}', expected prefix '{expected_dagger_version}'"
        ));
    }

    let _cache_id = q
        .cache_volume("ckodex-release-cargo-v1")
        .id()
        .map_err(|e| format!("Dagger cache_volume().id() failed: {e}"))?;

    let (fips_img_ref, fips_img_digest) = load_promoted_image_ref(&cfg.repo_root, "fips-builder")?;
    let (engine_img_ref, engine_img_digest) =
        load_promoted_image_ref(&cfg.repo_root, "engine-fips")?;
    let (runtime_img_ref, runtime_img_digest) =
        load_promoted_image_ref(&cfg.repo_root, "runtime-base")?;

    let release_tag = format!("ckodex-release-{release_version}-cnsa2");
    let materialized_tag = q
        .directory()
        .with_new_file("RELEASE_ID", &release_tag)
        .file("RELEASE_ID")
        .contents()
        .map_err(|e| format!("Dagger directory RELEASE_ID check failed: {e}"))?;
    if materialized_tag != release_tag {
        return Err(format!(
            "Dagger RELEASE_ID roundtrip mismatch: got '{materialized_tag}', expected '{release_tag}'"
        ));
    }
    record_stage(
        &mut recorder,
        &mut raw_stage_leaves,
        "stage-1-dagger-engine-session",
        format!("engine_ver={engine_ver},release_tag={materialized_tag}"),
    );

    // Stage 2: Cryptographic workspace assurance inventory (SHA-256 + SHA-384)
    let artifacts = inventory_workspace_files(&cfg.repo_root, &cfg.extra_artifacts)?;
    record_stage(
        &mut recorder,
        &mut raw_stage_leaves,
        "stage-2-ssdlc-evidence-inventory",
        format!("inventoried_count={}", artifacts.len()),
    );

    // Stage 3: Dual SBOMs (CycloneDX 1.7 + SPDX 2.3) + live regorus supply-chain gate
    let cdx_doc = build_cyclonedx_1_7(cfg, &artifacts, &rust_img_digest)?;
    let spdx_doc = build_spdx_2_3(cfg, &artifacts);
    evaluate_release_rego_gates(
        &policy_engine,
        &cdx_doc,
        &cfg.signer_spiffe_id,
        fips_info.post_verified,
        fips_info.fips_version,
    )?;

    let cdx_path = cfg.out_dir.join("sbom.cdx.json");
    let spdx_path = cfg.out_dir.join("sbom.spdx.json");
    let cdx_bytes = serde_json::to_vec_pretty(&cdx_doc)
        .map_err(|e| format!("serialize CycloneDX 1.7 failed: {e}"))?;
    let spdx_bytes = serde_json::to_vec_pretty(&spdx_doc)
        .map_err(|e| format!("serialize SPDX 2.3 failed: {e}"))?;
    fs::write(&cdx_path, &cdx_bytes)
        .map_err(|e| format!("write {} failed: {e}", cdx_path.display()))?;
    fs::write(&spdx_path, &spdx_bytes)
        .map_err(|e| format!("write {} failed: {e}", spdx_path.display()))?;

    // Mandatory offline sbom-tools CycloneDX 1.7 -> OSCAL 1.2.3 validation & quality gate
    validate_cdx_with_sbom_tools(&cdx_path, &cfg.out_dir.join("sbom-oscal-1.2.3-ar.json"))?;

    record_stage(
        &mut recorder,
        &mut raw_stage_leaves,
        "stage-3-dual-sbom-cdx17-spdx23",
        format!(
            "cdx_sha384={},spdx_sha384={}",
            sha384_hex(&cdx_bytes),
            sha384_hex(&spdx_bytes)
        ),
    );

    // Stage 4: SLSA Build Level 3 Provenance (in-toto Statement v1) materialized via Dagger DAG
    let cdx_sha256 = sha256_hex(&cdx_bytes);
    let cdx_sha384 = sha384_hex(&cdx_bytes);
    let spdx_sha256 = sha256_hex(&spdx_bytes);
    let spdx_sha384 = sha384_hex(&spdx_bytes);

    let mut subjects: Vec<serde_json::Value> = vec![
        json!({
            "name": "sbom.cdx.json",
            "digest": { "sha256": cdx_sha256, "sha384": cdx_sha384 }
        }),
        json!({
            "name": "sbom.spdx.json",
            "digest": { "sha256": spdx_sha256, "sha384": spdx_sha384 }
        }),
    ];
    for a in &artifacts {
        subjects.push(json!({
            "name": a.path,
            "digest": { "sha256": a.sha256, "sha384": a.sha384 }
        }));
    }
    let mut resolved_deps: Vec<serde_json::Value> = artifacts
        .iter()
        .map(|a| {
            json!({
                "uri": format!("workspace://{}", a.path),
                "digest": { "sha256": a.sha256, "sha384": a.sha384 }
            })
        })
        .collect();
    for (img_uri, img_dig) in [
        (rust_img_ref, rust_img_digest),
        (fips_img_ref, fips_img_digest),
        (engine_img_ref, engine_img_digest),
        (runtime_img_ref, runtime_img_digest),
    ] {
        resolved_deps.push(json!({
            "uri": format!("oci://{img_uri}"),
            "digest": { "sha256": img_dig.trim_start_matches("sha256:") }
        }));
    }
    let started_on = format_rfc3339_utc(cfg.source_date_epoch);
    let finished_on = format_rfc3339_utc(cfg.source_date_epoch.saturating_add(1));
    let signer_isolation = if external_key_used {
        "external-key-custody"
    } else {
        "local-dogfood-signer"
    };
    let achieved_slsa_level: u8 =
        if is_enclave_release && external_key_used && fips_enforced && git_tree_clean {
            3
        } else {
            1
        };

    let provenance_doc = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": SLSA_PROVENANCE_V1_PREDICATE,
        "predicate": {
            "buildDefinition": {
                "buildType": "https://ckodex.internal/dagger-stack/ssdlc-release/v1",
                "externalParameters": {
                    "releaseVersion": cfg.release_version,
                    "gitCommit": git_commit,
                    "gitTreeClean": git_tree_clean,
                    "sourceDateEpoch": cfg.source_date_epoch,
                    "daggerEngineVersion": engine_ver,
                    "offline": true,
                    "cryptoProfile": "CNSA2_STRICT"
                },
                "internalParameters": {
                    "releaseMode": cfg.release_mode,
                    "hermetic": is_enclave_release,
                    "networkIsolated": is_enclave_release,
                    "fips140Enforced": fips_enforced,
                    "cnsa2Profile": "CNSA2_STRICT",
                    "isolationRuntime": if is_enclave_release { "kata-clh" } else { "local-dagger-session" },
                    "signerIsolation": signer_isolation,
                    "targetSlsaBuildLevel": 3,
                    "achievedSlsaBuildLevel": achieved_slsa_level
                },
                "resolvedDependencies": resolved_deps
            },
            "runDetails": {
                "builder": {
                    "id": cfg.signer_spiffe_id,
                    "version": { "ckx-release": cfg.release_version, "dagger": engine_ver }
                },
                "metadata": {
                    "invocationId": format!("inv-{}", cfg.source_date_epoch),
                    "startedOn": started_on,
                    "finishedOn": finished_on,
                    "reproducible": git_tree_clean && external_key_used,
                    "fipsModule": fips_info.module_name,
                    "fipsVersion": fips_info.fips_version
                },
                "byproducts": [
                    {
                        "name": "sbom.cdx.json",
                        "mediaType": "application/vnd.cyclonedx+json",
                        "digest": { "sha256": cdx_sha256, "sha384": cdx_sha384 }
                    },
                    {
                        "name": "sbom.spdx.json",
                        "mediaType": "application/spdx+json",
                        "digest": { "sha256": spdx_sha256, "sha384": spdx_sha384 }
                    }
                ]
            }
        }
    });
    let prov_bytes = serde_json::to_vec_pretty(&provenance_doc)
        .map_err(|e| format!("serialize provenance failed: {e}"))?;
    let prov_str = String::from_utf8(prov_bytes.clone())
        .map_err(|e| format!("provenance UTF-8 error: {e}"))?;
    let prov_sha256 = sha256_hex(&prov_bytes);
    let prov_sha384 = sha384_hex(&prov_bytes);

    let dag_dir = q
        .directory()
        .with_new_file("provenance.slsa.json", &prov_str)
        .with_new_file("provenance.sha384", &prov_sha384);
    let dag_prov_sha384 = dag_dir
        .file("provenance.sha384")
        .contents()
        .map_err(|e| format!("Dagger provenance.sha384 roundtrip failed: {e}"))?;
    if dag_prov_sha384 != prov_sha384 {
        return Err(format!(
            "Dagger provenance.sha384 mismatch: got '{dag_prov_sha384}', expected '{prov_sha384}'"
        ));
    }
    let dag_prov_size = dag_dir
        .file("provenance.slsa.json")
        .size()
        .map_err(|e| format!("Dagger provenance.slsa.json size check failed: {e}"))?;
    let expected_prov_len = i64::try_from(prov_bytes.len())
        .map_err(|_| "provenance size overflowed i64".to_string())?;
    if dag_prov_size != expected_prov_len {
        return Err(format!(
            "Dagger provenance size mismatch: got {dag_prov_size}, expected {expected_prov_len}"
        ));
    }

    let prov_path = cfg.out_dir.join("provenance.slsa.json");
    fs::write(&prov_path, &prov_bytes)
        .map_err(|e| format!("write {} failed: {e}", prov_path.display()))?;
    record_stage(
        &mut recorder,
        &mut raw_stage_leaves,
        "stage-4-slsa-l3-provenance",
        format!("prov_sha256={prov_sha256},prov_sha384={prov_sha384},size={dag_prov_size}"),
    );

    // Stage 5: FIPS 204 ML-DSA-87 Signing + RFC 9162 Merkle Inclusion Proofs + Truthful Lifecycle
    let signer = if let Some(seed_path) = &cfg.signing_key_seed_file {
        let seed_bytes = Zeroizing::new(
            fs::read(seed_path)
                .map_err(|e| format!("read signing key seed '{}': {e}", seed_path.display()))?,
        );
        if seed_bytes.len() != 32 {
            return Err("signing key seed file must be exactly 32 bytes".to_string());
        }
        let mut seed_arr = Zeroizing::new([0u8; 32]);
        seed_arr.copy_from_slice(&seed_bytes);
        MlDsa87Signer::from_seed(*seed_arr)
    } else {
        match cfg.deterministic_seed {
            Some(seed) => MlDsa87Signer::from_seed(seed),
            None => MlDsa87Signer::generate_random()
                .map_err(|e| format!("ML-DSA-87 keygen failed: {e}"))?,
        }
    };
    // Canonical deliverable commitment digest over sorted subject sha256 entries
    let mut subject_lines: Vec<String> = artifacts
        .iter()
        .map(|a| format!("{}:{}", a.path, a.sha256))
        .collect();
    subject_lines.sort();
    let deliverables_sha256 = sha256_hex(subject_lines.join("\n").as_bytes());
    let artifact_digest_ref =
        format!("registry.internal.corp/releases/dagger-stack@sha256:{deliverables_sha256}");
    let sign_msg = format!("{artifact_digest_ref}|{prov_sha384}");
    let sig_bytes = signer
        .sign_with_context(sign_msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
        .map_err(|e| format!("ML-DSA-87 sign failed: {e}"))?;
    let bundle = SignedOfflineBundle {
        artifact_digest_ref: artifact_digest_ref.clone(),
        algorithm: "ML-DSA-87".to_string(),
        payload_sha384: prov_sha384.clone(),
        verifying_key_hex: signer.verifying_key_hex(),
        signature_hex: hex::encode(&sig_bytes),
    };
    let bundle_path = cfg.out_dir.join("bundle.mldsa87.json");
    let bundle_bytes = serde_json::to_vec_pretty(&bundle)
        .map_err(|e| format!("serialize ML-DSA-87 bundle failed: {e}"))?;
    fs::write(&bundle_path, &bundle_bytes)
        .map_err(|e| format!("write {} failed: {e}", bundle_path.display()))?;

    // Emit SLSA v1.0 DSSE v1 envelope (standard Base64 signature) wrapping the in-toto Statement v1
    let dsse_env = signer
        .sign_dsse_envelope(DSSE_PAYLOAD_TYPE_IN_TOTO, &prov_bytes)
        .map_err(|e| format!("DSSE SLSA v1 sign failed: {e}"))?;
    let dsse_path = cfg.out_dir.join("provenance.intoto.jsonl");
    let mut dsse_bytes = serde_json::to_vec(&dsse_env)
        .map_err(|e| format!("serialize DSSE envelope failed: {e}"))?;
    dsse_bytes.push(b'\n');
    fs::write(&dsse_path, &dsse_bytes)
        .map_err(|e| format!("write {} failed: {e}", dsse_path.display()))?;

    // Emit SLSA Verification Summary Attestation (VSA v1.0) DSSE envelope with truthful levels
    let policy_source_level = load_slsa_source_enforced_level(&cfg.repo_root)?;
    let ephemeral_local_key = !external_key_used;
    let attestation_tier = if is_enclave_release && external_key_used && fips_enforced {
        "ENCLAVE_RELEASE_ATTESTATION"
    } else {
        "LOCAL_DEV_ATTESTATION"
    };
    let slsa_source_level = if attestation_tier == "LOCAL_DEV_ATTESTATION"
        && policy_source_level == "SLSA_SOURCE_LEVEL_3"
    {
        "SLSA_SOURCE_LEVEL_2_BOOTSTRAP".to_string()
    } else {
        policy_source_level
    };
    let mut verified_levels = vec![
        if achieved_slsa_level == 3 {
            "SLSA_BUILD_LEVEL_3"
        } else {
            "SLSA_BUILD_LEVEL_1"
        },
        slsa_source_level.as_str(),
        "CKODEX_CNSA2_STRICT",
        "CKODEX_OSCAL_1_2_3",
        "CKODEX_CYCLONEDX_1_7",
    ];
    if fips_enforced {
        verified_levels.push("CKODEX_AWSLC_FIPS_4_3_0_POST");
    }
    let vsa_stmt = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{
            "name": "dagger-stack",
            "digest": { "sha256": deliverables_sha256 }
        }],
        "predicateType": SLSA_VSA_V1_PREDICATE,
        "predicate": {
            "verifier": { "id": cfg.signer_spiffe_id },
            "timeVerified": finished_on,
            "resourceUri": artifact_digest_ref,
            "policy": { "uri": "https://ckodex.internal/policies/ssdlc-slsa/v1" },
            "verificationResult": "PASSED",
            "verifiedLevels": verified_levels,
            "attestation_tier": attestation_tier,
            "ephemeral_local_key": ephemeral_local_key
        }
    });
    let vsa_bytes = serde_json::to_vec_pretty(&vsa_stmt)
        .map_err(|e| format!("serialize SLSA VSA v1.0 failed: {e}"))?;
    let vsa_env = signer
        .sign_dsse_envelope(DSSE_PAYLOAD_TYPE_IN_TOTO, &vsa_bytes)
        .map_err(|e| format!("DSSE SLSA VSA v1.0 sign failed: {e}"))?;
    let vsa_path = cfg.out_dir.join("vsa.intoto.jsonl");
    let mut vsa_dsse_bytes =
        serde_json::to_vec(&vsa_env).map_err(|e| format!("serialize VSA DSSE failed: {e}"))?;
    vsa_dsse_bytes.push(b'\n');
    fs::write(&vsa_path, &vsa_dsse_bytes)
        .map_err(|e| format!("write {} failed: {e}", vsa_path.display()))?;

    let src_root = cfg
        .repo_root
        .join("specs/conformance/airgap-fixtures/trusted-root.json");
    let mut root_val: serde_json::Value = serde_json::from_slice(
        &fs::read(&src_root).map_err(|e| format!("read {}: {e}", src_root.display()))?,
    )
    .map_err(|e| format!("parse {}: {e}", src_root.display()))?;
    let signer_vk_hex = signer.verifying_key_hex();
    let signer_vk_bytes =
        hex::decode(&signer_vk_hex).map_err(|e| format!("decode signer vk: {e}"))?;
    let signer_vk_sha384 = sha384_hex(&signer_vk_bytes);
    root_val["trustedSigners"] = json!([{
        "id": cfg.signer_spiffe_id,
        "algorithm": "ML-DSA-87",
        "verifyingKeySha384": signer_vk_sha384,
        "verifyingKeyHex": signer_vk_hex
    }]);
    let dst_root = cfg.out_dir.join("trusted-root.json");
    let dst_root_bytes = serde_json::to_vec_pretty(&root_val)
        .map_err(|e| format!("serialize trusted-root.json: {e}"))?;
    fs::write(&dst_root, &dst_root_bytes)
        .map_err(|e| format!("write {} failed: {e}", dst_root.display()))?;

    record_stage(
        &mut recorder,
        &mut raw_stage_leaves,
        "stage-5-mldsa87-signing-and-merkle-ledger",
        format!("digest_ref={artifact_digest_ref},alg=ML-DSA-87,signer_sha384={signer_vk_sha384}"),
    );

    // Stage 6: Zero-Trust Offline Verification + Fail-Closed Negative Tamper & Unpinned-Key Gates
    let bundle_path_str = bundle_path.to_string_lossy().into_owned();
    let dst_root_str = dst_root.to_string_lossy().into_owned();
    client
        .verify_artifact(&artifact_digest_ref, &bundle_path_str, &dst_root_str, true)
        .map_err(|e| format!("SDK verify_artifact failed on valid release bundle: {e}"))?;

    // Stage negative test files outside cfg.out_dir inside an RAII temporary directory.
    let neg_dir = TempDirGuard::create("ckx-release-neg")?;

    // Negative gate 1: flip one hex nibble in a temporary tampered bundle and assert failure
    let mut tampered = bundle.clone();
    let first = tampered.signature_hex.chars().next().unwrap_or('0');
    let flipped = if first == '0' { '1' } else { '0' };
    tampered
        .signature_hex
        .replace_range(0..1, &flipped.to_string());
    let tampered_path = neg_dir.path().join("tampered-bundle.json");
    fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).map_err(|e| format!("tamper json: {e}"))?,
    )
    .map_err(|e| format!("write temp tampered bundle: {e}"))?;
    let tamper_res = client.verify_artifact(
        &artifact_digest_ref,
        &tampered_path.to_string_lossy(),
        &dst_root_str,
        true,
    );
    if tamper_res.is_ok() {
        return Err("SECURITY GATE FAILED: tampered ML-DSA-87 bundle was accepted!".to_string());
    }

    // Negative gate 2: valid signature from unpinned rogue ML-DSA-87 key MUST fail closed
    let rogue_signer =
        MlDsa87Signer::generate_random().map_err(|e| format!("rogue keygen failed: {e}"))?;
    let rogue_sig = rogue_signer
        .sign_with_context(sign_msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
        .map_err(|e| format!("rogue sign failed: {e}"))?;
    let rogue_bundle = SignedOfflineBundle {
        artifact_digest_ref: artifact_digest_ref.clone(),
        algorithm: "ML-DSA-87".to_string(),
        payload_sha384: prov_sha384.clone(),
        verifying_key_hex: rogue_signer.verifying_key_hex(),
        signature_hex: hex::encode(rogue_sig),
    };
    let rogue_path = neg_dir.path().join("rogue-bundle.json");
    fs::write(
        &rogue_path,
        serde_json::to_vec_pretty(&rogue_bundle).map_err(|e| format!("rogue json: {e}"))?,
    )
    .map_err(|e| format!("write temp rogue bundle: {e}"))?;
    let rogue_res = client.verify_artifact(
        &artifact_digest_ref,
        &rogue_path.to_string_lossy(),
        &dst_root_str,
        true,
    );
    drop(neg_dir);
    if rogue_res.is_ok() {
        return Err("SECURITY GATE FAILED: unpinned ML-DSA-87 key was accepted!".to_string());
    }

    // Verify DSSE SLSA v1.0 envelope against pinned trusted-root + downgrade & unpinned checks
    verify_dsse_slsa_v1(
        &dsse_env,
        &cfg.signer_spiffe_id,
        Some(&cdx_sha256),
        &dst_root_bytes,
    )
    .map_err(|e| format!("DSSE SLSA v1.0 verification failed: {e}"))?;
    let mut bad_dsse = dsse_env.clone();
    bad_dsse.signatures[0].alg = "Ed25519".to_string();
    if verify_dsse_slsa_v1(
        &bad_dsse,
        &cfg.signer_spiffe_id,
        Some(&cdx_sha256),
        &dst_root_bytes,
    )
    .is_ok()
    {
        return Err("SECURITY GATE FAILED: downgraded DSSE envelope was accepted!".to_string());
    }
    let rogue_dsse = rogue_signer
        .sign_dsse_envelope(DSSE_PAYLOAD_TYPE_IN_TOTO, &prov_bytes)
        .map_err(|e| format!("rogue DSSE sign failed: {e}"))?;
    if verify_dsse_slsa_v1(
        &rogue_dsse,
        &cfg.signer_spiffe_id,
        Some(&cdx_sha256),
        &dst_root_bytes,
    )
    .is_ok()
    {
        return Err("SECURITY GATE FAILED: unpinned DSSE signer key was accepted!".to_string());
    }
    let required_vsa_levels = if achieved_slsa_level == 3 {
        vec!["SLSA_BUILD_LEVEL_3", slsa_source_level.as_str()]
    } else {
        vec!["SLSA_BUILD_LEVEL_1", slsa_source_level.as_str()]
    };
    verify_dsse_slsa_vsa_v1(
        &vsa_env,
        &cfg.signer_spiffe_id,
        &required_vsa_levels,
        &dst_root_bytes,
    )
    .map_err(|e| format!("DSSE SLSA VSA v1.0 verification failed: {e}"))?;
    let mut bad_vsa = vsa_env.clone();
    bad_vsa.signatures[0].alg = "Ed25519".to_string();
    if verify_dsse_slsa_vsa_v1(
        &bad_vsa,
        &cfg.signer_spiffe_id,
        &required_vsa_levels,
        &dst_root_bytes,
    )
    .is_ok()
    {
        return Err("SECURITY GATE FAILED: downgraded DSSE VSA was accepted!".to_string());
    }

    record_stage(
        &mut recorder,
        &mut raw_stage_leaves,
        "stage-6-offline-zero-trust-verification",
        "valid_bundle=VERIFIED,tampered_bundle=REJECTED_FAIL_CLOSED,unpinned_key=REJECTED_FAIL_CLOSED,dsse_slsa_v1=VERIFIED"
            .to_string(),
    );

    // Compute and verify RFC 9162 inclusion proofs across ALL 7 stages
    let merkle_root_sha384 = recorder.root_hex();
    let mut stage_receipts = Vec::with_capacity(raw_stage_leaves.len());
    for (idx, (stage_id, payload, summary)) in raw_stage_leaves.iter().enumerate() {
        let proof = recorder
            .inclusion_proof(idx)
            .map_err(|e| format!("Merkle inclusion proof failed for {stage_id}: {e}"))?;
        verify_merkle_inclusion_proof(payload, &proof)
            .map_err(|e| format!("Merkle proof self-check failed for {stage_id}: {e}"))?;
        stage_receipts.push(StageProofRecord {
            stage_id: stage_id.clone(),
            leaf_index: proof.leaf_index,
            tree_size: proof.tree_size,
            leaf_hash_hex: proof.leaf_hash_hex,
            audit_path_hex: proof.audit_path_hex,
            root_hex: proof.root_hex,
            summary: summary.clone(),
        });
    }

    let is_rc = release_version.contains("-rc.")
        || release_version.contains("-alpha")
        || release_version.contains("-beta");
    let promote_ga =
        is_enclave_release && external_key_used && fips_enforced && git_tree_clean && !is_rc;
    let lifecycle_label = if promote_ga {
        "ProductionGa"
    } else if is_enclave_release {
        "ReleaseCandidateEnclave"
    } else {
        "ReleaseCandidateDogfood"
    };
    let sv = StateVector {
        presence: Presence::Present,
        valence: Valence::Positive,
        coherence: Coherence::Coherent,
        evidence_status: if promote_ga {
            EvidenceStatus::Verified
        } else {
            EvidenceStatus::Unverified
        },
        lifecycle: if promote_ga {
            LifecycleState::ProductionGa
        } else {
            LifecycleState::SignedCandidate
        },
        epoch: cfg.source_date_epoch,
        anti_relations: Vec::new(),
    };
    if promote_ga && !sv.is_conformant() {
        return Err("final StateVector is not conformant for ProductionGa".to_string());
    }

    let manifest_path = cfg.out_dir.join("release-manifest.json");
    let oci_layout_path = cfg.out_dir.join("oci-layout");
    let oci_layout_str = oci_layout_path.to_string_lossy().into_owned();
    let report = ReleaseReport {
        release_version: cfg.release_version.clone(),
        release_mode: cfg.release_mode.clone(),
        git_commit,
        git_tree_clean,
        achieved_slsa_build_level: achieved_slsa_level,
        slsa_source_enforced_level: slsa_source_level,
        attestation_tier: attestation_tier.to_string(),
        ephemeral_local_key,
        source_date_epoch: cfg.source_date_epoch,
        dagger_engine_version: engine_ver,
        fips_module_name: fips_info.module_name,
        fips_version: fips_info.fips_version,
        signer_spiffe_id: cfg.signer_spiffe_id.clone(),
        artifact_digest_ref,
        provenance_sha384: prov_sha384,
        provenance_size_bytes: dag_prov_size,
        merkle_root_sha384,
        state_vector: StateVectorSnapshot {
            presence: "Present".to_string(),
            valence: "Positive".to_string(),
            coherence: "Coherent".to_string(),
            evidence_status: if promote_ga {
                "Verified".to_string()
            } else {
                "Unverified".to_string()
            },
            lifecycle: lifecycle_label.to_string(),
            epoch: cfg.source_date_epoch,
            conformant: sv.is_conformant(),
        },
        inventoried_artifacts: artifacts,
        regorus_policy_denies: 0,
        stage_receipts,
        files: EmittedFiles {
            cyclonedx_1_7: cdx_path.to_string_lossy().into_owned(),
            spdx_2_3: spdx_path.to_string_lossy().into_owned(),
            slsa_provenance_v1: prov_path.to_string_lossy().into_owned(),
            dsse_provenance_intoto: dsse_path.to_string_lossy().into_owned(),
            dsse_vsa_intoto: vsa_path.to_string_lossy().into_owned(),
            mldsa87_bundle: bundle_path_str,
            trusted_root: dst_root_str,
            release_manifest: manifest_path.to_string_lossy().into_owned(),
            oci_layout_dir: oci_layout_str,
        },
    };
    let manifest_bytes = serde_json::to_vec_pretty(&report)
        .map_err(|e| format!("serialize release manifest failed: {e}"))?;
    fs::write(&manifest_path, &manifest_bytes)
        .map_err(|e| format!("write {} failed: {e}", manifest_path.display()))?;

    // Pack offline OCI Image Layout 1.0.0 with subject + 3 OCI 1.1 Referrers
    let layout = OciLayoutStore::init(&oci_layout_path)
        .map_err(|e| format!("init OCI layout '{}': {e}", oci_layout_path.display()))?;
    let subj_res = layout
        .pack_artifact(
            "application/vnd.ckodex.release.manifest.v1+json",
            None,
            &[OciLayerInput {
                media_type: "application/vnd.ckodex.release.manifest.v1+json".to_string(),
                data: manifest_bytes,
                annotations: BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    "release-manifest.json".to_string(),
                )]),
            }],
            BTreeMap::from([(
                "org.ckodex.release.version".to_string(),
                cfg.release_version.clone(),
            )]),
        )
        .map_err(|e| format!("pack release-manifest into OCI layout: {e}"))?;
    let subject_desc = OciDescriptor {
        media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
        digest: subj_res.manifest_digest,
        size: subj_res.manifest_size,
        annotations: None,
        artifact_type: None,
    };
    let cdx_bytes_for_oci = fs::read(&cdx_path)
        .map_err(|e| format!("read {} for OCI layout: {e}", cdx_path.display()))?;
    layout
        .pack_artifact(
            CYCLONEDX_ARTIFACT_TYPE,
            Some(subject_desc.clone()),
            &[OciLayerInput {
                media_type: CYCLONEDX_ARTIFACT_TYPE.to_string(),
                data: cdx_bytes_for_oci,
                annotations: BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    "sbom.cdx.json".to_string(),
                )]),
            }],
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack CycloneDX referrer into OCI layout: {e}"))?;
    let spdx_bytes_for_oci = fs::read(&spdx_path)
        .map_err(|e| format!("read {} for OCI layout: {e}", spdx_path.display()))?;
    layout
        .pack_artifact(
            SPDX_ARTIFACT_TYPE,
            Some(subject_desc.clone()),
            &[OciLayerInput {
                media_type: SPDX_ARTIFACT_TYPE.to_string(),
                data: spdx_bytes_for_oci,
                annotations: BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    "sbom.spdx.json".to_string(),
                )]),
            }],
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack SPDX referrer into OCI layout: {e}"))?;
    layout
        .pack_artifact(
            DSSE_PAYLOAD_TYPE_IN_TOTO,
            Some(subject_desc),
            &[
                OciLayerInput {
                    media_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
                    data: dsse_bytes,
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "provenance.intoto.jsonl".to_string(),
                    )]),
                },
                OciLayerInput {
                    media_type: MLDSA87_RECEIPT_ARTIFACT_TYPE.to_string(),
                    data: bundle_bytes,
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "bundle.mldsa87.json".to_string(),
                    )]),
                },
                OciLayerInput {
                    media_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
                    data: vsa_dsse_bytes,
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "vsa.intoto.jsonl".to_string(),
                    )]),
                },
            ],
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack DSSE/ML-DSA-87 referrer into OCI layout: {e}"))?;
    let oci_audit = layout
        .verify_all()
        .map_err(|e| format!("verify release OCI layout: {e}"))?;
    if oci_audit.manifests_verified != 4 {
        return Err(format!(
            "expected 4 verified OCI manifests in release layout, got {}",
            oci_audit.manifests_verified
        ));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn dogfood_ssdlc_release_pipeline_end_to_end_with_mock_dagger_session() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let mut captured_sha384 = String::new();
            let mut captured_size: usize = 0;

            for _ in 0..5 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read headers + body based on Content-Length
                loop {
                    let n = sock.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let lower = l.to_ascii_lowercase();
                                lower
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let hdr_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let req_json: serde_json::Value =
                    serde_json::from_slice(&buf[hdr_end + 4..]).unwrap();
                let qstr = req_json["query"].as_str().unwrap_or("");
                let body = if qstr.contains("{version}") {
                    r#"{"data":{"version":"v1.0.1+mock"}}"#.to_string()
                } else if qstr.contains("cacheVolume") {
                    r#"{"data":{"cacheVolume":{"id":"cache-release-v1"}}}"#.to_string()
                } else if qstr.contains("RELEASE_ID") {
                    r#"{"data":{"directory":{"withNewFile":{"file":{"contents":"ckodex-release-1.0.1-rc.2-cnsa2"}}}}}"#.to_string()
                } else if qstr.contains("file(path:\"provenance.sha384\"){contents}") {
                    if let Some(start) = qstr.rfind("contents:\"") {
                        let after = &qstr[start + "contents:\"".len()..];
                        let end = after.find('"').unwrap_or(96);
                        captured_sha384 = after[..end].to_string();
                    }
                    let p_marker = "path:\"provenance.slsa.json\",contents:\"";
                    if let Some(p1) = qstr.find(p_marker) {
                        let a = &qstr[p1 + p_marker.len()..];
                        if let Some(p2) = a.find("\"){withNewFile") {
                            let unescaped = a[..p2]
                                .replace("\\\\", "\\")
                                .replace("\\\"", "\"")
                                .replace("\\n", "\n");
                            captured_size = unescaped.len();
                        }
                    }
                    format!(
                        "{{\"data\":{{\"directory\":{{\"withNewFile\":{{\"withNewFile\":{{\"file\":{{\"contents\":\"{captured_sha384}\"}}}}}}}}}}}}"
                    )
                } else if qstr.contains("file(path:\"provenance.slsa.json\"){size}") {
                    format!(
                        "{{\"data\":{{\"directory\":{{\"withNewFile\":{{\"withNewFile\":{{\"file\":{{\"size\":{captured_size}}}}}}}}}}}}}"
                    )
                } else {
                    "{}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).unwrap();
            }
        });

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let out_dir = unique_temp_dir("ckx-release-e2e");
        let _ = fs::remove_dir_all(&out_dir);

        let mut cfg = PipelineConfig::for_repo(&repo_root).unwrap();
        cfg.out_dir = out_dir.clone();
        cfg.engine_uri = format!("http://{addr}/query");
        cfg.deterministic_seed = Some([0x42; 32]);
        let report = run_ssdlc_release_pipeline(&cfg).expect("release pipeline must succeed");
        srv.join().unwrap();

        assert!(report.fips_module_name.contains("AWS-LC"));
        if cfg!(feature = "fips") {
            assert!(report.fips_version > 0);
        } else {
            assert_eq!(report.fips_version, 0);
        }
        assert_eq!(report.regorus_policy_denies, 0);
        assert_eq!(report.stage_receipts.len(), 7);
        assert_eq!(report.release_mode, "local-dogfood");
        assert_eq!(report.achieved_slsa_build_level, 1);
        assert_eq!(
            report.slsa_source_enforced_level,
            "SLSA_SOURCE_LEVEL_2_BOOTSTRAP"
        );
        assert_eq!(report.attestation_tier, "LOCAL_DEV_ATTESTATION");
        assert!(report.ephemeral_local_key);
        assert!(report.artifact_digest_ref.contains("@sha256:"));

        let cdx: serde_json::Value =
            serde_json::from_slice(&fs::read(out_dir.join("sbom.cdx.json")).unwrap()).unwrap();
        assert_eq!(cdx["specVersion"], "1.7");
        assert!(
            cdx["components"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "cryptographic-asset"
                    && c["name"] == "ML-DSA-87"
                    && c["cryptoProperties"]["assetType"] == "algorithm"
                    && c["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature")
        );

        let spdx: serde_json::Value =
            serde_json::from_slice(&fs::read(out_dir.join("sbom.spdx.json")).unwrap()).unwrap();
        assert_eq!(spdx["spdxVersion"], "SPDX-2.3");

        let prov: serde_json::Value =
            serde_json::from_slice(&fs::read(out_dir.join("provenance.slsa.json")).unwrap())
                .unwrap();
        assert_eq!(prov["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(prov["predicateType"], "https://slsa.dev/provenance/v1");
        assert_eq!(
            prov["predicate"]["buildDefinition"]["internalParameters"]["hermetic"],
            false
        );

        let root_bytes = fs::read(out_dir.join("trusted-root.json")).unwrap();
        let dsse_raw = fs::read_to_string(out_dir.join("provenance.intoto.jsonl")).unwrap();
        let dsse: libdagger_adapters::receipt::DsseEnvelope =
            serde_json::from_str(dsse_raw.trim()).unwrap();
        verify_dsse_slsa_v1(&dsse, &cfg.signer_spiffe_id, None, &root_bytes).unwrap();
        let vsa_raw = fs::read_to_string(out_dir.join("vsa.intoto.jsonl")).unwrap();
        let vsa: libdagger_adapters::receipt::DsseEnvelope =
            serde_json::from_str(vsa_raw.trim()).unwrap();
        let vsa_stmt = verify_dsse_slsa_vsa_v1(
            &vsa,
            &cfg.signer_spiffe_id,
            &["SLSA_BUILD_LEVEL_1", "SLSA_SOURCE_LEVEL_2_BOOTSTRAP"],
            &root_bytes,
        )
        .unwrap();
        assert_eq!(
            vsa_stmt["predicate"]["attestation_tier"],
            "LOCAL_DEV_ATTESTATION"
        );
        assert_eq!(vsa_stmt["predicate"]["ephemeral_local_key"], true);
        assert!(
            !vsa_stmt["predicate"]["verifiedLevels"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "SLSA_SOURCE_LEVEL_3")
        );

        let bundle_bytes = fs::read(out_dir.join("bundle.mldsa87.json")).unwrap();
        let bundle: SignedOfflineBundle = serde_json::from_slice(&bundle_bytes).unwrap();
        assert_eq!(bundle.algorithm, "ML-DSA-87");
        libdagger_adapters::verify_offline_bundle_and_root(
            &report.artifact_digest_ref,
            &bundle_bytes,
            &root_bytes,
        )
        .unwrap();

        // Verify offline OCI Image Layout 1.0.0 and fail-closed tamper rejection
        let oci_dir = out_dir.join("oci-layout");
        let oci_store = OciLayoutStore::open(&oci_dir).unwrap();
        let oci_audit = oci_store.verify_all().unwrap();
        assert_eq!(oci_audit.manifests_verified, 4);
        assert!(oci_audit.blobs_verified >= 10);
        let first_blob = fs::read_dir(oci_dir.join("blobs/sha256"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::write(&first_blob, b"tampered-oci-blob").unwrap();
        assert!(oci_store.verify_all().is_err());

        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn dogfood_pipeline_fails_closed_on_regorus_policy_violation() {
        let eng = EmbeddedPolicyEngine::new();
        let td = "sha256:8c98557c192e5af26f32fc971516ebec17d9cf3e8ccfe7db3683ca34db8e1756";
        let bad_cdx = json!({
            "metadata": {
                "properties": [{ "name": "cdx:ckodex:toolchain-digest", "value": td }]
            },
            "components": [{ "purl": "pkg:ckodex/test@0.1.0", "licenses": [{ "license": { "id": "GPL-3.0-only" } }] }]
        });
        let err = evaluate_release_rego_gates(
            &eng,
            &bad_cdx,
            "spiffe://ckodex.internal/ci/signer/platform",
            true,
            30000,
        )
        .unwrap_err();
        assert!(err.contains("PROHIBITED_LICENSE"));

        let good_cdx = json!({
            "metadata": {
                "properties": [{ "name": "cdx:ckodex:toolchain-digest", "value": td }]
            },
            "components": [{ "purl": "pkg:ckodex/test@0.1.0", "licenses": [{ "license": { "id": "Apache-2.0" } }] }]
        });
        let err_spiffe = evaluate_release_rego_gates(
            &eng,
            &good_cdx,
            "spiffe://ckodex.internal/ci/pr/runner",
            true,
            30000,
        )
        .unwrap_err();
        assert!(err_spiffe.contains("SPIFFE_ESCALATION_DENIED"));

        let missing_td = json!({
            "components": [{ "purl": "pkg:ckodex/test@0.1.0", "licenses": [{ "license": { "id": "Apache-2.0" } }] }]
        });
        assert!(
            evaluate_release_rego_gates(
                &eng,
                &missing_td,
                "spiffe://ckodex.internal/ci/signer/platform",
                true,
                30000,
            )
            .is_err()
        );
    }

    #[test]
    fn rust_ci_policy_invariants_are_complete() {
        assert!(policy::HERMETIC_ENV_PINS.contains(&("CARGO_NET_GIT_FETCH_WITH_CLI", "false")));
        assert!(policy::HERMETIC_ENV_PINS.contains(&("CARGO_NET_OFFLINE", "true")));
        assert!(
            policy::HERMETIC_ENV_PINS.contains(&("CARGO_PROFILE_RELEASE_TRIM_PATHS", "object"))
        );
        assert!(policy::FIPS_BUILD_FLAGS.contains(&"GOFIPS140"));
        assert!(policy::FIPS_BUILD_FLAGS.contains(&"fips140=only"));
        assert!(policy::FIPS_BUILD_FLAGS.contains(&"-Dfips=true"));
        assert!(policy::DAGGER_WORKSPACE_INVARIANTS.contains(&"WorkspaceDirectoryOpts"));
        assert!(policy::DAGGER_WORKSPACE_INVARIANTS.contains(&"CacheSharingModeLocked"));
        assert!(policy::SUPPLY_CHAIN_MARKERS.contains(&"sbom-tools --offline validate"));
        assert!(policy::RUST_HARDENED_TOOLCHAIN_IMAGE.contains("@sha256:"));
        assert!(policy::qualify_toolchain_spec().contains("1.100.1"));
    }
}
