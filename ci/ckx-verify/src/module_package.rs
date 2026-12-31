#![forbid(unsafe_code)]
//! Air-Gap Module & Static Module Packager (`module-package`).
//!
//! Packages the 2 active Dagger 1.0 Rust CI pipeline crates (`ci/ssdlc-pipeline`, `ci/ckx-verify`)
//! and 4 static native/SDK/WASM modules into deterministic `.tar.gz` archives (ADR-0013),
//! validates an offline CycloneDX `1.7` + CBOM catalog via `sbom-tools` into OSCAL `1.2.3`,
//! signs `MODULE_CATALOG_MANIFEST.json` with `ML-DSA-87`, packs an air-gapped OCI Image Layout
//! `1.0.0` (`oci-layout/`), and generates downstream/sibling consumption templates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use libdagger_adapters::oras::{
    CYCLONEDX_ARTIFACT_TYPE, MLDSA87_RECEIPT_ARTIFACT_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    OSCAL_ARTIFACT_TYPE, OciDescriptor, OciLayerInput, OciLayoutStore,
};
use serde_json::{Value, json};

use crate::sdk_assurance::write_deterministic_tar_gz;
use crate::signing::{SigningOptions, VerifyOptions};
use crate::{
    RUST_CI_PIPELINES, SKIP_DIRS, git_commit_and_clean, parse_sha384sums, read_release_version,
    rel_posix, sha256_hex, sha384_hex, walk_files,
};

const CATALOG_SCHEMA: &str = "ckodex.dagger.module-catalog.v1";
const DAGGER_MODULE_MEDIA_TYPE: &str = "application/vnd.ckodex.dagger.module.v1+gzip";
const STATIC_MODULE_MEDIA_TYPE: &str = "application/vnd.ckodex.static.module.v1+gzip";
const CATALOG_MANIFEST_MEDIA_TYPE: &str = "application/vnd.ckodex.module.catalog.v1+json";

fn collect_module_entries(
    root: &Path,
    rel_dir: &str,
    archive_prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let dir = root.join(rel_dir);
    if !dir.is_dir() {
        return Err(format!("missing module directory '{rel_dir}'"));
    }
    let mut files = Vec::new();
    walk_files(&dir, SKIP_DIRS, &mut files)?;
    for f in files {
        let rel = rel_posix(&dir, &f);
        out.push((format!("{archive_prefix}/{rel}"), f));
    }
    Ok(())
}

fn push_if_exists(root: &Path, rel: &str, archive_path: &str, out: &mut Vec<(String, PathBuf)>) {
    let p = root.join(rel);
    if p.is_file() {
        out.push((archive_path.to_string(), p));
    }
}

fn write_downstream_kit(out_dir: &Path, version: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let ds_dir = out_dir.join("downstream");
    fs::create_dir_all(&ds_dir).map_err(|e| format!("mkdir downstream: {e}"))?;

    let dagger_toml = format!(
        "# Downstream Dagger 1.0 air-gap Rust CI pipeline configuration (ckodex-dagger-platform {version})\n\
# Unpack ckodex-pipeline-*-{version}.tar.gz under ./vendor/ckodex-pipelines/ or push oci-layout/ to registry.internal.corp.\n\
\n\
ignore = [\"target/\", \".zig-cache/\", \"zig-out/\", \".git/\", \"artifacts/\"]\n\
\n\
[pipelines.ssdlc-pipeline]\n\
source = \"./vendor/ckodex-pipelines/ssdlc-pipeline\"\n\
sdk = \"rust\"\n\
main = true\n\
\n\
[pipelines.ckx-verify]\n\
source = \"./vendor/ckodex-pipelines/ckx-verify\"\n\
sdk = \"rust\"\n"
    );
    let cargo_toml = format!(
        "# Sibling Rust project air-gap configuration (.cargo/config.toml snippet)\n\
# Unpack ckodex-static-rust-sdk-crates-{version}.tar.gz into ./third_party/ckodex-dagger-sdk/\n\
\n\
[net]\n\
offline = true\n\
git-fetch-with-cli = false\n\
\n\
[cache]\n\
auto-clean-frequency = \"never\"\n\
\n\
# Cargo.toml path dependencies for offline sibling projects:\n\
# dagger-client = {{ path = \"third_party/ckodex-dagger-sdk/sdks/rust/dagger-client\" }}\n\
# libdagger-domain = {{ path = \"third_party/ckodex-dagger-sdk/client-core/rust/libdagger-domain\" }}\n\
# libdagger-adapters = {{ path = \"third_party/ckodex-dagger-sdk/client-core/rust/libdagger-adapters\" }}\n\
# libdagger-ffi = {{ path = \"third_party/ckodex-dagger-sdk/client-core/rust/libdagger-ffi\" }}\n"
    );
    let publish_sh = "#!/bin/sh\n\
set -eu\n\
\n\
# Publish verified offline OCI Image Layout 1.0.0 to an internal CNSA 2.0 mTLS registry.\n\
# Usage: ./publish-enclave-oci.sh <https://registry.internal.corp> <repo> <ca.pem> [client.pem] [client.key]\n\
if [ \"$#\" -lt 3 ]; then\n\
  echo \"usage: $0 <registry-url> <repo> <ca-pem> [client-pem] [client-key]\" >&2\n\
  exit 2\n\
fi\n\
REGISTRY=\"$1\"\n\
REPO=\"$2\"\n\
CA_PEM=\"$3\"\n\
SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n\
LAYOUT=\"$SCRIPT_DIR/../oci-layout\"\n\
\n\
ckx-dagger oras layout-verify --layout \"$LAYOUT\" --json\n\
if [ \"$#\" -ge 5 ]; then\n\
  ckx-dagger oras layout-push --layout \"$LAYOUT\" --registry \"$REGISTRY\" --repo \"$REPO\" --tls-ca \"$CA_PEM\" --tls-cert \"$4\" --tls-key \"$5\" --json\n\
else\n\
  ckx-dagger oras layout-push --layout \"$LAYOUT\" --registry \"$REGISTRY\" --repo \"$REPO\" --tls-ca \"$CA_PEM\" --json\n\
fi\n";

    let files = vec![
        (
            "downstream/dagger.downstream.toml".to_string(),
            dagger_toml.into_bytes(),
        ),
        (
            "downstream/cargo-offline-sibling.toml".to_string(),
            cargo_toml.into_bytes(),
        ),
        (
            "downstream/publish-enclave-oci.sh".to_string(),
            publish_sh.as_bytes().to_vec(),
        ),
    ];
    for (rel, bytes) in &files {
        fs::write(out_dir.join(rel), bytes).map_err(|e| format!("write '{rel}': {e}"))?;
    }
    Ok(files)
}

/// Builds deterministic air-gap archives for the 2 Rust active CI pipelines + 4 static modules,
/// validates CycloneDX `1.7` + CBOM -> OSCAL `1.2.3`, signs with `ML-DSA-87`, and packs
/// an offline OCI Image Layout `1.0.0`.
pub fn build_module_package(root: &Path, out_dir: &Path, source_only: bool) -> Result<(), String> {
    build_module_package_with_options(root, out_dir, source_only, &SigningOptions::default())
}

pub fn build_module_package_with_options(
    root: &Path,
    out_dir: &Path,
    source_only: bool,
    opts: &SigningOptions,
) -> Result<(), String> {
    let version = read_release_version(root)?;
    let epoch = crate::resolve_source_date_epoch(root);
    let (git_commit, git_tree_clean) = git_commit_and_clean(root)?;
    if opts.require_clean_tree && !git_tree_clean {
        return Err(
            "refusing to build module catalog with dirty git working tree (--require-clean-tree)"
                .to_string(),
        );
    }
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).map_err(|e| format!("clean '{}': {e}", out_dir.display()))?;
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir '{}': {e}", out_dir.display()))?;

    let mut sums: Vec<(String, String)> = Vec::new();
    let mut dagger_records = Vec::new();
    let mut static_records = Vec::new();
    let mut dagger_layers: Vec<OciLayerInput> = Vec::new();
    let mut static_layers: Vec<OciLayerInput> = Vec::new();
    let mut sbom_entries: Vec<(String, String, String, String)> = Vec::new();

    // 1. Package 2 active Dagger 1.0 Rust CI pipelines (ADR-0013; zero Go CI modules)
    for pipe_name in RUST_CI_PIPELINES {
        let mut entries = Vec::new();
        collect_module_entries(root, &format!("ci/{pipe_name}"), pipe_name, &mut entries)?;
        push_if_exists(
            root,
            "ci/dagger.toml",
            &format!("{pipe_name}/provenance/dagger.toml"),
            &mut entries,
        );
        push_if_exists(
            root,
            "ci/dagger.lock",
            &format!("{pipe_name}/provenance/dagger.lock"),
            &mut entries,
        );
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let archive_name = format!("ckodex-pipeline-{pipe_name}-{version}.tar.gz");
        let archive_bytes =
            write_deterministic_tar_gz(&entries, epoch, &out_dir.join(&archive_name))?;
        let s256 = sha256_hex(&archive_bytes);
        let s384 = sha384_hex(&archive_bytes);
        sums.push((s384.clone(), archive_name.clone()));
        sbom_entries.push((
            pipe_name.to_string(),
            archive_name.clone(),
            s256.clone(),
            s384.clone(),
        ));
        dagger_layers.push(OciLayerInput {
            media_type: DAGGER_MODULE_MEDIA_TYPE.to_string(),
            data: archive_bytes.clone(),
            annotations: BTreeMap::from([
                (
                    "org.opencontainers.image.title".to_string(),
                    archive_name.clone(),
                ),
                (
                    "org.ckodex.module.kind".to_string(),
                    "dagger-rust-ci".to_string(),
                ),
            ]),
        });
        dagger_records.push(json!({
            "name": pipe_name,
            "kind": "dagger-rust-ci",
            "archive": archive_name,
            "file_count": entries.len(),
            "size_bytes": archive_bytes.len(),
            "sha256": s256,
            "sha384": s384,
        }));
    }

    // 2. Package 4 Static modules (Rust C ABI, Zig C ABI, WASM kernel, offline Rust SDK crate bundle)
    let mut static_specs: Vec<(&str, Vec<(String, PathBuf)>)> = Vec::new();

    let mut rust_cabi = Vec::new();
    push_if_exists(
        root,
        "specs/abi/dagger.h",
        "static-cabi-rust/abi/dagger.h",
        &mut rust_cabi,
    );
    push_if_exists(
        root,
        "specs/abi/libdagger.map",
        "static-cabi-rust/abi/libdagger.map",
        &mut rust_cabi,
    );
    let rust_a = root.join("client-core/rust/target-cabi/debug/liblibdagger_ffi.a");
    if rust_a.is_file() {
        rust_cabi.push((
            "static-cabi-rust/lib/liblibdagger_ffi.a".to_string(),
            rust_a,
        ));
    } else if !source_only {
        return Err("missing client-core/rust/target-cabi/debug/liblibdagger_ffi.a (run cargo build -p libdagger-ffi --target-dir target-cabi)".to_string());
    }
    push_if_exists(
        root,
        "client-core/rust/target-cabi/debug/liblibdagger_ffi.dylib",
        "static-cabi-rust/lib/liblibdagger_ffi.dylib",
        &mut rust_cabi,
    );
    push_if_exists(
        root,
        "client-core/rust/target-cabi/debug/liblibdagger_ffi.so",
        "static-cabi-rust/lib/liblibdagger_ffi.so",
        &mut rust_cabi,
    );
    static_specs.push(("static-cabi-rust", rust_cabi));

    let mut zig_cabi = Vec::new();
    push_if_exists(
        root,
        "specs/abi/dagger.h",
        "static-cabi-zig/abi/dagger.h",
        &mut zig_cabi,
    );
    push_if_exists(
        root,
        "specs/abi/libdagger.map",
        "static-cabi-zig/abi/libdagger.map",
        &mut zig_cabi,
    );
    let zig_a = root.join("client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.a");
    if zig_a.is_file() {
        zig_cabi.push(("static-cabi-zig/lib/libdagger_zig.a".to_string(), zig_a));
    } else if !source_only {
        return Err("missing client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.a (run zig build in client-core/zig/libdagger-zig)".to_string());
    }
    push_if_exists(
        root,
        "client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.dylib",
        "static-cabi-zig/lib/libdagger_zig.dylib",
        &mut zig_cabi,
    );
    push_if_exists(
        root,
        "client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.so",
        "static-cabi-zig/lib/libdagger_zig.so",
        &mut zig_cabi,
    );
    static_specs.push(("static-cabi-zig", zig_cabi));

    let mut wasm_mod = Vec::new();
    let wasm_bin = root.join("sdks/wasm-browser/kernel/target-wasm/wasm32-unknown-unknown/release/dagger_browser_kernel.wasm");
    if wasm_bin.is_file() {
        wasm_mod.push((
            "static-wasm-kernel/dagger_browser_kernel.wasm".to_string(),
            wasm_bin,
        ));
    } else if !source_only {
        return Err(
            "missing dagger_browser_kernel.wasm (build wasm32-unknown-unknown release kernel)"
                .to_string(),
        );
    }
    push_if_exists(
        root,
        "sdks/wasm-browser/web/dagger-wasm.mjs",
        "static-wasm-kernel/dagger-wasm.mjs",
        &mut wasm_mod,
    );
    static_specs.push(("static-wasm-kernel", wasm_mod));

    let mut sdk_crates = Vec::new();
    for (src, dst) in [
        (
            "client-core/rust/libdagger-domain",
            "static-rust-sdk-crates/client-core/rust/libdagger-domain",
        ),
        (
            "client-core/rust/libdagger-adapters",
            "static-rust-sdk-crates/client-core/rust/libdagger-adapters",
        ),
        (
            "client-core/rust/libdagger-ffi",
            "static-rust-sdk-crates/client-core/rust/libdagger-ffi",
        ),
        (
            "sdks/rust/dagger-client",
            "static-rust-sdk-crates/sdks/rust/dagger-client",
        ),
        (
            "services/ckodex-gate",
            "static-rust-sdk-crates/services/ckodex-gate",
        ),
        (
            "ci/ssdlc-pipeline",
            "static-rust-sdk-crates/ci/ssdlc-pipeline",
        ),
        ("specs/policy", "static-rust-sdk-crates/specs/policy"),
    ] {
        collect_module_entries(root, src, dst, &mut sdk_crates)?;
    }
    static_specs.push(("static-rust-sdk-crates", sdk_crates));

    for (name, mut entries) in static_specs {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let archive_name = format!("ckodex-{name}-{version}.tar.gz");
        let archive_bytes =
            write_deterministic_tar_gz(&entries, epoch, &out_dir.join(&archive_name))?;
        let s256 = sha256_hex(&archive_bytes);
        let s384 = sha384_hex(&archive_bytes);
        sums.push((s384.clone(), archive_name.clone()));
        sbom_entries.push((
            name.to_string(),
            archive_name.clone(),
            s256.clone(),
            s384.clone(),
        ));
        static_layers.push(OciLayerInput {
            media_type: STATIC_MODULE_MEDIA_TYPE.to_string(),
            data: archive_bytes.clone(),
            annotations: BTreeMap::from([
                (
                    "org.opencontainers.image.title".to_string(),
                    archive_name.clone(),
                ),
                (
                    "org.ckodex.module.kind".to_string(),
                    "static-module".to_string(),
                ),
            ]),
        });
        static_records.push(json!({
            "name": name,
            "kind": "static-module",
            "archive": archive_name,
            "file_count": entries.len(),
            "size_bytes": archive_bytes.len(),
            "sha256": s256,
            "sha384": s384,
        }));
    }

    // 3. Emit & validate CycloneDX 1.7 + CBOM -> OSCAL 1.2.3 assessment-results
    let mut abi_entries = Vec::new();
    for rel in ["specs/abi/dagger.h", "specs/abi/libdagger.map"] {
        let b = fs::read(root.join(rel)).map_err(|e| format!("read '{rel}': {e}"))?;
        abi_entries.push((rel.to_string(), sha256_hex(&b), sha384_hex(&b)));
    }
    let cdx_doc = crate::sbom_audit::build_artifact_packages_cyclonedx_1_7(
        root,
        &version,
        epoch,
        &crate::sbom_audit::ArtifactBundleSpec {
            root_name: "ckodex-dagger-modules",
            kind: "module",
            zone: "Z4-modules",
        },
        &sbom_entries,
        &abi_entries,
    )?;
    let cdx_bytes =
        serde_json::to_vec_pretty(&cdx_doc).map_err(|e| format!("serialize CDX 1.7: {e}"))?;
    let cdx_path = out_dir.join("module-catalog.cdx.json");
    fs::write(&cdx_path, &cdx_bytes).map_err(|e| format!("write CDX 1.7: {e}"))?;
    let ar_path = out_dir.join("module-catalog-oscal-1.2.3-ar.json");
    crate::sbom_audit::run_sbom_tools_gate(&cdx_path, Some(&ar_path))?;
    let ar_bytes = fs::read(&ar_path).map_err(|e| format!("read OSCAL AR: {e}"))?;
    sums.push((
        sha384_hex(&cdx_bytes),
        "module-catalog.cdx.json".to_string(),
    ));
    sums.push((
        sha384_hex(&ar_bytes),
        "module-catalog-oscal-1.2.3-ar.json".to_string(),
    ));

    // 4. Write downstream/sibling consumption kit
    let ds_files = write_downstream_kit(out_dir, &version)?;
    for (rel, bytes) in &ds_files {
        sums.push((sha384_hex(bytes), rel.clone()));
    }

    // 5. Write & ML-DSA-87 sign MODULE_CATALOG_MANIFEST.json
    let mut manifest = json!({
        "schema": CATALOG_SCHEMA,
        "release_version": version,
        "source_date_epoch": epoch,
        "git_commit": git_commit,
        "git_tree_clean": git_tree_clean,
        "source_only": source_only,
        "active_ci_sdk": "rust",
        "signature_mode": match opts.signer {
            crate::signing::ReleaseSigner::Ephemeral => "local-ephemeral",
            crate::signing::ReleaseSigner::TransparencyExternal { .. } => "durable-transparency-mldsa87",
        },
        "cyclonedx_version": "1.7",
        "oscal_version": "1.2.3",
        "dagger_modules": dagger_records,
        "static_modules": static_records,
        "downstream_files": ds_files.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>(),
    });
    if let crate::signing::ReleaseSigner::TransparencyExternal { pub_key_path, .. } = &opts.signer {
        let pk_raw = crate::signing::load_mldsa87_pubkey(pub_key_path)?;
        manifest["signer_pubkey_sha384"] = Value::String(sha384_hex(&pk_raw));
        manifest["signer_key_id"] =
            Value::String(crate::signing::transparency_key_id(pub_key_path)?);
    }
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    fs::write(
        out_dir.join("MODULE_CATALOG_MANIFEST.json"),
        &manifest_bytes,
    )
    .map_err(|e| format!("write manifest: {e}"))?;
    let manifest_sha384 = sha384_hex(&manifest_bytes);
    sums.push((manifest_sha384, "MODULE_CATALOG_MANIFEST.json".to_string()));

    let sig_arts = crate::signing::sign_manifest_bundle(
        "spiffe://ckodex.internal/ci/signer/module-catalog",
        "registry.internal.corp/modules/ckodex-catalog",
        &manifest_bytes,
        &opts.signer,
    )?;
    let sig_bytes = serde_json::to_vec_pretty(&sig_arts.sig_bundle)
        .map_err(|e| format!("serialize sig: {e}"))?;
    fs::write(out_dir.join("MODULE_CATALOG_MANIFEST.sig.json"), &sig_bytes)
        .map_err(|e| format!("write sig: {e}"))?;
    sums.push((
        sha384_hex(&sig_bytes),
        "MODULE_CATALOG_MANIFEST.sig.json".to_string(),
    ));
    let root_bytes = serde_json::to_vec_pretty(&sig_arts.trusted_root)
        .map_err(|e| format!("serialize trusted-root: {e}"))?;
    fs::write(out_dir.join("trusted-root.json"), &root_bytes)
        .map_err(|e| format!("write trusted-root: {e}"))?;
    sums.push((sha384_hex(&root_bytes), "trusted-root.json".to_string()));

    // 6. Pack air-gap OCI Image Layout 1.0.0 with 5 manifests (subject + 4 referrers)
    let oci_dir = out_dir.join("oci-layout");
    let layout =
        OciLayoutStore::init(&oci_dir).map_err(|e| format!("init module OCI layout: {e}"))?;
    let subj = layout
        .pack_artifact(
            CATALOG_MANIFEST_MEDIA_TYPE,
            None,
            &[OciLayerInput {
                media_type: CATALOG_MANIFEST_MEDIA_TYPE.to_string(),
                data: manifest_bytes,
                annotations: BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    "MODULE_CATALOG_MANIFEST.json".to_string(),
                )]),
            }],
            BTreeMap::from([("org.ckodex.release.version".to_string(), version.clone())]),
        )
        .map_err(|e| format!("pack manifest subject: {e}"))?;
    let subject_desc = OciDescriptor {
        media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
        digest: subj.manifest_digest,
        size: subj.manifest_size,
        annotations: None,
        artifact_type: None,
    };
    layout
        .pack_artifact(
            DAGGER_MODULE_MEDIA_TYPE,
            Some(subject_desc.clone()),
            &dagger_layers,
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack dagger modules referrer: {e}"))?;
    layout
        .pack_artifact(
            STATIC_MODULE_MEDIA_TYPE,
            Some(subject_desc.clone()),
            &static_layers,
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack static modules referrer: {e}"))?;
    layout
        .pack_artifact(
            CYCLONEDX_ARTIFACT_TYPE,
            Some(subject_desc.clone()),
            &[
                OciLayerInput {
                    media_type: CYCLONEDX_ARTIFACT_TYPE.to_string(),
                    data: cdx_bytes,
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "module-catalog.cdx.json".to_string(),
                    )]),
                },
                OciLayerInput {
                    media_type: OSCAL_ARTIFACT_TYPE.to_string(),
                    data: ar_bytes,
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "module-catalog-oscal-1.2.3-ar.json".to_string(),
                    )]),
                },
            ],
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack SBOM/OSCAL referrer: {e}"))?;
    layout
        .pack_artifact(
            MLDSA87_RECEIPT_ARTIFACT_TYPE,
            Some(subject_desc),
            &[
                OciLayerInput {
                    media_type: MLDSA87_RECEIPT_ARTIFACT_TYPE.to_string(),
                    data: sig_bytes,
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "MODULE_CATALOG_MANIFEST.sig.json".to_string(),
                    )]),
                },
                OciLayerInput {
                    media_type: "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
                        .to_string(),
                    data: root_bytes,
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "trusted-root.json".to_string(),
                    )]),
                },
            ],
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack signature referrer: {e}"))?;
    let audit = layout
        .verify_all()
        .map_err(|e| format!("verify module OCI layout: {e}"))?;
    if audit.manifests_verified != 5 {
        return Err(format!(
            "expected 5 verified OCI manifests in module catalog, got {}",
            audit.manifests_verified
        ));
    }
    let oci_l = fs::read(oci_dir.join("oci-layout")).map_err(|e| e.to_string())?;
    let oci_i = fs::read(oci_dir.join("index.json")).map_err(|e| e.to_string())?;
    sums.push((sha384_hex(&oci_l), "oci-layout/oci-layout".to_string()));
    sums.push((sha384_hex(&oci_i), "oci-layout/index.json".to_string()));

    let mut sums_text = String::new();
    for (h, name) in &sums {
        sums_text.push_str(&format!("{h}  {name}\n"));
    }
    fs::write(out_dir.join("SHA384SUMS"), sums_text)
        .map_err(|e| format!("write SHA384SUMS: {e}"))?;

    println!(
        "MODULE CATALOG BUILT: dagger_modules={}, static_modules={}, oci_manifests={}, source_only={} -> {}",
        dagger_records.len(),
        static_records.len(),
        audit.manifests_verified,
        source_only,
        out_dir.display()
    );
    Ok(())
}

/// Verifies every archive digest, `ML-DSA-87` signature, `sbom-tools` gate, `OciLayoutStore`,
/// and `SHA384SUMS` parity inside a packaged module catalog directory.
pub fn verify_module_package(dir: &Path) -> Result<(), String> {
    verify_module_package_with_options(dir, &VerifyOptions::default())
}

pub fn verify_module_package_with_options(dir: &Path, opts: &VerifyOptions) -> Result<(), String> {
    let manifest_bytes = fs::read(dir.join("MODULE_CATALOG_MANIFEST.json"))
        .map_err(|e| format!("read MODULE_CATALOG_MANIFEST.json: {e}"))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parse MODULE_CATALOG_MANIFEST.json: {e}"))?;
    if manifest["schema"].as_str() != Some(CATALOG_SCHEMA) {
        return Err("unexpected MODULE_CATALOG_MANIFEST.json schema".to_string());
    }
    if opts.require_clean_tree && manifest["git_tree_clean"].as_bool() != Some(true) {
        return Err(
            "MODULE_CATALOG_MANIFEST.json git_tree_clean is not true (--require-clean-tree)"
                .to_string(),
        );
    }

    let mut expected_sums: BTreeMap<String, String> = BTreeMap::new();
    expected_sums.insert(
        "MODULE_CATALOG_MANIFEST.json".to_string(),
        sha384_hex(&manifest_bytes),
    );

    let mut checked = 0usize;
    for key in ["dagger_modules", "static_modules"] {
        let arr = manifest[key]
            .as_array()
            .ok_or_else(|| format!("missing '{key}' array in manifest"))?;
        for item in arr {
            let arch = item["archive"]
                .as_str()
                .ok_or_else(|| format!("missing archive name in '{key}'"))?;
            let bytes = fs::read(dir.join(arch)).map_err(|e| format!("read '{arch}': {e}"))?;
            let got256 = sha256_hex(&bytes);
            let got384 = sha384_hex(&bytes);
            if item["sha256"].as_str() != Some(got256.as_str())
                || item["sha384"].as_str() != Some(got384.as_str())
            {
                return Err(format!("digest mismatch for module archive '{arch}'"));
            }
            expected_sums.insert(arch.to_string(), got384);
            checked += 1;
        }
    }

    let sig_bytes = fs::read(dir.join("MODULE_CATALOG_MANIFEST.sig.json"))
        .map_err(|e| format!("read MODULE_CATALOG_MANIFEST.sig.json: {e}"))?;
    let root_bytes = fs::read(dir.join("trusted-root.json"))
        .map_err(|e| format!("read trusted-root.json: {e}"))?;
    let expected_ref = format!(
        "registry.internal.corp/modules/ckodex-catalog@sha256:{}",
        sha256_hex(&manifest_bytes)
    );
    crate::signing::verify_manifest_signature(
        &expected_ref,
        &sig_bytes,
        &root_bytes,
        opts.trusted_pub_key.as_deref(),
    )
    .map_err(|e| format!("module catalog {e}"))?;
    expected_sums.insert(
        "MODULE_CATALOG_MANIFEST.sig.json".to_string(),
        sha384_hex(&sig_bytes),
    );
    expected_sums.insert("trusted-root.json".to_string(), sha384_hex(&root_bytes));

    let cdx_path = dir.join("module-catalog.cdx.json");
    crate::sbom_audit::run_sbom_tools_gate(&cdx_path, None)?;
    let cdx_bytes = fs::read(&cdx_path).map_err(|e| e.to_string())?;
    let ar_bytes =
        fs::read(dir.join("module-catalog-oscal-1.2.3-ar.json")).map_err(|e| e.to_string())?;
    expected_sums.insert(
        "module-catalog.cdx.json".to_string(),
        sha384_hex(&cdx_bytes),
    );
    expected_sums.insert(
        "module-catalog-oscal-1.2.3-ar.json".to_string(),
        sha384_hex(&ar_bytes),
    );

    if let Some(ds) = manifest["downstream_files"].as_array() {
        for f in ds {
            if let Some(rel) = f.as_str() {
                let b = fs::read(dir.join(rel)).map_err(|e| format!("read '{rel}': {e}"))?;
                expected_sums.insert(rel.to_string(), sha384_hex(&b));
            }
        }
    }

    let oci_dir = dir.join("oci-layout");
    let oci_store =
        OciLayoutStore::open(&oci_dir).map_err(|e| format!("open module OCI layout: {e}"))?;
    let audit = oci_store
        .verify_all()
        .map_err(|e| format!("verify module OCI layout: {e}"))?;
    if audit.manifests_verified < 5 {
        return Err(format!(
            "expected at least 5 OCI manifests in module catalog, got {}",
            audit.manifests_verified
        ));
    }
    expected_sums.insert(
        "oci-layout/oci-layout".to_string(),
        sha384_hex(&fs::read(oci_dir.join("oci-layout")).map_err(|e| e.to_string())?),
    );
    expected_sums.insert(
        "oci-layout/index.json".to_string(),
        sha384_hex(&fs::read(oci_dir.join("index.json")).map_err(|e| e.to_string())?),
    );

    let sums_raw = fs::read_to_string(dir.join("SHA384SUMS")).map_err(|e| e.to_string())?;
    let seen = parse_sha384sums(&sums_raw)?;
    if seen != expected_sums {
        return Err("SHA384SUMS mismatch against verified module catalog contents".to_string());
    }
    let mut disk_files = Vec::new();
    walk_files(dir, &["oci-layout"], &mut disk_files)?;
    let mut expected_disk: BTreeSet<String> = expected_sums
        .keys()
        .filter(|k| !k.starts_with("oci-layout/"))
        .cloned()
        .collect();
    expected_disk.insert("SHA384SUMS".to_string());
    let actual_disk: BTreeSet<String> = disk_files.iter().map(|p| rel_posix(dir, p)).collect();
    if actual_disk != expected_disk {
        let extra: Vec<&String> = actual_disk.difference(&expected_disk).collect();
        let missing: Vec<&String> = expected_disk.difference(&actual_disk).collect();
        return Err(format!(
            "module catalog directory contents mismatch: extra={extra:?}, missing={missing:?}"
        ));
    }

    println!(
        "MODULE CATALOG VERIFIED: archives={checked}, oci_manifests={}",
        audit.manifests_verified
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    #[test]
    fn module_package_builds_verifies_and_rejects_tamper() {
        let root = default_repo_root();
        let out_dir = crate::unique_temp_dir("ckx-module-pkg-test");
        let _ = fs::remove_dir_all(&out_dir);

        build_module_package(&root, &out_dir, true).unwrap();
        verify_module_package(&out_dir).unwrap();

        // Tamper a tarball and verify fail-closed
        let manifest: Value = serde_json::from_slice(
            &fs::read(out_dir.join("MODULE_CATALOG_MANIFEST.json")).unwrap(),
        )
        .unwrap();
        let arch = manifest["dagger_modules"][0]["archive"]
            .as_str()
            .unwrap()
            .to_string();
        let arch_path = out_dir.join(&arch);
        let orig = fs::read(&arch_path).unwrap();
        let mut bad = orig.clone();
        bad[0] ^= 0x01;
        fs::write(&arch_path, bad).unwrap();
        assert!(verify_module_package(&out_dir).is_err());
        fs::write(&arch_path, orig).unwrap();
        verify_module_package(&out_dir).unwrap();

        // Tamper an OCI blob and verify fail-closed
        let blob = fs::read_dir(out_dir.join("oci-layout/blobs/sha256"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::write(&blob, b"tampered-blob").unwrap();
        assert!(verify_module_package(&out_dir).is_err());

        let _ = fs::remove_dir_all(&out_dir);
    }
}
