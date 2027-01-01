//! Air-Gap Assessor Evidence Bundle Builder & Integrity Verifier (`evidence-bundle`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use libdagger_adapters::oras::{
    CYCLONEDX_ARTIFACT_TYPE, MLDSA87_RECEIPT_ARTIFACT_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    OSCAL_ARTIFACT_TYPE, OciDescriptor, OciLayerInput, OciLayoutStore,
};
use serde_json::{Value, json};

use crate::signing::{SigningOptions, VerifyOptions};
use crate::{
    cnsa2_audit, dmz_stage, fips_audit, formal, git_commit_and_clean, json_check, manifests, oscal,
    parse_sha384sums, publish_audit, rel_posix, sbom_audit, schema, sha256_hex, sha384_hex, slsa,
    walk_files, zero_debt,
};

const REQUIRED_GATES: &[&str] = &[
    "sdk-coverage",
    "formal",
    "negative-tamper",
    "audit-cnsa2",
    "fips-audit",
    "slsa-verify",
    "sbom-audit",
    "oscal-check",
    "publish-audit",
    "zero-debt",
    "validate-manifests",
    "dmz-stage",
    "json-check",
];

const GENERATED_SBOM_FILES: &[&str] = &[
    "sbom-platform.cdx.json",
    "sbom-assessment-results-oscal.json",
];

const EVIDENCE_FILES: &[&str] = &[
    "compliance/catalogs/nist-sp800-53-rev5-subset-oscal.json",
    "compliance/component-definitions/zones-z0-z4-oscal.json",
    "compliance/profiles/ckodex-fedramp-high-cnsa2-profile.json",
    "compliance/ssp/ckodex-dagger-ssp-oscal.json",
    "compliance/assessment/ckodex-assessment-plan-oscal.json",
    "compliance/assessment/ckodex-assessment-results-oscal.json",
    "compliance/assessment/bare-metal-v1.0.0-qualification.json",
    "compliance/assessment/bare-metal-v1.0.1-qualification.json",
    "compliance/assessment/cmvp-5596-applicability-audit.json",
    "compliance/assessment/zig-openssl-fips-qualification.json",
    "compliance/assessment/ckodex-poam-oscal.json",
    "compliance/slsa-source-policy.json",
    "compliance/ssp/fedramp-high-control-matrix.md",
    "compliance/repo-manifest.yaml",
    "docs/security/CYBER-SECURITY-SCRUTINY-PACKAGE.md",
    "docs/security/SSDLC-SLSA-ASSURANCE-MATRIX.md",
    "specs/formal/manifest.sha384.json",
    "specs/formal/receipt.json",
    "specs/abi/dagger.h",
    "specs/conformance/airgap-fixtures/trusted-root.json",
    "specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json",
    "third_party/aws-lc-fips/MANIFEST.json",
    "deploy/image-digests.lock.json",
];

fn run_gates(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut gates = BTreeMap::new();
    schema::verify_sdk_schema_coverage(root)?;
    gates.insert("sdk-coverage".to_string(), "PASS".to_string());
    formal::run_all(
        root,
        &root.join("specs/formal/manifest.sha384.json"),
        &root.join("specs/formal/receipt.json"),
    )?;
    gates.insert("formal".to_string(), "PASS".to_string());
    formal::run_negative_tamper(root)?;
    gates.insert("negative-tamper".to_string(), "PASS".to_string());
    cnsa2_audit::run(root)?;
    gates.insert("audit-cnsa2".to_string(), "PASS".to_string());
    fips_audit::run(root)?;
    gates.insert("fips-audit".to_string(), "PASS".to_string());
    slsa::run(root)?;
    gates.insert("slsa-verify".to_string(), "PASS".to_string());
    sbom_audit::run(root)?;
    gates.insert("sbom-audit".to_string(), "PASS".to_string());
    oscal::run(root)?;
    gates.insert("oscal-check".to_string(), "PASS".to_string());
    publish_audit::run(root, None)?;
    gates.insert("publish-audit".to_string(), "PASS".to_string());
    let _ = zero_debt::audit(root)?;
    gates.insert("zero-debt".to_string(), "PASS".to_string());
    manifests::validate(root, true)?;
    gates.insert("validate-manifests".to_string(), "PASS".to_string());
    dmz_stage::check_lockstep(root, true)?;
    gates.insert("dmz-stage".to_string(), "PASS".to_string());
    let _ = json_check::run(root)?;
    gates.insert("json-check".to_string(), "PASS".to_string());
    Ok(gates)
}

fn compute_bundle_root(entries: &[(&str, &str)]) -> String {
    let mut canonical = String::new();
    for (rel, sha384) in entries {
        canonical.push_str(rel);
        canonical.push(':');
        canonical.push_str(sha384);
        canonical.push('\n');
    }
    sha384_hex(canonical.as_bytes())
}

pub fn build_bundle(root: &Path, out_dir: &Path) -> Result<(), String> {
    build_bundle_with_options(root, out_dir, &SigningOptions::default())
}

pub fn build_bundle_with_options(
    root: &Path,
    out_dir: &Path,
    opts: &SigningOptions,
) -> Result<(), String> {
    let (git_commit, git_tree_clean) = git_commit_and_clean(root)?;
    if opts.require_clean_tree && !git_tree_clean {
        return Err(
            "refusing to build evidence bundle with dirty git working tree (--require-clean-tree)"
                .to_string(),
        );
    }
    let gates = run_gates(root)?;
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).map_err(|e| format!("clean '{}': {e}", out_dir.display()))?;
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir '{}': {e}", out_dir.display()))?;

    let mut file_records = Vec::with_capacity(EVIDENCE_FILES.len());
    let mut sorted_pairs: Vec<(String, String)> = Vec::with_capacity(EVIDENCE_FILES.len());
    for rel in EVIDENCE_FILES {
        let src = root.join(rel);
        let bytes = fs::read(&src).map_err(|e| format!("read '{rel}': {e}"))?;
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
        }
        fs::write(&dst, &bytes).map_err(|e| format!("write '{}': {e}", dst.display()))?;
        let s256 = sha256_hex(&bytes);
        let s384 = sha384_hex(&bytes);
        sorted_pairs.push(((*rel).to_string(), s384.clone()));
        file_records.push(json!({
            "path": rel,
            "size_bytes": bytes.len(),
            "sha256": s256,
            "sha384": s384,
        }));
    }
    // Emit CycloneDX 1.7 + CBOM and OSCAL 1.2.3 assessment-results via offline sbom-tools
    let cdx_rel = GENERATED_SBOM_FILES[0];
    let ar_rel = GENERATED_SBOM_FILES[1];
    let cdx_doc = sbom_audit::build_platform_cyclonedx_1_7(root)?;
    let cdx_bytes =
        serde_json::to_vec_pretty(&cdx_doc).map_err(|e| format!("serialize {cdx_rel}: {e}"))?;
    let cdx_dst = out_dir.join(cdx_rel);
    fs::write(&cdx_dst, &cdx_bytes).map_err(|e| format!("write '{}': {e}", cdx_dst.display()))?;
    let ar_dst = out_dir.join(ar_rel);
    sbom_audit::run_sbom_tools_gate(&cdx_dst, Some(&ar_dst))?;
    let ar_bytes = fs::read(&ar_dst).map_err(|e| format!("read '{}': {e}", ar_dst.display()))?;
    let cdx_for_oci = cdx_bytes.clone();
    let ar_for_oci = ar_bytes.clone();
    for (rel, bytes) in [(cdx_rel, cdx_bytes), (ar_rel, ar_bytes)] {
        let s256 = sha256_hex(&bytes);
        let s384 = sha384_hex(&bytes);
        sorted_pairs.push((rel.to_string(), s384.clone()));
        file_records.push(json!({
            "path": rel,
            "size_bytes": bytes.len(),
            "sha256": s256,
            "sha384": s384,
        }));
    }

    sorted_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let root_refs: Vec<(&str, &str)> = sorted_pairs
        .iter()
        .map(|(p, h)| (p.as_str(), h.as_str()))
        .collect();
    let bundle_root_sha384 = compute_bundle_root(&root_refs);

    let mut manifest = json!({
        "schema": "ckodex.scrutiny.evidence-bundle.v1",
        "oscal_version": "1.2.3",
        "cyclonedx_version": "1.7",
        "git_commit": git_commit,
        "git_tree_clean": git_tree_clean,
        "fips_module": "AWS-LC FIPS 4.3.0",
        "fips_cmvp_reference": "5596",
        "fips_cmvp_applicability": "UNDER_AUDIT_POAM_2026_06",
        "signature_mode": match opts.signer {
            crate::signing::ReleaseSigner::Ephemeral => "local-ephemeral",
            crate::signing::ReleaseSigner::TransparencyExternal { .. } => "durable-transparency-mldsa87",
        },
        "bundle_root_sha384": bundle_root_sha384,
        "gates": gates,
        "files": file_records,
    });
    if let crate::signing::ReleaseSigner::TransparencyExternal { pub_key_path, .. } = &opts.signer {
        let pk_raw = crate::signing::load_mldsa87_pubkey(pub_key_path)?;
        manifest["signer_pubkey_sha384"] = Value::String(sha384_hex(&pk_raw));
        manifest["signer_key_id"] =
            Value::String(crate::signing::transparency_key_id(pub_key_path)?);
    }
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    let manifest_path = out_dir.join("evidence-manifest.json");
    fs::write(&manifest_path, &manifest_bytes)
        .map_err(|e| format!("write '{}': {e}", manifest_path.display()))?;

    // Sign evidence-manifest.json with ML-DSA-87 and pin the signer into out_dir/trusted-root.json
    let sig_arts = crate::signing::sign_manifest_bundle(
        "spiffe://ckodex.internal/ci/signer/scrutiny-bundle",
        "registry.internal.corp/scrutiny/evidence-bundle",
        &manifest_bytes,
        &opts.signer,
    )?;
    let manifest_sha384 = sha384_hex(&manifest_bytes);
    let sig_bytes_json = serde_json::to_vec_pretty(&sig_arts.sig_bundle)
        .map_err(|e| format!("serialize sig: {e}"))?;
    fs::write(out_dir.join("evidence-manifest.sig.json"), &sig_bytes_json)
        .map_err(|e| format!("write evidence-manifest.sig.json: {e}"))?;
    let root_bytes = serde_json::to_vec_pretty(&sig_arts.trusted_root)
        .map_err(|e| format!("serialize trusted-root: {e}"))?;
    fs::write(out_dir.join("trusted-root.json"), &root_bytes)
        .map_err(|e| format!("write trusted-root.json: {e}"))?;

    // Pack offline OCI Image Layout 1.0.0 with evidence-manifest subject + 3 OCI 1.1 Referrers
    let oci_dir = out_dir.join("oci-layout");
    let layout = OciLayoutStore::init(&oci_dir)
        .map_err(|e| format!("init scrutiny OCI layout '{}': {e}", oci_dir.display()))?;
    let subj_res = layout
        .pack_artifact(
            "application/vnd.ckodex.scrutiny.manifest.v1+json",
            None,
            &[OciLayerInput {
                media_type: "application/vnd.ckodex.scrutiny.manifest.v1+json".to_string(),
                data: manifest_bytes.clone(),
                annotations: std::collections::BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    "evidence-manifest.json".to_string(),
                )]),
            }],
            std::collections::BTreeMap::new(),
        )
        .map_err(|e| format!("pack evidence-manifest into OCI layout: {e}"))?;
    let subject_desc = OciDescriptor {
        media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
        digest: subj_res.manifest_digest,
        size: subj_res.manifest_size,
        annotations: None,
        artifact_type: None,
    };
    layout
        .pack_artifact(
            CYCLONEDX_ARTIFACT_TYPE,
            Some(subject_desc.clone()),
            &[OciLayerInput {
                media_type: CYCLONEDX_ARTIFACT_TYPE.to_string(),
                data: cdx_for_oci,
                annotations: std::collections::BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    cdx_rel.to_string(),
                )]),
            }],
            std::collections::BTreeMap::new(),
        )
        .map_err(|e| format!("pack CycloneDX referrer into scrutiny OCI layout: {e}"))?;
    layout
        .pack_artifact(
            OSCAL_ARTIFACT_TYPE,
            Some(subject_desc.clone()),
            &[OciLayerInput {
                media_type: OSCAL_ARTIFACT_TYPE.to_string(),
                data: ar_for_oci,
                annotations: std::collections::BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    ar_rel.to_string(),
                )]),
            }],
            std::collections::BTreeMap::new(),
        )
        .map_err(|e| format!("pack OSCAL referrer into scrutiny OCI layout: {e}"))?;
    layout
        .pack_artifact(
            MLDSA87_RECEIPT_ARTIFACT_TYPE,
            Some(subject_desc),
            &[
                OciLayerInput {
                    media_type: MLDSA87_RECEIPT_ARTIFACT_TYPE.to_string(),
                    data: sig_bytes_json.clone(),
                    annotations: std::collections::BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "evidence-manifest.sig.json".to_string(),
                    )]),
                },
                OciLayerInput {
                    media_type: "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
                        .to_string(),
                    data: root_bytes.clone(),
                    annotations: std::collections::BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "trusted-root.json".to_string(),
                    )]),
                },
            ],
            std::collections::BTreeMap::new(),
        )
        .map_err(|e| format!("pack signature referrer into scrutiny OCI layout: {e}"))?;
    let oci_audit = layout
        .verify_all()
        .map_err(|e| format!("verify scrutiny OCI layout: {e}"))?;
    if oci_audit.manifests_verified != 4 {
        return Err(format!(
            "expected 4 verified OCI manifests in scrutiny layout, got {}",
            oci_audit.manifests_verified
        ));
    }
    let oci_layout_file = fs::read(oci_dir.join("oci-layout"))
        .map_err(|e| format!("read oci-layout/oci-layout: {e}"))?;
    let oci_index_file = fs::read(oci_dir.join("index.json"))
        .map_err(|e| format!("read oci-layout/index.json: {e}"))?;

    let mut sums = String::new();
    for (rel, h) in &sorted_pairs {
        sums.push_str(&format!("{h}  {rel}\n"));
    }
    sums.push_str(&format!("{manifest_sha384}  evidence-manifest.json\n"));
    sums.push_str(&format!(
        "{}  evidence-manifest.sig.json\n",
        sha384_hex(&sig_bytes_json)
    ));
    sums.push_str(&format!("{}  trusted-root.json\n", sha384_hex(&root_bytes)));
    sums.push_str(&format!(
        "{}  oci-layout/oci-layout\n",
        sha384_hex(&oci_layout_file)
    ));
    sums.push_str(&format!(
        "{}  oci-layout/index.json\n",
        sha384_hex(&oci_index_file)
    ));
    let sums_path = out_dir.join("SHA384SUMS");
    fs::write(&sums_path, sums).map_err(|e| format!("write '{}': {e}", sums_path.display()))?;

    println!(
        "EVIDENCE BUNDLE BUILT: files={}, gates={}, git_commit={}, root_sha384={} -> {}",
        EVIDENCE_FILES.len(),
        gates.len(),
        git_commit,
        bundle_root_sha384,
        out_dir.display()
    );
    Ok(())
}

pub fn verify_bundle(bundle_dir: &Path) -> Result<(), String> {
    verify_bundle_with_options(bundle_dir, &VerifyOptions::default())
}

pub fn verify_bundle_with_options(bundle_dir: &Path, opts: &VerifyOptions) -> Result<(), String> {
    let manifest_path = bundle_dir.join("evidence-manifest.json");
    let manifest_bytes =
        fs::read(&manifest_path).map_err(|e| format!("read '{}': {e}", manifest_path.display()))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parse evidence-manifest.json: {e}"))?;

    if manifest["schema"].as_str() != Some("ckodex.scrutiny.evidence-bundle.v1") {
        return Err("unexpected evidence-manifest.json schema".to_string());
    }
    if opts.require_clean_tree && manifest["git_tree_clean"].as_bool() != Some(true) {
        return Err(
            "evidence-manifest.json git_tree_clean is not true (--require-clean-tree)".to_string(),
        );
    }
    let git_commit = manifest["git_commit"].as_str().unwrap_or("");
    if git_commit.len() != 40
        || !git_commit.bytes().all(|b| b.is_ascii_hexdigit())
        || git_commit.bytes().all(|b| b == b'0')
    {
        return Err("evidence-manifest.json missing valid non-zero 40-hex git_commit".to_string());
    }
    let gates = manifest["gates"]
        .as_object()
        .ok_or_else(|| "evidence-manifest.json missing gates object".to_string())?;
    let expected_gates: BTreeSet<&str> = REQUIRED_GATES.iter().copied().collect();
    let seen_gates: BTreeSet<&str> = gates.keys().map(String::as_str).collect();
    if seen_gates != expected_gates {
        return Err(format!(
            "evidence-manifest.json gates set mismatch: expected {expected_gates:?}, got {seen_gates:?}"
        ));
    }
    if !gates.values().all(|v| v.as_str() == Some("PASS")) {
        return Err("evidence-manifest.json contains non-PASS gate".to_string());
    }

    let files = manifest["files"]
        .as_array()
        .ok_or_else(|| "evidence-manifest.json missing files array".to_string())?;
    let expected_files: BTreeSet<&str> = EVIDENCE_FILES
        .iter()
        .chain(GENERATED_SBOM_FILES.iter())
        .copied()
        .collect();
    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    let mut sorted_pairs: Vec<(String, String)> = Vec::with_capacity(files.len());
    let mut expected_sums: BTreeMap<String, String> = BTreeMap::new();
    for entry in files {
        let rel = entry["path"]
            .as_str()
            .ok_or_else(|| "manifest file entry missing path".to_string())?;
        seen_files.insert(rel.to_string());
        let exp256 = entry["sha256"].as_str().unwrap_or("");
        let exp384 = entry["sha384"].as_str().unwrap_or("");
        let bytes = fs::read(bundle_dir.join(rel))
            .map_err(|e| format!("missing/unreadable bundle file '{rel}': {e}"))?;
        let got256 = sha256_hex(&bytes);
        let got384 = sha384_hex(&bytes);
        if got256 != exp256 || got384 != exp384 {
            return Err(format!("digest mismatch for bundle file '{rel}'"));
        }
        sorted_pairs.push((rel.to_string(), got384.clone()));
        expected_sums.insert(rel.to_string(), got384);
    }
    let seen_file_refs: BTreeSet<&str> = seen_files.iter().map(String::as_str).collect();
    if seen_file_refs != expected_files {
        return Err(
            "evidence-manifest.json files set does not match required EVIDENCE_FILES".to_string(),
        );
    }
    sorted_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let root_refs: Vec<(&str, &str)> = sorted_pairs
        .iter()
        .map(|(p, h)| (p.as_str(), h.as_str()))
        .collect();
    let computed_root = compute_bundle_root(&root_refs);
    if manifest["bundle_root_sha384"].as_str() != Some(computed_root.as_str()) {
        return Err("bundle_root_sha384 mismatch".to_string());
    }

    // Cryptographically verify evidence-manifest.sig.json against bundle trusted-root.json
    let sig_bytes = fs::read(bundle_dir.join("evidence-manifest.sig.json"))
        .map_err(|e| format!("missing evidence-manifest.sig.json: {e}"))?;
    let root_bytes = fs::read(bundle_dir.join("trusted-root.json"))
        .map_err(|e| format!("missing trusted-root.json: {e}"))?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);
    let manifest_sha384 = sha384_hex(&manifest_bytes);
    let expected_ref =
        format!("registry.internal.corp/scrutiny/evidence-bundle@sha256:{manifest_sha256}");
    crate::signing::verify_manifest_signature(
        &expected_ref,
        &sig_bytes,
        &root_bytes,
        opts.trusted_pub_key.as_deref(),
    )
    .map_err(|e| format!("evidence manifest {e}"))?;

    expected_sums.insert("evidence-manifest.json".to_string(), manifest_sha384);
    expected_sums.insert(
        "evidence-manifest.sig.json".to_string(),
        sha384_hex(&sig_bytes),
    );
    expected_sums.insert("trusted-root.json".to_string(), sha384_hex(&root_bytes));
    let sums_raw = fs::read_to_string(bundle_dir.join("SHA384SUMS"))
        .map_err(|e| format!("read SHA384SUMS: {e}"))?;
    let seen_sums = parse_sha384sums(&sums_raw)?;
    let oci_dir = bundle_dir.join("oci-layout");
    let oci_store = OciLayoutStore::open(&oci_dir)
        .map_err(|e| format!("open bundle OCI layout '{}': {e}", oci_dir.display()))?;
    let oci_audit = oci_store
        .verify_all()
        .map_err(|e| format!("verify bundle OCI layout: {e}"))?;
    if oci_audit.manifests_verified < 4 {
        return Err(format!(
            "expected at least 4 OCI manifests in scrutiny bundle layout, got {}",
            oci_audit.manifests_verified
        ));
    }
    let oci_layout_bytes = fs::read(oci_dir.join("oci-layout"))
        .map_err(|e| format!("read oci-layout/oci-layout: {e}"))?;
    let oci_index_bytes = fs::read(oci_dir.join("index.json"))
        .map_err(|e| format!("read oci-layout/index.json: {e}"))?;
    expected_sums.insert(
        "oci-layout/oci-layout".to_string(),
        sha384_hex(&oci_layout_bytes),
    );
    expected_sums.insert(
        "oci-layout/index.json".to_string(),
        sha384_hex(&oci_index_bytes),
    );
    if seen_sums != expected_sums {
        return Err("SHA384SUMS mismatch against verified bundle contents".to_string());
    }
    let mut disk_files = Vec::new();
    walk_files(bundle_dir, &["oci-layout"], &mut disk_files)?;
    let mut expected_disk: BTreeSet<String> = expected_sums
        .keys()
        .filter(|k| !k.starts_with("oci-layout/"))
        .cloned()
        .collect();
    expected_disk.insert("SHA384SUMS".to_string());
    let actual_disk: BTreeSet<String> = disk_files
        .iter()
        .map(|p| rel_posix(bundle_dir, p))
        .collect();
    if actual_disk != expected_disk {
        let extra: Vec<&String> = actual_disk.difference(&expected_disk).collect();
        let missing: Vec<&String> = expected_disk.difference(&actual_disk).collect();
        return Err(format!(
            "evidence bundle directory contents mismatch: extra={extra:?}, missing={missing:?}"
        ));
    }

    println!(
        "EVIDENCE BUNDLE VERIFIED: files={}, gates={}, root_sha384={}",
        files.len(),
        gates.len(),
        computed_root
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    #[test]
    fn evidence_bundle_verifies_and_rejects_single_byte_tamper() {
        let root = default_repo_root();
        let out_dir = crate::unique_temp_dir("ckx-evidence-bundle-test");
        let _ = fs::remove_dir_all(&out_dir);

        build_bundle(&root, &out_dir).unwrap();
        verify_bundle(&out_dir).unwrap();

        let target = out_dir.join("specs/abi/dagger.h");
        let mut bytes = fs::read(&target).unwrap();
        bytes[0] ^= 0x01;
        fs::write(&target, bytes).unwrap();
        assert!(verify_bundle(&out_dir).is_err());

        // Restoring file and tampering signature must fail
        let orig = fs::read(root.join("specs/abi/dagger.h")).unwrap();
        fs::write(&target, orig).unwrap();
        verify_bundle(&out_dir).unwrap();

        let sig_p = out_dir.join("evidence-manifest.sig.json");
        let orig_sig = fs::read_to_string(&sig_p).unwrap();
        let mut sig_v: Value = serde_json::from_str(&orig_sig).unwrap();
        let sh = sig_v["signature_hex"].as_str().unwrap().to_string();
        let flipped = if sh.starts_with('0') { '1' } else { '0' };
        sig_v["signature_hex"] = Value::String(format!("{flipped}{}", &sh[1..]));
        fs::write(&sig_p, serde_json::to_vec(&sig_v).unwrap()).unwrap();
        assert!(verify_bundle(&out_dir).is_err());
        fs::write(&sig_p, orig_sig).unwrap();

        // Tampering a blob inside oci-layout must fail closed
        let blob_path = fs::read_dir(out_dir.join("oci-layout/blobs/sha256"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let orig_blob = fs::read(&blob_path).unwrap();
        fs::write(&blob_path, b"corrupted-oci-blob").unwrap();
        assert!(verify_bundle(&out_dir).is_err());
        fs::write(&blob_path, orig_blob).unwrap();
        verify_bundle(&out_dir).unwrap();

        // Empty files array + arbitrary gate must fail closed
        let fake_dir = out_dir.join("fake");
        fs::create_dir_all(&fake_dir).unwrap();
        let fake_m = json!({
            "schema": "ckodex.scrutiny.evidence-bundle.v1",
            "git_commit": "0".repeat(40),
            "bundle_root_sha384": sha384_hex(b""),
            "gates": { "x": "PASS" },
            "files": []
        });
        let fm_bytes = serde_json::to_vec(&fake_m).unwrap();
        fs::write(fake_dir.join("evidence-manifest.json"), &fm_bytes).unwrap();
        fs::write(
            fake_dir.join("SHA384SUMS"),
            format!("{}  evidence-manifest.json\n", sha384_hex(&fm_bytes)),
        )
        .unwrap();
        assert!(verify_bundle(&fake_dir).is_err());

        let _ = fs::remove_dir_all(&out_dir);
    }
}
