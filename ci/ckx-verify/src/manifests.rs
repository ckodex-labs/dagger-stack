//! Deterministic Zone Z4 Air-Gap Deployment, Containerfile & Dagger 1.0 CI Manifest Validator.

use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

use crate::{RUST_CI_PIPELINES, parse_sha384sums, rel_posix, walk_files};

const FORBIDDEN_PATTERNS: &[&str] = &[
    "ed25519",
    "es256",
    "p-256",
    "secp256r1",
    "prime256v1",
    "x25519",
    "tlsv1.2",
    "tls 1.2",
    "unix:uid:0",
    "cyclonedx-1.5",
    "cyclonedx 1.5",
];

const REQUIRED_SPIFFE_IDS: &[&str] = &[
    "spiffe://ckodex.internal/ci/signer/specs",
    "spiffe://ckodex.internal/ci/signer/runtime",
    "spiffe://ckodex.internal/ci/signer/client-core",
    "spiffe://ckodex.internal/ci/signer/apps",
    "spiffe://ckodex.internal/ci/signer/platform",
    "spiffe://ckodex.internal/services/dagger-lb",
    "spiffe://ckodex.internal/services/ckodex-gate",
    "spiffe://ckodex.internal/services/ckx-cas-proxy",
    "spiffe://ckodex.internal/services/ckx-agent-sandbox",
    "spiffe://ckodex.internal/engines/protected-rw",
    "spiffe://ckodex.internal/engines/isolated-pr-ro",
    "spiffe://ckodex.internal/engines/untrusted-sandbox",
    "spiffe://ckodex.internal/agents/coder",
    "spiffe://ckodex.internal/ci/protected/main",
    "spiffe://ckodex.internal/ci/pr/runner",
];

fn non_comment_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with("//") {
            continue;
        }
        let mut clean = line;
        if let Some((before, _)) = clean.split_once(" #") {
            clean = before;
        }
        if let Some((before, _)) = clean.split_once(" //") {
            clean = before;
        }
        out.push((idx + 1, clean.to_string()));
    }
    out
}

pub fn validate(root: &Path, strict_enclave_release: bool) -> Result<(), String> {
    validate_with_options(root, strict_enclave_release, false)
}

pub fn validate_with_options(
    root: &Path,
    strict_enclave_release: bool,
    require_promoted_scope: bool,
) -> Result<(), String> {
    let deploy_dir = root.join("deploy");
    let ci_dir = root.join("ci");
    let sha256_img_re =
        Regex::new(r"@(sha256:[0-9a-f]{64})\b").map_err(|e| format!("sha256 regex: {e}"))?;
    let pipe_tools = ["cu", "rl", "|", "wg", "et"].concat();
    let pipe_re = Regex::new(&format!(r"(?:{pipe_tools})[^\n|]*\|\s*(?:ba|z)?sh\b"))
        .map_err(|e| format!("pipe regex: {e}"))?;

    let mut deploy_files = Vec::new();
    walk_files(&deploy_dir, &[], &mut deploy_files)?;
    let mut pinned_images = 0usize;

    for yaml_path in &deploy_files {
        if yaml_path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let txt = fs::read_to_string(yaml_path)
            .map_err(|e| format!("read '{}': {e}", rel_posix(root, yaml_path)))?;
        for (idx, line) in non_comment_lines(&txt) {
            let low = line.to_ascii_lowercase();
            for pat in FORBIDDEN_PATTERNS {
                if low.contains(pat) {
                    return Err(format!(
                        "forbidden pattern '{pat}' in {}:{idx}: {}",
                        rel_posix(root, yaml_path),
                        line.trim()
                    ));
                }
            }
            let st = line.trim();
            if st.starts_with("image:") || line.contains("- image:") {
                let Some(cap) = sha256_img_re.captures(&line) else {
                    return Err(format!(
                        "unpinned mutable container image in {}:{idx}: {st}",
                        rel_posix(root, yaml_path)
                    ));
                };
                if strict_enclave_release && crate::dmz_stage::is_synthetic_digest(&cap[1]) {
                    return Err(format!(
                        "synthetic placeholder digest rejected in {}:{idx}: {st}",
                        rel_posix(root, yaml_path)
                    ));
                }
                pinned_images += 1;
            }
        }
    }

    let mut cfg_files = Vec::new();
    walk_files(&deploy_dir, &["target"], &mut cfg_files)?;
    walk_files(&ci_dir, &["target", "ckx-verify"], &mut cfg_files)?;
    for cfg in cfg_files {
        let ext = cfg.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "toml" | "hcl" | "json" | "yaml" | "go") {
            continue;
        }
        let txt = fs::read_to_string(&cfg)
            .map_err(|e| format!("read '{}': {e}", rel_posix(root, &cfg)))?;
        for (idx, line) in non_comment_lines(&txt) {
            let low = line.to_ascii_lowercase();
            for pat in FORBIDDEN_PATTERNS {
                if low.contains(pat) {
                    return Err(format!(
                        "forbidden pattern '{pat}' in {}:{idx}: {}",
                        rel_posix(root, &cfg),
                        line.trim()
                    ));
                }
            }
        }
    }

    let dagger_lock_txt = fs::read_to_string(ci_dir.join("dagger.lock"))
        .map_err(|e| format!("read ci/dagger.lock: {e}"))?;
    let dagger_toml = fs::read_to_string(ci_dir.join("dagger.toml"))
        .map_err(|e| format!("read ci/dagger.toml: {e}"))?;
    for (idx, line) in non_comment_lines(&dagger_toml) {
        if line.trim_start().starts_with("toolchainImage") {
            let Some(cap) = sha256_img_re.captures(&line) else {
                return Err(format!("unpinned toolchainImage in ci/dagger.toml:{idx}"));
            };
            if strict_enclave_release && crate::dmz_stage::is_synthetic_digest(&cap[1]) {
                return Err(format!(
                    "synthetic placeholder toolchain digest in ci/dagger.toml:{idx}"
                ));
            }
            if let Some((_, rhs)) = line.split_once('=') {
                let raw_ref = rhs.trim().trim_matches('"');
                if let Some((repo_tag, dig)) = raw_ref.split_once('@') {
                    let lock_needle = format!("[\"\",\"oci-sha\",[\"{repo_tag}\"],\"{dig}\"]");
                    if !dagger_lock_txt.contains(&lock_needle) {
                        return Err(format!(
                            "ci/dagger.toml:{idx} toolchainImage missing 1:1 lock entry in ci/dagger.lock: {lock_needle}"
                        ));
                    }
                }
            }
            pinned_images += 1;
        }
    }

    // image-digests.lock.json lockstep
    let lock_val: Value = serde_json::from_str(
        &fs::read_to_string(deploy_dir.join("image-digests.lock.json"))
            .map_err(|e| format!("read image-digests.lock.json: {e}"))?,
    )
    .map_err(|e| format!("parse image-digests.lock.json: {e}"))?;
    let prov_scope = lock_val
        .get("provenance_scope")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !matches!(
        prov_scope,
        "ENCLAVE_REFERENCE_PIN_REPLACE_VIA_DMZ_PROMOTE" | "ENCLAVE_PROMOTED_VERIFIED"
    ) {
        return Err(format!(
            "invalid provenance_scope '{prov_scope}' in deploy/image-digests.lock.json"
        ));
    }
    if require_promoted_scope && prov_scope != "ENCLAVE_PROMOTED_VERIFIED" {
        return Err(format!(
            "enclave promoted scope required, but deploy/image-digests.lock.json has provenance_scope='{prov_scope}'"
        ));
    }
    let lock_images = lock_val
        .get("images")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing images in image-digests.lock.json".to_string())?;
    for (name, entry) in lock_images {
        let repo = entry["repository"].as_str().unwrap_or("");
        let tag = entry["tag"].as_str().unwrap_or("");
        let digest = entry["digest"].as_str().unwrap_or("");
        if strict_enclave_release && crate::dmz_stage::is_synthetic_digest(digest) {
            return Err(format!(
                "strict enclave release rejected placeholder digest for {name}: {digest}"
            ));
        }
        if let Some(refs) = entry.get("references").and_then(Value::as_array) {
            for r in refs {
                let rel = r.as_str().unwrap_or("");
                let ref_txt = fs::read_to_string(root.join(rel))
                    .map_err(|e| format!("read reference '{rel}' for {name}: {e}"))?;
                let needle = crate::dmz_stage::image_ref_needle(rel, repo, tag, digest);
                if !ref_txt.contains(&needle) {
                    return Err(format!(
                        "image-digests.lock.json drift for {name} in {rel}: missing {needle}"
                    ));
                }
            }
        }
    }

    // 3 Kata Cloud Hypervisor StatefulSets
    let sts_files = [
        (
            "protected-rw",
            "kata-cloud-hypervisor/statefulset-template.yaml",
        ),
        (
            "isolated-pr-ro",
            "kata-cloud-hypervisor/statefulset-isolated-pr-ro.yaml",
        ),
        (
            "untrusted-sandbox",
            "kata-cloud-hypervisor/statefulset-untrusted-sandbox.yaml",
        ),
    ];
    for (pool, rel) in sts_files {
        let txt =
            fs::read_to_string(deploy_dir.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        let pool_lbl = format!("ckodex.io/pool: {pool}");
        let pool_custody = format!("path: /run/ckx-custody/{pool}");
        for req in [
            "runtimeClassName: kata-clh",
            "fips140=only",
            "DO_NOT_TRACK",
            "/v1/metrics",
            pool_lbl.as_str(),
            "mountPath: /usr/local/bin/runc",
            "mountPath: /usr/bin/crun",
            "mountPath: /run/ckx-custody-root",
            "path: /run/ckx-custody/public",
            pool_custody.as_str(),
            "value: \"/run/ckx-custody-root/root.pub\"",
            "resources:",
            "limits:",
            "readinessProbe:",
            "livenessProbe:",
            "podAntiAffinity:",
            "kind: PodDisruptionBudget",
        ] {
            if !txt.contains(req) {
                return Err(format!("{rel} missing required air-gap control '{req}'"));
            }
        }
        if txt.contains("path: /run/ckx-custody\n") {
            return Err(format!(
                "{rel} must not mount shared writable hostPath /run/ckx-custody (use per-pool subdirectory)"
            ));
        }
        check_no_engine_systemenv_goproxy_leak(rel, &txt)?;
    }

    // Services Deployments
    let svc_checks: &[(&str, &[&str])] = &[
        (
            "dagger-lb/deployment.yaml",
            &[
                "hostUsers: false",
                "runAsNonRoot: true",
                "readOnlyRootFilesystem: true",
                "allowPrivilegeEscalation: false",
                "sessionAffinity: None",
                "--tls-ca",
                "--tls-cert",
                "--tls-key",
                "kind: NetworkPolicy",
                "ckodex-gate",
                "resources:",
                "limits:",
                "readinessProbe:",
                "livenessProbe:",
                "kind: PodDisruptionBudget",
            ],
        ),
        (
            "ckx-cas-proxy/deployment.yaml",
            &[
                "hostUsers: false",
                "runAsNonRoot: true",
                "readOnlyRootFilesystem: true",
                "allowPrivilegeEscalation: false",
                "--tls-ca",
                "--tls-cert",
                "--tls-key",
                "--gate-addr",
                "kind: NetworkPolicy",
                "ckodex-gate",
                "resources:",
                "limits:",
                "readinessProbe:",
                "livenessProbe:",
                "kind: PodDisruptionBudget",
            ],
        ),
        (
            "ckx-agent-sandbox/deployment.yaml",
            &[
                "hostUsers: false",
                "runAsNonRoot: true",
                "readOnlyRootFilesystem: true",
                "allowPrivilegeEscalation: false",
                "--tls-ca",
                "--tls-cert",
                "--tls-key",
                "--gate-addr",
                "kind: NetworkPolicy",
                "ckodex-gate",
                "untrusted-sandbox",
                "resources:",
                "limits:",
                "readinessProbe:",
                "livenessProbe:",
                "kind: PodDisruptionBudget",
            ],
        ),
    ];
    for (rel, reqs) in svc_checks {
        let txt =
            fs::read_to_string(deploy_dir.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        for req in *reqs {
            if !txt.contains(req) {
                return Err(format!("deploy/{rel} missing required hardening '{req}'"));
            }
        }
    }

    let engine_toml = fs::read_to_string(deploy_dir.join("dagger-engine/engine.toml"))
        .map_err(|e| format!("read engine.toml: {e}"))?;
    if !engine_toml.contains("cas.internal.corp") {
        return Err("engine.toml missing [registry.\"cas.internal.corp\"] mTLS block".to_string());
    }
    let engine_json_raw = fs::read_to_string(deploy_dir.join("dagger-engine/engine.json"))
        .map_err(|e| format!("read engine.json: {e}"))?;
    if engine_json_raw.contains("cas.internal.corp") {
        return Err(
            "engine.json must omit cas.internal.corp to avoid TOML keypair override".to_string(),
        );
    }

    // SPIRE entries
    let spire_txt = fs::read_to_string(deploy_dir.join("spire-vault/spire-workload-entries.yaml"))
        .map_err(|e| format!("read spire-workload-entries.yaml: {e}"))?;
    for id in REQUIRED_SPIFFE_IDS {
        if !spire_txt.contains(id) {
            return Err(format!(
                "spire-workload-entries.yaml missing SPIFFE ID '{id}'"
            ));
        }
    }

    // Rust SDK-only active CI pipelines (ADR-0013; Go CI modules retired)
    if ci_dir.join("modules").exists() {
        return Err(
            "legacy ci/modules/ directory must not exist (ADR-0013 Rust-only active CI)"
                .to_string(),
        );
    }
    if dagger_toml.contains("[sdks.go]") {
        return Err(
            "ci/dagger.toml must not declare [sdks.go] (ADR-0013 Rust-only active CI)".to_string(),
        );
    }
    let prov: Value = serde_json::from_str(
        &fs::read_to_string(root.join("specs/upstream/UPSTREAM_PROVENANCE.json"))
            .map_err(|e| format!("read provenance: {e}"))?,
    )
    .map_err(|e| format!("parse provenance: {e}"))?;
    let upstream_tag = prov["upstream_tag"].as_str().unwrap_or("");
    let expected_engine_ver = format!("engineVersion = \"{upstream_tag}\"");
    if upstream_tag.is_empty() || !dagger_toml.contains(&expected_engine_ver) {
        return Err(format!(
            "ci/dagger.toml engineVersion mismatch (expected {expected_engine_ver})"
        ));
    }
    for pipe_name in RUST_CI_PIPELINES {
        if !dagger_toml.contains(&format!("[pipelines.{pipe_name}]")) {
            return Err(format!("ci/dagger.toml missing [pipelines.{pipe_name}]"));
        }
        let pipe_manifest = ci_dir.join(pipe_name).join("Cargo.toml");
        if !pipe_manifest.is_file() {
            return Err(format!(
                "missing Rust CI pipeline manifest '{}'",
                pipe_manifest.display()
            ));
        }
    }

    // BuildKit GC policy
    let engine_cfg: Value =
        serde_json::from_str(&engine_json_raw).map_err(|e| format!("parse engine.json: {e}"))?;
    let max_bytes = engine_cfg
        .pointer("/gc/dagqlCache/maxEstimatedBytes")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if max_bytes <= 0 {
        return Err("engine.json must set positive gc.dagqlCache.maxEstimatedBytes".to_string());
    }
    let policies = engine_cfg
        .pointer("/gc/policies")
        .and_then(Value::as_array)
        .ok_or_else(|| "engine.json must define gc.policies".to_string())?;
    if policies.is_empty()
        || !policies
            .iter()
            .all(|p| p.get("maxUsedSpace").is_some() && p.get("minFreeSpace").is_some())
    {
        return Err(
            "engine.json gc.policies must define maxUsedSpace and minFreeSpace".to_string(),
        );
    }

    // Hardened service Containerfiles
    let req_targets = [
        "AS ckodex-gate",
        "AS dagger-lb-rs",
        "AS ckx-cas-proxy",
        "AS ckx-agent-sandbox",
        "AS ckx-dagger",
    ];
    for df_rel in ["Dockerfile.ckx-services", "Dockerfile.ckx-runtime"] {
        let df_path = deploy_dir.join(df_rel);
        let df_txt = fs::read_to_string(&df_path).map_err(|e| format!("read {df_rel}: {e}"))?;
        for req in ["USER 65532:65532", "DO_NOT_TRACK=1"]
            .iter()
            .chain(req_targets.iter())
        {
            if !df_txt.contains(req) {
                return Err(format!("{df_rel} missing required hardening '{req}'"));
            }
        }
        if df_rel == "Dockerfile.ckx-services"
            && (!df_txt.contains("--offline --locked")
                || !df_txt.contains("CARGO_NET_GIT_FETCH_WITH_CLI=false"))
        {
            return Err(format!(
                "{df_rel} must build with '--offline --locked' and 'CARGO_NET_GIT_FETCH_WITH_CLI=false'"
            ));
        }
        for (idx, line) in non_comment_lines(&df_txt) {
            let trimmed = line.trim();
            if trimmed.starts_with("ARG ") && trimmed.contains("_IMAGE=") {
                let Some(cap) = sha256_img_re.captures(trimmed) else {
                    return Err(format!(
                        "unpinned base image ARG in {df_rel}:{idx}: {trimmed}"
                    ));
                };
                if strict_enclave_release && crate::dmz_stage::is_synthetic_digest(&cap[1]) {
                    return Err(format!(
                        "synthetic placeholder base image digest in {df_rel}:{idx}: {trimmed}"
                    ));
                }
            }
            let low = line.to_ascii_lowercase();
            for pat in FORBIDDEN_PATTERNS {
                if low.contains(pat) {
                    return Err(format!("forbidden pattern '{pat}' in {df_rel}:{idx}"));
                }
            }
            if pipe_re.is_match(&low) {
                return Err(format!(
                    "remote-download-to-shell pattern in {df_rel}:{idx}"
                ));
            }
        }
    }

    // Kata Cloud Hypervisor pool-scoped least-privilege NetworkPolicies
    let np_txt = fs::read_to_string(deploy_dir.join("kata-cloud-hypervisor/networkpolicy.yaml"))
        .map_err(|e| format!("read networkpolicy.yaml: {e}"))?;
    for req in [
        "name: dagger-engine-airgap-egress",
        "name: dagger-engine-lb-ingress",
        "name: dagger-engine-untrusted-sandbox-ingress",
        "app.kubernetes.io/name: dagger-lb",
        "app.kubernetes.io/name: ckx-agent-sandbox",
        "ckodex.io/pool: untrusted-sandbox",
        "protected-rw",
        "isolated-pr-ro",
    ] {
        if !np_txt.contains(req) {
            return Err(format!(
                "deploy/kata-cloud-hypervisor/networkpolicy.yaml missing '{req}'"
            ));
        }
    }

    // Air-gap check: zero public CDN / internet download URLs in UI, explainer, and verify Dockerfile
    let banned_public_urls = [
        "cdn.jsdelivr.net",
        "unpkg.com",
        "esm.sh",
        "fonts.googleapis.com",
        "cdnjs.cloudflare.com",
        "raw.githubusercontent.com",
        "sh.rustup.rs",
        "deb.nodesource.com",
    ];
    for rel in [
        "docs/architecture/dagger-stack-3d-explainer.html",
        "docs/architecture/dagger-stack-overview.html",
        "docs/architecture/visuals/01_trust_zone_cutaway.html",
        "docs/architecture/visuals/02_sdk_benchmark_multiples.html",
        "docs/architecture/visuals/03_offline_evidence_chain.html",
        "sdks/wasm-browser/web/index.html",
        "sdks/wasm-browser/web/cockpit.mjs",
        "services/ckx-dagger/src/studio.rs",
        "ci/Dockerfile.verify-toolchain",
    ] {
        let p = root.join(rel);
        if p.is_file() {
            let txt = fs::read_to_string(&p).map_err(|e| format!("read '{rel}': {e}"))?;
            for host in banned_public_urls {
                if txt.contains(host) {
                    return Err(format!(
                        "air-gap violation: public host '{host}' referenced in {rel}"
                    ));
                }
            }
        }
    }

    // Verify vendored Three.js 0.174.0 SHA384SUMS integrity
    let three_dir = root.join("docs/architecture/vendor/three-0.174.0");
    let sums_path = three_dir.join("SHA384SUMS");
    let sums_raw = fs::read_to_string(&sums_path)
        .map_err(|e| format!("read '{}': {e}", sums_path.display()))?;
    let sums_map = parse_sha384sums(&sums_raw)?;
    let mut verified_vendor = 0usize;
    for (fname, expected) in &sums_map {
        let bytes = fs::read(three_dir.join(fname))
            .map_err(|e| format!("read vendored Three.js asset '{fname}': {e}"))?;
        let actual = crate::sha384_hex(&bytes);
        if &actual != expected {
            return Err(format!(
                "SHA-384 mismatch for vendored Three.js asset '{fname}'"
            ));
        }
        verified_vendor += 1;
    }
    if verified_vendor < 4 {
        return Err(format!(
            "expected at least 4 vendored Three.js assets in SHA384SUMS, found {verified_vendor}"
        ));
    }

    // OSCAL component definition
    let oscal: Value = serde_json::from_str(
        &fs::read_to_string(root.join("compliance/component-definitions/zones-z0-z4-oscal.json"))
            .map_err(|e| format!("read oscal json: {e}"))?,
    )
    .map_err(|e| format!("parse oscal json: {e}"))?;
    let comps = oscal
        .pointer("/component-definition/components")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if comps != 5 {
        return Err(format!(
            "expected 5 Trust-Zone components in OSCAL, found {comps}"
        ));
    }

    println!(
        "ZONE Z4 DEPLOY & CI VALIDATION PASSED: pinned_images={pinned_images}, engine_pools=['protected-rw', 'isolated-pr-ro', 'untrusted-sandbox'], spiffe_entries={}, rust_ci_pipelines={}, oscal_components={comps}",
        REQUIRED_SPIFFE_IDS.len(),
        RUST_CI_PIPELINES.len()
    );
    Ok(())
}

/// Blocks upstream Dagger v1.0.1 PR #15684 credential-leak vector: setting
/// `_DAGGER_ENGINE_SYSTEMENV_GOPROXY*` propagates the value into every container on the engine.
fn check_no_engine_systemenv_goproxy_leak(rel: &str, txt: &str) -> Result<(), String> {
    const BANNED_ENV_VARS: &[&str] = &[
        "_DAGGER_ENGINE_SYSTEMENV_GOPROXY",
        "_DAGGER_ENGINE_SYSTEMENV_GOPRIVATE",
        "_DAGGER_ENGINE_SYSTEMENV_GONOPROXY",
        "_DAGGER_ENGINE_SYSTEMENV_GOSUMDB",
        "_DAGGER_ENGINE_SYSTEMENV_GONOSUMDB",
    ];
    for var in BANNED_ENV_VARS {
        if txt.contains(var) {
            return Err(format!(
                "{rel} must not set {var} (upstream Dagger v1.0.1 PR #15684 exposes engine proxy env vars to all containers)"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_engine_systemenv_goproxy_leak_on_statefulset() {
        let bad =
            "env:\n  - name: _DAGGER_ENGINE_SYSTEMENV_GOPROXY\n    value: https://u:p@proxy\n";
        let err =
            check_no_engine_systemenv_goproxy_leak("statefulset-template.yaml", bad).unwrap_err();
        assert!(err.contains("_DAGGER_ENGINE_SYSTEMENV_GOPROXY"), "{err}");
        let ok = "env:\n  - name: GODEBUG\n    value: fips140=only\n";
        assert!(check_no_engine_systemenv_goproxy_leak("statefulset-template.yaml", ok).is_ok());
    }
}
