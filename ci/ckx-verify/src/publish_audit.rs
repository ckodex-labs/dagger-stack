#![forbid(unsafe_code)]
//! Pre-Publish Readiness & Full SSDLC/SLSA Assurance Gate (`publish-audit`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use libdagger_adapters::oras::{
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, OciDescriptor, OciLayerInput, OciLayoutStore,
};
use libdagger_adapters::receipt::{
    DSSE_PAYLOAD_TYPE_IN_TOTO, IN_TOTO_STATEMENT_TYPE, MlDsa87Signer, SLSA_VSA_V1_PREDICATE,
    verify_dsse_slsa_vsa_v1,
};
use regex::Regex;
use serde_json::{Value, json};

use crate::{now_unix_s, rel_posix, sha256_hex, sha384_hex, walk_files};

const SKIP_DIRS: &[&str] = &[
    "target",
    "target-cabi",
    "target-cabi-fips",
    "target-wasm",
    ".win-target",
    ".build",
    ".lake",
    "bin",
    "obj",
    ".zig-cache",
    "zig-out",
    "zig-out-fips",
    ".git",
    ".cache",
    "artifacts",
    "node_modules",
    "__pycache__",
    "engineering-audit",
    ".claude",
    ".100x",
];

const REQUIRED_CODEOWNERS_PATHS: &[&str] = &[
    "/specs/",
    "/runtime/",
    "/client-core/",
    "/sdks/",
    "/services/",
    "/ci/",
    "/deploy/",
    "/third_party/",
    "/compliance/",
    "/docs/",
    "/.github/",
    "/Makefile",
    "/RELEASE_VERSION",
    "/LICENSE",
    "/NOTICE",
    "/SECURITY.md",
    "/CONTRIBUTING.md",
    "/CHANGELOG.md",
    "/CODEOWNERS",
    "/deny.toml",
];

const REQUIRED_TRUST_ZONES: &[&str] = &[
    "Z0-specs",
    "Z1-runtime",
    "Z2-client-core",
    "Z3-sdks-services",
    "Z4-ci-deploy",
];

const REQUIRED_MATRIX_MARKERS: &[&str] = &[
    "PO.1",
    "PS.1",
    "PW.1",
    "RV.1",
    "800-218A",
    "SLSA_SOURCE_LEVEL_3",
    "VSA v1.0",
    "OWASP Top 10:2025",
    "800-61",
    "OSCAL `1.2.3`",
    "CycloneDX `1.7`",
    "DER-2026-01",
    "POAM-2026-02",
    "POAM-2026-03",
    "POAM-2026-04",
];

fn load_open_poam_items(root: &Path) -> Result<Vec<String>, String> {
    let poam_path = root.join("compliance/assessment/ckodex-poam-oscal.json");
    let raw = fs::read_to_string(&poam_path)
        .map_err(|e| format!("read '{}': {e}", poam_path.display()))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse '{}': {e}", poam_path.display()))?;
    let risks = val
        .pointer("/plan-of-action-and-milestones/risks")
        .and_then(Value::as_array)
        .ok_or_else(|| "ckodex-poam-oscal.json missing risks array".to_string())?;
    let mut items = Vec::new();
    for risk in risks {
        if risk["status"].as_str() != Some("open") {
            continue;
        }
        let title = risk["title"].as_str().unwrap_or("");
        let id = if title.contains("DER-2026-01") {
            "DER-2026-01".to_string()
        } else if let Some(tok) = title.split([':', ' ']).next()
            && !tok.is_empty()
        {
            tok.to_string()
        } else {
            continue;
        };
        if !items.contains(&id) {
            items.push(id);
        }
    }
    Ok(items)
}

fn load_promoted_digests(root: &Path) -> Result<BTreeSet<String>, String> {
    let raw = fs::read_to_string(root.join("deploy/image-digests.lock.json"))
        .map_err(|e| format!("read deploy/image-digests.lock.json: {e}"))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse image-digests.lock.json: {e}"))?;
    let images = val["images"]
        .as_object()
        .ok_or_else(|| "image-digests.lock.json missing images map".to_string())?;
    let mut set = BTreeSet::new();
    for entry in images.values() {
        if entry["promotion_status"].as_str() == Some("PROMOTED")
            && let Some(d) = entry["digest"].as_str()
        {
            set.insert(d.to_string());
        }
    }
    Ok(set)
}

fn check_governance_files(root: &Path) -> Result<(), String> {
    let lic = fs::read_to_string(root.join("LICENSE"))
        .map_err(|e| format!("missing root LICENSE: {e}"))?;
    if !lic.contains("Apache License") || !lic.contains("Version 2.0") {
        return Err("LICENSE must contain Apache License, Version 2.0".to_string());
    }
    let notice =
        fs::read_to_string(root.join("NOTICE")).map_err(|e| format!("missing root NOTICE: {e}"))?;
    if !notice.contains("Apache License") || !notice.contains("Three.js") {
        return Err("NOTICE must attribute Apache License and vendored Three.js".to_string());
    }
    for rel in ["SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md"] {
        let txt =
            fs::read_to_string(root.join(rel)).map_err(|e| format!("missing root {rel}: {e}"))?;
        if txt.trim().len() < 100 {
            return Err(format!("root {rel} is unexpectedly empty"));
        }
        if rel == "SECURITY.md" && !txt.contains("Private Vulnerability Reporting") {
            return Err(
                "SECURITY.md must document GitHub Private Vulnerability Reporting for public disclosure"
                    .to_string(),
            );
        }
    }
    let co = fs::read_to_string(root.join("CODEOWNERS"))
        .map_err(|e| format!("missing CODEOWNERS: {e}"))?;
    for req in REQUIRED_CODEOWNERS_PATHS {
        if !co.lines().any(|l| l.trim_start().starts_with(req)) {
            return Err(format!("CODEOWNERS missing required path rule '{req}'"));
        }
    }
    Ok(())
}

fn check_workflows(root: &Path, promoted: &BTreeSet<String>) -> Result<usize, String> {
    let wf_dir = root.join(".github/workflows");
    if !wf_dir.is_dir() {
        return Err("missing .github/workflows directory".to_string());
    }
    let sha_pin_re = Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
        .map_err(|e| format!("sha pin regex: {e}"))?;
    let dig_re = Regex::new(r"@(sha256:[0-9a-f]{64})").map_err(|e| format!("digest regex: {e}"))?;
    let net_fetch_re =
        Regex::new(r"\b(?:curl|wget)\b").map_err(|e| format!("net fetch regex: {e}"))?;
    let eol_node20_shas = [
        "08eba0b27e820071cde6df949e0beb9ba4906955", // actions/checkout v4.3.0 (Node 20)
        "ea165f8d65b6e75b540449e92b4886f43607fa02", // actions/upload-artifact v4.6.2 (Node 20)
    ];

    let mut files = Vec::new();
    walk_files(&wf_dir, SKIP_DIRS, &mut files)?;
    let mut checked = 0usize;
    for p in files {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "yml" | "yaml") {
            continue;
        }
        checked += 1;
        let rel = rel_posix(root, &p);
        let txt = fs::read_to_string(&p).map_err(|e| format!("read {rel}: {e}"))?;
        if !txt.lines().any(|l| l == "permissions: {}") {
            return Err(format!(
                "{rel} must declare top-level 'permissions: {{}}' at column 0"
            ));
        }
        if txt.contains("dmz_stage.py") || txt.contains("sync_upstream.py") {
            return Err(format!("{rel} references deleted Python script"));
        }
        let mut checkout_step_line: Option<usize> = None;
        let mut checkout_step_persist_false = false;
        let mut in_run_block_indent: Option<usize> = None;
        for (idx, line) in txt.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();

            if let Some(run_indent) = in_run_block_indent {
                if indent > run_indent {
                    if t.contains("${{") {
                        return Err(format!(
                            "{rel}:{} forbids '${{{{' expression interpolation inside run block",
                            idx + 1
                        ));
                    }
                } else {
                    in_run_block_indent = None;
                }
            }

            if t.starts_with("pull_request_target:") {
                return Err(format!(
                    "{rel}:{} forbids 'pull_request_target:' trigger",
                    idx + 1
                ));
            }
            if net_fetch_re.is_match(t) {
                return Err(format!(
                    "{rel}:{} contains forbidden runtime download command",
                    idx + 1
                ));
            }

            let run_check = t.strip_prefix("- ").unwrap_or(t);
            if run_check.starts_with("run:") {
                let rhs = run_check.strip_prefix("run:").unwrap_or("").trim();
                if rhs.starts_with('|') || rhs.starts_with('>') {
                    in_run_block_indent = Some(indent);
                } else if rhs.contains("${{") {
                    return Err(format!(
                        "{rel}:{} forbids '${{{{' expression interpolation inside run command",
                        idx + 1
                    ));
                }
            }

            if t.starts_with("- ") {
                if let Some(cl) = checkout_step_line.take()
                    && !checkout_step_persist_false
                {
                    return Err(format!(
                        "{rel}:{cl} uses actions/checkout without 'persist-credentials: false' in that step"
                    ));
                }
                checkout_step_persist_false = false;
            }

            if let Some(after) = t
                .strip_prefix("- uses:")
                .or_else(|| t.strip_prefix("uses:"))
                .map(str::trim)
            {
                let spec = after.split('#').next().unwrap_or("").trim();
                if !spec.starts_with("./") && !sha_pin_re.is_match(spec) {
                    return Err(format!(
                        "{rel}:{} uses unpinned action '{spec}' (40-hex commit SHA required)",
                        idx + 1
                    ));
                }
                if eol_node20_shas.iter().any(|sha| spec.ends_with(sha)) {
                    return Err(format!(
                        "{rel}:{} uses EOL Node 20 action pin '{spec}'",
                        idx + 1
                    ));
                }
                if spec.starts_with("actions/checkout@") {
                    checkout_step_line = Some(idx + 1);
                    checkout_step_persist_false = false;
                }
            }
            if t == "persist-credentials: false" && checkout_step_line.is_some() {
                checkout_step_persist_false = true;
            }
            if let Some(after) = t.strip_prefix("image:").map(str::trim) {
                let Some(cap) = dig_re.captures(after) else {
                    return Err(format!(
                        "{rel}:{} container image must be pinned by @sha256 digest",
                        idx + 1
                    ));
                };
                if !promoted.contains(&cap[1]) {
                    return Err(format!(
                        "{rel}:{} image digest '{}' is not PROMOTED in deploy/image-digests.lock.json",
                        idx + 1,
                        &cap[1]
                    ));
                }
            }
        }
        if let Some(cl) = checkout_step_line
            && !checkout_step_persist_false
        {
            return Err(format!(
                "{rel}:{cl} uses actions/checkout without 'persist-credentials: false' in that step"
            ));
        }
    }
    if checked == 0 {
        return Err("no GitHub Actions workflow files found".to_string());
    }
    Ok(checked)
}

fn check_no_workstation_leaks(root: &Path) -> Result<usize, String> {
    let mac_home = ["/Us", "ers/"].concat();
    let win_home = ["C:\\Us", "ers\\"].concat();
    let corp_net = ["172.", "18."].concat();
    let emp_tool = ["cfy-", "oscal"].concat();
    let emp_a = ["cort", "aix"].concat();
    let emp_b = ["tha", "les"].concat();
    let scan_exts = [
        "rs", "zig", "go", "py", "mjs", "js", "swift", "cs", "c", "h", "sh", "yaml", "yml", "toml",
        "json", "md", "html", "svg",
    ];

    let mut files = Vec::new();
    walk_files(root, SKIP_DIRS, &mut files)?;
    let mut scanned = 0usize;
    for p in files {
        let rel = rel_posix(root, &p);
        if rel.starts_with("third_party/vendor-")
            || rel == "ci/ckx-verify/src/publish_audit.rs"
            || rel.ends_with(".lock")
        {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !scan_exts.contains(&ext) {
            continue;
        }
        let Ok(txt) = fs::read_to_string(&p) else {
            continue;
        };
        scanned += 1;
        for (idx, line) in txt.lines().enumerate() {
            let low = line.to_ascii_lowercase();
            if line.contains(&mac_home)
                || line.contains(&win_home)
                || line.contains(&corp_net)
                || low.contains(&emp_tool)
                || low.contains(&emp_a)
                || low.contains(&emp_b)
            {
                return Err(format!(
                    "workstation/internal/employer leak in {rel}:{}",
                    idx + 1
                ));
            }
        }
    }
    Ok(scanned)
}

fn check_slsa_source_policy(root: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(root.join("compliance/slsa-source-policy.json"))
        .map_err(|e| format!("read compliance/slsa-source-policy.json: {e}"))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse slsa-source-policy.json: {e}"))?;
    if val["schema"].as_str() != Some("ckodex.slsa.source-policy.v1") {
        return Err("slsa-source-policy.json unexpected schema".to_string());
    }
    if val["target_level"].as_str() != Some("SLSA_SOURCE_LEVEL_3") {
        return Err("slsa-source-policy.json must target SLSA_SOURCE_LEVEL_3".to_string());
    }
    let enforced = val["current_enforced_level"]
        .as_str()
        .ok_or_else(|| {
            "slsa-source-policy.json must honestly declare current_enforced_level=SLSA_SOURCE_LEVEL_2_BOOTSTRAP"
                .to_string()
        })?;
    if enforced != "SLSA_SOURCE_LEVEL_2_BOOTSTRAP" {
        return Err(
            "slsa-source-policy.json must honestly declare current_enforced_level=SLSA_SOURCE_LEVEL_2_BOOTSTRAP"
                .to_string(),
        );
    }
    for flag in [
        "require_signed_commits",
        "require_signed_tags",
        "require_two_party_review_for_ga",
        "codeowners_enforced",
    ] {
        if val[flag].as_bool() != Some(true) {
            return Err(format!("slsa-source-policy.json {flag} must be true"));
        }
    }
    if val["require_two_party_review"].as_bool() == Some(true)
        && val["two_party_review_enforced_on_github"].as_bool() != Some(true)
    {
        return Err(
            "slsa-source-policy.json contradicts active GitHub ruleset (require_two_party_review=true without enforcement)"
                .to_string(),
        );
    }
    if val["allow_force_push"].as_bool() != Some(false)
        || val["allow_deletions"].as_bool() != Some(false)
    {
        return Err(
            "slsa-source-policy.json must forbid force pushes and branch deletions".to_string(),
        );
    }
    let allowed: Vec<&str> = val["allowed_git_signature_algorithms"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if allowed.is_empty()
        || allowed
            .iter()
            .any(|a| a.contains("ed25519") || a.contains("p256"))
    {
        return Err("slsa-source-policy.json allowed_git_signature_algorithms invalid".to_string());
    }
    let zones: BTreeSet<&str> = val["trust_zones"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|z| z["id"].as_str())
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    for z in REQUIRED_TRUST_ZONES {
        if !zones.contains(z) {
            return Err(format!("slsa-source-policy.json missing trust zone '{z}'"));
        }
    }
    Ok(enforced.to_string())
}

fn check_matrix_and_cargo_config(root: &Path) -> Result<(), String> {
    let matrix = fs::read_to_string(root.join("docs/security/SSDLC-SLSA-ASSURANCE-MATRIX.md"))
        .map_err(|e| format!("read SSDLC-SLSA-ASSURANCE-MATRIX.md: {e}"))?;
    for m in REQUIRED_MATRIX_MARKERS {
        if !matrix.contains(m) {
            return Err(format!(
                "SSDLC-SLSA-ASSURANCE-MATRIX.md missing required marker '{m}'"
            ));
        }
    }
    let cfg = fs::read_to_string(root.join("third_party/vendor-rust/.cargo/config.toml"))
        .map_err(|e| format!("read third_party/vendor-rust/.cargo/config.toml: {e}"))?;
    for req in [
        "offline = true",
        "git-fetch-with-cli = false",
        "auto-clean-frequency = \"never\"",
    ] {
        if !cfg.contains(req) {
            return Err(format!(
                "third_party/vendor-rust/.cargo/config.toml missing '{req}'"
            ));
        }
    }
    Ok(())
}

const REQUIRED_RUNBOOK_MARKERS: &[&str] = &[
    "make airgap-bundle",
    "CKX_TOOLCHAIN_REGISTRY",
    "../ckodex-libcontainer",
    "--standalone-only",
    "CARGO_NET_GIT_FETCH_WITH_CLI",
    "SHA384SUMS",
];

fn check_airgap_readiness(root: &Path) -> Result<usize, String> {
    let url_re = Regex::new(r#"https?://[^\s"'<>)]+"#).map_err(|e| format!("url regex: {e}"))?;
    let mut assets_checked = 0usize;

    for scan_root in [root.join("docs"), root.join("sdks/wasm-browser/web")] {
        let mut files = Vec::new();
        walk_files(&scan_root, SKIP_DIRS, &mut files)?;
        for p in files {
            let rel = rel_posix(root, &p);
            if rel.starts_with("docs/architecture/vendor/") {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "html" | "js" | "mjs") {
                continue;
            }
            let txt = fs::read_to_string(&p).map_err(|e| format!("read {rel}: {e}"))?;
            assets_checked += 1;
            for (idx, line) in txt.lines().enumerate() {
                for m in url_re.find_iter(line) {
                    let u = m.as_str();
                    if u.starts_with("http://www.w3.org/2000/svg")
                        || u.starts_with("http://127.0.0.1")
                    {
                        continue;
                    }
                    return Err(format!(
                        "air-gap violation: external URL '{u}' in {rel}:{}",
                        idx + 1
                    ));
                }
            }
        }
    }

    let nuget_path = root.join("sdks/csharp/NuGet.Config");
    let nuget_txt = fs::read_to_string(&nuget_path)
        .map_err(|e| format!("read sdks/csharp/NuGet.Config: {e}"))?;
    if !nuget_txt.contains("<packageSources>") || !nuget_txt.contains("<clear />") {
        return Err(
            "sdks/csharp/NuGet.Config must declare <packageSources> with <clear />".to_string(),
        );
    }
    if nuget_txt.contains("http://") || nuget_txt.contains("https://") {
        return Err("sdks/csharp/NuGet.Config must not reference remote HTTP(S) feeds".to_string());
    }

    let tr_raw =
        fs::read_to_string(root.join("specs/conformance/airgap-fixtures/trusted-root.json"))
            .map_err(|e| format!("read trusted-root.json: {e}"))?;
    let tr_val: Value =
        serde_json::from_str(&tr_raw).map_err(|e| format!("parse trusted-root.json: {e}"))?;
    if tr_val["offlineOnly"].as_bool() != Some(true)
        || tr_val["tufRequired"].as_bool() != Some(false)
    {
        return Err(
            "specs/conformance/airgap-fixtures/trusted-root.json must set offlineOnly=true and tufRequired=false"
                .to_string(),
        );
    }

    let makefile =
        fs::read_to_string(root.join("Makefile")).map_err(|e| format!("read Makefile: {e}"))?;
    for req in [
        "AIRGAP_OFFLINE ?=",
        "export CARGO_NET_GIT_FETCH_WITH_CLI := false",
        "export DO_NOT_TRACK := 1",
        "export DOTNET_CLI_TELEMETRY_OPTOUT := 1",
        "export SBOM_TOOLS_OFFLINE := 1",
        "airgap-bundle:",
        "CARGO_NET_OFFLINE=true",
    ] {
        if !makefile.contains(req) {
            return Err(format!(
                "Makefile missing required air-gap directive '{req}'"
            ));
        }
    }
    let cargo_cmd_re = Regex::new(r"\bcargo\s+(?:build|test|run|clippy|deny|zigbuild)\b")
        .map_err(|e| format!("cargo cmd regex: {e}"))?;
    let go_cmd_re =
        Regex::new(r"\bgo\s+(?:vet|build|test|run)\b").map_err(|e| format!("go cmd regex: {e}"))?;
    for (idx, line) in makefile.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#') || t.starts_with("CKX_VERIFY =") || t.starts_with("echo ") {
            continue;
        }
        if cargo_cmd_re.is_match(t)
            && !t.contains("--locked")
            && !t.contains("$(WIN_CARGO_FLAGS)")
            && !t.contains("$(CKX_VERIFY)")
        {
            return Err(format!(
                "Makefile:{} invokes cargo without --locked",
                idx + 1
            ));
        }
        if go_cmd_re.is_match(t) && !t.contains("GOPROXY=off") && !t.contains("$(GO_PROXY_ENV)") {
            return Err(format!(
                "Makefile:{} invokes go without GOPROXY=off or $(GO_PROXY_ENV)",
                idx + 1
            ));
        }
    }

    let runbook = fs::read_to_string(root.join("docs/security/AIRGAP-TRANSFER-RUNBOOK.md"))
        .map_err(|e| format!("read docs/security/AIRGAP-TRANSFER-RUNBOOK.md: {e}"))?;
    for marker in REQUIRED_RUNBOOK_MARKERS {
        if !runbook.contains(marker) {
            return Err(format!(
                "docs/security/AIRGAP-TRANSFER-RUNBOOK.md missing required marker '{marker}'"
            ));
        }
    }

    let wf_gate = fs::read_to_string(root.join(".github/workflows/ssdlc-slsa-release-gate.yml"))
        .map_err(|e| format!("read .github/workflows/ssdlc-slsa-release-gate.yml: {e}"))?;
    for req in [
        "public-offline-standalone-gate",
        "enclave-supplemental-assurance",
    ] {
        if !wf_gate.contains(req) {
            return Err(format!(
                ".github/workflows/ssdlc-slsa-release-gate.yml missing required public-CI marker '{req}'"
            ));
        }
    }

    Ok(assets_checked)
}

fn emit_bundle(
    root: &Path,
    out_dir: &Path,
    workflows: usize,
    leak_scanned: usize,
    airgap_checked: usize,
    slsa_source_enforced: &str,
) -> Result<(), String> {
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).map_err(|e| format!("clean '{}': {e}", out_dir.display()))?;
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir '{}': {e}", out_dir.display()))?;

    let open_poam_items = load_open_poam_items(root)?;
    let report = json!({
        "schema": "ckodex.publish-readiness.v1",
        "oscal_version": "1.2.3",
        "cyclonedx_version": "1.7",
        "slsa_source_target_level": "SLSA_SOURCE_LEVEL_3",
        "slsa_source_enforced_level": slsa_source_enforced,
        "attestation_tier": "LOCAL_DEV_ATTESTATION",
        "ephemeral_local_key": true,
        "slsa_vsa_version": "1.0",
        "workflows_checked": workflows,
        "files_leak_scanned": leak_scanned,
        "airgap_assets_checked": airgap_checked,
        "airgap_ready": true,
        "workstation_leaks": 0,
        "governance_files": ["LICENSE", "NOTICE", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "CODEOWNERS"],
        "open_poam_items": open_poam_items,
        "status": "READY_FOR_PUBLISH_REVIEW",
    });
    let report_bytes =
        serde_json::to_vec_pretty(&report).map_err(|e| format!("serialize publish report: {e}"))?;
    let report_sha256 = sha256_hex(&report_bytes);
    let report_sha384 = sha384_hex(&report_bytes);
    fs::write(out_dir.join("publish-readiness-report.json"), &report_bytes)
        .map_err(|e| format!("write publish-readiness-report.json: {e}"))?;

    let signer =
        MlDsa87Signer::generate_random().map_err(|e| format!("ML-DSA-87 keygen failed: {e}"))?;
    let pk_raw =
        hex::decode(signer.verifying_key_hex()).map_err(|e| format!("decode signer vk: {e}"))?;
    let signer_id = "spiffe://ckodex.internal/ci/signer/ephemeral-local-audit";
    let root_doc = json!({
        "offlineOnly": true,
        "tufRequired": false,
        "tlogs": [{ "baseUrl": "https://rekor.internal.corp", "hashAlgorithm": "SHA2_384" }],
        "trustedSigners": [{
            "id": signer_id,
            "algorithm": "ML-DSA-87",
            "verifyingKeySha384": sha384_hex(&pk_raw)
        }]
    });
    let root_bytes =
        serde_json::to_vec_pretty(&root_doc).map_err(|e| format!("serialize trusted-root: {e}"))?;
    fs::write(out_dir.join("trusted-root.json"), &root_bytes)
        .map_err(|e| format!("write trusted-root.json: {e}"))?;

    let resource_uri =
        format!("registry.internal.corp/publish/dagger-stack@sha256:{report_sha256}");
    let vsa_stmt = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{
            "name": "ckodex-dagger-platform",
            "digest": { "sha256": report_sha256, "sha384": report_sha384 }
        }],
        "predicateType": SLSA_VSA_V1_PREDICATE,
        "predicate": {
            "verifier": { "id": signer_id },
            "timeVerified": format_rfc3339_utc(now_unix_s()),
            "resourceUri": resource_uri,
            "policy": { "uri": "https://ckodex.internal/policies/publish-readiness/v1" },
            "verificationResult": "PASSED",
            "verifiedLevels": [
                "LOCAL_POLICY_CONFIG_VERIFIED",
                "CKODEX_CNSA2_STRICT",
                "CKODEX_OSCAL_1_2_3",
                "CKODEX_CYCLONEDX_1_7"
            ]
        }
    });
    let vsa_bytes =
        serde_json::to_vec_pretty(&vsa_stmt).map_err(|e| format!("serialize vsa: {e}"))?;
    let vsa_env = signer
        .sign_dsse_envelope(DSSE_PAYLOAD_TYPE_IN_TOTO, &vsa_bytes)
        .map_err(|e| format!("sign vsa: {e}"))?;
    verify_dsse_slsa_vsa_v1(
        &vsa_env,
        signer_id,
        &["LOCAL_POLICY_CONFIG_VERIFIED", "CKODEX_CNSA2_STRICT"],
        &root_bytes,
    )
    .map_err(|e| format!("self-verify publish VSA failed: {e}"))?;
    let mut vsa_dsse_bytes =
        serde_json::to_vec(&vsa_env).map_err(|e| format!("serialize vsa dsse: {e}"))?;
    vsa_dsse_bytes.push(b'\n');
    fs::write(out_dir.join("vsa.intoto.jsonl"), &vsa_dsse_bytes)
        .map_err(|e| format!("write vsa.intoto.jsonl: {e}"))?;

    let oci_dir = out_dir.join("oci-layout");
    let layout =
        OciLayoutStore::init(&oci_dir).map_err(|e| format!("init publish OCI layout: {e}"))?;
    let subj = layout
        .pack_artifact(
            "application/vnd.ckodex.publish.readiness.v1+json",
            None,
            &[OciLayerInput {
                media_type: "application/vnd.ckodex.publish.readiness.v1+json".to_string(),
                data: report_bytes.clone(),
                annotations: BTreeMap::from([(
                    "org.opencontainers.image.title".to_string(),
                    "publish-readiness-report.json".to_string(),
                )]),
            }],
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack publish report: {e}"))?;
    layout
        .pack_artifact(
            DSSE_PAYLOAD_TYPE_IN_TOTO,
            Some(OciDescriptor {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
                digest: subj.manifest_digest,
                size: subj.manifest_size,
                annotations: None,
                artifact_type: None,
            }),
            &[
                OciLayerInput {
                    media_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
                    data: vsa_dsse_bytes.clone(),
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "vsa.intoto.jsonl".to_string(),
                    )]),
                },
                OciLayerInput {
                    media_type: "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
                        .to_string(),
                    data: root_bytes.clone(),
                    annotations: BTreeMap::from([(
                        "org.opencontainers.image.title".to_string(),
                        "trusted-root.json".to_string(),
                    )]),
                },
            ],
            BTreeMap::new(),
        )
        .map_err(|e| format!("pack publish VSA referrer: {e}"))?;
    let audit = layout
        .verify_all()
        .map_err(|e| format!("verify publish OCI layout: {e}"))?;
    if audit.manifests_verified != 2 {
        return Err(format!(
            "expected 2 verified OCI manifests in publish-readiness layout, got {}",
            audit.manifests_verified
        ));
    }
    let oci_l = fs::read(oci_dir.join("oci-layout")).map_err(|e| e.to_string())?;
    let oci_i = fs::read(oci_dir.join("index.json")).map_err(|e| e.to_string())?;
    let sums = format!(
        "{}  publish-readiness-report.json\n{}  vsa.intoto.jsonl\n{}  trusted-root.json\n{}  oci-layout/oci-layout\n{}  oci-layout/index.json\n",
        sha384_hex(&report_bytes),
        sha384_hex(&vsa_dsse_bytes),
        sha384_hex(&root_bytes),
        sha384_hex(&oci_l),
        sha384_hex(&oci_i),
    );
    fs::write(out_dir.join("SHA384SUMS"), sums).map_err(|e| format!("write SHA384SUMS: {e}"))?;
    Ok(())
}

fn format_rfc3339_utc(unix_s: u64) -> String {
    let days = (unix_s / 86_400) as i64;
    let rem = unix_s % 86_400;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    // Howard Hinnant's civil_from_days algorithm (pure integer, zero dependencies).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Runs the pre-publish readiness and full SSDLC/SLSA governance audit.
pub fn run(root: &Path, out_dir: Option<&Path>) -> Result<(), String> {
    check_governance_files(root)?;
    let promoted = load_promoted_digests(root)?;
    let workflows = check_workflows(root, &promoted)?;
    let leak_scanned = check_no_workstation_leaks(root)?;
    let enforced = check_slsa_source_policy(root)?;
    check_matrix_and_cargo_config(root)?;
    let airgap_checked = check_airgap_readiness(root)?;
    if let Some(dir) = out_dir {
        emit_bundle(
            root,
            dir,
            workflows,
            leak_scanned,
            airgap_checked,
            &enforced,
        )?;
    }
    println!(
        "PUBLISH READINESS AUDIT PASSED: workflows={workflows}, files_leak_scanned={leak_scanned}, airgap_assets_checked={airgap_checked}, slsa_source_enforced={enforced}, slsa_source_target=SLSA_SOURCE_LEVEL_3, attestation_tier=LOCAL_DEV_ATTESTATION, vsa=1.0, workstation_leaks=0"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    #[test]
    fn publish_audit_passes_and_emits_verified_vsa_bundle() {
        let root = default_repo_root();
        let out_dir =
            std::env::temp_dir().join(format!("ckx-publish-audit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out_dir);
        run(&root, Some(&out_dir)).unwrap();
        let vsa_raw = fs::read_to_string(out_dir.join("vsa.intoto.jsonl")).unwrap();
        let vsa_env: libdagger_adapters::DsseEnvelope =
            serde_json::from_str(vsa_raw.trim()).unwrap();
        let root_bytes = fs::read(out_dir.join("trusted-root.json")).unwrap();
        verify_dsse_slsa_vsa_v1(
            &vsa_env,
            "spiffe://ckodex.internal/ci/signer/ephemeral-local-audit",
            &["LOCAL_POLICY_CONFIG_VERIFIED", "CKODEX_CNSA2_STRICT"],
            &root_bytes,
        )
        .unwrap();
        let store = OciLayoutStore::open(&out_dir.join("oci-layout")).unwrap();
        assert_eq!(store.verify_all().unwrap().manifests_verified, 2);
        let report: Value = serde_json::from_slice(
            &fs::read(out_dir.join("publish-readiness-report.json")).unwrap(),
        )
        .unwrap();
        let poams: Vec<&str> = report["open_poam_items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            poams.contains(&"POAM-2026-04"),
            "missing POAM-2026-04 in {poams:?}"
        );

        // Tampered VSA signature fails closed
        let mut bad_env = vsa_env;
        let orig_sig = bad_env.signatures[0].sig.clone();
        let flip = if orig_sig.starts_with('A') { 'B' } else { 'A' };
        bad_env.signatures[0].sig = format!("{flip}{}", &orig_sig[1..]);
        assert!(
            verify_dsse_slsa_vsa_v1(
                &bad_env,
                "spiffe://ckodex.internal/ci/signer/ephemeral-local-audit",
                &["LOCAL_POLICY_CONFIG_VERIFIED"],
                &root_bytes,
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn publish_audit_rejects_unpinned_action_leak_and_missing_license() {
        let base = std::env::temp_dir().join(format!("ckx-publish-neg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".github/workflows")).unwrap();
        fs::write(
            base.join(".github/workflows/ci.yml"),
            "permissions: {}\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        .unwrap();
        assert!(check_workflows(&base, &BTreeSet::new()).is_err());

        let leak_file = base.join("sample.md");
        fs::write(
            &leak_file,
            format!("path={}", ["/Us", "ers/alice/x"].concat()),
        )
        .unwrap();
        assert!(check_no_workstation_leaks(&base).is_err());

        assert!(check_governance_files(&base).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn workflow_accepts_parameterized_registry_with_promoted_digest_only() {
        let base = std::env::temp_dir().join(format!("ckx-wf-param-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".github/workflows")).unwrap();
        let promoted_digest =
            "sha256:bceeea5048be0c419b382795118d8f82efcaf2bb96d8e5e7d96297b5a06fa5e9";
        let wf = format!(
            "permissions: {{}}\njobs:\n  t:\n    container:\n      image: ${{{{ vars.CKX_TOOLCHAIN_REGISTRY || 'registry.internal.corp' }}}}/toolchains/verify-formal@{promoted_digest}\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          persist-credentials: false\n"
        );
        fs::write(base.join(".github/workflows/ci.yml"), &wf).unwrap();
        let mut promoted = BTreeSet::new();
        promoted.insert(promoted_digest.to_string());
        assert_eq!(check_workflows(&base, &promoted).unwrap(), 1);
        assert!(check_workflows(&base, &BTreeSet::new()).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn airgap_readiness_rejects_cdn_url_unlocked_nuget_and_online_trusted_root() {
        let base = std::env::temp_dir().join(format!("ckx-airgap-neg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("docs")).unwrap();
        fs::create_dir_all(base.join("sdks/wasm-browser/web")).unwrap();
        fs::create_dir_all(base.join("sdks/csharp")).unwrap();
        fs::create_dir_all(base.join("specs/conformance/airgap-fixtures")).unwrap();
        fs::create_dir_all(base.join("docs/security")).unwrap();
        fs::create_dir_all(base.join(".github/workflows")).unwrap();
        fs::write(
            base.join(".github/workflows/ssdlc-slsa-release-gate.yml"),
            "public-offline-standalone-gate:\n  if: vars.CKX_ENCLAVE_RUNNER == 'true'\n",
        )
        .unwrap();

        fs::write(
            base.join("sdks/csharp/NuGet.Config"),
            "<configuration><packageSources><clear /></packageSources></configuration>\n",
        )
        .unwrap();
        fs::write(
            base.join("specs/conformance/airgap-fixtures/trusted-root.json"),
            r#"{"offlineOnly":true,"tufRequired":false}"#,
        )
        .unwrap();
        fs::write(
            base.join("Makefile"),
            "export CARGO_NET_OFFLINE := true\nexport CARGO_NET_GIT_FETCH_WITH_CLI := false\nexport DO_NOT_TRACK := 1\nexport DOTNET_CLI_TELEMETRY_OPTOUT := 1\nexport SBOM_TOOLS_OFFLINE := 1\nairgap-bundle:\n\t@true\n",
        )
        .unwrap();
        fs::write(
            base.join("docs/security/AIRGAP-TRANSFER-RUNBOOK.md"),
            REQUIRED_RUNBOOK_MARKERS.join("\n"),
        )
        .unwrap();

        // Remote script URL rejected
        fs::write(
            base.join("docs/page.html"),
            r#"<script src="https://cdn.example.com/app.js"></script>"#,
        )
        .unwrap();
        assert!(check_airgap_readiness(&base).is_err());

        // Fix HTML, break NuGet.Config
        fs::write(base.join("docs/page.html"), "<html></html>").unwrap();
        fs::write(
            base.join("sdks/csharp/NuGet.Config"),
            "<configuration><packageSources></packageSources></configuration>\n",
        )
        .unwrap();
        assert!(check_airgap_readiness(&base).is_err());

        // Fix NuGet.Config, break trusted-root.json
        fs::write(
            base.join("sdks/csharp/NuGet.Config"),
            "<configuration><packageSources><clear /></packageSources></configuration>\n",
        )
        .unwrap();
        fs::write(
            base.join("specs/conformance/airgap-fixtures/trusted-root.json"),
            r#"{"offlineOnly":false,"tufRequired":false}"#,
        )
        .unwrap();
        assert!(check_airgap_readiness(&base).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn workflow_audit_rejects_run_expr_prt_eol_sha_and_missing_step_persist_false() {
        let base = std::env::temp_dir().join(format!("ckx-wf-audit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let wf_dir = base.join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let promoted = BTreeSet::new();

        // 1. Expression interpolation inside run: block
        fs::write(
            wf_dir.join("test.yml"),
            "name: T\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          echo \"${{ inputs.tag }}\"\n",
        )
        .unwrap();
        assert!(check_workflows(&base, &promoted).is_err());

        // 2. pull_request_target trigger forbidden
        fs::write(
            wf_dir.join("test.yml"),
            "name: T\non:\n  pull_request_target:\npermissions: {}\njobs:\n  j:\n    steps:\n      - run: echo ok\n",
        )
        .unwrap();
        assert!(check_workflows(&base, &promoted).is_err());

        // 3. EOL Node 20 action SHA rejected
        fs::write(
            wf_dir.join("test.yml"),
            "name: T\npermissions: {}\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955\n        with:\n          persist-credentials: false\n",
        )
        .unwrap();
        assert!(check_workflows(&base, &promoted).is_err());

        // 4. Second actions/checkout step missing persist-credentials: false rejected
        fs::write(
            wf_dir.join("test.yml"),
            "name: T\npermissions: {}\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          persist-credentials: false\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
        )
        .unwrap();
        assert!(check_workflows(&base, &promoted).is_err());

        // 5. Compliant workflow passes
        fs::write(
            wf_dir.join("test.yml"),
            "name: T\npermissions: {}\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          persist-credentials: false\n      - run: echo ok\n",
        )
        .unwrap();
        assert_eq!(check_workflows(&base, &promoted).unwrap(), 1);

        let _ = fs::remove_dir_all(&base);
    }
}
