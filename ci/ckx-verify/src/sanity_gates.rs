#![forbid(unsafe_code)]
//! Promoted executable anti-trap sanity gates (`SC-01..SC-13`).
//! Blocks recurrence of historical PR traps and audit findings in preflight & CI.

use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

use crate::{RUST_WORKSPACES, SKIP_DIRS, read_release_version, rel_posix, walk_files};

fn check_sc01_rust_allow_bypass(root: &Path) -> Result<(), String> {
    let re = Regex::new(r"#!?\s*\[\s*allow\(").map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    walk_files(root, SKIP_DIRS, &mut files)?;
    for p in files {
        if p.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let rel = rel_posix(root, &p);
        if rel.split('/').any(|s| s == "tests") || rel == "ci/ckx-verify/src/sanity_gates.rs" {
            continue;
        }
        let text = fs::read_to_string(&p).map_err(|e| format!("SC-01: read '{rel}': {e}"))?;
        for (idx, line) in text.lines().enumerate() {
            if !line.trim_start().starts_with("//") && re.is_match(line) {
                return Err(format!("SC-01: lint allow bypass in {rel}:{}", idx + 1));
            }
        }
    }
    Ok(())
}

fn check_sc02_rust_only_active_ci_and_packaging_guards(root: &Path) -> Result<(), String> {
    if root.join("ci/modules").exists() {
        return Err(
            "SC-02: legacy ci/modules directory must not exist (ADR-0013 Rust-only active CI)"
                .to_string(),
        );
    }
    let dt_path = root.join("ci/dagger.toml");
    let dt =
        fs::read_to_string(&dt_path).map_err(|e| format!("SC-02: read ci/dagger.toml: {e}"))?;
    if dt.contains("[sdks.go]") {
        return Err("SC-02: ci/dagger.toml must not reintroduce [sdks.go]".to_string());
    }
    if !dt.contains("[pipelines.ssdlc-pipeline]") {
        return Err("SC-02: ci/dagger.toml must declare [pipelines.ssdlc-pipeline]".to_string());
    }
    if !root.join("sdks/go-purego/go.mod").is_file() {
        return Err(
            "SC-02: sdks/go-purego/go.mod must remain intact for polyglot SDK compatibility"
                .to_string(),
        );
    }
    let ec_path = root.join("sdks/csharp/.editorconfig");
    let ec = fs::read_to_string(&ec_path)
        .map_err(|e| format!("SC-02: read sdks/csharp/.editorconfig: {e}"))?;
    if !ec.contains("[**/Generated/Schema.cs]") {
        return Err(
            "SC-02: sdks/csharp/.editorconfig must use [**/Generated/Schema.cs] for symlinked temp paths"
                .to_string(),
        );
    }
    Ok(())
}

fn check_sc04_no_sibling_deps(root: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    walk_files(root, SKIP_DIRS, &mut files)?;
    for p in files {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "toml" | "zon" | "csproj" | "swift" | "mod") {
            continue;
        }
        let rel = rel_posix(root, &p);
        let txt = fs::read_to_string(&p).map_err(|e| format!("SC-04: read '{rel}': {e}"))?;
        for (idx, line) in txt.lines().enumerate() {
            if line.contains("../ckodex-dagger-sdk-zig")
                || (rel.starts_with("runtime/rust/") && line.contains("../ckodex-libcontainer"))
            {
                return Err(format!(
                    "SC-04: out-of-repo sibling dep in {rel}:{}: {}",
                    idx + 1,
                    line.trim()
                ));
            }
        }
    }
    Ok(())
}

fn check_sc05_sdk_assurance_per_sdk(root: &Path) -> Result<(), String> {
    let p = root.join("ci/ckx-verify/src/sdk_assurance.rs");
    let txt = fs::read_to_string(&p).map_err(|e| e.to_string())?;
    let needle = ["all_sdks", "_text"].concat();
    if txt.contains(&needle) {
        return Err("SC-05: sdk_assurance.rs must not concatenate all SDKs globally".to_string());
    }
    Ok(())
}

fn check_sc06_version_parity(root: &Path) -> Result<(), String> {
    let rv = read_release_version(root).map_err(|e| format!("SC-06: {e}"))?;
    let cargo_ver_re = Regex::new(r#"^\s*version\s*=\s*"([^"]+)""#).map_err(|e| e.to_string())?;
    let zon_ver_re = Regex::new(r#"^\s*\.version\s*=\s*"([^"]+)""#).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    walk_files(root, SKIP_DIRS, &mut files)?;
    for p in files {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !matches!(name, "Cargo.toml" | "build.zig.zon") {
            continue;
        }
        let rel = rel_posix(root, &p);
        let txt = fs::read_to_string(&p).map_err(|e| format!("SC-06: read '{rel}': {e}"))?;
        if name == "Cargo.toml" {
            let mut section = String::new();
            for (idx, line) in txt.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some(sec) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    section = sec.trim().to_string();
                    continue;
                }
                if matches!(section.as_str(), "package" | "workspace.package")
                    && let Some(cap) = cargo_ver_re.captures(line)
                {
                    let found = cap.get(1).map_or("", |m| m.as_str());
                    if found != rv {
                        return Err(format!(
                            "SC-06: {rel}:{} [{section}] version '{found}' != RELEASE_VERSION '{rv}'",
                            idx + 1
                        ));
                    }
                }
            }
        } else {
            for (idx, line) in txt.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                if let Some(cap) = zon_ver_re.captures(line) {
                    let found = cap.get(1).map_or("", |m| m.as_str());
                    if found != rv {
                        return Err(format!(
                            "SC-06: {rel}:{} version '{found}' != RELEASE_VERSION '{rv}'",
                            idx + 1
                        ));
                    }
                    break;
                }
            }
        }
    }
    Ok(())
}

fn check_sc08_offline_vendor_guard(root: &Path) -> Result<(), String> {
    let mk = fs::read_to_string(root.join("Makefile"))
        .map_err(|e| format!("SC-08: read Makefile: {e}"))?;
    if mk.contains("export CARGO_NET_OFFLINE := true") && !mk.contains("AIRGAP_OFFLINE ?=") {
        return Err(
            "SC-08: Makefile forces CARGO_NET_OFFLINE := true unconditionally without AIRGAP_OFFLINE guard"
                .to_string(),
        );
    }
    Ok(())
}

fn extract_yaml_run_commands(yaml: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    let mut in_run_indent: Option<usize> = None;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if let Some(run_indent) = in_run_indent {
            if indent > run_indent {
                cmds.push(trimmed.to_string());
                continue;
            }
            in_run_indent = None;
        }
        let check = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if let Some(rhs) = check.strip_prefix("run:") {
            let rhs_t = rhs.trim();
            if rhs_t.starts_with('|') || rhs_t.starts_with('>') {
                in_run_indent = Some(indent);
            } else if !rhs_t.is_empty() {
                cmds.push(rhs_t.to_string());
            }
        }
    }
    cmds
}

fn check_sc10_ci_runs_real_tests(root: &Path) -> Result<(), String> {
    let wf = root.join(".github/workflows/ssdlc-slsa-release-gate.yml");
    let txt = fs::read_to_string(&wf).map_err(|e| format!("SC-10: read workflow: {e}"))?;
    let run_cmds = extract_yaml_run_commands(&txt);
    let has_dotnet = run_cmds.iter().any(|c| c.contains("dotnet run"));
    let has_wasm = run_cmds
        .iter()
        .any(|c| c.contains("node sdks/wasm-browser") && c.contains("test_wasm_browser.mjs"));
    let has_go_test = run_cmds.iter().any(|c| c.contains("go test"));
    let has_fips = run_cmds.iter().any(|c| c.contains("--features fips"));
    let has_fresh_sdk = run_cmds.iter().any(|c| c.contains("sdk-package"));
    let has_blood_test = run_cmds
        .iter()
        .any(|c| c.contains("make test-blood-sdk") || c.contains("blood test"));
    let has_blood_sha256 = run_cmds
        .iter()
        .any(|c| c.contains("BLOOD_ARCHIVE") && c.contains("sha256sum -c"));
    if !has_dotnet {
        return Err("SC-10: workflow steps must execute C# tests via dotnet run".to_string());
    }
    if !has_wasm {
        return Err("SC-10: workflow steps must execute WASM browser runtime tests".to_string());
    }
    if !has_go_test {
        return Err("SC-10: workflow steps must execute sdks/go-purego go test".to_string());
    }
    if !has_fips {
        return Err("SC-10: workflow steps must execute Linux --features fips tests".to_string());
    }
    if !has_fresh_sdk {
        return Err("SC-10: workflow steps must package and verify SDK tarballs".to_string());
    }
    if !has_blood_test {
        return Err(
            "SC-10: workflow steps must execute Blood SDK tests via make test-blood-sdk"
                .to_string(),
        );
    }
    if !has_blood_sha256 {
        return Err(
            "SC-10: workflow steps must verify the Blood archive via sha256sum -c".to_string(),
        );
    }
    Ok(())
}

fn check_sc11_honest_slsa_policy(root: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(root.join("compliance/slsa-source-policy.json"))
        .map_err(|e| format!("SC-11: read slsa-source-policy.json: {e}"))?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let enforced = val["current_enforced_level"].as_str().unwrap_or("");
    let req_two_party = val["require_two_party_review"].as_bool() == Some(true);
    let gh_enforced = val["two_party_review_enforced_on_github"].as_bool() == Some(true);
    if req_two_party && !gh_enforced {
        return Err(
            "SC-11: slsa-source-policy.json claims require_two_party_review=true without GitHub enforcement"
                .to_string(),
        );
    }
    if enforced == "SLSA_SOURCE_LEVEL_3" && (!req_two_party || !gh_enforced) {
        return Err(
            "SC-11: slsa-source-policy.json claims SLSA_SOURCE_LEVEL_3 without enforced two-party review"
                .to_string(),
        );
    }
    Ok(())
}

fn check_sc12_positive_controls(root: &Path) -> Result<(), String> {
    // Verify zero chrono across all 12 workspace Cargo.lock files
    for ws in RUST_WORKSPACES {
        let rel = format!("{ws}/Cargo.lock");
        let lock =
            fs::read_to_string(root.join(&rel)).map_err(|e| format!("SC-12: read '{rel}': {e}"))?;
        if lock.contains("name = \"chrono\"") {
            return Err(format!("SC-12: chrono reintroduced in {rel}"));
        }
    }
    // Verify zero broken local links in root markdown files
    let link_re = Regex::new(r"\[[^\]]*\]\(([^)]+)\)").map_err(|e| e.to_string())?;
    for md_rel in ["README.md", "SECURITY.md", "CONTRIBUTING.md"] {
        let p = root.join(md_rel);
        if !p.is_file() {
            continue;
        }
        let txt = fs::read_to_string(&p).map_err(|e| format!("SC-12: read '{md_rel}': {e}"))?;
        for cap in link_re.captures_iter(&txt) {
            let href = cap.get(1).map_or("", |m| m.as_str()).trim();
            if href.starts_with("http://")
                || href.starts_with("https://")
                || href.starts_with("mailto:")
                || href.starts_with('#')
            {
                continue;
            }
            let target = href.split('#').next().unwrap_or("");
            if !target.is_empty() && !p.parent().unwrap_or(root).join(target).exists() {
                return Err(format!("SC-12: broken local link '{href}' in {md_rel}"));
            }
        }
    }
    Ok(())
}

fn check_sc13_required_checks_and_no_spdx(root: &Path) -> Result<(), String> {
    // 1. Every required_status_checks entry in slsa-source-policy.json must exist verbatim as a
    //    workflow job `name:` inside `.github/workflows/*.yml`.
    let policy_raw = fs::read_to_string(root.join("compliance/slsa-source-policy.json"))
        .map_err(|e| format!("SC-13: read slsa-source-policy.json: {e}"))?;
    let policy: Value =
        serde_json::from_str(&policy_raw).map_err(|e| format!("SC-13: parse policy: {e}"))?;
    let required = policy["required_status_checks"]
        .as_array()
        .ok_or_else(|| "SC-13: required_status_checks must be an array".to_string())?;
    let mut workflow_text = String::new();
    let wf_dir = root.join(".github/workflows");
    if wf_dir.is_dir() {
        for entry in fs::read_dir(&wf_dir).map_err(|e| format!("SC-13: read workflows: {e}"))? {
            let entry = entry.map_err(|e| format!("SC-13: read workflow entry: {e}"))?;
            let path = entry.path();
            if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("yml" | "yaml")
            ) {
                workflow_text.push_str(
                    &fs::read_to_string(&path)
                        .map_err(|e| format!("SC-13: read '{}': {e}", path.display()))?,
                );
                workflow_text.push('\n');
            }
        }
    }
    for item in required {
        let name = item.as_str().unwrap_or("").trim();
        let needle = format!("name: {name}");
        if name.is_empty() || !workflow_text.contains(&needle) {
            return Err(format!(
                "SC-13: required_status_checks entry '{name}' not found verbatim as 'name:' in .github/workflows/*.yml"
            ));
        }
    }

    // 2. Verify supply_chain.rego requires cyclonedx-1.7 and bans spdx-2.3 in required_sbom_formats.
    let sc_rego_path = root.join("specs/policy/supply_chain.rego");
    if sc_rego_path.is_file() {
        let sc_rego = fs::read_to_string(&sc_rego_path)
            .map_err(|e| format!("SC-13: read supply_chain.rego: {e}"))?;
        if let Some(req_line) = sc_rego
            .lines()
            .find(|l| l.trim_start().starts_with("required_sbom_formats"))
        {
            if req_line.contains("spdx-2.3") {
                return Err(format!(
                    "SC-13: specs/policy/supply_chain.rego must not require retired spdx-2.3: {req_line}"
                ));
            }
            if !req_line.contains("cyclonedx-1.7") {
                return Err(format!(
                    "SC-13: specs/policy/supply_chain.rego must require cyclonedx-1.7: {req_line}"
                ));
            }
        }
    }

    // 3. Reject banned SPDX SBOM artifacts under `compliance/` and banned SPDX emission tokens
    //    across all production Rust code (`ci`, `services`, `client-core`, `sdks`).
    let comp_dir = root.join("compliance");
    if comp_dir.is_dir() {
        let mut files = Vec::new();
        walk_files(&comp_dir, SKIP_DIRS, &mut files)?;
        for p in files {
            let rel = rel_posix(root, &p);
            if rel.ends_with(".spdx") || rel.ends_with(".spdx.json") {
                return Err(format!(
                    "SC-13: banned SPDX SBOM artifact committed under compliance/: {rel}"
                ));
            }
        }
    }
    const BANNED_SPDX: &[&str] = &[
        "SPDX-2.3",
        "spdxVersion",
        "sbom.spdx.json",
        "application/spdx+json",
    ];
    for dir_rel in ["ci", "services", "client-core", "sdks"] {
        let dir = root.join(dir_rel);
        if !dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        walk_files(&dir, SKIP_DIRS, &mut files)?;
        for p in files {
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let rel = rel_posix(root, &p);
            if rel.split('/').any(|s| s == "tests") || rel == "ci/ckx-verify/src/sanity_gates.rs" {
                continue;
            }
            let raw = fs::read_to_string(&p).map_err(|e| format!("SC-13: read '{rel}': {e}"))?;
            let prod = crate::strip_rust_cfg_test_blocks(&raw);
            for pat in BANNED_SPDX {
                if prod.contains(pat) {
                    return Err(format!(
                        "SC-13: banned SPDX SBOM token '{pat}' in production code {rel}"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Runs all promoted anti-trap sanity gates (`SC-01..SC-13`).
pub fn run(root: &Path) -> Result<(), String> {
    check_sc01_rust_allow_bypass(root)?;
    check_sc02_rust_only_active_ci_and_packaging_guards(root)?;
    check_sc04_no_sibling_deps(root)?;
    check_sc05_sdk_assurance_per_sdk(root)?;
    check_sc06_version_parity(root)?;
    check_sc08_offline_vendor_guard(root)?;
    check_sc10_ci_runs_real_tests(root)?;
    check_sc11_honest_slsa_policy(root)?;
    check_sc12_positive_controls(root)?;
    check_sc13_required_checks_and_no_spdx(root)?;
    println!(
        "SANITY GATES PASSED: SC-01, SC-02, SC-04, SC-05, SC-06, SC-08, SC-10, SC-11, SC-12, SC-13 (SC-03 via audit-cnsa2, SC-07 via zero-debt, SC-09 via sdk-package --verify)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ckx-sc13-{tag}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sc13_passes_when_checks_match_and_no_spdx_present() {
        let dir = make_temp_dir("ok");
        fs::create_dir_all(dir.join("compliance")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::create_dir_all(dir.join("ci/sample/src")).unwrap();
        fs::write(
            dir.join("compliance/slsa-source-policy.json"),
            r#"{"required_status_checks":["Gate One","Gate Two"]}"#,
        )
        .unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  a:\n    name: Gate One\n  b:\n    name: Gate Two\n",
        )
        .unwrap();
        fs::write(
            dir.join("ci/sample/src/lib.rs"),
            "pub fn ok() -> &'static str { \"CycloneDX-1.7\" }\n",
        )
        .unwrap();
        assert!(check_sc13_required_checks_and_no_spdx(&dir).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sc13_rejects_drifted_required_check_name() {
        let dir = make_temp_dir("drift");
        fs::create_dir_all(dir.join("compliance")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(
            dir.join("compliance/slsa-source-policy.json"),
            r#"{"required_status_checks":["Missing Gate Name"]}"#,
        )
        .unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  a:\n    name: Renamed Gate Name\n",
        )
        .unwrap();
        let err = check_sc13_required_checks_and_no_spdx(&dir).unwrap_err();
        assert!(err.contains("Missing Gate Name"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sc13_rejects_spdx_emission_in_production_rust() {
        let dir = make_temp_dir("spdx");
        fs::create_dir_all(dir.join("compliance")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::create_dir_all(dir.join("services/demo/src")).unwrap();
        fs::write(
            dir.join("compliance/slsa-source-policy.json"),
            r#"{"required_status_checks":["Gate One"]}"#,
        )
        .unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  a:\n    name: Gate One\n",
        )
        .unwrap();
        fs::write(
            dir.join("services/demo/src/lib.rs"),
            "pub const FMT: &str = \"SPDX-2.3\";\n",
        )
        .unwrap();
        let err = check_sc13_required_checks_and_no_spdx(&dir).unwrap_err();
        assert!(err.contains("SPDX-2.3"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sc13_rejects_spdx_artifact_under_compliance() {
        let dir = make_temp_dir("spdx-file");
        fs::create_dir_all(dir.join("compliance/sbom")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(
            dir.join("compliance/slsa-source-policy.json"),
            r#"{"required_status_checks":["Gate One"]}"#,
        )
        .unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  a:\n    name: Gate One\n",
        )
        .unwrap();
        fs::write(dir.join("compliance/sbom/legacy.spdx.json"), "{}\n").unwrap();
        let err = check_sc13_required_checks_and_no_spdx(&dir).unwrap_err();
        assert!(err.contains("legacy.spdx.json"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sc13_rejects_retired_spdx_in_supply_chain_rego() {
        let dir = make_temp_dir("spdx-rego");
        fs::create_dir_all(dir.join("compliance")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::create_dir_all(dir.join("specs/policy")).unwrap();
        fs::write(
            dir.join("compliance/slsa-source-policy.json"),
            r#"{"required_status_checks":["Gate One"]}"#,
        )
        .unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  a:\n    name: Gate One\n",
        )
        .unwrap();
        fs::write(
            dir.join("specs/policy/supply_chain.rego"),
            "required_sbom_formats := {\"spdx-2.3\", \"cyclonedx-1.7\"}\n",
        )
        .unwrap();
        let err = check_sc13_required_checks_and_no_spdx(&dir).unwrap_err();
        assert!(err.contains("spdx-2.3"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
