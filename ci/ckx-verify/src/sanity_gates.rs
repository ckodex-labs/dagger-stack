#![forbid(unsafe_code)]
//! Promoted executable anti-trap sanity gates (`SC-01..SC-12`).
//! Blocks recurrence of historical PR traps and audit findings in preflight & CI.

use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

use crate::{rel_posix, walk_files};

const SKIP_DIRS: &[&str] = &[
    ".git",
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
    ".cache",
    "artifacts",
    "node_modules",
    "__pycache__",
    "engineering-audit",
];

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
        let text = fs::read_to_string(&p).unwrap_or_default();
        for (idx, line) in text.lines().enumerate() {
            if !line.trim_start().starts_with("//") && re.is_match(line) {
                return Err(format!("SC-01: lint allow bypass in {rel}:{}", idx + 1));
            }
        }
    }
    Ok(())
}

fn check_sc02_dagger_gen_go_dropped_inputs(root: &Path) -> Result<(), String> {
    for mod_name in crate::CI_MODULES {
        let p = root
            .join("ci/modules")
            .join(mod_name)
            .join("internal/dagger/dagger.gen.go");
        if !p.is_file() {
            return Err(format!("SC-02: missing {}", rel_posix(root, &p)));
        }
        let txt = fs::read_to_string(&p).map_err(|e| e.to_string())?;
        for (idx, line) in txt.lines().enumerate() {
            if line.trim() == "_ = src" {
                return Err(format!(
                    "SC-02: {} silently drops `src` at line {}",
                    rel_posix(root, &p),
                    idx + 1
                ));
            }
            if line.contains("withMountedCache(") && line.contains("cache:%s") {
                return Err(format!(
                    "SC-02: {} passes raw cache key string at line {}",
                    rel_posix(root, &p),
                    idx + 1
                ));
            }
        }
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
        let txt = fs::read_to_string(&p).unwrap_or_default();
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
    let rv = fs::read_to_string(root.join("RELEASE_VERSION"))
        .map_err(|e| format!("SC-06: read RELEASE_VERSION: {e}"))?
        .trim()
        .to_string();
    let re = Regex::new(r#"^\s*\.?version\s*=\s*"([^"]+)""#).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    walk_files(root, SKIP_DIRS, &mut files)?;
    for p in files {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !matches!(name, "Cargo.toml" | "build.zig.zon") {
            continue;
        }
        let rel = rel_posix(root, &p);
        let txt = fs::read_to_string(&p).unwrap_or_default();
        for (idx, line) in txt.lines().enumerate() {
            if let Some(cap) = re.captures(line) {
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
    Ok(())
}

fn check_sc08_offline_vendor_guard(root: &Path) -> Result<(), String> {
    let mk = fs::read_to_string(root.join("Makefile")).unwrap_or_default();
    if mk.contains("export CARGO_NET_OFFLINE := true") && !mk.contains("AIRGAP_OFFLINE ?=") {
        return Err(
            "SC-08: Makefile forces CARGO_NET_OFFLINE := true unconditionally without AIRGAP_OFFLINE guard"
                .to_string(),
        );
    }
    Ok(())
}

fn check_sc10_ci_runs_real_tests(root: &Path) -> Result<(), String> {
    let wf = root.join(".github/workflows/ssdlc-slsa-release-gate.yml");
    let txt = fs::read_to_string(&wf).map_err(|e| format!("SC-10: read workflow: {e}"))?;
    if !txt.contains("dotnet run") {
        return Err("SC-10: workflow must execute C# tests via dotnet run".to_string());
    }
    if !txt.contains("test_wasm_browser.mjs") || !txt.contains("node sdks/wasm-browser") {
        return Err("SC-10: workflow must execute WASM browser runtime tests".to_string());
    }
    if !txt.contains("go test") {
        return Err("SC-10: workflow must execute Go CI module tests".to_string());
    }
    Ok(())
}

fn check_sc11_honest_slsa_policy(root: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(root.join("compliance/slsa-source-policy.json"))
        .map_err(|e| format!("SC-11: read slsa-source-policy.json: {e}"))?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if val["require_two_party_review"].as_bool() == Some(true)
        && val["bootstrap_single_maintainer_note"].as_str().is_some()
        && val["two_party_review_enforced_on_github"].as_bool() != Some(true)
    {
        return Err(
            "SC-11: slsa-source-policy.json claims require_two_party_review=true alongside single-maintainer bypass"
                .to_string(),
        );
    }
    Ok(())
}

fn check_sc12_positive_controls(root: &Path) -> Result<(), String> {
    // Verify zero chrono in ckx-verify/Cargo.lock
    let lock = fs::read_to_string(root.join("ci/ckx-verify/Cargo.lock")).unwrap_or_default();
    if lock.contains("name = \"chrono\"") {
        return Err("SC-12: chrono reintroduced in ci/ckx-verify/Cargo.lock".to_string());
    }
    // Verify zero broken local links in root markdown files
    let link_re = Regex::new(r"\[[^\]]*\]\(([^)]+)\)").map_err(|e| e.to_string())?;
    for md_rel in ["README.md", "SECURITY.md", "CONTRIBUTING.md"] {
        let p = root.join(md_rel);
        if !p.is_file() {
            continue;
        }
        let txt = fs::read_to_string(&p).unwrap_or_default();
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

/// Runs all promoted anti-trap sanity gates (SC-01..SC-12).
pub fn run(root: &Path) -> Result<(), String> {
    check_sc01_rust_allow_bypass(root)?;
    check_sc02_dagger_gen_go_dropped_inputs(root)?;
    check_sc04_no_sibling_deps(root)?;
    check_sc05_sdk_assurance_per_sdk(root)?;
    check_sc06_version_parity(root)?;
    check_sc08_offline_vendor_guard(root)?;
    check_sc10_ci_runs_real_tests(root)?;
    check_sc11_honest_slsa_policy(root)?;
    check_sc12_positive_controls(root)?;
    println!(
        "SANITY GATES PASSED: SC-01, SC-02, SC-04, SC-05, SC-06, SC-08, SC-10, SC-11, SC-12 (SC-03 via audit-cnsa2, SC-07 via zero-debt, SC-09 via sdk-package --verify)"
    );
    Ok(())
}
