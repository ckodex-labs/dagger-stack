//! DMZ Air-Gap Staging Inventory, Image Digest Lockstep Verifier, and Atomic Promoter.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use regex::Regex;
use serde_json::{Value, json};

use crate::cnsa2_audit::{DENY_BANNED_CRATES, INACTIVE_OPTIONAL_LOCKFILE_CRATES};
use crate::{
    CI_MODULES, RUST_WORKSPACES, ZIG_PACKAGES, copy_dir_recursive,
    is_synthetic_digest as dom_synth, is_valid_sha256_digest, run_cmd_checked, sha384_file,
};

fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("target '{}' has no parent directory", target.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{fname}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp).map_err(|e| format!("create '{}': {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("write '{}': {e}", tmp.display()))?;
        f.flush()
            .map_err(|e| format!("flush '{}': {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync '{}': {e}", tmp.display()))?;
        drop(f);
        fs::rename(&tmp, target)
            .map_err(|e| format!("rename '{}' -> '{}': {e}", tmp.display(), target.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn validate_tar_gz_file(path: &Path) -> Result<(), String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat '{}': {e}", path.display()))?;
    if meta.len() < 18 {
        return Err(format!(
            "tarball '{}' is empty or truncated ({} bytes)",
            path.display(),
            meta.len()
        ));
    }
    let mut f = File::open(path).map_err(|e| format!("open '{}': {e}", path.display()))?;
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic)
        .map_err(|e| format!("read magic '{}': {e}", path.display()))?;
    if magic != [0x1f, 0x8b] {
        return Err(format!(
            "tarball '{}' does not have valid gzip magic header",
            path.display()
        ));
    }
    let path_str = path.to_string_lossy().into_owned();
    let work_dir = path.parent().unwrap_or_else(|| Path::new("."));
    run_cmd_checked("gzip", &["-t", &path_str], work_dir, &[])?;
    Ok(())
}

#[must_use]
pub fn is_valid_digest(digest: &str) -> bool {
    is_valid_sha256_digest(digest)
}

#[must_use]
pub fn is_synthetic_digest(digest: &str) -> bool {
    dom_synth(digest)
}

fn parse_cargo_lock_packages(lock_path: &Path) -> Result<Vec<(String, String, String)>, String> {
    let text = fs::read_to_string(lock_path)
        .map_err(|e| format!("read '{}': {e}", lock_path.display()))?;
    let name_re = Regex::new(r#"(?m)^name = "([^"]+)""#).map_err(|e| e.to_string())?;
    let ver_re = Regex::new(r#"(?m)^version = "([^"]+)""#).map_err(|e| e.to_string())?;
    let sum_re = Regex::new(r#"(?m)^checksum = "([^"]+)""#).map_err(|e| e.to_string())?;

    let mut out = Vec::new();
    for block in text.split("[[package]]").skip(1) {
        let Some(name) = name_re
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
        else {
            continue;
        };
        let Some(ver) = ver_re
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
        else {
            continue;
        };
        let sum = sum_re
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| "workspace-local".to_string());
        out.push((name, ver, sum));
    }
    Ok(out)
}

pub fn build_rust_manifest(root: &Path) -> Result<Value, String> {
    let mut seen: BTreeMap<(String, String, String), Value> = BTreeMap::new();
    let mut hard_banned = BTreeSet::new();
    let mut inactive_optional = BTreeSet::new();
    for ws in RUST_WORKSPACES {
        let lock = root.join(ws).join("Cargo.lock");
        if !lock.exists() {
            continue;
        }
        for (name, ver, sum) in parse_cargo_lock_packages(&lock)? {
            if DENY_BANNED_CRATES.contains(&name.as_str()) {
                if INACTIVE_OPTIONAL_LOCKFILE_CRATES.contains(&name.as_str()) {
                    inactive_optional.insert(name.clone());
                } else {
                    hard_banned.insert(format!("{ws}:{name}@{ver}"));
                }
            }
            let entry = json!({"name": name, "version": ver, "checksum": sum});
            seen.insert((name, ver, sum), entry);
        }
    }
    if !hard_banned.is_empty() {
        return Err(format!(
            "banned crate(s) present in Rust lockfiles: {hard_banned:?}"
        ));
    }
    let crates: Vec<Value> = seen.into_values().collect();
    let inactive_vec: Vec<String> = inactive_optional.into_iter().collect();
    Ok(json!({
        "schema": "ckodex.dmz.vendor-rust-manifest.v1",
        "workspaces": RUST_WORKSPACES,
        "total_crate_versions": crates.len(),
        "banned_cnsa2_crates_found": 0,
        "inactive_optional_banned_crates": inactive_vec,
        "crates": crates,
    }))
}

pub fn build_go_manifest(root: &Path) -> Result<Value, String> {
    let go_sum = root.join("sdks/go-purego/go.sum");
    let mut entries = Vec::new();
    if go_sum.exists() {
        entries = fs::read_to_string(&go_sum)
            .map_err(|e| format!("read go.sum: {e}"))?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        entries.sort();
    }
    let mut zero_ext = true;
    for m in CI_MODULES {
        let gomod = root.join("ci/modules").join(m).join("go.mod");
        if !gomod.exists() {
            zero_ext = false;
            continue;
        }
        let txt = fs::read_to_string(&gomod).map_err(|e| format!("read go.mod: {e}"))?;
        if txt.contains("require ") {
            zero_ext = false;
        }
    }
    Ok(json!({
        "schema": "ckodex.dmz.vendor-go-manifest.v1",
        "go_version": "1.27.5",
        "gofips140": "v1.26.0",
        "ci_modules": CI_MODULES,
        "ci_modules_zero_external_deps": zero_ext,
        "sdks_go_purego_checksums": entries,
    }))
}

pub fn build_zig_manifest(root: &Path) -> Result<Value, String> {
    let name_re = Regex::new(r"\.name\s*=\s*\.([a-zA-Z0-9_]+)").map_err(|e| e.to_string())?;
    let ver_re = Regex::new(r#"\.version\s*=\s*"([^"]+)""#).map_err(|e| e.to_string())?;
    let fp_re = Regex::new(r"\.fingerprint\s*=\s*(0x[0-9a-fA-F]+)").map_err(|e| e.to_string())?;
    let mut pkgs = Vec::new();
    for rel in ZIG_PACKAGES {
        let zon = root.join(rel).join("build.zig.zon");
        if !zon.exists() {
            continue;
        }
        let txt = fs::read_to_string(&zon).map_err(|e| format!("read build.zig.zon: {e}"))?;
        let name = name_re
            .captures(&txt)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .unwrap_or(rel);
        let ver = ver_re
            .captures(&txt)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .unwrap_or("0.0.0");
        let fp = fp_re
            .captures(&txt)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .unwrap_or("none");
        pkgs.push((
            rel.to_string(),
            json!({"path": rel, "name": name, "version": ver, "fingerprint": fp}),
        ));
    }
    pkgs.sort_by(|a, b| a.0.cmp(&b.0));
    let out: Vec<Value> = pkgs.into_iter().map(|(_, v)| v).collect();
    Ok(json!({
        "schema": "ckodex.dmz.vendor-zig-manifest.v1",
        "zig_version": "0.17.1",
        "packages": out,
    }))
}

pub fn generate_manifests(root: &Path) -> Result<(), String> {
    let targets = [
        (
            "third_party/vendor-rust/VENDOR_MANIFEST.json",
            build_rust_manifest(root)?,
        ),
        (
            "third_party/vendor-go/VENDOR_MANIFEST.json",
            build_go_manifest(root)?,
        ),
        (
            "third_party/vendor-zig/VENDOR_MANIFEST.json",
            build_zig_manifest(root)?,
        ),
    ];
    for (rel, payload) in targets {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
        }
        let s = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())? + "\n";
        atomic_write_bytes(&p, s.as_bytes())?;
    }
    println!(
        "Generated 3 DMZ vendor manifests under {}",
        root.join("third_party").display()
    );
    Ok(())
}

pub(crate) fn image_ref_needle(rel: &str, repo: &str, tag: &str, digest: &str) -> String {
    if rel.ends_with("dagger.lock") {
        format!("[\"{repo}:{tag}\"],\"{digest}\"")
    } else if rel.starts_with(".github/workflows/") {
        let repo_path = repo.split_once('/').map_or(repo, |(_, p)| p);
        format!("/{repo_path}@{digest}")
    } else {
        format!("{repo}:{tag}@{digest}")
    }
}

pub fn check_lockstep(root: &Path, strict_enclave: bool) -> Result<(), String> {
    let lock_path = root.join("deploy/image-digests.lock.json");
    let lock: Value = serde_json::from_str(
        &fs::read_to_string(&lock_path)
            .map_err(|e| format!("read image-digests.lock.json: {e}"))?,
    )
    .map_err(|e| format!("parse image-digests.lock.json: {e}"))?;
    let images = lock
        .get("images")
        .and_then(Value::as_object)
        .ok_or_else(|| "deploy/image-digests.lock.json has zero images".to_string())?;
    if images.is_empty() {
        return Err("deploy/image-digests.lock.json has zero images".to_string());
    }

    let mut placeholders = Vec::new();
    for (name, entry) in images {
        let repo = entry["repository"].as_str().unwrap_or("");
        let tag = entry["tag"].as_str().unwrap_or("");
        let digest = entry["digest"].as_str().unwrap_or("");
        if !is_valid_digest(digest) {
            return Err(format!("invalid digest format for {name}: {digest}"));
        }
        if is_synthetic_digest(digest) {
            placeholders.push(name.clone());
        }
        if let Some(refs) = entry.get("references").and_then(Value::as_array) {
            for r in refs {
                let rel = r.as_str().unwrap_or("");
                let txt = fs::read_to_string(root.join(rel))
                    .map_err(|e| format!("read reference '{rel}' for {name}: {e}"))?;
                let needle = image_ref_needle(rel, repo, tag, digest);
                if !txt.contains(&needle) {
                    return Err(format!(
                        "image-digests.lock.json drift for {name} in {rel} (expected {needle})"
                    ));
                }
            }
        }
    }

    let vendor_checks = [
        (
            "vendor-rust",
            "third_party/vendor-rust/VENDOR_MANIFEST.json",
            build_rust_manifest(root)?,
        ),
        (
            "vendor-go",
            "third_party/vendor-go/VENDOR_MANIFEST.json",
            build_go_manifest(root)?,
        ),
        (
            "vendor-zig",
            "third_party/vendor-zig/VENDOR_MANIFEST.json",
            build_zig_manifest(root)?,
        ),
    ];
    for (label, rel, expected) in vendor_checks {
        let p = root.join(rel);
        let actual: Value = serde_json::from_str(
            &fs::read_to_string(&p)
                .map_err(|e| format!("missing {rel}; run --generate-manifests: {e}"))?,
        )
        .map_err(|e| format!("parse {rel}: {e}"))?;
        if actual != expected {
            return Err(format!(
                "{label} VENDOR_MANIFEST.json drifted from live lockfiles; re-run --generate-manifests"
            ));
        }
    }

    let aws_manifest: Value = serde_json::from_str(
        &fs::read_to_string(root.join("third_party/aws-lc-fips/MANIFEST.json"))
            .map_err(|e| format!("read aws-lc-fips MANIFEST.json: {e}"))?,
    )
    .map_err(|e| format!("parse aws-lc-fips MANIFEST.json: {e}"))?;
    let aws_pending =
        aws_manifest.get("staging_state").and_then(Value::as_str) != Some("VERIFIED_DMZ_TARBALL");
    let posture = if !placeholders.is_empty() || aws_pending {
        "DMZ_PLACEHOLDER"
    } else {
        "ENCLAVE_READY"
    };
    if strict_enclave && posture != "ENCLAVE_READY" {
        return Err(format!(
            "strict enclave release rejected: posture={posture}, placeholder_images={placeholders:?}, aws_lc_fips_pending={aws_pending}"
        ));
    }
    if RUST_WORKSPACES
        .iter()
        .all(|ws| root.join(ws).join("Cargo.toml").is_file())
    {
        crate::cnsa2_audit::audit_rust_graphs(root)?;
    }
    println!(
        "DMZ STAGING CHECK PASSED: staging_posture={posture}, images_verified={}, placeholder_images={}, aws_lc_fips_pending={aws_pending}",
        images.len(),
        placeholders.len()
    );
    Ok(())
}

pub fn promote_digests(root: &Path, digests_file: &Path) -> Result<(), String> {
    let incoming: Value = serde_json::from_str(
        &fs::read_to_string(digests_file).map_err(|e| format!("read digests file: {e}"))?,
    )
    .map_err(|e| format!("parse digests file: {e}"))?;
    let inc_map = incoming
        .as_object()
        .ok_or_else(|| "digests file must be a JSON object".to_string())?;
    let lock_path = root.join("deploy/image-digests.lock.json");
    let mut lock: Value = serde_json::from_str(
        &fs::read_to_string(&lock_path)
            .map_err(|e| format!("read image-digests.lock.json: {e}"))?,
    )
    .map_err(|e| format!("parse image-digests.lock.json: {e}"))?;
    let images = lock
        .get_mut("images")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "missing images object".to_string())?;

    for (name, val) in inc_map {
        if !images.contains_key(name) {
            return Err(format!("unknown image key '{name}'"));
        }
        let d = val
            .as_str()
            .ok_or_else(|| format!("digest for '{name}' must be string"))?;
        if !is_valid_digest(d) {
            return Err(format!("invalid digest '{d}' for {name}"));
        }
        if is_synthetic_digest(d) {
            return Err(format!(
                "refusing synthetic placeholder digest for {name}: {d}"
            ));
        }
    }

    for (name, val) in inc_map {
        let new_digest = val.as_str().unwrap_or("");
        let Some(entry) = images.get_mut(name).and_then(Value::as_object_mut) else {
            continue;
        };
        let old_digest = entry
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let repo = entry
            .get("repository")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let tag = entry
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(refs) = entry.get("references").and_then(Value::as_array) {
            for r in refs {
                let rel = r.as_str().unwrap_or("");
                let p = root.join(rel);
                let txt = fs::read_to_string(&p).map_err(|e| format!("read '{rel}': {e}"))?;
                let old_n = image_ref_needle(rel, &repo, &tag, &old_digest);
                let new_n = image_ref_needle(rel, &repo, &tag, new_digest);
                if !txt.contains(&old_n) {
                    return Err(format!("expected '{old_n}' in {rel}"));
                }
                let updated = txt.replace(&old_n, &new_n);
                atomic_write_bytes(&p, updated.as_bytes())
                    .map_err(|e| format!("write '{rel}': {e}"))?;
            }
        }
        entry.insert("digest".to_string(), Value::String(new_digest.to_string()));
        entry.insert(
            "promotion_status".to_string(),
            Value::String("PROMOTED".to_string()),
        );
    }

    if inc_map.len() == images.len() {
        lock.as_object_mut().map(|obj| {
            obj.insert(
                "provenance_scope".to_string(),
                Value::String("ENCLAVE_PROMOTED_VERIFIED".to_string()),
            )
        });
    }

    let out = serde_json::to_string_pretty(&lock).map_err(|e| e.to_string())? + "\n";
    atomic_write_bytes(&lock_path, out.as_bytes())
        .map_err(|e| format!("write image-digests.lock.json: {e}"))?;
    println!(
        "Promoted {} image digests across lockfile, CI, and deploy manifests",
        inc_map.len()
    );
    Ok(())
}

pub fn promote_aws_lc_fips(root: &Path, tarball_path: &Path) -> Result<(), String> {
    if !tarball_path.is_file() {
        return Err(format!(
            "missing AWS-LC FIPS tarball: {}",
            tarball_path.display()
        ));
    }
    validate_tar_gz_file(tarball_path)?;
    let digest = sha384_file(tarball_path)?;
    let manifest_path = root.join("third_party/aws-lc-fips/MANIFEST.json");
    let mut manifest: Value = serde_json::from_str(
        &fs::read_to_string(&manifest_path).map_err(|e| format!("read MANIFEST.json: {e}"))?,
    )
    .map_err(|e| format!("parse MANIFEST.json: {e}"))?;
    let fname = tarball_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("aws-lc-fips.tar.gz")
        .to_string();
    if let Some(obj) = manifest.as_object_mut() {
        obj.insert("tarball_name".to_string(), Value::String(fname));
        obj.insert("tarball_sha384".to_string(), Value::String(digest.clone()));
        obj.insert(
            "staging_state".to_string(),
            Value::String("VERIFIED_DMZ_TARBALL".to_string()),
        );
        obj.insert(
            "status".to_string(),
            Value::String("VERIFIED_SHA384".to_string()),
        );
    }
    let out = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    atomic_write_bytes(&manifest_path, out.as_bytes())
        .map_err(|e| format!("write MANIFEST.json: {e}"))?;
    println!("Promoted AWS-LC FIPS tarball SHA-384={digest}");
    Ok(())
}

#[must_use]
pub fn select_stage_workspaces(standalone_only: bool) -> Vec<&'static str> {
    if standalone_only {
        RUST_WORKSPACES
            .iter()
            .copied()
            .filter(|w| *w != "runtime/rust")
            .collect()
    } else {
        RUST_WORKSPACES.to_vec()
    }
}

#[must_use]
pub fn render_workspace_cargo_config(vendor_rel_dir: &str) -> String {
    format!(
        "[source.crates-io]\n\
replace-with = \"vendored-sources\"\n\
\n\
[source.vendored-sources]\n\
directory = \"{vendor_rel_dir}\"\n\
\n\
[net]\n\
offline = true\n\
git-fetch-with-cli = false\n\
\n\
[cache]\n\
auto-clean-frequency = \"never\"\n"
    )
}

pub fn stage_vendors(root: &Path, out_dir: &Path, standalone_only: bool) -> Result<(), String> {
    let abs_out = if out_dir.is_absolute() {
        out_dir.to_path_buf()
    } else {
        root.join(out_dir)
    };
    let out_dir = abs_out.as_path();
    if out_dir.exists() {
        fs::remove_dir_all(out_dir)
            .map_err(|e| format!("clean out '{}': {e}", out_dir.display()))?;
    }
    let rust_out = out_dir.join("vendor-rust");
    let manifests_out = out_dir.join("manifests");
    fs::create_dir_all(&rust_out).map_err(|e| format!("mkdir vendor-rust: {e}"))?;
    fs::create_dir_all(&manifests_out).map_err(|e| format!("mkdir manifests: {e}"))?;

    let is_offline = matches!(
        std::env::var("CARGO_NET_OFFLINE").as_deref(),
        Ok("true") | Ok("1")
    );
    let cargo_env: &[(&str, &str)] = if is_offline {
        &[
            ("CARGO_NET_OFFLINE", "true"),
            ("CARGO_NET_GIT_FETCH_WITH_CLI", "false"),
        ]
    } else {
        &[("CARGO_NET_GIT_FETCH_WITH_CLI", "false")]
    };
    let workspaces = select_stage_workspaces(standalone_only);
    let mut rust_entries = Vec::new();
    let mut checksum_targets: Vec<String> = Vec::new();

    for ws in &workspaces {
        let slug = ws.replace('/', "__");
        let target = rust_out.join(&slug);
        let target_str = target.to_string_lossy().into_owned();
        if is_offline {
            run_cmd_checked(
                "cargo",
                &["vendor", "--locked", "--offline", &target_str],
                &root.join(ws),
                cargo_env,
            )?;
        } else {
            run_cmd_checked(
                "cargo",
                &["vendor", "--locked", &target_str],
                &root.join(ws),
                cargo_env,
            )?;
        }
        if !target.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|e| format!("mkdir empty vendor '{}': {e}", target.display()))?;
        }
        let vendored_crate_dirs = fs::read_dir(&target)
            .map_err(|e| format!("read_dir '{}': {e}", target.display()))?
            .filter_map(Result::ok)
            .filter(|e| e.path().is_dir())
            .count();
        let cfg_name = format!("{slug}.cargo-config.toml");
        let cfg_path = rust_out.join(&cfg_name);
        fs::write(
            &cfg_path,
            render_workspace_cargo_config(&format!("vendor-rust/{slug}")),
        )
        .map_err(|e| format!("write '{}': {e}", cfg_path.display()))?;
        checksum_targets.push(format!("vendor-rust/{cfg_name}"));
        rust_entries.push(json!({
            "workspace": ws,
            "slug": slug,
            "config_file": format!("vendor-rust/{cfg_name}"),
            "vendored_crate_dirs": vendored_crate_dirs,
        }));
    }

    let go_src = root.join("sdks/go-purego");
    let mut go_purego_vendored = false;
    if go_src.join("go.mod").exists() {
        let go_dst = out_dir.join("vendor-go/go-purego");
        copy_dir_recursive(&go_src, &go_dst)?;
        run_cmd_checked(
            "go",
            &["mod", "vendor"],
            &go_dst,
            &[("GOPROXY", "off"), ("CGO_ENABLED", "0"), ("GOWORK", "off")],
        )?;
        let modules_txt = go_dst.join("vendor/modules.txt");
        if !modules_txt.is_file() {
            return Err("go mod vendor did not produce vendor/modules.txt".to_string());
        }
        go_purego_vendored = true;
    }

    let manifest_copies = [
        (
            "third_party/vendor-rust/VENDOR_MANIFEST.json",
            "vendor-rust-manifest.json",
        ),
        (
            "third_party/vendor-go/VENDOR_MANIFEST.json",
            "vendor-go-manifest.json",
        ),
        (
            "third_party/vendor-zig/VENDOR_MANIFEST.json",
            "vendor-zig-manifest.json",
        ),
        (
            "third_party/aws-lc-fips/MANIFEST.json",
            "aws-lc-fips-manifest.json",
        ),
        ("deploy/image-digests.lock.json", "image-digests.lock.json"),
        (
            "specs/conformance/airgap-fixtures/trusted-root.json",
            "trusted-root.json",
        ),
    ];
    let mut manifest_sha384: BTreeMap<String, String> = BTreeMap::new();
    for (src_rel, dst_name) in manifest_copies {
        let src = root.join(src_rel);
        if !src.is_file() {
            return Err(format!("missing required manifest '{src_rel}'"));
        }
        let dst = manifests_out.join(dst_name);
        fs::copy(&src, &dst).map_err(|e| format!("copy '{src_rel}' -> '{dst_name}': {e}"))?;
        let digest = sha384_file(&dst)?;
        manifest_sha384.insert(format!("manifests/{dst_name}"), digest);
        checksum_targets.push(format!("manifests/{dst_name}"));
    }

    let (mode, boundary) = if standalone_only {
        (
            "standalone-11ws",
            "standalone-in-repo (11/12 Rust workspaces excluding Linux-only runtime/rust)",
        )
    } else {
        (
            "full-12ws",
            "standalone-in-repo (12/12 Rust workspaces including runtime/rust)",
        )
    };
    let manifest_doc = json!({
        "schema": "ckodex.airgap.vendor-bundle.v1",
        "sibling_runtime_mode": mode,
        "sibling_runtime_boundary": boundary,
        "rust_workspaces": rust_entries,
        "go_purego_vendored": go_purego_vendored,
        "manifest_sha384": manifest_sha384,
    });
    let manifest_path = out_dir.join("AIRGAP_VENDOR_MANIFEST.json");
    let manifest_txt =
        serde_json::to_string_pretty(&manifest_doc).map_err(|e| e.to_string())? + "\n";
    fs::write(&manifest_path, manifest_txt)
        .map_err(|e| format!("write AIRGAP_VENDOR_MANIFEST.json: {e}"))?;
    checksum_targets.push("AIRGAP_VENDOR_MANIFEST.json".to_string());

    let mut vendor_files = Vec::new();
    crate::walk_files(&rust_out, &[], &mut vendor_files)?;
    let go_vendor_dir = out_dir.join("vendor-go/go-purego/vendor");
    if go_vendor_dir.is_dir() {
        crate::walk_files(&go_vendor_dir, &[], &mut vendor_files)?;
    }
    for f in vendor_files {
        checksum_targets.push(crate::rel_posix(out_dir, &f));
    }
    checksum_targets.sort();
    checksum_targets.dedup();

    let mut sums = String::new();
    for rel in &checksum_targets {
        let dig = sha384_file(&out_dir.join(rel))?;
        sums.push_str(&format!("{dig}  {rel}\n"));
    }
    fs::write(out_dir.join("SHA384SUMS"), sums).map_err(|e| format!("write SHA384SUMS: {e}"))?;

    println!(
        "Staged offline vendors ({mode}, rust_workspaces={}, go_purego_vendored={go_purego_vendored}) into {}",
        workspaces.len(),
        out_dir.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_stage_workspaces_handles_standalone_mode() {
        let full = select_stage_workspaces(false);
        assert_eq!(full.len(), 12);
        assert!(full.contains(&"runtime/rust"));

        let standalone = select_stage_workspaces(true);
        assert_eq!(standalone.len(), 11);
        assert!(!standalone.contains(&"runtime/rust"));
    }

    #[test]
    fn validate_tar_gz_rejects_empty_and_non_gzip_files() {
        let dir = crate::unique_temp_dir("ckx-dmz-targz");
        fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.tar.gz");
        fs::write(&empty, b"").unwrap();
        assert!(validate_tar_gz_file(&empty).is_err());

        let fake = dir.join("fake.tar.gz");
        fs::write(&fake, b"not-a-valid-gzip-archive-bytes").unwrap();
        assert!(validate_tar_gz_file(&fake).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_workspace_cargo_config_is_portable_and_offline() {
        let cfg = render_workspace_cargo_config("vendor-rust/client-core__rust");
        assert!(cfg.contains("replace-with = \"vendored-sources\""));
        assert!(cfg.contains("directory = \"vendor-rust/client-core__rust\""));
        assert!(cfg.contains("offline = true"));
        assert!(cfg.contains("git-fetch-with-cli = false"));
        assert!(cfg.contains("auto-clean-frequency = \"never\""));
        assert!(!cfg.contains("directory = \"/"));
    }

    #[test]
    fn digest_validators_distinguish_valid_and_synthetic() {
        let real = "sha256:bceeea5048be0c419b382795118d8f82efcaf2bb96d8e5e7d96297b5a06fa5e9";
        let synth = format!("sha256:{}", "a".repeat(64));
        assert!(is_valid_digest(real));
        assert!(!is_synthetic_digest(real));
        assert!(is_valid_digest(&synth));
        assert!(is_synthetic_digest(&synth));
        assert!(!is_valid_digest("sha256:not-hex"));
        assert!(!is_valid_digest("sha384:abcd"));
    }
}
