#![forbid(unsafe_code)]
//! Zone Z4: Zero-Python, cross-platform Rust governance, formal verification,
//! supply-chain audit, DMZ staging, OCI 1.1 catalog, and manifest validator CLI.

pub mod cnsa2_audit;
pub mod dmz_stage;
pub mod evidence_bundle;
pub mod fips_audit;
pub mod formal;
pub mod json_check;
pub mod manifests;
pub mod module_catalog;
pub mod module_package;
pub mod oscal;
pub mod publish_audit;
pub mod sanity_gates;
pub mod sbom_audit;
pub mod schema;
pub mod sdk_assurance;
pub mod slsa;
pub mod zero_debt;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, SHA384, digest};

pub const RUST_WORKSPACES: &[&str] = &[
    "runtime/rust",
    "client-core/rust",
    "client-core/codegen/dagger-cabi-gen",
    "sdks/rust/dagger-client",
    "services/ckodex-gate",
    "services/dagger-lb-rs",
    "services/ckx-cas-proxy",
    "services/ckx-agent-sandbox",
    "services/ckx-dagger",
    "ci/ssdlc-pipeline",
    "ci/ckx-verify",
    "sdks/wasm-browser/kernel",
];

pub const ZIG_PACKAGES: &[&str] = &[
    "client-core/zig/libdagger-zig",
    "sdks/zig",
    "services/dagger-lb-zig",
];

pub const CI_MODULES: &[&str] = &[
    "rust-ci",
    "zig-ci",
    "build-fips",
    "verify-parity",
    "release-bundle",
    "parity-watch",
];

pub fn cargo_offline_enabled() -> bool {
    matches!(std::env::var("AIRGAP_OFFLINE").as_deref(), Ok("1" | "true"))
        || matches!(
            std::env::var("CARGO_NET_OFFLINE").as_deref(),
            Ok("1" | "true")
        )
}

fn find_repo_root_from(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| {
            dir.join("specs/formal/manifest.sha384.json").is_file()
                && dir.join("Makefile").is_file()
        })
        .map(Path::to_path_buf)
}

/// Discovers the repository root at runtime without embedding compile-time host paths.
#[must_use]
pub fn default_repo_root() -> PathBuf {
    if let Some(val) = std::env::var_os("CKX_REPO_ROOT")
        && !val.is_empty()
    {
        return PathBuf::from(val);
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Some(root) = find_repo_root_from(&cwd)
    {
        return root;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
        && let Some(root) = find_repo_root_from(parent)
    {
        return root;
    }
    PathBuf::from(".")
}

pub const DEFAULT_SOURCE_DATE_EPOCH: u64 = 1_735_689_600;

/// Resolves a deterministic build timestamp from `SOURCE_DATE_EPOCH`, the repository's
/// HEAD commit timestamp, or [`DEFAULT_SOURCE_DATE_EPOCH`] as the last-resort fallback.
#[must_use]
pub fn resolve_source_date_epoch(root: &Path) -> u64 {
    if let Ok(v) = std::env::var("SOURCE_DATE_EPOCH")
        && let Ok(parsed) = v.trim().parse::<u64>()
    {
        return parsed;
    }
    if let Ok(out) = Command::new("git")
        .args(["log", "-1", "--format=%ct"])
        .current_dir(root)
        .output()
        && out.status.success()
        && let Ok(parsed) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
    {
        return parsed;
    }
    DEFAULT_SOURCE_DATE_EPOCH
}

#[must_use]
pub fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

#[must_use]
pub fn sha384_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA384, bytes).as_ref())
}

pub fn sha384_file(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    Ok(sha384_hex(&data))
}

#[must_use]
pub fn rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Cross-platform recursive file collector skipping specified directory names.
pub fn walk_files(dir: &Path, skip_dirs: &[&str], out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read_dir '{}': {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if skip_dirs.contains(&name) {
                continue;
            }
            walk_files(&path, skip_dirs, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_cmd(
    program: &str,
    args: &[&str],
    cwd: &Path,
    envs: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
) -> Result<CmdOutput, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn '{program}': {e}"))?;
    if let Some(input) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(input)
            .map_err(|e| format!("write stdin '{program}': {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait '{program}': {e}"))?;
    Ok(CmdOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

pub fn run_cmd_checked(
    program: &str,
    args: &[&str],
    cwd: &Path,
    envs: &[(&str, &str)],
) -> Result<String, String> {
    let res = run_cmd(program, args, cwd, envs, None)?;
    if res.code != 0 {
        return Err(format!(
            "command failed ({}): {program} {}\nstdout:\n{}\nstderr:\n{}",
            res.code,
            args.join(" "),
            res.stdout,
            res.stderr
        ));
    }
    Ok(res.stdout)
}

#[must_use]
pub fn strip_rust_cfg_test_blocks(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].trim_start().starts_with("#[cfg(test)]") {
            let mut depth = 0i32;
            let mut saw_brace = false;
            while i < lines.len() {
                let line = lines[i];
                for ch in line.chars() {
                    if ch == '{' {
                        depth += 1;
                        saw_brace = true;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                i += 1;
                if saw_brace && depth <= 0 {
                    break;
                }
                if !saw_brace && line.trim_end().ends_with(';') {
                    break;
                }
            }
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

#[must_use]
pub fn strip_zig_test_blocks(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let stripped = lines[i].trim_start();
        let is_test = stripped.starts_with("test \"")
            || stripped.starts_with("test {")
            || stripped.starts_with("test{");
        if is_test {
            let mut depth = 0i32;
            let mut saw_brace = false;
            while i < lines.len() {
                for ch in lines[i].chars() {
                    if ch == '{' {
                        depth += 1;
                        saw_brace = true;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                i += 1;
                if saw_brace && depth <= 0 {
                    break;
                }
            }
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("create_dir_all '{}': {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read_dir '{}': {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else if p.is_file() {
            fs::copy(&p, &target)
                .map_err(|e| format!("copy '{}' -> '{}': {e}", p.display(), target.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod lib_tests {
    use super::*;

    #[test]
    fn default_repo_root_discovers_repo_without_compile_time_path() {
        let root = default_repo_root();
        assert!(root.join("specs/formal/manifest.sha384.json").is_file());
        assert!(root.join("Makefile").is_file());
    }
}
