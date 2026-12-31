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

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, SHA384, digest};

pub use libdagger_domain::{format_rfc3339_utc, is_synthetic_digest, is_valid_sha256_digest};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Canonical directory names excluded from repository-wide source/asset walks.
pub const SKIP_DIRS: &[&str] = &[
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
    "__pycache__",
    "node_modules",
    "engineering-audit",
    ".claude",
    ".100x",
];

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

/// Generates a process- and thread-unique temporary directory path without creating it.
#[must_use]
pub fn unique_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()))
}

/// Reads and trims `RELEASE_VERSION`, failing closed if missing or empty.
pub fn read_release_version(root: &Path) -> Result<String, String> {
    let path = root.join("RELEASE_VERSION");
    let raw = fs::read_to_string(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("RELEASE_VERSION is empty".to_string());
    }
    Ok(trimmed.to_string())
}

/// Resolves the 40-hex Git HEAD commit and clean-tree flag, rejecting all-zero commits.
pub fn git_commit_and_clean(root: &Path) -> Result<(String, bool), String> {
    let commit = run_cmd_checked("git", &["rev-parse", "HEAD"], root, &[])?
        .trim()
        .to_string();
    if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid git HEAD commit '{commit}'"));
    }
    if commit.bytes().all(|b| b == b'0') {
        return Err("git HEAD commit must not be all-zero".to_string());
    }
    let status = run_cmd_checked("git", &["status", "--short"], root, &[])?;
    Ok((commit, status.trim().is_empty()))
}

/// Parses a `SHA384SUMS` manifest, rejecting malformed lines, invalid digests,
/// path-traversal/absolute paths, and duplicate entries.
pub fn parse_sha384sums(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((digest, rel)) = trimmed.split_once("  ") else {
            return Err(format!("malformed SHA384SUMS line: '{trimmed}'"));
        };
        if digest.len() != 96 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid SHA-384 digest in SHA384SUMS: '{digest}'"));
        }
        if rel.is_empty() {
            return Err("empty path in SHA384SUMS".to_string());
        }
        let p = Path::new(rel);
        if p.is_absolute()
            || p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(format!("unsafe path in SHA384SUMS: '{rel}'"));
        }
        if map
            .insert(rel.to_string(), digest.to_ascii_lowercase())
            .is_some()
        {
            return Err(format!("duplicate SHA384SUMS entry for '{rel}'"));
        }
    }
    Ok(map)
}

/// Cross-platform recursive file collector skipping specified directory names.
pub fn walk_files(dir: &Path, skip_dirs: &[&str], out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir '{}': {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("read_dir entry '{}': {e}", dir.display()))?;
        entries.push(entry.path());
    }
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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn push_newlines(bytes: &[u8], out: &mut Vec<u8>) {
    for &b in bytes {
        if b == b'\n' {
            out.push(b'\n');
        }
    }
}

fn skip_quoted_bytes(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn utf8_char_width(b: u8) -> Option<usize> {
    if b < 0x80 {
        Some(1)
    } else if b & 0xE0 == 0xC0 {
        Some(2)
    } else if b & 0xF0 == 0xE0 {
        Some(3)
    } else if b & 0xF8 == 0xF0 {
        Some(4)
    } else {
        None
    }
}

/// If `bytes[i..]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`),
/// returns the index immediately past its closing delimiter.
fn skip_rust_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let prev = if i > 0 { bytes[i - 1] } else { 0 };
    if is_ident_byte(prev) {
        return None;
    }
    let mut j = i;
    if bytes.get(j) == Some(&b'b') || bytes.get(j) == Some(&b'c') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(j + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    Some(bytes.len())
}

/// Skips a Rust literal or comment starting at `bytes[i]`, returning the byte offset after it.
fn skip_rust_comment_or_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let b = bytes[i];
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut j = i + 2;
        while j < bytes.len() && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        let mut j = i + 2;
        let mut depth = 1usize;
        while j < bytes.len() && depth > 0 {
            if bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'*') {
                depth += 1;
                j += 2;
            } else if bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/') {
                depth -= 1;
                j += 2;
            } else {
                j += 1;
            }
        }
        return Some(j);
    }
    if let Some(end) = skip_rust_raw_string(bytes, i) {
        return Some(end);
    }
    if b == b'"' {
        return Some(skip_quoted_bytes(bytes, i, b'"'));
    }
    if b == b'b'
        && bytes.get(i + 1) == Some(&b'"')
        && !is_ident_byte(if i > 0 { bytes[i - 1] } else { 0 })
    {
        return Some(skip_quoted_bytes(bytes, i + 1, b'"'));
    }
    if b == b'\'' {
        let next = bytes.get(i + 1).copied()?;
        if next == b'\\' {
            return Some(skip_quoted_bytes(bytes, i, b'\''));
        }
        if let Some(w) = utf8_char_width(next)
            && bytes.get(i + 1 + w) == Some(&b'\'')
        {
            return Some(i + 2 + w);
        }
    }
    None
}

fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn match_cfg_test_attr(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'#') {
        return None;
    }
    let mut j = skip_ascii_ws(bytes, i + 1);
    if bytes.get(j) != Some(&b'[') {
        return None;
    }
    j = skip_ascii_ws(bytes, j + 1);
    if !bytes.get(j..j + 3).is_some_and(|s| s == b"cfg") {
        return None;
    }
    j = skip_ascii_ws(bytes, j + 3);
    if bytes.get(j) != Some(&b'(') {
        return None;
    }
    j = skip_ascii_ws(bytes, j + 1);
    if !bytes.get(j..j + 4).is_some_and(|s| s == b"test") {
        return None;
    }
    j = skip_ascii_ws(bytes, j + 4);
    if bytes.get(j) != Some(&b')') {
        return None;
    }
    j = skip_ascii_ws(bytes, j + 1);
    if bytes.get(j) != Some(&b']') {
        return None;
    }
    Some(j + 1)
}

/// Strips `#[cfg(test)]` items while respecting Rust comments, strings, raw strings,
/// byte strings, char literals, and lifetimes, and preserving exact line numbers.
#[must_use]
pub fn strip_rust_cfg_test_blocks(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(end) = skip_rust_comment_or_literal(bytes, i) {
            out.extend_from_slice(&bytes[i..end]);
            i = end;
            continue;
        }
        if let Some(attr_end) = match_cfg_test_attr(bytes, i) {
            push_newlines(&bytes[i..attr_end], &mut out);
            i = attr_end;
            let mut brace_depth = 0usize;
            let mut bracket_depth = 0usize;
            let mut saw_brace = false;
            while i < bytes.len() {
                if let Some(end) = skip_rust_comment_or_literal(bytes, i) {
                    push_newlines(&bytes[i..end], &mut out);
                    i = end;
                    continue;
                }
                let b = bytes[i];
                if b == b'\n' {
                    out.push(b'\n');
                    i += 1;
                    continue;
                }
                if !saw_brace {
                    if b == b'[' {
                        bracket_depth += 1;
                    } else if b == b']' && bracket_depth > 0 {
                        bracket_depth -= 1;
                    } else if bracket_depth == 0 && b == b'{' {
                        brace_depth = 1;
                        saw_brace = true;
                    } else if bracket_depth == 0 && b == b';' {
                        i += 1;
                        break;
                    }
                    i += 1;
                    continue;
                }
                if b == b'{' {
                    brace_depth += 1;
                } else if b == b'}' {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn skip_zig_comment_or_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let b = bytes[i];
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut j = i + 2;
        while j < bytes.len() && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if b == b'\\' && bytes.get(i + 1) == Some(&b'\\') {
        let mut j = i + 2;
        while j < bytes.len() && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if b == b'"' {
        return Some(skip_quoted_bytes(bytes, i, b'"'));
    }
    if b == b'\'' {
        return Some(skip_quoted_bytes(bytes, i, b'\''));
    }
    None
}

fn skip_zig_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

fn match_zig_test_decl(bytes: &[u8], i: usize) -> Option<usize> {
    if !bytes.get(i..i + 4).is_some_and(|s| s == b"test") {
        return None;
    }
    if bytes.get(i + 4).is_some_and(|&b| is_ident_byte(b)) {
        return None;
    }
    let mut j = skip_zig_ws_and_comments(bytes, i + 4);
    match bytes.get(j).copied()? {
        b'{' => Some(j),
        b'"' => {
            j = skip_quoted_bytes(bytes, j, b'"');
            j = skip_zig_ws_and_comments(bytes, j);
            if bytes.get(j) == Some(&b'{') {
                Some(j)
            } else {
                None
            }
        }
        b if b.is_ascii_alphabetic() || b == b'_' => {
            while j < bytes.len() && is_ident_byte(bytes[j]) {
                j += 1;
            }
            j = skip_zig_ws_and_comments(bytes, j);
            if bytes.get(j) == Some(&b'{') {
                Some(j)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Strips Zig `test` blocks while respecting comments, strings, multiline strings (`\\`),
/// and char literals, and preserving exact line numbers.
#[must_use]
pub fn strip_zig_test_blocks(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut prev_sig = 0u8;
    while i < bytes.len() {
        if let Some(end) = skip_zig_comment_or_literal(bytes, i) {
            out.extend_from_slice(&bytes[i..end]);
            i = end;
            continue;
        }
        if matches!(prev_sig, 0 | b';' | b'{' | b'}')
            && let Some(brace_idx) = match_zig_test_decl(bytes, i)
        {
            push_newlines(&bytes[i..brace_idx], &mut out);
            let mut j = brace_idx + 1;
            let mut depth = 1usize;
            while j < bytes.len() && depth > 0 {
                if let Some(end) = skip_zig_comment_or_literal(bytes, j) {
                    push_newlines(&bytes[j..end], &mut out);
                    j = end;
                    continue;
                }
                match bytes[j] {
                    b'\n' => out.push(b'\n'),
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            i = j;
            prev_sig = b'}';
            continue;
        }
        let b = bytes[i];
        out.push(b);
        if !b.is_ascii_whitespace() {
            prev_sig = b;
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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

    #[test]
    fn strip_rust_cfg_test_blocks_handles_strings_comments_and_preserves_lines() {
        let src = concat!(
            "// #[cfg(test)] in comment must not strip next fn\n",
            "pub fn before() {}\n",
            "#[ cfg( test ) ]\n",
            "#[doc = \"a;b\"]\n",
            "mod tests {\n",
            "    fn fake<'a>() -> &'a str {\n",
            "        // }\n",
            "        /* /* } */ */\n",
            "        let _c = '}';\n",
            "        let _s = \"}}\";\n",
            "        r#\"}\"#;\n",
            "        let _bad = x.unwrap();\n",
            "        \"ok\"\n",
            "    }\n",
            "}\n",
            "pub fn after() { let _ = \"#[cfg(test)]\"; }\n",
            "#[cfg(test)] mod decl_only;\n",
            "pub fn line_18() {}\n",
        );
        let stripped = strip_rust_cfg_test_blocks(src);
        let orig_lines: Vec<&str> = src.lines().collect();
        let out_lines: Vec<&str> = stripped.lines().collect();
        assert_eq!(out_lines.len(), orig_lines.len());
        assert_eq!(out_lines[1], "pub fn before() {}");
        assert!(!stripped.contains("unwrap"));
        assert_eq!(
            out_lines[15],
            "pub fn after() { let _ = \"#[cfg(test)]\"; }"
        );
        assert_eq!(out_lines[17], "pub fn line_18() {}");
    }

    #[test]
    fn strip_rust_cfg_test_blocks_does_not_bypass_via_fake_close_brace() {
        let src = concat!(
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    const S: &str = \"}\";\n",
            "    const R: &str = r#\"}\"#;\n",
            "    // }\n",
            "}\n",
            "pub fn real_prod() { panic_marker(); }\n",
        );
        let stripped = strip_rust_cfg_test_blocks(src);
        assert!(!stripped.contains("const S"));
        assert!(!stripped.contains("const R"));
        let lines: Vec<&str> = stripped.lines().collect();
        assert_eq!(lines.len(), 7);
        assert_eq!(lines[6], "pub fn real_prod() { panic_marker(); }");
    }

    #[test]
    fn strip_zig_test_blocks_handles_strings_multiline_comments_and_lines() {
        let src = concat!(
            "pub fn top() void {}\n",
            "test \"tricky\" {\n",
            "    const s = \"}\";\n",
            "    const c = '}';\n",
            "    // }\n",
            "    const ml =\n",
            "        \\\\ }\n",
            "    ;\n",
            "    @panic(\"boom\");\n",
            "}\n",
            "pub fn bottom() void {}\n",
        );
        let stripped = strip_zig_test_blocks(src);
        let out_lines: Vec<&str> = stripped.lines().collect();
        assert_eq!(out_lines.len(), src.lines().count());
        assert_eq!(out_lines[0], "pub fn top() void {}");
        assert!(!stripped.contains("@panic"));
        assert_eq!(out_lines[10], "pub fn bottom() void {}");
    }

    #[test]
    fn strip_zig_test_blocks_ignores_non_test_identifiers_and_comments() {
        let src = concat!(
            "// test \"comment\" {\n",
            "pub const test_val: usize = 1;\n",
            "pub fn run_test() void {}\n",
        );
        let stripped = strip_zig_test_blocks(src);
        assert_eq!(stripped, src);
    }

    #[test]
    fn parse_sha384sums_rejects_duplicates_and_traversal() {
        let d1 = "a".repeat(96);
        let d2 = "b".repeat(96);
        let ok = parse_sha384sums(&format!("{d1}  alpha.bin\n{d2}  sub/beta.bin\n")).unwrap();
        assert_eq!(ok.len(), 2);
        assert!(parse_sha384sums(&format!("{d1}  alpha.bin\n{d2}  alpha.bin\n")).is_err());
        assert!(parse_sha384sums(&format!("{d1}  ../escape.bin\n")).is_err());
        assert!(parse_sha384sums(&format!("{d1}  /abs.bin\n")).is_err());
        assert!(parse_sha384sums("nothex  alpha.bin\n").is_err());
    }

    #[test]
    fn unique_temp_dir_never_repeats() {
        let a = unique_temp_dir("ckx-unit");
        let b = unique_temp_dir("ckx-unit");
        assert_ne!(a, b);
    }
}
