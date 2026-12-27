//! Permanent Zero-Technical-Debt & Zero-Internal-Python Policy Gate (Zone Z0).

use std::fs;
use std::path::Path;

use regex::Regex;

use crate::{rel_posix, strip_rust_cfg_test_blocks, walk_files};

const SKIP_DIRS: &[&str] = &[
    "target",
    "target-cabi",
    "target-cabi-fips",
    "target-wasm",
    ".win-target",
    ".build",
    "bin",
    "obj",
    ".zig-cache",
    "zig-out",
    "zig-out-fips",
    ".git",
    ".cache",
    "artifacts",
    "__pycache__",
    "node_modules",
    "engineering-audit",
];

const SCAN_EXTS: &[&str] = &[
    "rs", "zig", "go", "py", "mjs", "swift", "cs", "c", "h", "sh", "yaml", "yml", "toml",
];

const UNSAFE_FFI_ALLOWLIST: &[&str] = &[
    "client-core/rust/libdagger-ffi/src/lib.rs",
    "sdks/rust/dagger-client/src/lib.rs",
    "sdks/wasm-browser/kernel/src/lib.rs",
];

pub struct ZeroDebtReport {
    pub files_scanned: usize,
    pub prod_rust_unwrap_expect: usize,
    pub lint_allows: usize,
    pub debt_markers: usize,
    pub pipe_to_shell: usize,
    pub internal_python_files: usize,
    pub unauthorized_without_cancel: usize,
    pub unsafe_forbid_passed: usize,
    pub unsafe_forbid_checked: usize,
}

fn build_debt_regex() -> Result<Regex, String> {
    let kw_todo = ["TO", "DO"].concat();
    let kw_fixme = ["FIX", "ME"].concat();
    let kw_hack = ["HA", "CK"].concat();
    let kw_xxx = ["X", "XX"].concat();
    let m_todo = ["to", "do", r"!\("].concat();
    let m_unimpl = ["unimple", "mented", r"!\("].concat();
    let m_nolint = ["//", r"\s*", "no", "lint"].concat();
    let m_allow = [r"#!?\s*\[", "al", "low", r"\("].concat();
    let pat = format!(
        r"\b(?:{kw_todo}|{kw_fixme}|{kw_hack}|{kw_xxx})\b|{m_todo}|{m_unimpl}|{m_nolint}|{m_allow}"
    );
    Regex::new(&pat).map_err(|e| format!("debt regex compile: {e}"))
}

fn build_pipe_shell_regex() -> Result<Regex, String> {
    let tools = ["cu", "rl", "|", "wg", "et"].concat();
    let pat = format!(r"(?:{tools})[^\n|]*\|\s*(?:ba|z)?sh\b");
    Regex::new(&pat).map_err(|e| format!("pipe-shell regex compile: {e}"))
}

fn is_scannable(rel: &str, path: &Path) -> bool {
    if rel == "ci/ckx-verify/src/zero_debt.rs" || rel.starts_with("third_party/vendor-") {
        return false;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.starts_with("Dockerfile") {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| SCAN_EXTS.contains(&ext))
}

pub fn audit(root: &Path) -> Result<ZeroDebtReport, String> {
    let debt_re = build_debt_regex()?;
    let pipe_re = build_pipe_shell_regex()?;
    let unwrap_re =
        Regex::new(r"\.(?:unwrap|expect)\(").map_err(|e| format!("unwrap regex compile: {e}"))?;
    let zig_crash_re = Regex::new(r"@panic\(|catch\s+unreachable|orelse\s+unreachable|\.\?")
        .map_err(|e| format!("zig crash regex compile: {e}"))?;
    let swift_crash_re =
        Regex::new(r"\bfatalError\(|\bpreconditionFailure\(|\btry!|\bunsafeBitCast\(")
            .map_err(|e| format!("swift crash regex compile: {e}"))?;

    let mut all_files = Vec::new();
    walk_files(root, SKIP_DIRS, &mut all_files)?;

    let mut files_scanned = 0usize;
    let mut debt_markers = 0usize;
    let mut lint_allows = 0usize;
    let mut prod_rust_unwrap_expect = 0usize;
    let mut pipe_to_shell = 0usize;
    let mut internal_python_files = 0usize;
    let mut unauthorized_without_cancel = 0usize;
    let mut unsafe_forbid_checked = 0usize;
    let mut unsafe_forbid_passed = 0usize;
    let mut failures = Vec::new();

    for path in all_files {
        let rel = rel_posix(root, &path);

        // Enforce zero internal Python outside the optional sdks/python-cffi/ user SDK.
        if path.extension().and_then(|e| e.to_str()) == Some("py")
            && !rel.starts_with("sdks/python-cffi/")
        {
            internal_python_files += 1;
            failures.push(format!("internal Python file forbidden: {rel}"));
        }

        if !is_scannable(&rel, &path) {
            continue;
        }
        files_scanned += 1;
        let text = fs::read_to_string(&path).unwrap_or_default();

        for (idx, line) in text.lines().enumerate() {
            if let Some(m) = debt_re.find(line) {
                let tok = m.as_str();
                if tok.contains("allow(") || tok.contains("nolint") {
                    lint_allows += 1;
                } else {
                    debt_markers += 1;
                }
                failures.push(format!(
                    "debt marker '{tok}' in {rel}:{}: {}",
                    idx + 1,
                    line.trim()
                ));
            }
            let trimmed = line.trim_start();
            if !trimmed.starts_with('#') && !trimmed.starts_with("//") && pipe_re.is_match(line) {
                pipe_to_shell += 1;
                failures.push(format!(
                    "remote-download-to-shell pattern in {rel}:{}: {}",
                    idx + 1,
                    line.trim()
                ));
            }
        }

        let is_go = path.extension().and_then(|e| e.to_str()) == Some("go");
        let is_go_test = rel.ends_with("_test.go");
        if is_go && !is_go_test && rel != "sdks/go-purego/scope.go" {
            for (idx, line) in text.lines().enumerate() {
                if !line.trim_start().starts_with("//") && line.contains("WithoutCancel") {
                    unauthorized_without_cancel += 1;
                    failures.push(format!(
                        "unauthorized context.WithoutCancel outside sdks/go-purego/scope.go in {rel}:{}: {}",
                        idx + 1,
                        line.trim()
                    ));
                }
            }
        }

        let is_rs = path.extension().and_then(|e| e.to_str()) == Some("rs");
        let in_tests_dir = rel.split('/').any(|p| p == "tests");
        if is_rs && !in_tests_dir {
            let active = strip_rust_cfg_test_blocks(&text);
            for (idx, line) in active.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                if unwrap_re.is_match(line) {
                    prod_rust_unwrap_expect += 1;
                    failures.push(format!(
                        "production Rust unwrap/expect in {rel}:{}: {}",
                        idx + 1,
                        line.trim()
                    ));
                }
            }
        }
        let is_zig = path.extension().and_then(|e| e.to_str()) == Some("zig");
        if is_zig && !in_tests_dir {
            let active = crate::strip_zig_test_blocks(&text);
            for (idx, line) in active.lines().enumerate() {
                let t = line.trim_start();
                if t.starts_with("//") {
                    continue;
                }
                if zig_crash_re.is_match(line) {
                    failures.push(format!(
                        "production Zig crash primitive in {rel}:{}: {}",
                        idx + 1,
                        t
                    ));
                }
            }
        }
        let is_swift = path.extension().and_then(|e| e.to_str()) == Some("swift");
        if is_swift && !rel.split('/').any(|p| p == "Tests") {
            for (idx, line) in text.lines().enumerate() {
                let t = line.trim_start();
                if t.starts_with("//") {
                    continue;
                }
                if swift_crash_re.is_match(line) {
                    failures.push(format!(
                        "production Swift crash primitive in {rel}:{}: {}",
                        idx + 1,
                        t
                    ));
                }
            }
        }

        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_rs
            && matches!(fname, "lib.rs" | "main.rs")
            && rel.split('/').any(|p| p == "src")
            && !UNSAFE_FFI_ALLOWLIST.contains(&rel.as_str())
        {
            unsafe_forbid_checked += 1;
            if has_forbid_unsafe_attr(&text) {
                unsafe_forbid_passed += 1;
            } else {
                failures.push(format!("missing #![forbid(unsafe_code)] in {rel}"));
            }
        }
        if rel == "sdks/wasm-browser/kernel/src/kernel.rs" {
            unsafe_forbid_checked += 1;
            if has_forbid_unsafe_attr(&text) {
                unsafe_forbid_passed += 1;
            } else {
                failures.push(format!("missing #![forbid(unsafe_code)] in {rel}"));
            }
        }
    }

    if !failures.is_empty() {
        let preview = failures
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ");
        return Err(format!(
            "ZERO-DEBT AUDIT FAILED ({} violations):\n  {preview}",
            failures.len()
        ));
    }

    println!(
        "ZERO-DEBT AUDIT PASSED: files={files_scanned}, prod_rust_unwrap_expect={prod_rust_unwrap_expect}, lint_allows={lint_allows}, debt_markers={debt_markers}, pipe_to_shell={pipe_to_shell}, internal_python_files={internal_python_files}, unauthorized_without_cancel={unauthorized_without_cancel}, unsafe_forbid_crates={unsafe_forbid_passed}/{unsafe_forbid_checked}"
    );
    Ok(ZeroDebtReport {
        files_scanned,
        prod_rust_unwrap_expect,
        lint_allows,
        debt_markers,
        pipe_to_shell,
        internal_python_files,
        unauthorized_without_cancel,
        unsafe_forbid_passed,
        unsafe_forbid_checked,
    })
}

fn has_forbid_unsafe_attr(src: &str) -> bool {
    src.lines()
        .any(|line| line.trim() == "#![forbid(unsafe_code)]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_comment_forbid_unsafe_does_not_pass_gate() {
        assert!(!has_forbid_unsafe_attr(
            "//! Contains #![forbid(unsafe_code)] in docs only\npub fn f() {}\n"
        ));
        assert!(has_forbid_unsafe_attr(
            "#![forbid(unsafe_code)]\npub fn f() {}\n"
        ));
    }
}
