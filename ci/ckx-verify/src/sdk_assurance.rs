//! Cross-SDK Assurance Gate (`sdk-audit`) and Deterministic Signed SDK Packager (`sdk-package`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use crate::signing::{SigningOptions, VerifyOptions};
use crate::{
    SKIP_DIRS, git_commit_and_clean, parse_sha384sums, read_release_version, rel_posix, sha256_hex,
    sha384_hex, strip_rust_cfg_test_blocks, strip_zig_test_blocks, walk_files,
};

const MANIFEST_SCHEMA: &str = "ckodex.dagger.sdk-release-manifest.v1";

struct SdkSpec {
    name: &'static str,
    dir: &'static str,
    platforms: &'static [&'static str],
}

const SDK_SPECS: &[SdkSpec] = &[
    SdkSpec {
        name: "rust",
        dir: "sdks/rust",
        platforms: &[
            "darwin-arm64",
            "linux-x86_64",
            "linux-arm64",
            "windows-x86_64",
        ],
    },
    SdkSpec {
        name: "zig",
        dir: "sdks/zig",
        platforms: &[
            "darwin-arm64",
            "linux-x86_64",
            "linux-arm64",
            "windows-x86_64",
        ],
    },
    SdkSpec {
        name: "go-purego",
        dir: "sdks/go-purego",
        platforms: &[
            "darwin-arm64",
            "linux-x86_64",
            "linux-arm64",
            "windows-x86_64",
        ],
    },
    SdkSpec {
        name: "swift",
        dir: "sdks/swift",
        platforms: &["darwin-arm64", "linux-x86_64", "linux-arm64"],
    },
    SdkSpec {
        name: "csharp",
        dir: "sdks/csharp",
        platforms: &[
            "darwin-arm64",
            "linux-x86_64",
            "linux-arm64",
            "windows-x86_64",
        ],
    },
    SdkSpec {
        name: "python-cffi",
        dir: "sdks/python-cffi",
        platforms: &[
            "darwin-arm64",
            "linux-x86_64",
            "linux-arm64",
            "windows-x86_64",
        ],
    },
    SdkSpec {
        name: "wasm-browser",
        dir: "sdks/wasm-browser",
        platforms: &["wasm32-unknown-unknown"],
    },
    SdkSpec {
        name: "blood",
        dir: "sdks/blood",
        platforms: &[
            "darwin-arm64",
            "linux-x86_64",
            "linux-arm64",
            "windows-x86_64",
        ],
    },
];

const ABI_HEADERS: &[(&str, &str)] = &[
    ("specs/abi/dagger.h", "abi/dagger.h"),
    ("specs/abi/libdagger.map", "abi/libdagger.map"),
];

pub struct SdkAuditReport {
    pub sdks_checked: usize,
    pub checks_passed: usize,
    pub failures: Vec<String>,
}

fn read_dir_text(dir: &Path, exts: &[&str]) -> Result<String, String> {
    let mut files = Vec::new();
    walk_files(dir, SKIP_DIRS, &mut files)?;
    let mut combined = String::new();
    for path in files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !exts.contains(&ext) {
            continue;
        }
        let raw =
            fs::read_to_string(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
        let active = match ext {
            "rs" => strip_rust_cfg_test_blocks(&raw),
            "zig" => strip_zig_test_blocks(&raw),
            _ => raw,
        };
        combined.push_str(&active);
        combined.push('\n');
    }
    Ok(combined)
}

fn check_contains(
    corpus: &str,
    label: &str,
    needle: &str,
    passed: &mut usize,
    failures: &mut Vec<String>,
) {
    if corpus.contains(needle) {
        *passed += 1;
    } else {
        failures.push(format!("missing required marker '{needle}' in {label}"));
    }
}

fn check_any(
    corpus: &str,
    label: &str,
    needles: &[&str],
    passed: &mut usize,
    failures: &mut Vec<String>,
) {
    if needles.iter().any(|n| corpus.contains(n)) {
        *passed += 1;
    } else {
        failures.push(format!(
            "missing any required marker ({}) in {label}",
            needles.join(" | ")
        ));
    }
}

/// Deterministic static + structural assurance audit across all 7 SDKs,
/// `libdagger-ffi`, and Rust 1.101 offline Git CLI hardening.
pub fn audit(root: &Path) -> Result<SdkAuditReport, String> {
    let mut passed = 0usize;
    let mut failures = Vec::new();

    for spec in SDK_SPECS {
        if root.join(spec.dir).is_dir() {
            passed += 1;
        } else {
            failures.push(format!("missing SDK directory '{}'", spec.dir));
        }
    }

    // Resilience primitives verified independently per SDK (never globally concatenated).
    for spec in SDK_SPECS {
        let sdk_text = read_dir_text(
            &root.join(spec.dir),
            &["rs", "zig", "go", "swift", "cs", "py", "mjs", "blood"],
        )?;
        check_contains(
            &sdk_text,
            spec.dir,
            "RetryPolicy",
            &mut passed,
            &mut failures,
        );
        check_contains(
            &sdk_text,
            spec.dir,
            "CircuitBreaker",
            &mut passed,
            &mut failures,
        );
        check_any(
            &sdk_text,
            &format!("{} (non-retryable security error classification)", spec.dir),
            &[
                "is_retryable",
                "IsRetryable",
                "non_retryable",
                "NonRetryable",
                "isRetryable",
            ],
            &mut passed,
            &mut failures,
        );
    }

    // Language-binding memory safety markers.
    let ffi_text = read_dir_text(&root.join("client-core/rust/libdagger-ffi/src"), &["rs"])?;
    check_contains(
        &ffi_text,
        "libdagger-ffi",
        "safe_slice",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &ffi_text,
        "libdagger-ffi",
        "is_aligned",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &ffi_text,
        "libdagger-ffi",
        "catch_unwind",
        &mut passed,
        &mut failures,
    );

    let rust_sdk = read_dir_text(&root.join("sdks/rust"), &["rs"])?;
    check_contains(
        &rust_sdk,
        "sdks/rust",
        "OwnedBytes",
        &mut passed,
        &mut failures,
    );
    check_any(
        &rust_sdk,
        "sdks/rust (RAII Drop)",
        &["impl Drop", "Drop for "],
        &mut passed,
        &mut failures,
    );

    let zig_sdk = read_dir_text(&root.join("sdks/zig"), &["zig"])?;
    check_contains(&zig_sdk, "sdks/zig", "errdefer", &mut passed, &mut failures);
    check_contains(
        &zig_sdk,
        "sdks/zig",
        "secureZero",
        &mut passed,
        &mut failures,
    );

    let go_sdk = read_dir_text(&root.join("sdks/go-purego"), &["go"])?;
    check_contains(
        &go_sdk,
        "sdks/go-purego",
        "runtime.KeepAlive",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &go_sdk,
        "sdks/go-purego",
        "Close()",
        &mut passed,
        &mut failures,
    );

    let swift_sdk = read_dir_text(&root.join("sdks/swift"), &["swift"])?;
    check_contains(
        &swift_sdk,
        "sdks/swift",
        "NSLock",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &swift_sdk,
        "sdks/swift",
        "deinit",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &swift_sdk,
        "sdks/swift",
        "defer",
        &mut passed,
        &mut failures,
    );

    let csharp_sdk = read_dir_text(&root.join("sdks/csharp"), &["cs"])?;
    check_contains(
        &csharp_sdk,
        "sdks/csharp",
        "SafeHandle",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &csharp_sdk,
        "sdks/csharp",
        "ZeroMemory",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &csharp_sdk,
        "sdks/csharp",
        "DangerousAddRef",
        &mut passed,
        &mut failures,
    );

    let py_sdk = read_dir_text(&root.join("sdks/python-cffi"), &["py"])?;
    check_contains(
        &py_sdk,
        "sdks/python-cffi",
        "weakref.finalize",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &py_sdk,
        "sdks/python-cffi",
        "finally:",
        &mut passed,
        &mut failures,
    );

    let wasm_sdk = read_dir_text(&root.join("sdks/wasm-browser"), &["rs", "mjs"])?;
    check_any(
        &wasm_sdk,
        "sdks/wasm-browser (input byte cap)",
        &[
            "MAX_INPUT_BYTES",
            "MAX_PAYLOAD_BYTES",
            "max_input_bytes",
            "MAX_WASM_INPUT",
            "maxInputBytes",
        ],
        &mut passed,
        &mut failures,
    );
    check_any(
        &wasm_sdk,
        "sdks/wasm-browser (depth guard)",
        &[
            "MAX_DEPTH",
            "MAX_JSON_DEPTH",
            "MAX_NESTING_DEPTH",
            "max_depth",
            "maxDepth",
        ],
        &mut passed,
        &mut failures,
    );

    let blood_sdk = read_dir_text(&root.join("sdks/blood/src"), &["blood"])?;
    check_contains(
        &blood_sdk,
        "sdks/blood/src",
        "linear struct",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &blood_sdk,
        "sdks/blood/src",
        "volatile_zero",
        &mut passed,
        &mut failures,
    );
    if blood_sdk.contains("std.Unsafe") {
        failures.push("forbidden std.Unsafe capability found in sdks/blood/src".to_string());
    } else {
        passed += 1;
    }
    let blood_c = read_dir_text(&root.join("sdks/blood/csrc"), &["c"])?;
    check_contains(
        &blood_c,
        "sdks/blood/csrc",
        "dagger_secure_zero",
        &mut passed,
        &mut failures,
    );

    // Rust 1.101 Git CLI hardening check.
    let cargo_cfg_path = root.join("third_party/vendor-rust/.cargo/config.toml");
    let cargo_cfg = fs::read_to_string(&cargo_cfg_path)
        .map_err(|e| format!("read '{}': {e}", cargo_cfg_path.display()))?;
    check_contains(
        &cargo_cfg,
        "third_party/vendor-rust/.cargo/config.toml",
        "git-fetch-with-cli = false",
        &mut passed,
        &mut failures,
    );
    check_contains(
        &cargo_cfg,
        "third_party/vendor-rust/.cargo/config.toml",
        "offline = true",
        &mut passed,
        &mut failures,
    );

    if !failures.is_empty() {
        return Err(format!(
            "SDK ASSURANCE AUDIT FAILED ({} violations, {passed} checks passed):\n  {}",
            failures.len(),
            failures.join("\n  ")
        ));
    }

    println!(
        "SDK ASSURANCE AUDIT PASSED: sdks={}, checks_passed={passed}",
        SDK_SPECS.len()
    );
    Ok(SdkAuditReport {
        sdks_checked: SDK_SPECS.len(),
        checks_passed: passed,
        failures,
    })
}

fn source_date_epoch(root: &Path) -> u64 {
    crate::resolve_source_date_epoch(root)
}

fn replace_required(text: &str, from: &str, to: &str, rel: &str) -> Result<String, String> {
    if !text.contains(from) {
        return Err(format!(
            "expected rewrite needle '{from}' not found in '{rel}'"
        ));
    }
    Ok(text.replace(from, to))
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len().saturating_sub(1);
    let formatted = format!("{value:0width$o}");
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(width);
    let start = width.saturating_sub(copy_len);
    for b in field.iter_mut() {
        *b = b'0';
    }
    field[start..start + copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    if let Some(last) = field.last_mut() {
        *last = 0;
    }
}

fn split_ustar_path(path: &str) -> Result<(String, String), String> {
    if path.len() <= 100 {
        return Ok((String::new(), path.to_string()));
    }
    for (idx, ch) in path.char_indices().rev() {
        if ch == '/' {
            let prefix = &path[..idx];
            let name = &path[idx + 1..];
            if !name.is_empty() && name.len() <= 100 && prefix.len() <= 155 {
                return Ok((prefix.to_string(), name.to_string()));
            }
        }
    }
    Err(format!("archive path exceeds ustar limits: '{path}'"))
}

fn build_ustar_header(path: &str, size: u64, mode: u64, mtime: u64) -> Result<[u8; 512], String> {
    let (prefix, name) = split_ustar_path(path)?;
    let mut h = [0u8; 512];
    h[0..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut h[100..108], mode);
    write_octal(&mut h[108..116], 0);
    write_octal(&mut h[116..124], 0);
    write_octal(&mut h[124..136], size);
    write_octal(&mut h[136..148], mtime);
    h[148..156].fill(b' ');
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    write_octal(&mut h[329..337], 0);
    write_octal(&mut h[337..345], 0);
    if !prefix.is_empty() {
        h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let chksum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    let chk_str = format!("{chksum:06o}\0 ");
    h[148..156].copy_from_slice(chk_str.as_bytes());
    Ok(h)
}

pub(crate) fn write_deterministic_tar_gz(
    entries: &[(String, PathBuf)],
    mtime: u64,
    out_path: &Path,
) -> Result<Vec<u8>, String> {
    let mut tar_bytes = Vec::new();
    for (archive_path, src_path) in entries {
        let data = fs::read(src_path).map_err(|e| format!("read '{}': {e}", src_path.display()))?;
        let mode = if archive_path.ends_with(".sh") {
            0o755
        } else {
            0o644
        };
        let header = build_ustar_header(archive_path, data.len() as u64, mode, mtime)?;
        tar_bytes.extend_from_slice(&header);
        tar_bytes.extend_from_slice(&data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar_bytes.resize(tar_bytes.len() + (512 - rem), 0);
        }
    }
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    let raw_tar = out_path.with_extension("tar.bin");
    fs::write(&raw_tar, &tar_bytes).map_err(|e| format!("write '{}': {e}", raw_tar.display()))?;
    let out = Command::new("gzip")
        .args(["-n", "-9", "-c"])
        .arg(&raw_tar)
        .output()
        .map_err(|e| format!("spawn gzip: {e}"))?;
    let _ = fs::remove_file(&raw_tar);
    if !out.status.success() {
        return Err(format!(
            "gzip failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    fs::write(out_path, &out.stdout).map_err(|e| format!("write '{}': {e}", out_path.display()))?;
    Ok(out.stdout)
}

fn compute_sdk_bundle_root(entries: &[(&str, &str)]) -> String {
    let mut canonical = String::new();
    for (name, sha384) in entries {
        canonical.push_str(name);
        canonical.push(':');
        canonical.push_str(sha384);
        canonical.push('\n');
    }
    sha384_hex(canonical.as_bytes())
}

/// Package all 8 SDKs + C ABI headers into deterministic `.tar.gz` archives with
/// `SDK_RELEASE_MANIFEST.json`, `ML-DSA-87` signature, `trusted-root.json`, and `SHA384SUMS`.
pub fn package_sdks(root: &Path, out_dir: &Path) -> Result<(), String> {
    package_sdks_with_options(root, out_dir, &SigningOptions::default())
}

pub fn package_sdks_with_options(
    root: &Path,
    out_dir: &Path,
    opts: &SigningOptions,
) -> Result<(), String> {
    let version = read_release_version(root)?;
    let epoch = source_date_epoch(root);
    let (git_commit, git_tree_clean) = git_commit_and_clean(root)?;
    if opts.require_clean_tree && !git_tree_clean {
        return Err(
            "refusing to build SDK package with dirty git working tree (--require-clean-tree)"
                .to_string(),
        );
    }

    if out_dir.exists() {
        fs::remove_dir_all(out_dir).map_err(|e| format!("clean '{}': {e}", out_dir.display()))?;
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir '{}': {e}", out_dir.display()))?;

    let mut abi_records = BTreeMap::new();
    let mut abi_sbom_entries: Vec<(String, String, String)> = Vec::new();
    for (src_rel, _) in ABI_HEADERS {
        let data = fs::read(root.join(src_rel))
            .map_err(|e| format!("read ABI header '{src_rel}': {e}"))?;
        let s256 = sha256_hex(&data);
        let s384 = sha384_hex(&data);
        abi_records.insert((*src_rel).to_string(), s384.clone());
        abi_sbom_entries.push(((*src_rel).to_string(), s256, s384));
    }

    let mut sdk_records = Vec::with_capacity(SDK_SPECS.len());
    let mut sdk_sbom_entries: Vec<(String, String, String, String)> =
        Vec::with_capacity(SDK_SPECS.len());
    let mut sorted_pairs: Vec<(String, String)> = Vec::with_capacity(SDK_SPECS.len());
    let mut sums_lines: Vec<(String, String)> = Vec::new();

    for spec in SDK_SPECS {
        let sdk_root = root.join(spec.dir);
        if !sdk_root.is_dir() {
            return Err(format!("missing SDK directory '{}'", spec.dir));
        }
        let mut raw_files = Vec::new();
        walk_files(&sdk_root, SKIP_DIRS, &mut raw_files)?;

        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        let stage_dir = out_dir.join(format!(".stage-{}", spec.name));
        let _ = fs::remove_dir_all(&stage_dir);
        fs::create_dir_all(&stage_dir)
            .map_err(|e| format!("mkdir stage '{}': {e}", stage_dir.display()))?;

        for f in raw_files {
            let rel = rel_posix(&sdk_root, &f);
            let archive_path = format!("{}/{}", spec.name, rel);
            let mut src_for_tar = f.clone();
            if spec.name == "rust" && rel == "dagger-client/Cargo.toml" {
                let raw =
                    fs::read_to_string(&f).map_err(|e| format!("read '{}': {e}", f.display()))?;
                let txt = replace_required(
                    &raw,
                    "../../../client-core/rust/",
                    "../client-core/rust/",
                    &rel,
                )?;
                let rewritten = stage_dir.join("dagger-client.Cargo.toml");
                fs::write(&rewritten, txt)
                    .map_err(|e| format!("write '{}': {e}", rewritten.display()))?;
                src_for_tar = rewritten;
            } else if spec.name == "wasm-browser" && rel == "kernel/Cargo.toml" {
                let raw =
                    fs::read_to_string(&f).map_err(|e| format!("read '{}': {e}", f.display()))?;
                let txt = replace_required(
                    &raw,
                    "../../../client-core/rust/libdagger-domain",
                    "../client-core/rust/libdagger-domain",
                    &rel,
                )?;
                let rewritten = stage_dir.join("kernel.Cargo.toml");
                fs::write(&rewritten, txt)
                    .map_err(|e| format!("write '{}': {e}", rewritten.display()))?;
                src_for_tar = rewritten;
            } else if spec.name == "wasm-browser" && rel == "kernel/src/kernel.rs" {
                let raw =
                    fs::read_to_string(&f).map_err(|e| format!("read '{}': {e}", f.display()))?;
                let txt = replace_required(
                    &raw,
                    "../../../../specs/policy/",
                    "../../specs/policy/",
                    &rel,
                )?;
                let rewritten = stage_dir.join("kernel.rs");
                fs::write(&rewritten, txt)
                    .map_err(|e| format!("write '{}': {e}", rewritten.display()))?;
                src_for_tar = rewritten;
            } else if spec.name == "zig" && rel == "build.zig.zon" {
                let raw =
                    fs::read_to_string(&f).map_err(|e| format!("read '{}': {e}", f.display()))?;
                let txt = replace_required(
                    &raw,
                    "../../client-core/zig/libdagger-zig",
                    "vendor/libdagger-zig",
                    &rel,
                )?;
                let txt = replace_required(
                    &txt,
                    "\"src\",\n    },",
                    "\"src\",\n        \"vendor\",\n        \"fixtures\",\n        \"abi\",\n    },",
                    &rel,
                )?;
                let rewritten = stage_dir.join("build.zig.zon");
                fs::write(&rewritten, txt)
                    .map_err(|e| format!("write '{}': {e}", rewritten.display()))?;
                src_for_tar = rewritten;
            } else if spec.name == "zig" && rel == "build.zig" {
                let raw =
                    fs::read_to_string(&f).map_err(|e| format!("read '{}': {e}", f.display()))?;
                let txt = replace_required(
                    &raw,
                    "../../specs/conformance/airgap-fixtures/",
                    "fixtures/",
                    &rel,
                )?;
                let rewritten = stage_dir.join("build.zig");
                fs::write(&rewritten, txt)
                    .map_err(|e| format!("write '{}': {e}", rewritten.display()))?;
                src_for_tar = rewritten;
            }
            entries.push((archive_path, src_for_tar));
        }

        // Bundle local in-repo dependencies so every SDK tarball builds standalone.
        if spec.name == "rust" {
            for crate_name in ["libdagger-domain", "libdagger-adapters", "libdagger-ffi"] {
                let cdir = root.join("client-core/rust").join(crate_name);
                let mut cfiles = Vec::new();
                walk_files(&cdir, SKIP_DIRS, &mut cfiles)?;
                for cf in cfiles {
                    let crel = rel_posix(&cdir, &cf);
                    entries.push((format!("rust/client-core/rust/{crate_name}/{crel}"), cf));
                }
            }
            let tc = root.join("rust-toolchain.toml");
            if !tc.is_file() {
                return Err("missing root rust-toolchain.toml".to_string());
            }
            entries.push(("rust/rust-toolchain.toml".to_string(), tc));
        } else if spec.name == "wasm-browser" {
            let cdir = root.join("client-core/rust/libdagger-domain");
            let mut cfiles = Vec::new();
            walk_files(&cdir, SKIP_DIRS, &mut cfiles)?;
            for cf in cfiles {
                let crel = rel_posix(&cdir, &cf);
                entries.push((
                    format!("wasm-browser/client-core/rust/libdagger-domain/{crel}"),
                    cf,
                ));
            }
            for rego in [
                "fips_crypto.rego",
                "zone_boundaries.rego",
                "supply_chain.rego",
                "leased_scope.rego",
            ] {
                let p = root.join("specs/policy").join(rego);
                if p.is_file() {
                    entries.push((format!("wasm-browser/specs/policy/{rego}"), p));
                }
            }
            let tc = root.join("rust-toolchain.toml");
            if !tc.is_file() {
                return Err("missing root rust-toolchain.toml".to_string());
            }
            entries.push(("wasm-browser/rust-toolchain.toml".to_string(), tc));
        } else if spec.name == "zig" {
            let zdir = root.join("client-core/zig/libdagger-zig");
            for sub in ["build.zig", "build.zig.zon"] {
                let p = zdir.join(sub);
                if p.is_file() {
                    entries.push((format!("zig/vendor/libdagger-zig/{sub}"), p));
                }
            }
            let zsrc = zdir.join("src");
            let mut zfiles = Vec::new();
            walk_files(&zsrc, SKIP_DIRS, &mut zfiles)?;
            for zf in zfiles {
                let zrel = rel_posix(&zdir, &zf);
                entries.push((format!("zig/vendor/libdagger-zig/{zrel}"), zf));
            }
            for fx in ["signed-bundle-mldsa87.json", "trusted-root.json"] {
                let p = root.join("specs/conformance/airgap-fixtures").join(fx);
                if p.is_file() {
                    entries.push((format!("zig/fixtures/{fx}"), p));
                }
            }
        }

        // Ship root LICENSE and NOTICE inside every SDK tarball.
        for legal in ["LICENSE", "NOTICE"] {
            entries.push((format!("{}/{legal}", spec.name), root.join(legal)));
        }
        for (src_rel, dst_rel) in ABI_HEADERS {
            let archive_path = format!("{}/{}", spec.name, dst_rel);
            entries.push((archive_path, root.join(src_rel)));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let archive_name = format!("ckodex-dagger-sdk-{}-{version}.tar.gz", spec.name);
        let archive_path = out_dir.join(&archive_name);
        let archive_bytes = write_deterministic_tar_gz(&entries, epoch, &archive_path)?;
        let _ = fs::remove_dir_all(&stage_dir);
        let s256 = sha256_hex(&archive_bytes);
        let s384 = sha384_hex(&archive_bytes);

        sorted_pairs.push((archive_name.clone(), s384.clone()));
        sums_lines.push((s384.clone(), archive_name.clone()));
        sdk_sbom_entries.push((
            spec.name.to_string(),
            archive_name.clone(),
            s256.clone(),
            s384.clone(),
        ));
        sdk_records.push(json!({
            "name": spec.name,
            "archive": archive_name,
            "file_count": entries.len(),
            "size_bytes": archive_bytes.len(),
            "sha256": s256,
            "sha384": s384,
            "target_platforms": spec.platforms,
        }));
    }

    // Emit deterministic CycloneDX 1.7 + CBOM and validate offline via sbom-tools -> OSCAL 1.2.3
    let sbom_name = "sdk-packages.cdx.json";
    let oscal_ar_name = "sdk-packages-oscal-1.2.3-ar.json";
    let sbom_doc = crate::sbom_audit::build_sdk_packages_cyclonedx_1_7(
        root,
        &version,
        epoch,
        &sdk_sbom_entries,
        &abi_sbom_entries,
    )?;
    let sbom_bytes =
        serde_json::to_vec_pretty(&sbom_doc).map_err(|e| format!("serialize {sbom_name}: {e}"))?;
    let sbom_path = out_dir.join(sbom_name);
    fs::write(&sbom_path, &sbom_bytes).map_err(|e| format!("write {sbom_name}: {e}"))?;
    let oscal_ar_path = out_dir.join(oscal_ar_name);
    crate::sbom_audit::run_sbom_tools_gate(&sbom_path, Some(&oscal_ar_path))?;
    let oscal_ar_bytes =
        fs::read(&oscal_ar_path).map_err(|e| format!("read {oscal_ar_name}: {e}"))?;
    let sbom_sha384 = sha384_hex(&sbom_bytes);
    let oscal_ar_sha384 = sha384_hex(&oscal_ar_bytes);
    sums_lines.push((sbom_sha384.clone(), sbom_name.to_string()));
    sums_lines.push((oscal_ar_sha384.clone(), oscal_ar_name.to_string()));

    sorted_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let root_refs: Vec<(&str, &str)> = sorted_pairs
        .iter()
        .map(|(n, h)| (n.as_str(), h.as_str()))
        .collect();
    let bundle_root_sha384 = compute_sdk_bundle_root(&root_refs);

    let mut manifest = json!({
        "schema": MANIFEST_SCHEMA,
        "release_version": version,
        "source_date_epoch": epoch,
        "git_commit": git_commit,
        "git_tree_clean": git_tree_clean,
        "signature_mode": match opts.signer {
            crate::signing::ReleaseSigner::Ephemeral => "local-ephemeral",
            crate::signing::ReleaseSigner::TransparencyExternal { .. } => "durable-transparency-mldsa87",
        },
        "cnsa2_posture": {
            "profile": "CNSA-2.0-STRICT",
            "signature_algorithm": "ML-DSA-87",
            "hash_algorithm": "SHA-384",
            "tls_min_version": "TLSv1.3",
            "zero_256bit_ecc": true
        },
        "supply_chain_artifacts": {
            "cyclonedx_1_7": { "file": sbom_name, "sha384": sbom_sha384 },
            "oscal_1_2_3_ar": { "file": oscal_ar_name, "sha384": oscal_ar_sha384 }
        },
        "abi_headers": abi_records,
        "bundle_root_sha384": bundle_root_sha384,
        "sdks": sdk_records,
    });
    if let crate::signing::ReleaseSigner::TransparencyExternal { pub_key_path, .. } = &opts.signer {
        let pk_raw = crate::signing::load_mldsa87_pubkey(pub_key_path)?;
        manifest["signer_pubkey_sha384"] = Value::String(sha384_hex(&pk_raw));
        manifest["signer_key_id"] =
            Value::String(crate::signing::transparency_key_id(pub_key_path)?);
    }
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    let manifest_path = out_dir.join("SDK_RELEASE_MANIFEST.json");
    fs::write(&manifest_path, &manifest_bytes)
        .map_err(|e| format!("write '{}': {e}", manifest_path.display()))?;

    let sig_arts = crate::signing::sign_manifest_bundle(
        "spiffe://ckodex.internal/ci/signer/sdk-release",
        "registry.internal.corp/sdks/release-bundle",
        &manifest_bytes,
        &opts.signer,
    )?;
    let manifest_sha384 = sha384_hex(&manifest_bytes);
    let sig_json = serde_json::to_vec_pretty(&sig_arts.sig_bundle)
        .map_err(|e| format!("serialize sig: {e}"))?;
    fs::write(out_dir.join("SDK_RELEASE_MANIFEST.sig.json"), &sig_json)
        .map_err(|e| format!("write SDK_RELEASE_MANIFEST.sig.json: {e}"))?;
    let root_bytes = serde_json::to_vec_pretty(&sig_arts.trusted_root)
        .map_err(|e| format!("serialize trusted-root: {e}"))?;
    fs::write(out_dir.join("trusted-root.json"), &root_bytes)
        .map_err(|e| format!("write trusted-root.json: {e}"))?;

    sums_lines.push((manifest_sha384, "SDK_RELEASE_MANIFEST.json".to_string()));
    sums_lines.push((
        sha384_hex(&sig_json),
        "SDK_RELEASE_MANIFEST.sig.json".to_string(),
    ));
    sums_lines.push((sha384_hex(&root_bytes), "trusted-root.json".to_string()));
    sums_lines.sort_by(|a, b| a.1.cmp(&b.1));
    let mut sums = String::new();
    for (digest, name) in &sums_lines {
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    fs::write(out_dir.join("SHA384SUMS"), sums).map_err(|e| format!("write SHA384SUMS: {e}"))?;

    println!(
        "SDK PACKAGE BUILT: sdks={}, version={}, git_commit={}, root_sha384={} -> {}",
        SDK_SPECS.len(),
        version,
        git_commit,
        bundle_root_sha384,
        out_dir.display()
    );
    Ok(())
}

/// Independently verify every archive digest, `SHA384SUMS`, manifest root digest,
/// and `ML-DSA-87` signature against `trusted-root.json`.
pub fn verify_package(pkg_dir: &Path) -> Result<(), String> {
    verify_package_with_options(pkg_dir, &VerifyOptions::default())
}

pub fn verify_package_with_options(pkg_dir: &Path, opts: &VerifyOptions) -> Result<(), String> {
    let manifest_bytes = fs::read(pkg_dir.join("SDK_RELEASE_MANIFEST.json"))
        .map_err(|e| format!("read SDK_RELEASE_MANIFEST.json: {e}"))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parse SDK_RELEASE_MANIFEST.json: {e}"))?;

    if manifest["schema"].as_str() != Some(MANIFEST_SCHEMA) {
        return Err("unexpected SDK_RELEASE_MANIFEST.json schema".to_string());
    }
    if opts.require_clean_tree && manifest["git_tree_clean"].as_bool() != Some(true) {
        return Err(
            "SDK_RELEASE_MANIFEST.json git_tree_clean is not true (--require-clean-tree)"
                .to_string(),
        );
    }
    let git_commit = manifest["git_commit"].as_str().unwrap_or("");
    if git_commit.len() != 40
        || !git_commit.bytes().all(|b| b.is_ascii_hexdigit())
        || git_commit.bytes().all(|b| b == b'0')
    {
        return Err(
            "SDK_RELEASE_MANIFEST.json missing valid non-zero 40-hex git_commit".to_string(),
        );
    }

    let sdks = manifest["sdks"]
        .as_array()
        .ok_or_else(|| "SDK_RELEASE_MANIFEST.json missing sdks array".to_string())?;
    let expected_names: BTreeSet<&str> = SDK_SPECS.iter().map(|s| s.name).collect();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut sorted_pairs: Vec<(String, String)> = Vec::with_capacity(sdks.len());
    let mut expected_sums: BTreeMap<String, String> = BTreeMap::new();

    for entry in sdks {
        let name = entry["name"]
            .as_str()
            .ok_or_else(|| "sdk entry missing name".to_string())?;
        let archive = entry["archive"]
            .as_str()
            .ok_or_else(|| format!("sdk '{name}' missing archive"))?;
        seen_names.insert(name.to_string());
        let exp256 = entry["sha256"].as_str().unwrap_or("");
        let exp384 = entry["sha384"].as_str().unwrap_or("");
        let exp_size = entry["size_bytes"].as_u64().unwrap_or(0);

        let bytes = fs::read(pkg_dir.join(archive))
            .map_err(|e| format!("missing/unreadable archive '{archive}': {e}"))?;
        if bytes.len() as u64 != exp_size {
            return Err(format!("size mismatch for archive '{archive}'"));
        }
        let got256 = sha256_hex(&bytes);
        let got384 = sha384_hex(&bytes);
        if got256 != exp256 || got384 != exp384 {
            return Err(format!("digest mismatch for archive '{archive}'"));
        }
        // Verify tarball ships LICENSE, NOTICE, and zero escaping ../ path dependencies.
        let tar_path = pkg_dir.join(archive);
        let tar_str = tar_path.to_string_lossy().into_owned();
        let list_out = Command::new("tar")
            .args(["-tzf", &tar_str])
            .output()
            .map_err(|e| format!("tar -tzf '{archive}': {e}"))?;
        if !list_out.status.success() {
            return Err(format!("tar -tzf failed for '{archive}'"));
        }
        let members: BTreeSet<String> = String::from_utf8_lossy(&list_out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .collect();
        for legal in ["LICENSE", "NOTICE"] {
            let expected_member = format!("{name}/{legal}");
            if !members.contains(&expected_member) {
                return Err(format!(
                    "archive '{archive}' missing required legal file '{expected_member}'"
                ));
            }
        }
        if matches!(name, "rust" | "wasm-browser") {
            let expected_tc = format!("{name}/rust-toolchain.toml");
            if !members.contains(&expected_tc) {
                return Err(format!(
                    "archive '{archive}' missing required toolchain file '{expected_tc}'"
                ));
            }
        }
        for member in &members {
            if !(member.ends_with("/Cargo.toml")
                || member.ends_with("/build.zig.zon")
                || member == "zig/build.zig")
            {
                continue;
            }
            let cat_out = Command::new("tar")
                .args(["-xOzf", &tar_str, member])
                .output()
                .map_err(|e| format!("tar extract '{member}' from '{archive}': {e}"))?;
            if !cat_out.status.success() {
                return Err(format!(
                    "tar extract '{member}' from '{archive}' failed ({}): {}",
                    cat_out.status,
                    String::from_utf8_lossy(&cat_out.stderr).trim()
                ));
            }
            let text = String::from_utf8_lossy(&cat_out.stdout);
            if member == "zig/build.zig"
                && (text.contains("../../specs/") || text.contains("b.path(\".."))
            {
                return Err(format!(
                    "archive '{archive}' manifest '{member}' contains escaping parent path"
                ));
            }
            for line in text.lines() {
                if let Some(pos) = line.find("path = \"../") {
                    let after = &line[pos + "path = \"".len()..];
                    let rel_dep = after.split('"').next().unwrap_or("");
                    let depth = member.matches('/').count().saturating_sub(1);
                    let ups = rel_dep.split('/').filter(|s| *s == "..").count();
                    if ups > depth {
                        return Err(format!(
                            "archive '{archive}' manifest '{member}' escapes tarball root via '{rel_dep}'"
                        ));
                    }
                }
            }
        }
        sorted_pairs.push((archive.to_string(), got384.clone()));
        expected_sums.insert(archive.to_string(), got384);
    }

    let seen_refs: BTreeSet<&str> = seen_names.iter().map(String::as_str).collect();
    if seen_refs != expected_names {
        return Err("SDK_RELEASE_MANIFEST.json sdks set mismatch".to_string());
    }

    sorted_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let root_refs: Vec<(&str, &str)> = sorted_pairs
        .iter()
        .map(|(n, h)| (n.as_str(), h.as_str()))
        .collect();
    let computed_root = compute_sdk_bundle_root(&root_refs);
    if manifest["bundle_root_sha384"].as_str() != Some(computed_root.as_str()) {
        return Err("bundle_root_sha384 mismatch".to_string());
    }

    let sig_bytes = fs::read(pkg_dir.join("SDK_RELEASE_MANIFEST.sig.json"))
        .map_err(|e| format!("missing SDK_RELEASE_MANIFEST.sig.json: {e}"))?;
    let root_bytes = fs::read(pkg_dir.join("trusted-root.json"))
        .map_err(|e| format!("missing trusted-root.json: {e}"))?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);
    let manifest_sha384 = sha384_hex(&manifest_bytes);
    let expected_ref =
        format!("registry.internal.corp/sdks/release-bundle@sha256:{manifest_sha256}");
    crate::signing::verify_manifest_signature(
        &expected_ref,
        &sig_bytes,
        &root_bytes,
        opts.trusted_pub_key.as_deref(),
    )
    .map_err(|e| format!("SDK manifest {e}"))?;

    expected_sums.insert("SDK_RELEASE_MANIFEST.json".to_string(), manifest_sha384);
    expected_sums.insert(
        "SDK_RELEASE_MANIFEST.sig.json".to_string(),
        sha384_hex(&sig_bytes),
    );
    expected_sums.insert("trusted-root.json".to_string(), sha384_hex(&root_bytes));

    if let Some(sc) = manifest.get("supply_chain_artifacts") {
        let sbom_file = sc["cyclonedx_1_7"]["file"].as_str().unwrap_or("");
        let sbom_exp = sc["cyclonedx_1_7"]["sha384"].as_str().unwrap_or("");
        let sbom_bytes = fs::read(pkg_dir.join(sbom_file))
            .map_err(|e| format!("missing/unreadable SDK SBOM '{sbom_file}': {e}"))?;
        let sbom_got = sha384_hex(&sbom_bytes);
        if sbom_got != sbom_exp {
            return Err(format!("digest mismatch for SDK SBOM '{sbom_file}'"));
        }
        let sbom_val: Value =
            serde_json::from_slice(&sbom_bytes).map_err(|e| format!("parse SDK SBOM: {e}"))?;
        if sbom_val["specVersion"].as_str() != Some("1.7") {
            return Err(format!("SDK SBOM '{sbom_file}' specVersion must be '1.7'"));
        }
        expected_sums.insert(sbom_file.to_string(), sbom_got);

        let ar_file = sc["oscal_1_2_3_ar"]["file"].as_str().unwrap_or("");
        let ar_exp = sc["oscal_1_2_3_ar"]["sha384"].as_str().unwrap_or("");
        let ar_bytes = fs::read(pkg_dir.join(ar_file))
            .map_err(|e| format!("missing/unreadable SDK OSCAL AR '{ar_file}': {e}"))?;
        let ar_got = sha384_hex(&ar_bytes);
        if ar_got != ar_exp {
            return Err(format!("digest mismatch for SDK OSCAL AR '{ar_file}'"));
        }
        let ar_val: Value =
            serde_json::from_slice(&ar_bytes).map_err(|e| format!("parse SDK OSCAL AR: {e}"))?;
        if ar_val["assessment-results"]["metadata"]["oscal-version"].as_str() != Some("1.2.3") {
            return Err(format!(
                "SDK OSCAL AR '{ar_file}' oscal-version must be '1.2.3'"
            ));
        }
        expected_sums.insert(ar_file.to_string(), ar_got);
    }

    let sums_raw = fs::read_to_string(pkg_dir.join("SHA384SUMS"))
        .map_err(|e| format!("read SHA384SUMS: {e}"))?;
    let seen_sums = parse_sha384sums(&sums_raw)?;
    if seen_sums != expected_sums {
        return Err("SHA384SUMS mismatch against verified SDK package contents".to_string());
    }
    let mut disk_files = Vec::new();
    walk_files(pkg_dir, &[], &mut disk_files)?;
    let mut expected_disk: BTreeSet<String> = expected_sums.keys().cloned().collect();
    expected_disk.insert("SHA384SUMS".to_string());
    let actual_disk: BTreeSet<String> = disk_files.iter().map(|p| rel_posix(pkg_dir, p)).collect();
    if actual_disk != expected_disk {
        let extra: Vec<&String> = actual_disk.difference(&expected_disk).collect();
        let missing: Vec<&String> = expected_disk.difference(&actual_disk).collect();
        return Err(format!(
            "SDK package directory contents mismatch: extra={extra:?}, missing={missing:?}"
        ));
    }

    println!(
        "SDK PACKAGE VERIFIED: sdks={}, root_sha384={}",
        sdks.len(),
        computed_root
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    #[test]
    fn sdk_package_builds_verifies_and_rejects_tamper() {
        let root = default_repo_root();
        let out_dir = crate::unique_temp_dir("ckx-sdk-package-test");
        let _ = fs::remove_dir_all(&out_dir);

        package_sdks(&root, &out_dir).unwrap();
        verify_package(&out_dir).unwrap();

        let version = read_release_version(&root).unwrap();
        let zig_archive_path = out_dir.join(format!("ckodex-dagger-sdk-zig-{version}.tar.gz"));
        let zig_unpack = crate::unique_temp_dir("ckx-zig-pkg-check");
        fs::create_dir_all(&zig_unpack).unwrap();
        let tar_st = std::process::Command::new("tar")
            .args([
                "-xzf",
                zig_archive_path.to_str().unwrap(),
                "-C",
                zig_unpack.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(tar_st.success());
        let zig_zon = fs::read_to_string(zig_unpack.join("zig/build.zig.zon")).unwrap();
        assert!(zig_zon.contains("\"vendor\""));
        assert!(zig_zon.contains("\"fixtures\""));
        assert!(zig_zon.contains("\"abi\""));
        assert!(zig_unpack.join("zig/vendor/libdagger-zig/build.zig").is_file());
        let _ = fs::remove_dir_all(&zig_unpack);

        let archive_path = out_dir.join(format!("ckodex-dagger-sdk-rust-{version}.tar.gz"));
        let orig_archive = fs::read(&archive_path).unwrap();
        let mut tampered_archive = orig_archive.clone();
        tampered_archive[0] ^= 0x01;
        fs::write(&archive_path, &tampered_archive).unwrap();
        assert!(verify_package(&out_dir).is_err());

        fs::write(&archive_path, &orig_archive).unwrap();
        verify_package(&out_dir).unwrap();

        let sig_path = out_dir.join("SDK_RELEASE_MANIFEST.sig.json");
        let orig_sig = fs::read_to_string(&sig_path).unwrap();
        let mut sig_v: Value = serde_json::from_str(&orig_sig).unwrap();
        let sh = sig_v["signature_hex"].as_str().unwrap().to_string();
        let flipped = if sh.starts_with('0') { '1' } else { '0' };
        sig_v["signature_hex"] = Value::String(format!("{flipped}{}", &sh[1..]));
        fs::write(&sig_path, serde_json::to_vec(&sig_v).unwrap()).unwrap();
        assert!(verify_package(&out_dir).is_err());

        fs::write(&sig_path, &orig_sig).unwrap();
        verify_package(&out_dir).unwrap();

        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn sdk_audit_passes_complete_fixture_and_fails_missing_marker() {
        let tmp = crate::unique_temp_dir("ckx-sdk-audit-test");
        let _ = fs::remove_dir_all(&tmp);

        let files: &[(&str, &str)] = &[
            (
                "client-core/rust/libdagger-ffi/src/lib.rs",
                "fn safe_slice() { let _ = is_aligned(); let _ = catch_unwind(|| {}); }\n",
            ),
            (
                "sdks/rust/src/lib.rs",
                "struct RetryPolicy; struct CircuitBreaker; fn is_retryable() -> bool { false }\nstruct OwnedBytes; impl Drop for OwnedBytes { fn drop(&mut self) {} }\n",
            ),
            (
                "sdks/zig/src/dagger.zig",
                "const RetryPolicy = struct {}; const CircuitBreaker = struct {}; fn isRetryable() bool { return false; }\nfn f() void { errdefer {}; secureZero(); }\n",
            ),
            (
                "sdks/go-purego/dagger.go",
                "package g\ntype RetryPolicy struct{}; type CircuitBreaker struct{}; func isRetryable() bool { return false }\nfunc f() { runtime.KeepAlive(nil) }\nfunc Close() {}\n",
            ),
            (
                "sdks/swift/Sources/D.swift",
                "struct RetryPolicy {} struct CircuitBreaker {} func isRetryable() -> Bool { false }\nclass C { let l = NSLock(); deinit { defer {} } }\n",
            ),
            (
                "sdks/csharp/src/D.cs",
                "class RetryPolicy {} class CircuitBreaker {} static class R { static bool IsRetryable() => false; }\nclass C : SafeHandle { void F() { ZeroMemory(); DangerousAddRef(); } }\n",
            ),
            (
                "sdks/python-cffi/libdagger_client.py",
                "import weakref\nclass RetryPolicy: pass\nclass CircuitBreaker: pass\ndef is_retryable(): return False\ndef f():\n    weakref.finalize(object(), lambda: None)\n    try:\n        pass\n    finally:\n        pass\n",
            ),
            (
                "sdks/wasm-browser/kernel/src/lib.rs",
                "struct RetryPolicy; struct CircuitBreaker; fn is_retryable() -> bool { false }\nconst MAX_INPUT_BYTES: usize = 1024; const MAX_DEPTH: usize = 16;\n",
            ),
            (
                "sdks/blood/src/client.blood",
                "struct RetryPolicy {}\nstruct CircuitBreaker {}\nfn is_retryable(c: i32) -> bool { false }\nlinear struct Client { priv id: u64 }\nfn zero() { std.mem.volatile_zero() }\n",
            ),
            (
                "sdks/blood/csrc/cabi_shim.c",
                "static void dagger_secure_zero(void *ptr, size_t len) { (void)ptr; (void)len; }\n",
            ),
            (
                "third_party/vendor-rust/.cargo/config.toml",
                "[net]\noffline = true\ngit-fetch-with-cli = false\n",
            ),
        ];

        for (rel, body) in files {
            let p = tmp.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
        }

        let report = audit(&tmp).unwrap();
        assert_eq!(report.sdks_checked, SDK_SPECS.len());
        assert!(report.failures.is_empty());

        fs::write(
            tmp.join("sdks/zig/src/dagger.zig"),
            "fn f() void { errdefer {}; secureZero(); }\n",
        )
        .unwrap();
        assert!(audit(&tmp).is_err());

        fs::write(
            tmp.join("sdks/zig/src/dagger.zig"),
            "const RetryPolicy = struct {}; const CircuitBreaker = struct {}; fn isRetryable() bool { return false; }\nfn f() void { errdefer {}; secureZero(); }\n",
        )
        .unwrap();
        fs::write(
            tmp.join("third_party/vendor-rust/.cargo/config.toml"),
            "[net]\noffline = true\n",
        )
        .unwrap();
        assert!(audit(&tmp).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
