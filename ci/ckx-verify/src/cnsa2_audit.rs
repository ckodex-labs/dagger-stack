//! Active CNSA 2.0 Supply-Chain & Crypto Audit Gate (Zone Z0).

use std::fs;
use std::path::Path;

use regex::Regex;

use crate::{
    RUST_WORKSPACES, rel_posix, run_cmd_checked, strip_rust_cfg_test_blocks, strip_zig_test_blocks,
    walk_files,
};

const BANNED_ACTIVE_CRATES: &[&str] = &[
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "p256",
    "x-wing",
    "ring",
    "libseccomp-sys",
];

const LOCKFILE_HARD_BAN: &[&str] = &[
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "p256",
    "x-wing",
    "libseccomp-sys",
];

const GO_BANNED_PATTERNS: &[&str] = &[
    "crypto/ed25519",
    "elliptic.p256",
    "ecdh.x25519",
    "ecdh.p256",
    "tls.versiontls12",
    "tls.x25519",
    "tls.curvep256",
    "tls.x25519mlkem768",
];

const POLYGLOT_BANNED_PATTERNS: &[&str] = &[
    "PROTOCOL_TLSv1_2",
    "TLSVersion.TLSv1_2",
    "SslProtocols.Tls12",
    "TLSv1.2",
    "Tls12",
    "ed25519",
    "secp256r1",
    "prime256v1",
    "nistP256",
    "x25519",
    "ES256",
    "EdDSA",
];

const ACTIVE_PRIMITIVE_BANS: &[&str] = &[
    "pkcs_ecdsa_p256",
    "pkcs_ed25519",
    "protocolversion::tlsv1_2",
    "tls1_2_version",
    "namedgroup::x25519",
    "namedgroup::secp256r1",
    "kx_group::x25519",
    "kx_group::secp256r1",
    "kx_group::x25519mlkem768",
    "x25519mlkem768",
    "secp256r1mlkem768",
    "tls13_aes_128_gcm_sha256",
    "tls13_chacha20_poly1305_sha256",
    "ed25519_dalek",
    "x25519_dalek",
    "curve25519_dalek",
    "p256::",
    "std.crypto.sign.ed25519",
    "std.crypto.dh.x25519",
    "std.crypto.ecc.p256",
    "std.crypto.sign.ecdsa.ecdsap256",
    "nid_x9_62_prime256v1",
    "nid_ed25519",
    "nid_x25519",
    "evp_pkey_ed25519",
    "evp_pkey_x25519",
];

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
    "__pycache__",
    "node_modules",
    ".git",
];

fn audit_rust_graphs(root: &Path) -> Result<usize, String> {
    let standalone = std::env::var("AIRGAP_STANDALONE").as_deref() == Ok("1")
        || !root
            .join("../ckodex-libcontainer/crates/ckx-container/Cargo.toml")
            .is_file();
    let mut audited = 0usize;
    for ws in RUST_WORKSPACES {
        if standalone && *ws == "runtime/rust" {
            println!(
                "CNSA 2.0 AUDIT NOTE: skipping {ws} (standalone mode; sibling ../ckodex-libcontainer absent)"
            );
            continue;
        }
        let ws_dir = root.join(ws);
        let out = run_cmd_checked(
            "cargo",
            &[
                "tree",
                "--offline",
                "--locked",
                "--edges",
                "normal",
                "--target",
                "all",
                "--prefix",
                "none",
            ],
            &ws_dir,
            &[],
        )?;
        for line in out.lines() {
            let pkg = line.trim().split(' ').next().unwrap_or("");
            if BANNED_ACTIVE_CRATES.contains(&pkg) {
                return Err(format!("banned active crate '{pkg}' in cargo tree of {ws}"));
            }
        }
        audited += 1;
    }
    Ok(audited)
}

fn audit_cargo_lockfiles(root: &Path) -> Result<usize, String> {
    let re = Regex::new(r#"name = "([^"]+)""#).map_err(|e| format!("lock regex: {e}"))?;
    let mut files = Vec::new();
    walk_files(
        root,
        &[
            "target",
            "target-cabi",
            "target-wasm",
            ".win-target",
            ".build",
            "third_party",
            ".git",
        ],
        &mut files,
    )?;
    let mut count = 0usize;
    for path in files {
        if path.file_name().and_then(|n| n.to_str()) != Some("Cargo.lock") {
            continue;
        }
        count += 1;
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("read '{}': {e}", rel_posix(root, &path)))?;
        for cap in re.captures_iter(&text) {
            let name = cap.get(1).map_or("", |m| m.as_str());
            if LOCKFILE_HARD_BAN.contains(&name) {
                return Err(format!(
                    "hard-banned crate '{name}' present in {}",
                    rel_posix(root, &path)
                ));
            }
        }
    }
    Ok(count)
}

fn audit_go_sources(root: &Path) -> Result<usize, String> {
    let mut go_files = Vec::new();
    walk_files(&root.join("sdks/go-purego"), SKIP_DIRS, &mut go_files)?;
    walk_files(&root.join("ci/modules"), SKIP_DIRS, &mut go_files)?;
    let mut ci_count = 0usize;
    for gf in go_files {
        if gf.extension().and_then(|e| e.to_str()) != Some("go") {
            continue;
        }
        let rel = rel_posix(root, &gf);
        let text_low = fs::read_to_string(&gf)
            .map_err(|e| format!("read '{rel}': {e}"))?
            .to_ascii_lowercase();
        for pat in GO_BANNED_PATTERNS {
            if text_low.contains(pat) {
                return Err(format!("banned Go crypto identifier '{pat}' in {rel}"));
            }
        }
        if rel.starts_with("ci/modules/")
            && gf.file_name().and_then(|n| n.to_str()) == Some("main.go")
        {
            ci_count += 1;
        }
        let gf_str = gf.to_string_lossy().into_owned();
        run_cmd_checked("gofmt", &["-e", &gf_str], root, &[])?;
    }
    Ok(ci_count)
}

fn audit_active_sources(root: &Path) -> Result<usize, String> {
    let mut checked = 0usize;
    for zone in ["client-core", "runtime", "sdks", "services", "ci"] {
        let mut files = Vec::new();
        walk_files(&root.join(zone), SKIP_DIRS, &mut files)?;
        for src in files {
            let rel = rel_posix(root, &src);
            if rel.split('/').any(|p| p == "tests") || rel == "ci/ckx-verify/src/cnsa2_audit.rs" {
                continue;
            }
            let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "rs" | "zig") {
                continue;
            }
            checked += 1;
            let raw = fs::read_to_string(&src).map_err(|e| format!("read '{rel}': {e}"))?;
            let active_low = if ext == "rs" {
                strip_rust_cfg_test_blocks(&raw)
            } else {
                strip_zig_test_blocks(&raw)
            }
            .to_ascii_lowercase();
            for pat in ACTIVE_PRIMITIVE_BANS {
                if active_low.contains(pat) {
                    return Err(format!(
                        "banned active primitive '{pat}' in production source {rel}"
                    ));
                }
            }
        }
    }
    Ok(checked)
}

fn audit_polyglot_active_sources(root: &Path) -> Result<usize, String> {
    let mut checked = 0usize;
    for zone in ["sdks", "services", "ci"] {
        let mut files = Vec::new();
        walk_files(&root.join(zone), SKIP_DIRS, &mut files)?;
        for src in files {
            let rel = rel_posix(root, &src);
            if rel.split('/').any(|p| p == "Tests" || p == "tests") {
                continue;
            }
            let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "swift" | "cs" | "py" | "mjs") {
                continue;
            }
            let name = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with("test_") || name.ends_with("_test.py") {
                continue;
            }
            checked += 1;
            let raw = fs::read_to_string(&src).map_err(|e| format!("read '{rel}': {e}"))?;
            let mut in_tls12_preset = false;
            let mut preset_depth: i32 = 0;
            let active: String = raw
                .lines()
                .filter(|line| {
                    let t = line.trim_start();
                    if t.starts_with('#') || t.starts_with("//") {
                        return false;
                    }
                    if name == "cockpit.mjs" {
                        if !in_tls12_preset && t.starts_with("\"crypto-tls12\": {") {
                            in_tls12_preset = true;
                            preset_depth = 1;
                            return false;
                        }
                        if in_tls12_preset {
                            for ch in t.chars() {
                                if ch == '{' {
                                    preset_depth += 1;
                                } else if ch == '}' {
                                    preset_depth -= 1;
                                }
                            }
                            if preset_depth <= 0 {
                                in_tls12_preset = false;
                            }
                            return false;
                        }
                    }
                    true
                })
                .collect::<Vec<_>>()
                .join("\n");
            for pat in POLYGLOT_BANNED_PATTERNS {
                if active.contains(pat) {
                    return Err(format!("banned active polyglot primitive '{pat}' in {rel}"));
                }
            }
        }
    }
    Ok(checked)
}

pub fn run(root: &Path) -> Result<(), String> {
    let ws = audit_rust_graphs(root)?;
    let locks = audit_cargo_lockfiles(root)?;
    let ci_mods = audit_go_sources(root)?;
    let active_src = audit_active_sources(root)?;
    let poly_src = audit_polyglot_active_sources(root)?;
    println!(
        "CNSA 2.0 SUPPLY-CHAIN AUDIT PASSED: rust_workspaces={ws}, lockfiles={locks}, go_ci_modules={ci_mods}, active_sources_checked={active_src}, polyglot_sources_checked={poly_src}, active_banned_deps=0, active_banned_primitives=0"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_seeded_case_insensitive_crypto_spellings() {
        for sample in [
            "let _ = kx_group::X25519;",
            "const k = std.crypto.sign.Ed25519.keyPair();",
            "tls.CurveP256",
            "tls.X25519",
        ] {
            let low = sample.to_ascii_lowercase();
            let hit = ACTIVE_PRIMITIVE_BANS
                .iter()
                .chain(GO_BANNED_PATTERNS.iter())
                .any(|p| low.contains(p));
            assert!(hit, "expected banned pattern match for '{sample}'");
        }
    }
}
