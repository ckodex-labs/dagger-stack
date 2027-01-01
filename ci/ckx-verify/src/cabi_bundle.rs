#![forbid(unsafe_code)]
//! Multi-platform C11 ABI release bundle packager & verifier (`cabi-bundle`).
//!
//! Packages compiled Zone `Z2` native libraries (Rust `libdagger-ffi`, optional Zig
//! `libdagger-zig`) together with root `LICENSE`, `NOTICE`, and frozen Zone `Z0` ABI
//! headers (`specs/abi/dagger.h`, `specs/abi/libdagger.map`) into deterministic
//! per-platform `.tar.gz` archives signed with FIPS 204 `ML-DSA-87`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::sdk_assurance::write_deterministic_tar_gz;
use crate::signing::{SigningOptions, VerifyOptions};
use crate::{
    git_commit_and_clean, parse_sha384sums, read_release_version, resolve_source_date_epoch,
    sha256_hex, sha384_hex, walk_files,
};

const BUNDLE_SCHEMA: &str = "ckodex.dagger.cabi-bundle.v1";
const ALLOWED_PLATFORMS: &[&str] = &[
    "linux-x86_64",
    "linux-arm64",
    "darwin-arm64",
    "windows-x86_64",
];

const ELF_MACHINE_X86_64: u16 = 0x3e;
const ELF_MACHINE_AARCH64: u16 = 0xb7;

#[derive(Debug, Clone)]
pub struct CabiBundleInputs {
    pub platform: String,
    pub rust_dir: Option<PathBuf>,
    pub rust_soname: Option<PathBuf>,
    pub zig_dir: Option<PathBuf>,
    pub zig_soname: Option<PathBuf>,
    pub zig_optional: bool,
}

fn validate_platform(platform: &str) -> Result<(), String> {
    if ALLOWED_PLATFORMS.contains(&platform) {
        Ok(())
    } else {
        Err(format!(
            "unsupported platform '{platform}' (expected one of: {})",
            ALLOWED_PLATFORMS.join(", ")
        ))
    }
}

fn expected_elf_machine(platform: &str) -> Result<u16, String> {
    match platform {
        "linux-x86_64" => Ok(ELF_MACHINE_X86_64),
        "linux-arm64" => Ok(ELF_MACHINE_AARCH64),
        other => Err(format!("no ELF e_machine mapping for platform '{other}'")),
    }
}

fn validate_elf_magic(path: &Path, expected_machine: u16) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    if bytes.len() < 20 {
        return Err(format!(
            "file '{}' too short ({} bytes) for ELF64 header",
            path.display(),
            bytes.len()
        ));
    }
    if &bytes[..4] != b"\x7fELF" {
        return Err(format!(
            "expected ELF binary magic (\\x7fELF) in '{}'",
            path.display()
        ));
    }
    if bytes[4] != 2 {
        return Err(format!(
            "expected ELF64 (EI_CLASS=2) in '{}', got {}",
            path.display(),
            bytes[4]
        ));
    }
    if bytes[5] != 1 {
        return Err(format!(
            "expected little-endian ELF (EI_DATA=1) in '{}', got {}",
            path.display(),
            bytes[5]
        ));
    }
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if machine != expected_machine {
        return Err(format!(
            "ELF e_machine mismatch in '{}': expected 0x{expected_machine:04x}, got 0x{machine:04x}",
            path.display()
        ));
    }
    Ok(())
}

fn validate_macho_magic(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    if bytes.len() < 4 {
        return Err(format!(
            "file '{}' too short to be Mach-O binary",
            path.display()
        ));
    }
    let m = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let ok = matches!(
        m,
        [0xfe, 0xed, 0xfa, 0xcf]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
    );
    if !ok {
        return Err(format!(
            "expected Mach-O 64/fat magic in '{}'",
            path.display()
        ));
    }
    Ok(())
}

fn validate_pe_magic(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    if bytes.len() < 2 || &bytes[..2] != b"MZ" {
        return Err(format!("expected PE/MZ magic in '{}'", path.display()));
    }
    Ok(())
}

fn manifest_filename(platform: &str) -> String {
    format!("CABI_BUNDLE_MANIFEST-{platform}.json")
}

fn sig_filename(platform: &str) -> String {
    format!("CABI_BUNDLE_MANIFEST-{platform}.sig.json")
}

fn root_filename(platform: &str) -> String {
    format!("cabi-{platform}-trusted-root.json")
}

fn push_required_file(
    path: &Path,
    archive_path: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!(
            "missing required artifact '{}' for '{archive_path}'",
            path.display()
        ));
    }
    out.push((archive_path.to_string(), path.to_path_buf()));
    Ok(())
}

fn push_optional_file(path: &Path, archive_path: &str, out: &mut Vec<(String, PathBuf)>) {
    if path.is_file() {
        out.push((archive_path.to_string(), path.to_path_buf()));
    }
}

type CollectedEntries = (Vec<(String, PathBuf)>, Vec<&'static str>);

fn collect_platform_entries(
    root: &Path,
    inputs: &CabiBundleInputs,
) -> Result<CollectedEntries, String> {
    let platform = inputs.platform.as_str();
    let prefix = format!("cabi-{platform}");
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let mut backends: Vec<&'static str> = Vec::new();

    // Always include legal files and frozen Zone Z0 ABI definitions.
    push_required_file(
        &root.join("LICENSE"),
        &format!("{prefix}/LICENSE"),
        &mut entries,
    )?;
    push_required_file(
        &root.join("NOTICE"),
        &format!("{prefix}/NOTICE"),
        &mut entries,
    )?;
    push_required_file(
        &root.join("specs/abi/dagger.h"),
        &format!("{prefix}/abi/dagger.h"),
        &mut entries,
    )?;
    push_required_file(
        &root.join("specs/abi/libdagger.map"),
        &format!("{prefix}/abi/libdagger.map"),
        &mut entries,
    )?;

    match platform {
        "linux-x86_64" | "linux-arm64" => {
            let expected_machine = expected_elf_machine(platform)?;
            let rust_dir = inputs
                .rust_dir
                .clone()
                .unwrap_or_else(|| root.join("client-core/rust/target-cabi/debug"));
            let rust_soname = inputs.rust_soname.clone().ok_or_else(|| {
                format!("{platform} requires --rust-soname <path/libdagger.so.1>")
            })?;
            validate_elf_magic(&rust_soname, expected_machine)?;
            push_required_file(
                &rust_soname,
                &format!("{prefix}/rust/libdagger.so.1"),
                &mut entries,
            )?;
            push_required_file(
                &rust_dir.join("liblibdagger_ffi.a"),
                &format!("{prefix}/rust/liblibdagger_ffi.a"),
                &mut entries,
            )?;
            push_optional_file(
                &rust_dir.join("liblibdagger_ffi.so"),
                &format!("{prefix}/rust/liblibdagger_ffi.so"),
                &mut entries,
            );
            backends.push("rust");

            let zig_dir = inputs
                .zig_dir
                .clone()
                .unwrap_or_else(|| root.join("client-core/zig/libdagger-zig/zig-out/lib"));
            let zig_soname_opt = inputs.zig_soname.clone();
            if let Some(zig_soname) = zig_soname_opt {
                validate_elf_magic(&zig_soname, expected_machine)?;
                push_required_file(
                    &zig_soname,
                    &format!("{prefix}/zig/libdagger.so.1"),
                    &mut entries,
                )?;
                push_required_file(
                    &zig_dir.join("libdagger_zig.a"),
                    &format!("{prefix}/zig/libdagger_zig.a"),
                    &mut entries,
                )?;
                push_optional_file(
                    &zig_dir.join("libdagger_zig.so"),
                    &format!("{prefix}/zig/libdagger_zig.so"),
                    &mut entries,
                );
                backends.push("zig");
            } else if !inputs.zig_optional {
                return Err(format!(
                    "{platform} requires --zig-soname <path/libdagger.so.1> (or --zig-optional)"
                ));
            }
        }
        "darwin-arm64" => {
            let rust_dir = inputs
                .rust_dir
                .clone()
                .unwrap_or_else(|| root.join("client-core/rust/target-cabi/debug"));
            let rust_dylib = rust_dir.join("liblibdagger_ffi.dylib");
            validate_macho_magic(&rust_dylib)?;
            push_required_file(
                &rust_dylib,
                &format!("{prefix}/rust/liblibdagger_ffi.dylib"),
                &mut entries,
            )?;
            push_required_file(
                &rust_dir.join("liblibdagger_ffi.a"),
                &format!("{prefix}/rust/liblibdagger_ffi.a"),
                &mut entries,
            )?;
            backends.push("rust");

            let zig_dir = inputs
                .zig_dir
                .clone()
                .unwrap_or_else(|| root.join("client-core/zig/libdagger-zig/zig-out/lib"));
            let zig_dylib = zig_dir.join("libdagger_zig.dylib");
            if zig_dylib.is_file() {
                validate_macho_magic(&zig_dylib)?;
                push_required_file(
                    &zig_dylib,
                    &format!("{prefix}/zig/libdagger_zig.dylib"),
                    &mut entries,
                )?;
                push_required_file(
                    &zig_dir.join("libdagger_zig.a"),
                    &format!("{prefix}/zig/libdagger_zig.a"),
                    &mut entries,
                )?;
                backends.push("zig");
            } else if !inputs.zig_optional {
                return Err(format!(
                    "darwin-arm64 requires '{}' (or pass --zig-optional)",
                    zig_dylib.display()
                ));
            }
        }
        "windows-x86_64" => {
            let rust_dir = inputs
                .rust_dir
                .clone()
                .unwrap_or_else(|| root.join("client-core/rust/target-cabi/debug"));
            let rust_dll = rust_dir.join("libdagger_ffi.dll");
            validate_pe_magic(&rust_dll)?;
            push_required_file(
                &rust_dll,
                &format!("{prefix}/rust/libdagger_ffi.dll"),
                &mut entries,
            )?;
            let mut found_rust_lib = false;
            for name in [
                "libdagger_ffi.dll.lib",
                "libdagger_ffi.lib",
                "liblibdagger_ffi.dll.a",
                "liblibdagger_ffi.a",
            ] {
                let cand = rust_dir.join(name);
                if cand.is_file() {
                    entries.push((format!("{prefix}/rust/{name}"), cand));
                    found_rust_lib = true;
                }
            }
            if !found_rust_lib {
                return Err(format!(
                    "windows-x86_64 requires at least one Rust import/static lib in '{}' (libdagger_ffi.dll.lib, libdagger_ffi.lib, liblibdagger_ffi.dll.a, or liblibdagger_ffi.a)",
                    rust_dir.display()
                ));
            }
            backends.push("rust");

            if let Some(zig_dir) = &inputs.zig_dir {
                let zig_dll = zig_dir.join("dagger_zig.dll");
                if zig_dll.is_file() {
                    validate_pe_magic(&zig_dll)?;
                    push_required_file(
                        &zig_dll,
                        &format!("{prefix}/zig/dagger_zig.dll"),
                        &mut entries,
                    )?;
                    for name in [
                        "dagger_zig.dll.lib",
                        "dagger_zig.lib",
                        "libdagger_zig.dll.a",
                        "libdagger_zig.a",
                    ] {
                        let cand = zig_dir.join(name);
                        if cand.is_file() {
                            entries.push((format!("{prefix}/zig/{name}"), cand));
                        }
                    }
                    backends.push("zig");
                } else if !inputs.zig_optional {
                    return Err(format!(
                        "windows-x86_64 requires '{}' (or pass --zig-optional)",
                        zig_dll.display()
                    ));
                }
            } else if !inputs.zig_optional {
                return Err(
                    "windows-x86_64 requires --zig-dir <dir> containing dagger_zig.dll (or --zig-optional)"
                        .to_string(),
                );
            }
        }
        other => return Err(format!("unsupported platform '{other}'")),
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((entries, backends))
}

/// Builds and signs a deterministic per-platform C11 ABI release bundle.
pub fn build_cabi_bundle_with_options(
    root: &Path,
    out_dir: &Path,
    inputs: &CabiBundleInputs,
    opts: &SigningOptions,
) -> Result<(), String> {
    validate_platform(&inputs.platform)?;
    let platform = inputs.platform.as_str();
    let version = read_release_version(root)?;
    let epoch = resolve_source_date_epoch(root);
    let (git_commit, git_tree_clean) = git_commit_and_clean(root)?;
    if opts.require_clean_tree && !git_tree_clean {
        return Err(
            "refusing to build C ABI bundle with dirty git working tree (--require-clean-tree)"
                .to_string(),
        );
    }

    let (entries, backends) = collect_platform_entries(root, inputs)?;
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).map_err(|e| format!("clean '{}': {e}", out_dir.display()))?;
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir '{}': {e}", out_dir.display()))?;

    let archive_name = format!("ckodex-cabi-{platform}-{version}.tar.gz");
    let archive_bytes = write_deterministic_tar_gz(&entries, epoch, &out_dir.join(&archive_name))?;
    let archive_sha256 = sha256_hex(&archive_bytes);
    let archive_sha384 = sha384_hex(&archive_bytes);

    let mut file_records = Vec::with_capacity(entries.len());
    for (rel, path) in &entries {
        let data = fs::read(path).map_err(|e| format!("read '{}': {e}", path.display()))?;
        file_records.push(json!({
            "path": rel,
            "size_bytes": data.len(),
            "sha256": sha256_hex(&data),
            "sha384": sha384_hex(&data),
        }));
    }

    let mut abi_headers = BTreeMap::new();
    for rel in ["specs/abi/dagger.h", "specs/abi/libdagger.map"] {
        let data = fs::read(root.join(rel)).map_err(|e| format!("read '{rel}': {e}"))?;
        abi_headers.insert(rel.to_string(), sha384_hex(&data));
    }

    let mut manifest = json!({
        "schema": BUNDLE_SCHEMA,
        "release_version": version,
        "platform": platform,
        "git_commit": git_commit,
        "git_tree_clean": git_tree_clean,
        "source_date_epoch": epoch,
        "abi_version": "LIBDAGGER_1.2",
        "abi_headers": abi_headers,
        "backends": backends,
        "archive": archive_name,
        "size_bytes": archive_bytes.len(),
        "sha256": archive_sha256,
        "sha384": archive_sha384,
        "file_count": entries.len(),
        "files": file_records,
        "signature_mode": match opts.signer {
            crate::signing::ReleaseSigner::Ephemeral => "local-ephemeral",
            crate::signing::ReleaseSigner::TransparencyExternal { .. } => "durable-transparency-mldsa87",
        },
    });
    if let crate::signing::ReleaseSigner::TransparencyExternal { pub_key_path, .. } = &opts.signer {
        let pk_raw = crate::signing::load_mldsa87_pubkey(pub_key_path)?;
        manifest["signer_pubkey_sha384"] = Value::String(sha384_hex(&pk_raw));
        manifest["signer_key_id"] =
            Value::String(crate::signing::transparency_key_id(pub_key_path)?);
    }

    let m_name = manifest_filename(platform);
    let s_name = sig_filename(platform);
    let r_name = root_filename(platform);

    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    fs::write(out_dir.join(&m_name), &manifest_bytes)
        .map_err(|e| format!("write '{m_name}': {e}"))?;

    let prefix = format!("registry.internal.corp/cabi/ckodex-cabi-{platform}");
    let sig_arts = crate::signing::sign_manifest_bundle(
        "spiffe://ckodex.internal/ci/signer/cabi-bundle",
        &prefix,
        &manifest_bytes,
        &opts.signer,
    )?;
    let sig_bytes = serde_json::to_vec_pretty(&sig_arts.sig_bundle)
        .map_err(|e| format!("serialize signature bundle: {e}"))?;
    fs::write(out_dir.join(&s_name), &sig_bytes).map_err(|e| format!("write '{s_name}': {e}"))?;
    let root_bytes = serde_json::to_vec_pretty(&sig_arts.trusted_root)
        .map_err(|e| format!("serialize trusted root: {e}"))?;
    fs::write(out_dir.join(&r_name), &root_bytes).map_err(|e| format!("write '{r_name}': {e}"))?;

    let mut sums = vec![
        (archive_sha384, archive_name.clone()),
        (sha384_hex(&manifest_bytes), m_name),
        (sha384_hex(&sig_bytes), s_name),
        (sha384_hex(&root_bytes), r_name),
    ];
    sums.sort_by(|a, b| a.1.cmp(&b.1));
    let mut sums_text = String::new();
    for (h, name) in &sums {
        sums_text.push_str(&format!("{h}  {name}\n"));
    }
    fs::write(out_dir.join("SHA384SUMS"), sums_text)
        .map_err(|e| format!("write SHA384SUMS: {e}"))?;

    println!(
        "CABI BUNDLE BUILT: platform={platform}, version={version}, backends={backends:?}, files={}, archive={archive_name} -> {}",
        entries.len(),
        out_dir.display()
    );
    Ok(())
}

/// Verifies a packaged per-platform C11 ABI release bundle fail-closed.
pub fn verify_cabi_bundle_with_options(
    dir: &Path,
    platform: &str,
    opts: &VerifyOptions,
) -> Result<(), String> {
    validate_platform(platform)?;
    let m_name = manifest_filename(platform);
    let s_name = sig_filename(platform);
    let r_name = root_filename(platform);

    let manifest_bytes =
        fs::read(dir.join(&m_name)).map_err(|e| format!("read '{m_name}': {e}"))?;
    let manifest: Value =
        serde_json::from_slice(&manifest_bytes).map_err(|e| format!("parse '{m_name}': {e}"))?;
    if manifest["schema"].as_str() != Some(BUNDLE_SCHEMA) {
        return Err(format!("unexpected schema in '{m_name}'"));
    }
    if manifest["platform"].as_str() != Some(platform) {
        return Err(format!(
            "platform mismatch in '{m_name}': expected '{platform}'"
        ));
    }
    if opts.require_clean_tree && manifest["git_tree_clean"].as_bool() != Some(true) {
        return Err(format!(
            "'{m_name}' git_tree_clean is not true (--require-clean-tree)"
        ));
    }

    let archive_name = manifest["archive"]
        .as_str()
        .ok_or_else(|| format!("missing 'archive' field in '{m_name}'"))?;
    let archive_bytes =
        fs::read(dir.join(archive_name)).map_err(|e| format!("read '{archive_name}': {e}"))?;
    let got256 = sha256_hex(&archive_bytes);
    let got384 = sha384_hex(&archive_bytes);
    if manifest["sha256"].as_str() != Some(got256.as_str())
        || manifest["sha384"].as_str() != Some(got384.as_str())
    {
        return Err(format!("digest mismatch for '{archive_name}'"));
    }

    // Verify required legal & ABI header entries are recorded in the manifest.
    let prefix = format!("cabi-{platform}");
    let recorded_paths: BTreeSet<&str> = manifest["files"]
        .as_array()
        .ok_or_else(|| format!("missing 'files' array in '{m_name}'"))?
        .iter()
        .filter_map(|v| v["path"].as_str())
        .collect();
    for req_suffix in ["LICENSE", "NOTICE", "abi/dagger.h", "abi/libdagger.map"] {
        let req = format!("{prefix}/{req_suffix}");
        if !recorded_paths.contains(req.as_str()) {
            return Err(format!("'{m_name}' missing required entry '{req}'"));
        }
    }

    let sig_bytes = fs::read(dir.join(&s_name)).map_err(|e| format!("read '{s_name}': {e}"))?;
    let root_bytes = fs::read(dir.join(&r_name)).map_err(|e| format!("read '{r_name}': {e}"))?;
    let expected_ref = format!(
        "registry.internal.corp/cabi/ckodex-cabi-{platform}@sha256:{}",
        sha256_hex(&manifest_bytes)
    );
    crate::signing::verify_manifest_signature(
        &expected_ref,
        &sig_bytes,
        &root_bytes,
        opts.trusted_pub_key.as_deref(),
    )
    .map_err(|e| format!("cabi bundle {e}"))?;

    let mut expected_sums: BTreeMap<String, String> = BTreeMap::new();
    expected_sums.insert(archive_name.to_string(), got384);
    expected_sums.insert(m_name, sha384_hex(&manifest_bytes));
    expected_sums.insert(s_name, sha384_hex(&sig_bytes));
    expected_sums.insert(r_name, sha384_hex(&root_bytes));

    let sums_raw = fs::read_to_string(dir.join("SHA384SUMS")).map_err(|e| e.to_string())?;
    let seen = parse_sha384sums(&sums_raw)?;
    if seen != expected_sums {
        return Err("SHA384SUMS mismatch against verified C ABI bundle contents".to_string());
    }

    let mut disk_files = Vec::new();
    walk_files(dir, &[], &mut disk_files)?;
    let mut expected_disk: BTreeSet<String> = expected_sums.keys().cloned().collect();
    expected_disk.insert("SHA384SUMS".to_string());
    let actual_disk: BTreeSet<String> = disk_files
        .iter()
        .map(|p| crate::rel_posix(dir, p))
        .collect();
    if actual_disk != expected_disk {
        let extra: Vec<&String> = actual_disk.difference(&expected_disk).collect();
        let missing: Vec<&String> = expected_disk.difference(&actual_disk).collect();
        return Err(format!(
            "C ABI bundle directory contents mismatch: extra={extra:?}, missing={missing:?}"
        ));
    }

    println!("CABI BUNDLE VERIFIED: platform={platform}, archive={archive_name}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    fn write_bytes(path: &Path, data: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn fake_elf64_le(machine: u16, tag: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 20];
        buf[..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf.extend_from_slice(tag);
        buf
    }

    #[test]
    fn cabi_bundle_builds_verifies_and_rejects_tamper_for_all_platforms() {
        let root = default_repo_root();
        let base = crate::unique_temp_dir("ckx-cabi-bundle-test");
        let _ = fs::remove_dir_all(&base);

        // 1. linux-x86_64
        let lx_rust = base.join("lx-rust");
        let lx_zig = base.join("lx-zig");
        let lx_rust_so = lx_rust.join("libdagger.so.1");
        let lx_zig_so = lx_zig.join("libdagger.so.1");
        write_bytes(&lx_rust_so, &fake_elf64_le(ELF_MACHINE_X86_64, b"rust"));
        write_bytes(&lx_rust.join("liblibdagger_ffi.a"), b"!<arch>\nrust");
        write_bytes(&lx_zig_so, &fake_elf64_le(ELF_MACHINE_X86_64, b"zig"));
        write_bytes(&lx_zig.join("libdagger_zig.a"), b"!<arch>\nzig");

        let lx_out = base.join("out-linux");
        let lx_in = CabiBundleInputs {
            platform: "linux-x86_64".to_string(),
            rust_dir: Some(lx_rust.clone()),
            rust_soname: Some(lx_rust_so.clone()),
            zig_dir: Some(lx_zig.clone()),
            zig_soname: Some(lx_zig_so.clone()),
            zig_optional: false,
        };
        build_cabi_bundle_with_options(&root, &lx_out, &lx_in, &SigningOptions::default()).unwrap();
        verify_cabi_bundle_with_options(&lx_out, "linux-x86_64", &VerifyOptions::default())
            .unwrap();

        // Wrong binary magic (Mach-O fed to linux-x86_64) must fail closed.
        let bad_so = base.join("bad.so.1");
        write_bytes(&bad_so, &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]);
        let mut bad_in = lx_in.clone();
        bad_in.rust_soname = Some(bad_so);
        assert!(
            build_cabi_bundle_with_options(
                &root,
                &base.join("out-bad"),
                &bad_in,
                &SigningOptions::default()
            )
            .is_err()
        );

        // Wrong ELF architecture (aarch64 fed to linux-x86_64) must fail closed.
        let arm_so = base.join("arm.so.1");
        write_bytes(&arm_so, &fake_elf64_le(ELF_MACHINE_AARCH64, b"arm"));
        let mut wrong_arch_x86 = lx_in.clone();
        wrong_arch_x86.rust_soname = Some(arm_so);
        assert!(
            build_cabi_bundle_with_options(
                &root,
                &base.join("out-wrong-arch-x86"),
                &wrong_arch_x86,
                &SigningOptions::default()
            )
            .is_err()
        );

        // 1b. linux-arm64
        let la_rust = base.join("la-rust");
        let la_zig = base.join("la-zig");
        let la_rust_so = la_rust.join("libdagger.so.1");
        let la_zig_so = la_zig.join("libdagger.so.1");
        write_bytes(&la_rust_so, &fake_elf64_le(ELF_MACHINE_AARCH64, b"rust"));
        write_bytes(&la_rust.join("liblibdagger_ffi.a"), b"!<arch>\nrust");
        write_bytes(&la_zig_so, &fake_elf64_le(ELF_MACHINE_AARCH64, b"zig"));
        write_bytes(&la_zig.join("libdagger_zig.a"), b"!<arch>\nzig");

        let la_out = base.join("out-linux-arm64");
        let la_in = CabiBundleInputs {
            platform: "linux-arm64".to_string(),
            rust_dir: Some(la_rust),
            rust_soname: Some(la_rust_so),
            zig_dir: Some(la_zig),
            zig_soname: Some(la_zig_so),
            zig_optional: false,
        };
        build_cabi_bundle_with_options(&root, &la_out, &la_in, &SigningOptions::default()).unwrap();
        verify_cabi_bundle_with_options(&la_out, "linux-arm64", &VerifyOptions::default()).unwrap();

        // Wrong ELF architecture (x86_64 fed to linux-arm64) must fail closed.
        let mut wrong_arch_arm = la_in.clone();
        wrong_arch_arm.rust_soname = Some(lx_rust_so);
        assert!(
            build_cabi_bundle_with_options(
                &root,
                &base.join("out-wrong-arch-arm"),
                &wrong_arch_arm,
                &SigningOptions::default()
            )
            .is_err()
        );

        // Tampered manifest must fail verification.
        let m_path = lx_out.join("CABI_BUNDLE_MANIFEST-linux-x86_64.json");
        let orig_m = fs::read_to_string(&m_path).unwrap();
        fs::write(&m_path, orig_m.replace("LIBDAGGER_1.2", "LIBDAGGER_9.9")).unwrap();
        assert!(
            verify_cabi_bundle_with_options(&lx_out, "linux-x86_64", &VerifyOptions::default())
                .is_err()
        );
        fs::write(&m_path, orig_m).unwrap();
        verify_cabi_bundle_with_options(&lx_out, "linux-x86_64", &VerifyOptions::default())
            .unwrap();

        // 2. darwin-arm64
        let mac_rust = base.join("mac-rust");
        let mac_zig = base.join("mac-zig");
        write_bytes(
            &mac_rust.join("liblibdagger_ffi.dylib"),
            &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0],
        );
        write_bytes(&mac_rust.join("liblibdagger_ffi.a"), b"!<arch>\nrust");
        write_bytes(
            &mac_zig.join("libdagger_zig.dylib"),
            &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0],
        );
        write_bytes(&mac_zig.join("libdagger_zig.a"), b"!<arch>\nzig");
        let mac_out = base.join("out-darwin");
        build_cabi_bundle_with_options(
            &root,
            &mac_out,
            &CabiBundleInputs {
                platform: "darwin-arm64".to_string(),
                rust_dir: Some(mac_rust),
                rust_soname: None,
                zig_dir: Some(mac_zig),
                zig_soname: None,
                zig_optional: false,
            },
            &SigningOptions::default(),
        )
        .unwrap();
        verify_cabi_bundle_with_options(&mac_out, "darwin-arm64", &VerifyOptions::default())
            .unwrap();

        // 3. windows-x86_64 (rust-only with --zig-optional)
        let win_rust = base.join("win-rust");
        write_bytes(&win_rust.join("libdagger_ffi.dll"), b"MZ\x90\x00pe");
        write_bytes(&win_rust.join("libdagger_ffi.dll.lib"), b"!<arch>\nimp");
        let win_out = base.join("out-win");
        build_cabi_bundle_with_options(
            &root,
            &win_out,
            &CabiBundleInputs {
                platform: "windows-x86_64".to_string(),
                rust_dir: Some(win_rust),
                rust_soname: None,
                zig_dir: None,
                zig_soname: None,
                zig_optional: true,
            },
            &SigningOptions::default(),
        )
        .unwrap();
        verify_cabi_bundle_with_options(&win_out, "windows-x86_64", &VerifyOptions::default())
            .unwrap();
        let win_m: Value = serde_json::from_slice(
            &fs::read(win_out.join("CABI_BUNDLE_MANIFEST-windows-x86_64.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(win_m["backends"], json!(["rust"]));

        // Unsupported platform must fail closed.
        assert!(
            verify_cabi_bundle_with_options(&win_out, "freebsd-riscv64", &VerifyOptions::default())
                .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
