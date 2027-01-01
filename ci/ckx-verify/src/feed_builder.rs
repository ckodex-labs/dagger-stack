#![forbid(unsafe_code)]
//! Static, deterministic, ML-DSA-87-signed multi-ecosystem SDK package feed builder (`feed-build`).
//!
//! Generates a self-contained static site directory suitable for GitHub Pages or air-gapped HTTP
//! mirrors containing:
//! - PyPI PEP 503 Simple Index (`pypi/simple/...`, `pypi/packages/*.whl`)
//! - NuGet v3 Flat-Container Feed (`nuget/v3/index.json`, `nuget/v3/flatcontainer/...`)
//! - Cargo Sparse Registry Index (`cargo/config.json`, `cargo/crates/...`, `cargo/<p1>/<p2>/<name>`)
//! - npm / WASM package tarball & static metadata (`npm/*.tgz`, `npm/@ckodex%2Fdagger-wasm`)
//! - Optional mirrors of SDK (`sdks/`) and C ABI (`cabi/`) release archives
//! - Zero-CDN `index.html` landing page
//! - Signed `feed.json`, `feed.json.sig.json`, `trusted-root.json`, and `SHA384SUMS`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA512, digest};
use serde_json::{Map, Value, json};

use crate::sdk_assurance::write_deterministic_tar_gz;
use crate::signing::{ReleaseSigner, SigningOptions, VerifyOptions};
use crate::{
    SKIP_DIRS, copy_dir_recursive, git_commit_and_clean, parse_sha384sums, read_release_version,
    rel_posix, resolve_source_date_epoch, sha256_hex, sha384_hex, unique_temp_dir, walk_files,
};

const FEED_SCHEMA: &str = "ckodex.dagger.sdk-feed.v1";
const DOS_DATE_1980_01_01: u16 = 0x0021;
const DOS_TIME_00_00_00: u16 = 0x0000;

const INTERNAL_CARGO_CRATES: &[(&str, &str)] = &[
    ("libdagger-domain", "client-core/rust/libdagger-domain"),
    ("libdagger-adapters", "client-core/rust/libdagger-adapters"),
    ("libdagger-ffi", "client-core/rust/libdagger-ffi"),
    ("dagger-client", "sdks/rust/dagger-client"),
];

const WHEEL_PLATFORMS: &[(&str, &str, &str, &str)] = &[
    (
        "linux-x86_64",
        "py3-none-manylinux_2_28_x86_64",
        "rust/libdagger.so.1",
        "_ckodex_native/libdagger.so.1",
    ),
    (
        "linux-arm64",
        "py3-none-manylinux_2_28_aarch64",
        "rust/libdagger.so.1",
        "_ckodex_native/libdagger.so.1",
    ),
    (
        "darwin-arm64",
        "py3-none-macosx_14_0_arm64",
        "rust/liblibdagger_ffi.dylib",
        "_ckodex_native/liblibdagger_ffi.dylib",
    ),
    (
        "windows-x86_64",
        "py3-none-win_amd64",
        "rust/libdagger_ffi.dll",
        "_ckodex_native/libdagger_ffi.dll",
    ),
];

#[derive(Debug, Clone)]
pub struct FeedBuildOptions {
    pub base_url: String,
    pub release_tag: String,
    pub version: Option<String>,
    pub out_dir: PathBuf,
    pub cabi_unpacked_dir: Option<PathBuf>,
    pub sdk_dir: Option<PathBuf>,
    pub cabi_dir: Option<PathBuf>,
    pub nupkg: Option<PathBuf>,
    pub wasm_file: Option<PathBuf>,
    pub signing: SigningOptions,
}

fn sha512_bytes(data: &[u8]) -> Vec<u8> {
    digest(&SHA512, data).as_ref().to_vec()
}

fn sha1_hex(data: &[u8]) -> String {
    hex::encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref())
}

/// IEEE 802.3 CRC-32 (reflected polynomial `0xEDB88320`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn base64_encode_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = u32::from(input[i]);
        let b1 = if i + 1 < input.len() {
            u32::from(input[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            u32::from(input[i + 2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[((n >> 18) & 0x3f) as usize] as char);
        out.push(alphabet[((n >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(alphabet[((n >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(alphabet[(n & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn base64_std(input: &[u8]) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    base64_encode_alphabet(input, STD, true)
}

fn base64_url_unpadded(input: &[u8]) -> String {
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    base64_encode_alphabet(input, URL, false)
}

/// Converts a SemVer prerelease string into PEP 440 canonical form
/// (e.g., `1.0.1-rc.6` -> `1.0.1rc6`, `1.0.1-alpha.2` -> `1.0.1a2`, `1.0.1-beta.1` -> `1.0.1b1`).
pub fn semver_to_pep440(version: &str) -> String {
    let trimmed = version.trim().trim_start_matches('v');
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let Some((core, pre)) = without_build.split_once('-') else {
        return without_build.to_string();
    };
    let normalized = pre
        .replace("alpha.", "a")
        .replace("alpha", "a")
        .replace("beta.", "b")
        .replace("beta", "b")
        .replace("rc.", "rc")
        .replace('.', "");
    format!("{core}{normalized}")
}

fn is_native_lib_path(path: &str) -> bool {
    path.ends_with(".so")
        || path.ends_with(".so.1")
        || path.ends_with(".dylib")
        || path.ends_with(".dll")
}

/// Writes a deterministic stored (uncompressed) PKZIP archive.
///
/// Entries are sorted lexicographically by archive path, timestamps are fixed to
/// `1980-01-01 00:00:00`, and POSIX modes are normalized to `0o755` for native libs and `0o644`
/// for regular files.
pub fn write_deterministic_zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    sorted.sort_by_key(|(name, _)| *name);

    let mut archive = Vec::new();
    let mut central_dir = Vec::new();

    for (name, data) in &sorted {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| format!("ZIP entry name too long: '{name}'"))?;
        let data_len =
            u32::try_from(data.len()).map_err(|_| format!("ZIP entry exceeds 4 GiB: '{name}'"))?;
        let local_offset = u32::try_from(archive.len())
            .map_err(|_| format!("ZIP archive exceeds 4 GiB at '{name}'"))?;
        let crc = crc32_ieee(data);
        let mode: u32 = if is_native_lib_path(name) {
            0o100_755
        } else {
            0o100_644
        };
        let ext_attr: u32 = mode << 16;

        // Local File Header (30 bytes + filename).
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes()); // version needed to extract
        archive.extend_from_slice(&0u16.to_le_bytes()); // general purpose bit flag
        archive.extend_from_slice(&0u16.to_le_bytes()); // compression method: STORE
        archive.extend_from_slice(&DOS_TIME_00_00_00.to_le_bytes());
        archive.extend_from_slice(&DOS_DATE_1980_01_01.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&data_len.to_le_bytes());
        archive.extend_from_slice(&data_len.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(data);

        // Central Directory File Header (46 bytes + filename).
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // version made by: UNIX + 2.0
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method: STORE
        central_dir.extend_from_slice(&DOS_TIME_00_00_00.to_le_bytes());
        central_dir.extend_from_slice(&DOS_DATE_1980_01_01.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // file comment length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
        central_dir.extend_from_slice(&ext_attr.to_le_bytes()); // external file attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(archive.len())
        .map_err(|_| "ZIP central directory offset exceeds 4 GiB".to_string())?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| "ZIP central directory exceeds 4 GiB".to_string())?;
    let count =
        u16::try_from(sorted.len()).map_err(|_| "ZIP entry count exceeds u16::MAX".to_string())?;

    archive.extend_from_slice(&central_dir);

    // End of Central Directory Record (22 bytes).
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // disk number
    archive.extend_from_slice(&0u16.to_le_bytes()); // disk with cd
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&cd_size.to_le_bytes());
    archive.extend_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // comment length

    Ok(archive)
}

fn find_unpacked_native_lib(
    unpacked_root: &Path,
    platform: &str,
    rel: &str,
) -> Result<PathBuf, String> {
    let direct = unpacked_root.join(platform).join(rel);
    if direct.is_file() {
        return Ok(direct);
    }
    let nested = unpacked_root
        .join(platform)
        .join(format!("cabi-{platform}"))
        .join(rel);
    if nested.is_file() {
        return Ok(nested);
    }
    Err(format!(
        "missing native library for '{platform}': checked '{}' and '{}'",
        direct.display(),
        nested.display()
    ))
}

fn build_wheel_record(entries: &[(String, Vec<u8>)], record_path: &str) -> String {
    let mut sorted: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    sorted.sort_by_key(|(n, _)| *n);
    let mut out = String::new();
    for (name, data) in sorted {
        let dig = digest(&aws_lc_rs::digest::SHA256, data);
        let b64 = base64_url_unpadded(dig.as_ref());
        out.push_str(&format!("{name},sha256={b64},{}\n", data.len()));
    }
    out.push_str(&format!("{record_path},,\n"));
    out
}

fn build_pypi_feed(
    root: &Path,
    out_dir: &Path,
    version: &str,
    cabi_unpacked_dir: &Path,
) -> Result<Vec<String>, String> {
    let pep440 = semver_to_pep440(version);
    let py_src = fs::read(root.join("sdks/python-cffi/libdagger_client.py"))
        .map_err(|e| format!("read sdks/python-cffi/libdagger_client.py: {e}"))?;
    let license = fs::read(root.join("LICENSE")).map_err(|e| format!("read LICENSE: {e}"))?;
    let notice = fs::read(root.join("NOTICE")).map_err(|e| format!("read NOTICE: {e}"))?;

    let packages_dir = out_dir.join("pypi/packages");
    let simple_root = out_dir.join("pypi/simple");
    let simple_pkg = simple_root.join("ckodex-dagger");
    fs::create_dir_all(&packages_dir).map_err(|e| format!("mkdir pypi/packages: {e}"))?;
    fs::create_dir_all(&simple_pkg).map_err(|e| format!("mkdir pypi/simple/ckodex-dagger: {e}"))?;

    let init_py = br#""""CKODEX Dagger universal C ABI Python client."""
from pathlib import Path
from libdagger_client import *  # noqa: F401,F403

NATIVE_DIR = Path(__file__).resolve().parent.parent / "_ckodex_native"
"#;

    let dist_info = format!("ckodex_dagger-{pep440}.dist-info");
    let record_path = format!("{dist_info}/RECORD");
    let metadata = format!(
        "Metadata-Version: 2.1\n\
Name: ckodex-dagger\n\
Version: {pep440}\n\
Summary: CKODEX Dagger universal C11 ABI Python client\n\
Requires-Python: >=3.9\n\
License: Apache-2.0\n\
Classifier: License :: OSI Approved :: Apache Software License\n\
Classifier: Programming Language :: Python :: 3\n\
\n\
CKODEX Dagger universal Python client backed by the FIPS 140-3 / CNSA 2.0 C11 ABI.\n"
    );

    let mut wheel_links = Vec::new();
    let mut emitted_wheels = Vec::new();
    for &(platform, tag, src_rel, dst_rel) in WHEEL_PLATFORMS {
        let native_path = find_unpacked_native_lib(cabi_unpacked_dir, platform, src_rel)?;
        let native_bytes =
            fs::read(&native_path).map_err(|e| format!("read '{}': {e}", native_path.display()))?;
        let wheel_meta = format!(
            "Wheel-Version: 1.0\n\
Generator: ckx-verify-feed-builder\n\
Root-Is-Purelib: false\n\
Tag: {tag}\n"
        );

        let mut entries = vec![
            ("libdagger_client.py".to_string(), py_src.clone()),
            ("ckodex_dagger/__init__.py".to_string(), init_py.to_vec()),
            (dst_rel.to_string(), native_bytes),
            (
                format!("{dist_info}/METADATA"),
                metadata.as_bytes().to_vec(),
            ),
            (format!("{dist_info}/WHEEL"), wheel_meta.as_bytes().to_vec()),
            (format!("{dist_info}/LICENSE"), license.clone()),
            (format!("{dist_info}/NOTICE"), notice.clone()),
        ];
        let record_txt = build_wheel_record(&entries, &record_path);
        entries.push((record_path.clone(), record_txt.into_bytes()));

        let whl_name = format!("ckodex_dagger-{pep440}-{tag}.whl");
        let whl_bytes = write_deterministic_zip(&entries)?;
        let whl_sha256 = sha256_hex(&whl_bytes);
        fs::write(packages_dir.join(&whl_name), &whl_bytes)
            .map_err(|e| format!("write wheel '{whl_name}': {e}"))?;
        wheel_links.push(format!(
            "    <a href=\"../../packages/{whl_name}#sha256={whl_sha256}\">{whl_name}</a>"
        ));
        emitted_wheels.push(whl_name);
    }

    let root_index = "<!DOCTYPE html>\n\
<html>\n\
  <head><meta charset=\"utf-8\"><title>Simple Index</title></head>\n\
  <body>\n\
    <a href=\"ckodex-dagger/\">ckodex-dagger</a>\n\
  </body>\n\
</html>\n";
    fs::write(simple_root.join("index.html"), root_index)
        .map_err(|e| format!("write pypi/simple/index.html: {e}"))?;

    let pkg_index = format!(
        "<!DOCTYPE html>\n\
<html>\n\
  <head><meta charset=\"utf-8\"><title>Links for ckodex-dagger</title></head>\n\
  <body>\n\
    <h1>Links for ckodex-dagger</h1>\n{}\n  </body>\n\
</html>\n",
        wheel_links.join("\n")
    );
    fs::write(simple_pkg.join("index.html"), pkg_index)
        .map_err(|e| format!("write pypi/simple/ckodex-dagger/index.html: {e}"))?;

    Ok(emitted_wheels)
}

fn default_nuspec(lower_ver: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\">\n\
  <metadata>\n\
    <id>Ckodex.Dagger</id>\n\
    <version>{lower_ver}</version>\n\
    <authors>CKODEX</authors>\n\
    <license type=\"expression\">Apache-2.0</license>\n\
    <description>CKODEX Dagger universal C11 ABI .NET client</description>\n\
  </metadata>\n\
</package>\n"
    )
}

fn build_nuget_feed(
    out_dir: &Path,
    base_url: &str,
    version: &str,
    nupkg_path: &Path,
) -> Result<String, String> {
    let lower_ver = version.trim().trim_start_matches('v').to_ascii_lowercase();
    let pkg_dir = out_dir
        .join("nuget/v3/flatcontainer/ckodex.dagger")
        .join(&lower_ver);
    fs::create_dir_all(&pkg_dir).map_err(|e| format!("mkdir nuget flatcontainer: {e}"))?;

    let nupkg_bytes =
        fs::read(nupkg_path).map_err(|e| format!("read nupkg '{}': {e}", nupkg_path.display()))?;
    let nupkg_name = format!("ckodex.dagger.{lower_ver}.nupkg");
    fs::write(pkg_dir.join(&nupkg_name), &nupkg_bytes)
        .map_err(|e| format!("write '{nupkg_name}': {e}"))?;

    let sha512_b64 = base64_std(&sha512_bytes(&nupkg_bytes));
    fs::write(pkg_dir.join(format!("{nupkg_name}.sha512")), &sha512_b64)
        .map_err(|e| format!("write '{nupkg_name}.sha512': {e}"))?;

    let nuspec_bytes = default_nuspec(&lower_ver);
    fs::write(pkg_dir.join("ckodex.dagger.nuspec"), nuspec_bytes)
        .map_err(|e| format!("write ckodex.dagger.nuspec: {e}"))?;

    let versions_json = json!({ "versions": [lower_ver] });
    let versions_bytes = serde_json::to_vec_pretty(&versions_json)
        .map_err(|e| format!("serialize nuget versions: {e}"))?;
    fs::write(
        out_dir.join("nuget/v3/flatcontainer/ckodex.dagger/index.json"),
        versions_bytes,
    )
    .map_err(|e| format!("write nuget versions index.json: {e}"))?;

    let trimmed_base = base_url.trim_end_matches('/');
    let service_index = json!({
        "version": "3.0.0",
        "resources": [
            {
                "@id": format!("{trimmed_base}/nuget/v3/flatcontainer/"),
                "@type": "PackageBaseAddress/3.0.0",
                "comment": "Base URL of static NuGet v3 flat container feed"
            }
        ]
    });
    let index_bytes = serde_json::to_vec_pretty(&service_index)
        .map_err(|e| format!("serialize nuget service index: {e}"))?;
    fs::write(out_dir.join("nuget/v3/index.json"), index_bytes)
        .map_err(|e| format!("write nuget/v3/index.json: {e}"))?;

    Ok(nupkg_name)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> String {
    let t = raw.trim();
    if let Some(s) = t.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return s.to_string();
    }
    if let Some(s) = t.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return s.to_string();
    }
    t.to_string()
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let t = raw.trim();
    let inner = t
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(t);
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_toml_string)
        .collect()
}

fn split_inline_table_fields(inner: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_double {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if bracket_depth == 0 => {
                let s = cur.trim();
                if !s.is_empty() {
                    fields.push(s.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let s = cur.trim();
    if !s.is_empty() {
        fields.push(s.to_string());
    }
    fields
}

const CRATES_IO_INDEX: &str = "https://github.com/rust-lang/crates.io-index";

fn parse_dep_entry(
    dep_name: &str,
    rhs: &str,
    kind: &str,
    target: Option<&str>,
    version: &str,
) -> Value {
    let rhs_t = rhs.trim();
    if rhs_t.starts_with('{') && rhs_t.ends_with('}') {
        let inner = &rhs_t[1..rhs_t.len() - 1];
        let mut req = String::new();
        let mut features: Vec<String> = Vec::new();
        let mut optional = false;
        let mut default_features = true;
        let mut is_internal_path = false;
        for field in split_inline_table_fields(inner) {
            if let Some((k, v)) = field.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "version" => req = parse_toml_string(val),
                    "path" => is_internal_path = true,
                    "features" => features = parse_toml_string_array(val),
                    "optional" => optional = val == "true",
                    "default-features" => default_features = val != "false",
                    _ => {}
                }
            }
        }
        if is_internal_path && req.is_empty() {
            req = format!("={version}");
        }
        let reg = if is_internal_path {
            Value::Null
        } else {
            Value::String(CRATES_IO_INDEX.to_string())
        };
        return json!({
            "name": dep_name,
            "req": req,
            "features": features,
            "optional": optional,
            "default_features": default_features,
            "target": target,
            "kind": kind,
            "registry": reg,
        });
    }

    let req = parse_toml_string(rhs_t);
    json!({
        "name": dep_name,
        "req": req,
        "features": [],
        "optional": false,
        "default_features": true,
        "target": target,
        "kind": kind,
        "registry": Value::String(CRATES_IO_INDEX.to_string()),
    })
}

fn parse_cargo_toml_metadata(toml_src: &str, crate_version: &str) -> (Vec<Value>, Map<String, Value>) {
    let mut deps = Vec::new();
    let mut features = Map::new();
    let mut section = String::new();
    let mut pending_key: Option<String> = None;
    let mut pending_val = String::new();

    let flush_pending = |sec: &str,
                         key: &str,
                         val: &str,
                         deps: &mut Vec<Value>,
                         features: &mut Map<String, Value>| {
        if sec == "features" {
            let items: Vec<Value> = parse_toml_string_array(val)
                .into_iter()
                .map(Value::String)
                .collect();
            features.insert(key.to_string(), Value::Array(items));
        } else if let Some((kind, target)) = classify_dep_section(sec) {
            deps.push(parse_dep_entry(key, val, kind, target, crate_version));
        }
    };

    for raw_line in toml_src.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(pk) = pending_key.clone() {
            pending_val.push(' ');
            pending_val.push_str(line);
            if pending_val.contains(']') || pending_val.contains('}') {
                flush_pending(&section, &pk, &pending_val, &mut deps, &mut features);
                pending_key = None;
                pending_val.clear();
            }
            continue;
        }
        if let Some(hdr) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = hdr.trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            let unclosed_arr = val.starts_with('[') && !val.contains(']');
            let unclosed_tbl = val.starts_with('{') && !val.contains('}');
            if unclosed_arr || unclosed_tbl {
                pending_key = Some(key.to_string());
                pending_val = val.to_string();
            } else {
                flush_pending(&section, key, val, &mut deps, &mut features);
            }
        }
    }

    (deps, features)
}

fn classify_dep_section(section: &str) -> Option<(&'static str, Option<&str>)> {
    match section {
        "dependencies" => Some(("normal", None)),
        "dev-dependencies" => Some(("dev", None)),
        "build-dependencies" => Some(("build", None)),
        s if s.starts_with("target.") => {
            if let Some(rest) = s.strip_suffix(".dependencies") {
                let target = rest.strip_prefix("target.")?.trim();
                let target = target
                    .strip_prefix('\'')
                    .and_then(|t| t.strip_suffix('\''))
                    .or_else(|| target.strip_prefix('"').and_then(|t| t.strip_suffix('"')))
                    .unwrap_or(target);
                Some(("normal", Some(target)))
            } else if let Some(rest) = s.strip_suffix(".dev-dependencies") {
                let target = rest.strip_prefix("target.")?.trim();
                let target = target
                    .strip_prefix('\'')
                    .and_then(|t| t.strip_suffix('\''))
                    .or_else(|| target.strip_prefix('"').and_then(|t| t.strip_suffix('"')))
                    .unwrap_or(target);
                Some(("dev", Some(target)))
            } else if let Some(rest) = s.strip_suffix(".build-dependencies") {
                let target = rest.strip_prefix("target.")?.trim();
                let target = target
                    .strip_prefix('\'')
                    .and_then(|t| t.strip_suffix('\''))
                    .or_else(|| target.strip_prefix('"').and_then(|t| t.strip_suffix('"')))
                    .unwrap_or(target);
                Some(("build", Some(target)))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Rewrites a crate's `Cargo.toml` for inclusion inside a packaged `.crate` archive:
/// strips `publish = false`, pins `version` to `crate_version`, and converts internal
/// `path = "..."` dependencies to `{ version = "<ver>", registry = "ckodex" }`.
pub fn rewrite_crate_cargo_toml(toml_src: &str, crate_version: &str) -> String {
    let mut out = Vec::new();
    let mut section = String::new();
    for line in toml_src.lines() {
        let trimmed = line.trim();
        if let Some(hdr) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = hdr.trim().to_string();
            out.push(line.to_string());
            continue;
        }
        if section == "package" {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim();
                if key == "publish" {
                    continue;
                }
                if key == "version" {
                    out.push(format!("version = \"{crate_version}\""));
                    continue;
                }
            }
            out.push(line.to_string());
            continue;
        }
        if classify_dep_section(&section).is_some()
            && let Some((k, v)) = trimmed.split_once('=')
        {
            let key = k.trim();
            let rhs = v.trim();
            if rhs.starts_with('{') && rhs.ends_with('}') && rhs.contains("path") {
                let inner = &rhs[1..rhs.len() - 1];
                let mut kept = Vec::new();
                kept.push(format!("version = \"={crate_version}\""));
                kept.push("registry = \"ckodex\"".to_string());
                for field in split_inline_table_fields(inner) {
                    if let Some((fk, _)) = field.split_once('=') {
                        let fkey = fk.trim();
                        if fkey != "path" && fkey != "version" && fkey != "registry" {
                            kept.push(field);
                        }
                    }
                }
                out.push(format!("{key} = {{ {} }}", kept.join(", ")));
                continue;
            }
        }
        out.push(line.to_string());
    }
    let mut joined = out.join("\n");
    if toml_src.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn cargo_index_rel_path(name: &str) -> Result<String, String> {
    let lower = name.to_ascii_lowercase();
    match lower.len() {
        0 => Err("empty crate name".to_string()),
        1 => Ok(format!("1/{lower}")),
        2 => Ok(format!("2/{lower}")),
        3 => Ok(format!("3/{}/{}", &lower[..1], lower)),
        _ => Ok(format!("{}/{}/{}", &lower[..2], &lower[2..4], lower)),
    }
}

fn build_cargo_feed(
    root: &Path,
    out_dir: &Path,
    base_url: &str,
    version: &str,
    epoch: u64,
) -> Result<Vec<String>, String> {
    let trimmed_base = base_url.trim_end_matches('/');
    let cargo_root = out_dir.join("cargo");
    fs::create_dir_all(&cargo_root).map_err(|e| format!("mkdir cargo: {e}"))?;

    let config = json!({
        "dl": format!("{trimmed_base}/cargo/crates/{{crate}}/{{version}}/download"),
        "api": Value::Null,
    });
    let cfg_bytes =
        serde_json::to_vec_pretty(&config).map_err(|e| format!("serialize cargo config: {e}"))?;
    fs::write(cargo_root.join("config.json"), cfg_bytes)
        .map_err(|e| format!("write cargo/config.json: {e}"))?;

    let stage_root = unique_temp_dir("ckx-feed-cargo");
    fs::create_dir_all(&stage_root).map_err(|e| format!("mkdir cargo stage: {e}"))?;
    let mut emitted = Vec::new();

    let result = (|| -> Result<(), String> {
        for &(crate_name, rel_dir) in INTERNAL_CARGO_CRATES {
            let crate_dir = root.join(rel_dir);
            let cargo_toml_path = crate_dir.join("Cargo.toml");
            let orig_toml = fs::read_to_string(&cargo_toml_path)
                .map_err(|e| format!("read '{}': {e}", cargo_toml_path.display()))?;
            let rewritten_toml = rewrite_crate_cargo_toml(&orig_toml, version);
            let (deps, features) = parse_cargo_toml_metadata(&orig_toml, version);

            let stage_crate = stage_root.join(crate_name);
            fs::create_dir_all(&stage_crate).map_err(|e| format!("mkdir stage crate: {e}"))?;
            let staged_toml = stage_crate.join("Cargo.toml");
            fs::write(&staged_toml, &rewritten_toml)
                .map_err(|e| format!("write staged Cargo.toml: {e}"))?;

            let mut raw_files = Vec::new();
            walk_files(&crate_dir, SKIP_DIRS, &mut raw_files)?;
            let prefix = format!("{crate_name}-{version}");
            let mut entries = vec![(format!("{prefix}/Cargo.toml"), staged_toml)];
            let mut has_license = false;
            let mut has_notice = false;
            for f in raw_files {
                let rel = rel_posix(&crate_dir, &f);
                if rel == "Cargo.toml" || rel == "Cargo.lock" {
                    continue;
                }
                if rel == "LICENSE" {
                    has_license = true;
                } else if rel == "NOTICE" {
                    has_notice = true;
                }
                entries.push((format!("{prefix}/{rel}"), f));
            }
            if !has_license {
                entries.push((format!("{prefix}/LICENSE"), root.join("LICENSE")));
            }
            if !has_notice {
                entries.push((format!("{prefix}/NOTICE"), root.join("NOTICE")));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            let dl_dir = cargo_root.join("crates").join(crate_name).join(version);
            fs::create_dir_all(&dl_dir).map_err(|e| format!("mkdir cargo dl dir: {e}"))?;
            let crate_archive_bytes =
                write_deterministic_tar_gz(&entries, epoch, &dl_dir.join("download"))?;
            let cksum = sha256_hex(&crate_archive_bytes);

            let index_entry = json!({
                "name": crate_name,
                "vers": version,
                "deps": deps,
                "cksum": cksum,
                "features": features,
                "yanked": false,
                "v": 2,
            });
            let mut line = serde_json::to_string(&index_entry)
                .map_err(|e| format!("serialize cargo index line for '{crate_name}': {e}"))?;
            line.push('\n');

            let idx_rel = cargo_index_rel_path(crate_name)?;
            let idx_path = cargo_root.join(&idx_rel);
            if let Some(parent) = idx_path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir cargo index dir: {e}"))?;
            }
            fs::write(&idx_path, line)
                .map_err(|e| format!("write cargo index '{idx_rel}': {e}"))?;
            emitted.push(format!("{crate_name}@{version}"));
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&stage_root);
    result?;
    Ok(emitted)
}

fn build_npm_wasm_feed(
    root: &Path,
    out_dir: &Path,
    base_url: &str,
    version: &str,
    epoch: u64,
    wasm_file: &Path,
) -> Result<String, String> {
    let npm_dir = out_dir.join("npm");
    fs::create_dir_all(&npm_dir).map_err(|e| format!("mkdir npm: {e}"))?;

    let stage_dir = unique_temp_dir("ckx-feed-npm");
    fs::create_dir_all(&stage_dir).map_err(|e| format!("mkdir npm stage: {e}"))?;

    let result = (|| -> Result<String, String> {
        let pkg_json = json!({
            "name": "@ckodex/dagger-wasm",
            "version": version,
            "license": "Apache-2.0",
            "type": "module",
            "exports": {
                ".": "./dagger-wasm.mjs",
                "./cockpit": "./cockpit.mjs",
                "./kernel.wasm": "./dagger_browser_kernel.wasm"
            },
            "files": [
                "dagger-wasm.mjs",
                "cockpit.mjs",
                "index.html",
                "dagger_browser_kernel.wasm",
                "LICENSE",
                "NOTICE"
            ]
        });
        let pkg_json_bytes = serde_json::to_vec_pretty(&pkg_json)
            .map_err(|e| format!("serialize package.json: {e}"))?;
        let pkg_json_path = stage_dir.join("package.json");
        fs::write(&pkg_json_path, pkg_json_bytes)
            .map_err(|e| format!("write staged package.json: {e}"))?;

        let web_dir = root.join("sdks/wasm-browser/web");
        let mut entries = vec![
            ("package/package.json".to_string(), pkg_json_path),
            (
                "package/dagger-wasm.mjs".to_string(),
                web_dir.join("dagger-wasm.mjs"),
            ),
            (
                "package/cockpit.mjs".to_string(),
                web_dir.join("cockpit.mjs"),
            ),
            ("package/index.html".to_string(), web_dir.join("index.html")),
            (
                "package/dagger_browser_kernel.wasm".to_string(),
                wasm_file.to_path_buf(),
            ),
            ("package/LICENSE".to_string(), root.join("LICENSE")),
            ("package/NOTICE".to_string(), root.join("NOTICE")),
        ];
        for (_, src) in &entries {
            if !src.is_file() {
                return Err(format!("missing npm/wasm input '{}'", src.display()));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let tgz_name = format!("ckodex-dagger-wasm-{version}.tgz");
        let tgz_bytes = write_deterministic_tar_gz(&entries, epoch, &npm_dir.join(&tgz_name))?;
        let shasum = sha1_hex(&tgz_bytes);
        let integrity = format!("sha512-{}", base64_std(&sha512_bytes(&tgz_bytes)));
        let trimmed_base = base_url.trim_end_matches('/');
        let tarball_url = format!("{trimmed_base}/npm/{tgz_name}");

        let meta = json!({
            "name": "@ckodex/dagger-wasm",
            "dist-tags": { "latest": version },
            "versions": {
                version: {
                    "name": "@ckodex/dagger-wasm",
                    "version": version,
                    "type": "module",
                    "license": "Apache-2.0",
                    "dist": {
                        "tarball": tarball_url,
                        "shasum": shasum,
                        "integrity": integrity
                    }
                }
            }
        });
        let meta_bytes =
            serde_json::to_vec_pretty(&meta).map_err(|e| format!("serialize npm metadata: {e}"))?;
        let scope_dir = npm_dir.join("@ckodex");
        fs::create_dir_all(&scope_dir).map_err(|e| format!("mkdir npm/@ckodex: {e}"))?;
        fs::write(scope_dir.join("dagger-wasm"), meta_bytes)
            .map_err(|e| format!("write npm/@ckodex/dagger-wasm metadata: {e}"))?;
        Ok(tgz_name)
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    result
}

fn render_landing_html(base_url: &str, version: &str, release_tag: &str) -> String {
    let b = base_url.trim_end_matches('/');
    let pep440 = semver_to_pep440(version);
    format!(
        "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
  <meta charset=\"utf-8\">\n\
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
  <title>CKODEX Dagger SDK Feed ({version})</title>\n\
  <style>\n\
    :root {{ color-scheme: light dark; font-family: ui-sans-serif, system-ui, sans-serif; }}\n\
    body {{ max-width: 900px; margin: 2rem auto; padding: 0 1.25rem; line-height: 1.5; }}\n\
    h1 {{ font-size: 1.6rem; margin-bottom: 0.25rem; }}\n\
    .meta {{ opacity: 0.75; margin-bottom: 1.5rem; font-family: ui-monospace, monospace; }}\n\
    section {{ margin: 1.25rem 0; padding: 0.9rem 1rem; border: 1px solid #8884; border-radius: 8px; }}\n\
    h2 {{ font-size: 1.05rem; margin: 0 0 0.5rem 0; }}\n\
    pre {{ margin: 0; overflow-x: auto; padding: 0.6rem 0.75rem; background: #8882; border-radius: 6px; font-size: 0.85rem; }}\n\
  </style>\n\
</head>\n\
<body>\n\
  <h1>CKODEX Dagger Multi-Ecosystem SDK Feed</h1>\n\
  <div class=\"meta\">version={version} | release_tag={release_tag} | base={b}</div>\n\
  <section><h2>1. Rust (Cargo Sparse Registry &amp; Git Tag)</h2><pre># .cargo/config.toml\n[registries.ckodex]\nindex = \"sparse+{b}/cargo/\"\n\n# Cargo.toml\n[dependencies]\ndagger-client = {{ version = \"={version}\", registry = \"ckodex\" }}\n# Or: dagger-client = {{ git = \"https://github.com/ckodex-labs/dagger-stack.git\", tag = \"{release_tag}\" }}</pre></section>\n\
  <section><h2>2. Python (PEP 503 Simple Index)</h2><pre>pip install --extra-index-url {b}/pypi/simple/ ckodex-dagger=={pep440}</pre></section>\n\
  <section><h2>3. C# / .NET (NuGet v3 Flat Container)</h2><pre>dotnet add package Ckodex.Dagger --version {version} --source {b}/nuget/v3/index.json</pre></section>\n\
  <section><h2>4. Go (purego Submodule Tag)</h2><pre>go get github.com/ckodex-labs/dagger-stack/sdks/go-purego@{release_tag}</pre></section>\n\
  <section><h2>5. Zig (Self-Contained C11 ABI Archive)</h2><pre>zig fetch --save=dagger_zig_sdk {b}/sdks/ckodex-dagger-sdk-zig-{version}.tar.gz</pre></section>\n\
  <section><h2>6. Swift 6 (SwiftPM Git Tag)</h2><pre>.package(url: \"https://github.com/ckodex-labs/dagger-stack.git\", exact: \"{version}\")</pre></section>\n\
  <section><h2>7. Browser / WASM (npm Scoped Registry)</h2><pre>npm install --@ckodex:registry={b}/npm/ @ckodex/dagger-wasm@{version}</pre></section>\n\
  <section><h2>8. Blood (Git Tag with FFI Shim)</h2><pre>blood pkg add https://github.com/ckodex-labs/dagger-stack.git --name dagger --path=sdks/blood --tag={release_tag} --allow-ffi --caps=Clock,Env</pre></section>\n\
  <section><h2>Shared Native Runtime (Go, Swift, Blood)</h2><pre># Download and verify {b}/cabi/ckodex-cabi-&lt;platform&gt;-{version}.tar.gz against SHA384SUMS,\n# then extract its shared library into ~/.local/lib/ckodex-dagger/&lt;platform&gt;/ (or set DAGGER_LIB_PATH).</pre></section>\n\
  <section><h2>Verify Feed Integrity (SHA-384 + ML-DSA-87)</h2><pre>sha384sum -c SHA384SUMS\n# Inspect signed inventory: {b}/feed.json, {b}/feed.json.sig.json, {b}/trusted-root.json</pre></section>\n\
</body>\n\
</html>\n"
    )
}

/// Builds and signs a complete static multi-ecosystem SDK package feed in `opts.out_dir`.
pub fn build_sdk_feed(root: &Path, opts: &FeedBuildOptions) -> Result<(), String> {
    let base_url = opts.base_url.trim().trim_end_matches('/');
    if base_url.is_empty() {
        return Err("feed-build requires a non-empty --base-url".to_string());
    }
    let version = match &opts.version {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => read_release_version(root)?,
    };
    let epoch = resolve_source_date_epoch(root);
    let (git_commit, git_tree_clean) = git_commit_and_clean(root)?;
    if opts.signing.require_clean_tree && !git_tree_clean {
        return Err(
            "refusing to build SDK feed with dirty git working tree (--require-clean-tree)"
                .to_string(),
        );
    }

    if opts.out_dir.exists() {
        fs::remove_dir_all(&opts.out_dir)
            .map_err(|e| format!("clean '{}': {e}", opts.out_dir.display()))?;
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir '{}': {e}", opts.out_dir.display()))?;

    let wheels = if let Some(unpacked) = &opts.cabi_unpacked_dir {
        build_pypi_feed(root, &opts.out_dir, &version, unpacked)?
    } else {
        Vec::new()
    };

    let nupkg_name = if let Some(nupkg) = &opts.nupkg {
        Some(build_nuget_feed(&opts.out_dir, base_url, &version, nupkg)?)
    } else {
        None
    };

    let cargo_crates = build_cargo_feed(root, &opts.out_dir, base_url, &version, epoch)?;

    let npm_tgz = if let Some(wasm) = &opts.wasm_file {
        Some(build_npm_wasm_feed(
            root,
            &opts.out_dir,
            base_url,
            &version,
            epoch,
            wasm,
        )?)
    } else {
        None
    };

    if let Some(sdk_dir) = &opts.sdk_dir
        && sdk_dir.is_dir()
    {
        copy_dir_recursive(sdk_dir, &opts.out_dir.join("sdks"))?;
    }
    if let Some(cabi_dir) = &opts.cabi_dir
        && cabi_dir.is_dir()
    {
        copy_dir_recursive(cabi_dir, &opts.out_dir.join("cabi"))?;
    }

    let html = render_landing_html(base_url, &version, &opts.release_tag);
    fs::write(opts.out_dir.join("index.html"), html)
        .map_err(|e| format!("write index.html: {e}"))?;

    let mut all_files = Vec::new();
    walk_files(&opts.out_dir, &[], &mut all_files)?;
    let mut file_records = Vec::with_capacity(all_files.len());
    let mut sums: Vec<(String, String)> = Vec::new();
    for path in &all_files {
        let rel = rel_posix(&opts.out_dir, path);
        let data = fs::read(path).map_err(|e| format!("read '{rel}': {e}"))?;
        let s256 = sha256_hex(&data);
        let s384 = sha384_hex(&data);
        file_records.push(json!({
            "path": rel,
            "size_bytes": data.len(),
            "sha256": s256,
            "sha384": s384,
        }));
        sums.push((s384, rel));
    }

    let mut feed_manifest = json!({
        "schema": FEED_SCHEMA,
        "release_version": version,
        "release_tag": opts.release_tag,
        "base_url": base_url,
        "git_commit": git_commit,
        "git_tree_clean": git_tree_clean,
        "source_date_epoch": epoch,
        "pypi_wheels": wheels,
        "nuget_package": nupkg_name,
        "cargo_crates": cargo_crates,
        "npm_package": npm_tgz,
        "file_count": file_records.len(),
        "files": file_records,
        "signature_mode": match opts.signing.signer {
            ReleaseSigner::Ephemeral => "local-ephemeral",
            ReleaseSigner::TransparencyExternal { .. } => "durable-transparency-mldsa87",
        },
    });
    if let ReleaseSigner::TransparencyExternal { pub_key_path, .. } = &opts.signing.signer {
        let pk_raw = crate::signing::load_mldsa87_pubkey(pub_key_path)?;
        feed_manifest["signer_pubkey_sha384"] = Value::String(sha384_hex(&pk_raw));
        feed_manifest["signer_key_id"] =
            Value::String(crate::signing::transparency_key_id(pub_key_path)?);
    }

    let feed_bytes = serde_json::to_vec_pretty(&feed_manifest)
        .map_err(|e| format!("serialize feed.json: {e}"))?;
    fs::write(opts.out_dir.join("feed.json"), &feed_bytes)
        .map_err(|e| format!("write feed.json: {e}"))?;

    let sig_arts = crate::signing::sign_manifest_bundle(
        "spiffe://ckodex.internal/ci/signer/sdk-feed",
        "registry.internal.corp/feed/ckodex-dagger-sdk-feed",
        &feed_bytes,
        &opts.signing.signer,
    )?;
    let sig_bytes = serde_json::to_vec_pretty(&sig_arts.sig_bundle)
        .map_err(|e| format!("serialize feed.json.sig.json: {e}"))?;
    fs::write(opts.out_dir.join("feed.json.sig.json"), &sig_bytes)
        .map_err(|e| format!("write feed.json.sig.json: {e}"))?;

    let root_bytes = serde_json::to_vec_pretty(&sig_arts.trusted_root)
        .map_err(|e| format!("serialize trusted-root.json: {e}"))?;
    fs::write(opts.out_dir.join("trusted-root.json"), &root_bytes)
        .map_err(|e| format!("write trusted-root.json: {e}"))?;

    sums.push((sha384_hex(&feed_bytes), "feed.json".to_string()));
    sums.push((sha384_hex(&sig_bytes), "feed.json.sig.json".to_string()));
    sums.push((sha384_hex(&root_bytes), "trusted-root.json".to_string()));
    sums.sort_by(|a, b| a.1.cmp(&b.1));

    let mut sums_text = String::new();
    for (h, name) in &sums {
        sums_text.push_str(&format!("{h}  {name}\n"));
    }
    fs::write(opts.out_dir.join("SHA384SUMS"), sums_text)
        .map_err(|e| format!("write SHA384SUMS: {e}"))?;

    println!(
        "SDK FEED BUILT: version={version}, release_tag={}, files={}, wheels={}, cargo_crates={} -> {}",
        opts.release_tag,
        file_records.len(),
        wheels.len(),
        cargo_crates.len(),
        opts.out_dir.display()
    );
    Ok(())
}

/// Verifies a generated SDK feed directory fail-closed against `ML-DSA-87` signature and `SHA384SUMS`.
pub fn verify_sdk_feed(dir: &Path, opts: &VerifyOptions) -> Result<(), String> {
    let feed_bytes = fs::read(dir.join("feed.json")).map_err(|e| format!("read feed.json: {e}"))?;
    let feed: Value =
        serde_json::from_slice(&feed_bytes).map_err(|e| format!("parse feed.json: {e}"))?;
    if feed["schema"].as_str() != Some(FEED_SCHEMA) {
        return Err("unexpected schema in feed.json".to_string());
    }
    if opts.require_clean_tree && feed["git_tree_clean"].as_bool() != Some(true) {
        return Err("feed.json git_tree_clean is not true (--require-clean-tree)".to_string());
    }

    let sig_bytes = fs::read(dir.join("feed.json.sig.json"))
        .map_err(|e| format!("read feed.json.sig.json: {e}"))?;
    let root_bytes = fs::read(dir.join("trusted-root.json"))
        .map_err(|e| format!("read trusted-root.json: {e}"))?;
    let expected_ref = format!(
        "registry.internal.corp/feed/ckodex-dagger-sdk-feed@sha256:{}",
        sha256_hex(&feed_bytes)
    );
    crate::signing::verify_manifest_signature(
        &expected_ref,
        &sig_bytes,
        &root_bytes,
        opts.trusted_pub_key.as_deref(),
    )
    .map_err(|e| format!("sdk feed {e}"))?;

    let sums_raw =
        fs::read_to_string(dir.join("SHA384SUMS")).map_err(|e| format!("read SHA384SUMS: {e}"))?;
    let seen = parse_sha384sums(&sums_raw)?;

    let mut disk_files = Vec::new();
    walk_files(dir, &[], &mut disk_files)?;
    let mut actual_disk = BTreeSet::new();
    let mut expected_sums = BTreeMap::new();
    for path in disk_files {
        let rel = rel_posix(dir, &path);
        if rel == "SHA384SUMS" {
            continue;
        }
        let data = fs::read(&path).map_err(|e| format!("read '{rel}': {e}"))?;
        expected_sums.insert(rel.clone(), sha384_hex(&data));
        actual_disk.insert(rel);
    }
    if seen != expected_sums {
        return Err("SHA384SUMS mismatch against SDK feed contents".to_string());
    }
    let files_arr = feed["files"]
        .as_array()
        .ok_or_else(|| "missing 'files' array in feed.json".to_string())?;
    for entry in files_arr {
        let rel = entry["path"]
            .as_str()
            .ok_or_else(|| "missing path in feed.json files entry".to_string())?;
        if !actual_disk.contains(rel) {
            return Err(format!("feed.json lists missing file '{rel}'"));
        }
        if expected_sums.get(rel).map(String::as_str) != entry["sha384"].as_str() {
            return Err(format!("feed.json SHA-384 mismatch for '{rel}'"));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    fn read_zip_entries(zip: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut off = 0usize;
        while off + 30 <= zip.len() {
            let sig = u32::from_le_bytes([zip[off], zip[off + 1], zip[off + 2], zip[off + 3]]);
            if sig != 0x0403_4b50 {
                break;
            }
            let crc =
                u32::from_le_bytes([zip[off + 14], zip[off + 15], zip[off + 16], zip[off + 17]]);
            let comp_len =
                u32::from_le_bytes([zip[off + 18], zip[off + 19], zip[off + 20], zip[off + 21]])
                    as usize;
            let name_len = u16::from_le_bytes([zip[off + 26], zip[off + 27]]) as usize;
            let extra_len = u16::from_le_bytes([zip[off + 28], zip[off + 29]]) as usize;
            let name_start = off + 30;
            let data_start = name_start + name_len + extra_len;
            let name = String::from_utf8(zip[name_start..name_start + name_len].to_vec()).unwrap();
            let data = zip[data_start..data_start + comp_len].to_vec();
            assert_eq!(crc32_ieee(&data), crc);
            out.insert(name, data);
            off = data_start + comp_len;
        }
        out
    }

    #[test]
    fn deterministic_zip_and_crc32_match_known_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        let a = vec![
            ("b.txt".to_string(), b"beta".to_vec()),
            ("a.so.1".to_string(), b"\x7fELF".to_vec()),
        ];
        let b = vec![
            ("a.so.1".to_string(), b"\x7fELF".to_vec()),
            ("b.txt".to_string(), b"beta".to_vec()),
        ];
        let za = write_deterministic_zip(&a).unwrap();
        let zb = write_deterministic_zip(&b).unwrap();
        assert_eq!(za, zb);
        let parsed = read_zip_entries(&za);
        assert_eq!(parsed.get("a.so.1").unwrap(), b"\x7fELF");
        assert_eq!(parsed.get("b.txt").unwrap(), b"beta");
    }

    #[test]
    fn pep440_conversion_normalizes_prereleases() {
        assert_eq!(semver_to_pep440("1.0.1-rc.6"), "1.0.1rc6");
        assert_eq!(semver_to_pep440("v1.0.1-alpha.2"), "1.0.1a2");
        assert_eq!(semver_to_pep440("1.0.1-beta.1"), "1.0.1b1");
        assert_eq!(semver_to_pep440("1.0.1"), "1.0.1");
    }

    #[test]
    fn cargo_toml_rewrite_strips_publish_false_and_rewrites_path_deps() {
        let src = r#"[package]
name = "libdagger-ffi"
version = "1.0.1-rc.4"
edition = "2024"
publish = false

[dependencies]
hex = "0.4.3"
libdagger-domain = { path = "../libdagger-domain" }
libdagger-adapters = { path = "../libdagger-adapters", default-features = false }
"#;
        let rewritten = rewrite_crate_cargo_toml(src, "1.0.1-rc.6");
        assert!(!rewritten.contains("publish = false"));
        assert!(rewritten.contains("version = \"1.0.1-rc.6\""));
        assert!(
            rewritten.contains(
                "libdagger-domain = { version = \"=1.0.1-rc.6\", registry = \"ckodex\" }"
            )
        );
        assert!(rewritten.contains(
            "libdagger-adapters = { version = \"=1.0.1-rc.6\", registry = \"ckodex\", default-features = false }"
        ));
        assert!(rewritten.contains("hex = \"0.4.3\""));
    }

    #[test]
    fn build_sdk_feed_emits_all_ecosystems_and_rejects_tamper() {
        let root = default_repo_root();
        let tmp = unique_temp_dir("ckx-feed-builder-test");
        let _ = fs::remove_dir_all(&tmp);

        let unpacked = tmp.join("unpacked");
        for &(platform, _, src_rel, _) in WHEEL_PLATFORMS {
            let p = unpacked.join(platform).join(src_rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, format!("fake-native-{platform}")).unwrap();
        }
        let nupkg = tmp.join("Ckodex.Dagger.1.0.1-rc.6.nupkg");
        fs::write(&nupkg, b"PK\x03\x04fake-nupkg-bytes").unwrap();
        let wasm = tmp.join("dagger_browser_kernel.wasm");
        fs::write(&wasm, b"\0asm\x01\0\0\0").unwrap();

        let out_dir = tmp.join("site");
        let opts = FeedBuildOptions {
            base_url: "https://sdk.example.test/dagger".to_string(),
            release_tag: "v1.0.1-rc.6".to_string(),
            version: Some("1.0.1-rc.6".to_string()),
            out_dir: out_dir.clone(),
            cabi_unpacked_dir: Some(unpacked),
            sdk_dir: None,
            cabi_dir: None,
            nupkg: Some(nupkg),
            wasm_file: Some(wasm),
            signing: SigningOptions::default(),
        };
        build_sdk_feed(&root, &opts).unwrap();
        verify_sdk_feed(&out_dir, &VerifyOptions::default()).unwrap();

        // PyPI PEP 503
        let pep503 =
            fs::read_to_string(out_dir.join("pypi/simple/ckodex-dagger/index.html")).unwrap();
        assert!(
            pep503.contains("ckodex_dagger-1.0.1rc6-py3-none-manylinux_2_28_x86_64.whl#sha256=")
        );
        assert!(pep503.contains("ckodex_dagger-1.0.1rc6-py3-none-macosx_14_0_arm64.whl#sha256="));
        assert!(pep503.contains("ckodex_dagger-1.0.1rc6-py3-none-win_amd64.whl#sha256="));
        let whl_bytes = fs::read(
            out_dir.join("pypi/packages/ckodex_dagger-1.0.1rc6-py3-none-manylinux_2_28_x86_64.whl"),
        )
        .unwrap();
        let whl_entries = read_zip_entries(&whl_bytes);
        assert!(whl_entries.contains_key("_ckodex_native/libdagger.so.1"));
        assert!(whl_entries.contains_key("libdagger_client.py"));
        let record =
            String::from_utf8(whl_entries["ckodex_dagger-1.0.1rc6.dist-info/RECORD"].clone())
                .unwrap();
        assert!(record.contains("sha256="));
        assert!(record.contains("ckodex_dagger-1.0.1rc6.dist-info/RECORD,,"));

        // NuGet v3
        let nuget_idx: Value =
            serde_json::from_slice(&fs::read(out_dir.join("nuget/v3/index.json")).unwrap())
                .unwrap();
        assert_eq!(nuget_idx["version"], "3.0.0");
        assert_eq!(
            nuget_idx["resources"][0]["@id"],
            "https://sdk.example.test/dagger/nuget/v3/flatcontainer/"
        );
        let sha512_txt = fs::read_to_string(out_dir.join(
            "nuget/v3/flatcontainer/ckodex.dagger/1.0.1-rc.6/ckodex.dagger.1.0.1-rc.6.nupkg.sha512",
        ))
        .unwrap();
        assert_eq!(
            sha512_txt,
            base64_std(&sha512_bytes(b"PK\x03\x04fake-nupkg-bytes"))
        );

        // Cargo sparse registry
        let cargo_cfg: Value =
            serde_json::from_slice(&fs::read(out_dir.join("cargo/config.json")).unwrap()).unwrap();
        assert_eq!(
            cargo_cfg["dl"],
            "https://sdk.example.test/dagger/cargo/crates/{crate}/{version}/download"
        );
        for (idx_path, crate_name) in [
            ("cargo/li/bd/libdagger-domain", "libdagger-domain"),
            ("cargo/li/bd/libdagger-adapters", "libdagger-adapters"),
            ("cargo/li/bd/libdagger-ffi", "libdagger-ffi"),
            ("cargo/da/gg/dagger-client", "dagger-client"),
        ] {
            let line = fs::read_to_string(out_dir.join(idx_path)).unwrap();
            let entry: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(entry["name"], crate_name);
            assert_eq!(entry["vers"], "1.0.1-rc.6");
            assert_eq!(entry["v"], 2);
            assert_eq!(entry["yanked"], false);
            assert_eq!(entry["cksum"].as_str().unwrap().len(), 64);
        }
        let dc_line = fs::read_to_string(out_dir.join("cargo/da/gg/dagger-client")).unwrap();
        let dc_entry: Value = serde_json::from_str(dc_line.trim()).unwrap();
        assert!(
            dc_entry["deps"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["registry"].is_null())
        );

        let ad_line = fs::read_to_string(out_dir.join("cargo/li/bd/libdagger-adapters")).unwrap();
        let ad_entry: Value = serde_json::from_str(ad_line.trim()).unwrap();
        let ad_deps = ad_entry["deps"].as_array().unwrap();
        let domain_dep = ad_deps
            .iter()
            .find(|d| d["name"].as_str() == Some("libdagger-domain"))
            .unwrap();
        assert!(domain_dep["registry"].is_null());
        for ext_name in ["aws-lc-rs", "hex"] {
            let ext_dep = ad_deps
                .iter()
                .find(|d| d["name"].as_str() == Some(ext_name))
                .unwrap();
            assert_eq!(ext_dep["registry"].as_str(), Some(CRATES_IO_INDEX));
        }

        // npm / WASM
        let npm_meta: Value =
            serde_json::from_slice(&fs::read(out_dir.join("npm/@ckodex/dagger-wasm")).unwrap())
                .unwrap();
        assert_eq!(
            npm_meta["versions"]["1.0.1-rc.6"]["dist"]["tarball"],
            "https://sdk.example.test/dagger/npm/ckodex-dagger-wasm-1.0.1-rc.6.tgz"
        );
        assert!(
            npm_meta["versions"]["1.0.1-rc.6"]["dist"]["integrity"]
                .as_str()
                .unwrap()
                .starts_with("sha512-")
        );

        // Tamper rejection
        let idx_html = out_dir.join("index.html");
        let orig_html = fs::read_to_string(&idx_html).unwrap();
        fs::write(&idx_html, format!("{orig_html}<!-- tamper -->")).unwrap();
        assert!(verify_sdk_feed(&out_dir, &VerifyOptions::default()).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
