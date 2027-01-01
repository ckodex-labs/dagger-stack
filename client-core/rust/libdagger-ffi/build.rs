//! Exports the exact `LIBDAGGER_1.2` C ABI symbol set from `specs/abi/libdagger.map`
//! when linking `libdagger_ffi.dll` on Windows targets.
//!
//! GNU `ld` / `lld-mingw` disables automatic dllexport once any linked object
//! (such as `aws-lc-sys`'s `jitterentropy`) declares explicit `__declspec(dllexport)`.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let map_path = manifest_dir.join("../../../specs/abi/libdagger.map");
    println!("cargo:rerun-if-changed={}", map_path.display());

    let map_txt = match fs::read_to_string(&map_path) {
        Ok(t) => t,
        Err(e) => {
            println!("cargo:warning=failed to read {}: {e}", map_path.display());
            return;
        }
    };
    let mut syms = BTreeSet::new();
    for raw_line in map_txt.lines() {
        let line = raw_line.trim();
        if let Some(name) = line.strip_suffix(';') {
            let trimmed = name.trim();
            if trimmed.starts_with("dagger_")
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                syms.insert(trimmed.to_string());
            }
        }
    }
    let out_dir = match env::var("OUT_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let def_path = out_dir.join("libdagger_ffi.def");
    let mut def = String::from("LIBRARY libdagger_ffi.dll\nEXPORTS\n");
    for sym in &syms {
        def.push_str("    ");
        def.push_str(sym);
        def.push('\n');
    }
    if fs::write(&def_path, def).is_ok() {
        let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
        if target_env == "msvc" {
            println!("cargo:rustc-cdylib-link-arg=/DEF:{}", def_path.display());
        } else {
            println!("cargo:rustc-cdylib-link-arg={}", def_path.display());
        }
    }
}
