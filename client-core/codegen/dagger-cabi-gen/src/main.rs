#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use dagger_cabi_gen::{
    JsonValue, audit_upstream_schema, parse_json, parse_module_schema, render_blood_sdk_module,
    render_c11_header, render_csharp_sdk_module, render_go_module_bindings, render_rust_sdk_module,
    render_swift_sdk_module, render_upstream_core_c11_header, render_zig_bindings,
    render_zig_sdk_module, to_snake_case,
};

fn extract_provenance_field(root: &JsonValue, key: &str) -> Result<String, (u8, String)> {
    let val = root
        .as_obj()
        .and_then(|m| m.get(key))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                1,
                format!("provenance JSON missing non-empty string '{key}'"),
            )
        })?;
    Ok(val.to_string())
}

fn run() -> Result<(), (u8, String)> {
    let args: Vec<String> = env::args().collect();
    if args.len() == 1 {
        println!(
            "dagger-cabi-gen: AOT introspection generator ready (--input/--module/--out-dir, --audit-upstream, --emit-core, --emit-rust, --emit-zig, --emit-swift, --emit-csharp, --emit-blood, --emit-go-module)"
        );
        return Ok(());
    }

    let mut input_path: Option<String> = None;
    let mut module_name: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut audit_path: Option<String> = None;
    let mut emit_core_path: Option<String> = None;
    let mut emit_rust_path: Option<String> = None;
    let mut emit_zig_path: Option<String> = None;
    let mut emit_swift_path: Option<String> = None;
    let mut emit_csharp_path: Option<String> = None;
    let mut emit_blood_path: Option<String> = None;
    let mut emit_go_mod_path: Option<String> = None;
    let mut provenance_path: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--input" if i + 1 < args.len() => {
                input_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--module" if i + 1 < args.len() => {
                module_name = Some(args[i + 1].clone());
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                out_dir = Some(args[i + 1].clone());
                i += 2;
            }
            "--audit-upstream" if i + 1 < args.len() => {
                audit_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--emit-core" if i + 1 < args.len() => {
                emit_core_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--emit-rust" if i + 1 < args.len() => {
                emit_rust_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--emit-zig" if i + 1 < args.len() => {
                emit_zig_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--emit-swift" if i + 1 < args.len() => {
                emit_swift_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--emit-csharp" if i + 1 < args.len() => {
                emit_csharp_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--emit-blood" if i + 1 < args.len() => {
                emit_blood_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--emit-go-module" if i + 1 < args.len() => {
                emit_go_mod_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--provenance" if i + 1 < args.len() => {
                provenance_path = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err((2, format!("unknown or incomplete flag: {other}"))),
        }
    }

    let mode_count = usize::from(input_path.is_some())
        + usize::from(audit_path.is_some())
        + usize::from(emit_core_path.is_some())
        + usize::from(emit_rust_path.is_some())
        + usize::from(emit_swift_path.is_some())
        + usize::from(emit_csharp_path.is_some())
        + usize::from(emit_blood_path.is_some())
        + usize::from(emit_go_mod_path.is_some());
    if mode_count > 1 {
        return Err((
            2,
            "mode flags (--input, --audit-upstream, --emit-core, --emit-rust, --emit-swift, --emit-csharp, --emit-blood, --emit-go-module) are mutually exclusive".to_string(),
        ));
    }

    if let Some(ap) = audit_path {
        let raw = fs::read_to_string(&ap).map_err(|e| (1, format!("failed to read {ap}: {e}")))?;
        let report =
            audit_upstream_schema(&raw).map_err(|e| (1, format!("upstream audit failed: {e}")))?;
        println!(
            "{{\"status\":\"PASS\",\"total_types\":{},\"object_types\":{},\"enum_types\":{},\"input_object_types\":{},\"scalar_types\":{},\"interface_types\":{},\"total_fields\":{},\"core_types_verified\":{}}}",
            report.total_types,
            report.object_types,
            report.enum_types,
            report.input_object_types,
            report.scalar_types,
            report.interface_types,
            report.total_fields,
            report.core_types_verified.len()
        );
        return Ok(());
    }

    if let Some(cp) = emit_core_path {
        let Some(out_d) = out_dir else {
            return Err((2, "--emit-core requires --out-dir <dir>".to_string()));
        };
        let raw = fs::read_to_string(&cp).map_err(|e| (1, format!("failed to read {cp}: {e}")))?;
        let header = render_upstream_core_c11_header(&raw)
            .map_err(|e| (1, format!("emit-core failed: {e}")))?;
        let query_schema = parse_module_schema(&raw, "Query")
            .map_err(|e| (1, format!("parse Query schema failed: {e}")))?;
        let zig_out = render_zig_bindings(&query_schema);
        fs::create_dir_all(&out_d).map_err(|e| (1, format!("failed to create {out_d}: {e}")))?;
        fs::write(Path::new(&out_d).join("dagger_core_v1.h"), header)
            .map_err(|e| (1, format!("failed to write dagger_core_v1.h: {e}")))?;
        fs::write(Path::new(&out_d).join("dagger_core_v1.zig"), zig_out)
            .map_err(|e| (1, format!("failed to write dagger_core_v1.zig: {e}")))?;
        println!("generated dagger_core_v1.h and dagger_core_v1.zig in {out_d}");
        return Ok(());
    }

    if let Some(rp) = emit_rust_path {
        let Some(out_d) = out_dir else {
            return Err((2, "--emit-rust requires --out-dir <dir>".to_string()));
        };
        let raw = fs::read_to_string(&rp).map_err(|e| (1, format!("failed to read {rp}: {e}")))?;
        let rust_src =
            render_rust_sdk_module(&raw).map_err(|e| (1, format!("emit-rust failed: {e}")))?;
        fs::create_dir_all(&out_d).map_err(|e| (1, format!("failed to create {out_d}: {e}")))?;
        fs::write(Path::new(&out_d).join("schema.rs"), rust_src)
            .map_err(|e| (1, format!("failed to write schema.rs: {e}")))?;
        println!("generated schema.rs in {out_d}");
        return Ok(());
    }

    if let Some(zp) = emit_zig_path {
        let Some(out_d) = out_dir else {
            return Err((2, "--emit-zig requires --out-dir <dir>".to_string()));
        };
        let raw = fs::read_to_string(&zp).map_err(|e| (1, format!("failed to read {zp}: {e}")))?;
        let zig_src =
            render_zig_sdk_module(&raw).map_err(|e| (1, format!("emit-zig failed: {e}")))?;
        fs::create_dir_all(&out_d).map_err(|e| (1, format!("failed to create {out_d}: {e}")))?;
        fs::write(Path::new(&out_d).join("gen.zig"), zig_src)
            .map_err(|e| (1, format!("failed to write gen.zig: {e}")))?;
        println!("generated gen.zig in {out_d}");
        return Ok(());
    }

    if let Some(sp) = emit_swift_path {
        let Some(out_d) = out_dir else {
            return Err((2, "--emit-swift requires --out-dir <dir>".to_string()));
        };
        let raw = fs::read_to_string(&sp).map_err(|e| (1, format!("failed to read {sp}: {e}")))?;
        let swift_src =
            render_swift_sdk_module(&raw).map_err(|e| (1, format!("emit-swift failed: {e}")))?;
        fs::create_dir_all(&out_d).map_err(|e| (1, format!("failed to create {out_d}: {e}")))?;
        fs::write(Path::new(&out_d).join("Schema.swift"), swift_src)
            .map_err(|e| (1, format!("failed to write Schema.swift: {e}")))?;
        println!("generated Schema.swift in {out_d}");
        return Ok(());
    }

    if let Some(csp) = emit_csharp_path {
        let Some(out_d) = out_dir else {
            return Err((2, "--emit-csharp requires --out-dir <dir>".to_string()));
        };
        let raw =
            fs::read_to_string(&csp).map_err(|e| (1, format!("failed to read {csp}: {e}")))?;
        let cs_src =
            render_csharp_sdk_module(&raw).map_err(|e| (1, format!("emit-csharp failed: {e}")))?;
        fs::create_dir_all(&out_d).map_err(|e| (1, format!("failed to create {out_d}: {e}")))?;
        fs::write(Path::new(&out_d).join("Schema.cs"), cs_src)
            .map_err(|e| (1, format!("failed to write Schema.cs: {e}")))?;
        println!("generated Schema.cs in {out_d}");
        return Ok(());
    }

    if let Some(bp) = emit_blood_path {
        let Some(out_d) = out_dir else {
            return Err((2, "--emit-blood requires --out-dir <dir>".to_string()));
        };
        let raw = fs::read_to_string(&bp).map_err(|e| (1, format!("failed to read {bp}: {e}")))?;
        let blood_src =
            render_blood_sdk_module(&raw).map_err(|e| (1, format!("emit-blood failed: {e}")))?;
        fs::create_dir_all(&out_d).map_err(|e| (1, format!("failed to create {out_d}: {e}")))?;
        fs::write(Path::new(&out_d).join("schema.blood"), blood_src)
            .map_err(|e| (1, format!("failed to write schema.blood: {e}")))?;
        println!("generated schema.blood in {out_d}");
        return Ok(());
    }

    if let Some(gp) = emit_go_mod_path {
        let (Some(mod_n), Some(out_d)) = (module_name, out_dir) else {
            return Err((
                2,
                "--emit-go-module requires --module <name> --out-dir <dir>".to_string(),
            ));
        };
        let raw = fs::read_to_string(&gp).map_err(|e| (1, format!("failed to read {gp}: {e}")))?;
        let (upstream_tag, schema_sha384) = if let Some(pp) = provenance_path {
            let p_raw = fs::read_to_string(&pp)
                .map_err(|e| (1, format!("failed to read provenance {pp}: {e}")))?;
            let p_json = parse_json(&p_raw)
                .map_err(|e| (1, format!("invalid provenance JSON {pp}: {e}")))?;
            (
                extract_provenance_field(&p_json, "upstream_tag")?,
                extract_provenance_field(&p_json, "schema_sha384")?,
            )
        } else {
            return Err((
                2,
                "--emit-go-module requires --provenance <UPSTREAM_PROVENANCE.json>".to_string(),
            ));
        };
        let bindings = render_go_module_bindings(&raw, &mod_n, &upstream_tag, &schema_sha384)
            .map_err(|e| (1, format!("emit-go-module failed: {e}")))?;
        let base = Path::new(&out_d);
        let internal_dir = base.join("internal/dagger");
        fs::create_dir_all(&internal_dir).map_err(|e| {
            (
                1,
                format!("failed to create {}: {e}", internal_dir.display()),
            )
        })?;
        fs::write(base.join("go.mod"), bindings.go_mod)
            .map_err(|e| (1, format!("failed to write go.mod: {e}")))?;
        fs::write(base.join("dagger.gen.go"), bindings.dagger_gen_go)
            .map_err(|e| (1, format!("failed to write dagger.gen.go: {e}")))?;
        fs::write(
            internal_dir.join("dagger.gen.go"),
            bindings.internal_dagger_gen_go,
        )
        .map_err(|e| {
            (
                1,
                format!("failed to write internal/dagger/dagger.gen.go: {e}"),
            )
        })?;
        println!("generated Go module bindings for {mod_n} in {out_d}");
        return Ok(());
    }

    let (Some(in_p), Some(mod_n), Some(out_d)) = (input_path, module_name, out_dir) else {
        return Err((
            2,
            "usage: dagger-cabi-gen --input <json> --module <TypeName> --out-dir <dir>".to_string(),
        ));
    };

    let raw = fs::read_to_string(&in_p).map_err(|e| (1, format!("failed to read {in_p}: {e}")))?;
    let schema =
        parse_module_schema(&raw, &mod_n).map_err(|e| (1, format!("schema error: {e}")))?;

    let snake = to_snake_case(&schema.type_name);
    fs::create_dir_all(&out_d).map_err(|e| (1, format!("failed to create {out_d}: {e}")))?;

    let c_path = Path::new(&out_d).join(format!("dagger_mod_{snake}.h"));
    let zig_path = Path::new(&out_d).join(format!("dagger_mod_{snake}.zig"));

    fs::write(&c_path, render_c11_header(&schema))
        .map_err(|e| (1, format!("failed to write {}: {e}", c_path.display())))?;
    fs::write(&zig_path, render_zig_bindings(&schema))
        .map_err(|e| (1, format!("failed to write {}: {e}", zig_path.display())))?;

    println!("generated {} and {}", c_path.display(), zig_path.display());
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
