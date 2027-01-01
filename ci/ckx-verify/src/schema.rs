//! Semantic GraphQL Schema Diff, 4-Way Secret Lockstep, SDK Coverage & Upstream Parity Watchdog.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::{now_unix_s, run_cmd, run_cmd_checked, sha384_hex};

const UPSTREAM_REPO: &str = "https://github.com/dagger/dagger.git";
const RAW_BASE: &str = "https://raw.githubusercontent.com/dagger/dagger";
const DL_BASE: &str = "https://dl.dagger.io/dagger/releases";

const CORE_DAGGER_TYPES: &[&str] = &[
    "Query",
    "Container",
    "Directory",
    "File",
    "Secret",
    "Service",
    "CacheVolume",
    "Workspace",
    "Changeset",
    "ModuleSource",
    "Engine",
    "Host",
];

fn lean_to_scheme(variant: &str) -> Option<&'static str> {
    match variant {
        "env" => Some("env"),
        "file" => Some("file"),
        "cmd" => Some("cmd"),
        "vault" => Some("vault"),
        "op" => Some("op"),
        "doppler" => Some("doppler"),
        "awsSm" => Some("aws+sm"),
        "awsPs" => Some("aws+ps"),
        "gcp" => Some("gcp"),
        "libsecret" => Some("libsecret"),
        "llmconfig" => Some("llmconfig"),
        _ => None,
    }
}

fn format_typeref(tref: Option<&Value>) -> String {
    let Some(obj) = tref.and_then(Value::as_object) else {
        return String::new();
    };
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "NON_NULL" => format!("{}!", format_typeref(obj.get("ofType"))),
        "LIST" => format!("[{}]", format_typeref(obj.get("ofType"))),
        _ => obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(kind)
            .to_string(),
    }
}

fn index_schema_types(doc: &Value) -> BTreeMap<String, &Value> {
    let mut map = BTreeMap::new();
    if let Some(types) = doc.pointer("/__schema/types").and_then(Value::as_array) {
        for t in types {
            if let Some(name) = t.get("name").and_then(Value::as_str)
                && !name.starts_with("__")
            {
                map.insert(name.to_string(), t);
            }
        }
    }
    map
}

#[must_use]
pub fn diff_introspection_schemas(old_doc: &Value, new_doc: &Value) -> Value {
    let old_types = index_schema_types(old_doc);
    let new_types = index_schema_types(new_doc);

    let old_names: BTreeSet<&String> = old_types.keys().collect();
    let new_names: BTreeSet<&String> = new_types.keys().collect();

    let added_types: Vec<String> = new_names
        .difference(&old_names)
        .map(|s| (*s).clone())
        .collect();
    let removed_types: Vec<String> = old_names
        .difference(&new_names)
        .map(|s| (*s).clone())
        .collect();
    let mut kind_changes = Vec::new();
    let mut added_core_fields = Vec::new();
    let mut removed_core_fields = Vec::new();
    let mut changed_core_signatures = Vec::new();
    let mut added_enum_values = Vec::new();
    let mut removed_enum_values = Vec::new();

    for tname in old_names.intersection(&new_names) {
        let ot = old_types[*tname];
        let nt = new_types[*tname];
        let ok = ot.get("kind").and_then(Value::as_str).unwrap_or("");
        let nk = nt.get("kind").and_then(Value::as_str).unwrap_or("");
        if ok != nk {
            kind_changes.push(json!({"type": tname, "old_kind": ok, "new_kind": nk}));
        }
        if ok == "ENUM" && nk == "ENUM" {
            let oe: BTreeSet<String> = ot
                .get("enumValues")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let ne: BTreeSet<String> = nt
                .get("enumValues")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            for v in ne.difference(&oe) {
                added_enum_values.push(format!("{tname}.{v}"));
            }
            for v in oe.difference(&ne) {
                removed_enum_values.push(format!("{tname}.{v}"));
            }
        }
    }

    for core in CORE_DAGGER_TYPES {
        let ot = old_types.get(*core);
        let nt = new_types.get(*core);
        match (ot, nt) {
            (Some(_), None) => removed_core_fields.push(format!("{core}.<WHOLE_TYPE>")),
            (Some(ot), Some(nt)) => {
                let of_map: BTreeMap<&str, &Value> = ot
                    .get("fields")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|f| f.get("name").and_then(Value::as_str).map(|n| (n, f)))
                            .collect()
                    })
                    .unwrap_or_default();
                let nf_map: BTreeMap<&str, &Value> = nt
                    .get("fields")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|f| f.get("name").and_then(Value::as_str).map(|n| (n, f)))
                            .collect()
                    })
                    .unwrap_or_default();
                for fname in nf_map.keys() {
                    if !of_map.contains_key(fname) {
                        added_core_fields.push(format!("{core}.{fname}"));
                    }
                }
                for fname in of_map.keys() {
                    if !nf_map.contains_key(fname) {
                        removed_core_fields.push(format!("{core}.{fname}"));
                    }
                }
                for (fname, of) in &of_map {
                    let Some(nf) = nf_map.get(fname) else {
                        continue;
                    };
                    let o_ret = format_typeref(of.get("type"));
                    let n_ret = format_typeref(nf.get("type"));
                    let args_map = |f: &Value| -> BTreeMap<String, String> {
                        f.get("args")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|a| {
                                        let n = a.get("name").and_then(Value::as_str)?;
                                        Some((n.to_string(), format_typeref(a.get("type"))))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    let o_args = args_map(of);
                    let n_args = args_map(nf);
                    if o_ret != n_ret || o_args != n_args {
                        changed_core_signatures.push(json!({
                            "field": format!("{core}.{fname}"),
                            "old_sig": format!("({o_args:?}) -> {o_ret}"),
                            "new_sig": format!("({n_args:?}) -> {n_ret}"),
                        }));
                    }
                }
            }
            _ => {}
        }
    }

    let breaking = !removed_types.is_empty()
        || !kind_changes.is_empty()
        || !removed_core_fields.is_empty()
        || !changed_core_signatures.is_empty()
        || !removed_enum_values.is_empty();
    let additive =
        !added_types.is_empty() || !added_core_fields.is_empty() || !added_enum_values.is_empty();
    let coherence = if breaking {
        "DECOHERENT"
    } else if additive {
        "PARTIAL"
    } else {
        "COHERENT"
    };

    json!({
        "coherence": coherence,
        "breaking": breaking,
        "additive": additive,
        "added_types": added_types,
        "removed_types": removed_types,
        "kind_changes": kind_changes,
        "added_core_fields": added_core_fields,
        "removed_core_fields": removed_core_fields,
        "changed_core_signatures": changed_core_signatures,
        "added_enum_values": added_enum_values,
        "removed_enum_values": removed_enum_values,
    })
}

fn extract_uri_schemes_block(
    text: &str,
    marker: &str,
    end_marker: &str,
) -> Result<Vec<String>, String> {
    let start = text
        .find(marker)
        .ok_or_else(|| format!("missing marker '{marker}'"))?;
    let end = text[start + marker.len()..]
        .find(end_marker)
        .map(|off| start + marker.len() + off)
        .ok_or_else(|| format!("missing end marker '{end_marker}'"))?;
    let block = &text[start..end];
    let re = Regex::new(r#""([a-z0-9+]+)://""#).map_err(|e| format!("scheme regex: {e}"))?;
    let set: BTreeSet<String> = re
        .captures_iter(block)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect();
    Ok(set.into_iter().collect())
}

fn extract_lean_secret_schemes(text: &str) -> Result<Vec<String>, String> {
    let re = Regex::new(r"(?s)inductive\s+SecretScheme\s+where(.*?)deriving")
        .map_err(|e| format!("lean scheme regex: {e}"))?;
    let cap = re
        .captures(text)
        .ok_or_else(|| "missing inductive SecretScheme in Spec.lean".to_string())?;
    let var_re = Regex::new(r"\|\s*([A-Za-z0-9_]+)").map_err(|e| format!("var regex: {e}"))?;
    let mut set = BTreeSet::new();
    for vcap in var_re.captures_iter(cap.get(1).map_or("", |m| m.as_str())) {
        let v = vcap.get(1).map_or("", |m| m.as_str());
        if v == "bareOrLegacy" {
            continue;
        }
        let mapped =
            lean_to_scheme(v).ok_or_else(|| format!("unmapped Lean SecretScheme variant: {v}"))?;
        set.insert(mapped.to_string());
    }
    Ok(set.into_iter().collect())
}

pub fn check_secret_scheme_lockstep(
    root: &Path,
    expected_schemes: &[String],
) -> Result<Value, String> {
    let expected: BTreeSet<String> = expected_schemes.iter().cloned().collect();

    let rust_txt = fs::read_to_string(root.join("client-core/rust/libdagger-domain/src/lib.rs"))
        .map_err(|e| format!("read rust domain: {e}"))?;
    let zig_txt = fs::read_to_string(root.join("client-core/zig/libdagger-zig/src/root.zig"))
        .map_err(|e| format!("read zig root: {e}"))?;
    let c_txt = fs::read_to_string(root.join("specs/conformance/cabi-harness/stub_libdagger.c"))
        .map_err(|e| format!("read c stub: {e}"))?;
    let lean_txt = fs::read_to_string(root.join("specs/formal/lean/DaggerParity/Spec.lean"))
        .map_err(|e| format!("read Spec.lean: {e}"))?;

    let surfaces = vec![
        (
            "rust_libdagger_domain",
            extract_uri_schemes_block(&rust_txt, "ALLOWED_SECRET_SCHEMES", "];")?,
        ),
        (
            "zig_libdagger",
            extract_uri_schemes_block(&zig_txt, "allowed_secret_schemes", "};")?,
        ),
        (
            "c_stub",
            extract_uri_schemes_block(&c_txt, "schemes[] =", "};")?,
        ),
        ("lean_spec", extract_lean_secret_schemes(&lean_txt)?),
    ];

    let mut surf_json = Map::new();
    let mut mismatches = Map::new();
    for (name, found) in surfaces {
        let fset: BTreeSet<String> = found.iter().cloned().collect();
        if fset != expected {
            let missing: Vec<String> = expected.difference(&fset).cloned().collect();
            let extra: Vec<String> = fset.difference(&expected).cloned().collect();
            mismatches.insert(
                name.to_string(),
                json!({"missing": missing, "extra": extra}),
            );
        }
        surf_json.insert(name.to_string(), json!(found));
    }

    let coherence = if mismatches.is_empty() {
        "COHERENT"
    } else {
        "DECOHERENT"
    };
    let expected_vec: Vec<String> = expected.into_iter().collect();
    Ok(json!({
        "coherence": coherence,
        "expected_count": expected_vec.len(),
        "expected_schemes": expected_vec,
        "surfaces": surf_json,
        "mismatches": mismatches,
    }))
}

pub fn test_schema_diff(root: &Path) -> Result<(), String> {
    let base = json!({
        "__schema": {
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [{
                        "name": "version",
                        "args": [],
                        "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}}
                    }]
                },
                {
                    "kind": "ENUM",
                    "name": "CacheSharingMode",
                    "enumValues": [{"name": "SHARED"}, {"name": "LOCKED"}]
                }
            ]
        }
    });

    // 1. Identical -> COHERENT
    let d1 = diff_introspection_schemas(&base, &base);
    if d1["coherence"] != "COHERENT" || d1["breaking"] == true || d1["additive"] == true {
        return Err("test_identical_schema_is_coherent failed".to_string());
    }
    println!("PASS: test_identical_schema_is_coherent");

    // 2. Additive -> PARTIAL
    let mut s2 = base.clone();
    if let Some(fields) = s2
        .pointer_mut("/__schema/types/0/fields")
        .and_then(Value::as_array_mut)
    {
        fields.push(
            json!({"name": "newHelper", "args": [], "type": {"kind": "SCALAR", "name": "String"}}),
        );
    }
    let d2 = diff_introspection_schemas(&base, &s2);
    if d2["coherence"] != "PARTIAL" || d2["added_core_fields"] != json!(["Query.newHelper"]) {
        return Err("test_additive_field_is_partial failed".to_string());
    }
    println!("PASS: test_additive_field_is_partial");

    // 3. Removed core field or enum -> DECOHERENT
    let mut s3 = base.clone();
    if let Some(fields) = s3
        .pointer_mut("/__schema/types/0/fields")
        .and_then(Value::as_array_mut)
    {
        fields.clear();
    }
    if let Some(evs) = s3
        .pointer_mut("/__schema/types/1/enumValues")
        .and_then(Value::as_array_mut)
    {
        evs.retain(|v| v["name"] == "SHARED");
    }
    let d3 = diff_introspection_schemas(&base, &s3);
    if d3["coherence"] != "DECOHERENT" || d3["breaking"] != true {
        return Err("test_removed_core_field_or_enum_is_decoherent failed".to_string());
    }
    println!("PASS: test_removed_core_field_or_enum_is_decoherent");

    // 4. 4-way secret scheme lockstep + drift detection
    let prov: Value = serde_json::from_str(
        &fs::read_to_string(root.join("specs/upstream/UPSTREAM_PROVENANCE.json"))
            .map_err(|e| format!("read provenance: {e}"))?,
    )
    .map_err(|e| format!("parse provenance: {e}"))?;
    let schemes: Vec<String> = prov["secret_schemes"]
        .as_array()
        .ok_or_else(|| "missing secret_schemes".to_string())?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let ok = check_secret_scheme_lockstep(root, &schemes)?;
    if ok["coherence"] != "COHERENT" {
        return Err(format!("4-way secret lockstep DECOHERENT: {ok}"));
    }
    let mut extra = schemes;
    extra.push("oidc-future".to_string());
    let bad = check_secret_scheme_lockstep(root, &extra)?;
    if bad["coherence"] != "DECOHERENT" || bad["mismatches"].as_object().map_or(0, Map::len) != 4 {
        return Err("expected 4 mismatches on injected secret scheme".to_string());
    }
    println!("PASS: test_four_way_secret_lockstep_and_drift_detection");
    println!("SCHEMA DIFF & LOCKSTEP TESTS: 4/4 PASSED");
    Ok(())
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        if ch.is_ascii_uppercase() {
            out.push('_');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn verify_sdk_schema_coverage(root: &Path) -> Result<(), String> {
    let prov: Value = serde_json::from_str(
        &fs::read_to_string(root.join("specs/upstream/UPSTREAM_PROVENANCE.json"))
            .map_err(|e| format!("read provenance: {e}"))?,
    )
    .map_err(|e| format!("parse provenance: {e}"))?;
    let schema_rel = prov["schema_file"]
        .as_str()
        .ok_or_else(|| "missing schema_file in provenance".to_string())?;
    let schema: Value = serde_json::from_str(
        &fs::read_to_string(root.join(schema_rel)).map_err(|e| format!("read schema: {e}"))?,
    )
    .map_err(|e| format!("parse schema: {e}"))?;
    let types = schema
        .pointer("/__schema/types")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing __schema.types".to_string())?;

    let public_objs: Vec<&Value> = types
        .iter()
        .filter(|t| {
            let n = t["name"].as_str().unwrap_or("");
            !n.starts_with('_') && t["kind"] == "OBJECT"
        })
        .collect();
    let public_enums: Vec<&Value> = types
        .iter()
        .filter(|t| {
            let n = t["name"].as_str().unwrap_or("");
            !n.starts_with('_') && t["kind"] == "ENUM"
        })
        .collect();
    let public_inputs: Vec<&Value> = types
        .iter()
        .filter(|t| {
            let n = t["name"].as_str().unwrap_or("");
            !n.starts_with('_') && t["kind"] == "INPUT_OBJECT"
        })
        .collect();

    let rust_src = fs::read_to_string(root.join("sdks/rust/dagger-client/src/schema.rs"))
        .map_err(|e| format!("read Rust schema.rs: {e}"))?;
    for t in &public_objs {
        let name = t["name"].as_str().unwrap_or("");
        if !rust_src.contains(&format!("pub struct {name}<'a>")) {
            return Err(format!("Rust SDK missing object {name}"));
        }
    }
    for t in &public_enums {
        let name = t["name"].as_str().unwrap_or("");
        if !rust_src.contains(&format!("pub enum {name} {{")) {
            return Err(format!("Rust SDK missing enum {name}"));
        }
    }
    for t in &public_inputs {
        let name = t["name"].as_str().unwrap_or("");
        if !rust_src.contains(&format!("pub struct {name} {{")) {
            return Err(format!("Rust SDK missing input {name}"));
        }
    }

    let mut total_fields = 0usize;
    for obj in &public_objs {
        let name = obj["name"].as_str().unwrap_or("");
        let pat = format!(r"(?s)impl<'a> {}<'a> \{{(.*?)\n\}}\n", regex::escape(name));
        let re = Regex::new(&pat).map_err(|e| format!("rust impl regex: {e}"))?;
        let mut body = String::new();
        for cap in re.captures_iter(&rust_src) {
            body.push_str(cap.get(1).map_or("", |m| m.as_str()));
            body.push('\n');
        }
        if body.is_empty() {
            return Err(format!("missing impl block for {name} in Rust schema.rs"));
        }
        if let Some(fields) = obj.get("fields").and_then(Value::as_array) {
            for f in fields {
                let fname = f["name"].as_str().unwrap_or("");
                if fname.starts_with('_') {
                    continue;
                }
                total_fields += 1;
                let snake = camel_to_snake(fname);
                if !body.contains(&format!("pub fn {snake}("))
                    && !body.contains(&format!("pub fn {snake}_("))
                {
                    return Err(format!(
                        "missing method for {name}.{fname} (expected {snake}) in Rust schema.rs"
                    ));
                }
            }
        }
    }

    let zig_gen_path = root.join("sdks/zig/src/gen.zig");
    let zig_src = fs::read_to_string(&zig_gen_path).map_err(|e| {
        format!(
            "read vendored Zig gen.zig '{}': {e}",
            zig_gen_path.display()
        )
    })?;
    for t in &public_objs {
        let name = t["name"].as_str().unwrap_or("");
        if !zig_src.contains(&format!("pub const {name} = struct")) {
            return Err(format!("Zig SDK missing object {name}"));
        }
    }
    for t in &public_enums {
        let name = t["name"].as_str().unwrap_or("");
        if !zig_src.contains(&format!("pub const {name} = enum")) {
            return Err(format!("Zig SDK missing enum {name}"));
        }
    }

    for t in &public_inputs {
        let name = t["name"].as_str().unwrap_or("");
        if !zig_src.contains(&format!("pub const {name} = struct")) {
            return Err(format!("Zig SDK missing input {name}"));
        }
    }
    for obj in &public_objs {
        let name = obj["name"].as_str().unwrap_or("");
        let pat = format!(
            r"(?s)pub const {} = struct \{{(.*?)\n\}};",
            regex::escape(name)
        );
        let re = Regex::new(&pat).map_err(|e| format!("zig struct regex: {e}"))?;
        let cap = re
            .captures(&zig_src)
            .ok_or_else(|| format!("missing struct block for {name} in Zig gen.zig"))?;
        let body = cap.get(1).map_or("", |m| m.as_str());
        if let Some(fields) = obj.get("fields").and_then(Value::as_array) {
            for f in fields {
                let fname = f["name"].as_str().unwrap_or("");
                if fname.starts_with('_') {
                    continue;
                }
                if !body.contains(&format!("pub fn {fname}("))
                    && !body.contains(&format!("pub fn @\"{fname}\"("))
                {
                    return Err(format!("missing method for {name}.{fname} in Zig gen.zig"));
                }
            }
        }
    }
    // Verify full v1.0.1 introspection metadata (__schemaVersion, directives, interfaces)
    if schema.get("__schemaVersion").and_then(Value::as_str) != Some("v1.0.1") {
        return Err(format!(
            "expected __schemaVersion == 'v1.0.1' in {schema_rel}, got {:?}",
            schema.get("__schemaVersion")
        ));
    }
    let field_dirs: usize = types
        .iter()
        .filter_map(|t| t.get("fields").and_then(Value::as_array))
        .flatten()
        .map(|f| {
            f.get("directives")
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
        })
        .sum();
    let obj_ifaces: usize = types
        .iter()
        .filter(|t| {
            t.get("interfaces")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        })
        .count();
    if field_dirs == 0 || obj_ifaces == 0 {
        return Err(format!(
            "introspection {schema_rel} missing directives ({field_dirs}) or interfaces ({obj_ifaces})"
        ));
    }

    let swift_src = fs::read_to_string(root.join("sdks/swift/Sources/DaggerClient/Schema.swift"))
        .map_err(|e| format!("read Swift Schema.swift: {e}"))?;
    for (label, src, needles) in [
        (
            "Rust schema.rs",
            rust_src.as_str(),
            &[
                "pub reproducible: Option<bool>",
                "pub include_compacted: Option<bool>",
                "pub fn changes(",
                "pub trait Exportable<'a>",
                "pub trait Node<'a>",
                "pub trait SocketServer<'a>",
                "pub trait Syncer<'a>",
                "pub struct ExportableClient<'a>",
                "pub struct NodeClient<'a>",
                "pub struct SocketServerClient<'a>",
                "pub struct SyncerClient<'a>",
                "impl<'a> Loadable<'a> for NodeClient<'a>",
                "pub fn sync(&self) -> Result<Container<'a>, SdkError>",
                "pub fn spawn(&self) -> Result<Agent<'a>, SdkError>",
                "pub fn send(&self, message: impl Into<String>) -> Result<AgentMessage<'a>, SdkError>",
                "pub fn socket_listener(&self) -> Result<SocketListener<'a>, SdkError>",
                "pub fn stat(&self, path: impl Into<String>) -> Result<Option<Stat<'a>>, SdkError>",
                "pub fn node(&self, id: impl IntoId) -> Result<Option<NodeClient<'a>>, SdkError>",
                "pub fn env_variables(&self) -> Result<Vec<EnvVariable<'a>>, SdkError>",
                "pub fn entries(&self) -> Result<Vec<String>, SdkError>",
                "source: impl IntoId",
                "cache: impl IntoId",
            ][..],
        ),
        (
            "Zig gen.zig",
            zig_src.as_str(),
            &[
                "reproducible: ?bool",
                "includeCompacted: ?bool",
                "pub fn changes(",
            ][..],
        ),
        (
            "Swift Schema.swift",
            swift_src.as_str(),
            &[
                "reproducible: Bool? = nil",
                "includeCompacted: Bool? = nil",
                "public func changes(",
            ][..],
        ),
    ] {
        for needle in needles {
            if !src.contains(needle) {
                return Err(format!("{label} missing v1.0.1 marker '{needle}'"));
            }
        }
    }
    for t in &public_objs {
        let name = t["name"].as_str().unwrap_or("");
        if !swift_src.contains(&format!("public struct {name}: Sendable")) {
            return Err(format!("Swift SDK missing object {name}"));
        }
    }
    for t in &public_enums {
        let name = t["name"].as_str().unwrap_or("");
        if !swift_src.contains(&format!("public enum {name}: String")) {
            return Err(format!("Swift SDK missing enum {name}"));
        }
    }
    for t in &public_inputs {
        let name = t["name"].as_str().unwrap_or("");
        if !swift_src.contains(&format!(
            "public struct {name}: Sendable, Equatable, GraphQLEncodable"
        )) {
            return Err(format!("Swift SDK missing input {name}"));
        }
    }
    for obj in &public_objs {
        let name = obj["name"].as_str().unwrap_or("");
        let pat = format!(
            r"(?s)public struct {}: Sendable \{{(.*?)\n\}}\n",
            regex::escape(name)
        );
        let re = Regex::new(&pat).map_err(|e| format!("swift struct regex: {e}"))?;
        let cap = re
            .captures(&swift_src)
            .ok_or_else(|| format!("missing struct block for {name} in Swift Schema.swift"))?;
        let body = cap.get(1).map_or("", |m| m.as_str());
        if let Some(fields) = obj.get("fields").and_then(Value::as_array) {
            for f in fields {
                let fname = f["name"].as_str().unwrap_or("");
                if fname.starts_with('_') {
                    continue;
                }
                if !body.contains(&format!("public func {fname}("))
                    && !body.contains(&format!("public func `{fname}`("))
                {
                    return Err(format!(
                        "missing method for {name}.{fname} in Swift Schema.swift"
                    ));
                }
            }
        }
    }

    let csharp_src =
        fs::read_to_string(root.join("sdks/csharp/src/Ckodex.Dagger/Generated/Schema.cs"))
            .map_err(|e| format!("read C# Schema.cs: {e}"))?;
    for t in &public_objs {
        let name = t["name"].as_str().unwrap_or("");
        if !csharp_src.contains(&format!("public sealed class {name}\n")) {
            return Err(format!("C# SDK missing object {name}"));
        }
    }
    for t in &public_enums {
        let name = t["name"].as_str().unwrap_or("");
        if !csharp_src.contains(&format!("public enum {name}\n")) {
            return Err(format!("C# SDK missing enum {name}"));
        }
    }
    for t in &public_inputs {
        let name = t["name"].as_str().unwrap_or("");
        if !csharp_src.contains(&format!("public sealed class {name} : IGraphQlEncodable")) {
            return Err(format!("C# SDK missing input {name}"));
        }
    }
    for obj in &public_objs {
        let name = obj["name"].as_str().unwrap_or("");
        let pat = format!(
            r"(?s)public sealed class {}\n    \{{(.*?)\n    \}}\n",
            regex::escape(name)
        );
        let re = Regex::new(&pat).map_err(|e| format!("csharp class regex: {e}"))?;
        let cap = re
            .captures(&csharp_src)
            .ok_or_else(|| format!("missing class block for {name} in C# Schema.cs"))?;
        let body = cap.get(1).map_or("", |m| m.as_str());
        if let Some(fields) = obj.get("fields").and_then(Value::as_array) {
            for f in fields {
                let fname = f["name"].as_str().unwrap_or("");
                if fname.starts_with('_') {
                    continue;
                }
                let mut chars = fname.chars();
                let pascal = match chars.next() {
                    Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => String::new(),
                };
                let pat_m = format!(r"\b{pascal}_?\(");
                let re_m = Regex::new(&pat_m).map_err(|e| format!("csharp method regex: {e}"))?;
                if !re_m.is_match(body) {
                    return Err(format!(
                        "missing method for {name}.{fname} (expected {pascal}) in C# Schema.cs"
                    ));
                }
            }
        }
    }

    let blood_src = fs::read_to_string(root.join("sdks/blood/src/schema.blood"))
        .map_err(|e| format!("read Blood schema.blood: {e}"))?;
    for t in &public_objs {
        let name = t["name"].as_str().unwrap_or("");
        if !blood_src.contains(&format!("pub struct {name} {{")) {
            return Err(format!("Blood SDK missing object {name}"));
        }
    }
    for t in &public_enums {
        let name = t["name"].as_str().unwrap_or("");
        if !blood_src.contains(&format!("pub enum {name} {{")) {
            return Err(format!("Blood SDK missing enum {name}"));
        }
    }
    for t in &public_inputs {
        let name = t["name"].as_str().unwrap_or("");
        if !blood_src.contains(&format!("pub struct {name} {{")) {
            return Err(format!("Blood SDK missing input {name}"));
        }
    }
    for obj in &public_objs {
        let name = obj["name"].as_str().unwrap_or("");
        if let Some(fields) = obj.get("fields").and_then(Value::as_array) {
            for f in fields {
                let fname = f["name"].as_str().unwrap_or("");
                if fname.starts_with('_') {
                    continue;
                }
                let snake = camel_to_snake(fname);
                if !blood_src.contains(&format!("pub fn {name}.{snake}("))
                    && !blood_src.contains(&format!("pub fn {name}.{snake}_("))
                {
                    return Err(format!(
                        "missing method for {name}.{fname} (expected {snake}) in Blood schema.blood"
                    ));
                }
            }
        }
    }

    let canon_h = fs::read(root.join("specs/abi/dagger.h"))
        .map_err(|e| format!("read specs/abi/dagger.h: {e}"))?;
    let swift_h = fs::read(root.join("sdks/swift/Sources/CDaggerABI/include/dagger.h"))
        .map_err(|e| format!("read Swift dagger.h: {e}"))?;
    if canon_h != swift_h {
        return Err(
            "sdks/swift/Sources/CDaggerABI/include/dagger.h drifted from specs/abi/dagger.h"
                .to_string(),
        );
    }
    let blood_h = fs::read(root.join("sdks/blood/csrc/include/dagger.h"))
        .map_err(|e| format!("read Blood dagger.h: {e}"))?;
    if canon_h != blood_h {
        return Err("sdks/blood/csrc/include/dagger.h drifted from specs/abi/dagger.h".to_string());
    }

    println!(
        "SDK SCHEMA COVERAGE PASSED: rust={o}/{o} objects, {e}/{e} enums, {i}/{i} inputs, {f}/{f} fields; zig={o}/{o} objects, {e}/{e} enums, {i}/{i} inputs, {f}/{f} fields; swift={o}/{o} objects, {e}/{e} enums, {i}/{i} inputs, {f}/{f} fields; csharp={o}/{o} objects, {e}/{e} enums, {i}/{i} inputs, {f}/{f} fields; blood={o}/{o} objects, {e}/{e} enums, {i}/{i} inputs, {f}/{f} fields; c_abi_header=EXACT",
        o = public_objs.len(),
        e = public_enums.len(),
        i = public_inputs.len(),
        f = total_fields
    );
    Ok(())
}

fn parse_semver_key(tag: &str) -> (u32, u32, u32, i32, u32) {
    let Ok(re) = Regex::new(r"^v(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?$") else {
        return (0, 0, 0, -1, 0);
    };
    let Some(cap) = re.captures(tag) else {
        return (0, 0, 0, -1, 0);
    };
    let maj = cap
        .get(1)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let min = cap
        .get(2)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let pat = cap
        .get(3)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let rank = match cap.get(4).map(|m| m.as_str()) {
        None => 4,
        Some("rc") => 3,
        Some("beta") => 2,
        Some("alpha") => 1,
        _ => -1,
    };
    let pre = cap
        .get(5)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    (maj, min, pat, rank, pre)
}

fn curl_bin() -> &'static str {
    if Path::new("/opt/homebrew/opt/curl/bin/curl").exists() {
        "/opt/homebrew/opt/curl/bin/curl"
    } else {
        "curl"
    }
}

fn is_valid_v1_0_tag(tag: &str) -> bool {
    let Ok(re) = Regex::new(r"^v1\.0\.[0-9]+[A-Za-z0-9._-]*$") else {
        return false;
    };
    re.is_match(tag) && !tag.contains("..") && !tag.contains('/')
}

fn discover_upstream_v1_tags(root: &Path) -> Result<Vec<(String, String)>, String> {
    let out = run_cmd_checked(
        "git",
        &["ls-remote", "--tags", UPSTREAM_REPO, "refs/tags/v1.0.*"],
        root,
        &[],
    )?;
    let mut tags = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((sha, rref)) = line.split_once('\t') else {
            continue;
        };
        if rref.ends_with("^{}") {
            continue;
        }
        let tag = rref.trim_start_matches("refs/tags/");
        if parse_semver_key(tag).0 > 0 {
            tags.push((tag.to_string(), sha.to_string()));
        }
    }
    tags.sort_by_key(|(t, _)| parse_semver_key(t));
    Ok(tags)
}

fn fetch_text_https(root: &Path, url: &str) -> Result<String, String> {
    run_cmd_checked(
        curl_bin(),
        &[
            "--proto",
            "=https",
            "--tlsv1.3",
            "-fsSL",
            "--max-time",
            "30",
            "-A",
            "ckodex-parity-watch/1.0",
            url,
        ],
        root,
        &[],
    )
}

fn parse_upstream_secret_schemes(go_src: &str) -> Result<Vec<String>, String> {
    let re = Regex::new(r"(?s)var\s+resolvers\s*=\s*map\[string\]SecretResolver\s*\{(.*?)\n\}")
        .map_err(|e| format!("resolvers regex: {e}"))?;
    let cap = re.captures(go_src).ok_or_else(|| {
        "could not locate resolvers map in upstream secretprovider.go".to_string()
    })?;
    let key_re = Regex::new(r#""([a-z0-9+]+)"\s*:"#).map_err(|e| format!("key regex: {e}"))?;
    let set: BTreeSet<String> = key_re
        .captures_iter(cap.get(1).map_or("", |m| m.as_str()))
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect();
    Ok(set.into_iter().collect())
}

fn parse_upstream_engine_config_keys(go_src: &str) -> Result<Vec<String>, String> {
    let re = Regex::new(r"(?s)type\s+Config\s+struct\s*\{(.*?)\n\}")
        .map_err(|e| format!("config regex: {e}"))?;
    let cap = re.captures(go_src).ok_or_else(|| {
        "could not locate type Config struct in upstream engine/config/config.go".to_string()
    })?;
    let key_re =
        Regex::new(r#"`json:"([A-Za-z0-9_]+),"#).map_err(|e| format!("json key regex: {e}"))?;
    let set: BTreeSet<String> = key_re
        .captures_iter(cap.get(1).map_or("", |m| m.as_str()))
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect();
    Ok(set.into_iter().collect())
}

pub fn parity_sync(
    root: &Path,
    apply: bool,
    tag_opt: Option<&str>,
    strict: bool,
    allow_breaking: bool,
) -> Result<(), String> {
    let prov_path = root.join("specs/upstream/UPSTREAM_PROVENANCE.json");
    let prov_raw = fs::read_to_string(&prov_path).map_err(|e| format!("read provenance: {e}"))?;
    let prov: Value =
        serde_json::from_str(&prov_raw).map_err(|e| format!("parse provenance: {e}"))?;

    let tags = discover_upstream_v1_tags(root)?;
    let (latest_tag, latest_sha) = tags
        .last()
        .cloned()
        .ok_or_else(|| "no upstream v1.0.* tags discovered".to_string())?;

    if !apply {
        let check_tag = tag_opt.unwrap_or(&latest_tag);
        if !is_valid_v1_0_tag(check_tag) {
            return Err(format!("invalid or disallowed --tag '{check_tag}'"));
        }
        let check_sha = tags
            .iter()
            .find(|(t, _)| t == check_tag)
            .map(|(_, s)| s.clone())
            .unwrap_or_else(|| latest_sha.clone());
        let secret_go = fetch_text_https(
            root,
            &format!("{RAW_BASE}/{check_tag}/engine/client/secretprovider/secretprovider.go"),
        )?;
        let config_go = fetch_text_https(
            root,
            &format!("{RAW_BASE}/{check_tag}/engine/config/config.go"),
        )?;
        let up_schemes = parse_upstream_secret_schemes(&secret_go)?;
        let up_keys = parse_upstream_engine_config_keys(&config_go)?;
        let pinned_schemes: Vec<String> = prov["secret_schemes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut pinned_schemes_sorted = pinned_schemes;
        pinned_schemes_sorted.sort();
        let mut pinned_keys_sorted: Vec<String> = prov["engine_config_top_keys"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        pinned_keys_sorted.sort();

        let lockstep = check_secret_scheme_lockstep(root, &up_schemes)?;
        let tag_match = prov["upstream_tag"].as_str() == Some(latest_tag.as_str());
        let schemes_match = up_schemes == pinned_schemes_sorted;
        let keys_match = up_keys == pinned_keys_sorted;
        let lockstep_ok = lockstep["coherence"] == "COHERENT";
        let state = if !schemes_match || !keys_match || !lockstep_ok {
            "DECOHERENT"
        } else if !tag_match {
            "BEHIND_UPSTREAM"
        } else {
            "COHERENT"
        };

        let report = json!({
            "schema": "ckodex.upstream.drift-report.v1",
            "timestamp_unix_s": now_unix_s(),
            "coherence": state,
            "pinned_tag": prov["upstream_tag"],
            "pinned_commit": prov["upstream_commit"],
            "checked_tag": check_tag,
            "checked_commit": check_sha,
            "latest_upstream_tag": latest_tag,
            "latest_upstream_commit": latest_sha,
            "checks": {
                "tag_up_to_date": tag_match,
                "secret_schemes_match": schemes_match,
                "engine_config_keys_match": keys_match,
                "four_way_secret_lockstep": lockstep["coherence"],
            }
        });
        let report_path = root.join("specs/upstream/drift-report.json");
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n";
        fs::write(&report_path, &text).map_err(|e| format!("write drift-report: {e}"))?;
        print!("{text}");
        if state == "DECOHERENT" || (strict && state != "COHERENT") {
            return Err(format!("parity drift state: {state}"));
        }
        return Ok(());
    }

    let tag = tag_opt.ok_or_else(|| "--apply requires --tag <v1.0.*>".to_string())?;
    if !is_valid_v1_0_tag(tag) {
        return Err(format!("invalid or disallowed --tag '{tag}'"));
    }
    let commit_sha = tags
        .iter()
        .find(|(t, _)| t == tag)
        .map(|(_, s)| s.clone())
        .ok_or_else(|| format!("tag {tag} not found on upstream {UPSTREAM_REPO}"))?;

    let ver_no_v = tag.trim_start_matches('v');
    let os_name = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    let tar_name = format!("dagger_{tag}_{os_name}_{arch}.tar.gz");
    let checksums = fetch_text_https(root, &format!("{DL_BASE}/{ver_no_v}/checksums.txt"))?;
    let expected_sha = checksums
        .lines()
        .find_map(|ln| {
            let mut it = ln.split_whitespace();
            let sha = it.next()?;
            let name = it.next()?;
            if name == tar_name {
                Some(sha.to_string())
            } else {
                None
            }
        })
        .ok_or_else(|| format!("{tar_name} not found in upstream checksums.txt for {tag}"))?;

    let cache_dir = root.join(format!(".cache/dagger-{tag}"));
    fs::create_dir_all(&cache_dir).map_err(|e| format!("create cache dir: {e}"))?;
    let tar_path = cache_dir.join(&tar_name);
    if !tar_path.exists() {
        let tar_str = tar_path.to_string_lossy().into_owned();
        let url = format!("{DL_BASE}/{ver_no_v}/{tar_name}");
        run_cmd_checked(
            curl_bin(),
            &[
                "--proto",
                "=https",
                "--tlsv1.3",
                "-fsSL",
                "--max-time",
                "120",
                "-o",
                &tar_str,
                &url,
            ],
            root,
            &[],
        )?;
    }
    let bytes = fs::read(&tar_path).map_err(|e| format!("read tarball: {e}"))?;
    let actual_sha = crate::sha256_hex(&bytes);
    if actual_sha != expected_sha {
        let _ = fs::remove_file(&tar_path);
        return Err(format!(
            "checksum mismatch for {tar_name}: expected {expected_sha}, got {actual_sha}"
        ));
    }
    let tar_str = tar_path.to_string_lossy().into_owned();
    let cache_str = cache_dir.to_string_lossy().into_owned();
    run_cmd_checked(
        "tar",
        &["-xzf", &tar_str, "-C", &cache_str, "dagger"],
        root,
        &[],
    )?;
    let cli_bin = cache_dir.join("dagger");
    let cli_str = cli_bin.to_string_lossy().into_owned();

    let intro_query = "query IntrospectionQuery { __schemaVersion __schema { queryType { name } mutationType { name } subscriptionType { name } types { ...FullType } directives { name description locations args(includeDeprecated: true) { ...InputValue } } } } fragment FullType on __Type { kind name description fields(includeDeprecated: true) { name description args(includeDeprecated: true) { ...InputValue } type { ...TypeRef } isDeprecated deprecationReason directives { ...DirectiveApplication } } inputFields(includeDeprecated: true) { ...InputValue } interfaces { ...TypeRef } enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason } possibleTypes { ...TypeRef } } fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue directives { ...DirectiveApplication } } fragment DirectiveApplication on _DirectiveApplication { name args { name value } } fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";
    let mut query_args = vec!["api", "with-session", "cargo", "run"];
    if crate::cargo_offline_enabled() {
        query_args.push("--offline");
    }
    query_args.extend([
        "--locked",
        "--quiet",
        "--manifest-path",
        "services/ckx-dagger/Cargo.toml",
        "--",
        "query",
        "--gql",
        intro_query,
        "--json",
    ]);
    let res = run_cmd(&cli_str, &query_args, root, &[("DO_NOT_TRACK", "1")], None)?;
    if res.code != 0 {
        return Err(format!(
            "live schema extraction failed:\n{}\n{}",
            res.stdout, res.stderr
        ));
    }
    let parsed: Value = serde_json::from_str(res.stdout.trim())
        .map_err(|e| format!("parse introspection output: {e}"))?;
    let schema_obj = parsed
        .pointer("/data/__schema")
        .or_else(|| parsed.pointer("/response/data/__schema"))
        .cloned()
        .ok_or_else(|| "missing data.__schema in introspection response".to_string())?;
    let schema_ver = parsed
        .pointer("/data/__schemaVersion")
        .or_else(|| parsed.pointer("/response/data/__schemaVersion"))
        .cloned();
    let new_schema = match schema_ver {
        Some(v) if !v.is_null() => json!({ "__schema": schema_obj, "__schemaVersion": v }),
        _ => json!({ "__schema": schema_obj }),
    };

    let old_schema_rel = prov["schema_file"]
        .as_str()
        .ok_or_else(|| "missing old schema_file".to_string())?;
    let old_schema: Value = serde_json::from_str(
        &fs::read_to_string(root.join(old_schema_rel))
            .map_err(|e| format!("read old schema: {e}"))?,
    )
    .map_err(|e| format!("parse old schema: {e}"))?;
    let diff = diff_introspection_schemas(&old_schema, &new_schema);
    if diff["coherence"] == "DECOHERENT" && !allow_breaking {
        return Err(
            "aborting --apply: DECOHERENT breaking schema changes require --allow-breaking + ADR"
                .to_string(),
        );
    }

    let secret_go = fetch_text_https(
        root,
        &format!("{RAW_BASE}/{tag}/engine/client/secretprovider/secretprovider.go"),
    )?;
    let config_go = fetch_text_https(root, &format!("{RAW_BASE}/{tag}/engine/config/config.go"))?;
    let up_schemes = parse_upstream_secret_schemes(&secret_go)?;
    let up_keys = parse_upstream_engine_config_keys(&config_go)?;

    let manifest_path = root.join("specs/formal/manifest.sha384.json");
    let old_manifest_raw =
        fs::read_to_string(&manifest_path).map_err(|e| format!("read manifest: {e}"))?;
    let new_schema_rel = format!("specs/upstream/dagger-{tag}-introspection.json");
    let new_schema_path = root.join(&new_schema_rel);
    let existed = new_schema_path.exists();
    let canonical = serde_json::to_string_pretty(&new_schema).map_err(|e| e.to_string())? + "\n";

    let types = new_schema
        .pointer("/__schema/types")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing types".to_string())?;
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_fields = 0usize;
    let mut non_builtin_types = 0usize;
    let mut public_objects = 0usize;
    let mut public_enums = 0usize;
    let mut public_inputs = 0usize;
    let mut public_fields = 0usize;
    for t in types {
        let name = t["name"].as_str().unwrap_or("");
        let k = t["kind"].as_str().unwrap_or("UNKNOWN").to_string();
        *by_kind.entry(k.clone()).or_insert(0) += 1;
        if !name.starts_with("__") {
            non_builtin_types += 1;
        }
        if !name.starts_with('_') {
            match k.as_str() {
                "OBJECT" => {
                    public_objects += 1;
                    if let Some(fs) = t.get("fields").and_then(Value::as_array) {
                        public_fields += fs
                            .iter()
                            .filter(|f| !f["name"].as_str().unwrap_or("").starts_with('_'))
                            .count();
                    }
                }
                "ENUM" => public_enums += 1,
                "INPUT_OBJECT" => public_inputs += 1,
                _ => {}
            }
        }
        if let Some(fs) = t.get("fields").and_then(Value::as_array) {
            total_fields += fs.len();
        }
    }
    let new_prov = json!({
        "schema": "ckodex.upstream.provenance.v1",
        "upstream_tag": tag,
        "upstream_commit": commit_sha,
        "cli_archive_sha256": actual_sha,
        "schema_file": new_schema_rel,
        "schema_sha384": sha384_hex(canonical.as_bytes()),
        "total_types": types.len(),
        "non_builtin_types": non_builtin_types,
        "public_api_counts": {
            "objects": public_objects,
            "enums": public_enums,
            "inputs": public_inputs,
            "fields": public_fields,
        },
        "types_by_kind": by_kind,
        "total_fields": total_fields,
        "secret_schemes": up_schemes,
        "engine_config_top_keys": up_keys,
    });

    let dagger_toml_path = root.join("ci/dagger.toml");
    let old_dagger_toml = fs::read_to_string(&dagger_toml_path)
        .map_err(|e| format!("read {}: {e}", dagger_toml_path.display()))?;
    let engine_ver_re =
        Regex::new(r#"(?m)^engineVersion\s*=\s*"[^"]*""#).map_err(|e| format!("regex: {e}"))?;

    let apply_res = (|| -> Result<(), String> {
        fs::write(&new_schema_path, &canonical).map_err(|e| format!("write new schema: {e}"))?;
        let prov_out = serde_json::to_string_pretty(&new_prov).map_err(|e| e.to_string())? + "\n";
        fs::write(&prov_path, &prov_out).map_err(|e| format!("write new provenance: {e}"))?;
        let new_ev_line = format!("engineVersion = \"{tag}\"");
        let updated_toml = engine_ver_re.replace_all(&old_dagger_toml, new_ev_line.as_str());
        fs::write(&dagger_toml_path, updated_toml.as_ref())
            .map_err(|e| format!("update {}: {e}", dagger_toml_path.display()))?;
        run_cmd_checked(
            "make",
            &[
                "-C",
                "specs/conformance/cabi-harness",
                "live-upstream-rust",
                "live-upstream-zig",
            ],
            root,
            &[],
        )?;
        run_cmd_checked(
            &cli_str,
            &[
                "api",
                "with-session",
                "./specs/conformance/cabi-harness/live-upstream-rust",
            ],
            root,
            &[("DO_NOT_TRACK", "1"), ("EXPECTED_DAGGER_VERSION", tag)],
        )?;
        run_cmd_checked(
            &cli_str,
            &[
                "api",
                "with-session",
                "./specs/conformance/cabi-harness/live-upstream-zig",
            ],
            root,
            &[("DO_NOT_TRACK", "1"), ("EXPECTED_DAGGER_VERSION", tag)],
        )?;
        crate::formal::freeze_manifest(root, &manifest_path)?;
        crate::formal::run_all(
            root,
            &manifest_path,
            &root.join("specs/formal/receipt.json"),
        )?;
        crate::formal::run_negative_tamper(root)?;
        Ok(())
    })();

    if let Err(err) = apply_res {
        let _ = fs::write(&prov_path, &prov_raw);
        let _ = fs::write(&manifest_path, &old_manifest_raw);
        let _ = fs::write(&dagger_toml_path, &old_dagger_toml);
        if !existed && new_schema_rel != old_schema_rel {
            let _ = fs::remove_file(&new_schema_path);
        }
        return Err(err);
    }
    println!("UPSTREAM SYNC SUCCEEDED: promoted to {tag} ({commit_sha})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_0_tag_validation_accepts_patch_releases_and_rejects_traversal() {
        assert!(is_valid_v1_0_tag("v1.0.0"));
        assert!(is_valid_v1_0_tag("v1.0.1"));
        assert!(is_valid_v1_0_tag("v1.0.12-rc.1"));
        assert!(!is_valid_v1_0_tag("v1.1.0"));
        assert!(!is_valid_v1_0_tag("v1.0.1/../evil"));
        assert!(!is_valid_v1_0_tag("v1.0.x"));
        assert!(!is_valid_v1_0_tag("v1.0."));
    }
}
