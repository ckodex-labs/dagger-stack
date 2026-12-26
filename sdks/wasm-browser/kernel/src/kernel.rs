#![forbid(unsafe_code)]
//! Zero-network WebAssembly browser kernel for Dagger 1.0 + CKODEX CNSA 2.0 assurance.
//!
//! Runs identically inside `wasm32-unknown-unknown` (V8/SpiderMonkey/JavaScriptCore) and
//! native Rust tests: embeds frozen Zone `Z0` Rego policies via Microsoft `regorus 0.15.0`,
//! pure-Rust FIPS 204 `ML-DSA-87` verification (`ml-dsa 0.1.3`), RFC 9162 SHA-384 Merkle
//! inclusion verification (`libdagger-domain`), and hermetic GraphQL DAG query builders.

use std::cell::RefCell;

use libdagger_domain::{
    CacheTrustTier, CriticalPathSummary, MerkleInclusionProof, QueryBuilder, SpanCacheDiffEntry,
    TraceRunSnapshot, TraceSpanRecord, analyze_trace_critical_path, diff_trace_runs, sha384_hex,
    validate_immutable_digest_ref, validate_secret_spec, validate_trusted_root_json,
    verify_merkle_inclusion_proof,
};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use regorus::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const OFFLINE_BUNDLE_CONTEXT: &[u8] = b"ckodex.libdagger.slsa.bundle.v1";

/// Maximum UTF-8 JSON input payload size accepted by the WASM browser kernel (2 MiB).
pub const MAX_WASM_INPUT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum JSON container (`{` / `[`) nesting depth accepted by the WASM browser kernel.
pub const MAX_JSON_DEPTH: usize = 64;

const FIPS_CRYPTO_REGO: &str = include_str!("../../../../specs/policy/fips_crypto.rego");
const ZONE_BOUNDARIES_REGO: &str = include_str!("../../../../specs/policy/zone_boundaries.rego");
const SUPPLY_CHAIN_REGO: &str = include_str!("../../../../specs/policy/supply_chain.rego");
const LEASED_SCOPE_REGO: &str = include_str!("../../../../specs/policy/leased_scope.rego");

fn build_engine() -> Result<Engine, String> {
    let mut engine = Engine::new();
    engine
        .add_policy(
            "specs/policy/fips_crypto.rego".to_string(),
            FIPS_CRYPTO_REGO.to_string(),
        )
        .map_err(|e| format!("regorus load fips_crypto.rego: {e}"))?;
    engine
        .add_policy(
            "specs/policy/zone_boundaries.rego".to_string(),
            ZONE_BOUNDARIES_REGO.to_string(),
        )
        .map_err(|e| format!("regorus load zone_boundaries.rego: {e}"))?;
    engine
        .add_policy(
            "specs/policy/supply_chain.rego".to_string(),
            SUPPLY_CHAIN_REGO.to_string(),
        )
        .map_err(|e| format!("regorus load supply_chain.rego: {e}"))?;
    engine
        .add_policy(
            "specs/policy/leased_scope.rego".to_string(),
            LEASED_SCOPE_REGO.to_string(),
        )
        .map_err(|e| format!("regorus load leased_scope.rego: {e}"))?;
    Ok(engine)
}

thread_local! {
    static WASM_REGO_ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
}

fn eval_rego_rule(rule_path: &str, input_json: &str) -> Result<Vec<String>, String> {
    WASM_REGO_ENGINE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(build_engine()?);
        }
        let Some(eng) = slot.as_mut() else {
            return Err("regorus engine failed to initialize".to_string());
        };
        eng.set_input_json(input_json)
            .map_err(|e| format!("invalid Rego input JSON: {e}"))?;
        let val = eng
            .eval_rule(rule_path.to_string())
            .map_err(|e| format!("regorus eval '{rule_path}' failed: {e}"))?;
        let set = val
            .as_set()
            .map_err(|e| format!("regorus rule '{rule_path}' did not yield a set: {e}"))?;
        let mut denies = Vec::with_capacity(set.len());
        for item in set.iter() {
            let msg = item
                .as_string()
                .map(|s| s.to_string())
                .unwrap_or_else(|_| item.to_string());
            denies.push(msg);
        }
        denies.sort();
        Ok(denies)
    })
}

/// Evaluates the frozen `leased_scope.rego` policy (`I1-I12`) against JSON input.
pub fn eval_leased_scope_policy(input_json: &str) -> Result<Vec<String>, String> {
    if input_json.len() > MAX_WASM_INPUT_BYTES {
        return Err(format!(
            "WASM input exceeds MAX_WASM_INPUT_BYTES ({} > {})",
            input_json.len(),
            MAX_WASM_INPUT_BYTES
        ));
    }
    check_json_depth(input_json, MAX_JSON_DEPTH)?;
    eval_rego_rule("data.ckodex.monorepo.leased_scope.deny", input_json)
}

fn check_json_depth(input: &str, max_depth: usize) -> Result<(), String> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for b in input.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(format!(
                        "JSON nesting depth exceeds MAX_JSON_DEPTH ({max_depth})"
                    ));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

fn err_json(msg: &str) -> String {
    json!({
        "ok": false,
        "verified": false,
        "valid": false,
        "admitted": false,
        "error": msg
    })
    .to_string()
}

fn escape_gql_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Deserialize)]
struct EvalRegoReq {
    policy: String,
    input: Value,
}

#[derive(Deserialize)]
struct SignedBundlePayload {
    artifact_digest_ref: String,
    algorithm: String,
    payload_sha384: String,
    verifying_key_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
struct VerifyBundleReq {
    expected_digest_ref: String,
    bundle: SignedBundlePayload,
    trusted_root: Option<Value>,
}

#[derive(Deserialize)]
struct MerkleProofPayload {
    leaf_index: usize,
    tree_size: usize,
    leaf_hash_hex: String,
    audit_path_hex: Vec<String>,
    root_hex: String,
}

#[derive(Deserialize)]
struct VerifyMerkleReq {
    leaf_text: String,
    proof: MerkleProofPayload,
}

#[derive(Deserialize)]
struct TraceSpanDto {
    span_id: String,
    #[serde(default)]
    parent_span_id: Option<String>,
    operation: String,
    vertex_digest_sha384: String,
    input_digest_sha384: String,
    policy_epoch: String,
    trust_epoch: String,
    trust_tier: String,
    cached: bool,
    start_ms: u64,
    end_ms: u64,
    status_ok: bool,
    #[serde(default)]
    error_summary: Option<String>,
    #[serde(default)]
    merkle_leaf_index: Option<usize>,
}

#[derive(Deserialize)]
struct TraceRunDto {
    run_id: String,
    trace_id: String,
    workspace: String,
    policy_epoch: String,
    trust_epoch: String,
    spans: Vec<TraceSpanDto>,
    #[serde(default)]
    evidence_merkle_root_sha384: Option<String>,
}

#[derive(Deserialize)]
struct DiffTracesReq {
    baseline: TraceRunDto,
    candidate: TraceRunDto,
}

fn parse_trace_tier(raw: &str) -> Result<CacheTrustTier, String> {
    match raw {
        "protected-rw" | "protected" => Ok(CacheTrustTier::ProtectedRw),
        "isolated-pr-ro" | "pr" => Ok(CacheTrustTier::IsolatedPrRo),
        "untrusted-sandbox" => Ok(CacheTrustTier::UntrustedSandbox),
        other => Err(format!("invalid trust_tier '{other}'")),
    }
}

fn parse_trace_run(dto: TraceRunDto) -> Result<TraceRunSnapshot, String> {
    let mut spans = Vec::with_capacity(dto.spans.len());
    for sp in dto.spans {
        spans.push(TraceSpanRecord {
            span_id: sp.span_id,
            parent_span_id: sp.parent_span_id,
            operation: sp.operation,
            vertex_digest_sha384: sp.vertex_digest_sha384,
            input_digest_sha384: sp.input_digest_sha384,
            policy_epoch: sp.policy_epoch,
            trust_epoch: sp.trust_epoch,
            trust_tier: parse_trace_tier(&sp.trust_tier)?,
            cached: sp.cached,
            start_ms: sp.start_ms,
            end_ms: sp.end_ms,
            status_ok: sp.status_ok,
            error_summary: sp.error_summary,
            merkle_leaf_index: sp.merkle_leaf_index,
        });
    }
    Ok(TraceRunSnapshot {
        run_id: dto.run_id,
        trace_id: dto.trace_id,
        workspace: dto.workspace,
        policy_epoch: dto.policy_epoch,
        trust_epoch: dto.trust_epoch,
        spans,
        evidence_merkle_root_sha384: dto.evidence_merkle_root_sha384,
    })
}

fn summary_to_json(s: &CriticalPathSummary) -> Value {
    json!({
        "total_wall_ms": s.total_wall_ms,
        "critical_path_ms": s.critical_path_ms,
        "critical_span_ids": s.critical_span_ids,
        "cache_hit_count": s.cache_hit_count,
        "cache_miss_count": s.cache_miss_count,
        "cache_hit_ratio_bps": s.cache_hit_ratio_bps,
        "failed_span_count": s.failed_span_count,
        "trace_digest_sha384": s.trace_digest_sha384,
    })
}

fn diff_entry_to_json(d: &SpanCacheDiffEntry) -> Value {
    json!({
        "operation": d.operation,
        "baseline_span_id": d.baseline_span_id,
        "candidate_span_id": d.candidate_span_id,
        "cause": d.cause.as_str(),
        "baseline_duration_ms": d.baseline_duration_ms,
        "candidate_duration_ms": d.candidate_duration_ms,
        "delta_duration_ms": d.delta_duration_ms,
        "explanation": d.explanation,
        "is_root_cause": d.is_root_cause,
    })
}

#[derive(Deserialize)]
#[serde(tag = "job", rename_all = "snake_case")]
enum BuildQueryReq {
    Version,
    CacheVolume {
        key: String,
    },
    DirectoryWriteRead {
        path: String,
        contents: String,
    },
    HardenedContainerPlan {
        image: String,
        cmd: Vec<String>,
        cache_key: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ValidateUriReq {
    Secret {
        uri: String,
        #[serde(default)]
        byte_len: usize,
    },
    Engine {
        uri: String,
    },
}

#[derive(Serialize)]
struct StateVectorSummary {
    presence: &'static str,
    valence: &'static str,
    coherence: &'static str,
    evidence_status: &'static str,
}

/// Dispatches a JSON request for one of the 6 supported WASM browser kernel operations.
pub fn dispatch(op: &str, input_json: &str) -> String {
    if input_json.len() > MAX_WASM_INPUT_BYTES {
        return err_json(&format!(
            "WASM input exceeds MAX_WASM_INPUT_BYTES ({} > {})",
            input_json.len(),
            MAX_WASM_INPUT_BYTES
        ));
    }
    if let Err(e) = check_json_depth(input_json, MAX_JSON_DEPTH) {
        return err_json(&e);
    }

    match op {
        "kernel_info" => json!({
            "ok": true,
            "name": "dagger-browser-kernel",
            "target": "wasm32-unknown-unknown",
            "crypto_profile": "CNSA-2.0-STRICT",
            "algorithms": ["ML-DSA-87", "SHA-384", "RFC9162-MERKLE"],
            "rego_engine": "microsoft/regorus-0.15.0",
            "upstream_dagger_tag": "v1.0.0-beta.32",
            "zero_network_in_wasm": true
        })
        .to_string(),

        "eval_rego" => {
            let req: EvalRegoReq = match serde_json::from_str(input_json) {
                Ok(r) => r,
                Err(e) => return err_json(&format!("invalid eval_rego JSON: {e}")),
            };
            let rule_path = match req.policy.as_str() {
                "crypto" | "fips_crypto" => "data.ckodex.monorepo.crypto.deny",
                "zones" | "zone_boundaries" => "data.ckodex.monorepo.zones.deny",
                "supply_chain" => "data.ckodex.monorepo.supply_chain.deny",
                "leased_scope" | "scope" => "data.ckodex.monorepo.leased_scope.deny",
                other => return err_json(&format!("unknown rego policy '{other}'")),
            };
            let raw_input = req.input.to_string();
            let eval_res = if matches!(req.policy.as_str(), "leased_scope" | "scope") {
                eval_leased_scope_policy(&raw_input)
            } else {
                eval_rego_rule(rule_path, &raw_input)
            };
            match eval_res {
                Ok(denies) => {
                    let admitted = denies.is_empty();
                    let sv = StateVectorSummary {
                        presence: "Present",
                        valence: if admitted { "Positive" } else { "Negative" },
                        coherence: if admitted { "Coherent" } else { "Decoherent" },
                        evidence_status: "Verified",
                    };
                    json!({
                        "ok": true,
                        "policy": req.policy,
                        "rule_path": rule_path,
                        "admitted": admitted,
                        "denies": denies,
                        "state_vector": sv
                    })
                    .to_string()
                }
                Err(e) => err_json(&e),
            }
        }

        "verify_mldsa87_bundle" => {
            let req: VerifyBundleReq = match serde_json::from_str(input_json) {
                Ok(r) => r,
                Err(e) => return err_json(&format!("invalid verify_mldsa87_bundle JSON: {e}")),
            };
            if let Err(e) = validate_immutable_digest_ref(&req.expected_digest_ref) {
                return err_json(&e.to_string());
            }
            if let Err(e) = validate_immutable_digest_ref(&req.bundle.artifact_digest_ref) {
                return err_json(&e.to_string());
            }
            if req.bundle.artifact_digest_ref != req.expected_digest_ref {
                return err_json(&format!(
                    "bundle artifact_digest_ref '{}' != expected '{}'",
                    req.bundle.artifact_digest_ref, req.expected_digest_ref
                ));
            }
            if req.bundle.algorithm != "ML-DSA-87" {
                return err_json(&format!(
                    "FORBIDDEN_SIGNATURE_ALGORITHM: '{}', only ML-DSA-87 is permitted in strict CNSA 2.0 browser mode",
                    req.bundle.algorithm
                ));
            }
            let root_val = match req.trusted_root {
                Some(v) => v,
                None => {
                    return err_json(
                        "trusted_root.json with pinned trustedSigners is required in offline browser mode",
                    );
                }
            };
            let root_raw = root_val.to_string();
            if let Err(e) = validate_trusted_root_json(&root_raw) {
                return err_json(&e.to_string());
            }
            let pk_bytes = match hex::decode(&req.bundle.verifying_key_hex) {
                Ok(b) => b,
                Err(e) => return err_json(&format!("bad verifying_key_hex: {e}")),
            };
            let pk_sha384 = sha384_hex(&pk_bytes);
            let pinned = root_val
                .get("trustedSigners")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|s| {
                        s.get("algorithm").and_then(Value::as_str) == Some("ML-DSA-87")
                            && s.get("verifyingKeySha384")
                                .and_then(Value::as_str)
                                .is_some_and(|exp| exp.eq_ignore_ascii_case(&pk_sha384))
                    })
                });
            if !pinned {
                return err_json(&format!(
                    "bundle signer key sha384:{pk_sha384} is not pinned in trusted_root.json trustedSigners"
                ));
            }
            let sig_bytes = match hex::decode(&req.bundle.signature_hex) {
                Ok(b) => b,
                Err(e) => return err_json(&format!("bad signature_hex: {e}")),
            };
            let encoded_vk = match EncodedVerifyingKey::<MlDsa87>::try_from(pk_bytes.as_slice()) {
                Ok(v) => v,
                Err(_) => {
                    return err_json(&format!(
                        "ML-DSA-87 public key must be 2592 bytes, got {}",
                        pk_bytes.len()
                    ));
                }
            };
            let vk = VerifyingKey::<MlDsa87>::decode(&encoded_vk);
            let sig = match Signature::<MlDsa87>::try_from(sig_bytes.as_slice()) {
                Ok(s) => s,
                Err(_) => {
                    return err_json(&format!(
                        "ML-DSA-87 signature must be 4627 bytes, got {}",
                        sig_bytes.len()
                    ));
                }
            };
            let msg = format!(
                "{}|{}",
                req.bundle.artifact_digest_ref, req.bundle.payload_sha384
            );
            if !vk.verify_with_context(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT, &sig) {
                return err_json(
                    "ML-DSA-87 signature verification failed (tampered bundle or key)",
                );
            }
            json!({
                "ok": true,
                "verified": true,
                "algorithm": "ML-DSA-87",
                "artifact_digest_ref": req.bundle.artifact_digest_ref,
                "payload_sha384": req.bundle.payload_sha384
            })
            .to_string()
        }

        "verify_merkle_proof" => {
            let req: VerifyMerkleReq = match serde_json::from_str(input_json) {
                Ok(r) => r,
                Err(e) => return err_json(&format!("invalid verify_merkle_proof JSON: {e}")),
            };
            let proof = MerkleInclusionProof {
                leaf_index: req.proof.leaf_index,
                tree_size: req.proof.tree_size,
                leaf_hash_hex: req.proof.leaf_hash_hex,
                audit_path_hex: req.proof.audit_path_hex,
                root_hex: req.proof.root_hex.clone(),
            };
            match verify_merkle_inclusion_proof(req.leaf_text.as_bytes(), &proof) {
                Ok(()) => json!({
                    "ok": true,
                    "verified": true,
                    "leaf_index": proof.leaf_index,
                    "tree_size": proof.tree_size,
                    "root_hex": req.proof.root_hex
                })
                .to_string(),
                Err(e) => err_json(&e.to_string()),
            }
        }

        "build_dagger_query" => {
            let req: BuildQueryReq = match serde_json::from_str(input_json) {
                Ok(r) => r,
                Err(e) => return err_json(&format!("invalid build_dagger_query JSON: {e}")),
            };
            let gql_res: Result<String, String> = match req {
                BuildQueryReq::Version => (|| {
                    let mut qb = QueryBuilder::new();
                    qb.select("version").map_err(|e| e.to_string())?;
                    qb.build().map_err(|e| e.to_string())
                })(),
                BuildQueryReq::CacheVolume { key } => (|| {
                    let mut qb = QueryBuilder::new();
                    qb.select("cacheVolume").map_err(|e| e.to_string())?;
                    qb.arg_str("key", &key).map_err(|e| e.to_string())?;
                    qb.select("id").map_err(|e| e.to_string())?;
                    qb.build().map_err(|e| e.to_string())
                })(),
                BuildQueryReq::DirectoryWriteRead { path, contents } => (|| {
                    let mut qb = QueryBuilder::new();
                    qb.select("directory").map_err(|e| e.to_string())?;
                    qb.select("withNewFile").map_err(|e| e.to_string())?;
                    qb.arg_str("path", &path).map_err(|e| e.to_string())?;
                    qb.arg_str("contents", &contents)
                        .map_err(|e| e.to_string())?;
                    qb.select("file").map_err(|e| e.to_string())?;
                    qb.arg_str("path", &path).map_err(|e| e.to_string())?;
                    qb.select("contents").map_err(|e| e.to_string())?;
                    qb.build().map_err(|e| e.to_string())
                })(),
                BuildQueryReq::HardenedContainerPlan {
                    image,
                    cmd,
                    cache_key,
                } => {
                    if let Err(e) = validate_immutable_digest_ref(&image) {
                        return err_json(&e.to_string());
                    }
                    if cmd.is_empty() {
                        return err_json("cmd array must not be empty");
                    }
                    if cache_key.trim().is_empty()
                        || !cache_key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        return err_json(
                            "cache_key must be non-empty alphanumeric/hyphen/underscore",
                        );
                    }
                    let cmd_list = cmd
                        .iter()
                        .map(|s| escape_gql_str(s))
                        .collect::<Vec<_>>()
                        .join(",");
                    Ok(format!(
                        "{{container{{from(address:{}){{withMountedCache(path:\"/root/.cache/ckodex\",cache:{},sharing:LOCKED){{withExec(args:[{}],disableDaggerInDagger:true,insecureRootCapabilities:false){{stdout}}}}}}}}}}",
                        escape_gql_str(&image),
                        escape_gql_str(&cache_key),
                        cmd_list
                    ))
                }
            };
            match gql_res {
                Ok(graphql) => {
                    let query_sha384 = sha384_hex(graphql.as_bytes());
                    json!({
                        "ok": true,
                        "graphql": graphql,
                        "query_sha384": query_sha384
                    })
                    .to_string()
                }
                Err(e) => err_json(&e),
            }
        }

        "validate_policy_uri" => {
            let req: ValidateUriReq = match serde_json::from_str(input_json) {
                Ok(r) => r,
                Err(e) => return err_json(&format!("invalid validate_policy_uri JSON: {e}")),
            };
            match req {
                ValidateUriReq::Secret { uri, byte_len } => {
                    match validate_secret_spec(&uri, byte_len) {
                        Ok(()) => {
                            json!({ "ok": true, "valid": true, "kind": "secret", "uri": uri })
                                .to_string()
                        }
                        Err(e) => err_json(&e.to_string()),
                    }
                }
                ValidateUriReq::Engine { uri } => {
                    let ok = uri.starts_with("tls://")
                        || uri.starts_with("https://")
                        || uri.starts_with("unix://")
                        || uri.starts_with("http://127.0.0.1:")
                        || uri.starts_with("http://localhost:");
                    if ok {
                        json!({ "ok": true, "valid": true, "kind": "engine", "uri": uri })
                            .to_string()
                    } else {
                        err_json(&format!(
                            "CRYPTO_POLICY_VIOLATION: engine URI '{uri}' is rejected in strict CNSA 2.0 mode (tcp:// and non-loopback http:// forbidden)"
                        ))
                    }
                }
            }
        }

        "analyze_trace" => {
            let dto: TraceRunDto = match serde_json::from_str(input_json) {
                Ok(r) => r,
                Err(e) => return err_json(&format!("invalid analyze_trace JSON: {e}")),
            };
            let run = match parse_trace_run(dto) {
                Ok(r) => r,
                Err(e) => return err_json(&e),
            };
            match analyze_trace_critical_path(&run) {
                Ok(summary) => json!({
                    "ok": true,
                    "summary": summary_to_json(&summary)
                })
                .to_string(),
                Err(e) => err_json(&e.to_string()),
            }
        }

        "diff_traces" => {
            let req: DiffTracesReq = match serde_json::from_str(input_json) {
                Ok(r) => r,
                Err(e) => return err_json(&format!("invalid diff_traces JSON: {e}")),
            };
            let base = match parse_trace_run(req.baseline) {
                Ok(r) => r,
                Err(e) => return err_json(&e),
            };
            let cand = match parse_trace_run(req.candidate) {
                Ok(r) => r,
                Err(e) => return err_json(&e),
            };
            match diff_trace_runs(&base, &cand) {
                Ok(report) => json!({
                    "ok": true,
                    "report": {
                        "baseline_run_id": report.baseline_run_id,
                        "candidate_run_id": report.candidate_run_id,
                        "baseline_summary": summary_to_json(&report.baseline_summary),
                        "candidate_summary": summary_to_json(&report.candidate_summary),
                        "root_cause_misses": report.root_cause_misses.iter().map(diff_entry_to_json).collect::<Vec<_>>(),
                        "all_diffs": report.all_diffs.iter().map(diff_entry_to_json).collect::<Vec<_>>(),
                        "state_vector": {
                            "presence": format!("{:?}", report.state_vector.presence),
                            "valence": format!("{:?}", report.state_vector.valence),
                            "coherence": format!("{:?}", report.state_vector.coherence),
                            "evidence_status": format!("{:?}", report.state_vector.evidence_status),
                            "lifecycle": format!("{:?}", report.state_vector.lifecycle),
                            "epoch": report.state_vector.epoch
                        }
                    }
                })
                .to_string(),
                Err(e) => err_json(&e.to_string()),
            }
        }

        "inspect_leased_scope_trace" => {
            let v: Value = match serde_json::from_str(input_json) {
                Ok(parsed) => parsed,
                Err(e) => {
                    return err_json(&format!("invalid inspect_leased_scope_trace JSON: {e}"));
                }
            };
            let run = v.get("candidate").unwrap_or(&v);
            let spans = run
                .get("spans")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let mut telemetry_count = 0usize;
            let mut execution_count = 0usize;
            let mut decision_count = 0usize;
            let mut evidence_count = 0usize;
            let mut merkle_anchored = 0usize;
            let mut cancelled_spans = 0usize;
            let mut quarantined = run
                .get("quarantined")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut invariants = std::collections::BTreeSet::new();

            for sp in spans {
                let op = sp.get("operation").and_then(Value::as_str).unwrap_or("");
                let ls = sp.get("leased_scope");
                let ch_raw = ls
                    .and_then(|m| m.get("channel").or_else(|| m.get("truth_channel")))
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase);
                let ch = ch_raw.as_deref().unwrap_or_else(|| {
                    if op.starts_with("scope.heartbeat") {
                        "telemetry"
                    } else if op.starts_with("scope.receipt.") {
                        "evidence"
                    } else if op.starts_with("scope.derive")
                        || op.starts_with("scope.cancel")
                        || op.starts_with("scope.history_gate")
                    {
                        "decision"
                    } else {
                        "execution"
                    }
                });
                match ch {
                    "telemetry" => telemetry_count += 1,
                    "evidence" => evidence_count += 1,
                    "decision" => decision_count += 1,
                    _ => execution_count += 1,
                }
                if sp.get("merkle_leaf_index").is_some_and(|x| !x.is_null()) {
                    merkle_anchored += 1;
                }
                if sp.get("status_ok").and_then(Value::as_bool) == Some(false) {
                    cancelled_spans += 1;
                }
                if let Some(inv) = ls
                    .and_then(|m| m.get("invariant"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    invariants.insert(inv.to_string());
                }
                if ls
                    .and_then(|m| m.get("quarantined"))
                    .and_then(Value::as_bool)
                    == Some(true)
                    || ls
                        .and_then(|m| m.get("effective_cause"))
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.to_ascii_lowercase().starts_with("quarantine"))
                {
                    quarantined = true;
                }
            }
            if let Some(explicit_cancelled) =
                run.get("cancelled_span_count").and_then(Value::as_u64)
            {
                cancelled_spans =
                    cancelled_spans.max(usize::try_from(explicit_cancelled).unwrap_or(usize::MAX));
            }
            let coherence = if quarantined {
                "Decoherent"
            } else if cancelled_spans > 0 {
                "Partial"
            } else {
                "Coherent"
            };
            let valence = if quarantined || cancelled_spans > 0 {
                "Negative"
            } else {
                "Positive"
            };
            json!({
                "ok": true,
                "run_id": run.get("run_id").and_then(Value::as_str).unwrap_or(""),
                "span_count": spans.len(),
                "channels": {
                    "telemetry": telemetry_count,
                    "execution": execution_count,
                    "decision": decision_count,
                    "evidence": evidence_count
                },
                "invariants_seen": invariants.into_iter().collect::<Vec<_>>(),
                "cancelled_span_count": cancelled_spans,
                "quarantined": quarantined,
                "merkle_anchored_spans": merkle_anchored,
                "evidence_merkle_root_sha384": run.get("evidence_merkle_root_sha384").cloned().unwrap_or(Value::Null),
                "state_vector": {
                    "presence": "Present",
                    "valence": valence,
                    "coherence": coherence,
                    "evidence_status": if merkle_anchored > 0 { "Verified" } else { "Unverified" }
                }
            })
            .to_string()
        }

        other => err_json(&format!("unknown wasm kernel op '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdagger_domain::MerkleFlightRecorder;
    use ml_dsa::{Keypair, Seed, SigningKey};

    #[test]
    fn wasm_kernel_evals_rego_and_fails_closed_on_policy_violations() {
        let info: Value = serde_json::from_str(&dispatch("kernel_info", "{}")).unwrap();
        assert_eq!(info["target"], "wasm32-unknown-unknown");
        assert_eq!(info["upstream_dagger_tag"], "v1.0.0-beta.32");

        let valid_crypto = json!({
            "policy": "crypto",
            "input": {
                "zone": "Z3-sdks-services",
                "tls_version": "TLSv1.3",
                "tls_ciphers": ["TLS_AES_256_GCM_SHA384"],
                "kex_groups": ["MLKEM1024"],
                "signature_entries": [{"algorithm": "ML-DSA-87", "usage": "receipt"}],
                "hash_algorithms": ["SHA-384"],
                "dependencies": ["ml-dsa", "regorus"],
                "fips_post_verified": true,
                "fips_version": 30000
            }
        })
        .to_string();
        let res_ok: Value = serde_json::from_str(&dispatch("eval_rego", &valid_crypto)).unwrap();
        assert_eq!(res_ok["admitted"], true);
        assert_eq!(res_ok["state_vector"]["coherence"], "Coherent");

        let bad_tls12 = valid_crypto.replace("TLSv1.3", "TLSv1.2");
        let res_bad: Value = serde_json::from_str(&dispatch("eval_rego", &bad_tls12)).unwrap();
        assert_eq!(res_bad["admitted"], false);
        assert_eq!(res_bad["state_vector"]["coherence"], "Decoherent");

        let outdated_cdx = json!({
            "policy": "supply_chain",
            "input": {
                "build": {"offline": true},
                "sbom": {"formats": ["spdx-2.3", "cyclonedx-1.5"], "components": []},
                "dagger_lock": {"references": []},
                "anti_violations": []
            }
        })
        .to_string();
        let res_cdx: Value = serde_json::from_str(&dispatch("eval_rego", &outdated_cdx)).unwrap();
        assert_eq!(res_cdx["admitted"], false);
    }

    #[test]
    fn wasm_kernel_verifies_mldsa87_merkle_and_hardened_queries() {
        let mut seed = Seed::default();
        seed.as_mut_slice().fill(0x5A);
        let sk = SigningKey::<MlDsa87>::from_seed(&seed);
        let digest_ref = "registry.internal.corp/releases/dagger-stack@sha256:969c899ee735d989bd66a5c6f42a0e8130603e7d037cff131dba716a4342b2a6";
        let payload_sha = sha384_hex(b"slsa-v1-provenance");
        let msg = format!("{digest_ref}|{payload_sha}");
        let sig = sk
            .expanded_key()
            .sign_deterministic(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
            .unwrap();
        let vk_raw = sk.verifying_key().encode();
        let vk_hex = hex::encode(vk_raw.as_slice());
        let vk_sha384 = sha384_hex(vk_raw.as_slice());
        let sig_hex = hex::encode(sig.encode().as_slice());

        let valid_req = json!({
            "expected_digest_ref": digest_ref,
            "trusted_root": {
                "offlineOnly": true,
                "tufRequired": false,
                "tlogs": [{ "hashAlgorithm": "SHA2_384" }],
                "trustedSigners": [{
                    "algorithm": "ML-DSA-87",
                    "verifyingKeySha384": vk_sha384
                }]
            },
            "bundle": {
                "artifact_digest_ref": digest_ref,
                "algorithm": "ML-DSA-87",
                "payload_sha384": payload_sha,
                "verifying_key_hex": vk_hex,
                "signature_hex": sig_hex
            }
        })
        .to_string();
        let ok_res: Value =
            serde_json::from_str(&dispatch("verify_mldsa87_bundle", &valid_req)).unwrap();
        assert_eq!(ok_res["verified"], true);

        // Rogue unpinned ML-DSA-87 key (valid sig, key absent from trustedSigners) fails closed
        let mut rogue_seed = Seed::default();
        rogue_seed.as_mut_slice().fill(0x99);
        let rogue_sk = SigningKey::<MlDsa87>::from_seed(&rogue_seed);
        let rogue_sig = rogue_sk
            .expanded_key()
            .sign_deterministic(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
            .unwrap();
        let rogue_req = json!({
            "expected_digest_ref": digest_ref,
            "trusted_root": {
                "offlineOnly": true,
                "tufRequired": false,
                "tlogs": [{ "hashAlgorithm": "SHA2_384" }],
                "trustedSigners": [{
                    "algorithm": "ML-DSA-87",
                    "verifyingKeySha384": vk_sha384
                }]
            },
            "bundle": {
                "artifact_digest_ref": digest_ref,
                "algorithm": "ML-DSA-87",
                "payload_sha384": payload_sha,
                "verifying_key_hex": hex::encode(rogue_sk.verifying_key().encode().as_slice()),
                "signature_hex": hex::encode(rogue_sig.encode().as_slice())
            }
        })
        .to_string();
        let rogue_res: Value =
            serde_json::from_str(&dispatch("verify_mldsa87_bundle", &rogue_req)).unwrap();
        assert_eq!(rogue_res["verified"], false);

        let downgrade = valid_req.replace("ML-DSA-87", "Ed25519");
        let bad_res: Value =
            serde_json::from_str(&dispatch("verify_mldsa87_bundle", &downgrade)).unwrap();
        assert_eq!(bad_res["verified"], false);

        // Merkle inclusion proof
        let mut rec = MerkleFlightRecorder::new();
        let leaf = "stage=stage-5-mldsa87|summary=ok";
        rec.append(b"stage=0");
        rec.append(leaf.as_bytes());
        let proof = rec.inclusion_proof(1).unwrap();
        let merkle_req = json!({
            "leaf_text": leaf,
            "proof": {
                "leaf_index": proof.leaf_index,
                "tree_size": proof.tree_size,
                "leaf_hash_hex": proof.leaf_hash_hex,
                "audit_path_hex": proof.audit_path_hex,
                "root_hex": proof.root_hex
            }
        })
        .to_string();
        let m_ok: Value =
            serde_json::from_str(&dispatch("verify_merkle_proof", &merkle_req)).unwrap();
        assert_eq!(m_ok["verified"], true);

        // Mutable container tag blocked; @sha256: pinned allowed
        let bad_q: Value = serde_json::from_str(&dispatch(
            "build_dagger_query",
            r#"{"job":"hardened_container_plan","image":"alpine:3.20","cmd":["id"],"cache_key":"c1"}"#,
        ))
        .unwrap();
        assert_eq!(bad_q["ok"], false);

        let good_q: Value = serde_json::from_str(&dispatch(
            "build_dagger_query",
            &json!({
                "job": "hardened_container_plan",
                "image": digest_ref,
                "cmd": ["cargo", "test", "--offline"],
                "cache_key": "cargo-v1"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(good_q["ok"], true);
        assert!(
            good_q["graphql"]
                .as_str()
                .unwrap()
                .contains("disableDaggerInDagger:true")
        );

        // Policy URI validation
        let tcp_bad: Value = serde_json::from_str(&dispatch(
            "validate_policy_uri",
            r#"{"kind":"engine","uri":"tcp://10.0.0.5:1234"}"#,
        ))
        .unwrap();
        assert_eq!(tcp_bad["valid"], false);
    }

    #[test]
    fn wasm_kernel_analyzes_traces_and_diffs_cache_misses() {
        let base = json!({
            "run_id": "run-1",
            "trace_id": "trace-1",
            "workspace": "dagger-stack",
            "policy_epoch": "epoch-2026-04",
            "trust_epoch": "trust-2026-04",
            "spans": [
                {
                    "span_id": "s1", "parent_span_id": null, "operation": "fetch-src",
                    "vertex_digest_sha384": sha384_hex(b"v1"),
                    "input_digest_sha384": sha384_hex(b"i1"),
                    "policy_epoch": "epoch-2026-04", "trust_epoch": "trust-2026-04",
                    "trust_tier": "protected-rw", "cached": true,
                    "start_ms": 0, "end_ms": 100, "status_ok": true
                },
                {
                    "span_id": "s2", "parent_span_id": "s1", "operation": "cargo-test",
                    "vertex_digest_sha384": sha384_hex(b"v2"),
                    "input_digest_sha384": sha384_hex(b"i2"),
                    "policy_epoch": "epoch-2026-04", "trust_epoch": "trust-2026-04",
                    "trust_tier": "protected-rw", "cached": true,
                    "start_ms": 100, "end_ms": 400, "status_ok": true
                }
            ]
        });
        let ana: Value =
            serde_json::from_str(&dispatch("analyze_trace", &base.to_string())).unwrap();
        assert_eq!(ana["ok"], true);
        assert_eq!(ana["summary"]["critical_path_ms"], 400);
        assert_eq!(ana["summary"]["cache_hit_ratio_bps"], 10_000);

        let mut cand = base.clone();
        cand["run_id"] = json!("run-2");
        cand["spans"][0]["policy_epoch"] = json!("epoch-2026-05");
        cand["spans"][1]["policy_epoch"] = json!("epoch-2026-05");
        let diff_req = json!({ "baseline": base, "candidate": cand }).to_string();
        let diff_res: Value = serde_json::from_str(&dispatch("diff_traces", &diff_req)).unwrap();
        assert_eq!(diff_res["ok"], true);
        assert_eq!(
            diff_res["report"]["root_cause_misses"][0]["cause"],
            "POLICY_EPOCH_CHANGED"
        );
        assert_eq!(
            diff_res["report"]["root_cause_misses"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let mut bad = base;
        bad["spans"][0]["end_ms"] = json!(5);
        bad["spans"][0]["start_ms"] = json!(50);
        let bad_res: Value =
            serde_json::from_str(&dispatch("analyze_trace", &bad.to_string())).unwrap();
        assert_eq!(bad_res["ok"], false);
    }

    #[test]
    fn wasm_kernel_evals_leased_scope_rego_and_inspects_four_channel_trace() {
        let bad_q = json!({
            "policy": "leased_scope",
            "input": {
                "boot": {
                    "scope_urn": "urn:ckx:scope:wasm-test",
                    "last_shutdown_effective_cause": "quarantine"
                },
                "evidence_lease": {
                    "effects": ["emit_receipt", "mutate_state"]
                }
            }
        });
        let deny_res: Value =
            serde_json::from_str(&dispatch("eval_rego", &bad_q.to_string())).unwrap();
        assert_eq!(deny_res["admitted"], false);
        assert!(deny_res["denies"].as_array().unwrap().len() >= 2);

        let trace = json!({
            "run_id": "scope-run-1",
            "evidence_merkle_root_sha384": sha384_hex(b"root"),
            "quarantined": true,
            "spans": [
                {
                    "operation": "scope.heartbeat",
                    "status_ok": true,
                    "leased_scope": { "channel": "telemetry", "invariant": "I5" }
                },
                {
                    "operation": "scope.action",
                    "status_ok": false,
                    "leased_scope": { "channel": "execution", "invariant": "I8" }
                },
                {
                    "operation": "scope.cancel",
                    "status_ok": false,
                    "leased_scope": { "channel": "decision", "invariant": "I6", "quarantined": true }
                },
                {
                    "operation": "scope.receipt.shutdown",
                    "status_ok": true,
                    "merkle_leaf_index": 3,
                    "leased_scope": { "channel": "evidence", "invariant": "I8" }
                }
            ]
        });
        let insp: Value =
            serde_json::from_str(&dispatch("inspect_leased_scope_trace", &trace.to_string()))
                .unwrap();
        assert_eq!(insp["ok"], true);
        assert_eq!(insp["quarantined"], true);
        assert_eq!(insp["channels"]["telemetry"], 1);
        assert_eq!(insp["channels"]["execution"], 1);
        assert_eq!(insp["channels"]["decision"], 1);
        assert_eq!(insp["channels"]["evidence"], 1);
        assert_eq!(insp["merkle_anchored_spans"], 1);
        assert_eq!(insp["state_vector"]["coherence"], "Decoherent");

        let otlp_trace = json!({
            "run_id": "otlp-cross-repo-1",
            "evidence_merkle_root_sha384": sha384_hex(b"obsd-root"),
            "spans": [
                {
                    "operation": "obsd.telemetry",
                    "status_ok": true,
                    "leased_scope": { "truth_channel": "telemetry" }
                },
                {
                    "operation": "obsd.evidence",
                    "status_ok": true,
                    "leased_scope": { "truth_channel": "evidence" }
                },
                {
                    "operation": "policy.decision",
                    "status_ok": false,
                    "leased_scope": { "truth_channel": "decision", "effective_cause": "quarantine:drift" }
                }
            ]
        });
        let otlp_insp: Value = serde_json::from_str(&dispatch(
            "inspect_leased_scope_trace",
            &otlp_trace.to_string(),
        ))
        .unwrap();
        assert_eq!(otlp_insp["ok"], true);
        assert_eq!(otlp_insp["quarantined"], true);
        assert_eq!(otlp_insp["channels"]["telemetry"], 1);
        assert_eq!(otlp_insp["channels"]["evidence"], 1);
        assert_eq!(otlp_insp["channels"]["decision"], 1);
        assert_eq!(otlp_insp["channels"]["execution"], 0);
        assert_eq!(otlp_insp["state_vector"]["coherence"], "Decoherent");
    }

    #[test]
    fn wasm_kernel_rejects_oversized_input_and_deep_json_nesting() {
        let oversized = format!("{{\"pad\":\"{}\"}}", "a".repeat(MAX_WASM_INPUT_BYTES));
        assert!(oversized.len() > MAX_WASM_INPUT_BYTES);
        let res_big: Value = serde_json::from_str(&dispatch("kernel_info", &oversized)).unwrap();
        assert_eq!(res_big["ok"], false);
        assert!(
            res_big["error"]
                .as_str()
                .unwrap()
                .contains("MAX_WASM_INPUT_BYTES")
        );

        let deep_arr = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let res_deep_arr: Value = serde_json::from_str(&dispatch("eval_rego", &deep_arr)).unwrap();
        assert_eq!(res_deep_arr["ok"], false);
        assert!(
            res_deep_arr["error"]
                .as_str()
                .unwrap()
                .contains("MAX_JSON_DEPTH")
        );

        let deep_obj = format!(
            "{}1{}",
            "{\"a\":".repeat(MAX_JSON_DEPTH + 1),
            "}".repeat(MAX_JSON_DEPTH + 1)
        );
        let res_deep_obj: Value = serde_json::from_str(&dispatch("eval_rego", &deep_obj)).unwrap();
        assert_eq!(res_deep_obj["ok"], false);
        assert!(
            res_deep_obj["error"]
                .as_str()
                .unwrap()
                .contains("MAX_JSON_DEPTH")
        );

        // Braces inside a JSON string literal MUST NOT count toward nesting depth.
        let braces_in_str = format!(
            "{{\"s\":\"{}{}\"}}",
            "{".repeat(MAX_JSON_DEPTH + 10),
            "}".repeat(MAX_JSON_DEPTH + 10)
        );
        let res_str: Value =
            serde_json::from_str(&dispatch("kernel_info", &braces_in_str)).unwrap();
        assert_eq!(res_str["ok"], true);

        // Direct helper check
        let denies = eval_leased_scope_policy(
            r#"{"boot":{"scope_urn":"urn:ckx:scope:helper","last_shutdown_effective_cause":"quarantine"}}"#,
        )
        .unwrap();
        assert!(!denies.is_empty());
    }
}
