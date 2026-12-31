#![forbid(unsafe_code)]
//! Zone Z3: Zero-Friction Unified CLI (`ckx-dagger`).
//!
//! Unifies all sovereign Dagger `v1.0.0` workflows under one binary:
//! - `doctor`: FIPS 140-3 POST, CNSA 2.0 posture, pinned upstream provenance, and live probes
//! - `init`: scaffold hardened module + `@sha256:` pin + Phase 1 manifest + Phase 3 sandbox policy
//! - `verify`: offline `ML-DSA-87` SLSA bundle, `trusted_root.json`, and RFC 9162 Merkle proof check
//! - `lease mint|attenuate`: talk to `ckodex-gate` `POST /v1/lease/attenuate`
//! - `cas check`: talk to `ckodex-gate` `POST /v1/cas/authorize`
//! - `sandbox create|exec|branch|rewind|replay|quarantine`: drive `ckx-agent-sandbox`
//! - `trace analyze|diff|push`: offline DAG critical-path + cache-miss root-cause + Studio ingest
//! - `query`: execute GraphQL against a loopback Dagger session (`DAGGER_SESSION_PORT`)

pub mod studio;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Component, Path};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libdagger_adapters::{
    Cnsa2TlsProfile, DeterministicAirgapAdapter, LoopbackSessionClient, TlsEngineConfig,
    TlsSessionClient, WireScopeHeaders, verify_offline_bundle_and_root,
};
use libdagger_domain::{
    AgentBudget, AgentSandboxPolicy, CacheTrustTier, ChangesetPathPolicy, ChangesetSummary,
    CryptoFipsPort, CryptoNegotiationSpec, DaggerCheckOutcome, MerkleInclusionProof,
    TraceRunSnapshot, TraceSpanRecord, analyze_trace_critical_path, diff_trace_runs,
    evaluate_changeset, evaluate_check_suite, sha384_hex, validate_immutable_digest_ref,
    verify_merkle_inclusion_proof,
};
use serde::Deserialize;
use serde_json::{Value, json};

const CLI_VERSION: &str = "ckx-dagger 1.0.1-rc.2 (Dagger v1.0.1 / CNSA 2.0)";
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLI_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLI_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ORAS_LAYER_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_TTL_SECS: u64 = 3600;

/// Structured outcome of a CLI invocation (enables clean in-process and binary testing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutcome {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl CliOutcome {
    fn ok(stdout: String) -> Self {
        Self {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    fn err(stderr: String) -> Self {
        Self {
            exit_code: 1,
            stdout: String::new(),
            stderr,
        }
    }

    fn usage_err(stderr: String) -> Self {
        Self {
            exit_code: 2,
            stdout: String::new(),
            stderr,
        }
    }
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Default)]
struct ParsedArgs {
    positionals: Vec<String>,
    bools: Vec<String>,
    values: Vec<(String, String)>,
    passthrough: Vec<String>,
}

impl ParsedArgs {
    fn has(&self, flag: &str) -> bool {
        self.bools.iter().any(|f| f == flag)
    }

    fn val(&self, flag: &str) -> Option<String> {
        self.values
            .iter()
            .find(|(k, _)| k == flag)
            .map(|(_, v)| v.clone())
    }

    fn vals(&self, flag: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(k, _)| k == flag)
            .map(|(_, v)| v.clone())
            .collect()
    }
}

fn parse_strict_flags(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
    min_pos: usize,
    max_pos: usize,
    allow_passthrough: bool,
) -> Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            if allow_passthrough {
                parsed.passthrough = args[i + 1..].to_vec();
            } else {
                for pos in &args[i + 1..] {
                    if parsed.positionals.len() >= max_pos {
                        return Err(format!("unexpected positional argument '{pos}'"));
                    }
                    parsed.positionals.push(pos.clone());
                }
            }
            break;
        }
        if bool_flags.contains(&a) {
            parsed.bools.push(a.to_string());
            i += 1;
        } else if value_flags.contains(&a) {
            if i + 1 >= args.len() {
                return Err(format!("missing value for flag '{a}'"));
            }
            parsed.values.push((a.to_string(), args[i + 1].clone()));
            i += 2;
        } else if a.starts_with('-') {
            return Err(format!("unknown or unexpected flag '{a}'"));
        } else if parsed.positionals.len() < max_pos {
            parsed.positionals.push(a.to_string());
            i += 1;
        } else {
            return Err(format!("unknown or unexpected argument '{a}'"));
        }
    }
    if parsed.positionals.len() < min_pos {
        return Err(format!(
            "expected at least {min_pos} positional argument(s), got {}",
            parsed.positionals.len()
        ));
    }
    Ok(parsed)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    for a in args {
        if a == "--" {
            break;
        }
        if a == flag {
            return true;
        }
    }
    false
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if a == flag {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut data = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if data.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(data)
}

fn read_to_string_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    let bytes = read_file_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

fn json_to_vec_checked(val: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(val).map_err(|e| format!("JSON serialization failed: {e}"))
}

fn json_to_pretty_checked(val: &Value) -> Result<String, String> {
    serde_json::to_string_pretty(val).map_err(|e| format!("JSON serialization failed: {e}"))
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn generate_traceparent(label: &str) -> String {
    let digest = sha384_hex(format!("ckx-dagger-tp|{label}|{}", now_unix_s()).as_bytes());
    format!("00-{}-{}-01", &digest[..32], &digest[32..48])
}

fn help_text() -> String {
    [
        CLI_VERSION,
        "",
        "Usage: ckx-dagger <command> [options]",
        "",
        "Commands:",
        "  doctor [--json] [--gate-addr H:P] [--cas-addr H:P] [--sandbox-addr H:P] [--studio-addr H:P] [--repo-root DIR]",
        "  init <dir> --image REPO@sha256:... [--name NAME] [--lang rust|go|python|zig] [--pool isolated-pr-ro|untrusted-sandbox] [--force] [--json]",
        "  verify --bundle FILE --trusted-root FILE --expected-ref REPO@sha256:... [--merkle-proof FILE --leaf-text TEXT] [--json]",
        "  lease mint|attenuate --gate-addr H:P --subject SPIFFE --pool TIER --mount PATH [--lease-id ID] [--secret-scheme S] [--allow-network] [--ttl-secs N] [--parent-lease FILE] [--out FILE] [--json]",
        "  scope register|heartbeat|revoke|reset|status --gate-addr H:P ...",
        "  cas check --gate-addr H:P --spiffe ID --tier TIER --mode read-only|read-write --object-key PATH [--policy-epoch E] [--trust-epoch E] [--entry-file FILE] [--json]",
        "  sandbox create|exec|branch|rewind|replay|quarantine --sandbox-addr H:P --spiffe ID ...",
        "  trace analyze <file> [--json]",
        "  trace diff <baseline> <candidate> [--json]",
        "  trace push <file> --studio-addr H:P [--json]",
        "  studio [--host H] [--port P] [--print-port] [--allow-non-loopback] [--web-dir DIR] [--wasm-path FILE]",
        "  check [--repo-root DIR] [--suite-file FILE] [--json]",
        "  changeset check --changeset-file FILE [--manifest FILE] [--allow-prefix P] [--json]",
        "  oras attach|discover|pull|layout-pack|layout-verify|layout-push [options]",
        "  query [--version | --gql EXPR] [--endpoint http|https://HOST:PORT] [--token TOK] [--tls-ca FILE --tls-cert FILE --tls-key FILE] [--server-name HOST] [--tls-profile strict|transitional] [--lease-token B64 --lease-id ID --lease-deadline-ms MS --traceparent TP] [--json]",
        "  --self-check | --version | --help",
    ]
    .join("\n")
        + "\n"
}

fn has_ctl_or_ws(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn validate_http_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || has_ctl_or_ws(path) || path.contains("..") || path.contains('\\') {
        return Err(format!("invalid or unsafe HTTP path '{path}'"));
    }
    let low = path.to_ascii_lowercase();
    for pat in ["%2e%2e", "%2f", "%5c", "%00"] {
        if low.contains(pat) {
            return Err(format!("encoded traversal rejected in HTTP path '{path}'"));
        }
    }
    Ok(())
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<(u16, String), String> {
    if addr.is_empty() || has_ctl_or_ws(addr) {
        return Err("invalid HTTP address".to_string());
    }
    if !studio::is_valid_http_token(method) || has_ctl_or_ws(method) {
        return Err("invalid HTTP method".to_string());
    }
    validate_http_path(path)?;

    let sock_addr = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("resolve {addr}: no addresses"))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;

    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in extra_headers {
        if !studio::is_valid_http_token(k) || studio::has_ctl_except_tab(v) {
            return Err("header contains invalid or control characters".to_string());
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");

    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("write head: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read response: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF before HTTP response headers".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("HTTP response headers exceeded 64 KiB".to_string());
        }
    };
    let head_str = std::str::from_utf8(&raw[..header_end - 4]).map_err(|e| e.to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or("missing HTTP status line")?;
    let mut sp = status_line.splitn(3, ' ');
    let proto = sp.next().unwrap_or("");
    let code_str = sp.next().unwrap_or("");
    if (proto != "HTTP/1.1" && proto != "HTTP/1.0")
        || code_str.len() != 3
        || !code_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid HTTP status line '{status_line}'"));
    }
    let status = code_str
        .parse::<u16>()
        .map_err(|_| "invalid HTTP status code".to_string())?;

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed HTTP response header".to_string());
        };
        let key = k.trim();
        let val = v.trim();
        if !studio::is_valid_http_token(key) || studio::has_ctl_except_tab(val) {
            return Err("invalid HTTP response header".to_string());
        }
        if key.eq_ignore_ascii_case("content-length") {
            if content_len.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid or duplicate HTTP content-length".to_string());
            }
            content_len = Some(
                val.parse::<usize>()
                    .map_err(|_| "invalid HTTP content-length".to_string())?,
            );
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err("unsupported HTTP transfer-encoding".to_string());
            }
            is_chunked = true;
        }
    }
    if is_chunked && content_len.is_some() {
        return Err("ambiguous HTTP Transfer-Encoding with Content-Length".to_string());
    }
    if method == "HEAD" || matches!(status, 204 | 304) || (100..200).contains(&status) {
        return Ok((status, String::new()));
    }

    let mut resp_body = raw[header_end..].to_vec();
    if is_chunked {
        resp_body = loop {
            match studio::parse_chunked_incremental(&resp_body, MAX_HTTP_RESPONSE_BYTES) {
                studio::ChunkParse::Complete(decoded) => break decoded,
                studio::ChunkParse::Malformed => {
                    return Err("malformed HTTP chunked response body".to_string());
                }
                studio::ChunkParse::Incomplete => {
                    let n = stream
                        .read(&mut chunk)
                        .map_err(|e| format!("read chunked response: {e}"))?;
                    if n == 0 {
                        return Err("incomplete HTTP chunked response body".to_string());
                    }
                    if resp_body.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES + 1024 * 1024 {
                        return Err("HTTP response exceeded 4 MiB bound".to_string());
                    }
                    resp_body.extend_from_slice(&chunk[..n]);
                }
            }
        };
    } else if let Some(want) = content_len {
        if want > MAX_HTTP_RESPONSE_BYTES {
            return Err("HTTP response exceeded 4 MiB bound".to_string());
        }
        while resp_body.len() < want {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("read response body: {e}"))?;
            if n == 0 {
                return Err("truncated HTTP response body".to_string());
            }
            resp_body.extend_from_slice(&chunk[..n]);
        }
        resp_body.truncate(want);
    } else {
        loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("read response: {e}"))?;
            if n == 0 {
                break;
            }
            if resp_body.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                return Err("HTTP response exceeded 4 MiB bound".to_string());
            }
            resp_body.extend_from_slice(&chunk[..n]);
        }
    }
    let body_str = String::from_utf8_lossy(&resp_body).to_string();
    Ok((status, body_str))
}

/// Dispatches CLI arguments (excluding argv[0]).
pub fn run_cli(args: &[String]) -> CliOutcome {
    if args.is_empty() {
        return CliOutcome::ok(help_text());
    }
    if matches!(args[0].as_str(), "--help" | "-h" | "help") {
        if args.len() > 1 {
            return CliOutcome::usage_err(format!("unexpected argument '{}'\n", args[1]));
        }
        return CliOutcome::ok(help_text());
    }
    if matches!(args[0].as_str(), "--version" | "-V" | "version") {
        if args.len() > 1 {
            return CliOutcome::usage_err(format!("unexpected argument '{}'\n", args[1]));
        }
        return CliOutcome::ok(format!("{CLI_VERSION}\n"));
    }
    if args[0] == "--self-check" {
        if args.len() > 1 {
            return CliOutcome::usage_err(format!("unexpected argument '{}'\n", args[1]));
        }
        return cmd_self_check();
    }

    let sub = args[0].as_str();
    let rest = &args[1..];
    match sub {
        "doctor" => cmd_doctor(rest),
        "init" => cmd_init(rest),
        "verify" => cmd_verify(rest),
        "lease" => cmd_lease(rest),
        "scope" => cmd_scope(rest),
        "cas" => cmd_cas(rest),
        "sandbox" => cmd_sandbox(rest),
        "trace" => cmd_trace(rest),
        "studio" => studio::cmd_studio(rest),
        "check" => cmd_check(rest),
        "changeset" => cmd_changeset(rest),
        "oras" => cmd_oras(rest),
        "query" => cmd_query(rest),
        other => CliOutcome::usage_err(format!("unknown command '{other}'\n\n{}", help_text())),
    }
}

fn cmd_self_check() -> CliOutcome {
    let adapter = DeterministicAirgapAdapter {
        spiffe_id: "spiffe://ckodex.internal/services/ckx-dagger".to_string(),
        simulate_post_failure: false,
    };
    let post = match adapter.verify_fips_post() {
        Ok(p) => p,
        Err(e) => return CliOutcome::err(format!("FIPS POST failed: {e}\n")),
    };
    let mutable_rejected = validate_immutable_digest_ref("alpine:latest").is_err();

    let h = |s: &str| sha384_hex(s.as_bytes());
    let base = TraceRunSnapshot {
        run_id: "sc-base".to_string(),
        trace_id: "sc-trace".to_string(),
        workspace: "ckx-dagger".to_string(),
        policy_epoch: "epoch-1".to_string(),
        trust_epoch: "trust-1".to_string(),
        evidence_merkle_root_sha384: None,
        spans: vec![TraceSpanRecord {
            span_id: "s1".to_string(),
            parent_span_id: None,
            operation: "build".to_string(),
            vertex_digest_sha384: h("v1"),
            input_digest_sha384: h("i1"),
            policy_epoch: "epoch-1".to_string(),
            trust_epoch: "trust-1".to_string(),
            trust_tier: CacheTrustTier::ProtectedRw,
            cached: true,
            start_ms: 0,
            end_ms: 100,
            status_ok: true,
            error_summary: None,
            merkle_leaf_index: None,
        }],
    };
    let mut cand = base.clone();
    cand.run_id = "sc-cand".to_string();
    cand.spans[0].policy_epoch = "epoch-2".to_string();
    let trace_ok = analyze_trace_critical_path(&base).is_ok()
        && diff_trace_runs(&base, &cand).is_ok_and(|r| r.root_cause_misses.len() == 1);

    if !mutable_rejected || !trace_ok {
        return CliOutcome::err("ckx-dagger self-check invariant failure\n".to_string());
    }
    let out = json!({
        "status": "ok",
        "service": "ckx-dagger",
        "fips_module": post.module_name,
        "cmvp_certificate": post.cmvp_certificate,
        "mutable_tag_rejected": true,
        "trace_diff_verified": true
    });
    CliOutcome::ok(format!("{out}\n"))
}

fn cmd_doctor(args: &[String]) -> CliOutcome {
    let parsed = match parse_strict_flags(
        args,
        &[
            "--gate-addr",
            "--cas-addr",
            "--sandbox-addr",
            "--studio-addr",
            "--repo-root",
        ],
        &["--json"],
        0,
        0,
        false,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger doctor: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let adapter = DeterministicAirgapAdapter {
        spiffe_id: "spiffe://ckodex.internal/services/ckx-dagger".to_string(),
        simulate_post_failure: false,
    };
    let fips_res = adapter.verify_fips_post();
    let cnsa_spec = CryptoNegotiationSpec {
        tls_version: "TLSv1.3".to_string(),
        tls_cipher: "TLS_AES_256_GCM_SHA384".to_string(),
        kex_group: "MLKEM1024".to_string(),
        signature_algorithm: "ML-DSA-87".to_string(),
        is_transitional_x509_or_oidc: false,
        has_valid_derogation: false,
    };
    let cnsa_ok = cnsa_spec.validate().is_ok();

    let upstream_tag = parsed.val("--repo-root").and_then(|root| {
        let p = Path::new(&root).join("specs/upstream/UPSTREAM_PROVENANCE.json");
        let raw = read_to_string_bounded(&p, MAX_CLI_JSON_BYTES).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        val.get("upstream_tag")?.as_str().map(str::to_string)
    });

    let session_present = std::env::var("DAGGER_SESSION_PORT")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());

    let mut all_ok = fips_res.is_ok() && cnsa_ok;
    let mut probes = Vec::new();
    for (name, flag) in [
        ("ckodex-gate", "--gate-addr"),
        ("ckx-cas-proxy", "--cas-addr"),
        ("ckx-agent-sandbox", "--sandbox-addr"),
        ("trace-studio", "--studio-addr"),
    ] {
        if let Some(addr) = parsed.val(flag) {
            let ok = http_request(&addr, "GET", "/healthz", &[], &[], Duration::from_secs(2))
                .is_ok_and(|(st, _)| st == 200);
            if !ok {
                all_ok = false;
            }
            probes.push(json!({
                "service": name,
                "addr": addr,
                "status": if ok { "UP" } else { "DOWN" }
            }));
        }
    }

    let (fips_ok, fips_module, cmvp) = match &fips_res {
        Ok(p) => (true, p.module_name.as_str(), p.cmvp_certificate.as_str()),
        Err(_) => (false, "UNAVAILABLE", "NONE"),
    };
    let coherence = if all_ok { "Coherent" } else { "Decoherent" };

    let stdout = if as_json {
        format!(
            "{}\n",
            json!({
                "ok": all_ok,
                "cli_version": CLI_VERSION,
                "fips_post_verified": fips_ok,
                "fips_module": fips_module,
                "cmvp_certificate": cmvp,
                "cnsa2_strict_valid": cnsa_ok,
                "upstream_tag": upstream_tag,
                "dagger_session_configured": session_present,
                "probes": probes,
                "state_vector": { "coherence": coherence }
            })
        )
    } else {
        let mut lines = vec![
            CLI_VERSION.to_string(),
            format!(
                "  FIPS 140-3 POST: {} ({fips_module}, CMVP #{cmvp})",
                if fips_ok { "VERIFIED" } else { "FAILED" }
            ),
            format!(
                "  CNSA 2.0 strict: {}",
                if cnsa_ok { "PASS" } else { "FAIL" }
            ),
            format!(
                "  Dagger session : {}",
                if session_present {
                    "CONFIGURED"
                } else {
                    "NOT SET"
                }
            ),
            format!("  Coherence      : {coherence}"),
        ];
        if let Some(tag) = &upstream_tag {
            lines.push(format!("  Upstream tag   : {tag}"));
        }
        for p in &probes {
            lines.push(format!(
                "  Probe {:17}: {} ({})",
                p["service"].as_str().unwrap_or(""),
                p["status"].as_str().unwrap_or(""),
                p["addr"].as_str().unwrap_or("")
            ));
        }
        format!("{}\n", lines.join("\n"))
    };

    CliOutcome {
        exit_code: if all_ok { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}

fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing symlink path '{}'", path.display()))
        }
        Ok(_) | Err(_) => Ok(()),
    }
}

fn cmd_init(args: &[String]) -> CliOutcome {
    let parsed = match parse_strict_flags(
        args,
        &["--image", "--name", "--lang", "--pool"],
        &["--force", "--json"],
        1,
        1,
        false,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger init: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let force = parsed.has("--force");
    let dir_str = &parsed.positionals[0];
    let Some(image) = parsed.val("--image") else {
        return CliOutcome::usage_err("init requires --image REPO@sha256:<64-hex>\n".to_string());
    };
    if let Err(e) = validate_immutable_digest_ref(&image) {
        return CliOutcome::err(format!("rejected mutable or invalid --image: {e}\n"));
    }

    let pool = parsed
        .val("--pool")
        .unwrap_or_else(|| "isolated-pr-ro".to_string());
    if pool != "isolated-pr-ro" && pool != "untrusted-sandbox" {
        return CliOutcome::err(format!(
            "pool '{pool}' denied for scaffolded modules (expected isolated-pr-ro or untrusted-sandbox)\n"
        ));
    }

    let lang = parsed.val("--lang").unwrap_or_else(|| "rust".to_string());
    let (allowed_cmds, starter_rel, starter_body): (Vec<&str>, &str, &str) = match lang.as_str() {
        "rust" => (
            vec!["cargo", "rustc"],
            "src/main.rs",
            "fn main() {\n    println!(\"ckx-dagger hardened rust module\");\n}\n",
        ),
        "go" => (
            vec!["go", "gofmt"],
            "main.go",
            "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"ckx-dagger hardened go module\") }\n",
        ),
        "python" => (
            vec!["python3"],
            "main.py",
            "print(\"ckx-dagger hardened python module\")\n",
        ),
        "zig" => (
            vec!["zig"],
            "src/main.zig",
            "const std = @import(\"std\");\npub fn main() void {\n    std.debug.print(\"ckx-dagger hardened zig module\\n\", .{});\n}\n",
        ),
        other => {
            return CliOutcome::usage_err(format!(
                "unsupported --lang '{other}' (expected rust, go, python, or zig)\n"
            ));
        }
    };

    let target_dir = Path::new(dir_str);
    if target_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return CliOutcome::err("path traversal '..' rejected in init target dir\n".to_string());
    }
    if let Err(e) = ensure_not_symlink(target_dir) {
        return CliOutcome::err(format!("{e}\n"));
    }
    if let Ok(meta) = fs::symlink_metadata(target_dir)
        && !meta.file_type().is_dir()
    {
        return CliOutcome::err(format!(
            "init target '{}' exists and is not a directory\n",
            target_dir.display()
        ));
    }
    let name = parsed.val("--name").unwrap_or_else(|| {
        target_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ckx-module")
            .to_string()
    });
    if !is_safe_name(&name) {
        return CliOutcome::err(format!("unsafe module name '{name}'\n"));
    }

    let manifest_path = target_dir.join("ckx-module.json");
    let toml_path = target_dir.join("dagger.toml");
    let policy_path = target_dir.join("ckx-sandbox-policy.json");
    let starter_path = target_dir.join(starter_rel);
    for p in [&toml_path, &manifest_path, &policy_path, &starter_path] {
        if let Err(e) = ensure_not_symlink(p) {
            return CliOutcome::err(format!("{e}\n"));
        }
    }
    if let Some(parent) = starter_path.parent()
        && let Err(e) = ensure_not_symlink(parent)
    {
        return CliOutcome::err(format!("{e}\n"));
    }
    if manifest_path.exists() && !force {
        return CliOutcome::err(format!(
            "{} already exists; pass --force to overwrite\n",
            manifest_path.display()
        ));
    }

    let denied_patterns = vec![
        "curl".to_string(),
        "wget".to_string(),
        "sudo".to_string(),
        "docker".to_string(),
        "ssh".to_string(),
        "nc".to_string(),
    ];
    let policy = AgentSandboxPolicy {
        allowed_base_images: vec![image.clone()],
        allow_network: false,
        forbid_dagger_in_dagger: true,
        forbid_insecure_root_capabilities: true,
        allowed_command_prefixes: allowed_cmds.iter().map(|s| (*s).to_string()).collect(),
        denied_command_patterns: denied_patterns.clone(),
        writable_workspace_prefix: "/workspace".to_string(),
        budget: AgentBudget::default(),
    };
    if let Err(e) = policy.validate() {
        return CliOutcome::err(format!("generated sandbox policy invalid: {e}\n"));
    }

    if let Some(parent) = starter_path.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return CliOutcome::err(format!("failed creating {}: {e}\n", parent.display()));
    }

    let dagger_toml = format!(
        "name = \"{name}\"\nengineVersion = \"v1.0.0\"\ndisableDaggerInDagger = true\n\n[env]\nDO_NOT_TRACK = \"1\"\n"
    );
    let module_json = match json_to_pretty_checked(&json!({
        "module_ref": image,
        "module_name": name,
        "version": "0.1.0",
        "required_pool": pool,
        "required_secret_schemes": [],
        "requires_network": false,
        "required_mounts": ["/workspace"],
        "sbom_formats": ["cyclonedx-1.7", "spdx-2.3"]
    })) {
        Ok(s) => s,
        Err(e) => return CliOutcome::err(format!("{e}\n")),
    };
    let policy_json = match json_to_pretty_checked(&json!({
        "allowed_base_images": [image],
        "allow_network": false,
        "forbid_dagger_in_dagger": true,
        "forbid_insecure_root_capabilities": true,
        "allowed_command_prefixes": allowed_cmds,
        "denied_command_patterns": denied_patterns,
        "writable_workspace_prefix": "/workspace",
        "budget": {
            "max_steps": policy.budget.max_steps,
            "max_wall_secs": policy.budget.max_wall_secs,
            "max_checkpoints": policy.budget.max_checkpoints,
            "max_branches": policy.budget.max_branches,
            "max_output_bytes": policy.budget.max_output_bytes,
            "max_cpu_millicores": policy.budget.max_cpu_millicores,
            "max_memory_mib": policy.budget.max_memory_mib
        }
    })) {
        Ok(s) => s,
        Err(e) => return CliOutcome::err(format!("{e}\n")),
    };

    for (path, content) in [
        (toml_path, dagger_toml),
        (manifest_path, format!("{module_json}\n")),
        (policy_path, format!("{policy_json}\n")),
        (starter_path, starter_body.to_string()),
    ] {
        if let Err(e) = ensure_not_symlink(&path) {
            return CliOutcome::err(format!("{e}\n"));
        }
        if let Err(e) = fs::write(&path, content) {
            return CliOutcome::err(format!("failed writing {}: {e}\n", path.display()));
        }
    }

    let stdout = if as_json {
        format!(
            "{}\n",
            json!({
                "ok": true,
                "name": name,
                "dir": dir_str,
                "lang": lang,
                "pool": pool,
                "image": image,
                "files": ["dagger.toml", "ckx-module.json", "ckx-sandbox-policy.json", starter_rel]
            })
        )
    } else {
        format!(
            "Initialized hardened {lang} module '{name}' in {dir_str} (pool={pool}, cyclonedx-1.7)\n"
        )
    };
    CliOutcome::ok(stdout)
}

#[derive(Deserialize)]
struct MerkleProofFile {
    leaf_index: usize,
    tree_size: usize,
    leaf_hash_hex: String,
    audit_path_hex: Vec<String>,
    root_hex: String,
}

fn cmd_verify(args: &[String]) -> CliOutcome {
    let parsed = match parse_strict_flags(
        args,
        &[
            "--bundle",
            "--trusted-root",
            "--expected-ref",
            "--merkle-proof",
            "--leaf-text",
        ],
        &["--json"],
        0,
        0,
        false,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger verify: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let (Some(bundle_path), Some(root_path), Some(expected_ref)) = (
        parsed.val("--bundle"),
        parsed.val("--trusted-root"),
        parsed.val("--expected-ref"),
    ) else {
        return CliOutcome::usage_err(
            "verify requires --bundle, --trusted-root, and --expected-ref\n".to_string(),
        );
    };
    let bundle_bytes = match read_file_bounded(Path::new(&bundle_path), MAX_CLI_FILE_BYTES) {
        Ok(b) => b,
        Err(e) => return CliOutcome::err(format!("read bundle {bundle_path}: {e}\n")),
    };
    let root_bytes = match read_file_bounded(Path::new(&root_path), MAX_CLI_JSON_BYTES) {
        Ok(b) => b,
        Err(e) => return CliOutcome::err(format!("read trusted-root {root_path}: {e}\n")),
    };

    if let Err(e) = verify_offline_bundle_and_root(&expected_ref, &bundle_bytes, &root_bytes) {
        let msg = if as_json {
            format!("{}\n", json!({ "verified": false, "error": e.to_string() }))
        } else {
            format!("VERIFY FAILED: {e}\n")
        };
        return CliOutcome {
            exit_code: 1,
            stdout: if as_json { msg.clone() } else { String::new() },
            stderr: if as_json { String::new() } else { msg },
        };
    }

    let mut merkle_verified = false;
    if let Some(proof_path) = parsed.val("--merkle-proof") {
        let Some(leaf_text) = parsed.val("--leaf-text") else {
            return CliOutcome::usage_err("--merkle-proof requires --leaf-text\n".to_string());
        };
        let raw_proof = match read_to_string_bounded(Path::new(&proof_path), MAX_CLI_JSON_BYTES) {
            Ok(s) => s,
            Err(e) => return CliOutcome::err(format!("read merkle proof {proof_path}: {e}\n")),
        };
        let pf: MerkleProofFile = match serde_json::from_str(&raw_proof) {
            Ok(p) => p,
            Err(e) => return CliOutcome::err(format!("invalid merkle proof JSON: {e}\n")),
        };
        let dom_proof = MerkleInclusionProof {
            leaf_index: pf.leaf_index,
            tree_size: pf.tree_size,
            leaf_hash_hex: pf.leaf_hash_hex,
            audit_path_hex: pf.audit_path_hex,
            root_hex: pf.root_hex,
        };
        if let Err(e) = verify_merkle_inclusion_proof(leaf_text.as_bytes(), &dom_proof) {
            return CliOutcome::err(format!("MERKLE PROOF FAILED: {e}\n"));
        }
        merkle_verified = true;
    }

    let stdout = if as_json {
        format!(
            "{}\n",
            json!({
                "verified": true,
                "expected_ref": expected_ref,
                "algorithm": "ML-DSA-87",
                "merkle_verified": merkle_verified
            })
        )
    } else {
        format!("VERIFIED: {expected_ref} (ML-DSA-87, merkle={merkle_verified})\n")
    };
    CliOutcome::ok(stdout)
}

fn cmd_lease(args: &[String]) -> CliOutcome {
    let sub = args.first().map(String::as_str).unwrap_or("");
    if sub != "mint" && sub != "attenuate" {
        return CliOutcome::usage_err("lease requires subcommand: mint or attenuate\n".to_string());
    }
    let parsed = match parse_strict_flags(
        &args[1..],
        &[
            "--gate-addr",
            "--subject",
            "--pool",
            "--mount",
            "--lease-id",
            "--secret-scheme",
            "--ttl-secs",
            "--parent-lease",
            "--out",
        ],
        &["--allow-network", "--json"],
        0,
        0,
        false,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger lease {sub}: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let (Some(gate_addr), Some(subject), Some(pool)) = (
        parsed.val("--gate-addr"),
        parsed.val("--subject"),
        parsed.val("--pool"),
    ) else {
        return CliOutcome::usage_err(
            "lease requires --gate-addr, --subject, and --pool\n".to_string(),
        );
    };
    let mounts = parsed.vals("--mount");
    if mounts.is_empty() {
        return CliOutcome::usage_err("lease requires at least one --mount PATH\n".to_string());
    }
    let secret_schemes = parsed.vals("--secret-scheme");
    let allow_network = parsed.has("--allow-network");
    let now = now_unix_s();
    let ttl_secs = match parsed.val("--ttl-secs") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) if v >= 1 => v,
            _ => {
                return CliOutcome::usage_err(format!(
                    "invalid --ttl-secs '{raw}': expected positive integer\n"
                ));
            }
        },
        None => DEFAULT_TTL_SECS,
    };
    let lease_id = parsed
        .val("--lease-id")
        .unwrap_or_else(|| format!("ckx-lease-{now}"));
    if !is_safe_id(&lease_id) {
        return CliOutcome::usage_err(format!("invalid --lease-id '{lease_id}'\n"));
    }

    let parent_lease: Option<Value> = match parsed.val("--parent-lease") {
        Some(path) => {
            let raw = match read_to_string_bounded(Path::new(&path), MAX_CLI_JSON_BYTES) {
                Ok(s) => s,
                Err(e) => return CliOutcome::err(format!("read parent lease {path}: {e}\n")),
            };
            match serde_json::from_str(&raw) {
                Ok(v) => Some(v),
                Err(e) => return CliOutcome::err(format!("invalid parent lease JSON: {e}\n")),
            }
        }
        None if sub == "attenuate" => {
            return CliOutcome::usage_err(
                "lease attenuate requires --parent-lease FILE\n".to_string(),
            );
        }
        None => None,
    };

    let payload = json!({
        "parent_lease": parent_lease,
        "requested": {
            "lease_id": lease_id,
            "issuer_spiffe_id": "spiffe://ckodex.internal/services/ckodex-gate",
            "subject_spiffe_id": subject,
            "allowed_pool": pool,
            "allowed_secret_schemes": secret_schemes,
            "allow_network": allow_network,
            "allowed_mounts": mounts,
            "issued_at_unix_s": now.saturating_sub(5),
            "expires_at_unix_s": now.saturating_add(ttl_secs)
        },
        "now_unix_s": now
    });
    let body = match json_to_vec_checked(&payload) {
        Ok(b) => b,
        Err(e) => return CliOutcome::err(format!("{e}\n")),
    };
    let (status, resp_body) = match http_request(
        &gate_addr,
        "POST",
        "/v1/lease/attenuate",
        &body,
        &[],
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return CliOutcome::err(format!("gate request failed: {e}\n")),
    };

    if status == 200
        && let Some(out_path) = parsed.val("--out")
        && let Ok(parsed_resp) = serde_json::from_str::<Value>(&resp_body)
        && let Some(lease_val) = parsed_resp.get("lease")
    {
        let pretty = match json_to_pretty_checked(lease_val) {
            Ok(s) => s,
            Err(e) => return CliOutcome::err(format!("{e}\n")),
        };
        if let Err(e) = fs::write(&out_path, format!("{pretty}\n")) {
            return CliOutcome::err(format!("failed writing lease to {out_path}: {e}\n"));
        }
    }

    let stdout = if as_json {
        format!("{resp_body}\n")
    } else {
        format!("HTTP {status}: {resp_body}\n")
    };
    CliOutcome {
        exit_code: if status == 200 { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}

fn cmd_scope(args: &[String]) -> CliOutcome {
    let Some(sub) = args.first().map(String::as_str) else {
        return CliOutcome::usage_err(
            "scope requires subcommand: register|heartbeat|revoke|reset|status\n".to_string(),
        );
    };
    let value_flags: &[&str] = match sub {
        "register" => &[
            "--gate-addr",
            "--lease-id",
            "--parent-lease-id",
            "--scope-urn",
            "--subject",
            "--revocable-by",
            "--heartbeat-ms",
            "--deadline-ms",
            "--traceparent",
        ],
        "heartbeat" => &["--gate-addr", "--lease-id"],
        "revoke" => &[
            "--gate-addr",
            "--lease-id",
            "--actor",
            "--cause",
            "--detail",
            "--level",
        ],
        "reset" => &[
            "--gate-addr",
            "--scope-urn",
            "--quarantine-receipt",
            "--actor",
            "--reason",
            "--reset-evidence-file",
            "--out",
        ],
        "status" => &["--gate-addr", "--lease-id"],
        other => {
            return CliOutcome::usage_err(format!("unknown scope subcommand '{other}'\n"));
        }
    };
    let parsed = match parse_strict_flags(&args[1..], value_flags, &["--json"], 0, 0, false) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger scope {sub}: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let Some(gate_addr) = parsed.val("--gate-addr") else {
        return CliOutcome::usage_err("scope requires --gate-addr H:P\n".to_string());
    };

    let (method, path, payload, out_file, check_alive): (
        &str,
        String,
        Option<Value>,
        Option<String>,
        bool,
    ) = match sub {
        "register" => {
            let (Some(lease_id), Some(scope_urn), Some(subject)) = (
                parsed.val("--lease-id"),
                parsed.val("--scope-urn"),
                parsed.val("--subject"),
            ) else {
                return CliOutcome::usage_err(
                    "scope register requires --lease-id, --scope-urn, and --subject\n".to_string(),
                );
            };
            if !is_safe_id(&lease_id) {
                return CliOutcome::usage_err(format!("invalid --lease-id '{lease_id}'\n"));
            }
            let parent_lease_id = parsed.val("--parent-lease-id");
            let revocable_by = parsed.vals("--revocable-by");
            let heartbeat_interval_ms = parsed
                .val("--heartbeat-ms")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(500);
            let deadline_remaining_ms = parsed
                .val("--deadline-ms")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30_000);
            let traceparent = parsed.val("--traceparent").unwrap_or_default();
            (
                "POST",
                "/v1/scope/register".to_string(),
                Some(json!({
                    "lease_id": lease_id,
                    "parent_lease_id": parent_lease_id,
                    "scope_urn": scope_urn,
                    "subject_spiffe_id": subject,
                    "revocable_by": revocable_by,
                    "heartbeat_interval_ms": heartbeat_interval_ms,
                    "deadline_remaining_ms": deadline_remaining_ms,
                    "traceparent": traceparent,
                })),
                None,
                false,
            )
        }
        "heartbeat" => {
            let Some(lease_id) = parsed.val("--lease-id") else {
                return CliOutcome::usage_err("scope heartbeat requires --lease-id\n".to_string());
            };
            if !is_safe_id(&lease_id) {
                return CliOutcome::usage_err(format!("invalid --lease-id '{lease_id}'\n"));
            }
            (
                "POST",
                "/v1/scope/heartbeat".to_string(),
                Some(json!({ "lease_id": lease_id })),
                None,
                true,
            )
        }
        "revoke" => {
            let (Some(lease_id), Some(actor)) = (parsed.val("--lease-id"), parsed.val("--actor"))
            else {
                return CliOutcome::usage_err(
                    "scope revoke requires --lease-id and --actor\n".to_string(),
                );
            };
            if !is_safe_id(&lease_id) {
                return CliOutcome::usage_err(format!("invalid --lease-id '{lease_id}'\n"));
            }
            let cause_kind = parsed
                .val("--cause")
                .unwrap_or_else(|| "revoked".to_string());
            let detail = parsed.val("--detail").unwrap_or_default();
            let level = parsed.val("--level");
            (
                "POST",
                "/v1/scope/revoke".to_string(),
                Some(json!({
                    "lease_id": lease_id,
                    "actor_spiffe_id": actor,
                    "cause_kind": cause_kind,
                    "detail": detail,
                    "level": level,
                })),
                None,
                false,
            )
        }
        "reset" => {
            let (Some(scope_urn), Some(q_sha), Some(actor), Some(reason), Some(ev_file)) = (
                parsed.val("--scope-urn"),
                parsed.val("--quarantine-receipt"),
                parsed.val("--actor"),
                parsed.val("--reason"),
                parsed.val("--reset-evidence-file"),
            ) else {
                return CliOutcome::usage_err(
                    "scope reset requires --scope-urn, --quarantine-receipt, --actor, --reason, and --reset-evidence-file\n"
                        .to_string(),
                );
            };
            let ev_raw = match read_to_string_bounded(Path::new(&ev_file), MAX_CLI_JSON_BYTES) {
                Ok(s) => s,
                Err(e) => return CliOutcome::err(format!("read reset evidence {ev_file}: {e}\n")),
            };
            let reset_evidence: Value = match serde_json::from_str(&ev_raw) {
                Ok(v) => v,
                Err(e) => return CliOutcome::err(format!("invalid reset evidence JSON: {e}\n")),
            };
            (
                "POST",
                "/v1/scope/reset".to_string(),
                Some(json!({
                    "scope_urn": scope_urn,
                    "quarantined_receipt_sha384": q_sha,
                    "approved_by_actor": actor,
                    "reason": reason,
                    "reset_evidence": reset_evidence,
                })),
                parsed.val("--out"),
                false,
            )
        }
        "status" => {
            let path = match parsed.val("--lease-id") {
                Some(id) => {
                    if !is_safe_id(&id) {
                        return CliOutcome::usage_err(format!("invalid --lease-id '{id}'\n"));
                    }
                    format!("/v1/scope/status/{id}")
                }
                None => "/v1/scope/status".to_string(),
            };
            ("GET", path, None, None, false)
        }
        other => {
            return CliOutcome::usage_err(format!("unknown scope subcommand '{other}'\n"));
        }
    };

    let body = match payload.as_ref() {
        Some(v) => match json_to_vec_checked(v) {
            Ok(b) => b,
            Err(e) => return CliOutcome::err(format!("{e}\n")),
        },
        None => Vec::new(),
    };
    let (status, resp_body) =
        match http_request(&gate_addr, method, &path, &body, &[], HTTP_TIMEOUT) {
            Ok(r) => r,
            Err(e) => return CliOutcome::err(format!("gate request failed: {e}\n")),
        };

    if status == 200
        && let Some(out_path) = out_file
        && let Ok(parsed_resp) = serde_json::from_str::<Value>(&resp_body)
        && let Some(ev) = parsed_resp.get("reset_evidence")
    {
        let pretty = match json_to_pretty_checked(ev) {
            Ok(s) => s,
            Err(e) => return CliOutcome::err(format!("{e}\n")),
        };
        if let Err(e) = fs::write(&out_path, format!("{pretty}\n")) {
            return CliOutcome::err(format!(
                "failed writing reset evidence to {out_path}: {e}\n"
            ));
        }
    }

    let ok = if check_alive {
        status == 200
            && serde_json::from_str::<Value>(&resp_body)
                .ok()
                .and_then(|v| v.get("alive").and_then(Value::as_bool))
                .unwrap_or(false)
    } else {
        (200..300).contains(&status)
    };
    let stdout = if as_json {
        format!("{resp_body}\n")
    } else {
        format!("HTTP {status}: {resp_body}\n")
    };
    CliOutcome {
        exit_code: if ok { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}

fn cmd_cas(args: &[String]) -> CliOutcome {
    if args.first().map(String::as_str) != Some("check") {
        return CliOutcome::usage_err("cas requires subcommand: check\n".to_string());
    }
    let parsed = match parse_strict_flags(
        &args[1..],
        &[
            "--gate-addr",
            "--spiffe",
            "--tier",
            "--mode",
            "--object-key",
            "--policy-epoch",
            "--trust-epoch",
            "--entry-file",
        ],
        &["--json"],
        0,
        0,
        false,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger cas check: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let (Some(gate_addr), Some(spiffe), Some(tier), Some(mode), Some(object_key)) = (
        parsed.val("--gate-addr"),
        parsed.val("--spiffe"),
        parsed.val("--tier"),
        parsed.val("--mode"),
        parsed.val("--object-key"),
    ) else {
        return CliOutcome::usage_err(
            "cas check requires --gate-addr, --spiffe, --tier, --mode, and --object-key\n"
                .to_string(),
        );
    };
    let policy_epoch = parsed
        .val("--policy-epoch")
        .unwrap_or_else(|| "epoch-2026-04".to_string());
    let trust_epoch = parsed
        .val("--trust-epoch")
        .unwrap_or_else(|| "trust-2026-04".to_string());
    let entry: Option<Value> = match parsed.val("--entry-file") {
        Some(path) => {
            let raw = match read_to_string_bounded(Path::new(&path), MAX_CLI_JSON_BYTES) {
                Ok(s) => s,
                Err(e) => return CliOutcome::err(format!("read entry file {path}: {e}\n")),
            };
            match serde_json::from_str(&raw) {
                Ok(v) => Some(v),
                Err(e) => return CliOutcome::err(format!("invalid entry JSON: {e}\n")),
            }
        }
        None => None,
    };

    let payload = json!({
        "caller_spiffe_id": spiffe,
        "caller_tier": tier,
        "mode": mode,
        "object_key": object_key,
        "target_capsule_sha384": sha384_hex(b"ckodex-default-capsule"),
        "input_commitments_sha384": sha384_hex(b"ckodex-default-inputs"),
        "runtime_sha384": sha384_hex(b"ckodex-default-runtime"),
        "current_policy_epoch": policy_epoch,
        "current_trust_epoch": trust_epoch,
        "now_unix_s": now_unix_s(),
        "entry": entry
    });
    let body = match json_to_vec_checked(&payload) {
        Ok(b) => b,
        Err(e) => return CliOutcome::err(format!("{e}\n")),
    };
    let (status, resp_body) = match http_request(
        &gate_addr,
        "POST",
        "/v1/cas/authorize",
        &body,
        &[],
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return CliOutcome::err(format!("gate request failed: {e}\n")),
    };
    let stdout = if as_json {
        format!("{resp_body}\n")
    } else {
        format!("HTTP {status}: {resp_body}\n")
    };
    CliOutcome {
        exit_code: if status == 200 { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}

fn cmd_sandbox(args: &[String]) -> CliOutcome {
    let Some(sub) = args.first().map(String::as_str) else {
        return CliOutcome::usage_err(
            "sandbox requires subcommand: create|exec|branch|rewind|replay|quarantine\n"
                .to_string(),
        );
    };
    let (value_flags, allow_pass): (&[&str], bool) = match sub {
        "create" => (
            &[
                "--sandbox-addr",
                "--spiffe",
                "--session-id",
                "--image",
                "--lease-file",
                "--policy-file",
                "--scope-lease-id",
            ],
            false,
        ),
        "exec" => (
            &["--sandbox-addr", "--spiffe", "--session-id", "--workdir"],
            true,
        ),
        "branch" => (
            &[
                "--sandbox-addr",
                "--spiffe",
                "--session-id",
                "--name",
                "--from",
            ],
            false,
        ),
        "rewind" => (
            &["--sandbox-addr", "--spiffe", "--session-id", "--checkpoint"],
            false,
        ),
        "replay" => (&["--sandbox-addr", "--spiffe", "--session-id"], false),
        "quarantine" => (
            &["--sandbox-addr", "--spiffe", "--session-id", "--reason"],
            false,
        ),
        other => {
            return CliOutcome::usage_err(format!("unknown sandbox subcommand '{other}'\n"));
        }
    };
    let parsed = match parse_strict_flags(&args[1..], value_flags, &["--json"], 0, 0, allow_pass) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger sandbox {sub}: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let (Some(addr), Some(spiffe)) = (parsed.val("--sandbox-addr"), parsed.val("--spiffe")) else {
        return CliOutcome::usage_err("sandbox requires --sandbox-addr and --spiffe\n".to_string());
    };
    let hdrs = [("X-Spiffe-Id", spiffe.as_str())];
    let now = now_unix_s();

    let (method, path, payload): (&str, String, Option<Value>) = match sub {
        "create" => {
            let (Some(sid), Some(image), Some(lease_f), Some(policy_f)) = (
                parsed.val("--session-id"),
                parsed.val("--image"),
                parsed.val("--lease-file"),
                parsed.val("--policy-file"),
            ) else {
                return CliOutcome::usage_err(
                    "sandbox create requires --session-id, --image, --lease-file, --policy-file\n"
                        .to_string(),
                );
            };
            if !is_safe_id(&sid) {
                return CliOutcome::usage_err(format!("invalid --session-id '{sid}'\n"));
            }
            let lease_raw = match read_to_string_bounded(Path::new(&lease_f), MAX_CLI_JSON_BYTES) {
                Ok(s) => s,
                Err(e) => return CliOutcome::err(format!("read lease {lease_f}: {e}\n")),
            };
            let policy_raw = match read_to_string_bounded(Path::new(&policy_f), MAX_CLI_JSON_BYTES)
            {
                Ok(s) => s,
                Err(e) => return CliOutcome::err(format!("read policy {policy_f}: {e}\n")),
            };
            let lease: Value = match serde_json::from_str(&lease_raw) {
                Ok(v) => v,
                Err(e) => return CliOutcome::err(format!("invalid lease JSON: {e}\n")),
            };
            let policy: Value = match serde_json::from_str(&policy_raw) {
                Ok(v) => v,
                Err(e) => return CliOutcome::err(format!("invalid policy JSON: {e}\n")),
            };
            let scope_lease_id = parsed.val("--scope-lease-id");
            (
                "POST",
                "/v1/sessions".to_string(),
                Some(json!({
                    "session_id": sid,
                    "base_image_ref": image,
                    "lease": lease,
                    "policy": policy,
                    "now_unix_s": now,
                    "scope_lease_id": scope_lease_id
                })),
            )
        }
        "exec" => {
            let Some(sid) = parsed.val("--session-id") else {
                return CliOutcome::usage_err("sandbox exec requires --session-id\n".to_string());
            };
            if !is_safe_id(&sid) {
                return CliOutcome::usage_err(format!("invalid --session-id '{sid}'\n"));
            }
            let workdir = parsed
                .val("--workdir")
                .unwrap_or_else(|| "/workspace".to_string());
            if parsed.passthrough.is_empty() {
                return CliOutcome::usage_err(
                    "sandbox exec requires -- <argv...> (non-empty)\n".to_string(),
                );
            }
            (
                "POST",
                format!("/v1/sessions/{sid}/exec"),
                Some(json!({
                    "argv": parsed.passthrough,
                    "working_dir": workdir,
                    "now_unix_s": now
                })),
            )
        }
        "branch" => {
            let (Some(sid), Some(name)) = (parsed.val("--session-id"), parsed.val("--name")) else {
                return CliOutcome::usage_err(
                    "sandbox branch requires --session-id and --name\n".to_string(),
                );
            };
            if !is_safe_id(&sid) {
                return CliOutcome::usage_err(format!("invalid --session-id '{sid}'\n"));
            }
            let from_ckpt = parsed.val("--from");
            (
                "POST",
                format!("/v1/sessions/{sid}/branch"),
                Some(json!({ "branch_name": name, "from_checkpoint_id": from_ckpt })),
            )
        }
        "rewind" => {
            let (Some(sid), Some(ckpt)) = (parsed.val("--session-id"), parsed.val("--checkpoint"))
            else {
                return CliOutcome::usage_err(
                    "sandbox rewind requires --session-id and --checkpoint\n".to_string(),
                );
            };
            if !is_safe_id(&sid) {
                return CliOutcome::usage_err(format!("invalid --session-id '{sid}'\n"));
            }
            (
                "POST",
                format!("/v1/sessions/{sid}/rewind"),
                Some(json!({ "checkpoint_id": ckpt })),
            )
        }
        "replay" => {
            let Some(sid) = parsed.val("--session-id") else {
                return CliOutcome::usage_err("sandbox replay requires --session-id\n".to_string());
            };
            if !is_safe_id(&sid) {
                return CliOutcome::usage_err(format!("invalid --session-id '{sid}'\n"));
            }
            ("GET", format!("/v1/sessions/{sid}/replay"), None)
        }
        "quarantine" => {
            let Some(sid) = parsed.val("--session-id") else {
                return CliOutcome::usage_err(
                    "sandbox quarantine requires --session-id\n".to_string(),
                );
            };
            if !is_safe_id(&sid) {
                return CliOutcome::usage_err(format!("invalid --session-id '{sid}'\n"));
            }
            let reason = parsed
                .val("--reason")
                .unwrap_or_else(|| "operator quarantine".to_string());
            (
                "POST",
                format!("/v1/sessions/{sid}/quarantine"),
                Some(json!({ "reason": reason })),
            )
        }
        other => {
            return CliOutcome::usage_err(format!("unknown sandbox subcommand '{other}'\n"));
        }
    };

    let body = match payload.as_ref() {
        Some(v) => match json_to_vec_checked(v) {
            Ok(b) => b,
            Err(e) => return CliOutcome::err(format!("{e}\n")),
        },
        None => Vec::new(),
    };
    let (status, resp_body) = match http_request(&addr, method, &path, &body, &hdrs, HTTP_TIMEOUT) {
        Ok(r) => r,
        Err(e) => return CliOutcome::err(format!("sandbox request failed: {e}\n")),
    };
    let ok = (200..300).contains(&status);
    let stdout = if as_json {
        format!("{resp_body}\n")
    } else {
        format!("HTTP {status}: {resp_body}\n")
    };
    CliOutcome {
        exit_code: if ok { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}

#[derive(Deserialize)]
struct TraceSpanFile {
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
struct TraceRunFile {
    run_id: String,
    trace_id: String,
    workspace: String,
    policy_epoch: String,
    trust_epoch: String,
    spans: Vec<TraceSpanFile>,
    #[serde(default)]
    evidence_merkle_root_sha384: Option<String>,
}

fn load_trace_run(path: &str) -> Result<TraceRunSnapshot, String> {
    let raw = read_to_string_bounded(Path::new(path), MAX_CLI_FILE_BYTES)
        .map_err(|e| format!("read trace {path}: {e}"))?;
    let dto: TraceRunFile =
        serde_json::from_str(&raw).map_err(|e| format!("parse trace {path}: {e}"))?;
    let mut spans = Vec::with_capacity(dto.spans.len());
    for sp in dto.spans {
        let tier = match sp.trust_tier.as_str() {
            "protected-rw" | "protected" => CacheTrustTier::ProtectedRw,
            "isolated-pr-ro" | "pr" => CacheTrustTier::IsolatedPrRo,
            "untrusted-sandbox" => CacheTrustTier::UntrustedSandbox,
            other => return Err(format!("invalid trust_tier '{other}'")),
        };
        spans.push(TraceSpanRecord {
            span_id: sp.span_id,
            parent_span_id: sp.parent_span_id,
            operation: sp.operation,
            vertex_digest_sha384: sp.vertex_digest_sha384,
            input_digest_sha384: sp.input_digest_sha384,
            policy_epoch: sp.policy_epoch,
            trust_epoch: sp.trust_epoch,
            trust_tier: tier,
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

fn cmd_trace(args: &[String]) -> CliOutcome {
    let Some(sub) = args.first().map(String::as_str) else {
        return CliOutcome::usage_err("trace requires subcommand: analyze|diff|push\n".to_string());
    };
    let rest = &args[1..];

    match sub {
        "analyze" => {
            let parsed = match parse_strict_flags(rest, &[], &["--json"], 1, 1, false) {
                Ok(p) => p,
                Err(e) => {
                    return CliOutcome::usage_err(format!("ckx-dagger trace analyze: {e}\n"));
                }
            };
            let as_json = parsed.has("--json");
            let file = &parsed.positionals[0];
            let run = match load_trace_run(file) {
                Ok(r) => r,
                Err(e) => return CliOutcome::err(format!("{e}\n")),
            };
            let sum = match analyze_trace_critical_path(&run) {
                Ok(s) => s,
                Err(e) => return CliOutcome::err(format!("{e}\n")),
            };
            let pct_whole = sum.cache_hit_ratio_bps / 100;
            let pct_frac = sum.cache_hit_ratio_bps % 100;
            let stdout = if as_json {
                format!(
                    "{}\n",
                    json!({
                        "ok": true,
                        "total_wall_ms": sum.total_wall_ms,
                        "critical_path_ms": sum.critical_path_ms,
                        "critical_span_ids": sum.critical_span_ids,
                        "cache_hit_count": sum.cache_hit_count,
                        "cache_miss_count": sum.cache_miss_count,
                        "cache_hit_ratio_bps": sum.cache_hit_ratio_bps,
                        "failed_span_count": sum.failed_span_count,
                        "trace_digest_sha384": sum.trace_digest_sha384
                    })
                )
            } else {
                format!(
                    "Trace {}: wall={}ms critical={}ms path={} hit_ratio={pct_whole}.{pct_frac:02}% digest={}\n",
                    run.run_id,
                    sum.total_wall_ms,
                    sum.critical_path_ms,
                    sum.critical_span_ids.join(" -> "),
                    sum.trace_digest_sha384
                )
            };
            CliOutcome::ok(stdout)
        }
        "diff" => {
            let parsed = match parse_strict_flags(rest, &[], &["--json"], 2, 2, false) {
                Ok(p) => p,
                Err(e) => return CliOutcome::usage_err(format!("ckx-dagger trace diff: {e}\n")),
            };
            let as_json = parsed.has("--json");
            let base = match load_trace_run(&parsed.positionals[0]) {
                Ok(r) => r,
                Err(e) => return CliOutcome::err(format!("{e}\n")),
            };
            let cand = match load_trace_run(&parsed.positionals[1]) {
                Ok(r) => r,
                Err(e) => return CliOutcome::err(format!("{e}\n")),
            };
            let rep = match diff_trace_runs(&base, &cand) {
                Ok(r) => r,
                Err(e) => return CliOutcome::err(format!("{e}\n")),
            };
            let root_json: Vec<Value> = rep
                .root_cause_misses
                .iter()
                .map(|m| {
                    json!({
                        "operation": m.operation,
                        "cause": m.cause.as_str(),
                        "delta_duration_ms": m.delta_duration_ms,
                        "explanation": m.explanation
                    })
                })
                .collect();
            let stdout = if as_json {
                format!(
                    "{}\n",
                    json!({
                        "ok": true,
                        "baseline_run_id": rep.baseline_run_id,
                        "candidate_run_id": rep.candidate_run_id,
                        "root_cause_misses": root_json,
                        "state_vector": {
                            "valence": format!("{:?}", rep.state_vector.valence),
                            "coherence": format!("{:?}", rep.state_vector.coherence)
                        }
                    })
                )
            } else {
                let mut lines = vec![format!(
                    "Diff {} -> {}: {} root-cause miss(es), coherence={:?}",
                    rep.baseline_run_id,
                    rep.candidate_run_id,
                    rep.root_cause_misses.len(),
                    rep.state_vector.coherence
                )];
                for m in &rep.root_cause_misses {
                    lines.push(format!(
                        "  - {}: {} (delta={}ms) {}",
                        m.operation,
                        m.cause.as_str(),
                        m.delta_duration_ms,
                        m.explanation
                    ));
                }
                format!("{}\n", lines.join("\n"))
            };
            CliOutcome::ok(stdout)
        }
        "push" => {
            let parsed =
                match parse_strict_flags(rest, &["--studio-addr"], &["--json"], 1, 1, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return CliOutcome::usage_err(format!("ckx-dagger trace push: {e}\n"));
                    }
                };
            let as_json = parsed.has("--json");
            let file = &parsed.positionals[0];
            let Some(studio_addr) = parsed.val("--studio-addr") else {
                return CliOutcome::usage_err(
                    "trace push requires --studio-addr H:P\n".to_string(),
                );
            };
            let body = match read_file_bounded(Path::new(file), MAX_CLI_FILE_BYTES) {
                Ok(b) => b,
                Err(e) => return CliOutcome::err(format!("read trace {file}: {e}\n")),
            };
            let (status, resp_body) = match http_request(
                &studio_addr,
                "POST",
                "/v1/traces",
                &body,
                &[("X-Ckodex-Studio", "1")],
                HTTP_TIMEOUT,
            ) {
                Ok(r) => r,
                Err(e) => return CliOutcome::err(format!("studio push failed: {e}\n")),
            };
            let ok = (200..300).contains(&status);
            CliOutcome {
                exit_code: if ok { 0 } else { 1 },
                stdout: if as_json {
                    format!("{resp_body}\n")
                } else {
                    format!("HTTP {status}: {resp_body}\n")
                },
                stderr: String::new(),
            }
        }
        other => CliOutcome::usage_err(format!("unknown trace subcommand '{other}'\n")),
    }
}

#[derive(Deserialize)]
struct CheckFileDto {
    name: String,
    module: String,
    passed: bool,
    required: bool,
    duration_ms: u64,
    #[serde(default)]
    error: Option<String>,
    receipt_sha384: String,
}

#[derive(Deserialize)]
struct ChangesetFileDto {
    changeset_id: String,
    #[serde(default)]
    added_paths: Vec<String>,
    #[serde(default)]
    modified_paths: Vec<String>,
    #[serde(default)]
    removed_paths: Vec<String>,
    #[serde(default)]
    patch_bytes: usize,
    #[serde(default)]
    patch_sha384: String,
    #[serde(default = "default_conflict_mode")]
    conflict_mode: String,
}

fn default_conflict_mode() -> String {
    "FAIL_EARLY".to_string()
}

fn load_manifest_files(path: &Path) -> Result<std::collections::BTreeMap<String, String>, String> {
    let raw = read_to_string_bounded(path, MAX_CLI_JSON_BYTES)?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let files = val
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing 'files' object in {}", path.display()))?;
    let mut out = std::collections::BTreeMap::new();
    for (k, v) in files {
        let digest = v
            .as_str()
            .ok_or_else(|| format!("non-string digest for '{k}' in {}", path.display()))?;
        out.insert(k.clone(), digest.to_string());
    }
    Ok(out)
}

fn is_safe_relative_manifest_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.contains('\0')
        && !rel.contains('\\')
        && !p.is_absolute()
        && !p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

fn cmd_check(args: &[String]) -> CliOutcome {
    let parsed = match parse_strict_flags(
        args,
        &["--repo-root", "--suite-file"],
        &["--json"],
        0,
        0,
        false,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger check: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let outcomes: Vec<DaggerCheckOutcome> = if let Some(suite_file) = parsed.val("--suite-file") {
        let raw = match read_to_string_bounded(Path::new(&suite_file), MAX_CLI_JSON_BYTES) {
            Ok(s) => s,
            Err(e) => return CliOutcome::err(format!("read suite file {suite_file}: {e}\n")),
        };
        let dtos: Vec<CheckFileDto> = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return CliOutcome::err(format!("parse suite file JSON: {e}\n")),
        };
        dtos.into_iter()
            .map(|d| DaggerCheckOutcome {
                name: d.name,
                module: d.module,
                passed: d.passed,
                required: d.required,
                duration_ms: d.duration_ms,
                error: d.error,
                receipt_sha384: d.receipt_sha384,
            })
            .collect()
    } else {
        let root_str = parsed.val("--repo-root").unwrap_or_else(|| ".".to_string());
        let root = Path::new(&root_str);
        let mut list = Vec::new();

        // 1. Frozen Zone Z0 manifest SHA-384 integrity check
        let manifest_path = root.join("specs/formal/manifest.sha384.json");
        let z0_check = match load_manifest_files(&manifest_path) {
            Ok(files) => {
                let mut mismatches = Vec::new();
                for (rel, expected_sha) in &files {
                    if !is_safe_relative_manifest_path(rel) {
                        mismatches.push(format!("{rel} rejected: absolute or traversal path"));
                        continue;
                    }
                    let full = root.join(rel);
                    match fs::symlink_metadata(&full) {
                        Ok(meta)
                            if meta.file_type().is_symlink() || !meta.file_type().is_file() =>
                        {
                            mismatches.push(format!("{rel} rejected: symlink or non-file"));
                            continue;
                        }
                        Err(e) => {
                            mismatches.push(format!("{rel} unreadable: {e}"));
                            continue;
                        }
                        Ok(_) => {}
                    }
                    match read_file_bounded(&full, MAX_CLI_FILE_BYTES) {
                        Ok(bytes) => {
                            let actual = sha384_hex(&bytes);
                            if actual != *expected_sha {
                                mismatches.push(format!("{rel} digest mismatch"));
                            }
                        }
                        Err(e) => mismatches.push(format!("{rel} unreadable: {e}")),
                    }
                }
                let ok = !files.is_empty() && mismatches.is_empty();
                let rcpt = sha384_hex(format!("z0-integrity|{}|{}", files.len(), ok).as_bytes());
                DaggerCheckOutcome {
                    name: "z0-manifest-integrity".to_string(),
                    module: "formal-spec".to_string(),
                    passed: ok,
                    required: true,
                    duration_ms: 1,
                    error: if ok {
                        None
                    } else {
                        Some(mismatches.join("; "))
                    },
                    receipt_sha384: rcpt,
                }
            }
            Err(e) => DaggerCheckOutcome {
                name: "z0-manifest-integrity".to_string(),
                module: "formal-spec".to_string(),
                passed: false,
                required: true,
                duration_ms: 1,
                error: Some(e),
                receipt_sha384: sha384_hex(b"z0-integrity-missing"),
            },
        };
        list.push(z0_check);

        // 2. Verify registered Rust SDK-only CI pipelines and pinned toolchains in ci/dagger.toml (ADR-0013)
        let prov_path = root.join("specs/upstream/UPSTREAM_PROVENANCE.json");
        let dagger_toml_path = root.join("ci/dagger.toml");
        let dagger_toml_txt =
            read_to_string_bounded(&dagger_toml_path, MAX_CLI_JSON_BYTES).unwrap_or_default();
        let (schema_sha, engine_ver) = match read_to_string_bounded(&prov_path, MAX_CLI_JSON_BYTES)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            Some(v) => (
                v.get("schema_sha384")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                v.get("upstream_tag")
                    .and_then(Value::as_str)
                    .unwrap_or("v1.0.1")
                    .to_string(),
            ),
            None => (String::new(), "v1.0.1".to_string()),
        };

        let pipeline_names: Vec<String> = dagger_toml_txt
            .lines()
            .filter_map(|line| {
                let t = line.trim();
                let rest = t.strip_prefix("[pipelines.")?.strip_suffix(']')?;
                if rest.contains('.') || rest.is_empty() {
                    None
                } else {
                    Some(rest.to_string())
                }
            })
            .collect();

        for name in pipeline_names {
            if !is_safe_name(&name) {
                list.push(DaggerCheckOutcome {
                    name: "pipeline-provenance".to_string(),
                    module: name.clone(),
                    passed: false,
                    required: true,
                    duration_ms: 1,
                    error: Some(format!("unsafe pipeline name '{name}'")),
                    receipt_sha384: sha384_hex(format!("pipe|{name}|unsafe").as_bytes()),
                });
                continue;
            }
            let pipe_dir = root.join("ci").join(&name);
            let mut errs = Vec::new();
            if !dagger_toml_txt.contains(&format!("engineVersion = \"{engine_ver}\"")) {
                errs.push(format!("ci/dagger.toml missing engineVersion={engine_ver}"));
            }
            for req_file in ["Cargo.toml", "Cargo.lock"] {
                if !pipe_dir.join(req_file).is_file() {
                    errs.push(format!("missing {req_file}"));
                }
            }
            let passed = errs.is_empty();
            list.push(DaggerCheckOutcome {
                name: "pipeline-provenance".to_string(),
                module: name.clone(),
                passed,
                required: true,
                duration_ms: 1,
                error: if passed { None } else { Some(errs.join("; ")) },
                receipt_sha384: sha384_hex(format!("pipe|{name}|{passed}|{schema_sha}").as_bytes()),
            });
        }

        let toolchain_names: Vec<String> = dagger_toml_txt
            .lines()
            .filter_map(|line| {
                let t = line.trim();
                let rest = t.strip_prefix("[toolchains.")?.strip_suffix(']')?;
                if rest.contains('.') || rest.is_empty() {
                    None
                } else {
                    Some(rest.to_string())
                }
            })
            .collect();
        for name in toolchain_names {
            let section_hdr = format!("[toolchains.{name}]");
            let pinned = dagger_toml_txt
                .split_once(&section_hdr)
                .map(|(_, after)| {
                    after
                        .lines()
                        .skip(1)
                        .take_while(|l| !l.trim_start().starts_with('['))
                        .any(|l| l.contains("toolchainImage") && l.contains("@sha256:"))
                })
                .unwrap_or(false);
            list.push(DaggerCheckOutcome {
                name: "toolchain-digest-pin".to_string(),
                module: name.clone(),
                passed: pinned,
                required: true,
                duration_ms: 1,
                error: if pinned {
                    None
                } else {
                    Some(format!(
                        "toolchain '{name}' missing immutable @sha256: digest pin"
                    ))
                },
                receipt_sha384: sha384_hex(format!("tc|{name}|{pinned}").as_bytes()),
            });
        }
        list
    };

    let summary = match evaluate_check_suite(&outcomes) {
        Ok(s) => s,
        Err(e) => return CliOutcome::err(format!("check suite evaluation failed: {e}\n")),
    };

    let checks_json: Vec<Value> = outcomes
        .iter()
        .map(|c| {
            json!({
                "module": c.module,
                "name": c.name,
                "passed": c.passed,
                "required": c.required,
                "error": c.error,
                "receipt_sha384": c.receipt_sha384
            })
        })
        .collect();

    let stdout = if as_json {
        format!(
            "{}\n",
            json!({
                "passed": summary.passed,
                "total_checks": summary.total_checks,
                "passed_checks": summary.passed_checks,
                "failed_required_checks": summary.failed_required_checks,
                "failed_optional_checks": summary.failed_optional_checks,
                "suite_digest_sha384": summary.suite_digest_sha384,
                "state_vector": {
                    "valence": format!("{:?}", summary.state_vector.valence),
                    "coherence": format!("{:?}", summary.state_vector.coherence),
                    "lifecycle": format!("{:?}", summary.state_vector.lifecycle)
                },
                "checks": checks_json
            })
        )
    } else {
        let mut lines = vec![format!(
            "Checks: {}/{} passed (overall={}, coherence={:?})",
            summary.passed_checks,
            summary.total_checks,
            if summary.passed { "PASS" } else { "FAIL" },
            summary.state_vector.coherence
        )];
        for c in &outcomes {
            lines.push(format!(
                "  - [{}] {}::{}",
                if c.passed { "PASS" } else { "FAIL" },
                c.module,
                c.name
            ));
        }
        format!("{}\n", lines.join("\n"))
    };

    CliOutcome {
        exit_code: if summary.passed { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}

fn cmd_changeset(args: &[String]) -> CliOutcome {
    if args.first().map(String::as_str) != Some("check") {
        return CliOutcome::usage_err("changeset requires subcommand: check\n".to_string());
    }
    let parsed = match parse_strict_flags(
        &args[1..],
        &["--changeset-file", "--manifest", "--allow-prefix"],
        &["--json"],
        0,
        0,
        false,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutcome::usage_err(format!("ckx-dagger changeset check: {e}\n")),
    };
    let as_json = parsed.has("--json");
    let Some(cs_file) = parsed.val("--changeset-file") else {
        return CliOutcome::usage_err(
            "changeset check requires --changeset-file FILE\n".to_string(),
        );
    };
    let raw = match read_to_string_bounded(Path::new(&cs_file), MAX_CLI_JSON_BYTES) {
        Ok(s) => s,
        Err(e) => return CliOutcome::err(format!("read changeset {cs_file}: {e}\n")),
    };
    let dto: ChangesetFileDto = match serde_json::from_str(&raw) {
        Ok(d) => d,
        Err(e) => return CliOutcome::err(format!("parse changeset JSON: {e}\n")),
    };

    let mut policy = ChangesetPathPolicy {
        allowed_prefixes: parsed.vals("--allow-prefix"),
        ..ChangesetPathPolicy::default()
    };
    if let Some(mpath) = parsed.val("--manifest") {
        match load_manifest_files(Path::new(&mpath)) {
            Ok(files) => policy.protected_paths = files.into_keys().collect(),
            Err(e) => return CliOutcome::err(format!("{e}\n")),
        }
    } else if Path::new("specs/formal/manifest.sha384.json").is_file()
        && let Ok(files) = load_manifest_files(Path::new("specs/formal/manifest.sha384.json"))
    {
        policy.protected_paths = files.into_keys().collect();
    }

    let summary = ChangesetSummary {
        changeset_id: dto.changeset_id,
        added_paths: dto.added_paths,
        modified_paths: dto.modified_paths,
        removed_paths: dto.removed_paths,
        patch_bytes: dto.patch_bytes,
        patch_sha384: if dto.patch_sha384.is_empty() {
            sha384_hex(raw.as_bytes())
        } else {
            dto.patch_sha384
        },
        conflict_mode: dto.conflict_mode,
    };
    let eval = evaluate_changeset(&summary, &policy);

    let stdout = if as_json {
        format!(
            "{}\n",
            json!({
                "admitted": eval.admitted,
                "frozen_zone_violation": eval.frozen_zone_violation,
                "violations": eval.violations,
                "changeset_digest_sha384": eval.changeset_digest_sha384,
                "state_vector": {
                    "valence": format!("{:?}", eval.state_vector.valence),
                    "coherence": format!("{:?}", eval.state_vector.coherence),
                    "lifecycle": format!("{:?}", eval.state_vector.lifecycle)
                }
            })
        )
    } else {
        format!(
            "Changeset {}: admitted={} frozen_zone_violation={} lifecycle={:?}\n",
            summary.changeset_id,
            eval.admitted,
            eval.frozen_zone_violation,
            eval.state_vector.lifecycle
        )
    };

    CliOutcome {
        exit_code: if eval.admitted { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}

fn validate_allowed_flags(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<(), String> {
    parse_strict_flags(args, value_flags, bool_flags, 0, 0, false).map(|_| ())
}

fn cmd_query(args: &[String]) -> CliOutcome {
    let parsed = match parse_strict_flags(
        args,
        &[
            "--endpoint",
            "--token",
            "--gql",
            "--tls-ca",
            "--tls-cert",
            "--tls-key",
            "--tls-profile",
            "--server-name",
            "--lease-token",
            "--lease-id",
            "--traceparent",
            "--lease-deadline-ms",
        ],
        &["--version", "--json"],
        0,
        0,
        false,
    ) {
        Ok(p) => p,
        Err(err) => return CliOutcome::usage_err(format!("ckx-dagger query: {err}\n")),
    };
    let as_json = parsed.has("--json");
    let endpoint = parsed.val("--endpoint").or_else(|| {
        std::env::var("DAGGER_SESSION_PORT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|p| format!("http://127.0.0.1:{}", p.trim()))
    });
    let Some(endpoint) = endpoint else {
        return CliOutcome::err(
            "missing --endpoint or DAGGER_SESSION_PORT (launch via dagger api with-session)\n"
                .to_string(),
        );
    };
    let token = parsed
        .val("--token")
        .or_else(|| std::env::var("DAGGER_SESSION_TOKEN").ok())
        .unwrap_or_default();
    let gql = if parsed.has("--version") {
        "{version}".to_string()
    } else if let Some(q) = parsed.val("--gql") {
        q
    } else {
        "{version}".to_string()
    };

    let tls_ca = parsed.val("--tls-ca");
    let tls_cert = parsed.val("--tls-cert");
    let tls_key = parsed.val("--tls-key");
    if tls_cert.is_some() != tls_key.is_some() {
        return CliOutcome::usage_err(
            "ckx-dagger query: --tls-cert and --tls-key must be provided together\n".to_string(),
        );
    }
    let tls_profile = match parsed.val("--tls-profile").as_deref() {
        None | Some("strict") | Some("cnsa2") => Cnsa2TlsProfile::Strict,
        Some("transitional") => Cnsa2TlsProfile::TransitionalX509,
        Some(other) => {
            return CliOutcome::usage_err(format!(
                "unsupported --tls-profile '{other}' (expected strict or transitional)\n"
            ));
        }
    };

    let lease_token_b64 = parsed.val("--lease-token");
    let lease_id = parsed.val("--lease-id");
    let traceparent = parsed.val("--traceparent");
    let lease_deadline_ms = match parsed.val("--lease-deadline-ms") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => Some(v),
            Err(e) => {
                return CliOutcome::usage_err(format!(
                    "invalid --lease-deadline-ms '{raw}': {e}\n"
                ));
            }
        },
        None => None,
    };

    let scope_headers = if lease_token_b64.is_some()
        || lease_id.is_some()
        || traceparent.is_some()
        || lease_deadline_ms.is_some()
    {
        let eff_lease_id = lease_id.unwrap_or_else(|| "ckx-dagger-cli".to_string());
        Some(WireScopeHeaders {
            traceparent: traceparent.unwrap_or_else(|| generate_traceparent(&eff_lease_id)),
            lease_id: eff_lease_id,
            deadline_remaining_ms: lease_deadline_ms.unwrap_or(15_000),
            lease_token_b64,
        })
    } else {
        None
    };

    let use_tls =
        endpoint.starts_with("https://") || endpoint.starts_with("tls://") || tls_ca.is_some();

    if use_tls {
        let stripped = endpoint
            .strip_prefix("https://")
            .or_else(|| endpoint.strip_prefix("tls://"))
            .unwrap_or(&endpoint);
        let (host_port, path) = match stripped.split_once('/') {
            Some((hp, rest)) => (
                hp.to_string(),
                format!("/{}", rest.split('?').next().unwrap_or(rest)),
            ),
            None => (stripped.to_string(), "/query".to_string()),
        };
        let default_sni = if let Some(rest) = host_port.strip_prefix('[') {
            rest.split(']').next().unwrap_or("localhost").to_string()
        } else {
            host_port
                .split(':')
                .next()
                .unwrap_or("localhost")
                .to_string()
        };
        let server_name = parsed.val("--server-name").unwrap_or(default_sni);
        let cfg = TlsEngineConfig {
            host_port,
            server_name,
            path,
            ca_path: tls_ca.map(std::path::PathBuf::from),
            cert_path: tls_cert.map(std::path::PathBuf::from),
            key_path: tls_key.map(std::path::PathBuf::from),
        };
        let client = TlsSessionClient {
            config: cfg,
            profile: tls_profile,
            session_token: token.into(),
            timeout: Duration::from_secs(30),
        };
        let res = match scope_headers.as_ref() {
            Some(h) => client.execute_graphql_scoped(&gql, h, None),
            None => client.execute_graphql(&gql, None),
        };
        return match res {
            Ok((resp, info)) => {
                if as_json {
                    let parsed_resp: Value =
                        serde_json::from_str(&resp).unwrap_or_else(|_| Value::String(resp.clone()));
                    let out = json!({
                        "response": parsed_resp,
                        "negotiated_tls": {
                            "protocol": format!("{:?}", info.protocol),
                            "cipher_suite": format!("{:?}", info.cipher_suite),
                            "kex_group": format!("{:?}", info.kx_group),
                        }
                    });
                    CliOutcome::ok(format!("{out}\n"))
                } else {
                    CliOutcome::ok(format!("{resp}\n"))
                }
            }
            Err(e) => CliOutcome::err(format!("TLS query failed: {e}\n")),
        };
    }

    let client = match LoopbackSessionClient::from_http_uri(&endpoint, token) {
        Ok(c) => c,
        Err(e) => return CliOutcome::err(format!("invalid session endpoint: {e}\n")),
    };
    let res = match scope_headers.as_ref() {
        Some(h) => client.execute_graphql_scoped(&gql, h, None),
        None => client.execute_graphql(&gql, None),
    };
    match res {
        Ok(resp) => {
            if as_json {
                let parsed_resp: Value =
                    serde_json::from_str(&resp).unwrap_or_else(|_| Value::String(resp.clone()));
                CliOutcome::ok(format!("{}\n", json!({ "response": parsed_resp })))
            } else {
                CliOutcome::ok(format!("{resp}\n"))
            }
        }
        Err(e) => CliOutcome::err(format!("query failed: {e}\n")),
    }
}

fn parse_oras_layer_specs(
    specs: &[String],
) -> Result<Vec<libdagger_adapters::OciLayerInput>, String> {
    let mut out = Vec::with_capacity(specs.len());
    for raw in specs {
        let (path_str, media_type) = match raw.rsplit_once(':') {
            Some((_p, mt)) if mt.trim().is_empty() => {
                return Err(format!("empty media type in --file '{raw}'"));
            }
            Some((p, mt)) if !p.is_empty() && mt.contains('/') && !mt.contains('\\') => {
                (p, mt.trim().to_string())
            }
            _ => (raw.as_str(), "application/octet-stream".to_string()),
        };
        let data = read_file_bounded(Path::new(path_str), MAX_ORAS_LAYER_BYTES)
            .map_err(|e| format!("read layer file '{path_str}': {e}"))?;
        let mut annotations = std::collections::BTreeMap::new();
        if let Some(name) = Path::new(path_str).file_name().and_then(|n| n.to_str()) {
            annotations.insert(
                "org.opencontainers.image.title".to_string(),
                name.to_string(),
            );
        }
        out.push(libdagger_adapters::OciLayerInput {
            media_type,
            data,
            annotations,
        });
    }
    Ok(out)
}

fn parse_oras_annotations(
    raw: &[String],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    for entry in raw {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(format!("invalid --annotation '{entry}' (expected K=V)"));
        };
        if k.trim().is_empty() {
            return Err(format!("empty key in --annotation '{entry}'"));
        }
        if map.contains_key(k) {
            return Err(format!("duplicate --annotation key '{k}'"));
        }
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn build_oras_client(parsed: &ParsedArgs) -> Result<libdagger_adapters::Cnsa2OrasClient, String> {
    let reg = parsed
        .val("--registry")
        .ok_or_else(|| "missing required --registry".to_string())?;
    let tls_cert = parsed.val("--tls-cert");
    let tls_key = parsed.val("--tls-key");
    if tls_cert.is_some() != tls_key.is_some() {
        return Err("--tls-cert and --tls-key must be provided together".to_string());
    }
    let profile = match parsed.val("--tls-profile").as_deref() {
        Some("transitional") => Cnsa2TlsProfile::TransitionalX509,
        Some("strict") | None => Cnsa2TlsProfile::Strict,
        Some(other) => {
            return Err(format!(
                "invalid --tls-profile '{other}' (strict|transitional)"
            ));
        }
    };
    let mut cfg = if reg.starts_with("https://") {
        let ca = parsed
            .val("--tls-ca")
            .ok_or_else(|| "https:// registry requires --tls-ca <file>".to_string())?;
        let mut c = libdagger_adapters::OciTransportConfig::https(
            reg,
            profile,
            std::path::PathBuf::from(ca),
        );
        c.cert_path = tls_cert.map(std::path::PathBuf::from);
        c.key_path = tls_key.map(std::path::PathBuf::from);
        c.server_name = parsed.val("--server-name");
        c
    } else {
        libdagger_adapters::OciTransportConfig::loopback_http(reg)
    };
    cfg.bearer_token = std::env::var("CKX_OCI_BEARER_TOKEN").ok();
    libdagger_adapters::Cnsa2OrasClient::new(cfg).map_err(|e| e.to_string())
}

fn parse_optional_subject(
    parsed: &ParsedArgs,
) -> Result<Option<libdagger_adapters::OciDescriptor>, String> {
    let Some(dig) = parsed.val("--subject-digest") else {
        return Ok(None);
    };
    let size_raw = parsed
        .val("--subject-size")
        .ok_or_else(|| "--subject-digest requires --subject-size <bytes>".to_string())?;
    let size = size_raw
        .parse::<u64>()
        .map_err(|_| format!("invalid --subject-size '{size_raw}'"))?;
    let media_type = parsed
        .val("--subject-media-type")
        .unwrap_or_else(|| libdagger_adapters::OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string());
    Ok(Some(libdagger_adapters::OciDescriptor {
        media_type,
        digest: dig,
        size,
        annotations: None,
        artifact_type: None,
    }))
}

fn cmd_oras(args: &[String]) -> CliOutcome {
    let Some(sub) = args.first().map(String::as_str) else {
        return CliOutcome::usage_err(
            "ckx-dagger oras requires subcommand: attach | discover | pull | layout-pack | layout-verify | layout-push\n"
                .to_string(),
        );
    };
    let sargs = &args[1..];

    match sub {
        "attach" => {
            let parsed = match parse_strict_flags(
                sargs,
                &[
                    "--registry",
                    "--repo",
                    "--subject-digest",
                    "--subject-size",
                    "--subject-media-type",
                    "--artifact-type",
                    "--file",
                    "--annotation",
                    "--tls-ca",
                    "--tls-cert",
                    "--tls-key",
                    "--tls-profile",
                    "--server-name",
                ],
                &["--json"],
                0,
                0,
                false,
            ) {
                Ok(p) => p,
                Err(err) => {
                    return CliOutcome::usage_err(format!("ckx-dagger oras attach: {err}\n"));
                }
            };
            let as_json = parsed.has("--json");
            let (Some(repo), Some(artifact_type)) =
                (parsed.val("--repo"), parsed.val("--artifact-type"))
            else {
                return CliOutcome::usage_err(
                    "ckx-dagger oras attach requires --repo and --artifact-type\n".to_string(),
                );
            };
            let client = match build_oras_client(&parsed) {
                Ok(c) => c,
                Err(e) => return CliOutcome::err(format!("oras attach failed: {e}\n")),
            };
            let subject = match parse_optional_subject(&parsed) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return CliOutcome::usage_err(
                        "ckx-dagger oras attach requires --subject-digest and --subject-size\n"
                            .to_string(),
                    );
                }
                Err(e) => return CliOutcome::usage_err(format!("oras attach: {e}\n")),
            };
            let layers = match parse_oras_layer_specs(&parsed.vals("--file")) {
                Ok(l) => l,
                Err(e) => return CliOutcome::err(format!("oras attach failed: {e}\n")),
            };
            let anns = match parse_oras_annotations(&parsed.vals("--annotation")) {
                Ok(a) => a,
                Err(e) => return CliOutcome::usage_err(format!("oras attach: {e}\n")),
            };
            match client.attach_referrer(&repo, subject, &artifact_type, &layers, anns) {
                Ok(res) => {
                    let out = if as_json {
                        match serde_json::to_string_pretty(&res) {
                            Ok(s) => s,
                            Err(e) => {
                                return CliOutcome::err(format!("JSON serialize failed: {e}\n"));
                            }
                        }
                    } else {
                        format!(
                            "ATTACHED {repo}@{} (referrers_applied={})",
                            res.manifest_digest, res.referrers_applied
                        )
                    };
                    CliOutcome::ok(format!("{out}\n"))
                }
                Err(e) => CliOutcome::err(format!("oras attach failed: {e}\n")),
            }
        }
        "discover" => {
            let parsed = match parse_strict_flags(
                sargs,
                &[
                    "--registry",
                    "--repo",
                    "--subject-digest",
                    "--artifact-type",
                    "--tls-ca",
                    "--tls-cert",
                    "--tls-key",
                    "--tls-profile",
                    "--server-name",
                ],
                &["--json"],
                0,
                0,
                false,
            ) {
                Ok(p) => p,
                Err(err) => {
                    return CliOutcome::usage_err(format!("ckx-dagger oras discover: {err}\n"));
                }
            };
            let as_json = parsed.has("--json");
            let (Some(repo), Some(dig)) = (parsed.val("--repo"), parsed.val("--subject-digest"))
            else {
                return CliOutcome::usage_err(
                    "ckx-dagger oras discover requires --repo and --subject-digest\n".to_string(),
                );
            };
            let client = match build_oras_client(&parsed) {
                Ok(c) => c,
                Err(e) => return CliOutcome::err(format!("oras discover failed: {e}\n")),
            };
            let filter = parsed.val("--artifact-type");
            match client.discover_referrers(&repo, &dig, filter.as_deref()) {
                Ok(idx) => {
                    let out = if as_json {
                        match serde_json::to_string_pretty(&idx) {
                            Ok(s) => s,
                            Err(e) => {
                                return CliOutcome::err(format!("JSON serialize failed: {e}\n"));
                            }
                        }
                    } else {
                        format!("REFERRERS count={}", idx.manifests.len())
                    };
                    CliOutcome::ok(format!("{out}\n"))
                }
                Err(e) => CliOutcome::err(format!("oras discover failed: {e}\n")),
            }
        }
        "pull" => {
            let parsed = match parse_strict_flags(
                sargs,
                &[
                    "--registry",
                    "--repo",
                    "--ref",
                    "--out-layout",
                    "--tls-ca",
                    "--tls-cert",
                    "--tls-key",
                    "--tls-profile",
                    "--server-name",
                ],
                &["--include-referrers", "--json"],
                0,
                0,
                false,
            ) {
                Ok(p) => p,
                Err(err) => return CliOutcome::usage_err(format!("ckx-dagger oras pull: {err}\n")),
            };
            let as_json = parsed.has("--json");
            let (Some(repo), Some(reference), Some(out_dir)) = (
                parsed.val("--repo"),
                parsed.val("--ref"),
                parsed.val("--out-layout"),
            ) else {
                return CliOutcome::usage_err(
                    "ckx-dagger oras pull requires --repo, --ref, and --out-layout\n".to_string(),
                );
            };
            let client = match build_oras_client(&parsed) {
                Ok(c) => c,
                Err(e) => return CliOutcome::err(format!("oras pull failed: {e}\n")),
            };
            let layout = match libdagger_adapters::OciLayoutStore::init(Path::new(&out_dir)) {
                Ok(l) => l,
                Err(e) => return CliOutcome::err(format!("oras pull init layout failed: {e}\n")),
            };
            match layout.pull_from_registry(
                &client,
                &repo,
                &reference,
                parsed.has("--include-referrers"),
            ) {
                Ok(pulled) => {
                    let out = if as_json {
                        json!({ "layout": out_dir, "manifests": pulled }).to_string()
                    } else {
                        format!("PULLED {} manifest(s) into {out_dir}", pulled.len())
                    };
                    CliOutcome::ok(format!("{out}\n"))
                }
                Err(e) => CliOutcome::err(format!("oras pull failed: {e}\n")),
            }
        }
        "layout-pack" => {
            let parsed = match parse_strict_flags(
                sargs,
                &[
                    "--layout",
                    "--artifact-type",
                    "--file",
                    "--subject-digest",
                    "--subject-size",
                    "--subject-media-type",
                    "--annotation",
                ],
                &["--json"],
                0,
                0,
                false,
            ) {
                Ok(p) => p,
                Err(err) => {
                    return CliOutcome::usage_err(format!("ckx-dagger oras layout-pack: {err}\n"));
                }
            };
            let as_json = parsed.has("--json");
            let (Some(layout_dir), Some(artifact_type)) =
                (parsed.val("--layout"), parsed.val("--artifact-type"))
            else {
                return CliOutcome::usage_err(
                    "ckx-dagger oras layout-pack requires --layout and --artifact-type\n"
                        .to_string(),
                );
            };
            let p = Path::new(&layout_dir);
            let layout = if p.join("oci-layout").is_file() {
                libdagger_adapters::OciLayoutStore::open(p)
            } else {
                libdagger_adapters::OciLayoutStore::init(p)
            };
            let layout = match layout {
                Ok(l) => l,
                Err(e) => return CliOutcome::err(format!("oras layout-pack failed: {e}\n")),
            };
            let subject = match parse_optional_subject(&parsed) {
                Ok(s) => s,
                Err(e) => return CliOutcome::usage_err(format!("oras layout-pack: {e}\n")),
            };
            let layers = match parse_oras_layer_specs(&parsed.vals("--file")) {
                Ok(l) => l,
                Err(e) => return CliOutcome::err(format!("oras layout-pack failed: {e}\n")),
            };
            let anns = match parse_oras_annotations(&parsed.vals("--annotation")) {
                Ok(a) => a,
                Err(e) => return CliOutcome::usage_err(format!("oras layout-pack: {e}\n")),
            };
            match layout.pack_artifact(&artifact_type, subject, &layers, anns) {
                Ok(res) => {
                    let out = if as_json {
                        match serde_json::to_string_pretty(&res) {
                            Ok(s) => s,
                            Err(e) => {
                                return CliOutcome::err(format!("JSON serialize failed: {e}\n"));
                            }
                        }
                    } else {
                        format!("PACKED {} ({})", res.manifest_digest, res.manifest_sha384)
                    };
                    CliOutcome::ok(format!("{out}\n"))
                }
                Err(e) => CliOutcome::err(format!("oras layout-pack failed: {e}\n")),
            }
        }
        "layout-verify" => {
            let parsed = match parse_strict_flags(sargs, &["--layout"], &["--json"], 0, 0, false) {
                Ok(p) => p,
                Err(err) => {
                    return CliOutcome::usage_err(format!(
                        "ckx-dagger oras layout-verify: {err}\n"
                    ));
                }
            };
            let as_json = parsed.has("--json");
            let Some(layout_dir) = parsed.val("--layout") else {
                return CliOutcome::usage_err(
                    "ckx-dagger oras layout-verify requires --layout\n".to_string(),
                );
            };
            let layout = match libdagger_adapters::OciLayoutStore::open(Path::new(&layout_dir)) {
                Ok(l) => l,
                Err(e) => return CliOutcome::err(format!("oras layout-verify failed: {e}\n")),
            };
            match layout.verify_all() {
                Ok(audit) => {
                    let out = if as_json {
                        match serde_json::to_string_pretty(&audit) {
                            Ok(s) => s,
                            Err(e) => {
                                return CliOutcome::err(format!("JSON serialize failed: {e}\n"));
                            }
                        }
                    } else {
                        format!(
                            "LAYOUT VERIFIED: manifests={} blobs={} bytes={}",
                            audit.manifests_verified, audit.blobs_verified, audit.total_bytes
                        )
                    };
                    CliOutcome::ok(format!("{out}\n"))
                }
                Err(e) => CliOutcome::err(format!("oras layout-verify failed: {e}\n")),
            }
        }
        "layout-push" => {
            let parsed = match parse_strict_flags(
                sargs,
                &[
                    "--layout",
                    "--registry",
                    "--repo",
                    "--tls-ca",
                    "--tls-cert",
                    "--tls-key",
                    "--tls-profile",
                    "--server-name",
                ],
                &["--json"],
                0,
                0,
                false,
            ) {
                Ok(p) => p,
                Err(err) => {
                    return CliOutcome::usage_err(format!("ckx-dagger oras layout-push: {err}\n"));
                }
            };
            let as_json = parsed.has("--json");
            let (Some(layout_dir), Some(repo)) = (parsed.val("--layout"), parsed.val("--repo"))
            else {
                return CliOutcome::usage_err(
                    "ckx-dagger oras layout-push requires --layout and --repo\n".to_string(),
                );
            };
            let layout = match libdagger_adapters::OciLayoutStore::open(Path::new(&layout_dir)) {
                Ok(l) => l,
                Err(e) => return CliOutcome::err(format!("oras layout-push failed: {e}\n")),
            };
            let client = match build_oras_client(&parsed) {
                Ok(c) => c,
                Err(e) => return CliOutcome::err(format!("oras layout-push failed: {e}\n")),
            };
            match layout.push_to_registry(&client, &repo) {
                Ok(pushed) => {
                    let out = if as_json {
                        json!({ "repo": repo, "manifests": pushed }).to_string()
                    } else {
                        format!("PUSHED {} manifest(s) to {repo}", pushed.len())
                    };
                    CliOutcome::ok(format!("{out}\n"))
                }
                Err(e) => CliOutcome::err(format!("oras layout-push failed: {e}\n")),
            }
        }
        other => CliOutcome::usage_err(format!("unknown oras subcommand '{other}'\n")),
    }
}

#[cfg(test)]
mod oras_cli_tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn oras_layout_pack_verify_and_tamper_detection() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("ckx-dagger-oras-cli-{}-{ts}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sbom_path = dir.join("sbom.cdx.json");
        fs::write(
            &sbom_path,
            br#"{"bomFormat":"CycloneDX","specVersion":"1.7"}"#,
        )
        .unwrap();
        let layout_dir = dir.join("layout");

        let pack = run_cli(&s(&[
            "oras",
            "layout-pack",
            "--layout",
            layout_dir.to_str().unwrap(),
            "--artifact-type",
            "application/vnd.cyclonedx+json",
            "--file",
            &format!("{}:application/vnd.cyclonedx+json", sbom_path.display()),
            "--json",
        ]));
        assert_eq!(pack.exit_code, 0, "stderr={}", pack.stderr);
        let parsed: Value = serde_json::from_str(&pack.stdout).unwrap();
        let layer_dig = parsed["layer_digests"][0].as_str().unwrap().to_string();

        let ver = run_cli(&s(&[
            "oras",
            "layout-verify",
            "--layout",
            layout_dir.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(ver.exit_code, 0, "stderr={}", ver.stderr);

        // Tamper blob and assert exit code 1
        let hex_part = layer_dig.strip_prefix("sha256:").unwrap();
        fs::write(layout_dir.join("blobs/sha256").join(hex_part), b"tampered").unwrap();
        let bad = run_cli(&s(&[
            "oras",
            "layout-verify",
            "--layout",
            layout_dir.to_str().unwrap(),
        ]));
        assert_eq!(bad.exit_code, 1);

        // Unknown flag rejected with exit code 2
        let unk = run_cli(&s(&["oras", "layout-verify", "--layout", "x", "--bogus"]));
        assert_eq!(unk.exit_code, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_strict_flags_annotations_layer_specs_and_http_guards() {
        // Strict flag parser stops at -- and rejects unknown flags across subcommands
        assert_eq!(run_cli(&s(&["doctor", "--bogus"])).exit_code, 2);
        assert_eq!(run_cli(&s(&["--self-check", "--bogus"])).exit_code, 2);
        assert_eq!(run_cli(&s(&["--help", "--bogus"])).exit_code, 2);
        assert_eq!(
            run_cli(&s(&[
                "query",
                "--tls-cert",
                "a.pem",
                "--endpoint",
                "https://[::1]:8443"
            ]))
            .exit_code,
            2
        );

        // Duplicate/empty annotation keys rejected
        assert!(parse_oras_annotations(&s(&["a=1", "a=2"])).is_err());
        assert!(parse_oras_annotations(&s(&["=val"])).is_err());
        assert!(parse_oras_annotations(&s(&["k=v"])).is_ok());

        // Empty media type rejected
        assert!(parse_oras_layer_specs(&s(&["file.bin:"])).is_err());

        // http_request rejects CRLF/whitespace/traversal before connecting
        assert!(http_request("127.0.0.1:1", "GET\r\nX: y", "/ok", &[], &[], HTTP_TIMEOUT).is_err());
        assert!(http_request("127.0.0.1:1", "GET", "/../evil", &[], &[], HTTP_TIMEOUT).is_err());
        assert!(http_request("127.0.0.1:1", "GET", "/%2e%2e/x", &[], &[], HTTP_TIMEOUT).is_err());
        assert!(http_request("127.0.0.1:1\r\n", "GET", "/ok", &[], &[], HTTP_TIMEOUT).is_err());

        // Safe relative manifest path checks
        assert!(is_safe_relative_manifest_path("specs/abi/dagger.h"));
        assert!(!is_safe_relative_manifest_path("/etc/passwd"));
        assert!(!is_safe_relative_manifest_path("../secret"));
        assert!(!is_safe_relative_manifest_path("specs\\abi"));
        assert!(!is_safe_relative_manifest_path("specs\0abi"));

        // Non-zero generated traceparent
        let tp = generate_traceparent("cli");
        assert!(tp.starts_with("00-") && tp.ends_with("-01"));
        assert!(!tp.contains("00000000000000000000000000000000"));
    }

    #[test]
    fn oras_cli_test_temp_dir_is_unique_and_chunked_http_request_works() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let th = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            );
        });
        let (st, body) = http_request(
            &addr.to_string(),
            "GET",
            "/healthz",
            &[],
            &[],
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, "{}");
        let _ = th.join();
    }
}
