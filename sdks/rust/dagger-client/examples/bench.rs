#![forbid(unsafe_code)]
//! Reproducible micro-benchmark for the thin Rust SDK (`dagger-client`).

use std::env;
use std::process::ExitCode;
use std::time::Instant;

use dagger_client::{CancelToken, CryptoProfile, DaggerClient, DaggerRuntime, QueryBuilder};

fn parse_flag(args: &[String], key: &str, default: usize) -> usize {
    args.windows(2)
        .find(|w| w[0] == key)
        .and_then(|w| w[1].parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

fn measure<F>(op: &str, warmup: usize, samples: usize, mut f: F) -> Result<String, String>
where
    F: FnMut() -> Result<(), String>,
{
    for _ in 0..warmup {
        f()?;
    }
    let mut times_us = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        f()?;
        times_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    times_us.sort_by(|a, b| a.total_cmp(b));
    let n = times_us.len();
    let idx = |pct: usize| -> usize { ((n.saturating_sub(1)) * pct) / 100 };
    let sum: f64 = times_us.iter().sum();
    let mean = if n > 0 { sum / (n as f64) } else { 0.0 };
    let ops_per_sec = if mean > 0.0 { 1_000_000.0 / mean } else { 0.0 };
    let p50 = times_us.get(idx(50)).copied().unwrap_or(0.0);
    let p95 = times_us.get(idx(95)).copied().unwrap_or(0.0);
    let p99 = times_us.get(idx(99)).copied().unwrap_or(0.0);
    let min = times_us.first().copied().unwrap_or(0.0);
    let max = times_us.last().copied().unwrap_or(0.0);
    Ok(format!(
        r#"{{"backend":"rust-ffi","sdk":"rust","operation":"{op}","samples":{n},"p50_us":{p50:.3},"p95_us":{p95:.3},"p99_us":{p99:.3},"min_us":{min:.3},"max_us":{max:.3},"mean_us":{mean:.3},"ops_per_sec":{ops_per_sec:.1}}}"#
    ))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let warmup = parse_flag(&args, "--warmup", 100);
    let samples = parse_flag(&args, "--samples", 1000);
    let require_fips = cfg!(feature = "fips") || args.iter().any(|a| a == "--require-fips");

    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, require_fips)
        .map_err(|e| format!("init: {e}"))?;

    let mut rows = Vec::with_capacity(5);
    rows.push(measure("abi_version", warmup, samples, || {
        let v = DaggerRuntime::abi_version();
        if v == 0 {
            return Err("abi_version returned 0".to_string());
        }
        Ok(())
    })?);
    rows.push(measure("fips_status", warmup, samples, || {
        let info = DaggerRuntime::fips_status().map_err(|e| format!("fips_status: {e}"))?;
        if info.module_name.is_empty() {
            return Err("empty fips module_name".to_string());
        }
        Ok(())
    })?);
    rows.push(measure("query_builder_roundtrip", warmup, samples, || {
        let qb = QueryBuilder::new()
            .map_err(|e| format!("qb new: {e}"))?
            .select("container")
            .map_err(|e| format!("qb select: {e}"))?
            .arg_str("platform", "linux/arm64")
            .map_err(|e| format!("qb arg_str: {e}"))?;
        let built = qb.build().map_err(|e| format!("qb build: {e}"))?;
        if built.is_empty() {
            return Err("empty query".to_string());
        }
        Ok(())
    })?);
    rows.push(measure("cancel_token_lifecycle", warmup, samples, || {
        let tok = CancelToken::new().map_err(|e| format!("cancel new: {e}"))?;
        tok.cancel();
        if !tok.is_cancelled() {
            return Err("token not cancelled".to_string());
        }
        Ok(())
    })?);

    let client =
        DaggerClient::open("tls://bench.internal:1234").map_err(|e| format!("client open: {e}"))?;
    let secret_payload = b"benchmark-secret-payload-32bytes";
    rows.push(measure("secret_set_release", warmup, samples, || {
        let handle = client
            .set_secret("vault://secret/bench", Some("bench-sec-1"), secret_payload)
            .map_err(|e| format!("set_secret: {e}"))?;
        drop(handle);
        Ok(())
    })?);

    println!("[{}]", rows.join(","));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("rust sdk bench failed: {err}");
            ExitCode::FAILURE
        }
    }
}
