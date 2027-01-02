#!/usr/bin/env node
import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { DaggerWasmKernel } from "../../sdks/wasm-browser/web/dagger-wasm.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../..");

function parseArgs(argv) {
  let wasmPath = resolve(
    REPO_ROOT,
    "sdks/wasm-browser/kernel/target-wasm/wasm32-unknown-unknown/release/dagger_browser_kernel.wasm"
  );
  let warmup = 100;
  let samples = 1000;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--wasm" && i + 1 < argv.length) {
      wasmPath = resolve(argv[++i]);
    } else if (argv[i] === "--warmup" && i + 1 < argv.length) {
      warmup = Number.parseInt(argv[++i], 10);
    } else if (argv[i] === "--samples" && i + 1 < argv.length) {
      samples = Number.parseInt(argv[++i], 10);
    }
  }
  return { wasmPath, warmup, samples };
}

function measure(operation, warmup, count, fn) {
  const timesNs = new Array(count);
  for (let i = 0; i < warmup + count; i += 1) {
    const t0 = process.hrtime.bigint();
    fn();
    const dt = Number(process.hrtime.bigint() - t0);
    if (i >= warmup) {
      timesNs[i - warmup] = dt;
    }
  }
  timesNs.sort((a, b) => a - b);
  const sum = timesNs.reduce((acc, v) => acc + v, 0);
  const meanUs = sum / count / 1000.0;
  return {
    backend: "wasm32-unknown-unknown",
    sdk: "wasm-browser",
    operation,
    samples: count,
    p50_us: Number((timesNs[Math.floor(count / 2)] / 1000.0).toFixed(3)),
    p95_us: Number((timesNs[Math.floor((count * 95) / 100)] / 1000.0).toFixed(3)),
    p99_us: Number((timesNs[Math.floor((count * 99) / 100)] / 1000.0).toFixed(3)),
    min_us: Number((timesNs[0] / 1000.0).toFixed(3)),
    max_us: Number((timesNs[count - 1] / 1000.0).toFixed(3)),
    mean_us: Number(meanUs.toFixed(3)),
    ops_per_sec: Number((meanUs > 0 ? 1_000_000.0 / meanUs : 0).toFixed(1)),
  };
}

function sha384(buf) {
  return createHash("sha384").update(buf).digest();
}

function makeDeterministicMerkleFixture() {
  const leavesText = [
    "stage=lint|summary=ok",
    "stage=test|summary=ok",
    "stage=sbom|summary=cyclonedx-1.7",
    "stage=sign|summary=mldsa87",
  ];
  const leaves = leavesText.map((t) => sha384(Buffer.concat([Buffer.from([0x00]), Buffer.from(t, "utf8")])));
  const n01 = sha384(Buffer.concat([Buffer.from([0x01]), leaves[0], leaves[1]]));
  const n23 = sha384(Buffer.concat([Buffer.from([0x01]), leaves[2], leaves[3]]));
  const root = sha384(Buffer.concat([Buffer.from([0x01]), n01, n23]));
  return {
    leafText: leavesText[1],
    proof: {
      leaf_index: 1,
      tree_size: 4,
      leaf_hash_hex: leaves[1].toString("hex"),
      audit_path_hex: [leaves[0].toString("hex"), n23.toString("hex")],
      root_hex: root.toString("hex"),
    },
  };
}

async function main() {
  const { wasmPath, warmup, samples } = parseArgs(process.argv.slice(2));
  if (!existsSync(wasmPath)) {
    process.stdout.write(
      JSON.stringify({ status: "skipped", reason: `wasm binary not found: ${wasmPath}`, results: [] }, null, 2) + "\n"
    );
    return;
  }

  const wasmBytes = readFileSync(wasmPath);
  const wasmSize = statSync(wasmPath).size;
  const kernel = await DaggerWasmKernel.loadFromBytes(wasmBytes);
  const results = [];

  const cryptoInput = {
    zone: "Z3-sdks-services",
    tls_version: "TLSv1.3",
    tls_ciphers: ["TLS_AES_256_GCM_SHA384"],
    kex_groups: ["MLKEM1024"],
    signature_entries: [{ algorithm: "ML-DSA-87", usage: "receipt" }],
    hash_algorithms: ["SHA-384"],
    dependencies: ["ml-dsa", "regorus"],
    fips_post_verified: true,
    fips_version: 30000,
  };
  results.push(
    measure("eval_rego_fips", warmup, samples, () => {
      const res = kernel.evalRego("crypto", cryptoInput);
      if (!res || res.admitted !== true) {
        throw new Error(`eval_rego_fips failed: ${JSON.stringify(res)}`);
      }
    })
  );

  // verify_merkle: use release-manifest.json if present, else deterministic 4-leaf RFC 9162 proof
  let merkleCase = null;
  const relManifestPath = resolve(REPO_ROOT, "artifacts/release/release-manifest.json");
  if (existsSync(relManifestPath)) {
    const manifest = JSON.parse(readFileSync(relManifestPath, "utf8"));
    const receipt = manifest.stage_receipts?.[0];
    if (receipt) {
      merkleCase = {
        leafText: `stage=${receipt.stage_id}|summary=${receipt.summary}`,
        proof: receipt,
      };
    }
  }
  if (!merkleCase) {
    merkleCase = makeDeterministicMerkleFixture();
  }
  results.push(
    measure("verify_merkle", warmup, samples, () => {
      const mr = kernel.verifyMerkleProof(merkleCase);
      if (!mr || mr.verified !== true) {
        throw new Error(`verify_merkle failed: ${JSON.stringify(mr)}`);
      }
    })
  );

  // verify_mldsa87: use airgap fixture signed bundle + trusted root
  const bundlePath = resolve(REPO_ROOT, "specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json");
  const rootPath = resolve(REPO_ROOT, "specs/conformance/airgap-fixtures/trusted-root.json");
  if (existsSync(bundlePath) && existsSync(rootPath)) {
    const bundle = JSON.parse(readFileSync(bundlePath, "utf8"));
    const trustedRoot = JSON.parse(readFileSync(rootPath, "utf8"));
    const mldsaSamples = Math.min(samples, 200);
    const mldsaWarmup = Math.min(warmup, 20);
    results.push(
      measure("verify_mldsa87", mldsaWarmup, mldsaSamples, () => {
        const vr = kernel.verifyMlDsa87Bundle({
          expectedDigestRef: bundle.artifact_digest_ref,
          bundle,
          trustedRoot,
        });
        if (!vr || vr.verified !== true) {
          throw new Error(`verify_mldsa87 failed: ${JSON.stringify(vr)}`);
        }
      })
    );
  } else {
    results.push({
      backend: "wasm32-unknown-unknown",
      sdk: "wasm-browser",
      operation: "verify_mldsa87",
      status: "skipped",
      reason: "airgap ML-DSA-87 fixture not present",
    });
  }

  process.stdout.write(
    JSON.stringify({ status: "ok", wasm_path: relative(REPO_ROOT, wasmPath).replaceAll("\\", "/"), wasm_size_bytes: wasmSize, results }, null, 2) + "\n"
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
