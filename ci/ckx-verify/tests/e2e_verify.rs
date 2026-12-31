#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

use ckx_verify::{
    copy_dir_recursive, default_repo_root, dmz_stage, json_check, module_catalog, schema,
};
use serde_json::{Value, json};

fn sample_catalog_fixtures() -> (Value, Value, Value) {
    let root = default_repo_root();
    let bundle: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let trusted_root: Value = serde_json::from_str(
        &fs::read_to_string(root.join("specs/conformance/airgap-fixtures/trusted-root.json"))
            .unwrap(),
    )
    .unwrap();
    let manifest = json!({
        "module_ref": bundle["artifact_digest_ref"],
        "module_name": "rust-ci",
        "version": "1.0.0",
        "required_pool": "isolated-pr-ro",
        "required_secret_schemes": ["vault://"],
        "requires_network": false,
        "required_mounts": ["/workspace/sub"],
        "sbom_formats": ["cyclonedx-1.7", "spdx-2.3"],
    });
    (manifest, bundle, trusted_root)
}

#[test]
fn schema_diff_and_four_way_lockstep_tests() {
    let root = default_repo_root();
    schema::test_schema_diff(&root).unwrap();
}

#[test]
fn module_catalog_package_verify_and_tamper_rejection() {
    let (manifest, bundle, trusted_root) = sample_catalog_fixtures();
    let desc = module_catalog::package_descriptor(&manifest, &bundle, &trusted_root).unwrap();
    module_catalog::verify_descriptor(&desc, &trusted_root).unwrap();

    let mut bad_tag = manifest.clone();
    bad_tag["module_ref"] = Value::String("registry.internal.corp/modules/rust-ci:latest".into());
    assert!(module_catalog::package_descriptor(&bad_tag, &bundle, &trusted_root).is_err());

    let mut bad_sbom = manifest;
    bad_sbom["sbom_formats"] = json!(["spdx-2.3"]);
    assert!(module_catalog::package_descriptor(&bad_sbom, &bundle, &trusted_root).is_err());

    let mut tampered = desc;
    tampered["manifest"]["version"] = Value::String("9.9.9".into());
    assert!(module_catalog::verify_descriptor(&tampered, &trusted_root).is_err());
}

#[test]
fn module_catalog_oci_1_1_loopback_push() {
    let (manifest, bundle, trusted_root) = sample_catalog_fixtures();
    let desc = module_catalog::package_descriptor(&manifest, &bundle, &trusted_root).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut saw_manifest = false;
        while !saw_manifest {
            let (mut sock, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let head_end = loop {
                let n = sock.read(&mut buf).unwrap();
                if n == 0 {
                    break raw.len();
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            let first = head.lines().next().unwrap_or("").to_string();
            let cl = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split_once(':'))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while raw.len().saturating_sub(head_end) < cl {
                let n = sock.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            if first.starts_with("HEAD ") {
                let _ = sock.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else if first.starts_with("POST ") {
                let _ = sock.write_all(
                    b"HTTP/1.1 202 Accepted\r\nLocation: /v2/ckodex/rust-ci/blobs/uploads/u1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else {
                if first.contains("/manifests/1.0.0") {
                    saw_manifest = true;
                }
                let _ = sock.write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            let _ = sock.flush();
        }
        saw_manifest
    });

    let (mdig, _) =
        module_catalog::push_to_oci(&format!("http://{addr}"), "ckodex/rust-ci", "1.0.0", &desc)
            .unwrap();
    assert!(mdig.starts_with("sha256:"));
    assert!(handle.join().unwrap());
}

#[test]
fn dmz_stage_strict_reject_and_atomic_promotion_to_enclave_ready() {
    let repo_root = default_repo_root();
    dmz_stage::check_lockstep(&repo_root, true).unwrap();

    let tmp: PathBuf = ckx_verify::unique_temp_dir("ckx-dmz-rs-test");
    let _ = fs::remove_dir_all(&tmp);
    let root = tmp.join("repo");
    fs::create_dir_all(&root).unwrap();

    for sub in ["ci", "deploy", "third_party"] {
        if sub == "ci" {
            // Copy ci/ without build target dirs
            fs::create_dir_all(root.join("ci")).unwrap();
            for item in ["dagger.toml", "dagger.lock", "Dockerfile.verify-toolchain"] {
                fs::copy(repo_root.join("ci").join(item), root.join("ci").join(item)).unwrap();
            }
            copy_dir_recursive(&repo_root.join("ci/modules"), &root.join("ci/modules")).unwrap();
        } else {
            copy_dir_recursive(&repo_root.join(sub), &root.join(sub)).unwrap();
        }
    }
    for rel in [
        "runtime/rust/Cargo.lock",
        "client-core/rust/Cargo.lock",
        "client-core/codegen/dagger-cabi-gen/Cargo.lock",
        "sdks/rust/dagger-client/Cargo.lock",
        "services/ckodex-gate/Cargo.lock",
        "services/dagger-lb-rs/Cargo.lock",
        "services/ckx-cas-proxy/Cargo.lock",
        "services/ckx-agent-sandbox/Cargo.lock",
        "services/ckx-dagger/Cargo.lock",
        "ci/ssdlc-pipeline/Cargo.lock",
        "ci/ckx-verify/Cargo.lock",
        "sdks/wasm-browser/kernel/Cargo.lock",
        "sdks/go-purego/go.sum",
        "client-core/zig/libdagger-zig/build.zig.zon",
        "sdks/zig/build.zig.zon",
        "services/dagger-lb-zig/build.zig.zon",
        ".github/workflows/ssdlc-slsa-release-gate.yml",
        ".github/workflows/upstream-parity-watch.yml",
    ] {
        let dst = root.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::copy(repo_root.join(rel), dst).unwrap();
    }

    // Regenerate vendor manifest inside isolated copy
    dmz_stage::generate_manifests(&root).unwrap();
    dmz_stage::check_lockstep(&root, false).unwrap();

    // Inject synthetic placeholder digest & pending AWS-LC FIPS tarball state; prove strict fails closed
    let zero_digest = format!("sha256:{}", "0".repeat(64));
    let lock_p = root.join("deploy/image-digests.lock.json");
    let mut lock: Value = serde_json::from_str(&fs::read_to_string(&lock_p).unwrap()).unwrap();
    let old_rh_digest = lock["images"]["rust-hardened"]["digest"]
        .as_str()
        .unwrap()
        .to_string();
    lock["images"]["rust-hardened"]["digest"] = Value::String(zero_digest.clone());
    fs::write(&lock_p, serde_json::to_vec_pretty(&lock).unwrap()).unwrap();
    for ref_rel in lock["images"]["rust-hardened"]["references"]
        .as_array()
        .unwrap()
    {
        let rp = root.join(ref_rel.as_str().unwrap());
        let txt = fs::read_to_string(&rp).unwrap();
        fs::write(&rp, txt.replace(&old_rh_digest, &zero_digest)).unwrap();
    }
    let aws_p = root.join("third_party/aws-lc-fips/MANIFEST.json");
    let mut aws_m: Value = serde_json::from_str(&fs::read_to_string(&aws_p).unwrap()).unwrap();
    aws_m["staging_state"] = Value::String("AWAITING_DMZ_TARBALL".into());
    fs::write(&aws_p, serde_json::to_vec_pretty(&aws_m).unwrap()).unwrap();
    assert!(dmz_stage::check_lockstep(&root, true).is_err());

    // Synthetic repeated-char digest must be rejected by promote_digests
    let bad = tmp.join("bad.json");
    fs::write(
        &bad,
        serde_json::to_vec(&json!({"rust-hardened": format!("sha256:{}", "a".repeat(64))}))
            .unwrap(),
    )
    .unwrap();
    assert!(dmz_stage::promote_digests(&root, &bad).is_err());

    // Promote distinct real-shaped digests for all pinned images + tarball -> ENCLAVE_READY
    let mut good_map = serde_json::Map::new();
    for (idx, name) in lock["images"].as_object().unwrap().keys().enumerate() {
        let i = idx + 1;
        good_map.insert(
            name.clone(),
            Value::String(format!(
                "sha256:{i:02x}{}{i:014x}",
                "1234567890abcdef".repeat(3)
            )),
        );
    }
    let good = tmp.join("good.json");
    fs::write(&good, serde_json::to_vec(&Value::Object(good_map)).unwrap()).unwrap();
    dmz_stage::promote_digests(&root, &good).unwrap();

    let bad_tar = tmp.join("fake-aws-lc-fips.tar.gz");
    fs::write(&bad_tar, b"not-a-gzip-tarball").unwrap();
    assert!(dmz_stage::promote_aws_lc_fips(&root, &bad_tar).is_err());

    let src_payload = tmp.join("aws-lc-fips-src.txt");
    fs::write(&src_payload, b"dmz-verified-aws-lc-fips-tarball").unwrap();
    let tarball = tmp.join("aws-lc-fips-3.0.tar.gz");
    let gz_out = std::process::Command::new("tar")
        .args(["-czf"])
        .arg(&tarball)
        .args(["-C"])
        .arg(&tmp)
        .arg("aws-lc-fips-src.txt")
        .output()
        .unwrap();
    assert!(gz_out.status.success());
    dmz_stage::promote_aws_lc_fips(&root, &tarball).unwrap();

    dmz_stage::check_lockstep(&root, true).unwrap();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn json_check_validates_all_repo_json_files() {
    let root = default_repo_root();
    assert!(json_check::run(&root).unwrap() >= 10);
}
