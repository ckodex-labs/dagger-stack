#![forbid(unsafe_code)]
//! Binary entrypoint for `ckx-verify` (Zone Z4 Zero-Python governance & verification CLI).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ckx_verify::{
    cnsa2_audit, default_repo_root, dmz_stage, evidence_bundle, fips_audit, formal, json_check,
    manifests, module_catalog, module_package, oscal, publish_audit, sanity_gates, sbom_audit,
    schema, sdk_assurance, slsa, zero_debt,
};
use serde_json::Value;

fn flag_val(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}

fn has_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

fn resolve_path(root: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { root.join(p) }
}

fn read_json(path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse '{}': {e}", path.display()))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err("usage: ckx-verify <zero-debt|audit-cnsa2|fips-audit|slsa-verify|sbom-audit|oscal-check|publish-audit|evidence-bundle|schema-diff|schema-diff-test|sdk-coverage|sdk-audit|sdk-package|module-package|parity-sync|formal|negative-tamper|validate-manifests|dmz-stage|catalog|json-check> [args]".to_string());
    };
    let rest = &args[1..];
    let root = flag_val(rest, "--repo-root")
        .map(PathBuf::from)
        .unwrap_or_else(default_repo_root);

    match cmd {
        "zero-debt" => {
            zero_debt::audit(&root)?;
            Ok(())
        }
        "sanity-gates" => sanity_gates::run(&root),
        "audit-cnsa2" => cnsa2_audit::run(&root),
        "fips-audit" => fips_audit::run(&root),
        "slsa-verify" => slsa::run(&root),
        "sbom-audit" => sbom_audit::run(&root),
        "oscal-check" => oscal::run(&root),
        "publish-audit" => {
            let out = flag_val(rest, "--out").map(PathBuf::from);
            publish_audit::run(&root, out.as_deref())
        }
        "module-package" => {
            if let Some(out_d) = flag_val(rest, "--out") {
                module_package::build_module_package(
                    &root,
                    &PathBuf::from(out_d),
                    has_flag(rest, "--source-only"),
                )
            } else if let Some(ver_d) = flag_val(rest, "--verify") {
                module_package::verify_module_package(&PathBuf::from(ver_d))
            } else {
                Err(
                    "module-package requires --out <dir> [--source-only] or --verify <dir>"
                        .to_string(),
                )
            }
        }
        "evidence-bundle" => {
            if let Some(out_d) = flag_val(rest, "--out") {
                evidence_bundle::build_bundle(&root, &PathBuf::from(out_d))
            } else if let Some(ver_d) = flag_val(rest, "--verify") {
                evidence_bundle::verify_bundle(&PathBuf::from(ver_d))
            } else {
                Err("evidence-bundle requires --out <dir> or --verify <dir>".to_string())
            }
        }
        "json-check" => {
            json_check::run(&root)?;
            Ok(())
        }
        "schema-diff-test" => schema::test_schema_diff(&root),
        "sdk-coverage" => schema::verify_sdk_schema_coverage(&root),
        "sdk-audit" => {
            sdk_assurance::audit(&root)?;
            Ok(())
        }
        "sdk-package" => {
            if let Some(out_d) = flag_val(rest, "--out") {
                sdk_assurance::package_sdks(&root, &PathBuf::from(out_d))
            } else if let Some(ver_d) = flag_val(rest, "--verify") {
                sdk_assurance::verify_package(&PathBuf::from(ver_d))
            } else {
                Err("sdk-package requires --out <dir> or --verify <dir>".to_string())
            }
        }
        "schema-diff" => {
            if has_flag(rest, "--check-lockstep") {
                let prov = read_json(&root.join("specs/upstream/UPSTREAM_PROVENANCE.json"))?;
                let schemes: Vec<String> = prov["secret_schemes"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let res = schema::check_secret_scheme_lockstep(&root, &schemes)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
                if res["coherence"] != "COHERENT" {
                    return Err("secret scheme lockstep DECOHERENT".to_string());
                }
                return Ok(());
            }
            let (Some(old_p), Some(new_p)) = (flag_val(rest, "--old"), flag_val(rest, "--new"))
            else {
                return Err(
                    "schema-diff requires --check-lockstep or --old FILE --new FILE".to_string(),
                );
            };
            let diff = schema::diff_introspection_schemas(
                &read_json(&resolve_path(&root, &old_p))?,
                &read_json(&resolve_path(&root, &new_p))?,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&diff).map_err(|e| e.to_string())?
            );
            if diff["coherence"] == "DECOHERENT" {
                return Err("schema diff DECOHERENT".to_string());
            }
            Ok(())
        }
        "parity-sync" => {
            let apply = has_flag(rest, "--apply");
            let tag = flag_val(rest, "--tag");
            let strict = has_flag(rest, "--strict-up-to-date");
            let allow_breaking = has_flag(rest, "--allow-breaking");
            schema::parity_sync(&root, apply, tag.as_deref(), strict, allow_breaking)
        }
        "formal" => {
            let manifest = flag_val(rest, "--manifest")
                .map(|m| resolve_path(&root, &m))
                .unwrap_or_else(|| root.join("specs/formal/manifest.sha384.json"));
            let receipt = flag_val(rest, "--receipt")
                .map(|r| resolve_path(&root, &r))
                .unwrap_or_else(|| root.join("specs/formal/receipt.json"));
            if has_flag(rest, "--freeze-manifest") {
                formal::freeze_manifest(&root, &manifest)
            } else {
                formal::run_all(&root, &manifest, &receipt)
            }
        }
        "negative-tamper" => formal::run_negative_tamper(&root),
        "validate-manifests" => manifests::validate_with_options(
            &root,
            has_flag(rest, "--strict-enclave-release"),
            has_flag(rest, "--require-enclave-promoted-scope"),
        ),
        "dmz-stage" => {
            if has_flag(rest, "--generate-manifests") {
                dmz_stage::generate_manifests(&root)
            } else if let Some(df) = flag_val(rest, "--promote-digests") {
                dmz_stage::promote_digests(&root, &PathBuf::from(df))
            } else if let Some(tb) = flag_val(rest, "--promote-aws-lc-fips") {
                dmz_stage::promote_aws_lc_fips(&root, &PathBuf::from(tb))
            } else if has_flag(rest, "--stage-vendors") {
                let out = flag_val(rest, "--out")
                    .ok_or_else(|| "--stage-vendors requires --out <dir>".to_string())?;
                dmz_stage::stage_vendors(
                    &root,
                    &PathBuf::from(out),
                    has_flag(rest, "--standalone-only"),
                )
            } else if has_flag(rest, "--check") {
                dmz_stage::check_lockstep(&root, has_flag(rest, "--strict-enclave-release"))
            } else {
                Err("dmz-stage requires --generate-manifests, --check, --promote-digests, --promote-aws-lc-fips, or --stage-vendors".to_string())
            }
        }
        "catalog" => {
            let Some(sub) = rest.first().map(String::as_str) else {
                return Err("catalog requires subcommand: package | verify | push".to_string());
            };
            let sargs = &rest[1..];
            match sub {
                "package" => {
                    let (Some(m), Some(b), Some(tr), Some(out)) = (
                        flag_val(sargs, "--manifest"),
                        flag_val(sargs, "--bundle"),
                        flag_val(sargs, "--trusted-root"),
                        flag_val(sargs, "--out"),
                    ) else {
                        return Err(
                            "catalog package requires --manifest --bundle --trusted-root --out"
                                .to_string(),
                        );
                    };
                    let desc = module_catalog::package_descriptor(
                        &read_json(&PathBuf::from(m))?,
                        &read_json(&PathBuf::from(b))?,
                        &read_json(&PathBuf::from(tr))?,
                    )?;
                    let txt =
                        serde_json::to_string_pretty(&desc).map_err(|e| e.to_string())? + "\n";
                    fs::write(&out, txt).map_err(|e| format!("write '{out}': {e}"))?;
                    println!(
                        "PACKAGED: sha256={} sha384={}",
                        desc["digest"]["sha256"].as_str().unwrap_or(""),
                        desc["digest"]["sha384"].as_str().unwrap_or("")
                    );
                    Ok(())
                }
                "verify" => {
                    let (Some(d), Some(tr)) = (
                        flag_val(sargs, "--descriptor"),
                        flag_val(sargs, "--trusted-root"),
                    ) else {
                        return Err(
                            "catalog verify requires --descriptor --trusted-root".to_string()
                        );
                    };
                    module_catalog::verify_descriptor(
                        &read_json(&PathBuf::from(d))?,
                        &read_json(&PathBuf::from(tr))?,
                    )?;
                    println!("MODULE CATALOG DESCRIPTOR VERIFIED");
                    Ok(())
                }
                "push" => {
                    let (Some(reg), Some(repo), Some(tag), Some(d), Some(tr)) = (
                        flag_val(sargs, "--registry"),
                        flag_val(sargs, "--repo"),
                        flag_val(sargs, "--tag"),
                        flag_val(sargs, "--descriptor"),
                        flag_val(sargs, "--trusted-root"),
                    ) else {
                        return Err("catalog push requires --registry --repo --tag --descriptor --trusted-root".to_string());
                    };
                    let desc = read_json(&PathBuf::from(d))?;
                    module_catalog::verify_descriptor(&desc, &read_json(&PathBuf::from(tr))?)?;
                    let profile = match flag_val(sargs, "--tls-profile").as_deref() {
                        Some("transitional") => {
                            libdagger_adapters::Cnsa2TlsProfile::TransitionalX509
                        }
                        Some("strict") | None => libdagger_adapters::Cnsa2TlsProfile::Strict,
                        Some(other) => {
                            return Err(format!(
                                "invalid --tls-profile '{other}' (strict|transitional)"
                            ));
                        }
                    };
                    let mut oci_cfg = if reg.starts_with("https://") {
                        let Some(ca) = flag_val(sargs, "--tls-ca") else {
                            return Err(
                                "https:// registry push requires --tls-ca <file>".to_string()
                            );
                        };
                        let mut c = libdagger_adapters::oras::OciTransportConfig::https(
                            &reg,
                            profile,
                            PathBuf::from(ca),
                        );
                        c.cert_path = flag_val(sargs, "--tls-cert").map(PathBuf::from);
                        c.key_path = flag_val(sargs, "--tls-key").map(PathBuf::from);
                        c.server_name = flag_val(sargs, "--server-name");
                        c
                    } else {
                        libdagger_adapters::oras::OciTransportConfig::loopback_http(&reg)
                    };
                    oci_cfg.bearer_token = std::env::var("CKX_OCI_BEARER_TOKEN").ok();
                    let (mdig, _) =
                        module_catalog::push_to_oci_with_config(oci_cfg, &repo, &tag, &desc)?;
                    println!("PUSHED OCI 1.1 MODULE: {repo}:{tag} {mdig}");
                    Ok(())
                }
                other => Err(format!("unknown catalog subcommand '{other}'")),
            }
        }
        other => Err(format!("unknown ckx-verify command '{other}'")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ckx-verify: {msg}");
            ExitCode::FAILURE
        }
    }
}
