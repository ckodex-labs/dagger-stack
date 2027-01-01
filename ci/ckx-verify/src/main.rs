#![forbid(unsafe_code)]
//! Binary entrypoint for `ckx-verify` (Zone Z4 Zero-Python governance & verification CLI).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ckx_verify::{
    cabi_bundle, cnsa2_audit, default_repo_root, dmz_stage, evidence_bundle, feed_builder,
    fips_audit, formal, json_check, manifests, module_catalog, module_package, oscal,
    publish_audit, sanity_gates, sbom_audit, schema, sdk_assurance, signing, slsa, zero_debt,
};
use serde_json::Value;

struct ParsedArgs {
    flags: BTreeSet<String>,
    values: BTreeMap<String, String>,
}

impl ParsedArgs {
    fn parse(
        args: &[String],
        allowed_flags: &[&str],
        allowed_values: &[&str],
    ) -> Result<Self, String> {
        let mut flags = BTreeSet::new();
        let mut values = BTreeMap::new();
        let mut i = 0usize;
        while i < args.len() {
            let tok = args[i].as_str();
            if allowed_flags.contains(&tok) {
                flags.insert(tok.to_string());
                i += 1;
            } else if allowed_values.contains(&tok) {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for flag '{tok}'"))?;
                if values.insert(tok.to_string(), val.clone()).is_some() {
                    return Err(format!("duplicate flag '{tok}'"));
                }
                i += 2;
            } else {
                return Err(format!("unknown or unexpected argument '{tok}'"));
            }
        }
        Ok(Self { flags, values })
    }

    fn val(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    fn has(&self, key: &str) -> bool {
        self.flags.contains(key)
    }

    fn repo_root(&self) -> PathBuf {
        self.val("--repo-root")
            .map(PathBuf::from)
            .unwrap_or_else(default_repo_root)
    }
}

fn resolve_path(root: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { root.join(p) }
}

fn read_json(path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse '{}': {e}", path.display()))
}

fn parse_signing_options(p: &ParsedArgs) -> Result<signing::SigningOptions, String> {
    let require_clean_tree = p.has("--require-clean-tree");
    let vault = p.val("--sign-transparency-vault");
    let kc = p.val("--sign-transparency-keychain");
    let seed = p.val("--sign-transparency-seed-file");
    let pub_key = p.val("--sign-pub-key");
    let count =
        usize::from(vault.is_some()) + usize::from(kc.is_some()) + usize::from(seed.is_some());
    if count > 1 {
        return Err("specify at most one of --sign-transparency-vault, --sign-transparency-keychain, or --sign-transparency-seed-file".to_string());
    }
    let signer = if count == 1 {
        let Some(pk) = pub_key else {
            return Err("durable transparency signing requires --sign-pub-key <file>".to_string());
        };
        let source = if let Some(name) = vault {
            signing::TransparencyKeySource::Vault(name.to_string())
        } else if let Some(svc) = kc {
            signing::TransparencyKeySource::KeychainSeed(svc.to_string())
        } else if let Some(sf) = seed {
            signing::TransparencyKeySource::SeedFile(PathBuf::from(sf))
        } else {
            unreachable!()
        };
        signing::ReleaseSigner::TransparencyExternal {
            source,
            pub_key_path: PathBuf::from(pk),
        }
    } else if pub_key.is_some() {
        return Err("--sign-pub-key requires a --sign-transparency-* source".to_string());
    } else {
        signing::ReleaseSigner::Ephemeral
    };
    Ok(signing::SigningOptions {
        require_clean_tree,
        signer,
    })
}

fn parse_verify_options(p: &ParsedArgs) -> signing::VerifyOptions {
    signing::VerifyOptions {
        require_clean_tree: p.has("--require-clean-tree"),
        trusted_pub_key: p.val("--trusted-pub-key").map(PathBuf::from),
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err("usage: ckx-verify <zero-debt|sanity-gates|audit-cnsa2|fips-audit|slsa-verify|sbom-audit|oscal-check|publish-audit|evidence-bundle|feed-build|schema-diff|schema-diff-test|sdk-coverage|sdk-audit|sdk-package|cabi-bundle|module-package|parity-sync|formal|negative-tamper|validate-manifests|dmz-stage|catalog|json-check> [args]".to_string());
    };
    let rest = &args[1..];

    match cmd {
        "zero-debt" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            zero_debt::audit(&p.repo_root())?;
            Ok(())
        }
        "sanity-gates" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            sanity_gates::run(&p.repo_root())
        }
        "audit-cnsa2" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            cnsa2_audit::run(&p.repo_root())
        }
        "fips-audit" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            fips_audit::run(&p.repo_root())
        }
        "slsa-verify" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            slsa::run(&p.repo_root())
        }
        "sbom-audit" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            sbom_audit::run(&p.repo_root())
        }
        "oscal-check" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            oscal::run(&p.repo_root())
        }
        "publish-audit" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root", "--out"])?;
            let out = p.val("--out").map(PathBuf::from);
            publish_audit::run(&p.repo_root(), out.as_deref())
        }
        "module-package" => {
            let p = ParsedArgs::parse(
                rest,
                &["--source-only", "--require-clean-tree"],
                &[
                    "--repo-root",
                    "--out",
                    "--verify",
                    "--sign-pub-key",
                    "--sign-transparency-vault",
                    "--sign-transparency-keychain",
                    "--sign-transparency-seed-file",
                    "--trusted-pub-key",
                ],
            )?;
            if let Some(out_d) = p.val("--out") {
                let opts = parse_signing_options(&p)?;
                module_package::build_module_package_with_options(
                    &p.repo_root(),
                    &PathBuf::from(out_d),
                    p.has("--source-only"),
                    &opts,
                )
            } else if let Some(ver_d) = p.val("--verify") {
                let opts = parse_verify_options(&p);
                module_package::verify_module_package_with_options(&PathBuf::from(ver_d), &opts)
            } else {
                Err(
                    "module-package requires --out <dir> [--source-only] or --verify <dir>"
                        .to_string(),
                )
            }
        }
        "evidence-bundle" => {
            let p = ParsedArgs::parse(
                rest,
                &["--require-clean-tree"],
                &[
                    "--repo-root",
                    "--out",
                    "--verify",
                    "--sign-pub-key",
                    "--sign-transparency-vault",
                    "--sign-transparency-keychain",
                    "--sign-transparency-seed-file",
                    "--trusted-pub-key",
                ],
            )?;
            if let Some(out_d) = p.val("--out") {
                let opts = parse_signing_options(&p)?;
                evidence_bundle::build_bundle_with_options(
                    &p.repo_root(),
                    &PathBuf::from(out_d),
                    &opts,
                )
            } else if let Some(ver_d) = p.val("--verify") {
                let opts = parse_verify_options(&p);
                evidence_bundle::verify_bundle_with_options(&PathBuf::from(ver_d), &opts)
            } else {
                Err("evidence-bundle requires --out <dir> or --verify <dir>".to_string())
            }
        }
        "feed-build" => {
            let p = ParsedArgs::parse(
                rest,
                &["--require-clean-tree"],
                &[
                    "--repo-root",
                    "--base-url",
                    "--release-tag",
                    "--version",
                    "--out",
                    "--verify",
                    "--cabi-unpacked-dir",
                    "--sdk-dir",
                    "--cabi-dir",
                    "--nupkg",
                    "--wasm-file",
                    "--sign-pub-key",
                    "--sign-transparency-vault",
                    "--sign-transparency-keychain",
                    "--sign-transparency-seed-file",
                    "--trusted-pub-key",
                ],
            )?;
            if let Some(ver_d) = p.val("--verify") {
                let opts = parse_verify_options(&p);
                feed_builder::verify_sdk_feed(&PathBuf::from(ver_d), &opts)
            } else {
                let Some(base_url) = p.val("--base-url") else {
                    return Err("feed-build requires --base-url <url>".to_string());
                };
                let Some(out_d) = p.val("--out") else {
                    return Err("feed-build requires --out <dir>".to_string());
                };
                let signing_opts = parse_signing_options(&p)?;
                let opts = feed_builder::FeedBuildOptions {
                    base_url: base_url.to_string(),
                    release_tag: p.val("--release-tag").unwrap_or("dev").to_string(),
                    version: p.val("--version").map(str::to_string),
                    out_dir: PathBuf::from(out_d),
                    cabi_unpacked_dir: p.val("--cabi-unpacked-dir").map(PathBuf::from),
                    sdk_dir: p.val("--sdk-dir").map(PathBuf::from),
                    cabi_dir: p.val("--cabi-dir").map(PathBuf::from),
                    nupkg: p.val("--nupkg").map(PathBuf::from),
                    wasm_file: p.val("--wasm-file").map(PathBuf::from),
                    signing: signing_opts,
                };
                feed_builder::build_sdk_feed(&p.repo_root(), &opts)
            }
        }
        "json-check" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            json_check::run(&p.repo_root())?;
            Ok(())
        }
        "schema-diff-test" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            schema::test_schema_diff(&p.repo_root())
        }
        "sdk-coverage" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            schema::verify_sdk_schema_coverage(&p.repo_root())
        }
        "sdk-audit" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            sdk_assurance::audit(&p.repo_root())?;
            Ok(())
        }
        "cabi-bundle" => {
            let p = ParsedArgs::parse(
                rest,
                &["--zig-optional", "--require-clean-tree"],
                &[
                    "--repo-root",
                    "--out",
                    "--verify",
                    "--platform",
                    "--rust-dir",
                    "--rust-soname",
                    "--zig-dir",
                    "--zig-soname",
                    "--sign-pub-key",
                    "--sign-transparency-vault",
                    "--sign-transparency-keychain",
                    "--sign-transparency-seed-file",
                    "--trusted-pub-key",
                ],
            )?;
            let Some(platform) = p.val("--platform") else {
                return Err(
                    "cabi-bundle requires --platform <linux-x86_64|linux-arm64|darwin-arm64|windows-x86_64>"
                        .to_string(),
                );
            };
            if let Some(out_d) = p.val("--out") {
                let opts = parse_signing_options(&p)?;
                let inputs = cabi_bundle::CabiBundleInputs {
                    platform: platform.to_string(),
                    rust_dir: p.val("--rust-dir").map(PathBuf::from),
                    rust_soname: p.val("--rust-soname").map(PathBuf::from),
                    zig_dir: p.val("--zig-dir").map(PathBuf::from),
                    zig_soname: p.val("--zig-soname").map(PathBuf::from),
                    zig_optional: p.has("--zig-optional"),
                };
                cabi_bundle::build_cabi_bundle_with_options(
                    &p.repo_root(),
                    &PathBuf::from(out_d),
                    &inputs,
                    &opts,
                )
            } else if let Some(ver_d) = p.val("--verify") {
                let opts = parse_verify_options(&p);
                cabi_bundle::verify_cabi_bundle_with_options(&PathBuf::from(ver_d), platform, &opts)
            } else {
                Err("cabi-bundle requires --out <dir> or --verify <dir>".to_string())
            }
        }
        "sdk-package" => {
            let p = ParsedArgs::parse(
                rest,
                &["--require-clean-tree"],
                &[
                    "--repo-root",
                    "--out",
                    "--verify",
                    "--sign-pub-key",
                    "--sign-transparency-vault",
                    "--sign-transparency-keychain",
                    "--sign-transparency-seed-file",
                    "--trusted-pub-key",
                ],
            )?;
            if let Some(out_d) = p.val("--out") {
                let opts = parse_signing_options(&p)?;
                sdk_assurance::package_sdks_with_options(
                    &p.repo_root(),
                    &PathBuf::from(out_d),
                    &opts,
                )
            } else if let Some(ver_d) = p.val("--verify") {
                let opts = parse_verify_options(&p);
                sdk_assurance::verify_package_with_options(&PathBuf::from(ver_d), &opts)
            } else {
                Err("sdk-package requires --out <dir> or --verify <dir>".to_string())
            }
        }
        "schema-diff" => {
            let p = ParsedArgs::parse(
                rest,
                &["--check-lockstep"],
                &["--repo-root", "--old", "--new"],
            )?;
            let root = p.repo_root();
            if p.has("--check-lockstep") {
                let prov = read_json(&root.join("specs/upstream/UPSTREAM_PROVENANCE.json"))?;
                let schemes: Vec<String> = prov["secret_schemes"]
                    .as_array()
                    .ok_or_else(|| "UPSTREAM_PROVENANCE.json missing secret_schemes".to_string())?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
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
            let (Some(old_p), Some(new_p)) = (p.val("--old"), p.val("--new")) else {
                return Err(
                    "schema-diff requires --check-lockstep or --old FILE --new FILE".to_string(),
                );
            };
            let diff = schema::diff_introspection_schemas(
                &read_json(&resolve_path(&root, old_p))?,
                &read_json(&resolve_path(&root, new_p))?,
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
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--apply",
                    "--check-only",
                    "--strict-up-to-date",
                    "--allow-breaking",
                ],
                &["--repo-root", "--tag"],
            )?;
            let apply = p.has("--apply");
            let check_only = p.has("--check-only");
            if apply && check_only {
                return Err(
                    "parity-sync --apply and --check-only are mutually exclusive".to_string(),
                );
            }
            schema::parity_sync(
                &p.repo_root(),
                apply,
                p.val("--tag"),
                p.has("--strict-up-to-date"),
                p.has("--allow-breaking"),
            )
        }
        "formal" => {
            let p = ParsedArgs::parse(
                rest,
                &["--freeze-manifest"],
                &["--repo-root", "--manifest", "--receipt"],
            )?;
            let root = p.repo_root();
            let manifest = p
                .val("--manifest")
                .map(|m| resolve_path(&root, m))
                .unwrap_or_else(|| root.join("specs/formal/manifest.sha384.json"));
            let receipt = p
                .val("--receipt")
                .map(|r| resolve_path(&root, r))
                .unwrap_or_else(|| root.join("specs/formal/receipt.json"));
            if p.has("--freeze-manifest") {
                formal::freeze_manifest(&root, &manifest)
            } else {
                formal::run_all(&root, &manifest, &receipt)
            }
        }
        "negative-tamper" => {
            let p = ParsedArgs::parse(rest, &[], &["--repo-root"])?;
            formal::run_negative_tamper(&p.repo_root())
        }
        "validate-manifests" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--strict-enclave-release",
                    "--require-enclave-promoted-scope",
                ],
                &["--repo-root"],
            )?;
            manifests::validate_with_options(
                &p.repo_root(),
                p.has("--strict-enclave-release"),
                p.has("--require-enclave-promoted-scope"),
            )
        }
        "dmz-stage" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--generate-manifests",
                    "--check",
                    "--strict-enclave-release",
                    "--stage-vendors",
                    "--standalone-only",
                ],
                &[
                    "--repo-root",
                    "--promote-digests",
                    "--promote-aws-lc-fips",
                    "--out",
                ],
            )?;
            let root = p.repo_root();
            if p.has("--generate-manifests") {
                dmz_stage::generate_manifests(&root)
            } else if let Some(df) = p.val("--promote-digests") {
                dmz_stage::promote_digests(&root, &PathBuf::from(df))
            } else if let Some(tb) = p.val("--promote-aws-lc-fips") {
                dmz_stage::promote_aws_lc_fips(&root, &PathBuf::from(tb))
            } else if p.has("--stage-vendors") {
                let out = p
                    .val("--out")
                    .ok_or_else(|| "--stage-vendors requires --out <dir>".to_string())?;
                dmz_stage::stage_vendors(&root, &PathBuf::from(out), p.has("--standalone-only"))
            } else if p.has("--check") {
                dmz_stage::check_lockstep(&root, p.has("--strict-enclave-release"))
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
                    let p = ParsedArgs::parse(
                        sargs,
                        &[],
                        &["--manifest", "--bundle", "--trusted-root", "--out"],
                    )?;
                    let (Some(m), Some(b), Some(tr), Some(out)) = (
                        p.val("--manifest"),
                        p.val("--bundle"),
                        p.val("--trusted-root"),
                        p.val("--out"),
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
                    fs::write(out, txt).map_err(|e| format!("write '{out}': {e}"))?;
                    println!(
                        "PACKAGED: sha256={} sha384={}",
                        desc["digest"]["sha256"].as_str().unwrap_or(""),
                        desc["digest"]["sha384"].as_str().unwrap_or("")
                    );
                    Ok(())
                }
                "verify" => {
                    let p = ParsedArgs::parse(sargs, &[], &["--descriptor", "--trusted-root"])?;
                    let (Some(d), Some(tr)) = (p.val("--descriptor"), p.val("--trusted-root"))
                    else {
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
                    let p = ParsedArgs::parse(
                        sargs,
                        &[],
                        &[
                            "--registry",
                            "--repo",
                            "--tag",
                            "--descriptor",
                            "--trusted-root",
                            "--tls-profile",
                            "--tls-ca",
                            "--tls-cert",
                            "--tls-key",
                            "--server-name",
                        ],
                    )?;
                    let (Some(reg), Some(repo), Some(tag), Some(d), Some(tr)) = (
                        p.val("--registry"),
                        p.val("--repo"),
                        p.val("--tag"),
                        p.val("--descriptor"),
                        p.val("--trusted-root"),
                    ) else {
                        return Err("catalog push requires --registry --repo --tag --descriptor --trusted-root".to_string());
                    };
                    let desc = read_json(&PathBuf::from(d))?;
                    module_catalog::verify_descriptor(&desc, &read_json(&PathBuf::from(tr))?)?;
                    let profile = match p.val("--tls-profile") {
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
                        let Some(ca) = p.val("--tls-ca") else {
                            return Err(
                                "https:// registry push requires --tls-ca <file>".to_string()
                            );
                        };
                        let mut c = libdagger_adapters::oras::OciTransportConfig::https(
                            reg,
                            profile,
                            PathBuf::from(ca),
                        );
                        c.cert_path = p.val("--tls-cert").map(PathBuf::from);
                        c.key_path = p.val("--tls-key").map(PathBuf::from);
                        c.server_name = p.val("--server-name").map(str::to_string);
                        c
                    } else {
                        libdagger_adapters::oras::OciTransportConfig::loopback_http(reg)
                    };
                    oci_cfg.bearer_token = std::env::var("CKX_OCI_BEARER_TOKEN").ok();
                    let (mdig, _) =
                        module_catalog::push_to_oci_with_config(oci_cfg, repo, tag, &desc)?;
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
