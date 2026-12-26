#![forbid(unsafe_code)]
//! Stage 5.2 Offline PKI Trust-Store Guard (Mozilla Bug #2083449 / eMudhra 2026-10-20).
//!
//! Defends non-CT-enforcing CLI runtimes and container rootfs CA bundles against
//! compromised intermediate/cross-signed/root CAs across 5 independent cryptographic
//! dimensions totaling 58 indicators without requiring online CRL/OCSP egress.
//!
//! Note: Advisory indicator digests use SHA-256 strictly to match external X.509 CT /
//! CCADB fingerprints; all CKODEX report and sanitization receipts use FIPS 180-4 SHA-384.

use std::io::BufReader;

use aws_lc_rs::digest::{SHA256, digest};
use libdagger_domain::{DomainError, sha384_hex};
use rustls::pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::tls::read_der_tlv;

/// Dimension 1 (20 digests): Compromised eMudhra intermediate + Sectigo AAA cross-signed + root SHA-256s.
pub const COMPROMISED_CERT_SHA256: &[(&str, &str)] = &[
    (
        "42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493",
        "EM DV TLS CA - G3B (emSign Root TLS CA - G3)",
    ),
    (
        "45a883f349aedfd5f3a649b5498ffb121712ba8b448f3f2a91dbc5a766fcddbe",
        "EM DV TLS CA - G3B (AAA Certificate Services)",
    ),
    (
        "98b896625c0c230adeec3eb2cf6aad5001ecf9156a68644e82374ce5833bc25b",
        "EM OV TLS CA - G3B (emSign Root TLS CA - G3)",
    ),
    (
        "5f1ded4dd590af74631290cf073b122a2aac6a1fa479778a0bd43579bd832699",
        "EM OV TLS CA - G3B (AAA Certificate Services)",
    ),
    (
        "e7568fe6e12331f4fd7de61da4c7559d0f8eb192a218d4741a3ba75184333838",
        "EM EV TLS CA - G3B (emSign Root TLS CA - G3)",
    ),
    (
        "579480aea166290bd3c643589e795fc0d0e54e86505d180f1dff99efd3199512",
        "EM EV TLS CA - G3B (AAA Certificate Services)",
    ),
    (
        "0164d7ceae5bb909c272af151ff44b1177ae9b47d9424b94f1d9558c30934d19",
        "EM DV TLS CA - G3C (emSign Root TLS CA - G3)",
    ),
    (
        "62b7f9868263f72f6911fc78ceaf72c1979158b7368bf648683bb2aa39b02e72",
        "EM DV TLS CA - G3C (AAA Certificate Services)",
    ),
    (
        "cb6e15165ac802e9b3f993f16c25d41f4e81c21ebde71ae1b012ac00bf9c7c3f",
        "EM OV TLS CA - G3C (emSign Root TLS CA - G3)",
    ),
    (
        "7485b51c0ed192878fa1d2f948fb529ae1842cc5086c4b67f7be5b2039de9489",
        "EM OV TLS CA - G3C (AAA Certificate Services)",
    ),
    (
        "432ec25f0d28de9006d97bf752f17bbb2cd41f669933fcb072d9a1148d0261f3",
        "EM EV TLS CA - G3C (emSign Root TLS CA - G3)",
    ),
    (
        "fd9d5c2dbbd4995ab69b8d50c439d9527b00529199c2fd01b2174eb58f07021f",
        "EM EV TLS CA - G3C (AAA Certificate Services)",
    ),
    (
        "9e39de2881273acc225a149c72ba3e0f51424963669ab633ee1dc7df5db067b4",
        "EM OV CS CA - G3B (emSign Root CS CA - G3)",
    ),
    (
        "a496e23ac0cab8155fc9b117b97eae368efcbb9041aec8804d5a308d2d01c2d8",
        "EM OV CS CA - G3B (AAA Certificate Services)",
    ),
    (
        "4b2460a466f95fd40113bcdcca2ceb29b3b093921de45474da7df48874c630b1",
        "EM OV CS CA - G3C (emSign Root CS CA - G3)",
    ),
    (
        "84112972b8e59d14560ae7e7119654474aad119990cf3722bfc1e3b91615e1fd",
        "EM OV CS CA - G3C (AAA Certificate Services)",
    ),
    (
        "7dd78d5f4f13459a83dff9abbba62edbaf6f2d102bf257fd712f4d9f2746ed8d",
        "emSign Root TLS CA - G3",
    ),
    (
        "f2edaaff3d9b701fb4d14c9f285f8c0bad90fc3bcc1fa07d47f4718edaba34a5",
        "emSign Root CS CA - G3",
    ),
    (
        "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4",
        "AAA Certificate Services",
    ),
    (
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
        "emSign ECC Root CA - G3",
    ),
];

/// Dimension 2 (12 digests): Compromised SubjectPublicKeyInfo (SPKI) SHA-256 digests.
pub const COMPROMISED_SPKI_SHA256: &[(&str, &str)] = &[
    (
        "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
        "EM DV TLS CA - G3B (compromised SPKI)",
    ),
    (
        "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
        "EM OV TLS CA - G3B (compromised SPKI)",
    ),
    (
        "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
        "EM EV TLS CA - G3B (compromised SPKI)",
    ),
    (
        "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
        "EM DV TLS CA - G3C (compromised SPKI)",
    ),
    (
        "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
        "EM OV TLS CA - G3C (compromised SPKI)",
    ),
    (
        "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
        "EM EV TLS CA - G3C (compromised SPKI)",
    ),
    (
        "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
        "EM OV CS CA - G3B (compromised SPKI)",
    ),
    (
        "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
        "EM OV CS CA - G3C (compromised SPKI)",
    ),
    (
        "c619e4780ed8e0abeda24ad732567de4383a7ea941338f6d1a7d1b49ac792fe9",
        "emSign Root TLS CA - G3 (SPKI)",
    ),
    (
        "0a6c2b2ca5b364207954171987ac9d2178561569d8205457e77ca90c32ede282",
        "emSign Root CS CA - G3 (SPKI)",
    ),
    (
        "bd153ed7b0434f6886b17bce8bbe84ed340c7132d702a8f4fa318f756ecbd6f3",
        "AAA Certificate Services (SPKI)",
    ),
    (
        "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782",
        "emSign ECC Root CA - G3 (SPKI)",
    ),
];

/// Dimension 3 (12 identifiers): Compromised SKI / AKI hex identifiers.
pub const COMPROMISED_KEY_IDS: &[(&str, &str)] = &[
    (
        "e21e2fe71c19390e554b62c120245735248a2514",
        "EM DV TLS CA - G3B (SKI/AKI)",
    ),
    (
        "9bd86551afe7e72c37ad08ee6919d9bf3784ae0a",
        "EM OV TLS CA - G3B (SKI/AKI)",
    ),
    (
        "3edc20d9894698877b873fd88147b25c15d84706",
        "EM EV TLS CA - G3B (SKI/AKI)",
    ),
    (
        "ae7e105c3c2996c1a847270559f1e03dd4e50af3",
        "EM DV TLS CA - G3C (SKI/AKI)",
    ),
    (
        "34eaea0cebc90adaf9d0c5e2ed9b78c9879e1b6c",
        "EM OV TLS CA - G3C (SKI/AKI)",
    ),
    (
        "a6255e80a94db7f3967c1bc791df92bcee4beb5f",
        "EM EV TLS CA - G3C (SKI/AKI)",
    ),
    (
        "79fae8eccfdb0d758da458d69fb6eddc7c49dee6",
        "EM OV CS CA - G3B (SKI/AKI)",
    ),
    (
        "ee6f73298d6fbfa7b31bc39534f61556447866b7",
        "EM OV CS CA - G3C (SKI/AKI)",
    ),
    (
        "e13aab217cf1e34d54aed472b7fd8b5942209054",
        "emSign Root TLS CA - G3 (SKI/AKI)",
    ),
    (
        "687403f885ca8d5450571d16e0c8de450dabcd2d",
        "emSign Root CS CA - G3 (SKI/AKI)",
    ),
    (
        "a0110a233e96f107ece2af29ef82a57fd030a4b4",
        "AAA Certificate Services (SKI/AKI)",
    ),
    (
        "7c5d028413d4cc8a9b81ce171c2e291e9c486342",
        "emSign ECC Root CA - G3 (SKI/AKI)",
    ),
];

/// Dimension 4 (13 names): Compromised exact CommonNames.
pub const COMPROMISED_COMMON_NAMES: &[&str] = &[
    "EM DV TLS CA - G3B",
    "EM DV TLS CA - G3C",
    "EM OV TLS CA - G3B",
    "EM OV TLS CA - G3C",
    "EM EV TLS CA - G3B",
    "EM EV TLS CA - G3C",
    "EM OV CS CA - G3B",
    "EM OV CS CA - G3C",
    "emSign Root TLS CA - G3",
    "emSign Root CS CA - G3",
    "emSign ECC Root CA - G3",
    "AAA Certificate Services",
    "Comodo AAA Services root",
];

/// Dimension 5 (1 org): Compromised G3B Organization (excludes "eMudhra Inc" so C1/C3 roots pass).
pub const COMPROMISED_ORGS: &[&str] = &["eMudhra BV"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustStoreAuditReport {
    pub clean: bool,
    pub certificates_parsed: usize,
    pub violations: Vec<String>,
    pub bundle_sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedBundleResult {
    pub sanitized_pem: Vec<u8>,
    pub removed_count: usize,
    pub kept_count: usize,
    pub before_sha384: String,
    pub after_sha384: String,
    pub violations: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn inspect_der_cert(der: &[u8]) -> Vec<String> {
    let mut violations = Vec::new();
    let cert_hash = sha256_hex(der);
    if let Some((_, label)) = COMPROMISED_CERT_SHA256
        .iter()
        .find(|(h, _)| *h == cert_hash)
    {
        violations.push(format!("compromised cert SHA-256 ({cert_hash}): {label}"));
    }

    let Some((cert_tag, cert_seq, _)) = read_der_tlv(der) else {
        violations.push("malformed X.509 DER outer SEQUENCE".to_string());
        return violations;
    };
    if cert_tag != 0x30 {
        violations.push("malformed X.509 DER certificate tag".to_string());
        return violations;
    }
    let Some((tbs_tag, mut cur, _)) = read_der_tlv(cert_seq) else {
        violations.push("malformed TBSCertificate DER".to_string());
        return violations;
    };
    if tbs_tag != 0x30 {
        violations.push("malformed TBSCertificate tag".to_string());
        return violations;
    }

    if let Some(&0xA0) = cur.first() {
        let Some((_, _, rest)) = read_der_tlv(cur) else {
            return violations;
        };
        cur = rest;
    }

    // serialNumber (0x02), signature (0x30), issuer (0x30), validity (0x30)
    for _ in 0..4 {
        let Some((_, _, rest)) = read_der_tlv(cur) else {
            return violations;
        };
        cur = rest;
    }

    // subject (0x30)
    let Some((subj_tag, subj_val, after_subj)) = read_der_tlv(cur) else {
        return violations;
    };
    cur = after_subj;
    if subj_tag == 0x30 {
        inspect_name_attributes(subj_val, &mut violations);
    }

    // subjectPublicKeyInfo (0x30) - full TLV bytes needed for SPKI SHA-256
    let spki_start = cur;
    let Some((spki_tag, _, after_spki)) = read_der_tlv(cur) else {
        return violations;
    };
    cur = after_spki;
    if spki_tag == 0x30 {
        let spki_tlv_len = spki_start.len() - after_spki.len();
        let spki_hash = sha256_hex(&spki_start[..spki_tlv_len]);
        if let Some((_, label)) = COMPROMISED_SPKI_SHA256
            .iter()
            .find(|(h, _)| *h == spki_hash)
        {
            violations.push(format!("compromised SPKI SHA-256 ({spki_hash}): {label}"));
        }
    }

    while !cur.is_empty() {
        let Some((tag, val, rest)) = read_der_tlv(cur) else {
            break;
        };
        cur = rest;
        if tag == 0xA3
            && let Some((0x30, mut exts_cur, _)) = read_der_tlv(val)
        {
            while !exts_cur.is_empty() {
                let Some((0x30, ext_val, exts_rest)) = read_der_tlv(exts_cur) else {
                    break;
                };
                exts_cur = exts_rest;
                inspect_extension_key_ids(ext_val, &mut violations);
            }
        }
    }

    violations
}

fn inspect_name_attributes(mut name_cur: &[u8], violations: &mut Vec<String>) {
    while !name_cur.is_empty() {
        let Some((0x31, mut rdn_cur, next_rdn)) = read_der_tlv(name_cur) else {
            break;
        };
        name_cur = next_rdn;
        while !rdn_cur.is_empty() {
            let Some((0x30, atv_val, next_atv)) = read_der_tlv(rdn_cur) else {
                break;
            };
            rdn_cur = next_atv;
            let Some((0x06, oid, after_oid)) = read_der_tlv(atv_val) else {
                continue;
            };
            let Some((_, str_bytes, _)) = read_der_tlv(after_oid) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(str_bytes) else {
                continue;
            };
            if oid == [0x55, 0x04, 0x03] && COMPROMISED_COMMON_NAMES.contains(&text) {
                violations.push(format!("compromised CommonName: {text}"));
            } else if oid == [0x55, 0x04, 0x0A] && COMPROMISED_ORGS.contains(&text) {
                violations.push(format!("compromised Organization: {text}"));
            }
        }
    }
}

fn inspect_extension_key_ids(ext_val: &[u8], violations: &mut Vec<String>) {
    let Some((0x06, oid, mut cur)) = read_der_tlv(ext_val) else {
        return;
    };
    if let Some(&0x01) = cur.first() {
        let Some((_, _, after_crit)) = read_der_tlv(cur) else {
            return;
        };
        cur = after_crit;
    }
    let Some((0x04, oct_val, _)) = read_der_tlv(cur) else {
        return;
    };

    // 2.5.29.14 = SubjectKeyIdentifier -> OCTET STRING
    if oid == [0x55, 0x1d, 0x0e]
        && let Some((0x04, ski_bytes, _)) = read_der_tlv(oct_val)
    {
        let ski_hex = hex::encode(ski_bytes);
        if let Some((_, label)) = COMPROMISED_KEY_IDS.iter().find(|(k, _)| *k == ski_hex) {
            violations.push(format!("compromised SKI ({ski_hex}): {label}"));
        }
    }

    // 2.5.29.35 = AuthorityKeyIdentifier -> SEQUENCE containing [0] keyIdentifier (0x80)
    if oid == [0x55, 0x1d, 0x23]
        && let Some((0x30, mut aki_cur, _)) = read_der_tlv(oct_val)
    {
        while !aki_cur.is_empty() {
            let Some((tag, val, rest)) = read_der_tlv(aki_cur) else {
                break;
            };
            aki_cur = rest;
            if tag == 0x80 {
                let aki_hex = hex::encode(val);
                if let Some((_, label)) = COMPROMISED_KEY_IDS.iter().find(|(k, _)| *k == aki_hex) {
                    violations.push(format!("compromised AKI ({aki_hex}): {label}"));
                }
            }
        }
    }
}

/// Offline X.509 trust-store verifier and PEM sanitizer (Stage 5.2 PKI Guard).
pub struct TrustStoreGuard;

impl TrustStoreGuard {
    /// Verifies a slice of DER-encoded CA certificates, failing closed on any compromised indicator.
    pub fn verify_der_certs(
        ca_certs: &[CertificateDer<'_>],
    ) -> Result<TrustStoreAuditReport, DomainError> {
        let mut concat = Vec::new();
        let mut violations = Vec::new();
        for cert in ca_certs {
            concat.extend_from_slice(cert.as_ref());
            violations.extend(inspect_der_cert(cert.as_ref()));
        }
        let report = TrustStoreAuditReport {
            clean: violations.is_empty() && !ca_certs.is_empty(),
            certificates_parsed: ca_certs.len(),
            violations,
            bundle_sha384: sha384_hex(&concat),
        };
        if !report.clean {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "Stage 5.2 TrustStoreGuard blocked compromised/empty trust store: {}",
                report.violations.join("; ")
            )));
        }
        Ok(report)
    }

    /// Audits a PEM CA bundle without throwing, returning structured report diagnostics.
    pub fn audit_pem_bundle(pem: &[u8]) -> Result<TrustStoreAuditReport, DomainError> {
        let mut rd = BufReader::new(pem);
        let parsed = CertificateDer::pem_reader_iter(&mut rd)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                DomainError::CryptoPolicyViolation(format!("invalid PEM trust bundle: {e}"))
            })?;
        let mut violations = Vec::new();
        for cert in &parsed {
            violations.extend(inspect_der_cert(cert.as_ref()));
        }
        if parsed.is_empty() {
            violations.push("PEM trust bundle contained zero certificates".to_string());
        }
        Ok(TrustStoreAuditReport {
            clean: violations.is_empty(),
            certificates_parsed: parsed.len(),
            violations,
            bundle_sha384: sha384_hex(pem),
        })
    }

    /// Strips any compromised PEM certificate blocks while preserving valid trust anchors.
    pub fn sanitize_pem_bundle(pem: &[u8]) -> Result<SanitizedBundleResult, DomainError> {
        let text = std::str::from_utf8(pem)
            .map_err(|e| DomainError::CryptoPolicyViolation(format!("non-UTF8 PEM bundle: {e}")))?;
        let begin_marker = "-----BEGIN CERTIFICATE-----";
        let end_marker = "-----END CERTIFICATE-----";

        let mut sanitized = String::new();
        let mut removed = 0usize;
        let mut kept = 0usize;
        let mut all_violations = Vec::new();
        let mut rest = text;

        while let Some(start) = rest.find(begin_marker) {
            let after_start = &rest[start..];
            let Some(end_rel) = after_start.find(end_marker) else {
                return Err(DomainError::CryptoPolicyViolation(
                    "unterminated PEM certificate block".to_string(),
                ));
            };
            let block_end = end_rel + end_marker.len();
            let block = &after_start[..block_end];
            rest = &after_start[block_end..];

            let mut rd = BufReader::new(block.as_bytes());
            let decoded = CertificateDer::pem_reader_iter(&mut rd)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| DomainError::CryptoPolicyViolation(format!("bad PEM block: {e}")))?;
            if let Some(der) = decoded.first() {
                let v = inspect_der_cert(der.as_ref());
                if v.is_empty() {
                    sanitized.push_str(block.trim());
                    sanitized.push('\n');
                    kept += 1;
                } else {
                    removed += 1;
                    all_violations.extend(v);
                }
            }
        }

        let sanitized_bytes = sanitized.into_bytes();
        Ok(SanitizedBundleResult {
            before_sha384: sha384_hex(pem),
            after_sha384: sha384_hex(&sanitized_bytes),
            sanitized_pem: sanitized_bytes,
            removed_count: removed,
            kept_count: kept,
            violations: all_violations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{Cnsa2TlsProfile, TlsSessionClient};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use std::fs;

    fn make_ca_pem(cn: &str, org: Option<&str>) -> (String, CertificateDer<'static>) {
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(DnType::CommonName, cn);
        if let Some(o) = org {
            p.distinguished_name.push(DnType::OrganizationName, o);
        }
        let cert = p.self_signed(&kp).unwrap();
        (cert.pem(), cert.der().clone())
    }

    #[test]
    fn clean_ca_and_unaffected_emudhra_inc_pass_while_compromised_ca_blocks() {
        let (clean_pem, clean_der) = make_ca_pem("CKODEX Internal Root CA", Some("CKODEX"));
        let rep_clean = TrustStoreGuard::audit_pem_bundle(clean_pem.as_bytes()).unwrap();
        assert!(rep_clean.clean);
        assert_eq!(rep_clean.certificates_parsed, 1);

        // Unaffected C1 root under "eMudhra Inc" MUST NOT be falsely flagged
        let (c1_pem, _) = make_ca_pem("emSign Root CA - C1", Some("eMudhra Inc"));
        let rep_c1 = TrustStoreGuard::audit_pem_bundle(c1_pem.as_bytes()).unwrap();
        assert!(rep_c1.clean);

        // Compromised intermediate CN MUST fail closed
        let (bad_cn_pem, bad_cn_der) = make_ca_pem("EM DV TLS CA - G3B", None);
        let rep_bad = TrustStoreGuard::audit_pem_bundle(bad_cn_pem.as_bytes()).unwrap();
        assert!(!rep_bad.clean);
        assert!(rep_bad.violations[0].contains("EM DV TLS CA - G3B"));
        assert!(matches!(
            TrustStoreGuard::verify_der_certs(&[bad_cn_der]),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        // Compromised Org "eMudhra BV" MUST fail closed
        let (bad_org_pem, _) = make_ca_pem("Custom Sub CA", Some("eMudhra BV"));
        let rep_org = TrustStoreGuard::audit_pem_bundle(bad_org_pem.as_bytes()).unwrap();
        assert!(!rep_org.clean);

        // Sanitization removes compromised CA and preserves clean internal CA
        let mixed = format!("{clean_pem}{bad_cn_pem}");
        let san = TrustStoreGuard::sanitize_pem_bundle(mixed.as_bytes()).unwrap();
        assert_eq!(san.kept_count, 1);
        assert_eq!(san.removed_count, 1);
        assert_ne!(san.before_sha384, san.after_sha384);
        assert!(
            TrustStoreGuard::audit_pem_bundle(&san.sanitized_pem)
                .unwrap()
                .clean
        );

        // Compromised CA PEM rejected inside TlsSessionClient::build_client_config()
        let dir = std::env::temp_dir().join(format!("pki-guard-tls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bad_ca_path = dir.join("bad-ca.pem");
        fs::write(&bad_ca_path, bad_cn_pem).unwrap();
        let uri = format!(
            "tls://127.0.0.1:443?ca_path={}&server_name=localhost",
            bad_ca_path.display()
        );
        let cli =
            TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "").unwrap();
        assert!(matches!(
            cli.build_client_config(),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        let _ = clean_der;
    }
}
