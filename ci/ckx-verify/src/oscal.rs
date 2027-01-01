//! OSCAL 1.2.3 Complete 7-Document Suite Validator & Cross-Document Referential Integrity Gate.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

fn title_matches_id(title: &str, id: &str) -> bool {
    title == id
        || title.starts_with(&format!("{id}:"))
        || title.starts_with(&format!("{id} "))
        || title.contains(&format!("({id})"))
}

const DOCS: &[(&str, &str)] = &[
    (
        "compliance/catalogs/nist-sp800-53-rev5-subset-oscal.json",
        "catalog",
    ),
    (
        "compliance/component-definitions/zones-z0-z4-oscal.json",
        "component-definition",
    ),
    (
        "compliance/profiles/ckodex-fedramp-high-cnsa2-profile.json",
        "profile",
    ),
    (
        "compliance/ssp/ckodex-dagger-ssp-oscal.json",
        "system-security-plan",
    ),
    (
        "compliance/assessment/ckodex-assessment-plan-oscal.json",
        "assessment-plan",
    ),
    (
        "compliance/assessment/ckodex-assessment-results-oscal.json",
        "assessment-results",
    ),
    (
        "compliance/assessment/ckodex-poam-oscal.json",
        "plan-of-action-and-milestones",
    ),
];

fn collect_catalog_control_ids(val: &Value, out: &mut BTreeSet<String>) {
    if let Some(groups) = val["groups"].as_array() {
        for g in groups {
            collect_controls_recursive(&g["controls"], out);
        }
    }
    collect_controls_recursive(&val["controls"], out);
}

fn collect_controls_recursive(arr_val: &Value, out: &mut BTreeSet<String>) {
    if let Some(arr) = arr_val.as_array() {
        for ctrl in arr {
            if let Some(id) = ctrl["id"].as_str() {
                out.insert(id.to_string());
            }
            collect_controls_recursive(&ctrl["controls"], out);
        }
    }
}

fn load_oscal(root: &Path, rel: &str, top_key: &str, uuid_re: &Regex) -> Result<Value, String> {
    let raw = fs::read_to_string(root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| format!("parse {rel}: {e}"))?;
    let obj = val
        .get(top_key)
        .filter(|v| v.is_object())
        .ok_or_else(|| format!("{rel} missing top-level '{top_key}' object"))?;
    let uuid = obj["uuid"].as_str().unwrap_or("");
    if !uuid_re.is_match(uuid) {
        return Err(format!("{rel} invalid top-level UUIDv4 '{uuid}'"));
    }
    let meta = obj
        .get("metadata")
        .filter(|v| v.is_object())
        .ok_or_else(|| format!("{rel} missing metadata"))?;
    if meta["oscal-version"].as_str() != Some("1.2.3") {
        return Err(format!("{rel} metadata.oscal-version must be '1.2.3'"));
    }
    for k in ["title", "last-modified", "version"] {
        if meta[k].as_str().unwrap_or("").trim().is_empty() {
            return Err(format!("{rel} metadata.{k} must be non-empty"));
        }
    }
    Ok(obj.clone())
}

fn check_all_uuids(val: &Value, rel: &str, uuid_re: &Regex) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if (k == "uuid" || k.ends_with("-uuid"))
                    && let Some(s) = v.as_str()
                    && !uuid_re.is_match(s)
                {
                    return Err(format!("{rel} invalid UUIDv4 at '{k}': '{s}'"));
                }
                check_all_uuids(v, rel, uuid_re)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                check_all_uuids(item, rel, uuid_re)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn run(root: &Path) -> Result<(), String> {
    let uuid_re =
        Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
            .map_err(|e| e.to_string())?;

    let mut loaded = Vec::with_capacity(DOCS.len());
    for (rel, key) in DOCS {
        let doc = load_oscal(root, rel, key, &uuid_re)?;
        check_all_uuids(&doc, rel, &uuid_re)?;
        loaded.push(doc);
    }

    let catalog = &loaded[0];
    let comp_def = &loaded[1];
    let profile = &loaded[2];
    let ssp = &loaded[3];
    let ap = &loaded[4];
    let ar = &loaded[5];
    let poam = &loaded[6];

    let mut catalog_controls = BTreeSet::new();
    collect_catalog_control_ids(catalog, &mut catalog_controls);
    if catalog_controls.is_empty() {
        return Err("offline catalog defines zero controls".to_string());
    }

    // 1. Component definition: 5 Trust-Zone components with control-implementations
    let mut comp_uuids = BTreeSet::new();
    let comps = comp_def["components"]
        .as_array()
        .ok_or_else(|| "component-definition missing components".to_string())?;
    if comps.len() != 5 {
        return Err(format!(
            "expected 5 components in component-definition, found {}",
            comps.len()
        ));
    }
    const ALLOWED_COMPONENT_PROPS: &[&str] = &[
        "allows-authenticated-scan",
        "asset-id",
        "asset-tag",
        "asset-type",
        "baseline-configuration-name",
        "function",
        "label",
        "marking",
        "model",
        "network-id",
        "patch-level",
        "public",
        "release-date",
        "software-identifier",
        "sort-id",
        "validation-reference",
        "validation-type",
        "version",
        "virtual",
        "vlan-id",
    ];
    for c in comps {
        let u = c["uuid"].as_str().unwrap_or("");
        comp_uuids.insert(u.to_string());
        for p in c["props"].as_array().into_iter().flatten() {
            let pname = p["name"].as_str().unwrap_or("");
            let pns = p["ns"].as_str().unwrap_or("").trim();
            if !ALLOWED_COMPONENT_PROPS.contains(&pname) && pns.is_empty() {
                return Err(format!(
                    "component '{u}' custom prop '{pname}' missing required OSCAL namespace 'ns'"
                ));
            }
        }
        if c["control-implementations"]
            .as_array()
            .is_none_or(Vec::is_empty)
        {
            return Err(format!("component '{u}' missing control-implementations"));
        }
    }

    // 2. Profile imports must be strictly offline back-matter fragments with SHA-384 pinning,
    //    and all imported controls must exist in the offline catalog AND SSP.
    let mut profile_controls = BTreeSet::new();
    let profile_dir = root
        .join("compliance/profiles/ckodex-fedramp-high-cnsa2-profile.json")
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("compliance/profiles"));
    let compliance_root = root
        .join("compliance")
        .canonicalize()
        .map_err(|e| format!("canonicalize compliance dir: {e}"))?;
    if let Some(imports) = profile["imports"].as_array() {
        for imp in imports {
            let href = imp["href"].as_str().unwrap_or("").trim();
            if href.starts_with("http://") || href.starts_with("https://") {
                return Err(format!(
                    "air-gap violation: profile import href must be offline local fragment, got '{href}'"
                ));
            }
            let frag_uuid = href.strip_prefix('#').ok_or_else(|| {
                format!("profile import href must be offline '#<uuid>' fragment, got '{href}'")
            })?;
            let res = profile["back-matter"]["resources"]
                .as_array()
                .and_then(|arr| arr.iter().find(|r| r["uuid"].as_str() == Some(frag_uuid)))
                .ok_or_else(|| {
                    format!(
                        "profile import fragment '#{frag_uuid}' missing from back-matter.resources"
                    )
                })?;
            let rlinks = res["rlinks"]
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or_else(|| {
                    format!("profile back-matter resource '{frag_uuid}' missing or empty rlinks")
                })?;
            for (idx, rlink) in rlinks.iter().enumerate() {
                let rel_href = rlink["href"].as_str().unwrap_or("").trim();
                if rel_href.is_empty()
                    || rel_href.contains("://")
                    || Path::new(rel_href).is_absolute()
                {
                    return Err(format!(
                        "profile back-matter resource '{frag_uuid}' rlinks[{idx}] href must be relative offline path, got '{rel_href}'"
                    ));
                }
                let target_path = profile_dir.join(rel_href);
                let canon_target = target_path.canonicalize().map_err(|e| {
                    format!(
                        "resolve offline profile catalog '{}' (rlinks[{idx}]): {e}",
                        target_path.display()
                    )
                })?;
                if !canon_target.starts_with(&compliance_root) {
                    return Err(format!(
                        "profile back-matter rlinks[{idx}] '{rel_href}' escapes compliance directory"
                    ));
                }
                let target_bytes = fs::read(&canon_target).map_err(|e| {
                    format!(
                        "read offline profile catalog '{}' (rlinks[{idx}]): {e}",
                        canon_target.display()
                    )
                })?;
                let expected_sha384 = rlink["hashes"]
                    .as_array()
                    .and_then(|hs| {
                        hs.iter().find(|h| {
                            h["algorithm"]
                                .as_str()
                                .is_some_and(|a| a.eq_ignore_ascii_case("SHA-384"))
                        })
                    })
                    .and_then(|h| h["value"].as_str())
                    .unwrap_or("");
                if expected_sha384.is_empty() {
                    return Err(format!(
                        "profile back-matter resource '{frag_uuid}' rlinks[{idx}] missing SHA-384 hash pin"
                    ));
                }
                let actual_sha384 = crate::sha384_hex(&target_bytes);
                if actual_sha384 != expected_sha384 {
                    return Err(format!(
                        "offline catalog SHA-384 mismatch for '{rel_href}' (rlinks[{idx}]): expected {expected_sha384}, got {actual_sha384}"
                    ));
                }
            }
            if let Some(incs) = imp["include-controls"].as_array() {
                for ic in incs {
                    if let Some(ids) = ic["with-ids"].as_array() {
                        for id in ids {
                            if let Some(s) = id.as_str() {
                                profile_controls.insert(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    if profile_controls.is_empty() {
        return Err("profile defines zero included controls".to_string());
    }
    let missing_in_cat: Vec<_> = profile_controls
        .difference(&catalog_controls)
        .cloned()
        .collect();
    if !missing_in_cat.is_empty() {
        return Err(format!(
            "offline catalog missing profile controls: {missing_in_cat:?}"
        ));
    }

    let mut ssp_comp_uuids = BTreeSet::new();
    for c in ssp["system-implementation"]["components"]
        .as_array()
        .ok_or_else(|| "SSP missing system-implementation.components".to_string())?
    {
        ssp_comp_uuids.insert(c["uuid"].as_str().unwrap_or("").to_string());
    }
    if ssp_comp_uuids != comp_uuids {
        return Err("SSP component UUIDs do not match component-definition UUIDs".to_string());
    }

    let mut ssp_controls = BTreeSet::new();
    let mut ssp_control_states: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for req in ssp["control-implementation"]["implemented-requirements"]
        .as_array()
        .ok_or_else(|| "SSP missing control-implementation.implemented-requirements".to_string())?
    {
        let cid = req["control-id"].as_str().unwrap_or("");
        ssp_controls.insert(cid.to_string());
        let bcs = req["by-components"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| format!("SSP control '{cid}' missing or empty by-components"))?;
        let mut has_partial = false;
        let mut has_implemented = false;
        for bc in bcs {
            let bc_uuid = bc["uuid"].as_str().unwrap_or("");
            if !uuid_re.is_match(bc_uuid) {
                return Err(format!(
                    "SSP control '{cid}' by-components entry missing valid UUIDv4 'uuid'"
                ));
            }
            let cu = bc["component-uuid"].as_str().unwrap_or("");
            if !ssp_comp_uuids.contains(cu) {
                return Err(format!(
                    "SSP control '{cid}' references unknown component-uuid '{cu}'"
                ));
            }
            let state = bc["implementation-status"]["state"].as_str().unwrap_or("");
            match state {
                "partial" => has_partial = true,
                "implemented" => has_implemented = true,
                other => {
                    return Err(format!(
                        "SSP control '{cid}' has disallowed implementation-status.state '{other}' (expected 'implemented' or 'partial')"
                    ));
                }
            }
            if cid == "cm-14" && state == "implemented" {
                return Err(
                    "SSP control 'cm-14' must remain 'partial' until registry-side ML-DSA-87 image signature enforcement is verified"
                        .to_string(),
                );
            }
        }
        let eff_state = if has_partial {
            "partial"
        } else if has_implemented {
            "implemented"
        } else {
            return Err(format!(
                "SSP control '{cid}' has no valid implementation-status.state"
            ));
        };
        if ssp_control_states
            .insert(cid.to_string(), eff_state.to_string())
            .is_some()
        {
            return Err(format!(
                "SSP duplicate implemented-requirement control-id '{cid}'"
            ));
        }
    }
    let missing: Vec<_> = profile_controls
        .difference(&ssp_controls)
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(format!("SSP missing profile controls: {missing:?}"));
    }

    // 3. Assessment results: verify SHA-384-pinned back-matter evidence, observation
    //    evidence links, 1:1 SSP-control-to-finding coverage, and open derogations.
    const REQUIRED_OPEN_IDS: &[&str] = &[
        "DER-2026-01",
        "POAM-2026-02",
        "POAM-2026-03",
        "POAM-2026-04",
        "POAM-2026-06",
    ];
    const CLOSED_QUALIFICATION_ID: &str = "POAM-2026-05";
    const CLOSED_QUALIFICATION_HREF: &str =
        "../../compliance/assessment/bare-metal-v1.0.0-qualification.json";
    const QUALIFICATION_V101_HREF: &str =
        "../../compliance/assessment/bare-metal-v1.0.1-qualification.json";
    const CMVP_5596_AUDIT_HREF: &str =
        "../../compliance/assessment/cmvp-5596-applicability-audit.json";
    const ZIG_OSSL_FIPS_HREF: &str =
        "../../compliance/assessment/zig-openssl-fips-qualification.json";
    let ar_dir = root
        .join("compliance/assessment/ckodex-assessment-results-oscal.json")
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("compliance/assessment"));
    let repo_canon = root
        .canonicalize()
        .map_err(|e| format!("canonicalize repo root: {e}"))?;
    let mut ar_verified_resources = BTreeSet::new();
    let mut ar_has_pinned_qualification = false;
    let mut ar_has_pinned_qualification_v101 = false;
    let mut ar_has_pinned_cmvp5596_audit = false;
    let mut ar_has_pinned_zig_ossl_fips = false;
    for res_entry in ar["back-matter"]["resources"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let res_uuid = res_entry["uuid"].as_str().unwrap_or("");
        if !uuid_re.is_match(res_uuid) {
            return Err(format!(
                "assessment-results back-matter resource missing valid UUIDv4: '{res_uuid}'"
            ));
        }
        if !ar_verified_resources.insert(res_uuid.to_string()) {
            return Err(format!(
                "assessment-results duplicate back-matter resource uuid '{res_uuid}'"
            ));
        }
        let rlinks = res_entry["rlinks"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                format!(
                    "assessment-results back-matter resource '{res_uuid}' missing or empty rlinks"
                )
            })?;
        for (idx, rlink) in rlinks.iter().enumerate() {
            let rel_href = rlink["href"].as_str().unwrap_or("").trim();
            if rel_href.is_empty() || rel_href.contains("://") || Path::new(rel_href).is_absolute()
            {
                return Err(format!(
                    "assessment-results back-matter resource '{res_uuid}' rlinks[{idx}] href must be relative offline path, got '{rel_href}'"
                ));
            }
            let target_path = ar_dir.join(rel_href);
            let canon_target = target_path.canonicalize().map_err(|e| {
                format!(
                    "resolve assessment-results evidence '{}' (rlinks[{idx}]): {e}",
                    target_path.display()
                )
            })?;
            if !canon_target.starts_with(&repo_canon) {
                return Err(format!(
                    "assessment-results back-matter rlinks[{idx}] '{rel_href}' escapes repository root"
                ));
            }
            let expected_sha384 = rlink["hashes"]
                .as_array()
                .and_then(|hs| {
                    hs.iter().find(|h| {
                        h["algorithm"]
                            .as_str()
                            .is_some_and(|a| a.eq_ignore_ascii_case("SHA-384"))
                    })
                })
                .and_then(|h| h["value"].as_str())
                .unwrap_or("");
            if expected_sha384.is_empty() {
                return Err(format!(
                    "assessment-results back-matter resource '{res_uuid}' rlinks[{idx}] missing SHA-384 hash pin"
                ));
            }
            let target_bytes = fs::read(&canon_target).map_err(|e| {
                format!(
                    "read assessment-results evidence '{}' (rlinks[{idx}]): {e}",
                    canon_target.display()
                )
            })?;
            let actual_sha384 = crate::sha384_hex(&target_bytes);
            if actual_sha384 != expected_sha384 {
                return Err(format!(
                    "assessment-results evidence SHA-384 mismatch for '{rel_href}' (rlinks[{idx}]): expected {expected_sha384}, got {actual_sha384}"
                ));
            }
            if rel_href == CLOSED_QUALIFICATION_HREF {
                ar_has_pinned_qualification = true;
            }
            if rel_href == QUALIFICATION_V101_HREF {
                ar_has_pinned_qualification_v101 = true;
            }
            if rel_href == CMVP_5596_AUDIT_HREF {
                ar_has_pinned_cmvp5596_audit = true;
            }
            if rel_href == ZIG_OSSL_FIPS_HREF {
                ar_has_pinned_zig_ossl_fips = true;
            }
        }
    }
    if !ar_has_pinned_qualification {
        return Err(format!(
            "assessment-results back-matter missing SHA-384-pinned '{CLOSED_QUALIFICATION_HREF}' for closed {CLOSED_QUALIFICATION_ID}"
        ));
    }
    if !ar_has_pinned_qualification_v101 {
        return Err(format!(
            "assessment-results back-matter missing SHA-384-pinned '{QUALIFICATION_V101_HREF}'"
        ));
    }
    if !ar_has_pinned_cmvp5596_audit {
        return Err(format!(
            "assessment-results back-matter missing SHA-384-pinned '{CMVP_5596_AUDIT_HREF}'"
        ));
    }
    if !ar_has_pinned_zig_ossl_fips {
        return Err(format!(
            "assessment-results back-matter missing SHA-384-pinned '{ZIG_OSSL_FIPS_HREF}'"
        ));
    }

    let mut has_not_satisfied_sc13 = false;
    let mut ar_open_risk_titles: Vec<String> = Vec::new();
    let mut ar_closed_poam05 = false;
    let mut all_ar_obs_uuids: BTreeSet<&str> = BTreeSet::new();
    let mut all_ar_risk_uuids: BTreeSet<&str> = BTreeSet::new();
    let mut ar_findings_by_target: std::collections::BTreeMap<
        String,
        (String, usize, usize, Vec<String>),
    > = std::collections::BTreeMap::new();
    for res in ar["results"]
        .as_array()
        .ok_or_else(|| "assessment-results missing results".to_string())?
    {
        if !res.is_object() {
            return Err("assessment-results entry must be an object".to_string());
        }
        for field in ["observations", "risks", "findings"] {
            if let Some(val) = res.get(field) {
                let arr = val
                    .as_array()
                    .ok_or_else(|| format!("assessment-results '{field}' must be an array"))?;
                if arr.iter().any(|entry| !entry.is_object()) {
                    return Err(format!(
                        "assessment-results '{field}' entries must be objects"
                    ));
                }
            }
        }
        let mut obs_with_evidence = BTreeSet::new();
        let mut obs_uuids: BTreeSet<&str> = BTreeSet::new();
        for o in res["observations"].as_array().into_iter().flatten() {
            let ou = o["uuid"].as_str().unwrap_or("");
            if !uuid_re.is_match(ou) {
                return Err(format!(
                    "assessment-results observation missing valid UUIDv4 'uuid': '{ou}'"
                ));
            }
            if !obs_uuids.insert(ou) {
                return Err(format!(
                    "assessment-results duplicate observation uuid '{ou}'"
                ));
            }
            if !all_ar_obs_uuids.insert(ou) {
                return Err(format!(
                    "assessment-results duplicate observation uuid across results '{ou}'"
                ));
            }
            let evs = if let Some(val) = o.get("relevant-evidence") {
                let arr = val.as_array().ok_or_else(|| {
                    format!("observation '{ou}' 'relevant-evidence' must be an array")
                })?;
                if arr.iter().any(|entry| !entry.is_object()) {
                    return Err(format!(
                        "observation '{ou}' 'relevant-evidence' entries must be objects"
                    ));
                }
                Some(arr)
            } else {
                None
            };
            let mut valid_ev_count = 0usize;
            for ev in evs.into_iter().flatten() {
                let href = ev["href"].as_str().unwrap_or("").trim();
                let fu = href.strip_prefix('#').ok_or_else(|| {
                    format!(
                        "observation '{ou}' relevant-evidence href must be '#<uuid>' fragment, got '{href}'"
                    )
                })?;
                if !uuid_re.is_match(fu) {
                    return Err(format!(
                        "observation '{ou}' relevant-evidence href fragment must be a valid UUIDv4, got '{href}'"
                    ));
                }
                if !ar_verified_resources.contains(fu) {
                    return Err(format!(
                        "observation '{ou}' relevant-evidence href '#{fu}' is not present in SHA-384-verified back-matter.resources"
                    ));
                }
                valid_ev_count += 1;
            }
            if valid_ev_count > 0 {
                obs_with_evidence.insert(ou.to_string());
            }
        }
        let mut open_risk_titles_by_uuid: std::collections::BTreeMap<&str, &str> =
            std::collections::BTreeMap::new();
        let mut risk_uuids: BTreeSet<&str> = BTreeSet::new();
        for r in res["risks"].as_array().into_iter().flatten() {
            let ru = r["uuid"]
                .as_str()
                .filter(|s| uuid_re.is_match(s))
                .ok_or_else(|| "assessment-results risk missing valid UUIDv4 'uuid'".to_string())?;
            if !risk_uuids.insert(ru) {
                return Err(format!("assessment-results duplicate risk uuid '{ru}'"));
            }
            if !all_ar_risk_uuids.insert(ru) {
                return Err(format!(
                    "assessment-results duplicate risk uuid across results '{ru}'"
                ));
            }
            if r["status"].as_str() == Some("open") {
                let title = r["title"].as_str().unwrap_or("");
                open_risk_titles_by_uuid.insert(ru, title);
                if !title.is_empty() {
                    ar_open_risk_titles.push(title.to_string());
                }
            } else if r["status"].as_str() == Some("closed")
                && title_matches_id(r["title"].as_str().unwrap_or(""), CLOSED_QUALIFICATION_ID)
            {
                ar_closed_poam05 = true;
            }
        }
        for f in res["findings"].as_array().into_iter().flatten() {
            let tid = f["target"]["target-id"].as_str().unwrap_or("");
            if tid.is_empty() {
                return Err(
                    "assessment-results finding missing or empty 'target.target-id'".to_string(),
                );
            }
            for field in ["related-observations", "related-risks"] {
                if let Some(val) = f.get(field) {
                    let arr = val.as_array().ok_or_else(|| {
                        format!("assessment-results finding '{tid}' '{field}' must be an array")
                    })?;
                    if arr.iter().any(|entry| !entry.is_object()) {
                        return Err(format!(
                            "assessment-results finding '{tid}' '{field}' entries must be objects"
                        ));
                    }
                }
            }
            let tstate = f["target"]["status"]["state"].as_str().unwrap_or("");
            if tid == "sc-13_obj" && tstate == "not-satisfied" {
                has_not_satisfied_sc13 = true;
            }
            let mut linked_ev_obs = 0usize;
            for ro in f["related-observations"].as_array().into_iter().flatten() {
                let u = ro["observation-uuid"].as_str().unwrap_or("");
                if !obs_uuids.contains(u) {
                    return Err(format!(
                        "assessment-results dangling observation-uuid '{u}'"
                    ));
                }
                if !obs_with_evidence.contains(u) {
                    return Err(format!(
                        "assessment-results finding '{tid}' references observation '{u}' with zero SHA-384-verified relevant-evidence"
                    ));
                }
                linked_ev_obs += 1;
            }
            let mut linked_open_risks = 0usize;
            let mut linked_open_risk_titles = Vec::new();
            for rr in f["related-risks"].as_array().into_iter().flatten() {
                let u = rr["risk-uuid"].as_str().unwrap_or("");
                if !risk_uuids.contains(u) {
                    return Err(format!("assessment-results dangling risk-uuid '{u}'"));
                }
                if let Some(title) = open_risk_titles_by_uuid.get(u) {
                    linked_open_risks += 1;
                    linked_open_risk_titles.push((*title).to_string());
                }
            }
            if ar_findings_by_target
                .insert(
                    tid.to_string(),
                    (
                        tstate.to_string(),
                        linked_ev_obs,
                        linked_open_risks,
                        linked_open_risk_titles,
                    ),
                )
                .is_some()
            {
                return Err(format!(
                    "assessment-results duplicate finding target-id '{tid}'"
                ));
            }
        }
    }
    if !has_not_satisfied_sc13 {
        return Err(
            "assessment-results must truthfully preserve sc-13_obj state='not-satisfied' for open derogation"
                .into(),
        );
    }
    for (cid, ssp_state) in &ssp_control_states {
        let target_id = format!("{cid}_obj");
        let Some((fstate, linked_ev_obs, linked_open_risks, linked_open_risk_titles)) =
            ar_findings_by_target.get(&target_id)
        else {
            return Err(format!(
                "assessment-results missing finding for SSP control '{cid}' (expected target-id '{target_id}')"
            ));
        };
        if ssp_state == "implemented" {
            if fstate != "satisfied" {
                return Err(format!(
                    "SSP control '{cid}' is 'implemented' but finding '{target_id}' is '{fstate}'"
                ));
            }
            if *linked_ev_obs == 0 {
                return Err(format!(
                    "SSP control '{cid}' finding '{target_id}' has zero linked evidence observations"
                ));
            }
        } else if ssp_state == "partial" {
            if fstate != "not-satisfied" {
                return Err(format!(
                    "SSP control '{cid}' is 'partial' but finding '{target_id}' is '{fstate}' (must remain 'not-satisfied')"
                ));
            }
            if *linked_ev_obs == 0 {
                return Err(format!(
                    "SSP control '{cid}' is 'partial' and finding '{target_id}' has zero linked evidence observations"
                ));
            }
            if *linked_open_risks == 0 {
                return Err(format!(
                    "SSP control '{cid}' is 'partial' but finding '{target_id}' links zero open risks"
                ));
            }
            let required_risks: &[&str] = match cid.as_str() {
                "cm-14" => &["POAM-2026-04"],
                "sc-12" => &["POAM-2026-01"],
                "sc-13" => &[
                    "POAM-2026-01",
                    "POAM-2026-02",
                    "POAM-2026-03",
                    "POAM-2026-06",
                ],
                _ => &[],
            };
            for req_risk in required_risks {
                if !linked_open_risk_titles
                    .iter()
                    .any(|t| title_matches_id(t, req_risk))
                {
                    return Err(format!(
                        "SSP partial control '{cid}' finding '{target_id}' must link open risk '{req_risk}'"
                    ));
                }
            }
        }
    }
    for req_id in REQUIRED_OPEN_IDS {
        if !ar_open_risk_titles
            .iter()
            .any(|t| title_matches_id(t, req_id))
        {
            return Err(format!(
                "assessment-results missing open risk entry for '{req_id}'"
            ));
        }
    }
    if !ar_closed_poam05 {
        return Err(format!(
            "assessment-results must record '{CLOSED_QUALIFICATION_ID}' with status='closed'"
        ));
    }

    // 4. POA&M: enforce OSCAL 1.2.3 model (no poam-items[].milestones), open risks & remediations
    let mut p_obs: BTreeSet<&str> = BTreeSet::new();
    if let Some(obs_val) = poam.get("observations") {
        let obs_arr = obs_val
            .as_array()
            .ok_or_else(|| "POA&M 'observations' must be an array".to_string())?;
        for entry in obs_arr {
            if !entry.is_object() {
                return Err("POA&M 'observations' entries must be objects".to_string());
            }
            let ou = entry["uuid"]
                .as_str()
                .filter(|s| uuid_re.is_match(s))
                .ok_or_else(|| "POA&M observation missing valid UUIDv4 'uuid'".to_string())?;
            if !p_obs.insert(ou) {
                return Err(format!("POA&M duplicate observation uuid '{ou}'"));
            }
        }
    }
    let mut p_open_risk_titles: Vec<String> = Vec::new();
    let mut p_open_risk_titles_by_uuid: std::collections::BTreeMap<&str, &str> =
        std::collections::BTreeMap::new();
    let mut p_closed_poam05 = false;
    let mut p_risks: BTreeSet<&str> = BTreeSet::new();
    let poam_risks = poam["risks"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "POA&M missing non-empty 'risks' array".to_string())?;
    for r in poam_risks {
        if !r.is_object() {
            return Err("POA&M 'risks' entries must be objects".to_string());
        }
        let ru = r["uuid"]
            .as_str()
            .filter(|s| uuid_re.is_match(s))
            .ok_or_else(|| "POA&M risk missing valid UUIDv4 'uuid'".to_string())?;
        if !p_risks.insert(ru) {
            return Err(format!("POA&M duplicate risk uuid '{ru}'"));
        }
        if r["status"].as_str() == Some("open") {
            let t = r["title"].as_str().unwrap_or("");
            p_open_risk_titles_by_uuid.insert(ru, t);
            if !t.is_empty() {
                p_open_risk_titles.push(t.to_string());
            }
        } else if r["status"].as_str() == Some("closed")
            && title_matches_id(r["title"].as_str().unwrap_or(""), CLOSED_QUALIFICATION_ID)
        {
            p_closed_poam05 = true;
        }
    }
    for r in poam_risks {
        let rems = r["remediations"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| "POA&M risk missing OSCAL 1.2.3 remediations".to_string())?;
        for rem in rems {
            let tasks = rem["tasks"]
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or_else(|| "POA&M remediation missing milestone tasks".to_string())?;
            for task in tasks {
                if task["type"].as_str() != Some("milestone") {
                    return Err("POA&M remediation task must have type='milestone'".to_string());
                }
                let end = task["timing"]["within-date-range"]["end"]
                    .as_str()
                    .unwrap_or("");
                if end.is_empty() {
                    return Err(
                        "POA&M milestone task missing timing.within-date-range.end".to_string()
                    );
                }
                libdagger_adapters::receipt::parse_rfc3339_utc_seconds(end).map_err(|e| {
                    format!("POA&M milestone task invalid RFC 3339 end '{end}': {e}")
                })?;
            }
        }
    }
    for req_id in REQUIRED_OPEN_IDS {
        if !p_open_risk_titles
            .iter()
            .any(|t| title_matches_id(t, req_id))
        {
            return Err(format!("POA&M missing open risk entry for '{req_id}'"));
        }
    }
    if !p_closed_poam05 {
        return Err(format!(
            "POA&M must record '{CLOSED_QUALIFICATION_ID}' with status='closed'"
        ));
    }
    let risk_id_re = Regex::new(r"\b(?:POAM|DER)-\d{4}-\d{2}\b").map_err(|e| e.to_string())?;
    for title in &ar_open_risk_titles {
        for m in risk_id_re.find_iter(title) {
            let rid = m.as_str();
            if !p_open_risk_titles.iter().any(|t| title_matches_id(t, rid)) {
                return Err(format!(
                    "assessment-results open risk '{rid}' (from '{title}') is missing from POA&M open risks"
                ));
            }
        }
    }
    for (target_id, (_, _, _, linked_titles)) in &ar_findings_by_target {
        for title in linked_titles {
            for m in risk_id_re.find_iter(title) {
                let rid = m.as_str();
                if !p_open_risk_titles.iter().any(|t| title_matches_id(t, rid)) {
                    return Err(format!(
                        "assessment-results finding '{target_id}' references open risk '{rid}' absent from POA&M open risks"
                    ));
                }
            }
        }
    }
    let p_items = poam["poam-items"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "poam missing or empty poam-items".to_string())?;
    let mut covered_open_risk_titles: Vec<String> = Vec::new();
    for item in p_items {
        if item.get("milestones").is_some() {
            return Err(
                "POA&M poam-items must not contain unsupported direct 'milestones' field (use risks[].remediations[].tasks)"
                    .to_string(),
            );
        }
        if let Some(ro_val) = item.get("related-observations") {
            let item_uuid = item["uuid"].as_str().unwrap_or("");
            let ro_arr = ro_val.as_array().ok_or_else(|| {
                format!("POA&M poam-item '{item_uuid}' 'related-observations' must be an array")
            })?;
            for ro in ro_arr {
                if !ro.is_object() {
                    return Err(format!(
                        "POA&M poam-item '{item_uuid}' 'related-observations' entries must be objects"
                    ));
                }
                let u = ro["observation-uuid"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "POA&M poam-item '{item_uuid}' related-observations entry missing valid string observation-uuid"
                        )
                    })?;
                if !p_obs.contains(u) {
                    return Err(format!("POA&M dangling observation-uuid '{u}'"));
                }
            }
        }
        let related_risks = item["related-risks"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                format!(
                    "POA&M poam-item '{}' missing or empty related-risks",
                    item["uuid"].as_str().unwrap_or("")
                )
            })?;
        for rr in related_risks {
            let u = rr["risk-uuid"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!(
                        "POA&M poam-item '{}' related-risks entry missing valid string risk-uuid",
                        item["uuid"].as_str().unwrap_or("")
                    )
                })?;
            if !p_risks.contains(u) {
                return Err(format!("POA&M dangling risk-uuid '{u}'"));
            }
            let Some(title) = p_open_risk_titles_by_uuid.get(u) else {
                return Err(format!(
                    "POA&M poam-item '{}' related-risks references non-open risk-uuid '{u}'",
                    item["uuid"].as_str().unwrap_or("")
                ));
            };
            covered_open_risk_titles.push((*title).to_string());
        }
    }
    for req_id in REQUIRED_OPEN_IDS {
        if !covered_open_risk_titles
            .iter()
            .any(|t| title_matches_id(t, req_id))
        {
            return Err(format!(
                "POA&M poam-items missing coverage for required open risk '{req_id}'"
            ));
        }
    }

    for task in ap["tasks"].as_array().into_iter().flatten() {
        for aa in task["associated-activities"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if aa["subjects"].as_array().is_none_or(Vec::is_empty) {
                return Err(format!(
                    "assessment-plan task '{}' associated-activity '{}' missing required 'subjects'",
                    task["uuid"].as_str().unwrap_or(""),
                    aa["activity-uuid"].as_str().unwrap_or("")
                ));
            }
        }
    }

    println!(
        "OSCAL 1.2.3 CHECK PASSED: documents=7/7, offline_catalog=verified, components=5/5, controls={}/{}, poam_items={}, dangling_refs=0, truthful_derogations=true",
        profile_controls.len(),
        profile_controls.len(),
        p_items.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    fn copy_compliance(dst: &Path) {
        let root = default_repo_root();
        let src = root.join("compliance");
        for (rel, _) in DOCS {
            let s = src.join(rel.strip_prefix("compliance/").unwrap());
            let d = dst.join(rel);
            fs::create_dir_all(d.parent().unwrap()).unwrap();
            fs::copy(s, d).unwrap();
        }
        // Also copy all SHA-384-pinned back-matter evidence files referenced by assessment-results.
        let ar_raw = fs::read_to_string(
            root.join("compliance/assessment/ckodex-assessment-results-oscal.json"),
        )
        .unwrap();
        let ar_val: Value = serde_json::from_str(&ar_raw).unwrap();
        for res in ar_val["assessment-results"]["back-matter"]["resources"]
            .as_array()
            .into_iter()
            .flatten()
        {
            for rlink in res["rlinks"].as_array().into_iter().flatten() {
                if let Some(href) = rlink["href"].as_str() {
                    let rel = href.strip_prefix("../../").unwrap_or(href);
                    let s = root.join(rel);
                    let d = dst.join(rel);
                    fs::create_dir_all(d.parent().unwrap()).unwrap();
                    fs::copy(s, d).unwrap();
                }
            }
        }
    }

    #[test]
    fn oscal_check_rejects_deleted_poam_closed_risk_milestones_and_missing_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-test");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        run(&base).unwrap();

        // 1. Unsupported poam-items[].milestones rejected
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();
        let mut p: Value = serde_json::from_str(&orig_poam).unwrap();
        p["plan-of-action-and-milestones"]["poam-items"][0]["milestones"] = serde_json::json!([]);
        fs::write(&poam_p, serde_json::to_vec(&p).unwrap()).unwrap();
        assert!(run(&base).is_err());

        // 2. Closing a required open risk rejected
        let mut p2: Value = serde_json::from_str(&orig_poam).unwrap();
        p2["plan-of-action-and-milestones"]["risks"][1]["status"] = serde_json::json!("closed");
        fs::write(&poam_p, serde_json::to_vec(&p2).unwrap()).unwrap();
        assert!(run(&base).is_err());

        // 3. Deleting POAM-2026-02 rejected
        let mut p3: Value = serde_json::from_str(&orig_poam).unwrap();
        p3["plan-of-action-and-milestones"]["risks"]
            .as_array_mut()
            .unwrap()
            .retain(|r| !r["title"].as_str().unwrap_or("").contains("POAM-2026-02"));
        fs::write(&poam_p, serde_json::to_vec(&p3).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&poam_p, &orig_poam).unwrap();

        // 4. Flipping sc-13_obj to satisfied rejected
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();
        let mut ar: Value = serde_json::from_str(&orig_ar).unwrap();
        ar["assessment-results"]["results"][0]["findings"][1]["target"]["status"]["state"] =
            serde_json::json!("satisfied");
        fs::write(&ar_p, serde_json::to_vec(&ar).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&ar_p, &orig_ar).unwrap();

        // 5. Removing by-components[].uuid rejected
        let ssp_p = base.join("compliance/ssp/ckodex-dagger-ssp-oscal.json");
        let orig_ssp = fs::read_to_string(&ssp_p).unwrap();
        let mut ssp: Value = serde_json::from_str(&orig_ssp).unwrap();
        ssp["system-security-plan"]["control-implementation"]["implemented-requirements"][0]
            ["by-components"][0]
            .as_object_mut()
            .unwrap()
            .remove("uuid");
        fs::write(&ssp_p, serde_json::to_vec(&ssp).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&ssp_p, &orig_ssp).unwrap();

        // 6. Stripping custom prop 'ns' in component-definition rejected
        let cd_p = base.join("compliance/component-definitions/zones-z0-z4-oscal.json");
        let orig_cd = fs::read_to_string(&cd_p).unwrap();
        let mut cd: Value = serde_json::from_str(&orig_cd).unwrap();
        cd["component-definition"]["components"][0]["props"][0]
            .as_object_mut()
            .unwrap()
            .remove("ns");
        fs::write(&cd_p, serde_json::to_vec(&cd).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&cd_p, &orig_cd).unwrap();

        // 7. Removing assessment-plan associated-activities[].subjects rejected
        let ap_p = base.join("compliance/assessment/ckodex-assessment-plan-oscal.json");
        let orig_ap = fs::read_to_string(&ap_p).unwrap();
        let mut ap: Value = serde_json::from_str(&orig_ap).unwrap();
        ap["assessment-plan"]["tasks"][0]["associated-activities"][0]
            .as_object_mut()
            .unwrap()
            .remove("subjects");
        fs::write(&ap_p, serde_json::to_vec(&ap).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&ap_p, &orig_ap).unwrap();

        // 8. External https:// profile import href rejected (air-gap)
        let prof_p = base.join("compliance/profiles/ckodex-fedramp-high-cnsa2-profile.json");
        let orig_prof = fs::read_to_string(&prof_p).unwrap();
        let mut prof: Value = serde_json::from_str(&orig_prof).unwrap();
        prof["profile"]["imports"][0]["href"] =
            serde_json::json!("https://raw.githubusercontent.com/example/catalog.json");
        fs::write(&prof_p, serde_json::to_vec(&prof).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&prof_p, &orig_prof).unwrap();

        // 9. Tampered offline catalog SHA-384 rejected
        let cat_p = base.join("compliance/catalogs/nist-sp800-53-rev5-subset-oscal.json");
        let orig_cat = fs::read_to_string(&cat_p).unwrap();
        fs::write(&cat_p, format!("{orig_cat}\n")).unwrap();
        assert!(run(&base).is_err());
        fs::write(&cat_p, &orig_cat).unwrap();

        // 10. Deleting an implemented control's finding rejected
        let mut ar_del: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_del["assessment-results"]["results"][0]["findings"]
            .as_array_mut()
            .unwrap()
            .retain(|f| f["target"]["target-id"].as_str() != Some("ac-6_obj"));
        fs::write(&ar_p, serde_json::to_vec(&ar_del).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&ar_p, &orig_ar).unwrap();

        // 11. Stripping relevant-evidence from an observation rejected
        let mut ar_no_ev: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_no_ev["assessment-results"]["results"][0]["observations"][0]
            .as_object_mut()
            .unwrap()
            .remove("relevant-evidence");
        fs::write(&ar_p, serde_json::to_vec(&ar_no_ev).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&ar_p, &orig_ar).unwrap();

        // 12. Tampering with a SHA-384-pinned back-matter evidence file rejected
        let ev_p = base.join("specs/policy/fips_crypto.rego");
        let orig_ev = fs::read_to_string(&ev_p).unwrap();
        fs::write(&ev_p, format!("{orig_ev}\n")).unwrap();
        assert!(run(&base).is_err());
        fs::write(&ev_p, &orig_ev).unwrap();

        // 13. Flipping partial control cm-14 finding to satisfied rejected
        let mut ar_cm14: Value = serde_json::from_str(&orig_ar).unwrap();
        for f in ar_cm14["assessment-results"]["results"][0]["findings"]
            .as_array_mut()
            .unwrap()
        {
            if f["target"]["target-id"].as_str() == Some("cm-14_obj") {
                f["target"]["status"]["state"] = serde_json::json!("satisfied");
            }
        }
        fs::write(&ar_p, serde_json::to_vec(&ar_cm14).unwrap()).unwrap();
        assert!(run(&base).is_err());
        fs::write(&ar_p, &orig_ar).unwrap();

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_d24_rejects_malformed_and_dangling_evidence_hrefs() {
        let base = crate::unique_temp_dir("ckx-oscal-d24");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        // Malformed href without '#' prefix
        let mut ar_bad: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_bad["assessment-results"]["results"][0]["observations"][0]["relevant-evidence"][0]["href"] =
            serde_json::json!("https://example.com/evidence.json");
        fs::write(&ar_p, serde_json::to_vec(&ar_bad).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("must be '#<uuid>' fragment"), "{err}");

        // Valid UUIDv4 fragment absent from back-matter.resources
        let mut ar_dangling: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_dangling["assessment-results"]["results"][0]["observations"][0]["relevant-evidence"]
            [0]["href"] = serde_json::json!("#00000000-0000-4000-8000-000000000099");
        fs::write(&ar_p, serde_json::to_vec(&ar_dangling).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("not present in SHA-384-verified back-matter.resources"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_d25_rejects_duplicate_finding_target_id() {
        let base = crate::unique_temp_dir("ckx-oscal-d25");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_dup: Value = serde_json::from_str(&orig_ar).unwrap();
        let dup_finding = ar_dup["assessment-results"]["results"][0]["findings"][0].clone();
        ar_dup["assessment-results"]["results"][0]["findings"]
            .as_array_mut()
            .unwrap()
            .push(dup_finding);
        fs::write(&ar_p, serde_json::to_vec(&ar_dup).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("duplicate finding target-id"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_d26_rejects_empty_by_components_and_unknown_state() {
        let base = crate::unique_temp_dir("ckx-oscal-d26");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ssp_p = base.join("compliance/ssp/ckodex-dagger-ssp-oscal.json");
        let orig_ssp = fs::read_to_string(&ssp_p).unwrap();

        // Empty by-components array
        let mut ssp_empty: Value = serde_json::from_str(&orig_ssp).unwrap();
        ssp_empty["system-security-plan"]["control-implementation"]["implemented-requirements"]
            [0]["by-components"] = serde_json::json!([]);
        fs::write(&ssp_p, serde_json::to_vec(&ssp_empty).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("missing or empty by-components"), "{err}");

        // Unknown implementation-status.state
        let mut ssp_state: Value = serde_json::from_str(&orig_ssp).unwrap();
        ssp_state["system-security-plan"]["control-implementation"]["implemented-requirements"]
            [0]["by-components"][0]["implementation-status"]["state"] =
            serde_json::json!("planned");
        fs::write(&ssp_p, serde_json::to_vec(&ssp_state).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("disallowed implementation-status.state"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_d27_rejects_partial_control_missing_evidence_or_wrong_poam() {
        let base = crate::unique_temp_dir("ckx-oscal-d27");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        // Partial control (sc-12) missing related-observations
        let mut ar_no_ev: Value = serde_json::from_str(&orig_ar).unwrap();
        for f in ar_no_ev["assessment-results"]["results"][0]["findings"]
            .as_array_mut()
            .unwrap()
        {
            if f["target"]["target-id"].as_str() == Some("sc-12_obj") {
                f["related-observations"] = serde_json::json!([]);
            }
        }
        fs::write(&ar_p, serde_json::to_vec(&ar_no_ev).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("zero linked evidence observations"), "{err}");

        // Partial control (cm-14) linked to wrong POAM (POAM-2026-01 instead of POAM-2026-04)
        let mut ar_wrong_poam: Value = serde_json::from_str(&orig_ar).unwrap();
        for f in ar_wrong_poam["assessment-results"]["results"][0]["findings"]
            .as_array_mut()
            .unwrap()
        {
            if f["target"]["target-id"].as_str() == Some("cm-14_obj") {
                f["related-risks"] = serde_json::json!([
                    { "risk-uuid": "bf6e4ea8-6d8a-4a75-95fb-40c1cf7c2001" }
                ]);
            }
        }
        fs::write(&ar_p, serde_json::to_vec(&ar_wrong_poam).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("must link open risk 'POAM-2026-04'"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_d28_rejects_mismatched_secondary_rlink() {
        let base = crate::unique_temp_dir("ckx-oscal-d28");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_rlink: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_rlink["assessment-results"]["back-matter"]["resources"][0]["rlinks"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "href": "../../specs/policy/fips_crypto.rego",
                "hashes": [{ "algorithm": "SHA-384", "value": "0".repeat(96) }]
            }));
        fs::write(&ar_p, serde_json::to_vec(&ar_rlink).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("rlinks[1]"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_rejects_duplicate_ssp_control_id() {
        let base = crate::unique_temp_dir("ckx-oscal-dup-ssp");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ssp_p = base.join("compliance/ssp/ckodex-dagger-ssp-oscal.json");
        let orig_ssp = fs::read_to_string(&ssp_p).unwrap();

        let mut ssp: Value = serde_json::from_str(&orig_ssp).unwrap();
        let dup_req =
            ssp["system-security-plan"]["control-implementation"]["implemented-requirements"][0]
                .clone();
        ssp["system-security-plan"]["control-implementation"]["implemented-requirements"]
            .as_array_mut()
            .unwrap()
            .push(dup_req);
        fs::write(&ssp_p, serde_json::to_vec(&ssp).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("duplicate implemented-requirement control-id"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_rejects_missing_observation_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-missing-obs-uuid");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar: Value = serde_json::from_str(&orig_ar).unwrap();
        ar["assessment-results"]["results"][0]["observations"][0]
            .as_object_mut()
            .unwrap()
            .remove("uuid");
        fs::write(&ar_p, serde_json::to_vec(&ar).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("observation missing valid UUIDv4 'uuid'"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_rejects_empty_poam_items_and_uncovered_open_risk() {
        let base = crate::unique_temp_dir("ckx-oscal-poam-items");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        // Empty poam-items array rejected
        let mut p_empty: Value = serde_json::from_str(&orig_poam).unwrap();
        p_empty["plan-of-action-and-milestones"]["poam-items"] = serde_json::json!([]);
        fs::write(&poam_p, serde_json::to_vec(&p_empty).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("missing or empty poam-items"), "{err}");

        // Removing a poam-item covering a required open risk (POAM-2026-04) rejected
        let mut p_uncovered: Value = serde_json::from_str(&orig_poam).unwrap();
        p_uncovered["plan-of-action-and-milestones"]["poam-items"]
            .as_array_mut()
            .unwrap()
            .retain(|it| !it["title"].as_str().unwrap_or("").contains("POAM-2026-04"));
        fs::write(&poam_p, serde_json::to_vec(&p_uncovered).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("poam-items missing coverage for required open risk 'POAM-2026-04'"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_rejects_poam_item_missing_or_empty_related_risks() {
        let base = crate::unique_temp_dir("ckx-oscal-poam-related-risks");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        // Missing related-risks rejected
        let mut p_missing: Value = serde_json::from_str(&orig_poam).unwrap();
        p_missing["plan-of-action-and-milestones"]["poam-items"][0]
            .as_object_mut()
            .unwrap()
            .remove("related-risks");
        fs::write(&poam_p, serde_json::to_vec(&p_missing).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("missing or empty related-risks"), "{err}");

        // Empty related-risks array rejected
        let mut p_empty: Value = serde_json::from_str(&orig_poam).unwrap();
        p_empty["plan-of-action-and-milestones"]["poam-items"][0]["related-risks"] =
            serde_json::json!([]);
        fs::write(&poam_p, serde_json::to_vec(&p_empty).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("missing or empty related-risks"), "{err}");

        // Entry missing valid string risk-uuid rejected
        let mut p_bad_entry: Value = serde_json::from_str(&orig_poam).unwrap();
        p_bad_entry["plan-of-action-and-milestones"]["poam-items"][0]["related-risks"] =
            serde_json::json!([{}]);
        fs::write(&poam_p, serde_json::to_vec(&p_bad_entry).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("missing valid string risk-uuid"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_rejects_duplicate_risk_uuids_in_poam_and_assessment_results() {
        let base = crate::unique_temp_dir("ckx-oscal-dup-risk-uuids");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        // Duplicate risk UUID in POA&M rejected
        let mut p_dup: Value = serde_json::from_str(&orig_poam).unwrap();
        let dup_poam_risk = p_dup["plan-of-action-and-milestones"]["risks"][0].clone();
        p_dup["plan-of-action-and-milestones"]["risks"]
            .as_array_mut()
            .unwrap()
            .push(dup_poam_risk);
        fs::write(&poam_p, serde_json::to_vec(&p_dup).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("POA&M duplicate risk uuid"), "{err}");
        fs::write(&poam_p, &orig_poam).unwrap();

        // Duplicate risk UUID in assessment-results rejected
        let mut ar_dup: Value = serde_json::from_str(&orig_ar).unwrap();
        let dup_ar_risk = ar_dup["assessment-results"]["results"][0]["risks"][0].clone();
        ar_dup["assessment-results"]["results"][0]["risks"]
            .as_array_mut()
            .unwrap()
            .push(dup_ar_risk);
        fs::write(&ar_p, serde_json::to_vec(&ar_dup).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results duplicate risk uuid"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_rejects_cross_result_duplicate_risk_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-cross-result-dup-risk");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_cross: Value = serde_json::from_str(&orig_ar).unwrap();
        let dup_risk = ar_cross["assessment-results"]["results"][0]["risks"][0].clone();
        ar_cross["assessment-results"]["results"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "uuid": "00000000-0000-4000-8000-0000000000aa",
                "title": "Second Result",
                "start": "2026-01-01T00:00:00Z",
                "reviewed-controls": { "control-selections": [] },
                "risks": [dup_risk]
            }));
        fs::write(&ar_p, serde_json::to_vec(&ar_cross).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results duplicate risk uuid across results"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_rejects_missing_risk_uuid_in_assessment_results_and_poam() {
        let base = crate::unique_temp_dir("ckx-oscal-missing-risk-uuid");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        // Missing uuid on assessment-results risk rejected
        let mut ar_no_uuid: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_no_uuid["assessment-results"]["results"][0]["risks"][0]
            .as_object_mut()
            .unwrap()
            .remove("uuid");
        fs::write(&ar_p, serde_json::to_vec(&ar_no_uuid).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results risk missing valid UUIDv4 'uuid'"),
            "{err}"
        );
        fs::write(&ar_p, &orig_ar).unwrap();

        // Non-string uuid on assessment-results risk rejected
        let mut ar_bad_uuid: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_bad_uuid["assessment-results"]["results"][0]["risks"][0]["uuid"] =
            serde_json::json!(12345);
        fs::write(&ar_p, serde_json::to_vec(&ar_bad_uuid).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results risk missing valid UUIDv4 'uuid'"),
            "{err}"
        );
        fs::write(&ar_p, &orig_ar).unwrap();

        // Missing uuid on POA&M risk rejected
        let mut poam_no_uuid: Value = serde_json::from_str(&orig_poam).unwrap();
        poam_no_uuid["plan-of-action-and-milestones"]["risks"][0]
            .as_object_mut()
            .unwrap()
            .remove("uuid");
        fs::write(&poam_p, serde_json::to_vec(&poam_no_uuid).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("POA&M risk missing valid UUIDv4 'uuid'"),
            "{err}"
        );
        fs::write(&poam_p, &orig_poam).unwrap();

        // Non-string uuid on POA&M risk rejected
        let mut poam_bad_uuid: Value = serde_json::from_str(&orig_poam).unwrap();
        poam_bad_uuid["plan-of-action-and-milestones"]["risks"][0]["uuid"] =
            serde_json::json!(null);
        fs::write(&poam_p, serde_json::to_vec(&poam_bad_uuid).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("POA&M risk missing valid UUIDv4 'uuid'"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_malformed_non_array_ar_risks() {
        let base = crate::unique_temp_dir("ckx-oscal-non-array-ar-risks");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_bad: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_bad["assessment-results"]["results"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "uuid": "00000000-0000-4000-8000-0000000000bb",
                "title": "Second Result",
                "start": "2026-01-01T00:00:00Z",
                "reviewed-controls": { "control-selections": [] },
                "risks": { "uuid": "00000000-0000-4000-8000-0000000000cc" }
            }));
        fs::write(&ar_p, serde_json::to_vec(&ar_bad).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results 'risks' must be an array"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_malformed_non_array_poam_risks() {
        let base = crate::unique_temp_dir("ckx-oscal-non-array-poam-risks");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        let mut p_bad: Value = serde_json::from_str(&orig_poam).unwrap();
        p_bad["plan-of-action-and-milestones"]["risks"] = serde_json::json!({"bad": true});
        fs::write(&poam_p, serde_json::to_vec(&p_bad).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("POA&M missing non-empty 'risks' array"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_null_ar_risks() {
        let base = crate::unique_temp_dir("ckx-oscal-null-ar-risks");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_bad: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_bad["assessment-results"]["results"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "uuid": "00000000-0000-4000-8000-0000000000dd",
                "title": "Null Risks Result",
                "start": "2026-01-01T00:00:00Z",
                "reviewed-controls": { "control-selections": [] },
                "risks": null
            }));
        fs::write(&ar_p, serde_json::to_vec(&ar_bad).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results 'risks' must be an array"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_non_object_ar_result() {
        let base = crate::unique_temp_dir("ckx-oscal-non-obj-ar-result");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_bad: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_bad["assessment-results"]["results"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("bad"));
        fs::write(&ar_p, serde_json::to_vec(&ar_bad).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results entry must be an object"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_null_poam_observations() {
        let base = crate::unique_temp_dir("ckx-oscal-null-poam-obs");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        let mut p_bad: Value = serde_json::from_str(&orig_poam).unwrap();
        p_bad["plan-of-action-and-milestones"]["observations"] = serde_json::json!(null);
        fs::write(&poam_p, serde_json::to_vec(&p_bad).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("POA&M 'observations' must be an array"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_duplicate_back_matter_resource_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-dup-res-uuid");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_dup: Value = serde_json::from_str(&orig_ar).unwrap();
        let dup_res = ar_dup["assessment-results"]["back-matter"]["resources"][0].clone();
        ar_dup["assessment-results"]["back-matter"]["resources"]
            .as_array_mut()
            .unwrap()
            .push(dup_res);
        fs::write(&ar_p, serde_json::to_vec(&ar_dup).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results duplicate back-matter resource uuid"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_duplicate_observation_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-dup-obs-uuid");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_dup: Value = serde_json::from_str(&orig_ar).unwrap();
        let dup_obs = ar_dup["assessment-results"]["results"][0]["observations"][0].clone();
        ar_dup["assessment-results"]["results"][0]["observations"]
            .as_array_mut()
            .unwrap()
            .push(dup_obs);
        fs::write(&ar_p, serde_json::to_vec(&ar_dup).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results duplicate observation uuid"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_malformed_related_observations() {
        let base = crate::unique_temp_dir("ckx-oscal-bad-rel-obs");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        // Non-array related-observations
        let mut ar_non_arr: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_non_arr["assessment-results"]["results"][0]["findings"][0]["related-observations"] =
            serde_json::json!({"observation-uuid": "00000000-0000-4000-8000-000000000001"});
        fs::write(&ar_p, serde_json::to_vec(&ar_non_arr).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("'related-observations' must be an array"),
            "{err}"
        );

        // Non-object element in related-observations
        let mut ar_non_obj: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_non_obj["assessment-results"]["results"][0]["findings"][0]["related-observations"] =
            serde_json::json!(["not-an-object"]);
        fs::write(&ar_p, serde_json::to_vec(&ar_non_obj).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("'related-observations' entries must be objects"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_empty_finding_target_id() {
        let base = crate::unique_temp_dir("ckx-oscal-empty-target-id");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_empty: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_empty["assessment-results"]["results"][0]["findings"][0]["target"]["target-id"] =
            serde_json::json!("");
        fs::write(&ar_p, serde_json::to_vec(&ar_empty).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results finding missing or empty 'target.target-id'"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_non_string_poam_observation_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-non-str-poam-obs-uuid");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        let mut p_bad: Value = serde_json::from_str(&orig_poam).unwrap();
        p_bad["plan-of-action-and-milestones"]["observations"][0]["uuid"] =
            serde_json::json!(12345);
        fs::write(&poam_p, serde_json::to_vec(&p_bad).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("POA&M observation missing valid UUIDv4 'uuid'"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_cross_result_duplicate_observation_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-cross-res-dup-obs-uuid");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();

        let mut ar_dup: Value = serde_json::from_str(&orig_ar).unwrap();
        let dup_obs = ar_dup["assessment-results"]["results"][0]["observations"][0].clone();
        ar_dup["assessment-results"]["results"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "uuid": "99999999-9999-4999-8999-999999999999",
                "title": "second result",
                "description": "duplicate observation uuid across results",
                "start": "2026-01-01T00:00:00Z",
                "observations": [dup_obs]
            }));
        fs::write(&ar_p, serde_json::to_vec(&ar_dup).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("assessment-results duplicate observation uuid across results"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_duplicate_poam_observation_uuid() {
        let base = crate::unique_temp_dir("ckx-oscal-dup-poam-obs-uuid");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        let mut p_dup: Value = serde_json::from_str(&orig_poam).unwrap();
        let dup_obs = p_dup["plan-of-action-and-milestones"]["observations"][0].clone();
        p_dup["plan-of-action-and-milestones"]["observations"]
            .as_array_mut()
            .unwrap()
            .push(dup_obs);
        fs::write(&poam_p, serde_json::to_vec(&p_dup).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("POA&M duplicate observation uuid"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_malformed_poam_related_observations() {
        let base = crate::unique_temp_dir("ckx-oscal-bad-poam-rel-obs");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();

        // Non-array (null) related-observations
        let mut p_null: Value = serde_json::from_str(&orig_poam).unwrap();
        p_null["plan-of-action-and-milestones"]["poam-items"][0]["related-observations"] =
            serde_json::json!(null);
        fs::write(&poam_p, serde_json::to_vec(&p_null).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("'related-observations' must be an array"),
            "{err}"
        );

        // Non-object entry in related-observations
        let mut p_non_obj: Value = serde_json::from_str(&orig_poam).unwrap();
        p_non_obj["plan-of-action-and-milestones"]["poam-items"][0]["related-observations"] =
            serde_json::json!(["not-an-object"]);
        fs::write(&poam_p, serde_json::to_vec(&p_non_obj).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("'related-observations' entries must be objects"),
            "{err}"
        );

        // Entry with non-string observation-uuid
        let mut p_bad_uuid: Value = serde_json::from_str(&orig_poam).unwrap();
        p_bad_uuid["plan-of-action-and-milestones"]["poam-items"][0]["related-observations"] =
            serde_json::json!([{"observation-uuid": 12345}]);
        fs::write(&poam_p, serde_json::to_vec(&p_bad_uuid).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("related-observations entry missing valid string observation-uuid"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oscal_enforces_closed_poam_2026_05_and_pinned_bare_metal_evidence() {
        let base = crate::unique_temp_dir("ckx-oscal-poam05-closed");
        let _ = fs::remove_dir_all(&base);
        copy_compliance(&base);
        run(&base).unwrap();

        // Reopening POAM-2026-05 in POA&M must fail
        let poam_p = base.join("compliance/assessment/ckodex-poam-oscal.json");
        let orig_poam = fs::read_to_string(&poam_p).unwrap();
        let mut p_open: Value = serde_json::from_str(&orig_poam).unwrap();
        for r in p_open["plan-of-action-and-milestones"]["risks"]
            .as_array_mut()
            .unwrap()
        {
            if r["title"].as_str().unwrap_or("").contains("POAM-2026-05") {
                r["status"] = serde_json::json!("open");
            }
        }
        fs::write(&poam_p, serde_json::to_vec(&p_open).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(err.contains("POAM-2026-05"), "{err}");
        fs::write(&poam_p, &orig_poam).unwrap();

        // Dropping bare-metal-v1.0.0-qualification.json from back-matter must fail
        let ar_p = base.join("compliance/assessment/ckodex-assessment-results-oscal.json");
        let orig_ar = fs::read_to_string(&ar_p).unwrap();
        let mut ar_no_qual: Value = serde_json::from_str(&orig_ar).unwrap();
        ar_no_qual["assessment-results"]["back-matter"]["resources"]
            .as_array_mut()
            .unwrap()
            .retain(|res| {
                !res["rlinks"].as_array().is_some_and(|rs| {
                    rs.iter().any(|r| {
                        r["href"]
                            .as_str()
                            .unwrap_or("")
                            .contains("bare-metal-v1.0.0-qualification.json")
                    })
                })
            });
        fs::write(&ar_p, serde_json::to_vec(&ar_no_qual).unwrap()).unwrap();
        let err = run(&base).unwrap_err();
        assert!(
            err.contains("bare-metal-v1.0.0-qualification.json"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
