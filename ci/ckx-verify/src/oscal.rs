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
            let rlink = res["rlinks"]
                .as_array()
                .and_then(|a| a.first())
                .ok_or_else(|| {
                    format!("profile back-matter resource '{frag_uuid}' missing rlinks[0]")
                })?;
            let rel_href = rlink["href"].as_str().unwrap_or("").trim();
            if rel_href.is_empty() || rel_href.contains("://") || Path::new(rel_href).is_absolute()
            {
                return Err(format!(
                    "profile back-matter rlink href must be relative offline path, got '{rel_href}'"
                ));
            }
            let target_path = profile_dir.join(rel_href);
            let canon_target = target_path.canonicalize().map_err(|e| {
                format!(
                    "resolve offline profile catalog '{}': {e}",
                    target_path.display()
                )
            })?;
            if !canon_target.starts_with(&compliance_root) {
                return Err(format!(
                    "profile back-matter rlink '{rel_href}' escapes compliance directory"
                ));
            }
            let target_bytes = fs::read(&canon_target).map_err(|e| {
                format!(
                    "read offline profile catalog '{}': {e}",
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
                    "profile back-matter resource '{frag_uuid}' missing SHA-384 hash pin"
                ));
            }
            let actual_sha384 = crate::sha384_hex(&target_bytes);
            if actual_sha384 != expected_sha384 {
                return Err(format!(
                    "offline catalog SHA-384 mismatch for '{rel_href}': expected {expected_sha384}, got {actual_sha384}"
                ));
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
    for req in ssp["control-implementation"]["implemented-requirements"]
        .as_array()
        .ok_or_else(|| "SSP missing control-implementation.implemented-requirements".to_string())?
    {
        let cid = req["control-id"].as_str().unwrap_or("");
        ssp_controls.insert(cid.to_string());
        let bcs = req["by-components"]
            .as_array()
            .ok_or_else(|| format!("SSP control '{cid}' missing by-components"))?;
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
            if cid == "cm-14"
                && bc["implementation-status"]["state"].as_str() == Some("implemented")
            {
                return Err(
                    "SSP control 'cm-14' must remain 'partial' until registry-side ML-DSA-87 image signature enforcement is verified"
                        .to_string(),
                );
            }
        }
    }
    let missing: Vec<_> = profile_controls
        .difference(&ssp_controls)
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(format!("SSP missing profile controls: {missing:?}"));
    }

    // 3. Assessment results: resolve observation/risk UUIDs and pin required open derogations
    const REQUIRED_OPEN_IDS: &[&str] = &[
        "DER-2026-01",
        "POAM-2026-02",
        "POAM-2026-03",
        "POAM-2026-04",
    ];
    let mut has_not_satisfied_sc13 = false;
    let mut ar_open_risk_titles: Vec<String> = Vec::new();
    for res in ar["results"]
        .as_array()
        .ok_or_else(|| "assessment-results missing results".to_string())?
    {
        let obs_uuids: BTreeSet<&str> = res["observations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o["uuid"].as_str())
            .collect();
        let risk_uuids: BTreeSet<&str> = res["risks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                if r["status"].as_str() == Some("open")
                    && let Some(t) = r["title"].as_str()
                {
                    ar_open_risk_titles.push(t.to_string());
                }
                r["uuid"].as_str()
            })
            .collect();
        for f in res["findings"].as_array().into_iter().flatten() {
            if f["target"]["target-id"].as_str() == Some("sc-13_obj")
                && f["target"]["status"]["state"].as_str() == Some("not-satisfied")
            {
                has_not_satisfied_sc13 = true;
            }
            for ro in f["related-observations"].as_array().into_iter().flatten() {
                let u = ro["observation-uuid"].as_str().unwrap_or("");
                if !obs_uuids.contains(u) {
                    return Err(format!(
                        "assessment-results dangling observation-uuid '{u}'"
                    ));
                }
            }
            for rr in f["related-risks"].as_array().into_iter().flatten() {
                let u = rr["risk-uuid"].as_str().unwrap_or("");
                if !risk_uuids.contains(u) {
                    return Err(format!("assessment-results dangling risk-uuid '{u}'"));
                }
            }
        }
    }
    if !has_not_satisfied_sc13 {
        return Err(
            "assessment-results must truthfully preserve sc-13_obj state='not-satisfied' for open derogation"
                .into(),
        );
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

    // 4. POA&M: enforce OSCAL 1.2.3 model (no poam-items[].milestones), open risks & remediations
    let p_obs: BTreeSet<&str> = poam["observations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["uuid"].as_str())
        .collect();
    let mut p_open_risk_titles: Vec<String> = Vec::new();
    let p_risks: BTreeSet<&str> = poam["risks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            if r["status"].as_str() == Some("open")
                && let Some(t) = r["title"].as_str()
            {
                p_open_risk_titles.push(t.to_string());
            }
            r["uuid"].as_str()
        })
        .collect();
    for r in poam["risks"].as_array().into_iter().flatten() {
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
    let p_items = poam["poam-items"]
        .as_array()
        .ok_or_else(|| "poam missing poam-items".to_string())?;
    for item in p_items {
        if item.get("milestones").is_some() {
            return Err(
                "POA&M poam-items must not contain unsupported direct 'milestones' field (use risks[].remediations[].tasks)"
                    .to_string(),
            );
        }
        for ro in item["related-observations"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let u = ro["observation-uuid"].as_str().unwrap_or("");
            if !p_obs.contains(u) {
                return Err(format!("POA&M dangling observation-uuid '{u}'"));
            }
        }
        for rr in item["related-risks"].as_array().into_iter().flatten() {
            let u = rr["risk-uuid"].as_str().unwrap_or("");
            if !p_risks.contains(u) {
                return Err(format!("POA&M dangling risk-uuid '{u}'"));
            }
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
        let src = default_repo_root().join("compliance");
        for (rel, _) in DOCS {
            let s = src.join(rel.strip_prefix("compliance/").unwrap());
            let d = dst.join(rel);
            fs::create_dir_all(d.parent().unwrap()).unwrap();
            fs::copy(s, d).unwrap();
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

        let _ = fs::remove_dir_all(&base);
    }
}
