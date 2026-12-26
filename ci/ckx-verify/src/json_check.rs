//! Validates every JSON file under `specs/`, `deploy/`, `compliance/`, and `third_party/`.

use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::{rel_posix, walk_files};

pub fn run(root: &Path) -> Result<usize, String> {
    let mut files = Vec::new();
    for sub in ["specs", "deploy", "compliance", "third_party"] {
        walk_files(&root.join(sub), &[], &mut files)?;
    }
    let mut count = 0usize;
    for p in files {
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&p)
            .map_err(|e| format!("JSON CHECK read '{}': {e}", rel_posix(root, &p)))?;
        let _: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("JSON CHECK parse '{}': {e}", rel_posix(root, &p)))?;
        count += 1;
    }
    println!("JSON VALIDATION PASSED: files={count}");
    Ok(count)
}
