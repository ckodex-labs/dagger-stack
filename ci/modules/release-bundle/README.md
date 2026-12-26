# release-bundle (Gate G1 / G5 Module Spec)

Generates dual SBOMs (`spdx-2.3` via `cargo-sbom`/`osv-scalibr` and `cyclonedx-1.7` via `cdxgen --spec-version 1.7` with CBOM/PQC support), validates them offline via `sbom-tools --offline validate --standard cnsa2,pqc,cisa-2026,ntia,ssdf -o oscal-json` (emitting OSCAL v1.2.3 `assessment-results`), checks `quality --profile cbom --min-score 85`, emits DSSE SLSA v1.0 provenance signed via Private Sigstore (`Fulcio` + `Rekor v2` + mTLS `TSA`) + `ML-DSA-87` CKODEX receipt, and attaches artifacts as OCI 1.1 Referrers.
