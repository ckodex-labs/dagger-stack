# Native `dagger check` + `Changeset` Governance Blueprint

This blueprint defines how CKODEX integrates Dagger `v1.0.0-beta.32` native `Check` and `Changeset` primitives across Trust Zones `Z0`–`Z4` without sacrificing immutability or CNSA 2.0 assurance.

## 1. Zone `Z0` Protection via `Changeset`

Every PR and automated agent patch is materialized as a Dagger `Changeset` (`Directory.changes(from:)` or `Workspace.changeset()`) and evaluated before merge or promotion:

1. **Path Normalization & Traversal Quarantine:** Empty paths, leading `/`, `\`, NUL, and `..` segments trigger immediate `LifecycleState::Quarantined` with `AntiRelationKind::Attacks`.
2. **Frozen Zone `Z0` Guard:** Any `added_paths`, `modified_paths`, or `removed_paths` entry matching a key in `specs/formal/manifest.sha384.json` fails closed with `frozen_zone_violation = true` and `FROZEN_ZONE_Z0_MUTATION`.
3. **Merge Conflict Discipline:** `withChangeset(onConflict:)` MUST use `FAIL_EARLY` or `FAIL`; silent conflict overrides are rejected.
4. **Canonical Commitment:** `changeset_digest_sha384` binds sorted `A:`/`M:`/`R:` path lines plus `patch_sha384` using FIPS 180-4 SHA-384.

## 2. Hard-Invariant Dominance in `dagger check`

All CI module checks and integrity gates report `DaggerCheckOutcome`:

- **Required Checks (`required: true`):** `z0-manifest-integrity` plus one check per registered module in `ci/dagger.toml` (`rust-ci`, `zig-ci`, `build-fips`, `verify-parity`, `release-bundle`, `parity-watch`). Any required failure forces `passed = false`, `Valence::Negative`, `Coherence::Decoherent`.
- **Optional Checks (`required: false`):** Informational/benchmark checks. Optional-only failures yield `passed = true` with truthful `Valence::Mixed`, `Coherence::Partial` (never silently converted to `Coherent`).

## 3. CLI & SDK Entry Points

- **Local/CI CLI:**
  ```sh
  ckx-dagger check --repo-root . --json
  ckx-dagger changeset check --changeset-file patch.json --manifest specs/formal/manifest.sha384.json --json
  ```
- **Rust SDK (`sdks/rust/dagger-client`):**
  ```rust
  let cs = client.dag().directory().changes("dir-base").filter(&["services/**"], &["target/"]);
  let ok = Check::from_root(&client, "z0-manifest-integrity").pass()?;
  ```
- **gRPC Contract:** `specs/proto/ckx/check/v1/check.proto` (`ckx.check.v1.CheckGovernanceService`).
