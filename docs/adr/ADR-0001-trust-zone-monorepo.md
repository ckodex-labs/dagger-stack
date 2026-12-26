# ADR-0001: Trust-Zone Partitioned Monorepo (`Z0`–`Z4`)

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Combining C ABI contracts, privileged OCI container runtime code (`ckx-container`), audited FIPS 140-3 client cryptography (`libdagger`), polyglot SDKs, L7 load balancers, and Kubernetes GitOps in a flat monorepo risks FIPS audit blast-radius expansion, CODEOWNERS privilege collapse, and behavioral drift between Rust and Zig mirrors.

## Decision

Partition the single repository into five strict Trust Zones (`Z0`–`Z4`) governed by `compliance/repo-manifest.yaml`, `CODEOWNERS`, per-zone SPIFFE signing identities, and non-bypassable OPA/Rego acyclic dependency rules (`specs/policy/zone_boundaries.rego`).

## Consequences

- Changes to `Z3` (`sdks/`, `services/`) cannot import `Z1` (`runtime/`) or alter `Z2` (`client-core/`) FIPS binaries.
- `Z0` (`specs/`) acts as the single normative contract driving both Rust and Zig conformance suites.
