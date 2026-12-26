# verify-parity (Gate G2 / G3 Module Spec)

Executes `specs/conformance/cabi-harness` against both `libdagger-rs.so` and `libdagger-zig.so`, runs `buf lint` + `buf breaking`, runs `opa test specs/policy`, and executes `oci-cve-regressions` + golden Rendezvous hash checks across `dagger-lb-rs` and `dagger-lb-zig`.
