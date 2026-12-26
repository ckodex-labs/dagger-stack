# Zone Z4: Hermetic Dagger 1.0 CI Workspace (`ci/`)

This directory defines the Dagger 1.0 workspace (`dagger.toml`, `dagger.lock`) and air-gapped CI modules.

## Ahead-of-Time SDK Generation (`check-generated = true`)

In Dagger 1.0, `dagger-module.toml` modules do **not** run SDK codegen at runtime. Before crossing into the air-gapped enclave:

1. In DMZ staging, run `dagger generate` inside `ci/` to emit `dagger.gen.go` and `internal/dagger/` for each Go-hosted module (`rust-ci`, `zig-ci`).
2. Commit the generated bindings and updated `ci/dagger.lock` to Git.
3. Inside the enclave, `dagger check` enforces `check-generated = true` and fails closed on drift or missing bindings.
