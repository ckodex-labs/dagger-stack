# build-fips (Gate G0 / G4 Module Spec)

Builds AWS-LC FIPS v3 (CMVP #5314, verified via `inject_hash.go` HMAC ELF section patching) and compiles the Dagger 1.0 Engine & CLI from source with `Go 1.26+` (`GOFIPS140=v1.26.0`, runtime `GODEBUG=fips140=only`) inside a zero-egress container.
