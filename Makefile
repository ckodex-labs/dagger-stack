RELEASE_VERSION ?= $(shell tr -d '[:space:]' < RELEASE_VERSION)
OPA ?= $(shell if [ -x /opt/homebrew/bin/opa ]; then echo /opt/homebrew/bin/opa; else command -v opa; fi)
AIRGAP_OFFLINE ?= $(if $(filter true 1,$(CARGO_NET_OFFLINE)),1,0)
REQUIRE_CARGO_DENY ?= 1
REQUIRE_GITLEAKS ?= 1
SHA384_TOOL ?= $(shell if command -v shasum >/dev/null 2>&1; then echo "shasum -a 384"; elif command -v sha384sum >/dev/null 2>&1; then echo "sha384sum"; fi)
ifeq ($(AIRGAP_OFFLINE),1)
  export CARGO_NET_OFFLINE := true
  CARGO_OFFLINE_FLAG := --offline
  GO_PROXY_ENV := GOPROXY=off
else
  CARGO_OFFLINE_FLAG :=
  GO_PROXY_ENV :=
endif
CKX_VERIFY = cargo run $(CARGO_OFFLINE_FLAG) --locked --quiet --manifest-path ci/ckx-verify/Cargo.toml --
WINDOWS_TARGET ?= x86_64-pc-windows-gnu
WINDOWS_FIPS ?= 0
WINDOWS_PROFILE ?= $(if $(filter 1,$(WINDOWS_FIPS)),release,debug)
WIN_TARGET_DIR ?= $(CURDIR)/.win-target
WIN_OUT_DIR ?= $(CURDIR)/artifacts/windows-x86_64
WIN_CARGO_ENV = AWS_LC_SYS_PREBUILT_NASM=1
WIN_FIPS_FLAGS = $(if $(filter 1,$(WINDOWS_FIPS)),--features fips,)
WIN_CARGO_FLAGS = $(CARGO_OFFLINE_FLAG) --locked --target $(WINDOWS_TARGET) --target-dir $(WIN_TARGET_DIR) $(if $(filter release,$(WINDOWS_PROFILE)),--release,) $(WIN_FIPS_FLAGS)
WIN_PROFILE_DIR = $(if $(filter release,$(WINDOWS_PROFILE)),release,debug)

export CARGO_NET_GIT_FETCH_WITH_CLI := false
export DO_NOT_TRACK := 1
export DOTNET_CLI_TELEMETRY_OPTOUT := 1
export DOTNET_NOLOGO := 1
export SBOM_TOOLS_OFFLINE := 1
AIRGAP_STANDALONE ?= 0
RUST_CORE_WORKSPACES := runtime/rust client-core/rust client-core/codegen/dagger-cabi-gen sdks/rust/dagger-client services/ckodex-gate services/dagger-lb-rs services/ckx-cas-proxy services/ckx-agent-sandbox services/ckx-dagger ci/ssdlc-pipeline ci/ckx-verify sdks/wasm-browser/kernel
RUST_WORKSPACES := $(RUST_CORE_WORKSPACES)

.PHONY: verify lint test-all test-fips scrutiny-bundle publish-audit airgap-bundle test-python-sdk test-csharp-sdk test-blood-sdk build-windows cabi-bundle parity-check parity-live parity-live-python parity-live-csharp parity-sync release-dogfood release-gates freeze-manifest sbom-audit sdk-audit sdk-bench sdk-bench-fips-release sdk-package dogfood-ci module-package rust-qualify clean clean-all

verify:
	cd ci/ckx-verify && cargo build $(CARGO_OFFLINE_FLAG) --locked
	$(CKX_VERIFY) schema-diff-test
	$(CKX_VERIFY) sdk-coverage
	$(CKX_VERIFY) formal
	$(CKX_VERIFY) negative-tamper
	$(CKX_VERIFY) audit-cnsa2
	$(CKX_VERIFY) fips-audit
	$(CKX_VERIFY) slsa-verify
	$(CKX_VERIFY) sbom-audit
	$(CKX_VERIFY) oscal-check
	$(CKX_VERIFY) publish-audit
	$(CKX_VERIFY) zero-debt
	$(CKX_VERIFY) sanity-gates
	(cd specs/proto && buf lint)
	@test -n "$(OPA)" || { echo "ERROR: opa binary not found on PATH or /opt/homebrew/bin/opa" >&2; exit 1; }
	$(OPA) test -v specs/policy
	$(CKX_VERIFY) validate-manifests --strict-enclave-release
	$(CKX_VERIFY) dmz-stage --check --strict-enclave-release
	$(CKX_VERIFY) json-check

lint:
	@for ws in $(RUST_WORKSPACES); do \
		echo "fmt+clippy $$ws"; \
		(cd "$$ws" && cargo fmt --check && cargo clippy $(CARGO_OFFLINE_FLAG) --locked --all-targets -- -D warnings) || exit 1; \
	done
	@if command -v cargo-deny >/dev/null 2>&1; then \
		for ws in $(RUST_WORKSPACES); do \
			echo "cargo-deny $$ws"; \
			(cd "$$ws" && cargo deny $(if $(filter 1,$(AIRGAP_OFFLINE)),--offline,) --locked check --config "$(CURDIR)/deny.toml" advisories bans licenses sources) || exit 1; \
		done; \
	elif [ "$(REQUIRE_CARGO_DENY)" = "1" ]; then \
		echo "ERROR: cargo-deny is required by make lint (set REQUIRE_CARGO_DENY=0 only for bootstrap without cargo-deny)." >&2; \
		exit 1; \
	fi
	@for zp in client-core/zig/libdagger-zig services/dagger-lb-zig sdks/zig; do \
		echo "zig fmt --check $$zp"; \
		(cd "$$zp" && zig fmt --check build.zig src/) || exit 1; \
	done
	@unfmt="$$(gofmt -l sdks/go-purego)"; test -z "$$unfmt" || { echo "gofmt drift: $$unfmt" >&2; exit 1; }
	(cd sdks/go-purego && $(GO_PROXY_ENV) CGO_ENABLED=0 GOWORK=off go vet ./...)
	(cd sdks/go-purego && GOOS=windows GOARCH=amd64 $(GO_PROXY_ENV) CGO_ENABLED=0 GOWORK=off go vet ./...)
	(cd sdks/go-purego && tmpbin="$$(mktemp -t ckx-gopurego-win.XXXXXX)" && trap 'rm -f "$$tmpbin"' EXIT && GOOS=windows GOARCH=amd64 $(GO_PROXY_ENV) CGO_ENABLED=0 GOWORK=off go test -c -o "$$tmpbin" ./...)
	GOPROXY=off CGO_ENABLED=0 GOWORK=off go vet ci/qualify/rust-1.101/custodian-verify.go
	@for f in sdks/wasm-browser/web/dagger-wasm.mjs sdks/wasm-browser/web/cockpit.mjs sdks/wasm-browser/web/test_wasm_browser.mjs; do \
		node --check "$$f" || exit 1; \
	done
	dotnet build sdks/csharp/src/Ckodex.Dagger/Ckodex.Dagger.csproj -c Release --verbosity quiet

test-all: verify lint
	cd runtime/rust && cargo test $(CARGO_OFFLINE_FLAG) --locked
	cd client-core/rust && cargo test $(CARGO_OFFLINE_FLAG) --locked
	cd client-core/rust && cargo build $(CARGO_OFFLINE_FLAG) --locked -p libdagger-ffi --target-dir target-cabi
	cd client-core/codegen/dagger-cabi-gen && cargo test $(CARGO_OFFLINE_FLAG) --locked
	cd client-core/zig/libdagger-zig && zig build && zig build test
	cd sdks/rust/dagger-client && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo test $(CARGO_OFFLINE_FLAG) --locked
	cd sdks/zig && zig build test
	cd sdks/go-purego && $(GO_PROXY_ENV) CGO_ENABLED=0 GOWORK=off DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} go test ./...
	cd sdks/swift && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} swift test --filter testUniversalCabiParityOnRustAndZig
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release
	cd sdks/wasm-browser/kernel && cargo test $(CARGO_OFFLINE_FLAG) --locked && cargo build $(CARGO_OFFLINE_FLAG) --locked --target wasm32-unknown-unknown --release --target-dir target-wasm
	node sdks/wasm-browser/web/test_wasm_browser.mjs
	cd ci/ssdlc-pipeline && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo test $(CARGO_OFFLINE_FLAG) --locked
	cd ci/ckx-verify && cargo test $(CARGO_OFFLINE_FLAG) --locked
	cd services/ckodex-gate && cargo test $(CARGO_OFFLINE_FLAG) --locked && cargo run $(CARGO_OFFLINE_FLAG) --locked -- --self-check
	cd services/dagger-lb-rs && cargo test $(CARGO_OFFLINE_FLAG) --locked && cargo run $(CARGO_OFFLINE_FLAG) --locked -- --self-check
	cd services/ckx-cas-proxy && cargo test $(CARGO_OFFLINE_FLAG) --locked && cargo run $(CARGO_OFFLINE_FLAG) --locked -- --self-check
	cd services/ckx-agent-sandbox && cargo test $(CARGO_OFFLINE_FLAG) --locked && cargo run $(CARGO_OFFLINE_FLAG) --locked -- --self-check
	cd services/ckx-dagger && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo test $(CARGO_OFFLINE_FLAG) --locked && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo run $(CARGO_OFFLINE_FLAG) --locked -- --self-check
	cd services/dagger-lb-zig && zig build && zig build test && ./zig-out/bin/dagger-lb-zig --self-check
	$(MAKE) -C specs/conformance/cabi-harness test-rust test-zig
	@if command -v blood >/dev/null 2>&1 || [ -x "$$HOME/.blood/bin/blood" ]; then \
		$(MAKE) test-blood-sdk; \
	fi

# Blood SDK checks and live Rust/Zig C ABI parity suite
test-blood-sdk:
	@BLOOD_BIN="$$(command -v blood 2>/dev/null || echo "$$HOME/.blood/bin/blood")"; \
	test -x "$$BLOOD_BIN" || { echo "ERROR: blood toolchain not found on PATH or at $$HOME/.blood/bin/blood" >&2; exit 1; }; \
	cd sdks/blood && "$$BLOOD_BIN" check && "$$BLOOD_BIN" lint && DAGGER_REPO_ROOT="$(CURDIR)" DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} "$$BLOOD_BIN" test

# Optional Python user SDK checks (not required by the zero-Python core platform)
test-python-sdk:
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} python3 sdks/python-cffi/test_universal_cabi.py

# Pure-BCL zero-NuGet C# (.NET) SDK regression & adversarial suite
test-csharp-sdk:
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release

# Live FIPS 140-3 (AWS-LC FIPS 4.3.0; NIST CMVP #5596 static, OE applicability under audit) tests and isolated Zig -Dfips=true builds
test-fips:
	cd client-core/rust && cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	cd client-core/rust && cargo build $(CARGO_OFFLINE_FLAG) --locked -p libdagger-ffi --features fips --target-dir target-cabi-fips
	cd sdks/rust/dagger-client && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	@set -eu; \
	fips_lib="$$(find "$(CURDIR)/client-core/rust/target-cabi-fips/debug" -path '*/build/aws-lc-fips-sys/*' -name 'libaws_lc_fips_*_crypto.*' | head -n 1)"; \
	test -n "$$fips_lib" || { echo "ERROR: AWS-LC FIPS crypto library not found under client-core/rust/target-cabi-fips/debug" >&2; exit 1; }; \
	fips_dep_dir="$$(dirname "$$fips_lib")"; \
	if [ "$$(uname -s)" = Darwin ]; then \
		command -v install_name_tool >/dev/null 2>&1 || { echo "ERROR: install_name_tool not found on Darwin" >&2; exit 1; }; \
		dylib="$(CURDIR)/client-core/rust/target-cabi-fips/debug/liblibdagger_ffi.dylib"; \
		cp "$$fips_lib" "$(CURDIR)/client-core/rust/target-cabi-fips/debug/"; \
		if ! rpath_err="$$(install_name_tool -add_rpath @loader_path "$$dylib" 2>&1)"; then \
			case "$$rpath_err" in *"would duplicate path"*) ;; *) echo "ERROR: install_name_tool failed: $$rpath_err" >&2; exit 1 ;; esac; \
		fi; \
		ext=dylib; \
		DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} DYLD_LIBRARY_PATH="$$fips_dep_dir$${DYLD_LIBRARY_PATH:+:$$DYLD_LIBRARY_PATH}" dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release -- --rust-lib "$(CURDIR)/client-core/rust/target-cabi-fips/debug/liblibdagger_ffi.$$ext" --require-live-fips; \
	else \
		ext=so; \
		DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} LD_LIBRARY_PATH="$$fips_dep_dir$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release -- --rust-lib "$(CURDIR)/client-core/rust/target-cabi-fips/debug/liblibdagger_ffi.$$ext" --require-live-fips; \
	fi
	cd services/ckodex-gate && cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	cd services/dagger-lb-rs && cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	cd services/ckx-cas-proxy && cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	cd services/ckx-agent-sandbox && cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	cd services/ckx-dagger && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	cd ci/ssdlc-pipeline && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo test $(CARGO_OFFLINE_FLAG) --locked --features fips
	cd client-core/zig/libdagger-zig && zig build -Dfips=true --prefix zig-out-fips && rm -rf zig-out-fips
	cd services/dagger-lb-zig && zig build -Dfips=true --prefix zig-out-fips && rm -rf zig-out-fips

# Self-contained air-gap assessor evidence bundle (OSCAL 1.2.3 + formal + CBOM + SHA384SUMS)
scrutiny-bundle:
	@test -n "$(SHA384_TOOL)" || { echo "ERROR: neither shasum nor sha384sum found on PATH" >&2; exit 1; }
	$(CKX_VERIFY) evidence-bundle --out artifacts/scrutiny-bundle
	$(CKX_VERIFY) evidence-bundle --verify artifacts/scrutiny-bundle
	(cd artifacts/scrutiny-bundle && $(SHA384_TOOL) -c SHA384SUMS >/dev/null)
	@echo "SCRUTINY BUNDLE VERIFIED -> $(CURDIR)/artifacts/scrutiny-bundle"

# Cross-compile Windows PE32+ binaries (.dll/.a/.exe) via cargo-zigbuild.
# Excludes runtime/rust/ckx-zygote (Linux/Unix-only AF_UNIX OCI runtime shim).
build-windows:
	@command -v cargo-zigbuild >/dev/null 2>&1 || { echo "error: cargo-zigbuild not found on PATH" >&2; exit 1; }
	@command -v zig >/dev/null 2>&1 || { echo "error: zig not found on PATH" >&2; exit 1; }
	@if [ "$(WINDOWS_PROFILE)" = "release" ] && [ "$(WINDOWS_FIPS)" != "1" ]; then \
		echo "error: refusing non-FIPS Windows release build (libdagger_ffi.dll fails closed without FIPS). Pass WINDOWS_FIPS=1 or WINDOWS_PROFILE=debug." >&2; \
		exit 1; \
	fi
	@rm -rf "$(WIN_OUT_DIR)" && mkdir -p "$(WIN_OUT_DIR)"
	cd client-core/rust && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS) -p libdagger-ffi
	cd sdks/rust/dagger-client && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS) --lib
	cd services/ckx-dagger && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	cd services/ckodex-gate && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	cd services/dagger-lb-rs && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	cd services/ckx-cas-proxy && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	cd services/ckx-agent-sandbox && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	cd client-core/codegen/dagger-cabi-gen && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	cd ci/ckx-verify && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	cd ci/ssdlc-pipeline && $(WIN_CARGO_ENV) cargo zigbuild $(WIN_CARGO_FLAGS)
	@for f in libdagger_ffi.dll liblibdagger_ffi.a liblibdagger_ffi.dll.a \
		ckx-dagger.exe ckodex-gate.exe dagger-lb-rs.exe ckx-cas-proxy.exe \
		ckx-agent-sandbox.exe dagger-cabi-gen.exe ckx-verify.exe ckx-release.exe; do \
		cp "$(WIN_TARGET_DIR)/$(WINDOWS_TARGET)/$(WIN_PROFILE_DIR)/$$f" "$(WIN_OUT_DIR)/$$f" || exit 1; \
	done
	@printf '{\n  "target": "%s",\n  "profile": "%s",\n  "fips_enabled": %s,\n  "production_eligible": %s\n}\n' \
		"$(WINDOWS_TARGET)" "$(WIN_PROFILE_DIR)" \
		"$(if $(filter 1,$(WINDOWS_FIPS)),true,false)" \
		"$(if $(filter 1,$(WINDOWS_FIPS)),true,false)" > "$(WIN_OUT_DIR)/BUILD_MODE.json"
	@test -n "$(SHA384_TOOL)" || { echo "ERROR: neither shasum nor sha384sum found on PATH" >&2; exit 1; }
	@(cd "$(WIN_OUT_DIR)" && $(SHA384_TOOL) libdagger_ffi.dll liblibdagger_ffi.a liblibdagger_ffi.dll.a \
		ckx-dagger.exe ckodex-gate.exe dagger-lb-rs.exe ckx-cas-proxy.exe \
		ckx-agent-sandbox.exe dagger-cabi-gen.exe ckx-verify.exe ckx-release.exe BUILD_MODE.json > SHA384SUMS)
	@echo "WINDOWS BUILD COMPLETE ($(WINDOWS_TARGET)/$(WIN_PROFILE_DIR), fips=$(WINDOWS_FIPS)) -> $(WIN_OUT_DIR)"

freeze-manifest:
	$(CKX_VERIFY) formal --freeze-manifest

parity-check:
	$(CKX_VERIFY) parity-sync --check-only --strict-up-to-date

parity-live:
	$(eval PINNED_TAG := $(shell jq -r .upstream_tag specs/upstream/UPSTREAM_PROVENANCE.json))
	@test -n "$(PINNED_TAG)" && test "$(PINNED_TAG)" != "null" || { echo "ERROR: invalid or empty PINNED_TAG in specs/upstream/UPSTREAM_PROVENANCE.json" >&2; exit 1; }
	@test -x ".cache/dagger-$(PINNED_TAG)/dagger" || { echo "ERROR: missing executable .cache/dagger-$(PINNED_TAG)/dagger" >&2; exit 1; }
	cd services/ckx-dagger && cargo build $(CARGO_OFFLINE_FLAG) --locked
	$(MAKE) -C specs/conformance/cabi-harness live-upstream-rust live-upstream-zig
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session ./specs/conformance/cabi-harness/live-upstream-rust
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session ./specs/conformance/cabi-harness/live-upstream-zig
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session sh -c 'cd sdks/go-purego && $(GO_PROXY_ENV) CGO_ENABLED=0 GOWORK=off go test -v -run TestLiveDaggerEngine ./...'
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session sh -c 'cd sdks/swift && swift test --filter testLiveDaggerEngine'
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release -- --live
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session node sdks/wasm-browser/web/test_wasm_browser.mjs --live

parity-live-python:
	$(eval PINNED_TAG := $(shell jq -r .upstream_tag specs/upstream/UPSTREAM_PROVENANCE.json))
	@test -n "$(PINNED_TAG)" && test "$(PINNED_TAG)" != "null" || { echo "ERROR: invalid or empty PINNED_TAG in specs/upstream/UPSTREAM_PROVENANCE.json" >&2; exit 1; }
	@test -x ".cache/dagger-$(PINNED_TAG)/dagger" || { echo "ERROR: missing executable .cache/dagger-$(PINNED_TAG)/dagger" >&2; exit 1; }
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session python3 sdks/python-cffi/test_universal_cabi.py --live

parity-live-csharp:
	$(eval PINNED_TAG := $(shell jq -r .upstream_tag specs/upstream/UPSTREAM_PROVENANCE.json))
	@test -n "$(PINNED_TAG)" && test "$(PINNED_TAG)" != "null" || { echo "ERROR: invalid or empty PINNED_TAG in specs/upstream/UPSTREAM_PROVENANCE.json" >&2; exit 1; }
	@test -x ".cache/dagger-$(PINNED_TAG)/dagger" || { echo "ERROR: missing executable .cache/dagger-$(PINNED_TAG)/dagger" >&2; exit 1; }
	DO_NOT_TRACK=1 EXPECTED_DAGGER_VERSION="$(PINNED_TAG)" .cache/dagger-$(PINNED_TAG)/dagger api with-session dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release -- --live

parity-sync:
	@if [ -z "$(TAG)" ]; then echo "Usage: make parity-sync TAG=v1.0.* [ALLOW_BREAKING=1]"; exit 2; fi
	$(CKX_VERIFY) parity-sync --apply --tag "$(TAG)" $(if $(filter 1,$(ALLOW_BREAKING)),--allow-breaking,)

release-dogfood:
	$(eval PINNED_TAG := $(shell jq -r .upstream_tag specs/upstream/UPSTREAM_PROVENANCE.json))
	@test -n "$(RELEASE_VERSION)" && test "$(RELEASE_VERSION)" != "null" || { echo "ERROR: RELEASE_VERSION is empty or invalid" >&2; exit 1; }
	@test -n "$(PINNED_TAG)" && test "$(PINNED_TAG)" != "null" || { echo "ERROR: invalid or empty PINNED_TAG in specs/upstream/UPSTREAM_PROVENANCE.json" >&2; exit 1; }
	@test -x ".cache/dagger-$(PINNED_TAG)/dagger" || { echo "ERROR: missing executable .cache/dagger-$(PINNED_TAG)/dagger" >&2; exit 1; }
	cd client-core/rust && cargo build $(CARGO_OFFLINE_FLAG) --locked -p libdagger-ffi --features fips --target-dir target-cabi-fips
	cd ci/ssdlc-pipeline && cargo build $(CARGO_OFFLINE_FLAG) --locked --features fips
	DO_NOT_TRACK=1 .cache/dagger-$(PINNED_TAG)/dagger api with-session sh -c 'cd ci/ssdlc-pipeline && cargo run $(CARGO_OFFLINE_FLAG) --locked --features fips -- --repo-root ../.. --out-dir ../../artifacts/release --mode local-dogfood --version "$(RELEASE_VERSION)"'
	@got_ver="$$(jq -r .release_version artifacts/release/release-manifest.json)"; \
	test "$$got_ver" = "$(RELEASE_VERSION)" || { echo "error: release_version mismatch: $$got_ver != $(RELEASE_VERSION)" >&2; exit 1; }; \
	got_fips="$$(jq -r .fips_module_name artifacts/release/release-manifest.json)"; \
	case "$$got_fips" in "AWS-LC FIPS"*) ;; *) echo "error: expected live AWS-LC FIPS in release-manifest.json, got '$$got_fips'" >&2; exit 1;; esac
	@set -eu; \
	fips_lib="$$(find "$(CURDIR)/client-core/rust/target-cabi-fips/debug" -path '*/build/aws-lc-fips-sys/*' -name 'libaws_lc_fips_*_crypto.*' | head -n 1)"; \
	test -n "$$fips_lib" || { echo "ERROR: AWS-LC FIPS crypto library not found under client-core/rust/target-cabi-fips/debug" >&2; exit 1; }; \
	fips_dep_dir="$$(dirname "$$fips_lib")"; \
	if [ "$$(uname -s)" = Darwin ]; then \
		command -v install_name_tool >/dev/null 2>&1 || { echo "ERROR: install_name_tool not found on Darwin" >&2; exit 1; }; \
		dylib="$(CURDIR)/client-core/rust/target-cabi-fips/debug/liblibdagger_ffi.dylib"; \
		cp "$$fips_lib" "$(CURDIR)/client-core/rust/target-cabi-fips/debug/"; \
		if ! rpath_err="$$(install_name_tool -add_rpath @loader_path "$$dylib" 2>&1)"; then \
			case "$$rpath_err" in *"would duplicate path"*) ;; *) echo "ERROR: install_name_tool failed: $$rpath_err" >&2; exit 1 ;; esac; \
		fi; \
		ext=dylib; \
		CKX_RELEASE_BUNDLE_DIR="$(CURDIR)/artifacts/release" DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} DYLD_LIBRARY_PATH="$$fips_dep_dir$${DYLD_LIBRARY_PATH:+:$$DYLD_LIBRARY_PATH}" dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release -- --verify-release --rust-lib "$(CURDIR)/client-core/rust/target-cabi-fips/debug/liblibdagger_ffi.$$ext" --require-live-fips; \
	else \
		ext=so; \
		CKX_RELEASE_BUNDLE_DIR="$(CURDIR)/artifacts/release" DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} LD_LIBRARY_PATH="$$fips_dep_dir$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release -- --verify-release --rust-lib "$(CURDIR)/client-core/rust/target-cabi-fips/debug/liblibdagger_ffi.$$ext" --require-live-fips; \
	fi
	CKX_RELEASE_BUNDLE_DIR="$(CURDIR)/artifacts/release" sh -c 'cd sdks/swift && swift test --filter testVerifyDogfoodedReleaseBundleOnRustAndZig'
	CKX_RELEASE_BUNDLE_DIR="$(CURDIR)/artifacts/release" node sdks/wasm-browser/web/test_wasm_browser.mjs --verify-release

publish-audit:
	@test -n "$(SHA384_TOOL)" || { echo "ERROR: neither shasum nor sha384sum found on PATH" >&2; exit 1; }
	$(CKX_VERIFY) publish-audit --out artifacts/publish-readiness
	(cd artifacts/publish-readiness && $(SHA384_TOOL) -c SHA384SUMS >/dev/null)
	cargo run $(CARGO_OFFLINE_FLAG) --locked --quiet --manifest-path services/ckx-dagger/Cargo.toml -- oras layout-verify --layout artifacts/publish-readiness/oci-layout --json
	@if command -v gitleaks >/dev/null 2>&1; then \
		gitleaks git --no-banner --redact --exit-code 1; \
	elif [ "$(REQUIRE_GITLEAKS)" = "1" ]; then \
		echo "ERROR: gitleaks is required by make publish-audit (set REQUIRE_GITLEAKS=0 only for bootstrap without gitleaks)." >&2; \
		exit 1; \
	fi
	@echo "PUBLISH READINESS AUDIT VERIFIED -> $(CURDIR)/artifacts/publish-readiness"

airgap-bundle:
	@test -n "$(SHA384_TOOL)" || { echo "ERROR: neither shasum nor sha384sum found on PATH" >&2; exit 1; }
	@standalone_flag="$(if $(filter 1,$(AIRGAP_STANDALONE)),--standalone-only,)"; \
	$(CKX_VERIFY) dmz-stage --stage-vendors $$standalone_flag --out artifacts/airgap-bundle/vendors
	(cd artifacts/airgap-bundle/vendors && $(SHA384_TOOL) -c SHA384SUMS >/dev/null)
	@set -eu; \
	tmp_airgap="$$(mktemp -d -t ckx-airgap-proof.XXXXXX)"; \
	trap 'rm -rf "$$tmp_airgap"' EXIT; \
	mkdir -p "$$tmp_airgap/cargo-home" "$$tmp_airgap/gopath" "$$tmp_airgap/gomodcache" "$$tmp_airgap/nuget" "$$tmp_airgap/dotnet"; \
	echo "=== Zero-cache Rust offline proof (client-core/rust) ==="; \
	CARGO_HOME="$$tmp_airgap/cargo-home" CARGO_NET_OFFLINE=true CARGO_NET_GIT_FETCH_WITH_CLI=false cargo check --offline --locked --manifest-path client-core/rust/Cargo.toml --config "$(CURDIR)/artifacts/airgap-bundle/vendors/vendor-rust/client-core__rust.cargo-config.toml" --target-dir "$$tmp_airgap/target-core"; \
	echo "=== Zero-cache Rust offline proof (sdks/rust/dagger-client) ==="; \
	CARGO_HOME="$$tmp_airgap/cargo-home" CARGO_NET_OFFLINE=true CARGO_NET_GIT_FETCH_WITH_CLI=false DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo test --offline --locked --lib --manifest-path sdks/rust/dagger-client/Cargo.toml --config "$(CURDIR)/artifacts/airgap-bundle/vendors/vendor-rust/sdks__rust__dagger-client.cargo-config.toml" --target-dir "$$tmp_airgap/target-sdk"; \
	echo "=== Zero-cache Go offline vendor proof (sdks/go-purego) ==="; \
	(cd artifacts/airgap-bundle/vendors/vendor-go/go-purego && GOPATH="$$tmp_airgap/gopath" GOMODCACHE="$$tmp_airgap/gomodcache" GOPROXY=off CGO_ENABLED=0 GOWORK=off go vet -mod=vendor ./... && GOPATH="$$tmp_airgap/gopath" GOMODCACHE="$$tmp_airgap/gomodcache" GOPROXY=off CGO_ENABLED=0 GOWORK=off go test -mod=vendor -c -o "$$tmp_airgap/gopurego.test" ./...); \
	echo "=== Zero-cache C# offline proof (sdks/csharp) ==="; \
	NUGET_PACKAGES="$$tmp_airgap/nuget" DOTNET_CLI_HOME="$$tmp_airgap/dotnet" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet build sdks/csharp/src/Ckodex.Dagger/Ckodex.Dagger.csproj -c Release -p:RestoreSources="" --verbosity quiet
	@echo "AIRGAP BUNDLE & ZERO-CACHE PROOF VERIFIED -> $(CURDIR)/artifacts/airgap-bundle/vendors"

release-gates: test-all test-fips sdk-audit sdk-package dogfood-ci module-package scrutiny-bundle publish-audit release-dogfood build-windows

sbom-audit:
	$(CKX_VERIFY) sbom-audit

sdk-audit:
	$(CKX_VERIFY) sdk-audit

sdk-bench:
	FIPS=$${FIPS:-0} sh ci/bench/run-sdk-benchmarks.sh $$([ "$${FIPS:-0}" = "1" ] || echo --non-fips-dev)

sdk-bench-fips-release:
	BUILD_PROFILE=release FIPS=1 RUST_ONLY=$${RUST_ONLY:-1} OUT_JSON=ci/bench/results/sdk-benchmarks-fips-release.json sh ci/bench/run-sdk-benchmarks.sh

sdk-package:
	@test -n "$(SHA384_TOOL)" || { echo "ERROR: neither shasum nor sha384sum found on PATH" >&2; exit 1; }
	$(CKX_VERIFY) sdk-package --out artifacts/sdk-packages && $(CKX_VERIFY) sdk-package --verify artifacts/sdk-packages && (cd artifacts/sdk-packages && $(SHA384_TOOL) -c SHA384SUMS >/dev/null)

cabi-bundle:
	@test -n "$(SHA384_TOOL)" || { echo "ERROR: neither shasum nor sha384sum found on PATH" >&2; exit 1; }
	cd client-core/rust && cargo build $(CARGO_OFFLINE_FLAG) --locked -p libdagger-ffi --target-dir target-cabi
	cd client-core/zig/libdagger-zig && zig build
	@set -eu; \
	os="$$(uname -s)"; \
	if [ "$$os" = "Linux" ]; then \
		plat="linux-x86_64"; \
		mkdir -p artifacts/soname/rust artifacts/soname/zig; \
		sh client-core/conformance/link-linux-soname.sh --archive client-core/rust/target-cabi/debug/liblibdagger_ffi.a --map specs/abi/libdagger.map --out artifacts/soname/rust/libdagger.so.1 --extra-ldflags "-lpthread -lm -ldl -lgcc_s"; \
		sh client-core/conformance/link-linux-soname.sh --archive client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.a --map specs/abi/libdagger.map --out artifacts/soname/zig/libdagger.so.1 --extra-ldflags "-lssl -lcrypto -lpthread -lm -ldl"; \
		$(CKX_VERIFY) cabi-bundle --platform "$$plat" --rust-dir client-core/rust/target-cabi/debug --rust-soname artifacts/soname/rust/libdagger.so.1 --zig-dir client-core/zig/libdagger-zig/zig-out/lib --zig-soname artifacts/soname/zig/libdagger.so.1 --out "artifacts/cabi-$$plat"; \
		$(CKX_VERIFY) cabi-bundle --platform "$$plat" --verify "artifacts/cabi-$$plat"; \
		(cd "artifacts/cabi-$$plat" && $(SHA384_TOOL) -c SHA384SUMS >/dev/null); \
	elif [ "$$os" = "Darwin" ]; then \
		plat="darwin-arm64"; \
		$(CKX_VERIFY) cabi-bundle --platform "$$plat" --rust-dir client-core/rust/target-cabi/debug --zig-dir client-core/zig/libdagger-zig/zig-out/lib --out "artifacts/cabi-$$plat"; \
		$(CKX_VERIFY) cabi-bundle --platform "$$plat" --verify "artifacts/cabi-$$plat"; \
		(cd "artifacts/cabi-$$plat" && $(SHA384_TOOL) -c SHA384SUMS >/dev/null); \
	else \
		echo "ERROR: unsupported host OS '$$os' for make cabi-bundle (use ckx-verify cabi-bundle --platform windows-x86_64 on Windows)" >&2; \
		exit 2; \
	fi

dogfood-ci:
	cd ci/ssdlc-pipeline && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} cargo run $(CARGO_OFFLINE_FLAG) --locked -- lifecycle --repo-root ../.. --out-dir ../../artifacts/dogfood-ci --offline-loopback
	cargo run $(CARGO_OFFLINE_FLAG) --locked --quiet --manifest-path services/ckx-dagger/Cargo.toml -- oras layout-verify --layout artifacts/dogfood-ci/oci-layout --json

module-package:
	cd client-core/rust && cargo build $(CARGO_OFFLINE_FLAG) --locked -p libdagger-ffi --target-dir target-cabi
	cd client-core/zig/libdagger-zig && zig build
	cd sdks/wasm-browser/kernel && cargo build $(CARGO_OFFLINE_FLAG) --locked --target wasm32-unknown-unknown --release --target-dir target-wasm
	@test -n "$(SHA384_TOOL)" || { echo "ERROR: neither shasum nor sha384sum found on PATH" >&2; exit 1; }
	$(CKX_VERIFY) module-package --out artifacts/module-catalog
	$(CKX_VERIFY) module-package --verify artifacts/module-catalog
	(cd artifacts/module-catalog && $(SHA384_TOOL) -c SHA384SUMS >/dev/null)
	cargo run $(CARGO_OFFLINE_FLAG) --locked --quiet --manifest-path services/ckx-dagger/Cargo.toml -- oras layout-verify --layout artifacts/module-catalog/oci-layout --json

rust-qualify:
	sh ci/qualify/rust-1.101/run-qualification.sh && (cd ci/qualify/rust-1.101 && GOPROXY=off CGO_ENABLED=0 GOWORK=off go run custodian-verify.go --repo-root ../../..)

clean:
	$(MAKE) -C specs/conformance/cabi-harness clean

clean-all: clean
	rm -rf artifacts .win-target client-core/rust/target-cabi client-core/rust/target-cabi-fips sdks/wasm-browser/kernel/target-wasm
	@for ws in $(RUST_WORKSPACES); do rm -rf "$$ws/target"; done
	rm -rf client-core/zig/libdagger-zig/.zig-cache client-core/zig/libdagger-zig/zig-out client-core/zig/libdagger-zig/zig-out-fips
	rm -rf sdks/zig/.zig-cache sdks/zig/zig-out
	rm -rf services/dagger-lb-zig/.zig-cache services/dagger-lb-zig/zig-out services/dagger-lb-zig/zig-out-fips
	rm -rf sdks/csharp/src/Ckodex.Dagger/bin sdks/csharp/src/Ckodex.Dagger/obj sdks/csharp/tests/Ckodex.Dagger.Tests/bin sdks/csharp/tests/Ckodex.Dagger.Tests/obj
	rm -rf sdks/swift/.build
