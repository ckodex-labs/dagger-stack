package main

import (
	"context"
	"dagger/build-fips/internal/dagger"
	"fmt"
	"regexp"
	"strings"
)

var (
	validImageRefRe        = regexp.MustCompile(`^[^@\s[:cntrl:]-][^@\s[:cntrl:]]*@sha256:[0-9a-f]{64}$`)
	validSourceDateEpochRe = regexp.MustCompile(`^[0-9]{1,12}$`)
	validGoArch            = map[string]bool{
		"amd64": true,
		"arm64": true,
	}
)

func validateImageRef(ref string) error {
	if !validImageRefRe.MatchString(ref) || strings.Contains(ref, "..") {
		return fmt.Errorf("invalid digest-pinned image reference %q", ref)
	}
	return nil
}

func validateSourceDateEpoch(epoch string) error {
	if !validSourceDateEpochRe.MatchString(epoch) {
		return fmt.Errorf("invalid SOURCE_DATE_EPOCH %q", epoch)
	}
	return nil
}

func validateGoArch(goarch string) error {
	if !validGoArch[goarch] {
		return fmt.Errorf("unsupported GOARCH %q (must be amd64 or arm64)", goarch)
	}
	return nil
}

func validateModuleConfig(toolchainImage, sourceDateEpoch string) error {
	if err := validateImageRef(toolchainImage); err != nil {
		return err
	}
	return validateSourceDateEpoch(sourceDateEpoch)
}

// BuildFips compiles FIPS 140-3 Go engines (GOFIPS140=v1.26.0), Zone Z2 C11 ABI shared
// libraries (libdagger_ffi + libdagger_zig), and Zone Z3 services strictly offline.
type BuildFips struct {
	Source          *dagger.Directory
	ToolchainImage  string
	SourceDateEpoch string
}

// New binds the workspace with tight source exclusions matching dagger.toml.
func New(
	ws *dagger.Workspace,
	// Digest-pinned internal FIPS builder image containing Go 1.27+, Rust, and Zig 0.17.1
	// +default="registry.internal.corp/toolchains/fips-builder:1.0.0@sha256:d652e8f46cb1ba8a6e3fd9c48500e88f7e82d8aa4b5a1e10da9f8a950d0b6c7f"
	toolchainImage string,
	// Deterministic UNIX epoch for reproducible binaries
	// +default="1735689600"
	sourceDateEpoch string,
) (*BuildFips, error) {
	if err := validateModuleConfig(toolchainImage, sourceDateEpoch); err != nil {
		return nil, err
	}
	return &BuildFips{
		Source: ws.Directory("/", dagger.WorkspaceDirectoryOpts{
			Exclude: []string{
				"target/",
				".zig-cache/",
				"zig-out/",
				".git/",
				"artifacts/",
			},
			Gitignore: true,
		}),
		ToolchainImage:  toolchainImage,
		SourceDateEpoch: sourceDateEpoch,
	}, nil
}

func (m *BuildFips) baseEnv(internalCA *dagger.File) *dagger.Container {
	ctr := dag.Container().
		From(m.ToolchainImage).
		WithWorkdir("/src").
		WithDirectory("/src", m.Source).
		WithEnvVariable("CARGO_NET_OFFLINE", "true").
		WithEnvVariable("CARGO_NET_GIT_FETCH_WITH_CLI", "false").
		WithEnvVariable("GOPROXY", "off").
		WithEnvVariable("DO_NOT_TRACK", "1").
		WithEnvVariable("SOURCE_DATE_EPOCH", m.SourceDateEpoch)

	if internalCA != nil {
		ctr = ctr.
			WithFile("/usr/local/share/ca-certificates/corp-ca.crt", internalCA).
			WithExec([]string{"update-ca-certificates"}).
			WithEnvVariable("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
	}
	return ctr
}

// BuildFipsEngine cross-compiles an air-gapped Go FIPS 140-3 Dagger Engine binary (GOFIPS140=v1.26.0).
func (m *BuildFips) BuildFipsEngine(
	ctx context.Context,
	engineSource *dagger.Directory,
	// +default="amd64"
	goarch string,
	// +optional
	internalCA *dagger.File,
) (*dagger.File, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch); err != nil {
		return nil, err
	}
	if err := validateGoArch(goarch); err != nil {
		return nil, err
	}
	return m.baseEnv(internalCA).
		WithWorkdir("/engine").
		WithDirectory("/engine", engineSource).
		WithEnvVariable("CGO_ENABLED", "0").
		WithEnvVariable("GOOS", "linux").
		WithEnvVariable("GOARCH", goarch).
		WithEnvVariable("GOFIPS140", "v1.26.0").
		WithEnvVariable("GODEBUG", "fips140=only").
		WithExec([]string{"go", "build", "-trimpath", "-o", "/out/dagger-engine", "./cmd/engine"}).
		File("/out/dagger-engine"), nil
}

const copyCabiLibsCmd = "set -eu; mkdir -p /out && cp client-core/rust/target/release/liblibdagger_ffi.* client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.* /out/ && find client-core/rust/target/release -path '*/build/aws-lc-fips-sys*' -name 'libaws_lc_fips_*_crypto.*' -exec cp {} /out/ \\;"

// BuildCabiLibs compiles both Zone Z2 Rust (`libdagger-ffi`) and Zig (`libdagger-zig`) C11 ABI libraries offline.
func (m *BuildFips) BuildCabiLibs(
	ctx context.Context,
	// +optional
	internalCA *dagger.File,
) (*dagger.Directory, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch); err != nil {
		return nil, err
	}
	return m.baseEnv(internalCA).
		WithMountedCache("/src/client-core/rust/target", dag.CacheVolume("fips-cabi-rust-target-v1"), dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeLocked,
		}).
		WithExec([]string{"cargo", "build", "--release", "--offline", "--locked", "--manifest-path", "client-core/rust/Cargo.toml", "-p", "libdagger-ffi", "--features", "fips"}).
		WithExec([]string{"sh", "-c", "set -eu; cd client-core/zig/libdagger-zig && zig build -Doptimize=ReleaseSafe -Dfips=true"}).
		WithExec([]string{"sh", "-c", copyCabiLibsCmd}).
		Directory("/out"), nil
}

// BuildServices builds the Zone Z3 hardened L7 proxies (`dagger-lb-rs`, `dagger-lb-zig`,
// `ckx-cas-proxy`), admission sidecar (`ckodex-gate`), governed sandbox (`ckx-agent-sandbox`),
// and unified CLI (`ckx-dagger`).
func (m *BuildFips) BuildServices(
	ctx context.Context,
	// +optional
	internalCA *dagger.File,
) (*dagger.Directory, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch); err != nil {
		return nil, err
	}
	return m.baseEnv(internalCA).
		WithExec([]string{"cargo", "build", "--release", "--offline", "--locked", "--manifest-path", "services/dagger-lb-rs/Cargo.toml", "--features", "fips"}).
		WithExec([]string{"cargo", "build", "--release", "--offline", "--locked", "--manifest-path", "services/ckodex-gate/Cargo.toml", "--features", "fips"}).
		WithExec([]string{"cargo", "build", "--release", "--offline", "--locked", "--manifest-path", "services/ckx-cas-proxy/Cargo.toml", "--features", "fips"}).
		WithExec([]string{"cargo", "build", "--release", "--offline", "--locked", "--manifest-path", "services/ckx-agent-sandbox/Cargo.toml", "--features", "fips"}).
		WithExec([]string{"cargo", "build", "--release", "--offline", "--locked", "--manifest-path", "services/ckx-dagger/Cargo.toml", "--features", "fips"}).
		WithExec([]string{"sh", "-c", "set -eu; cd services/dagger-lb-zig && zig build -Doptimize=ReleaseSafe -Dfips=true"}).
		WithExec([]string{"sh", "-c", "set -eu; mkdir -p /out && cp services/dagger-lb-rs/target/release/dagger-lb-rs services/ckodex-gate/target/release/ckodex-gate services/ckx-cas-proxy/target/release/ckx-cas-proxy services/ckx-agent-sandbox/target/release/ckx-agent-sandbox services/ckx-dagger/target/release/ckx-dagger services/dagger-lb-zig/zig-out/bin/dagger-lb-zig /out/"}).
		Directory("/out"), nil
}
