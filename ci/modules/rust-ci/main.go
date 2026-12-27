package main

import (
	"context"
	"dagger/rust-ci/internal/dagger"
	"fmt"
	"regexp"
)

var validTargetRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
var validBinaryNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func validateBuildInputs(target, binaryName string) error {
	if !validTargetRe.MatchString(target) {
		return fmt.Errorf("invalid Rust target triple %q", target)
	}
	if binaryName == "" || binaryName == "." || binaryName == ".." || !validBinaryNameRe.MatchString(binaryName) {
		return fmt.Errorf("invalid Rust binary name %q", binaryName)
	}
	return nil
}

// RustCi implements air-gapped build, security gate, and SBOM primitives for Rust workspaces.
type RustCi struct {
	Source          *dagger.Directory
	ToolchainImage  string
	SourceDateEpoch string
	CachePartition  string
}

// New binds the injected Dagger 1.0 Workspace with cache-safe source filtering.
func New(
	ws *dagger.Workspace,
	// Digest-pinned internal Rust toolchain image
	// +default="registry.internal.corp/toolchains/rust-hardened:1.100-bookworm@sha256:8c98557c192e5af26f32fc971516ebec17d9cf3e8ccfe7db3683ca34db8e1756"
	toolchainImage string,
	// Deterministic UNIX timestamp (release commit epoch)
	// +default="1735689600"
	sourceDateEpoch string,
	// Optional SHA-384 CachePartition key from dagger-lb preventing cross-tier cache pollution
	// +default=""
	cachePartition string,
) *RustCi {
	return &RustCi{
		Source: ws.Directory("/", dagger.WorkspaceDirectoryOpts{
			Exclude: []string{
				"target/",
				".git/",
				"artifacts/",
			},
			Gitignore: true,
		}),
		ToolchainImage:  toolchainImage,
		SourceDateEpoch: sourceDateEpoch,
		CachePartition:  cachePartition,
	}
}

func (m *RustCi) baseEnv(
	vendorDir *dagger.Directory,
	internalCA *dagger.File,
) *dagger.Container {
	cacheKey := "rust-cargo-target-v1"
	if m.CachePartition != "" {
		cacheKey = fmt.Sprintf("rust-%s", m.CachePartition)
	}
	targetCache := dag.CacheVolume(cacheKey)

	ctr := dag.Container().
		From(m.ToolchainImage).
		WithWorkdir("/src").
		WithDirectory("/src", m.Source).
		WithEnvVariable("CARGO_NET_OFFLINE", "true").
		WithEnvVariable("CARGO_NET_GIT_FETCH_WITH_CLI", "false").
		WithEnvVariable("GIT_CONFIG_NOSYSTEM", "1").
		WithEnvVariable("GIT_CONFIG_GLOBAL", "/dev/null").
		WithEnvVariable("GIT_TERMINAL_PROMPT", "0").
		WithEnvVariable("GIT_ASKPASS", "/bin/false").
		WithEnvVariable("SSH_AUTH_SOCK", "").
		WithEnvVariable("SOURCE_DATE_EPOCH", m.SourceDateEpoch).
		WithEnvVariable("CARGO_PROFILE_RELEASE_TRIM_PATHS", "object").
		WithEnvVariable("RUSTFLAGS", "--remap-path-prefix=/src=.").
		WithMountedCache("/src/target", targetCache, dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeLocked,
		})

	if vendorDir != nil {
		ctr = ctr.WithDirectory("/src/vendor", vendorDir)
	}

	// Boundary 3: Inject internal CA bundle explicitly into container execution context
	if internalCA != nil {
		ctr = ctr.
			WithFile("/usr/local/share/ca-certificates/corp-ca.crt", internalCA).
			WithExec([]string{"update-ca-certificates"}).
			WithEnvVariable("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt").
			WithEnvVariable("CARGO_HTTP_CAINFO", "/etc/ssl/certs/ca-certificates.crt")
	}

	return ctr
}

// Build compiles a reproducible release binary strictly offline against Cargo.lock and vendored crates.
func (m *RustCi) Build(
	ctx context.Context,
	// +optional
	vendorDir *dagger.Directory,
	// +default="x86_64-unknown-linux-gnu"
	target string,
	binaryName string,
	// +optional
	internalCA *dagger.File,
) (*dagger.File, error) {
	if err := validateBuildInputs(target, binaryName); err != nil {
		return nil, err
	}
	ctr := m.baseEnv(vendorDir, internalCA).
		WithExec([]string{
			"cargo", "build",
			"--release",
			"--locked",
			"--offline",
			"--target", target,
		})

	return ctr.File(fmt.Sprintf("/src/target/%s/release/%s", target, binaryName)), nil
}

// SecurityGate runs offline CVE auditing, license/ban checks, and duplicate-dependency reporting.
func (m *RustCi) SecurityGate(
	ctx context.Context,
	advisoryDb *dagger.Directory,
	// +optional
	vendorDir *dagger.Directory,
) (string, error) {
	return m.baseEnv(vendorDir, nil).
		WithDirectory("/opt/advisory-db", advisoryDb).
		WithExec([]string{
			"cargo", "audit",
			"--no-fetch",
			"--db", "/opt/advisory-db",
			"--deny", "warnings",
		}).
		WithExec([]string{
			"cargo", "deny",
			"--offline",
			"--locked",
			"check",
			"advisories", "bans", "licenses", "sources",
		}).
		WithExec([]string{
			"cargo", "tree", "--offline", "--locked", "--duplicates",
		}).
		Stdout(ctx)
}

// GenerateSbom emits CycloneDX 1.7 and SPDX 2.3 SBOMs deterministically from Cargo.lock
// and validates them offline via sbom-tools into OSCAL 1.2.3 assessment-results.
func (m *RustCi) GenerateSbom(
	ctx context.Context,
	// +optional
	vendorDir *dagger.Directory,
) *dagger.Directory {
	ctr := m.baseEnv(vendorDir, nil).
		WithEnvVariable("FETCH_LICENSE", "false").
		WithExec([]string{
			"sh", "-c",
			"mkdir -p /out && cdxgen --spec-version 1.7 --no-babel -o /out/sbom.cdx.json . && cargo sbom --format spdx > /out/sbom.spdx.json && sbom-tools --offline validate --standard cnsa2,pqc,cisa-2026,ntia,ssdf -o oscal-json -O /out/sbom-oscal-1.2.3-ar.json /out/sbom.cdx.json && sbom-tools --offline quality --profile cbom --min-score 85 -o summary /out/sbom.cdx.json",
		})

	return ctr.Directory("/out")
}

// QualifyToolchain executes the CKX-TSC-001 differential qualification gate between the
// lockstepped baseline ToolchainImage and a candidate toolchain image. It runs strictly
// offline with hermetic Git/Cargo settings, executes locked tests on both images, and
// performs a dual-path release build with trim-paths=object to verify SHA-384
// reproducibility and absence of leaked build-directory paths.
func (m *RustCi) QualifyToolchain(
	ctx context.Context,
	candidateImage string,
	// +optional
	vendorDir *dagger.Directory,
	// +default="x86_64-unknown-linux-gnu"
	target string,
) (string, error) {
	if !validTargetRe.MatchString(target) {
		return "", fmt.Errorf("invalid Rust target triple %q", target)
	}
	runLane := func(image, label string) *dagger.Container {
		ctr := dag.Container().
			From(image).
			WithWorkdir("/tmp/ckx-repro-a").
			WithDirectory("/tmp/ckx-repro-a", m.Source).
			WithEnvVariable("CARGO_NET_OFFLINE", "true").
			WithEnvVariable("CARGO_NET_GIT_FETCH_WITH_CLI", "false").
			WithEnvVariable("GIT_CONFIG_NOSYSTEM", "1").
			WithEnvVariable("GIT_CONFIG_GLOBAL", "/dev/null").
			WithEnvVariable("GIT_TERMINAL_PROMPT", "0").
			WithEnvVariable("GIT_ASKPASS", "/bin/false").
			WithEnvVariable("SSH_AUTH_SOCK", "").
			WithEnvVariable("SOURCE_DATE_EPOCH", m.SourceDateEpoch).
			WithEnvVariable("CARGO_PROFILE_RELEASE_TRIM_PATHS", "object").
			WithEnvVariable("RUSTFLAGS", "--remap-path-prefix=/tmp/ckx-repro-a=.")

		if vendorDir != nil {
			ctr = ctr.WithDirectory("/tmp/ckx-repro-a/vendor", vendorDir)
		}

		script := `set -eu
label="$1"
target="$2"
echo "=== LANE: $label ==="
rustc --version
cargo --version
cargo test --offline --locked --target "$target"
cargo build --release --offline --locked --target "$target"
cp -a /tmp/ckx-repro-a /tmp/ckx-repro-b
rm -rf /tmp/ckx-repro-b/target
cd /tmp/ckx-repro-b
RUSTFLAGS="--remap-path-prefix=/tmp/ckx-repro-b=." cargo build --release --offline --locked --target "$target"
echo "=== PATH-LEAK SCAN: $label ==="
if find "/tmp/ckx-repro-a/target/$target/release" -maxdepth 1 -type f -executable | head -n 1 | grep -q .; then
  BIN_A="$(find "/tmp/ckx-repro-a/target/$target/release" -maxdepth 1 -type f -executable | head -n 1)"
  BIN_B="/tmp/ckx-repro-b/target/$target/release/$(basename "$BIN_A")"
  SHA_A="$(sha384sum "$BIN_A" | awk '{print $1}')"
  SHA_B="$(sha384sum "$BIN_B" | awk '{print $1}')"
  echo "BIN=$(basename "$BIN_A") SHA_A=$SHA_A SHA_B=$SHA_B"
  test "$SHA_A" = "$SHA_B"
  if strings "$BIN_A" | grep -q "/tmp/ckx-repro-"; then
    echo "ERROR: residual /tmp/ckx-repro- path detected in $BIN_A" >&2
    exit 1
  fi
fi
`

		return ctr.WithExec([]string{"sh", "-eu", "-c", script, "--", label, target})
	}

	baseOut, err := runLane(m.ToolchainImage, "baseline").Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("baseline lane failed: %w", err)
	}
	candOut, err := runLane(candidateImage, "candidate").Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("candidate lane failed: %w", err)
	}
	return fmt.Sprintf("%s\n%s\n", baseOut, candOut), nil
}
