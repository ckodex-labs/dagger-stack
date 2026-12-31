package main

import (
	"context"
	"dagger/rust-ci/internal/dagger"
	"fmt"
	"regexp"
	"strings"
)

var (
	validTargetRe          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	validBinaryNameRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	validImageRefRe        = regexp.MustCompile(`^[^@\s[:cntrl:]-][^@\s[:cntrl:]]*@sha256:[0-9a-f]{64}$`)
	validSourceDateEpochRe = regexp.MustCompile(`^[0-9]{1,12}$`)
	validCachePartitionRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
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

func validateCachePartition(part string) error {
	if part == "" {
		return nil
	}
	if !validCachePartitionRe.MatchString(part) || strings.Contains(part, "..") {
		return fmt.Errorf("invalid cache partition key %q", part)
	}
	return nil
}

func validateBuildInputs(target, binaryName string) error {
	if !validTargetRe.MatchString(target) {
		return fmt.Errorf("invalid Rust target triple %q", target)
	}
	if binaryName == "" || binaryName == "." || binaryName == ".." || strings.Contains(binaryName, "..") || !validBinaryNameRe.MatchString(binaryName) {
		return fmt.Errorf("invalid Rust binary name %q", binaryName)
	}
	return nil
}

func validateModuleConfig(toolchainImage, sourceDateEpoch, cachePartition string) error {
	if err := validateImageRef(toolchainImage); err != nil {
		return err
	}
	if err := validateSourceDateEpoch(sourceDateEpoch); err != nil {
		return err
	}
	return validateCachePartition(cachePartition)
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
) (*RustCi, error) {
	if err := validateModuleConfig(toolchainImage, sourceDateEpoch, cachePartition); err != nil {
		return nil, err
	}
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
	}, nil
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
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch, m.CachePartition); err != nil {
		return nil, err
	}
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
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch, m.CachePartition); err != nil {
		return "", err
	}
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

const generateSbomCmd = "set -eu; mkdir -p /out && cdxgen --spec-version 1.7 --no-babel -o /out/sbom.cdx.json . && cargo sbom --format spdx > /out/sbom.spdx.json && sbom-tools --offline validate --standard cnsa2,pqc,cisa-2026,ntia,ssdf -o oscal-json -O /out/sbom-oscal-1.2.3-ar.json /out/sbom.cdx.json && sbom-tools --offline quality --profile cbom --min-score 85 -o summary /out/sbom.cdx.json && sbom-tools --offline quality --profile standard --min-score 80 -o summary /out/sbom.cdx.json"

// GenerateSbom emits CycloneDX 1.7 and SPDX 2.3 SBOMs deterministically from Cargo.lock
// and validates them offline via sbom-tools into OSCAL 1.2.3 assessment-results.
func (m *RustCi) GenerateSbom(
	ctx context.Context,
	// +optional
	vendorDir *dagger.Directory,
) (*dagger.Directory, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch, m.CachePartition); err != nil {
		return nil, err
	}
	ctr := m.baseEnv(vendorDir, nil).
		WithEnvVariable("FETCH_LICENSE", "false").
		WithExec([]string{
			"sh", "-c",
			generateSbomCmd,
		})

	return ctr.Directory("/out"), nil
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
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch, m.CachePartition); err != nil {
		return "", err
	}
	if err := validateImageRef(candidateImage); err != nil {
		return "", fmt.Errorf("invalid candidateImage: %w", err)
	}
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
sha384_file() {
  if command -v sha384sum >/dev/null 2>&1; then
    sha384sum "$1" | awk '{print $1}'
  else
    shasum -a 384 "$1" | awk '{print $1}'
  fi
}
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
REL_A="/tmp/ckx-repro-a/target/$target/release"
REL_B="/tmp/ckx-repro-b/target/$target/release"
BIN_LIST="$(mktemp)"
TRIM_LIST="$(mktemp)"
trap 'rm -f "$BIN_LIST" "$TRIM_LIST"' EXIT
find "$REL_A" -maxdepth 1 -type f \( -perm -0100 -o -perm -0010 -o -perm -0001 \) ! -name '*.d' ! -name '*.json' ! -name '*.stamp' | sort > "$BIN_LIST"
found_count=0
while IFS= read -r BIN_A; do
  [ -n "$BIN_A" ] || continue
  found_count=$((found_count + 1))
  BIN_NAME="$(basename "$BIN_A")"
  BIN_B="$REL_B/$BIN_NAME"
  test -f "$BIN_B"
  SHA_A="$(sha384_file "$BIN_A")"
  SHA_B="$(sha384_file "$BIN_B")"
  echo "BIN=$BIN_NAME SHA_A=$SHA_A SHA_B=$SHA_B"
  test "$SHA_A" = "$SHA_B"
  if strings "$BIN_A" | grep -qF -- "/tmp/ckx-repro-"; then
    echo "ERROR: residual /tmp/ckx-repro- path detected in $BIN_A" >&2
    exit 1
  fi
  if [ -n "${HOME:-}" ] && strings "$BIN_A" | grep -qF -- "$HOME"; then
    echo "ERROR: residual HOME path detected in $BIN_A" >&2
    exit 1
  fi
done < "$BIN_LIST"
if [ "$found_count" -eq 0 ]; then
  echo "ERROR: zero release binaries found in $REL_A" >&2
  exit 1
fi
echo "SCANNED_BINARIES=$found_count"
find "$REL_A" -name '*.trim-paths.json' | sort > "$TRIM_LIST"
trim_count=0
while IFS= read -r TRIM_FILE; do
  [ -n "$TRIM_FILE" ] || continue
  trim_count=$((trim_count + 1))
  if grep -qF -- "/tmp/ckx-repro-" "$TRIM_FILE"; then
    echo "ERROR: residual /tmp/ckx-repro- path detected in $TRIM_FILE" >&2
    exit 1
  fi
  if [ -n "${HOME:-}" ] && grep -qF -- "$HOME" "$TRIM_FILE"; then
    echo "ERROR: residual HOME path detected in $TRIM_FILE" >&2
    exit 1
  fi
done < "$TRIM_LIST"
if [ "$trim_count" -gt 0 ]; then
  echo "TRIM_PATHS_JSON=present($trim_count)"
else
  echo "TRIM_PATHS_JSON=absent"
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
