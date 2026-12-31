package main

import (
	"context"
	"dagger/release-bundle/internal/dagger"
	"fmt"
	"regexp"
	"strings"
)

var (
	// Rejects leading '-', whitespace, control bytes, extra '@', '..', and non-64-hex digests
	// while allowing internal hyphens in repository names (e.g. supply-chain, dagger-lb-rs).
	validDigestRefRe       = regexp.MustCompile(`^[^@\s[:cntrl:]-][^@\s[:cntrl:]]*@sha256:[0-9a-f]{64}$`)
	validSourceDateEpochRe = regexp.MustCompile(`^[0-9]{1,12}$`)
)

func validateDigestRef(ref string) error {
	if !validDigestRefRe.MatchString(ref) || strings.Contains(ref, "..") {
		return fmt.Errorf("artifactDigestRef must be an immutable @sha256: reference without leading '-', whitespace, or '..': %q", ref)
	}
	return nil
}

func validateSourceDateEpoch(epoch string) error {
	if !validSourceDateEpochRe.MatchString(epoch) {
		return fmt.Errorf("invalid SOURCE_DATE_EPOCH %q", epoch)
	}
	return nil
}

func validateModuleConfig(toolchainImage, sourceDateEpoch string) error {
	if err := validateDigestRef(toolchainImage); err != nil {
		return fmt.Errorf("invalid toolchainImage: %w", err)
	}
	return validateSourceDateEpoch(sourceDateEpoch)
}

func validateCosignPinning(certificateIdentityRegexp, certificateOidcIssuer string, publicKey *dagger.File) error {
	hasKey := publicKey != nil
	hasIdentity := certificateIdentityRegexp != "" || certificateOidcIssuer != ""
	if !hasKey && !hasIdentity {
		return fmt.Errorf("cosign verification requires either publicKey or both certificateIdentityRegexp and certificateOidcIssuer")
	}
	if hasKey && hasIdentity {
		return fmt.Errorf("provide either publicKey or certificate identity/issuer, not both")
	}
	if hasIdentity {
		if certificateIdentityRegexp == "" || certificateOidcIssuer == "" {
			return fmt.Errorf("both certificateIdentityRegexp and certificateOidcIssuer are required for identity-pinned verification")
		}
		if strings.HasPrefix(certificateIdentityRegexp, "-") || strings.ContainsAny(certificateIdentityRegexp, "\r\n\x00") {
			return fmt.Errorf("invalid certificateIdentityRegexp %q", certificateIdentityRegexp)
		}
		if !strings.HasPrefix(certificateOidcIssuer, "https://") || strings.ContainsAny(certificateOidcIssuer, " \t\r\n\x00") {
			return fmt.Errorf("certificateOidcIssuer must be an https:// URL without whitespace: %q", certificateOidcIssuer)
		}
	}
	return nil
}

// ReleaseBundle produces CycloneDX 1.7 + SPDX 2.3 SBOMs, verifies Private Sigstore offline,
// and attaches immutable @sha256: OCI 1.1 referrers.
type ReleaseBundle struct {
	Source          *dagger.Directory
	ToolchainImage  string
	SourceDateEpoch string
}

// New binds the repository workspace with deterministic release settings.
func New(
	ws *dagger.Workspace,
	// Digest-pinned internal supply-chain tooling image (cargo-sbom, oras, cosign, cdxgen)
	// +default="registry.internal.corp/toolchains/supply-chain:1.0.0@sha256:00c5645b2fa40259d3e99cbfb2ade2f0b645203a2713ce26e392e313fc3c9032"
	toolchainImage string,
	// Deterministic UNIX epoch for reproducible release attestations
	// +default="1735689600"
	sourceDateEpoch string,
) (*ReleaseBundle, error) {
	if err := validateModuleConfig(toolchainImage, sourceDateEpoch); err != nil {
		return nil, err
	}
	return &ReleaseBundle{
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

const generateDualSbomsScript = `set -eu
mkdir -p /out /out/spdx
cdxgen --spec-version 1.7 --no-babel -o /out/dagger-stack.cdx.json .
for ws in \
  runtime/rust \
  client-core/rust \
  client-core/codegen/dagger-cabi-gen \
  sdks/rust/dagger-client \
  services/ckodex-gate \
  services/dagger-lb-rs \
  services/ckx-cas-proxy \
  services/ckx-agent-sandbox \
  services/ckx-dagger \
  ci/ssdlc-pipeline \
  ci/ckx-verify \
  sdks/wasm-browser/kernel; do
  slug="$(printf '%s' "$ws" | tr '/' '-')"
  cargo sbom --manifest-path "$ws/Cargo.toml" --format spdx > "/out/spdx/${slug}.spdx.json"
done
cp /out/spdx/client-core-rust.spdx.json /out/dagger-stack.spdx.json
sbom-tools --offline validate --standard cnsa2,pqc,cisa-2026,ntia,ssdf -o oscal-json -O /out/sbom-oscal-1.2.3-ar.json /out/dagger-stack.cdx.json
sbom-tools --offline quality --profile cbom --min-score 85 -o summary /out/dagger-stack.cdx.json
sbom-tools --offline quality --profile standard --min-score 80 -o summary /out/dagger-stack.cdx.json
`

// GenerateDualSboms emits deterministic CycloneDX 1.7 and per-workspace SPDX 2.3 SBOMs offline
// across all 12 standalone Rust workspaces and validates them via sbom-tools into OSCAL 1.2.3 assessment-results.
func (m *ReleaseBundle) GenerateDualSboms(ctx context.Context) (*dagger.Directory, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch); err != nil {
		return nil, err
	}
	return dag.Container().
		From(m.ToolchainImage).
		WithWorkdir("/src").
		WithDirectory("/src", m.Source).
		WithEnvVariable("CARGO_NET_OFFLINE", "true").
		WithEnvVariable("CARGO_NET_GIT_FETCH_WITH_CLI", "false").
		WithEnvVariable("DO_NOT_TRACK", "1").
		WithEnvVariable("FETCH_LICENSE", "false").
		WithEnvVariable("CDXGEN_IN_CONTAINER", "true").
		WithEnvVariable("CDXGEN_OFFLINE", "true").
		WithEnvVariable("SOURCE_DATE_EPOCH", m.SourceDateEpoch).
		WithExec([]string{"sh", "-eu", "-c", generateDualSbomsScript}).
		Directory("/out"), nil
}

// PackageAndAttest verifies Private Sigstore offline (with pinned key or identity/issuer)
// before attaching SBOM and OSCAL artifacts as OCI 1.1 referrers.
func (m *ReleaseBundle) PackageAndAttest(
	ctx context.Context,
	artifactDigestRef string,
	sbomDir *dagger.Directory,
	trustedRoot *dagger.File,
	// +optional
	certificateIdentityRegexp string,
	// +optional
	certificateOidcIssuer string,
	// +optional
	publicKey *dagger.File,
	// +optional
	internalCA *dagger.File,
) (string, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.SourceDateEpoch); err != nil {
		return "", err
	}
	if err := validateDigestRef(artifactDigestRef); err != nil {
		return "", err
	}
	if err := validateCosignPinning(certificateIdentityRegexp, certificateOidcIssuer, publicKey); err != nil {
		return "", err
	}
	ctr := dag.Container().
		From(m.ToolchainImage).
		WithWorkdir("/work").
		WithDirectory("/work/sbom", sbomDir).
		WithFile("/etc/sigstore/trusted_root.json", trustedRoot).
		WithEnvVariable("DO_NOT_TRACK", "1")

	if internalCA != nil {
		ctr = ctr.
			WithFile("/usr/local/share/ca-certificates/corp-ca.crt", internalCA).
			WithExec([]string{"update-ca-certificates"}).
			WithEnvVariable("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
	}

	cosignArgs := []string{
		"cosign", "verify",
		"--offline=true",
		"--trusted-root", "/etc/sigstore/trusted_root.json",
	}
	if publicKey != nil {
		ctr = ctr.WithFile("/etc/sigstore/cosign.pub", publicKey)
		cosignArgs = append(cosignArgs, "--key", "/etc/sigstore/cosign.pub")
	} else {
		cosignArgs = append(
			cosignArgs,
			"--certificate-identity-regexp", certificateIdentityRegexp,
			"--certificate-oidc-issuer", certificateOidcIssuer,
		)
	}
	cosignArgs = append(cosignArgs, "--", artifactDigestRef)

	return ctr.
		WithExec(cosignArgs).
		WithExec([]string{
			"oras", "attach",
			"--artifact-type", "application/vnd.cyclonedx+json",
			"--",
			artifactDigestRef,
			"/work/sbom/dagger-stack.cdx.json:application/vnd.cyclonedx+json",
			"/work/sbom/dagger-stack.spdx.json:application/spdx+json",
			"/work/sbom/sbom-oscal-1.2.3-ar.json:application/oscal+json",
		}).
		WithExec([]string{"echo", "VERIFIED_OCI11_OFFLINE", artifactDigestRef}).
		Stdout(ctx)
}
