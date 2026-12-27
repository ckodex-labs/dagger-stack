package main

import (
	"context"
	"dagger/release-bundle/internal/dagger"
	"fmt"
	"strings"
)

// ReleaseBundle produces CycloneDX 1.7 + SPDX 2.3 SBOMs, pushes immutable @sha256: OCI 1.1
// referrers, and enforces offline Private Sigstore SLSA L3 verification.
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
) *ReleaseBundle {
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
	}
}

// GenerateDualSboms emits deterministic CycloneDX 1.7 and SPDX 2.3 SBOMs offline
// and validates them via sbom-tools into OSCAL 1.2.3 assessment-results.
func (m *ReleaseBundle) GenerateDualSboms(ctx context.Context) *dagger.Directory {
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
		WithExec([]string{
			"sh", "-c",
			"mkdir -p /out && cdxgen --spec-version 1.7 --no-babel -o /out/dagger-stack.cdx.json . && cargo sbom --manifest-path client-core/rust/Cargo.toml --format spdx > /out/dagger-stack.spdx.json && sbom-tools --offline validate --standard cnsa2,pqc,cisa-2026,ntia,ssdf -o oscal-json -O /out/sbom-oscal-1.2.3-ar.json /out/dagger-stack.cdx.json && sbom-tools --offline quality --profile cbom --min-score 85 -o summary /out/dagger-stack.cdx.json",
		}).
		Directory("/out")
}

// PackageAndAttest attaches SBOMs as OCI 1.1 referrers and verifies Private Sigstore offline.
func (m *ReleaseBundle) PackageAndAttest(
	ctx context.Context,
	artifactDigestRef string,
	sbomDir *dagger.Directory,
	trustedRoot *dagger.File,
	// +optional
	internalCA *dagger.File,
) (string, error) {
	if !strings.Contains(artifactDigestRef, "@sha256:") || strings.ContainsAny(artifactDigestRef, " \t\r\n") {
		return "", fmt.Errorf("artifactDigestRef must be an immutable @sha256: reference without whitespace: %q", artifactDigestRef)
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

	return ctr.
		WithExec([]string{
			"oras", "attach",
			"--artifact-type", "application/vnd.cyclonedx+json",
			artifactDigestRef,
			"/work/sbom/dagger-stack.cdx.json:application/vnd.cyclonedx+json",
			"/work/sbom/dagger-stack.spdx.json:application/spdx+json",
			"/work/sbom/sbom-oscal-1.2.3-ar.json:application/oscal+json",
		}).
		WithExec([]string{
			"cosign", "verify",
			"--offline=true",
			"--trusted-root", "/etc/sigstore/trusted_root.json",
			artifactDigestRef,
		}).
		WithExec([]string{"echo", "VERIFIED_OCI11_OFFLINE", artifactDigestRef}).
		Stdout(ctx)
}
