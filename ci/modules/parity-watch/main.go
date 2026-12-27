package main

import (
	"context"
	"dagger/parity-watch/internal/dagger"
	"fmt"
	"regexp"
	"strings"
)

var validImageRefRe = regexp.MustCompile(`^[^@\s[:cntrl:]-][^@\s[:cntrl:]]*@sha256:[0-9a-f]{64}$`)

func validateImageRef(ref string) error {
	if !validImageRefRe.MatchString(ref) || strings.Contains(ref, "..") {
		return fmt.Errorf("invalid digest-pinned image reference %q", ref)
	}
	return nil
}

func sourceIncludes() []string {
	return []string{
		"specs/",
		"deploy/dagger-engine/",
		"ci/ckx-verify/",
		"client-core/rust/libdagger-domain/",
		"client-core/rust/libdagger-adapters/",
		"third_party/vendor-rust/",
	}
}

func parityCheckArgs() []string {
	return []string{
		"cargo", "run",
		"--offline", "--locked",
		"--manifest-path", "ci/ckx-verify/Cargo.toml",
		"--",
		"parity-sync",
		"--strict-up-to-date",
	}
}

// ParityWatch runs in the DMZ staging perimeter to detect upstream Dagger v1.0.0* schema,
// secret URI scheme, and engine.json configuration drift before crossing the air gap.
type ParityWatch struct {
	Source         *dagger.Directory
	ToolchainImage string
}

// New binds the workspace with minimal source scope for drift inspection.
func New(
	ws *dagger.Workspace,
	// Digest-pinned internal DMZ watchdog image shipping Rust ckx-verify and hardened Rust toolchain
	// +default="registry.internal.corp/toolchains/dmz-watchdog:1.0.0@sha256:1ec682d02b96accd54e7c4accc41cde97a4e10ed43dbb1b8a042aaba4be9d36e"
	toolchainImage string,
) (*ParityWatch, error) {
	if err := validateImageRef(toolchainImage); err != nil {
		return nil, err
	}
	return &ParityWatch{
		Source: ws.Directory("/", dagger.WorkspaceDirectoryOpts{
			Include: sourceIncludes(),
		}),
		ToolchainImage: toolchainImage,
	}, nil
}

// CheckDrift executes the upstream sync watchdog strictly read-only and returns drift-report.json.
func (m *ParityWatch) CheckDrift(
	ctx context.Context,
	// +optional
	internalCA *dagger.File,
) (*dagger.File, error) {
	if err := validateImageRef(m.ToolchainImage); err != nil {
		return nil, err
	}
	ctr := dag.Container().
		From(m.ToolchainImage).
		WithWorkdir("/src").
		WithDirectory("/src", m.Source).
		WithEnvVariable("CARGO_NET_OFFLINE", "true").
		WithEnvVariable("CARGO_NET_GIT_FETCH_WITH_CLI", "false").
		WithEnvVariable("DO_NOT_TRACK", "1")

	if internalCA != nil {
		ctr = ctr.
			WithFile("/usr/local/share/ca-certificates/corp-ca.crt", internalCA).
			WithExec([]string{"update-ca-certificates"}).
			WithEnvVariable("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
	}

	return ctr.
		WithExec(parityCheckArgs()).
		File("/src/specs/upstream/drift-report.json"), nil
}
