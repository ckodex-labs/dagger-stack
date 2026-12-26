package main

import (
	"context"
	"dagger/parity-watch/internal/dagger"
)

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
) *ParityWatch {
	return &ParityWatch{
		Source: ws.Directory("/", dagger.WorkspaceDirectoryOpts{
			Include: []string{
				"specs/",
				"deploy/dagger-engine/",
				"ci/ckx-verify/",
				"client-core/rust/libdagger-domain/",
			},
		}),
		ToolchainImage: toolchainImage,
	}
}

// CheckDrift executes the upstream sync watchdog strictly read-only and returns drift-report.json.
func (m *ParityWatch) CheckDrift(
	ctx context.Context,
	// +optional
	internalCA *dagger.File,
) *dagger.File {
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
		WithExec([]string{"cargo", "run", "--offline", "--locked", "--manifest-path", "ci/ckx-verify/Cargo.toml", "--", "parity-sync", "--check-only", "--strict-up-to-date"}).
		File("/src/specs/upstream/drift-report.json")
}
