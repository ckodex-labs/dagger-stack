package main

import (
	"context"
	"dagger/verify-parity/internal/dagger"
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

// VerifyParity executes the offline 5-stage PDE formal verification, OPA/Rego policy
// gates, and 4-runtime C11 ABI parity checks (C11, Rust, Zig, Python CFFI, Go purego).
type VerifyParity struct {
	Source         *dagger.Directory
	ToolchainImage string
}

// New binds the workspace for deterministic offline verification.
func New(
	ws *dagger.Workspace,
	// Digest-pinned internal verification image shipping Lean 4, Z3, OPA, Buf, Rust, Zig, Go, and Node.js
	// +default="registry.internal.corp/toolchains/verify-formal:1.0.0@sha256:bceeea5048be0c419b382795118d8f82efcaf2bb96d8e5e7d96297b5a06fa5e9"
	toolchainImage string,
) (*VerifyParity, error) {
	if err := validateImageRef(toolchainImage); err != nil {
		return nil, err
	}
	return &VerifyParity{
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
		ToolchainImage: toolchainImage,
	}, nil
}

// VerifyAll runs `make verify` strictly offline (Lean 4, Z3, OPA, Buf, 4-runtime ABI, and Zone Z4 gates).
func (m *VerifyParity) VerifyAll(ctx context.Context) (string, error) {
	if err := validateImageRef(m.ToolchainImage); err != nil {
		return "", err
	}
	return dag.Container().
		From(m.ToolchainImage).
		WithWorkdir("/src").
		WithDirectory("/src", m.Source).
		WithEnvVariable("CARGO_NET_OFFLINE", "true").
		WithEnvVariable("CARGO_NET_GIT_FETCH_WITH_CLI", "false").
		WithEnvVariable("GOPROXY", "off").
		WithEnvVariable("CGO_ENABLED", "0").
		WithEnvVariable("DO_NOT_TRACK", "1").
		WithExec([]string{"make", "verify"}).
		Stdout(ctx)
}
