package main

import (
	"context"
	"slices"
	"strings"
	"testing"
)

const validWatchdogImage = "registry.internal.corp/toolchains/dmz-watchdog:1.0.0@sha256:1ec682d02b96accd54e7c4accc41cde97a4e10ed43dbb1b8a042aaba4be9d36e"

func TestValidateImageRef(t *testing.T) {
	if err := validateImageRef(validWatchdogImage); err != nil {
		t.Fatalf("expected valid default image ref, got: %v", err)
	}
	for _, img := range []string{
		"",
		"registry.internal.corp/toolchains/dmz-watchdog:1.0.0",
		"-registry.internal.corp/d@sha256:" + strings.Repeat("b", 64),
		"registry.internal.corp/../d@sha256:" + strings.Repeat("b", 64),
		"registry.internal.corp/d@sha256:xyz",
	} {
		if err := validateImageRef(img); err == nil {
			t.Fatalf("expected invalid image ref %q to fail", img)
		}
	}
}

func TestSourceIncludesAndParityArgs(t *testing.T) {
	includes := sourceIncludes()
	for _, req := range []string{
		"specs/",
		"ci/ckx-verify/",
		"client-core/rust/libdagger-domain/",
		"client-core/rust/libdagger-adapters/",
		"third_party/vendor-rust/",
	} {
		if !slices.Contains(includes, req) {
			t.Fatalf("expected sourceIncludes to contain %q, got %v", req, includes)
		}
	}

	args := parityCheckArgs()
	if slices.Contains(args, "--check-only") {
		t.Fatalf("unexpected stale --check-only flag in parityCheckArgs: %v", args)
	}
	if !slices.Contains(args, "parity-sync") || !slices.Contains(args, "--strict-up-to-date") {
		t.Fatalf("expected parity-sync and --strict-up-to-date in parityCheckArgs: %v", args)
	}
}

func TestCheckDriftRejectsInvalidImage(t *testing.T) {
	m := &ParityWatch{ToolchainImage: "dmz-watchdog:latest"}
	if _, err := m.CheckDrift(context.Background(), nil); err == nil {
		t.Fatal("expected CheckDrift to reject unpinned image")
	}
}
