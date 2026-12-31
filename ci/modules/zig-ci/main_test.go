package main

import (
	"context"
	"strings"
	"testing"
)

const validZigImage = "registry.internal.corp/toolchains/zig-hardened:0.17.1@sha256:3de6841b782b61b497b580c60f0ebc3c878c01cd94b1c6fa82e26709203581c1"

func TestValidateModuleConfig(t *testing.T) {
	if err := validateModuleConfig(validZigImage, ""); err != nil {
		t.Fatalf("expected valid default config, got: %v", err)
	}
	if err := validateModuleConfig(validZigImage, "zig-tier1_ok.2"); err != nil {
		t.Fatalf("expected valid cache partition, got: %v", err)
	}

	for _, img := range []string{
		"",
		"registry.internal.corp/toolchains/zig-hardened:0.17.1",
		"-registry.internal.corp/z@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/z@extra@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/../z@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/z@sha256:" + strings.Repeat("F", 64),
	} {
		if err := validateImageRef(img); err == nil {
			t.Fatalf("expected invalid image ref %q to fail", img)
		}
	}

	for _, part := range []string{"-bad", "../x", "a/b", "a..b", "has space", strings.Repeat("p", 129)} {
		if err := validateCachePartition(part); err == nil {
			t.Fatalf("expected invalid cache partition %q to fail", part)
		}
	}
}

func TestValidateBuildInputs(t *testing.T) {
	if err := validateBuildInputs("x86_64-linux-musl", "ReleaseSafe"); err != nil {
		t.Fatalf("expected valid inputs, got: %v", err)
	}
	if err := validateBuildInputs("aarch64-linux-musl.2.38", "ReleaseSmall"); err != nil {
		t.Fatalf("expected valid dotted glibc target, got: %v", err)
	}

	for _, tgt := range []string{"", "-x86_64", ".hidden", "a..b", "../evil", "x86_64;id", "a/b"} {
		if err := validateBuildInputs(tgt, "ReleaseSafe"); err == nil {
			t.Fatalf("expected invalid target %q to fail", tgt)
		}
	}
	for _, opt := range []string{"", "debug", "Fast", "-O3"} {
		if err := validateBuildInputs("x86_64-linux-musl", opt); err == nil {
			t.Fatalf("expected invalid optimize mode %q to fail", opt)
		}
	}
}

func TestMethodsRejectInvalidInputs(t *testing.T) {
	m := &ZigCi{ToolchainImage: validZigImage}
	if _, err := m.Build(context.Background(), nil, "-bad", "ReleaseSafe", false, nil); err == nil {
		t.Fatal("expected Build to reject leading-dash target")
	}
	if _, err := m.Build(context.Background(), nil, "x86_64..musl", "ReleaseSafe", false, nil); err == nil {
		t.Fatal("expected Build to reject '..' target")
	}

	bad := &ZigCi{ToolchainImage: "unpinned:0.17.1"}
	if _, err := bad.Test(context.Background(), nil); err == nil {
		t.Fatal("expected Test to reject unpinned image")
	}
	if _, err := bad.ReleaseMatrix(context.Background(), nil); err == nil {
		t.Fatal("expected ReleaseMatrix to reject unpinned image")
	}
}
