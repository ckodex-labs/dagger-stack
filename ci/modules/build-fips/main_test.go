package main

import (
	"context"
	"strings"
	"testing"
)

const validFipsImage = "registry.internal.corp/toolchains/fips-builder:1.0.0@sha256:d652e8f46cb1ba8a6e3fd9c48500e88f7e82d8aa4b5a1e10da9f8a950d0b6c7f"

func TestValidateModuleConfigAndGoArch(t *testing.T) {
	if err := validateModuleConfig(validFipsImage, "1735689600"); err != nil {
		t.Fatalf("expected valid default config, got: %v", err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if err := validateGoArch(arch); err != nil {
			t.Fatalf("expected valid goarch %q, got: %v", arch, err)
		}
	}
	for _, arch := range []string{"", "386", "riscv64", "-amd64", "amd64;id", "../arm64"} {
		if err := validateGoArch(arch); err == nil {
			t.Fatalf("expected invalid goarch %q to fail", arch)
		}
	}
	for _, img := range []string{
		"",
		"registry.internal.corp/toolchains/fips-builder:1.0.0",
		"-registry.internal.corp/f@sha256:" + strings.Repeat("0", 64),
		"registry.internal.corp/../f@sha256:" + strings.Repeat("0", 64),
		"registry.internal.corp/f@sha256:deadbeef",
	} {
		if err := validateImageRef(img); err == nil {
			t.Fatalf("expected invalid image ref %q to fail", img)
		}
	}
	for _, ep := range []string{"", "-1", "now", "123 456", strings.Repeat("9", 13)} {
		if err := validateSourceDateEpoch(ep); err == nil {
			t.Fatalf("expected invalid epoch %q to fail", ep)
		}
	}
}

func TestMethodsRejectInvalidInputs(t *testing.T) {
	m := &BuildFips{ToolchainImage: validFipsImage, SourceDateEpoch: "1735689600"}
	if _, err := m.BuildFipsEngine(context.Background(), nil, "mips64", nil); err == nil {
		t.Fatal("expected BuildFipsEngine to reject unsupported goarch")
	}

	bad := &BuildFips{ToolchainImage: "fips-builder:latest", SourceDateEpoch: "1735689600"}
	if _, err := bad.BuildCabiLibs(context.Background(), nil); err == nil {
		t.Fatal("expected BuildCabiLibs to reject unpinned image")
	}
	if _, err := bad.BuildServices(context.Background(), nil); err == nil {
		t.Fatal("expected BuildServices to reject unpinned image")
	}
}

func TestCopyCabiLibsIncludesAwsLcFipsCompanion(t *testing.T) {
	for _, want := range []string{
		"liblibdagger_ffi.*",
		"libdagger_zig.*",
		"build/aws-lc-fips-sys*",
		"libaws_lc_fips_*_crypto.*",
		"-exec cp {} /out/ \\;",
	} {
		if !strings.Contains(copyCabiLibsCmd, want) {
			t.Fatalf("expected copyCabiLibsCmd to contain %q, got: %s", want, copyCabiLibsCmd)
		}
	}
}
