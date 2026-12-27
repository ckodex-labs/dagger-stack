package main

import (
	"context"
	"strings"
	"testing"
)

const validRustImage = "registry.internal.corp/toolchains/rust-hardened:1.100-bookworm@sha256:8c98557c192e5af26f32fc971516ebec17d9cf3e8ccfe7db3683ca34db8e1756"

func TestValidateBuildInputs(t *testing.T) {
	valid := []struct {
		target string
		bin    string
	}{
		{"x86_64-unknown-linux-gnu", "ckx-dagger"},
		{"aarch64-apple-darwin", "my_bin.v1"},
		{"x86_64-pc-windows-gnu", "app.exe"},
		{"wasm32-unknown-unknown", "kernel_01-bin"},
	}
	for _, tc := range valid {
		if err := validateBuildInputs(tc.target, tc.bin); err != nil {
			t.Fatalf("expected valid (%q, %q), got error: %v", tc.target, tc.bin, err)
		}
	}

	invalid := []struct {
		target string
		bin    string
	}{
		{"", "ckx-dagger"},
		{"-target", "ckx-dagger"},
		{"--target=foo", "ckx-dagger"},
		{"../evil", "ckx-dagger"},
		{"x86_64/linux", "ckx-dagger"},
		{`x86_64\linux`, "ckx-dagger"},
		{"x86_64.linux", "ckx-dagger"},
		{"x86_64;id", "ckx-dagger"},
		{"x86_64-unknown-linux-gnu", ""},
		{"x86_64-unknown-linux-gnu", "."},
		{"x86_64-unknown-linux-gnu", ".."},
		{"x86_64-unknown-linux-gnu", "-bin"},
		{"x86_64-unknown-linux-gnu", ".hidden"},
		{"x86_64-unknown-linux-gnu", "foo..bar"},
		{"x86_64-unknown-linux-gnu", "a/b"},
		{"x86_64-unknown-linux-gnu", `a\b`},
		{"x86_64-unknown-linux-gnu", "../evil"},
		{"x86_64-unknown-linux-gnu", "bin;id"},
	}
	for _, tc := range invalid {
		if err := validateBuildInputs(tc.target, tc.bin); err == nil {
			t.Fatalf("expected error for invalid (%q, %q)", tc.target, tc.bin)
		}
	}
}

func TestValidateModuleConfig(t *testing.T) {
	if err := validateModuleConfig(validRustImage, "1735689600", ""); err != nil {
		t.Fatalf("expected valid default config, got: %v", err)
	}
	if err := validateModuleConfig(validRustImage, "1735689600", "tier-a.v1_0"); err != nil {
		t.Fatalf("expected valid cache partition, got: %v", err)
	}

	badImages := []string{
		"",
		"registry.internal.corp/toolchains/rust-hardened:1.100-bookworm",
		"-registry.internal.corp/a@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/a@b@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/../a@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/a@sha256:" + strings.Repeat("A", 64),
		"registry.internal.corp/a@sha256:1234",
		"registry.internal.corp/a b@sha256:" + strings.Repeat("a", 64),
	}
	for _, img := range badImages {
		if err := validateImageRef(img); err == nil {
			t.Fatalf("expected invalid image ref %q to fail", img)
		}
	}

	for _, ep := range []string{"", "-1", "abc", "1735689600;id", strings.Repeat("1", 13)} {
		if err := validateSourceDateEpoch(ep); err == nil {
			t.Fatalf("expected invalid epoch %q to fail", ep)
		}
	}

	for _, part := range []string{"-bad", "../escape", "a/b", "a..b", "bad key", strings.Repeat("x", 129)} {
		if err := validateCachePartition(part); err == nil {
			t.Fatalf("expected invalid cache partition %q to fail", part)
		}
	}
}

func TestMethodsRejectInvalidInputs(t *testing.T) {
	m := &RustCi{
		ToolchainImage:  validRustImage,
		SourceDateEpoch: "1735689600",
	}
	if _, err := m.Build(context.Background(), nil, "-bad", "app", nil); err == nil {
		t.Fatal("expected Build to reject leading-dash target")
	}
	if _, err := m.Build(context.Background(), nil, "x86_64-unknown-linux-gnu", "-app", nil); err == nil {
		t.Fatal("expected Build to reject leading-dash binary name")
	}
	if _, err := m.QualifyToolchain(context.Background(), "unpinned:latest", nil, "x86_64-unknown-linux-gnu"); err == nil {
		t.Fatal("expected QualifyToolchain to reject unpinned candidateImage")
	}
	if _, err := m.QualifyToolchain(context.Background(), validRustImage, nil, "-bad"); err == nil {
		t.Fatal("expected QualifyToolchain to reject leading-dash target")
	}
	bad := &RustCi{ToolchainImage: "bad:tag", SourceDateEpoch: "1735689600"}
	if _, err := bad.GenerateSbom(context.Background(), nil); err == nil {
		t.Fatal("expected GenerateSbom to reject unpinned ToolchainImage")
	}
	if _, err := bad.SecurityGate(context.Background(), nil, nil); err == nil {
		t.Fatal("expected SecurityGate to reject unpinned ToolchainImage")
	}
}

func TestGenerateSbomEnforcesCbomAndStandardQuality(t *testing.T) {
	for _, want := range []string{
		"sbom-tools --offline quality --profile cbom --min-score 85 -o summary /out/sbom.cdx.json",
		"sbom-tools --offline quality --profile standard --min-score 80 -o summary /out/sbom.cdx.json",
	} {
		if !strings.Contains(generateSbomCmd, want) {
			t.Fatalf("expected generateSbomCmd to contain %q, got: %s", want, generateSbomCmd)
		}
	}
}
