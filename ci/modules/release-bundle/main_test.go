package main

import (
	"context"
	"dagger/release-bundle/internal/dagger"
	"strings"
	"testing"
)

const validSupplyChainImage = "registry.internal.corp/toolchains/supply-chain:1.0.0@sha256:00c5645b2fa40259d3e99cbfb2ade2f0b645203a2713ce26e392e313fc3c9032"

func TestValidateDigestRefAndConfig(t *testing.T) {
	if err := validateModuleConfig(validSupplyChainImage, "1735689600"); err != nil {
		t.Fatalf("expected valid default config, got: %v", err)
	}
	if err := validateDigestRef("registry.internal.corp/ckodex/dagger-lb-rs:1.0.0@sha256:" + strings.Repeat("a", 64)); err != nil {
		t.Fatalf("expected hyphenated digest ref to pass, got: %v", err)
	}

	for _, ref := range []string{
		"",
		"registry.internal.corp/app:1.0.0",
		"-registry.internal.corp/app@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/app@extra@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/../app@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/app @sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/app@sha256:" + strings.Repeat("A", 64),
		"registry.internal.corp/app@sha256:1234",
	} {
		if err := validateDigestRef(ref); err == nil {
			t.Fatalf("expected invalid digest ref %q to fail", ref)
		}
	}

	for _, ep := range []string{"", "-10", "epoch", strings.Repeat("1", 13)} {
		if err := validateSourceDateEpoch(ep); err == nil {
			t.Fatalf("expected invalid epoch %q to fail", ep)
		}
	}
}

func TestValidateCosignPinning(t *testing.T) {
	if err := validateCosignPinning("", "", nil); err == nil {
		t.Fatal("expected missing key and identity to fail")
	}
	if err := validateCosignPinning("^https://ci\\.internal/", "", nil); err == nil {
		t.Fatal("expected identity without issuer to fail")
	}
	if err := validateCosignPinning("", "https://idp.internal.corp", nil); err == nil {
		t.Fatal("expected issuer without identity to fail")
	}
	if err := validateCosignPinning("-bad", "https://idp.internal.corp", nil); err == nil {
		t.Fatal("expected leading-dash identity regexp to fail")
	}
	if err := validateCosignPinning("^ci\\.internal$", "http://idp.internal.corp", nil); err == nil {
		t.Fatal("expected plaintext http issuer to fail")
	}
	if err := validateCosignPinning("^ci\\.internal$", "https://idp.internal.corp", nil); err != nil {
		t.Fatalf("expected valid identity/issuer pair, got: %v", err)
	}
	if err := validateCosignPinning("", "", &dagger.File{}); err != nil {
		t.Fatalf("expected valid public key pinning, got: %v", err)
	}
	if err := validateCosignPinning("^ci\\.internal$", "https://idp.internal.corp", &dagger.File{}); err == nil {
		t.Fatal("expected both key and identity/issuer to fail")
	}
}

func TestMethodsRejectInvalidInputs(t *testing.T) {
	m := &ReleaseBundle{ToolchainImage: validSupplyChainImage, SourceDateEpoch: "1735689600"}
	if _, err := m.PackageAndAttest(context.Background(), "-bad@sha256:"+strings.Repeat("a", 64), nil, nil, "^ci$", "https://idp.internal.corp", nil, nil); err == nil {
		t.Fatal("expected PackageAndAttest to reject leading-dash ref")
	}
	if _, err := m.PackageAndAttest(context.Background(), validSupplyChainImage, nil, nil, "", "", nil, nil); err == nil {
		t.Fatal("expected PackageAndAttest to reject unpinned cosign verification")
	}
	bad := &ReleaseBundle{ToolchainImage: "supply-chain:latest", SourceDateEpoch: "1735689600"}
	if _, err := bad.GenerateDualSboms(context.Background()); err == nil {
		t.Fatal("expected GenerateDualSboms to reject unpinned image")
	}
}

func TestGenerateDualSbomsEnforcesCbomAndStandardQuality(t *testing.T) {
	for _, want := range []string{
		"sbom-tools --offline quality --profile cbom --min-score 85 -o summary /out/dagger-stack.cdx.json",
		"sbom-tools --offline quality --profile standard --min-score 80 -o summary /out/dagger-stack.cdx.json",
	} {
		if !strings.Contains(generateDualSbomsScript, want) {
			t.Fatalf("expected generateDualSbomsScript to contain %q, got: %s", want, generateDualSbomsScript)
		}
	}
}
