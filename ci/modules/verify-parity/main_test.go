package main

import (
	"context"
	"strings"
	"testing"
)

const validVerifyImage = "registry.internal.corp/toolchains/verify-formal:1.0.0@sha256:bceeea5048be0c419b382795118d8f82efcaf2bb96d8e5e7d96297b5a06fa5e9"

func TestValidateImageRef(t *testing.T) {
	if err := validateImageRef(validVerifyImage); err != nil {
		t.Fatalf("expected valid default image ref, got: %v", err)
	}
	for _, img := range []string{
		"",
		"registry.internal.corp/toolchains/verify-formal:1.0.0",
		"-registry.internal.corp/v@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/v@x@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/../v@sha256:" + strings.Repeat("a", 64),
		"registry.internal.corp/v@sha256:" + strings.Repeat("A", 64),
		"registry.internal.corp/v\n@sha256:" + strings.Repeat("a", 64),
	} {
		if err := validateImageRef(img); err == nil {
			t.Fatalf("expected invalid image ref %q to fail", img)
		}
	}
}

func TestVerifyAllRejectsInvalidImage(t *testing.T) {
	m := &VerifyParity{ToolchainImage: "verify-formal:latest"}
	if _, err := m.VerifyAll(context.Background()); err == nil {
		t.Fatal("expected VerifyAll to reject unpinned image")
	}
}
