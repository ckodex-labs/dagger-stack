package main

import (
	"context"
	"testing"
)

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
		{"../evil", "ckx-dagger"},
		{"x86_64/linux", "ckx-dagger"},
		{`x86_64\linux`, "ckx-dagger"},
		{"x86_64.linux", "ckx-dagger"},
		{"x86_64;id", "ckx-dagger"},
		{"x86_64-unknown-linux-gnu", ""},
		{"x86_64-unknown-linux-gnu", "."},
		{"x86_64-unknown-linux-gnu", ".."},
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

func TestBuildRejectsInvalidInputs(t *testing.T) {
	m := &RustCi{}
	if _, err := m.Build(context.Background(), nil, "../bad", "app", nil); err == nil {
		t.Fatal("expected Build to reject invalid target")
	}
	if _, err := m.Build(context.Background(), nil, "x86_64-unknown-linux-gnu", "..", nil); err == nil {
		t.Fatal("expected Build to reject parent traversal binary name")
	}
}
