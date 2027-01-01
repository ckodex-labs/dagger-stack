package gopurego

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGraphQLErrorParsing(t *testing.T) {
	execPayload := []byte(`{
		"data": null,
		"errors": [{
			"message": "process \"sh -c exit 42\" did not complete successfully: exit code: 42",
			"locations": [{"line": 2, "column": 5}],
			"path": ["container", "withExec", 0, "stdout"],
			"extensions": {
				"_type": "EXEC_ERROR",
				"cmd": ["sh", "-c", "exit 42"],
				"exitCode": 42,
				"stdout": "out-line",
				"stderr": "err-line"
			}
		}]
	}`)

	errs, err := ParseGraphQLErrors(execPayload)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(errs) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errs))
	}
	e := errs[0]
	if len(e.Locations) != 1 || e.Locations[0].Line != 2 || e.Locations[0].Column != 5 {
		t.Fatalf("unexpected locations: %+v", e.Locations)
	}
	if len(e.Path) != 4 || e.Path[0].Field != "container" || !e.Path[2].IsIndex || e.Path[2].Index != 0 {
		t.Fatalf("unexpected path: %+v", e.Path)
	}
	if e.ExecError == nil {
		t.Fatalf("expected EXEC_ERROR extension")
	}
	if e.ExecError.ExitCode != 42 || e.ExecError.Stdout != "out-line" || e.ExecError.Stderr != "err-line" {
		t.Fatalf("unexpected EXEC_ERROR payload: %+v", e.ExecError)
	}
	if len(e.ExecError.Cmd) != 3 || e.ExecError.Cmd[2] != "exit 42" {
		t.Fatalf("unexpected EXEC_ERROR cmd: %+v", e.ExecError.Cmd)
	}

	domErr := &GraphQLDomainError{Errors: errs}
	if domErr.ExecError() == nil || domErr.ExecError().ExitCode != 42 {
		t.Fatalf("expected domain error to expose EXEC_ERROR")
	}
	if !strings.Contains(domErr.Error(), "EXEC_ERROR") || !strings.Contains(domErr.Error(), "42") {
		t.Fatalf("unexpected domain error string: %q", domErr.Error())
	}

	// Standard error without EXEC_ERROR
	otherPayload := []byte(`{"errors":[{"message":"boom","extensions":{"_type":"CUSTOM_ERR"}}]}`)
	otherErrs, err := ParseGraphQLErrors(otherPayload)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(otherErrs) != 1 || otherErrs[0].ExecError != nil || otherErrs[0].ExtensionKind != "CUSTOM_ERR" {
		t.Fatalf("unexpected other error: %+v", otherErrs)
	}

	// No errors / null errors / empty array
	for _, okPayload := range []string{
		`{"data":{"version":"v1.0.1"}}`,
		`{"data":{},"errors":null}`,
		`{"data":{},"errors":[]}`,
	} {
		parsed, err := ParseGraphQLErrors([]byte(okPayload))
		if err != nil || parsed != nil {
			t.Fatalf("expected nil,nil for %s, got (%+v, %v)", okPayload, parsed, err)
		}
	}

	// Malformed inputs must fail cleanly without panicking
	for _, badPayload := range []string{
		``,
		`{not-json`,
		`{"errors":"not-an-array"}`,
		`{"errors":[{"path":[true]}]}`,
	} {
		if _, err := ParseGraphQLErrors([]byte(badPayload)); err == nil {
			t.Fatalf("expected error for malformed payload %q", badPayload)
		}
	}
}

func TestSessionPortURI(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"8080", "http://127.0.0.1:8080/query"},
		{" 65535 ", "http://127.0.0.1:65535/query"},
		{"1", "http://127.0.0.1:1/query"},
	}
	for _, tc := range cases {
		got, err := ParseSessionPortURI(tc.raw)
		if err != nil {
			t.Fatalf("ParseSessionPortURI(%q) failed: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseSessionPortURI(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	for _, bad := range []string{"", "   ", "0", "65536", "-1", "+8080", "not-a-port", "8080/query"} {
		if _, err := ParseSessionPortURI(bad); err == nil {
			t.Fatalf("expected error for invalid port %q", bad)
		}
	}

	cfg := DefaultSessionConfig()
	if cfg.ConnectTimeout != DefaultSessionConnectTimeout {
		t.Fatalf("unexpected default connect timeout: %v", cfg.ConnectTimeout)
	}
	if cfg.LoadWorkspaceModules {
		t.Fatalf("expected LoadWorkspaceModules to default to false")
	}
}

func TestCacheValidationAndPresets(t *testing.T) {
	key, err := BuildCacheKey("ckx", "cargo", "aarch64-apple-darwin", "release", "sha384:abcd")
	if err != nil {
		t.Fatalf("BuildCacheKey failed: %v", err)
	}
	if key != "ckx:cargo:aarch64-apple-darwin:release:sha384:abcd" {
		t.Fatalf("unexpected key: %q", key)
	}

	if _, err := BuildCacheKey("", "cargo", "", "", ""); err == nil {
		t.Fatalf("expected error for empty namespace")
	}
	if _, err := BuildCacheKey("ckx", "", "", "", ""); err == nil {
		t.Fatalf("expected error for empty toolchain")
	}
	if _, err := BuildCacheKey("ckx", "cargo/bad", "", "", ""); err == nil {
		t.Fatalf("expected error for slash in key segment")
	}

	maxKey := strings.Repeat("a", maxCacheKeyLen)
	tooLongKey := strings.Repeat("a", maxCacheKeyLen+1)
	if err := (CacheMountSpec{Key: maxKey, MountPath: "/cache", Sharing: CacheSharingLocked}).Validate(); err != nil {
		t.Fatalf("expected len=%d key to be valid: %v", maxCacheKeyLen, err)
	}
	if err := (CacheMountSpec{Key: tooLongKey, MountPath: "/cache", Sharing: CacheSharingLocked}).Validate(); err == nil {
		t.Fatalf("expected len=%d key to be rejected", maxCacheKeyLen+1)
	}

	for _, bad := range []CacheMountSpec{
		{Key: "bad key", MountPath: "/cache", Sharing: CacheSharingLocked},
		{Key: "ok", MountPath: "relative/path", Sharing: CacheSharingLocked},
		{Key: "ok", MountPath: "/cache/../escape", Sharing: CacheSharingLocked},
		{Key: "ok", MountPath: "/cache\x00evil", Sharing: CacheSharingLocked},
		{Key: "ok", MountPath: "/cache\nline", Sharing: CacheSharingLocked},
		{Key: "ok", MountPath: "/cache", Sharing: CacheSharingMode("UNKNOWN")},
		{Key: "ok", MountPath: "/cache", Sharing: CacheSharingShared, Owner: "root\n"},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected validation error for %+v", bad)
		}
	}

	presets := []struct {
		name string
		fn   func(string) (CacheMountSpec, error)
		path string
	}{
		{"cargo-registry", CargoRegistryCache, "/root/.cargo/registry"},
		{"cargo-git", CargoGitCache, "/root/.cargo/git"},
		{"cargo-target", CargoTargetCache, "/workspace/target"},
		{"go-mod", GoModCache, "/go/pkg/mod"},
		{"go-build", GoBuildCache, "/root/.cache/go-build"},
		{"zig-global", ZigGlobalCache, "/root/.cache/zig"},
		{"dotnet-nuget", DotnetNugetCache, "/root/.nuget/packages"},
		{"swiftpm", SwiftPMCache, "/root/.cache/org.swift.swiftpm"},
		{"pip", PipCache, "/root/.cache/pip"},
	}
	for _, p := range presets {
		spec, err := p.fn(key)
		if err != nil {
			t.Fatalf("preset %s failed: %v", p.name, err)
		}
		if spec.MountPath != p.path || spec.Sharing != CacheSharingLocked {
			t.Fatalf("preset %s unexpected spec: %+v", p.name, spec)
		}
	}
}

func TestParityCacheQueryBuilders(t *testing.T) {
	spec := CacheMountSpec{
		Key:          "ckx:zig:darwin",
		MountPath:    `/root/.cache/zig"dir`,
		Sharing:      CacheSharingLocked,
		Owner:        "1000:1000",
		Source:       "src-id-1",
		Expand:       true,
		InheritOwner: true,
		Mergeable:    true,
	}

	q, err := BuildCacheVolumeQuery(spec)
	if err != nil {
		t.Fatalf("BuildCacheVolumeQuery failed: %v", err)
	}
	for _, want := range []string{
		`key: "ckx:zig:darwin"`,
		`source: "src-id-1"`,
		`sharing: LOCKED`,
		`owner: "1000:1000"`,
		`mergeable: true`,
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("query %q missing %q", q, want)
		}
	}

	frag, err := BuildMountedCacheFragment(spec, `cache\id"1`)
	if err != nil {
		t.Fatalf("BuildMountedCacheFragment failed: %v", err)
	}
	for _, want := range []string{
		`path: "/root/.cache/zig\"dir"`,
		`cache: "cache\\id\"1"`,
		`sharing: LOCKED`,
		`inheritOwner: true`,
		`expand: true`,
	} {
		if !strings.Contains(frag, want) {
			t.Fatalf("fragment %q missing %q", frag, want)
		}
	}

	if _, err := BuildMountedCacheFragment(spec, ""); err == nil {
		t.Fatalf("expected error for empty cacheID")
	}
	if _, err := BuildMountedCacheFragment(spec, "bad\x00id"); err == nil {
		t.Fatalf("expected error for NUL in cacheID")
	}
}

func TestResolveDefaultLibraryPath(t *testing.T) {
	tmpDir := t.TempDir()
	fakeLib := filepath.Join(tmpDir, "liblibdagger_ffi.dylib")
	if err := os.WriteFile(fakeLib, []byte{}, 0o600); err != nil {
		t.Fatalf("write fake lib: %v", err)
	}
	t.Setenv("DAGGER_LIB_PATH", fakeLib)
	t.Setenv("HOME", tmpDir)

	got, err := ResolveDefaultLibraryPath()
	if err != nil {
		t.Fatalf("expected DAGGER_LIB_PATH resolution to succeed: %v", err)
	}
	if got != fakeLib {
		t.Fatalf("ResolveDefaultLibraryPath() = %q, want %q", got, fakeLib)
	}

	t.Setenv("DAGGER_LIB_PATH", "")
	_, err = ResolveDefaultLibraryPath()
	if err == nil {
		t.Fatalf("expected ResolveDefaultLibraryPath to fail closed when library is missing")
	}
	if !strings.Contains(err.Error(), "https://ckodex-labs.github.io/dagger-stack/") {
		t.Fatalf("expected feed URL hint in error, got: %v", err)
	}
}
