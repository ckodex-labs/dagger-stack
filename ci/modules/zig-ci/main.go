package main

import (
	"context"
	"dagger/zig-ci/internal/dagger"
	"fmt"
	"regexp"
	"strings"
)

var (
	validZigTargetRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	validImageRefRe       = regexp.MustCompile(`^[^@\s[:cntrl:]-][^@\s[:cntrl:]]*@sha256:[0-9a-f]{64}$`)
	validCachePartitionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	validZigOptimize      = map[string]bool{
		"Debug":        true,
		"ReleaseSafe":  true,
		"ReleaseFast":  true,
		"ReleaseSmall": true,
	}
)

func validateImageRef(ref string) error {
	if !validImageRefRe.MatchString(ref) || strings.Contains(ref, "..") {
		return fmt.Errorf("invalid digest-pinned image reference %q", ref)
	}
	return nil
}

func validateCachePartition(part string) error {
	if part == "" {
		return nil
	}
	if !validCachePartitionRe.MatchString(part) || strings.Contains(part, "..") {
		return fmt.Errorf("invalid cache partition key %q", part)
	}
	return nil
}

func validateBuildInputs(target, optimize string) error {
	if !validZigTargetRe.MatchString(target) || strings.Contains(target, "..") {
		return fmt.Errorf("invalid Zig target %q", target)
	}
	if !validZigOptimize[optimize] {
		return fmt.Errorf("invalid Zig optimize mode %q", optimize)
	}
	return nil
}

func validateModuleConfig(toolchainImage, cachePartition string) error {
	if err := validateImageRef(toolchainImage); err != nil {
		return err
	}
	return validateCachePartition(cachePartition)
}

// ZigCi provides air-gapped, cross-compiling build and test primitives for Zig projects.
type ZigCi struct {
	Source         *dagger.Directory
	ToolchainImage string
	CachePartition string
}

// New binds the workspace while excluding Zig's local cache and default install prefix.
func New(
	ws *dagger.Workspace,
	// Digest-pinned internal Zig toolchain image
	// +default="registry.internal.corp/toolchains/zig-hardened:0.17.1@sha256:3de6841b782b61b497b580c60f0ebc3c878c01cd94b1c6fa82e26709203581c1"
	toolchainImage string,
	// Optional SHA-384 CachePartition key from dagger-lb preventing cross-tier cache pollution
	// +default=""
	cachePartition string,
) (*ZigCi, error) {
	if err := validateModuleConfig(toolchainImage, cachePartition); err != nil {
		return nil, err
	}
	return &ZigCi{
		Source: ws.Directory("/", dagger.WorkspaceDirectoryOpts{
			Exclude: []string{
				".zig-cache/",
				"zig-out/",
				".git/",
				"artifacts/",
			},
			Gitignore: true,
		}),
		ToolchainImage: toolchainImage,
		CachePartition: cachePartition,
	}, nil
}

func (m *ZigCi) baseEnv(
	offlinePackages *dagger.Directory,
	internalCA *dagger.File,
) *dagger.Container {
	globalKey := "zig-global-cache-v1"
	localKey := "zig-local-cache-v1"
	if m.CachePartition != "" {
		globalKey = fmt.Sprintf("zig-global-%s", m.CachePartition)
		localKey = fmt.Sprintf("zig-local-%s", m.CachePartition)
	}
	globalCache := dag.CacheVolume(globalKey)
	localCache := dag.CacheVolume(localKey)

	ctr := dag.Container().
		From(m.ToolchainImage).
		WithWorkdir("/src").
		WithDirectory("/src", m.Source).
		WithMountedCache("/var/cache/zig/global", globalCache, dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeShared,
		}).
		WithMountedCache("/var/cache/zig/local", localCache, dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeLocked,
		}).
		WithEnvVariable("ZIG_GLOBAL_CACHE_DIR", "/var/cache/zig/global").
		WithEnvVariable("ZIG_LOCAL_CACHE_DIR", "/var/cache/zig/local")

	if offlinePackages != nil {
		ctr = ctr.WithMountedDirectory("/var/cache/zig/global/p", offlinePackages)
	}

	if internalCA != nil {
		ctr = ctr.
			WithFile("/usr/local/share/ca-certificates/corp-ca.crt", internalCA).
			WithExec([]string{"update-ca-certificates"}).
			WithEnvVariable("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
	}

	return ctr
}

// Build cross-compiles the Zig project offline into a clean installation prefix directory.
func (m *ZigCi) Build(
	ctx context.Context,
	// +optional
	offlinePackages *dagger.Directory,
	// +default="x86_64-linux-musl"
	target string,
	// +default="ReleaseSafe"
	optimize string,
	// +default=false
	useSystemLibs bool,
	// +optional
	internalCA *dagger.File,
) (*dagger.Directory, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.CachePartition); err != nil {
		return nil, err
	}
	if err := validateBuildInputs(target, optimize); err != nil {
		return nil, err
	}
	args := []string{
		"zig", "build",
		"--prefix", "/out",
		fmt.Sprintf("-Dtarget=%s", target),
		fmt.Sprintf("-Doptimize=%s", optimize),
	}
	if useSystemLibs {
		args = append(args, "--system")
	}

	return m.baseEnv(offlinePackages, internalCA).
		WithExec(args).
		Directory("/out"), nil
}

// Test verifies Zig formatting conformance and runs the unit test suite offline.
func (m *ZigCi) Test(
	ctx context.Context,
	// +optional
	offlinePackages *dagger.Directory,
) (string, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.CachePartition); err != nil {
		return "", err
	}
	return m.baseEnv(offlinePackages, nil).
		WithExec([]string{"zig", "fmt", "--check", "."}).
		WithExec([]string{"zig", "build", "test", "--summary", "all"}).
		Stdout(ctx)
}

// ReleaseMatrix cross-compiles Linux amd64 and arm64 binaries and bundles both prefixes cleanly.
func (m *ZigCi) ReleaseMatrix(
	ctx context.Context,
	// +optional
	offlinePackages *dagger.Directory,
) (*dagger.Directory, error) {
	if err := validateModuleConfig(m.ToolchainImage, m.CachePartition); err != nil {
		return nil, err
	}
	targets := []string{"x86_64-linux-musl", "aarch64-linux-musl"}
	bundle := dag.Directory()

	for _, t := range targets {
		out, err := m.Build(ctx, offlinePackages, t, "ReleaseSafe", false, nil)
		if err != nil {
			return nil, err
		}
		bundle = bundle.WithDirectory(t, out)
	}

	return bundle, nil
}
