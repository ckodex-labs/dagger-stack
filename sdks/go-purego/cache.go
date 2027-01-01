package gopurego

import (
	"fmt"
	"strings"
)

// CacheSharingMode mirrors Dagger's GraphQL CacheSharingMode enum.
type CacheSharingMode string

const (
	CacheSharingShared  CacheSharingMode = "SHARED"
	CacheSharingPrivate CacheSharingMode = "PRIVATE"
	CacheSharingLocked  CacheSharingMode = "LOCKED"
)

// Validate ensures the sharing mode is one of SHARED, PRIVATE, or LOCKED.
func (m CacheSharingMode) Validate() error {
	switch m {
	case CacheSharingShared, CacheSharingPrivate, CacheSharingLocked:
		return nil
	default:
		return fmt.Errorf("invalid cache sharing mode %q: expected SHARED, PRIVATE, or LOCKED", m)
	}
}

const maxCacheKeyLen = 128

// CacheMountSpec describes a validated Dagger cache volume mount.
type CacheMountSpec struct {
	Key          string
	MountPath    string
	Sharing      CacheSharingMode
	Owner        string
	Source       string
	Expand       bool
	InheritOwner bool
	Mergeable    bool
}

func isValidCacheKeyChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == ':' || b == '-'
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateCacheKey(key string) error {
	if len(key) == 0 || len(key) > maxCacheKeyLen {
		return fmt.Errorf("invalid cache key length %d: must be 1..=%d", len(key), maxCacheKeyLen)
	}
	for i := 0; i < len(key); i++ {
		if !isValidCacheKeyChar(key[i]) {
			return fmt.Errorf("invalid character %q in cache key %q: allowed [a-zA-Z0-9._:-]", key[i], key)
		}
	}
	return nil
}

func validateMountPath(mountPath string) error {
	if mountPath == "" {
		return fmt.Errorf("cache mount path must not be empty")
	}
	if hasControlChar(mountPath) {
		return fmt.Errorf("cache mount path contains control or NUL character")
	}
	if mountPath[0] != '/' {
		return fmt.Errorf("cache mount path %q must be absolute POSIX path", mountPath)
	}
	for _, seg := range strings.Split(mountPath, "/") {
		if seg == ".." {
			return fmt.Errorf("cache mount path %q must not contain '..' traversal segment", mountPath)
		}
	}
	return nil
}

// Validate checks key characters/length, absolute traversal-free POSIX mount path,
// sharing mode, and control-character safety on optional owner/source fields.
func (s CacheMountSpec) Validate() error {
	if err := validateCacheKey(s.Key); err != nil {
		return err
	}
	if err := validateMountPath(s.MountPath); err != nil {
		return err
	}
	if err := s.Sharing.Validate(); err != nil {
		return err
	}
	if s.Owner != "" && hasControlChar(s.Owner) {
		return fmt.Errorf("cache owner contains control or NUL character")
	}
	if s.Source != "" && hasControlChar(s.Source) {
		return fmt.Errorf("cache source contains control or NUL character")
	}
	return nil
}

// BuildCacheKey joins validated cache key components with ':' and enforces 1..=128 length.
func BuildCacheKey(namespace, toolchain, target, variant, lockDigest string) (string, error) {
	if namespace == "" {
		return "", fmt.Errorf("cache key namespace must not be empty")
	}
	if toolchain == "" {
		return "", fmt.Errorf("cache key toolchain must not be empty")
	}
	rawParts := []string{namespace, toolchain, target, variant, lockDigest}
	parts := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		if part == "" {
			continue
		}
		for i := 0; i < len(part); i++ {
			if !isValidCacheKeyChar(part[i]) {
				return "", fmt.Errorf("invalid character %q in cache key segment %q", part[i], part)
			}
		}
		parts = append(parts, part)
	}
	key := strings.Join(parts, ":")
	if err := validateCacheKey(key); err != nil {
		return "", err
	}
	return key, nil
}

func presetCache(key, mountPath string, sharing CacheSharingMode) (CacheMountSpec, error) {
	spec := CacheMountSpec{
		Key:       key,
		MountPath: mountPath,
		Sharing:   sharing,
	}
	if err := spec.Validate(); err != nil {
		return CacheMountSpec{}, err
	}
	return spec, nil
}

// Standard toolchain cache presets using LOCKED sharing for mutable caches.
func CargoRegistryCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/root/.cargo/registry", CacheSharingLocked)
}

func CargoGitCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/root/.cargo/git", CacheSharingLocked)
}

func CargoTargetCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/workspace/target", CacheSharingLocked)
}

func GoModCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/go/pkg/mod", CacheSharingLocked)
}

func GoBuildCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/root/.cache/go-build", CacheSharingLocked)
}

func ZigGlobalCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/root/.cache/zig", CacheSharingLocked)
}

func DotnetNugetCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/root/.nuget/packages", CacheSharingLocked)
}

func SwiftPMCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/root/.cache/org.swift.swiftpm", CacheSharingLocked)
}

func PipCache(key string) (CacheMountSpec, error) {
	return presetCache(key, "/root/.cache/pip", CacheSharingLocked)
}

// escapeGraphQLString quotes and escapes a string literal according to the GraphQL specification.
func escapeGraphQLString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c == 0x7f {
				fmt.Fprintf(&b, `\u%04x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// BuildCacheVolumeQuery validates spec and builds a GraphQL cacheVolume query returning its id.
func BuildCacheVolumeQuery(spec CacheMountSpec) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	args := make([]string, 0, 5)
	args = append(args, "key: "+escapeGraphQLString(spec.Key))
	if spec.Source != "" {
		args = append(args, "source: "+escapeGraphQLString(spec.Source))
	}
	args = append(args, "sharing: "+string(spec.Sharing))
	if spec.Owner != "" {
		args = append(args, "owner: "+escapeGraphQLString(spec.Owner))
	}
	if spec.Mergeable {
		args = append(args, "mergeable: true")
	}
	return fmt.Sprintf("{ cacheVolume(%s) { id } }", strings.Join(args, ", ")), nil
}

// BuildMountedCacheFragment validates spec and cacheID and returns a withMountedCache(...) GraphQL field call.
func BuildMountedCacheFragment(spec CacheMountSpec, cacheID string) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	if cacheID == "" {
		return "", fmt.Errorf("cache ID must not be empty")
	}
	if hasControlChar(cacheID) {
		return "", fmt.Errorf("cache ID contains control or NUL character")
	}
	args := make([]string, 0, 7)
	args = append(args, "path: "+escapeGraphQLString(spec.MountPath))
	args = append(args, "cache: "+escapeGraphQLString(cacheID))
	if spec.Source != "" {
		args = append(args, "source: "+escapeGraphQLString(spec.Source))
	}
	args = append(args, "sharing: "+string(spec.Sharing))
	if spec.Owner != "" {
		args = append(args, "owner: "+escapeGraphQLString(spec.Owner))
	}
	if spec.InheritOwner {
		args = append(args, "inheritOwner: true")
	}
	if spec.Expand {
		args = append(args, "expand: true")
	}
	return fmt.Sprintf("withMountedCache(%s)", strings.Join(args, ", ")), nil
}
