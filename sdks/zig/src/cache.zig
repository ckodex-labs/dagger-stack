//! Validated cache volume specs, deterministic key builder, toolchain presets,
//! and typed `gen.Query` / `gen.Container` mounting helpers for `sdks/zig`.
const std = @import("std");
const gen = @import("gen.zig");

pub const MAX_CACHE_KEY_LEN: usize = 128;

pub const CacheError = error{
    InvalidCacheKeyLength,
    InvalidCacheKeyChar,
    EmptyNamespace,
    EmptyToolchain,
    EmptyMountPath,
    RelativeMountPath,
    PathTraversal,
    ControlCharInField,
    OutOfMemory,
};

pub const CacheMountSpec = struct {
    key: []const u8,
    mount_path: []const u8,
    sharing: gen.CacheSharingMode = .LOCKED,
    owner: ?[]const u8 = null,
    source: ?[]const u8 = null,
    expand: ?bool = null,
    inherit_owner: ?bool = null,
    mergeable: ?bool = null,
};

fn isValidCacheKeyChar(b: u8) bool {
    return (b >= 'a' and b <= 'z') or
        (b >= 'A' and b <= 'Z') or
        (b >= '0' and b <= '9') or
        b == '.' or b == '_' or b == ':' or b == '-';
}

fn hasControlChar(s: []const u8) bool {
    for (s) |b| {
        if (b < 0x20 or b == 0x7f) return true;
    }
    return false;
}

pub fn validateCacheKey(key: []const u8) CacheError!void {
    if (key.len == 0 or key.len > MAX_CACHE_KEY_LEN) {
        return error.InvalidCacheKeyLength;
    }
    for (key) |b| {
        if (!isValidCacheKeyChar(b)) return error.InvalidCacheKeyChar;
    }
}

pub fn validateMountPath(mount_path: []const u8) CacheError!void {
    if (mount_path.len == 0) return error.EmptyMountPath;
    if (hasControlChar(mount_path)) return error.ControlCharInField;
    if (mount_path[0] != '/') return error.RelativeMountPath;
    var it = std.mem.splitScalar(u8, mount_path, '/');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return error.PathTraversal;
    }
}

pub fn validateCacheMount(spec: CacheMountSpec) CacheError!void {
    try validateCacheKey(spec.key);
    try validateMountPath(spec.mount_path);
    if (spec.owner) |owner| {
        if (hasControlChar(owner)) return error.ControlCharInField;
    }
    if (spec.source) |source| {
        if (hasControlChar(source)) return error.ControlCharInField;
    }
}

pub fn buildCacheKey(
    allocator: std.mem.Allocator,
    namespace: []const u8,
    toolchain: []const u8,
    target: ?[]const u8,
    variant: ?[]const u8,
    lock_digest: ?[]const u8,
) CacheError![]u8 {
    if (namespace.len == 0) return error.EmptyNamespace;
    if (toolchain.len == 0) return error.EmptyToolchain;

    const parts = [_]?[]const u8{ namespace, toolchain, target, variant, lock_digest };
    var total_len: usize = 0;
    var count: usize = 0;
    for (parts) |maybe_part| {
        const part = maybe_part orelse continue;
        if (part.len == 0) continue;
        for (part) |b| {
            if (!isValidCacheKeyChar(b)) return error.InvalidCacheKeyChar;
        }
        if (count > 0) total_len += 1;
        total_len += part.len;
        count += 1;
    }
    if (total_len == 0 or total_len > MAX_CACHE_KEY_LEN) {
        return error.InvalidCacheKeyLength;
    }

    const out = try allocator.alloc(u8, total_len);
    var offset: usize = 0;
    var wrote: usize = 0;
    for (parts) |maybe_part| {
        const part = maybe_part orelse continue;
        if (part.len == 0) continue;
        if (wrote > 0) {
            out[offset] = ':';
            offset += 1;
        }
        @memcpy(out[offset .. offset + part.len], part);
        offset += part.len;
        wrote += 1;
    }
    return out;
}

fn preset(key: []const u8, mount_path: []const u8, sharing: gen.CacheSharingMode) CacheError!CacheMountSpec {
    const spec: CacheMountSpec = .{
        .key = key,
        .mount_path = mount_path,
        .sharing = sharing,
    };
    try validateCacheMount(spec);
    return spec;
}

pub fn cargoRegistryCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/root/.cargo/registry", .LOCKED);
}

pub fn cargoGitCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/root/.cargo/git", .LOCKED);
}

pub fn cargoTargetCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/workspace/target", .LOCKED);
}

pub fn goModCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/go/pkg/mod", .LOCKED);
}

pub fn goBuildCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/root/.cache/go-build", .LOCKED);
}

pub fn zigGlobalCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/root/.cache/zig", .LOCKED);
}

pub fn dotnetNugetCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/root/.nuget/packages", .LOCKED);
}

pub fn swiftPmCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/root/.cache/org.swift.swiftpm", .LOCKED);
}

pub fn pipCache(key: []const u8) CacheError!CacheMountSpec {
    return preset(key, "/root/.cache/pip", .LOCKED);
}

/// Builds a validated `gen.CacheVolume` selection from `query`.
pub fn buildCacheVolume(query: gen.Query, spec: CacheMountSpec) !gen.CacheVolume {
    try validateCacheMount(spec);
    return query.cacheVolume(spec.key, spec.source, spec.sharing, spec.owner, spec.mergeable);
}

/// Validates `spec` and applies `withMountedCache` on `container`.
pub fn mountCacheSpec(
    query: gen.Query,
    container: gen.Container,
    spec: CacheMountSpec,
    cache_id: []const u8,
) !gen.Container {
    _ = query;
    try validateCacheMount(spec);
    if (cache_id.len == 0) return error.InvalidCacheKeyLength;
    if (hasControlChar(cache_id)) return error.ControlCharInField;
    return container.withMountedCache(
        spec.mount_path,
        cache_id,
        spec.source,
        spec.sharing,
        spec.owner,
        spec.inherit_owner,
        spec.expand,
    );
}

test "buildCacheKey, validateCacheMount, and presets" {
    const key = try buildCacheKey(std.testing.allocator, "ckx", "zig", "aarch64-macos", "release", "sha384:abcd");
    defer std.testing.allocator.free(key);
    try std.testing.expectEqualStrings("ckx:zig:aarch64-macos:release:sha384:abcd", key);

    try std.testing.expectError(error.EmptyNamespace, buildCacheKey(std.testing.allocator, "", "zig", null, null, null));
    try std.testing.expectError(error.EmptyToolchain, buildCacheKey(std.testing.allocator, "ckx", "", null, null, null));
    try std.testing.expectError(error.InvalidCacheKeyChar, buildCacheKey(std.testing.allocator, "ckx", "zig/bad", null, null, null));

    const max_key: [MAX_CACHE_KEY_LEN]u8 = @splat('a');
    const too_long: [MAX_CACHE_KEY_LEN + 1]u8 = @splat('a');
    try validateCacheMount(.{ .key = &max_key, .mount_path = "/cache", .sharing = .LOCKED });
    try std.testing.expectError(
        error.InvalidCacheKeyLength,
        validateCacheMount(.{ .key = &too_long, .mount_path = "/cache", .sharing = .LOCKED }),
    );
    try std.testing.expectError(
        error.InvalidCacheKeyChar,
        validateCacheMount(.{ .key = "bad key", .mount_path = "/cache" }),
    );
    try std.testing.expectError(
        error.RelativeMountPath,
        validateCacheMount(.{ .key = "ok", .mount_path = "relative/path" }),
    );
    try std.testing.expectError(
        error.PathTraversal,
        validateCacheMount(.{ .key = "ok", .mount_path = "/cache/../escape" }),
    );
    try std.testing.expectError(
        error.ControlCharInField,
        validateCacheMount(.{ .key = "ok", .mount_path = "/cache\x00bad" }),
    );

    const zig_spec = try zigGlobalCache(key);
    try std.testing.expectEqualStrings("/root/.cache/zig", zig_spec.mount_path);
    try std.testing.expectEqual(gen.CacheSharingMode.LOCKED, zig_spec.sharing);

    const cargo_reg = try cargoRegistryCache(key);
    try std.testing.expectEqualStrings("/root/.cargo/registry", cargo_reg.mount_path);
    const cargo_git = try cargoGitCache(key);
    try std.testing.expectEqualStrings("/root/.cargo/git", cargo_git.mount_path);
    const cargo_tgt = try cargoTargetCache(key);
    try std.testing.expectEqualStrings("/workspace/target", cargo_tgt.mount_path);
    const go_mod = try goModCache(key);
    try std.testing.expectEqualStrings("/go/pkg/mod", go_mod.mount_path);
    const go_build = try goBuildCache(key);
    try std.testing.expectEqualStrings("/root/.cache/go-build", go_build.mount_path);
    const nuget = try dotnetNugetCache(key);
    try std.testing.expectEqualStrings("/root/.nuget/packages", nuget.mount_path);
    const swift = try swiftPmCache(key);
    try std.testing.expectEqualStrings("/root/.cache/org.swift.swiftpm", swift.mount_path);
    const pip = try pipCache(key);
    try std.testing.expectEqualStrings("/root/.cache/pip", pip.mount_path);
}
