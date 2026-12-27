const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const cnsa2 = @import("cnsa2_crypto");

pub const merkle = @import("merkle.zig");
pub const proxy = @import("proxy.zig");

pub const EnginePool = enum {
    protected_rw,
    isolated_pr_ro,

    pub fn asStr(self: EnginePool) []const u8 {
        return switch (self) {
            .protected_rw => "PROTECTED_RW",
            .isolated_pr_ro => "ISOLATED_PR_RO",
        };
    }
};

pub const DrainState = enum {
    active,
    draining,
    offline,
};

pub const EngineNode = struct {
    engine_id: []const u8,
    pool: EnginePool,
    drain_state: DrainState = .active,
    active_sessions: u32 = 0,
    cpu_utilization_bps: u32 = 0,
    memory_utilization_bps: u32 = 0,
    unhealthy: bool = false,
    endpoint: ?[]const u8 = null,

    pub fn isOverloaded(self: EngineNode, max_cpu_bps: u32, max_mem_bps: u32) bool {
        return self.cpu_utilization_bps >= max_cpu_bps or self.memory_utilization_bps >= max_mem_bps;
    }
};

pub const RouteDecision = struct {
    engine_id: []const u8,
    pool: EnginePool,
    cache_read_only: bool,
    spilled_over: bool,
    from_existing_pin: bool,
};

pub const LbError = error{
    NoHealthyEngine,
    PoolMismatch,
    UnauthorizedSpiffe,
    CrossPoolEscalation,
    InvalidCachePartition,
    OutOfMemory,
};

fn writeHexLower(out: []u8, bytes: []const u8) void {
    const hex_chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
}

/// Derives a deterministic SHA-384 cache volume partition key byte-for-byte
/// identical to Rust `libdagger_domain::CachePartition::scoped_volume_key`:
/// `ckx-<12-hex-tenant>-<protected-rw|isolated-pr-ro>-<lowercase-component>-<12-hex-epoch>`.
pub fn cachePartitionKey(
    allocator: std.mem.Allocator,
    tenant_id: []const u8,
    pool: EnginePool,
    policy_epoch: []const u8,
    component: []const u8,
) ![]u8 {
    const t = std.mem.trim(u8, tenant_id, " \t\r\n");
    const ep = std.mem.trim(u8, policy_epoch, " \t\r\n");
    const comp = std.mem.trim(u8, component, " \t\r\n");
    if (t.len == 0 or ep.len == 0 or comp.len == 0) {
        return LbError.InvalidCachePartition;
    }
    for (comp) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '-' or ch == '_';
        if (!ok) return LbError.InvalidCachePartition;
    }

    var t_digest: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(t, &t_digest, .{});
    var ep_digest: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(ep, &ep_digest, .{});

    var t_hex: [12]u8 = undefined;
    writeHexLower(&t_hex, t_digest[0..6]);
    var ep_hex: [12]u8 = undefined;
    writeHexLower(&ep_hex, ep_digest[0..6]);

    const lower_comp = try allocator.alloc(u8, comp.len);
    defer allocator.free(lower_comp);
    for (comp, 0..) |ch, i| {
        lower_comp[i] = std.ascii.toLower(ch);
    }

    const tier_str = switch (pool) {
        .protected_rw => "protected-rw",
        .isolated_pr_ro => "isolated-pr-ro",
    };

    return std.fmt.allocPrint(
        allocator,
        "ckx-{s}-{s}-{s}-{s}",
        .{ t_hex, tier_str, lower_comp, ep_hex },
    );
}

pub fn fnv1a64(bytes: []const u8) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (bytes) |b| {
        h ^= b;
        h *%= 0x0100000001b3;
    }
    return h;
}

pub fn rendezvousScore(
    workspace_identity: []const u8,
    check_target: []const u8,
    engine_id: []const u8,
) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (workspace_identity) |b| {
        h ^= b;
        h *%= 0x0100000001b3;
    }
    h ^= 0;
    h *%= 0x0100000001b3;
    for (check_target) |b| {
        h ^= b;
        h *%= 0x0100000001b3;
    }
    h ^= 0;
    h *%= 0x0100000001b3;
    for (engine_id) |b| {
        h ^= b;
        h *%= 0x0100000001b3;
    }
    return h;
}

pub fn selectTopEngine(
    workspace_identity: []const u8,
    check_target: []const u8,
    engines: []const []const u8,
) ?[]const u8 {
    var best: ?[]const u8 = null;
    var best_score: u64 = 0;
    for (engines) |eng| {
        const s = rendezvousScore(workspace_identity, check_target, eng);
        if (best) |b| {
            if (s > best_score or (s == best_score and std.mem.order(u8, eng, b) == .lt)) {
                best = eng;
                best_score = s;
            }
        } else {
            best = eng;
            best_score = s;
        }
    }
    return best;
}

pub const DEFAULT_PIN_TTL_SECS: i64 = 3600;
pub const MAX_PINNED_SESSIONS: usize = 16_384;

extern "c" fn ferror(stream: *std.c.FILE) c_int;

const MAX_POOL_CONFIG_BYTES: usize = 16 * 1024 * 1024;

fn routerNowUnixS() i64 {
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    if (std.c.clock_gettime(std.c.CLOCK.REALTIME, &ts) != 0) return 0;
    return @intCast(ts.sec);
}

const PinEntry = struct {
    engine_id: []const u8,
    pool: EnginePool,
    last_seen_unix_s: i64,
};

pub const RendezvousRouter = struct {
    allocator: std.mem.Allocator,
    engines: []EngineNode,
    pins: std.StringHashMap(PinEntry),
    max_cpu_bps: u32,
    max_mem_bps: u32,
    pin_ttl_secs: i64 = DEFAULT_PIN_TTL_SECS,

    pub fn init(
        allocator: std.mem.Allocator,
        engines: []EngineNode,
        max_cpu_bps: u32,
        max_mem_bps: u32,
    ) RendezvousRouter {
        return .{
            .allocator = allocator,
            .engines = engines,
            .pins = std.StringHashMap(PinEntry).init(allocator),
            .max_cpu_bps = max_cpu_bps,
            .max_mem_bps = max_mem_bps,
            .pin_ttl_secs = DEFAULT_PIN_TTL_SECS,
        };
    }

    pub fn reapExpiredPins(self: *RendezvousRouter, now_s: i64) usize {
        var removed: usize = 0;
        var batch: [64][]const u8 = undefined;
        while (true) {
            var count: usize = 0;
            var it = self.pins.iterator();
            while (it.next()) |kv| {
                if (now_s - kv.value_ptr.last_seen_unix_s >= self.pin_ttl_secs) {
                    batch[count] = kv.key_ptr.*;
                    count += 1;
                    if (count == batch.len) break;
                }
            }
            if (count == 0) break;
            for (batch[0..count]) |k| {
                if (self.pins.fetchRemove(k)) |kv| {
                    self.allocator.free(kv.key);
                    removed += 1;
                }
            }
        }
        return removed;
    }

    pub fn deinit(self: *RendezvousRouter) void {
        var it = self.pins.keyIterator();
        while (it.next()) |k| {
            self.allocator.free(k.*);
        }
        self.pins.deinit();
    }

    pub fn startDrain(self: *RendezvousRouter, engine_id: []const u8) void {
        for (self.engines) |*node| {
            if (std.mem.eql(u8, node.engine_id, engine_id)) {
                node.drain_state = .draining;
            }
        }
    }

    pub fn quarantineEngine(self: *RendezvousRouter, engine_id: []const u8) void {
        for (self.engines) |*node| {
            if (std.mem.eql(u8, node.engine_id, engine_id)) {
                node.unhealthy = true;
                node.drain_state = .offline;
            }
        }
        var batch: [64][]const u8 = undefined;
        while (true) {
            var count: usize = 0;
            var it = self.pins.iterator();
            while (it.next()) |kv| {
                if (std.mem.eql(u8, kv.value_ptr.engine_id, engine_id)) {
                    batch[count] = kv.key_ptr.*;
                    count += 1;
                    if (count == batch.len) break;
                }
            }
            if (count == 0) break;
            for (batch[0..count]) |k| {
                if (self.pins.fetchRemove(k)) |removed| {
                    self.allocator.free(removed.key);
                }
            }
        }
    }

    pub fn recoverEngine(self: *RendezvousRouter, engine_id: []const u8) void {
        for (self.engines) |*node| {
            if (std.mem.eql(u8, node.engine_id, engine_id)) {
                node.unhealthy = false;
                node.drain_state = .active;
            }
        }
    }

    pub fn releasePin(self: *RendezvousRouter, session_uuid: []const u8) bool {
        if (self.pins.fetchRemove(session_uuid)) |kv| {
            self.allocator.free(kv.key);
            return true;
        }
        return false;
    }

    pub fn remainingPins(self: *const RendezvousRouter, engine_id: []const u8) usize {
        var count: usize = 0;
        var it = self.pins.valueIterator();
        while (it.next()) |entry| {
            if (std.mem.eql(u8, entry.engine_id, engine_id)) {
                count += 1;
            }
        }
        return count;
    }

    pub fn authorizeAndRoute(
        self: *RendezvousRouter,
        spiffe_id: []const u8,
        session_uuid: []const u8,
        workspace_identity: []const u8,
        check_target: []const u8,
        protected_branch: bool,
    ) LbError!RouteDecision {
        if (!std.mem.startsWith(u8, spiffe_id, "spiffe://ckodex.internal/")) {
            return LbError.UnauthorizedSpiffe;
        }
        if (protected_branch and !std.mem.startsWith(u8, spiffe_id, "spiffe://ckodex.internal/ci/protected/")) {
            return LbError.CrossPoolEscalation;
        }

        const target_pool: EnginePool = if (protected_branch) .protected_rw else .isolated_pr_ro;
        const cache_read_only = !protected_branch;

        const now_s = routerNowUnixS();
        _ = self.reapExpiredPins(now_s);

        if (self.pins.getPtr(session_uuid)) |pin| {
            if (pin.pool != target_pool) {
                return LbError.PoolMismatch;
            }
            for (self.engines) |node| {
                if (std.mem.eql(u8, node.engine_id, pin.engine_id) and
                    node.drain_state != .offline and
                    !node.unhealthy)
                {
                    pin.last_seen_unix_s = now_s;
                    return .{
                        .engine_id = node.engine_id,
                        .pool = target_pool,
                        .cache_read_only = cache_read_only,
                        .spilled_over = false,
                        .from_existing_pin = true,
                    };
                }
            }
        }

        // Rank active healthy candidates in target pool via Rendezvous hashing
        var best_idx: ?usize = null;
        var best_score: u64 = 0;
        var best_non_overloaded_idx: ?usize = null;
        var best_non_overloaded_score: u64 = 0;

        for (self.engines, 0..) |node, idx| {
            if (node.pool != target_pool or node.drain_state != .active or node.unhealthy) {
                continue;
            }
            const s = rendezvousScore(workspace_identity, check_target, node.engine_id);
            if (best_idx) |bi| {
                if (s > best_score or
                    (s == best_score and std.mem.order(u8, node.engine_id, self.engines[bi].engine_id) == .lt))
                {
                    best_idx = idx;
                    best_score = s;
                }
            } else {
                best_idx = idx;
                best_score = s;
            }
            if (!node.isOverloaded(self.max_cpu_bps, self.max_mem_bps)) {
                if (best_non_overloaded_idx) |bni| {
                    if (s > best_non_overloaded_score or
                        (s == best_non_overloaded_score and std.mem.order(u8, node.engine_id, self.engines[bni].engine_id) == .lt))
                    {
                        best_non_overloaded_idx = idx;
                        best_non_overloaded_score = s;
                    }
                } else {
                    best_non_overloaded_idx = idx;
                    best_non_overloaded_score = s;
                }
            }
        }

        const primary_idx = best_idx orelse return LbError.NoHealthyEngine;
        const chosen_idx = best_non_overloaded_idx orelse primary_idx;
        const chosen = self.engines[chosen_idx].engine_id;
        const spilled = chosen_idx != primary_idx;

        if (self.pins.count() >= MAX_PINNED_SESSIONS and !self.pins.contains(session_uuid)) {
            var oldest_key: ?[]const u8 = null;
            var oldest_ts: i64 = std.math.maxInt(i64);
            var pit = self.pins.iterator();
            while (pit.next()) |kv| {
                if (kv.value_ptr.last_seen_unix_s < oldest_ts) {
                    oldest_ts = kv.value_ptr.last_seen_unix_s;
                    oldest_key = kv.key_ptr.*;
                }
            }
            if (oldest_key) |ok| {
                if (self.pins.fetchRemove(ok)) |removed| {
                    self.allocator.free(removed.key);
                }
            }
        }
        const gop = try self.pins.getOrPut(session_uuid);
        if (!gop.found_existing) {
            errdefer self.pins.removeByPtr(gop.key_ptr);
            gop.key_ptr.* = try self.allocator.dupe(u8, session_uuid);
        }
        gop.value_ptr.* = .{
            .engine_id = chosen,
            .pool = target_pool,
            .last_seen_unix_s = now_s,
        };

        return .{
            .engine_id = chosen,
            .pool = target_pool,
            .cache_read_only = cache_read_only,
            .spilled_over = spilled,
            .from_existing_pin = false,
        };
    }
};

fn appendJsonEscaped(allocator: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    const hex = "0123456789abcdef";
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x08 => try out.appendSlice(allocator, "\\b"),
            0x0c => try out.appendSlice(allocator, "\\f"),
            else => {
                if (ch < 0x20) {
                    var esc = [_]u8{ '\\', 'u', '0', '0', hex[ch >> 4], hex[ch & 0x0f] };
                    try out.appendSlice(allocator, &esc);
                } else {
                    try out.append(allocator, ch);
                }
            },
        }
    }
}

pub fn formatAu12Json(
    allocator: std.mem.Allocator,
    spiffe_id: []const u8,
    session_uuid: []const u8,
    pool: EnginePool,
    engine_id: []const u8,
    verdict: []const u8,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"control\":\"AU-12\",\"spiffe_id\":\"");
    try appendJsonEscaped(allocator, &out, spiffe_id);
    try out.appendSlice(allocator, "\",\"session_uuid\":\"");
    try appendJsonEscaped(allocator, &out, session_uuid);
    try out.appendSlice(allocator, "\",\"target_pool\":\"");
    try appendJsonEscaped(allocator, &out, pool.asStr());
    try out.appendSlice(allocator, "\",\"selected_engine_id\":\"");
    try appendJsonEscaped(allocator, &out, engine_id);
    try out.appendSlice(allocator, "\",\"verdict\":\"");
    try appendJsonEscaped(allocator, &out, verdict);
    try out.appendSlice(allocator, "\"}");
    return out.toOwnedSlice(allocator);
}

pub const PoolNodeSpec = struct {
    engine_id: []const u8,
    endpoint: []const u8,
};

pub const PoolConfigFile = struct {
    max_cpu_bps: ?u32 = null,
    max_mem_bps: ?u32 = null,
    protected_rw: []const PoolNodeSpec = &.{},
    isolated_pr_ro: []const PoolNodeSpec = &.{},
};

pub fn parseUpstreamSpec(
    allocator: std.mem.Allocator,
    raw: []const u8,
    default_prefix: []const u8,
    idx: usize,
) !PoolNodeSpec {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidUpstreamSpec;
    if (std.mem.indexOfScalar(u8, trimmed, '=')) |eq| {
        const id = std.mem.trim(u8, trimmed[0..eq], " \t");
        const ep = std.mem.trim(u8, trimmed[eq + 1 ..], " \t");
        if (id.len == 0 or ep.len == 0 or std.mem.indexOfScalar(u8, ep, ':') == null) {
            return error.InvalidUpstreamSpec;
        }
        return .{ .engine_id = id, .endpoint = ep };
    }
    if (std.mem.indexOfScalar(u8, trimmed, ':') == null) return error.InvalidUpstreamSpec;
    const auto_id = try std.fmt.allocPrint(allocator, "{s}-{d:0>2}", .{ default_prefix, idx + 1 });
    return .{ .engine_id = auto_id, .endpoint = trimmed };
}

pub fn parsePoolConfigJson(
    allocator: std.mem.Allocator,
    json_bytes: []const u8,
) !std.json.Parsed(PoolConfigFile) {
    return std.json.parseFromSlice(PoolConfigFile, allocator, json_bytes, .{
        .ignore_unknown_fields = true,
        .duplicate_field_behavior = .@"error",
    });
}

const CliConfig = struct {
    self_check: bool = false,
    listen: []const u8 = "127.0.0.1:8443",
    pool_config: ?[]const u8 = null,
    rw_upstreams: std.ArrayList([]const u8) = .empty,
    pr_upstreams: std.ArrayList([]const u8) = .empty,
    tls_profile: ?[]const u8 = null,
    tls_ca: ?[]const u8 = null,
    tls_cert: ?[]const u8 = null,
    tls_key: ?[]const u8 = null,
    upstream_mtls: bool = false,
    upstream_tls_ca: ?[]const u8 = null,
    upstream_tls_cert: ?[]const u8 = null,
    upstream_tls_key: ?[]const u8 = null,
    upstream_tls_server_name: ?[]const u8 = null,
    gate_addr: ?[]const u8 = null,
    allow_non_loopback_gate: bool = false,
    svid_reload_secs: ?[]const u8 = null,
    upstream_timeout_secs: ?[]const u8 = null,
    h2_idle_timeout_secs: ?[]const u8 = null,
};

fn resolveUpstreamTlsConfig(
    arena: std.mem.Allocator,
    cli: *const CliConfig,
    tls_ca: ?[]const u8,
    tls_cert: ?[]const u8,
    tls_key: ?[]const u8,
    profile: cnsa2.Cnsa2Profile,
) !?proxy.UpstreamTlsConfig {
    const upstream_mtls = cli.upstream_mtls;
    const up_ca = cli.upstream_tls_ca orelse if (upstream_mtls) tls_ca else null;
    const up_cert = cli.upstream_tls_cert orelse if (upstream_mtls) tls_cert else null;
    const up_key = cli.upstream_tls_key orelse if (upstream_mtls) tls_key else null;
    const up_sni = if (cli.upstream_tls_server_name) |s| try dupeZ(arena, s) else null;

    const up_tls_opt: ?proxy.UpstreamTlsConfig = if (up_ca) |ca|
        if (up_cert) |cert|
            if (up_key) |key|
                .{
                    .ca_path = try dupeZ(arena, ca),
                    .cert_path = try dupeZ(arena, cert),
                    .key_path = try dupeZ(arena, key),
                    .profile = profile,
                    .server_name_override = up_sni,
                }
            else
                return error.IncompleteUpstreamTlsArgs
        else
            return error.IncompleteUpstreamTlsArgs
    else if (up_cert == null and up_key == null)
        null
    else
        return error.IncompleteUpstreamTlsArgs;

    if ((upstream_mtls or up_sni != null) and up_tls_opt == null) {
        return error.IncompleteUpstreamTlsArgs;
    }
    return up_tls_opt;
}

fn setUniqueFlag(slot: *?[]const u8, args: []const []const u8, idx: *usize) !void {
    if (slot.* != null) return error.DuplicateCliFlag;
    if (idx.* + 1 >= args.len) return error.MissingFlagValue;
    slot.* = args[idx.* + 1];
    idx.* += 1;
}

fn parseCliArgs(allocator: std.mem.Allocator, args: []const []const u8) !CliConfig {
    var cfg: CliConfig = .{};
    errdefer {
        cfg.rw_upstreams.deinit(allocator);
        cfg.pr_upstreams.deinit(allocator);
    }
    var seen_listen = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--self-check")) {
            if (cfg.self_check) return error.DuplicateCliFlag;
            cfg.self_check = true;
        } else if (std.mem.eql(u8, a, "--upstream-mtls")) {
            if (cfg.upstream_mtls) return error.DuplicateCliFlag;
            cfg.upstream_mtls = true;
        } else if (std.mem.eql(u8, a, "--allow-non-loopback-gate")) {
            if (cfg.allow_non_loopback_gate) return error.DuplicateCliFlag;
            cfg.allow_non_loopback_gate = true;
        } else if (std.mem.eql(u8, a, "--listen")) {
            if (seen_listen) return error.DuplicateCliFlag;
            if (i + 1 >= args.len) return error.MissingFlagValue;
            cfg.listen = args[i + 1];
            seen_listen = true;
            i += 1;
        } else if (std.mem.eql(u8, a, "--pool-config")) {
            try setUniqueFlag(&cfg.pool_config, args, &i);
        } else if (std.mem.eql(u8, a, "--rw-upstream") or std.mem.eql(u8, a, "--upstream")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try cfg.rw_upstreams.append(allocator, args[i + 1]);
            i += 1;
        } else if (std.mem.eql(u8, a, "--pr-upstream")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try cfg.pr_upstreams.append(allocator, args[i + 1]);
            i += 1;
        } else if (std.mem.eql(u8, a, "--tls-profile")) {
            try setUniqueFlag(&cfg.tls_profile, args, &i);
        } else if (std.mem.eql(u8, a, "--tls-ca")) {
            try setUniqueFlag(&cfg.tls_ca, args, &i);
        } else if (std.mem.eql(u8, a, "--tls-cert")) {
            try setUniqueFlag(&cfg.tls_cert, args, &i);
        } else if (std.mem.eql(u8, a, "--tls-key")) {
            try setUniqueFlag(&cfg.tls_key, args, &i);
        } else if (std.mem.eql(u8, a, "--upstream-tls-ca")) {
            try setUniqueFlag(&cfg.upstream_tls_ca, args, &i);
        } else if (std.mem.eql(u8, a, "--upstream-tls-cert")) {
            try setUniqueFlag(&cfg.upstream_tls_cert, args, &i);
        } else if (std.mem.eql(u8, a, "--upstream-tls-key")) {
            try setUniqueFlag(&cfg.upstream_tls_key, args, &i);
        } else if (std.mem.eql(u8, a, "--upstream-tls-server-name")) {
            try setUniqueFlag(&cfg.upstream_tls_server_name, args, &i);
        } else if (std.mem.eql(u8, a, "--gate-addr")) {
            try setUniqueFlag(&cfg.gate_addr, args, &i);
        } else if (std.mem.eql(u8, a, "--svid-reload-secs")) {
            try setUniqueFlag(&cfg.svid_reload_secs, args, &i);
        } else if (std.mem.eql(u8, a, "--upstream-timeout-secs")) {
            try setUniqueFlag(&cfg.upstream_timeout_secs, args, &i);
        } else if (std.mem.eql(u8, a, "--h2-idle-timeout-secs")) {
            try setUniqueFlag(&cfg.h2_idle_timeout_secs, args, &i);
        } else {
            return error.UnknownCliFlag;
        }
    }
    return cfg;
}

fn validateEndpointPort(ep: []const u8) !proxy.HostPort {
    const hp = try proxy.parseHostPort(ep);
    if (hp.port == 0) return error.InvalidPort;
    return hp;
}

fn dupeZ(allocator: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const buf = try allocator.allocSentinel(u8, s.len, 0);
    @memcpy(buf[0..s.len], s);
    return buf;
}

pub fn main(init: std.process.Init) !void {
    // Ignore SIGPIPE so OpenSSL SSL_write to a peer-reset socket never terminates the daemon.
    var empty_mask: std.c.sigset_t = undefined;
    _ = std.c.sigemptyset(&empty_mask);
    const ignore_sa: std.c.Sigaction = .{
        .handler = .{ .handler = std.c.SIG.IGN },
        .mask = empty_mask,
        .flags = 0,
    };
    _ = std.c.sigaction(std.c.SIG.PIPE, &ignore_sa, null);

    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    const require_live_fips = build_options.fips_enabled or (builtin.mode != .debug);
    try cnsa2.assertFipsPostIfRequired(require_live_fips);

    var cli = try parseCliArgs(arena, args);
    defer {
        cli.rw_upstreams.deinit(arena);
        cli.pr_upstreams.deinit(arena);
    }

    if (cli.self_check) {
        const banner =
            "dagger-lb-zig: CNSA 2.0 (TLSv1.3 + TLS_AES_256_GCM_SHA384 + MLKEM1024/SecP384r1MLKEM1024) L7 HTTP/1.1+H2 gRPC mirror ready\n";
        _ = std.c.write(1, banner.ptr, banner.len);
        return;
    }

    const listen = cli.listen;
    const hp = try validateEndpointPort(listen);

    var nodes = std.ArrayList(EngineNode).empty;
    defer nodes.deinit(gpa);

    var max_cpu_bps: u32 = 8500;
    var max_mem_bps: u32 = 8500;

    if (cli.pool_config) |cfg_path| {
        const cfg_z = try dupeZ(arena, cfg_path);
        const file_c = std.c.fopen(cfg_z.ptr, "rb") orelse return error.PoolConfigNotFound;
        defer _ = std.c.fclose(file_c);
        var contents = std.ArrayList(u8).empty;
        var tmp: [4096]u8 = undefined;
        while (true) {
            const n = std.c.fread(&tmp, 1, tmp.len, file_c);
            if (n > 0) {
                if (contents.items.len > MAX_POOL_CONFIG_BYTES or n > MAX_POOL_CONFIG_BYTES - contents.items.len) {
                    return error.PoolConfigTooLarge;
                }
                try contents.appendSlice(arena, tmp[0..n]);
            }
            if (n < tmp.len) {
                if (ferror(file_c) != 0) return error.PoolConfigReadFailed;
                break;
            }
        }
        const parsed = try parsePoolConfigJson(arena, contents.items);
        if (parsed.value.max_cpu_bps) |v| max_cpu_bps = v;
        if (parsed.value.max_mem_bps) |v| max_mem_bps = v;
        for (parsed.value.protected_rw) |spec| {
            _ = try validateEndpointPort(spec.endpoint);
            try nodes.append(gpa, .{
                .engine_id = spec.engine_id,
                .pool = .protected_rw,
                .endpoint = spec.endpoint,
            });
        }
        for (parsed.value.isolated_pr_ro) |spec| {
            _ = try validateEndpointPort(spec.endpoint);
            try nodes.append(gpa, .{
                .engine_id = spec.engine_id,
                .pool = .isolated_pr_ro,
                .endpoint = spec.endpoint,
            });
        }
    }

    for (cli.rw_upstreams.items, 0..) |raw, rw_idx| {
        const spec = try parseUpstreamSpec(arena, raw, "engine-rw", rw_idx);
        _ = try validateEndpointPort(spec.endpoint);
        try nodes.append(gpa, .{
            .engine_id = spec.engine_id,
            .pool = .protected_rw,
            .endpoint = spec.endpoint,
        });
    }
    for (cli.pr_upstreams.items, 0..) |raw, pr_idx| {
        const spec = try parseUpstreamSpec(arena, raw, "engine-pr", pr_idx);
        _ = try validateEndpointPort(spec.endpoint);
        try nodes.append(gpa, .{
            .engine_id = spec.engine_id,
            .pool = .isolated_pr_ro,
            .endpoint = spec.endpoint,
        });
    }

    if (nodes.items.len == 0) {
        const msg = "dagger-lb-zig: requires --pool-config, --rw-upstream, --pr-upstream, or --upstream\n";
        _ = std.c.write(2, msg.ptr, msg.len);
        return error.MissingUpstream;
    }

    if (cli.gate_addr) |ga| {
        const ghp = try validateEndpointPort(ga);
        if (!cli.allow_non_loopback_gate and ghp.ip_be != std.mem.nativeToBig(u32, 0x7f000001)) {
            return error.NonLoopbackGateForbidden;
        }
    }

    var router = RendezvousRouter.init(gpa, nodes.items, max_cpu_bps, max_mem_bps);
    defer router.deinit();

    const profile: cnsa2.Cnsa2Profile = if (cli.tls_profile) |p|
        if (std.mem.eql(u8, p, "transitional")) .transitional else if (std.mem.eql(u8, p, "strict")) .strict else return error.InvalidTlsProfile
    else
        .strict;

    const tls_ca = cli.tls_ca;
    const tls_cert = cli.tls_cert;
    const tls_key = cli.tls_key;
    const tls_cfg_opt: ?proxy.TlsConfig = if (tls_ca) |ca|
        if (tls_cert) |cert|
            if (tls_key) |key|
                .{
                    .ca_path = try dupeZ(arena, ca),
                    .cert_path = try dupeZ(arena, cert),
                    .key_path = try dupeZ(arena, key),
                    .profile = profile,
                    .require_client_auth = true,
                }
            else
                return error.IncompleteTlsArgs
        else
            return error.IncompleteTlsArgs
    else if (tls_cert == null and tls_key == null)
        null
    else
        return error.IncompleteTlsArgs;

    const up_tls_opt = try resolveUpstreamTlsConfig(arena, &cli, tls_ca, tls_cert, tls_key, profile);

    const reload_secs: u64 = if (cli.svid_reload_secs) |s|
        try std.fmt.parseInt(u64, s, 10)
    else
        30;
    if (reload_secs > @as(u64, std.math.maxInt(i64))) {
        return error.InvalidSvidReloadSecs;
    }
    const upstream_timeout_secs: i64 = if (cli.upstream_timeout_secs) |s|
        @max(try std.fmt.parseInt(i64, s, 10), 1)
    else
        3600;
    const h2_idle_timeout_secs: i64 = if (cli.h2_idle_timeout_secs) |s|
        @max(try std.fmt.parseInt(i64, s, 10), 1)
    else
        3600;

    if (tls_cfg_opt == null and hp.ip_be != std.mem.nativeToBig(u32, 0x7f000001)) {
        const msg = "dagger-lb-zig: plaintext mode forbidden on non-loopback address; provide --tls-ca, --tls-cert, and --tls-key\n";
        _ = std.c.write(2, msg.ptr, msg.len);
        return error.PlaintextNonLoopbackForbidden;
    }

    const srv = try proxy.DaggerLoadBalancerServer.initStartGoverned(
        gpa,
        hp.ip_be,
        hp.port,
        &router,
        tls_cfg_opt,
        .{
            .gate_addr = cli.gate_addr,
            .allow_non_loopback_gate = cli.allow_non_loopback_gate,
            .upstream_tls = up_tls_opt,
            .svid_reload_secs = reload_secs,
            .upstream_timeout_secs = upstream_timeout_secs,
            .h2_idle_timeout_secs = h2_idle_timeout_secs,
        },
    );
    defer srv.shutdown();

    const started = try std.fmt.allocPrint(arena, "dagger-lb-zig listening on {s}:{d}\n", .{ listen, srv.port });
    _ = std.c.write(1, started.ptr, started.len);

    while (true) {
        const ts: std.c.timespec = .{ .sec = 60, .nsec = 0 };
        _ = std.c.nanosleep(&ts, null);
    }
}

test "parses upstream CLI specs and multi-pool JSON config" {
    const s1 = try parseUpstreamSpec(std.testing.allocator, "rw-a=127.0.0.1:1234", "engine-rw", 0);
    try std.testing.expectEqualStrings("rw-a", s1.engine_id);
    try std.testing.expectEqualStrings("127.0.0.1:1234", s1.endpoint);

    const s2 = try parseUpstreamSpec(std.testing.allocator, "127.0.0.1:2234", "engine-pr", 1);
    defer std.testing.allocator.free(s2.engine_id);
    try std.testing.expectEqualStrings("engine-pr-02", s2.engine_id);

    const json =
        \\{"max_cpu_bps":9000,"max_mem_bps":8800,"protected_rw":[{"engine_id":"rw-01","endpoint":"127.0.0.1:1234"}],"isolated_pr_ro":[{"engine_id":"pr-01","endpoint":"127.0.0.1:2234"}]}
    ;
    const parsed = try parsePoolConfigJson(std.testing.allocator, json);
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 9000), parsed.value.max_cpu_bps.?);
    try std.testing.expectEqual(@as(usize, 1), parsed.value.protected_rw.len);
    try std.testing.expectEqualStrings("pr-01", parsed.value.isolated_pr_ro[0].engine_id);
}

test "matches golden Rendezvous hashring vectors identically to Rust" {
    const engines = [_][]const u8{
        "engine-rw-01",
        "engine-rw-02",
        "engine-rw-03",
        "engine-rw-04",
    };

    try std.testing.expectEqualStrings(
        "engine-rw-04",
        selectTopEngine("git.internal.corp/platform/rust-ci", "security-gate", &engines) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        "engine-rw-03",
        selectTopEngine("git.internal.corp/platform/zig-ci", "release-matrix", &engines) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        "engine-rw-04",
        selectTopEngine("git.internal.corp/core/ckx-libcontainer", "oci-conformance", &engines) orelse return error.TestUnexpectedResult,
    );
}

test "enforces SPIFFE auth, PR isolation, spillover, draining pin, and AU-12 audit" {
    var nodes = [_]EngineNode{
        .{
            .engine_id = "engine-rw-04",
            .pool = .protected_rw,
            .cpu_utilization_bps = 9200,
            .memory_utilization_bps = 3000,
        },
        .{
            .engine_id = "engine-rw-02",
            .pool = .protected_rw,
            .cpu_utilization_bps = 2000,
            .memory_utilization_bps = 2000,
        },
        .{
            .engine_id = "engine-pr-01",
            .pool = .isolated_pr_ro,
            .cpu_utilization_bps = 1000,
            .memory_utilization_bps = 1000,
        },
    };

    var router = RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    // Reject missing SPIFFE ID & PR-to-Protected escalation
    try std.testing.expectError(
        LbError.UnauthorizedSpiffe,
        router.authorizeAndRoute("", "s0", "ws", "chk", false),
    );
    try std.testing.expectError(
        LbError.CrossPoolEscalation,
        router.authorizeAndRoute("spiffe://ckodex.internal/ci/pr/runner", "s0", "ws", "chk", true),
    );

    // Saturated engine-rw-04 spills to engine-rw-02
    const d1 = try router.authorizeAndRoute(
        "spiffe://ckodex.internal/ci/protected/runner",
        "sess-1",
        "git.internal.corp/platform/rust-ci",
        "security-gate",
        true,
    );
    try std.testing.expectEqualStrings("engine-rw-02", d1.engine_id);
    try std.testing.expect(d1.spilled_over);
    try std.testing.expect(!d1.cache_read_only);

    // Draining engine-rw-02 retains existing pin until releasePin
    router.startDrain("engine-rw-02");
    try std.testing.expectEqual(@as(usize, 1), router.remainingPins("engine-rw-02"));
    const d2 = try router.authorizeAndRoute(
        "spiffe://ckodex.internal/ci/protected/runner",
        "sess-1",
        "git.internal.corp/platform/rust-ci",
        "security-gate",
        true,
    );
    try std.testing.expectEqualStrings("engine-rw-02", d2.engine_id);
    try std.testing.expect(d2.from_existing_pin);
    try std.testing.expect(router.releasePin("sess-1"));
    try std.testing.expectEqual(@as(usize, 0), router.remainingPins("engine-rw-02"));

    // PR pool enforces read-only cache
    const pr = try router.authorizeAndRoute(
        "spiffe://ckodex.internal/ci/pr/runner",
        "sess-pr",
        "git.internal.corp/platform/rust-ci",
        "security-gate",
        false,
    );
    try std.testing.expectEqual(EnginePool.isolated_pr_ro, pr.pool);
    try std.testing.expect(pr.cache_read_only);

    const au12 = try formatAu12Json(
        std.testing.allocator,
        "spiffe://ckodex.internal/ci/pr/runner",
        "sess-pr",
        pr.pool,
        pr.engine_id,
        "ALLOW",
    );
    defer std.testing.allocator.free(au12);
    try std.testing.expect(std.mem.indexOf(u8, au12, "\"control\":\"AU-12\"") != null);
}

test "quarantine evicts pins, fails over, recovers, and matches SHA-384 cachePartitionKey" {
    var nodes = [_]EngineNode{
        .{ .engine_id = "engine-rw-01", .pool = .protected_rw },
        .{ .engine_id = "engine-rw-02", .pool = .protected_rw },
    };
    var router = RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const first = try router.authorizeAndRoute(
        "spiffe://ckodex.internal/ci/protected/main",
        "sess-q",
        "ws",
        "security-gate",
        true,
    );
    router.quarantineEngine(first.engine_id);
    try std.testing.expectEqual(@as(usize, 0), router.remainingPins(first.engine_id));

    const second = try router.authorizeAndRoute(
        "spiffe://ckodex.internal/ci/protected/main",
        "sess-q",
        "ws",
        "security-gate",
        true,
    );
    try std.testing.expect(!std.mem.eql(u8, first.engine_id, second.engine_id));
    try std.testing.expect(!second.from_existing_pin);

    router.recoverEngine(first.engine_id);

    const k_rw = try cachePartitionKey(
        std.testing.allocator,
        "spiffe://ckodex.internal/ci/protected/main",
        .protected_rw,
        "epoch-v1",
        "security-gate",
    );
    defer std.testing.allocator.free(k_rw);
    const k_pr = try cachePartitionKey(
        std.testing.allocator,
        "spiffe://ckodex.internal/ci/protected/main",
        .isolated_pr_ro,
        "epoch-v1",
        "security-gate",
    );
    defer std.testing.allocator.free(k_pr);

    try std.testing.expectEqualStrings(
        "ckx-1d16a35f2a20-protected-rw-security-gate-b0191120988e",
        k_rw,
    );
    try std.testing.expect(std.mem.indexOf(u8, k_pr, "-isolated-pr-ro-security-gate-") != null);
    try std.testing.expect(!std.mem.eql(u8, k_rw, k_pr));
    try std.testing.expectError(
        LbError.InvalidCachePartition,
        cachePartitionKey(std.testing.allocator, "spiffe://ckodex.internal/ci/pr/1", .isolated_pr_ro, "epoch-v1", "../bad"),
    );

    const au12 = try formatAu12Json(
        std.testing.allocator,
        "spiffe://ckodex.internal/ci/pr/1",
        "bad\",\"verdict\":\"ALLOW\nnext",
        .isolated_pr_ro,
        "eng-1",
        "DENY",
    );
    defer std.testing.allocator.free(au12);
    try std.testing.expect(std.mem.indexOf(u8, au12, "\"session_uuid\":\"bad\\\",\\\"verdict\\\":\\\"ALLOW\\nnext\"") != null);
}

test "router fetchPut frees overwritten pin key and reapExpiredPins removes expired entries" {
    var nodes = [_]EngineNode{
        .{ .engine_id = "eng-1", .pool = .protected_rw },
        .{ .engine_id = "eng-2", .pool = .protected_rw },
    };
    var router = RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const d1 = try router.authorizeAndRoute("spiffe://ckodex.internal/ci/protected/main", "sess-overwrite", "ws", "chk", true);
    for (&nodes) |*n| {
        if (std.mem.eql(u8, n.engine_id, d1.engine_id)) {
            n.drain_state = .offline;
            n.unhealthy = true;
        }
    }
    const d2 = try router.authorizeAndRoute("spiffe://ckodex.internal/ci/protected/main", "sess-overwrite", "ws", "chk", true);
    try std.testing.expect(!std.mem.eql(u8, d1.engine_id, d2.engine_id));
    try std.testing.expectEqual(@as(usize, 1), router.pins.count());

    router.pin_ttl_secs = 1;
    const future = routerNowUnixS() + 10;
    try std.testing.expectEqual(@as(usize, 1), router.reapExpiredPins(future));
    try std.testing.expectEqual(@as(usize, 0), router.pins.count());
}

test "parseCliArgs rejects duplicate/unknown flags and validateEndpointPort rejects port 0" {
    const dup_args = [_][]const u8{ "dagger-lb-zig", "--listen", "127.0.0.1:8443", "--listen", "127.0.0.1:9443" };
    try std.testing.expectError(error.DuplicateCliFlag, parseCliArgs(std.testing.allocator, &dup_args));

    const dup_bool = [_][]const u8{ "dagger-lb-zig", "--self-check", "--self-check" };
    try std.testing.expectError(error.DuplicateCliFlag, parseCliArgs(std.testing.allocator, &dup_bool));

    const unknown_args = [_][]const u8{ "dagger-lb-zig", "--unknown-flag" };
    try std.testing.expectError(error.UnknownCliFlag, parseCliArgs(std.testing.allocator, &unknown_args));

    const missing_val = [_][]const u8{ "dagger-lb-zig", "--gate-addr" };
    try std.testing.expectError(error.MissingFlagValue, parseCliArgs(std.testing.allocator, &missing_val));

    const multi_up = [_][]const u8{
        "dagger-lb-zig",
        "--rw-upstream",
        "127.0.0.1:1234",
        "--rw-upstream",
        "127.0.0.1:1235",
        "--allow-non-loopback-gate",
    };
    var cfg = try parseCliArgs(std.testing.allocator, &multi_up);
    defer {
        cfg.rw_upstreams.deinit(std.testing.allocator);
        cfg.pr_upstreams.deinit(std.testing.allocator);
    }
    try std.testing.expectEqual(@as(usize, 2), cfg.rw_upstreams.items.len);
    try std.testing.expect(cfg.allow_non_loopback_gate);

    try std.testing.expectError(error.InvalidPort, validateEndpointPort("127.0.0.1:0"));
    try std.testing.expectError(error.Overflow, validateEndpointPort("127.0.0.1:65536"));
    const ok_hp = try validateEndpointPort("127.0.0.1:65535");
    try std.testing.expectEqual(@as(u16, 65535), ok_hp.port);
}

test "resolveUpstreamTlsConfig fails closed when upstream mTLS or SNI lacks TLS material" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const mtls_args = [_][]const u8{ "dagger-lb-zig", "--upstream-mtls" };
    var mtls_cfg = try parseCliArgs(std.testing.allocator, &mtls_args);
    defer {
        mtls_cfg.rw_upstreams.deinit(std.testing.allocator);
        mtls_cfg.pr_upstreams.deinit(std.testing.allocator);
    }
    try std.testing.expectError(
        error.IncompleteUpstreamTlsArgs,
        resolveUpstreamTlsConfig(arena, &mtls_cfg, null, null, null, .strict),
    );

    const sni_args = [_][]const u8{ "dagger-lb-zig", "--upstream-tls-server-name", "engine.internal" };
    var sni_cfg = try parseCliArgs(std.testing.allocator, &sni_args);
    defer {
        sni_cfg.rw_upstreams.deinit(std.testing.allocator);
        sni_cfg.pr_upstreams.deinit(std.testing.allocator);
    }
    try std.testing.expectError(
        error.IncompleteUpstreamTlsArgs,
        resolveUpstreamTlsConfig(arena, &sni_cfg, null, null, null, .strict),
    );
}

test {
    std.testing.refAllDecls(@This());
    _ = merkle;
    _ = proxy;
}
