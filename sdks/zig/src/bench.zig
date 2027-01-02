const std = @import("std");
const dagger = @import("dagger");
const build_options = @import("build_options");

fn nowNs() i128 {
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts) != 0) return 0;
    return @as(i128, ts.sec) * 1_000_000_000 + @as(i128, ts.nsec);
}

fn writeAll(fd: c_int, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = std.c.write(fd, bytes.ptr + off, bytes.len - off);
        if (n <= 0) return;
        off += @intCast(n);
    }
}

fn parseUsizeArg(val: []const u8, max_val: usize) !usize {
    const parsed = try std.fmt.parseInt(usize, val, 10);
    if (parsed > max_val) return error.OutOfRange;
    return parsed;
}

fn measureAndEmit(
    allocator: std.mem.Allocator,
    op: []const u8,
    warmup: usize,
    samples: usize,
    first: bool,
    ctx: anytype,
    comptime func: fn (@TypeOf(ctx)) anyerror!void,
) !void {
    for (0..warmup) |_| {
        try func(ctx);
    }
    const times = try allocator.alloc(u64, samples);
    defer allocator.free(times);

    var sum: f64 = 0.0;
    for (0..samples) |i| {
        const t0 = nowNs();
        try func(ctx);
        const t1 = nowNs();
        const dt: u64 = if (t1 > t0) @intCast(t1 - t0) else 0;
        times[i] = dt;
        sum += @as(f64, @floatFromInt(dt));
    }
    std.mem.sort(u64, times, {}, std.sort.asc(u64));
    const n = times.len;
    const mean_us = (sum / @as(f64, @floatFromInt(n))) / 1000.0;
    const p50_us = @as(f64, @floatFromInt(times[((n - 1) * 50) / 100])) / 1000.0;
    const p95_us = @as(f64, @floatFromInt(times[((n - 1) * 95) / 100])) / 1000.0;
    const p99_us = @as(f64, @floatFromInt(times[((n - 1) * 99) / 100])) / 1000.0;
    const min_us = @as(f64, @floatFromInt(times[0])) / 1000.0;
    const max_us = @as(f64, @floatFromInt(times[n - 1])) / 1000.0;
    const ops_per_sec = if (mean_us > 0.0) 1_000_000.0 / mean_us else 0.0;

    var buf: [512]u8 = undefined;
    const line = try std.fmt.bufPrint(
        &buf,
        "{s}{{\"backend\":\"zig-cabi\",\"sdk\":\"zig-sdk\",\"operation\":\"{s}\",\"samples\":{d},\"p50_us\":{d:.3},\"p95_us\":{d:.3},\"p99_us\":{d:.3},\"min_us\":{d:.3},\"max_us\":{d:.3},\"mean_us\":{d:.3},\"ops_per_sec\":{d:.1}}}",
        .{ if (first) "" else ",\n", op, n, p50_us, p95_us, p99_us, min_us, max_us, mean_us, ops_per_sec },
    );
    writeAll(1, line);
}

const EmptyCtx = struct {};
const AllocCtx = struct {
    allocator: std.mem.Allocator,
};
const SessionCtx = struct {
    session: *const dagger.CabiSession,
};

fn opAbiVersion(_: EmptyCtx) !void {
    try dagger.checkAbiVersion();
}

fn opFipsStatus(_: EmptyCtx) !void {
    const info = try dagger.fipsStatus();
    const name = info.module_name orelse return error.EmptyFipsModuleName;
    if (name[0] == 0) return error.EmptyFipsModuleName;
}

fn opCancelToken(_: EmptyCtx) !void {
    var tok = try dagger.CancelToken.init();
    defer tok.deinit();
    tok.cancel();
}

fn opScopeLifecycle(ctx: AllocCtx) !void {
    var sopts = std.mem.zeroes(dagger.dagger_scope_options_t);
    sopts.struct_size = @sizeOf(dagger.dagger_scope_options_t);
    sopts.lease_id = "bench-lease-001";
    sopts.scope_urn = "urn:ckodex:bench:zig";
    sopts.deadline_ms = 60_000;
    sopts.evidence_deadline_ms = 65_000;
    sopts.heartbeat_interval_ms = 5_000;
    sopts.budget_wall_ms = 60_000;
    sopts.budget_output_bytes = 1_048_576;
    sopts.budget_steps = 100;
    sopts.budget_checkpoints = 10;
    sopts.budget_branches = 4;
    sopts.allowed_pool = dagger.POOL_ISOLATED_PR_RO;
    sopts.allow_network = false;

    var booted = try dagger.CabiScope.boot(ctx.allocator, &sopts);
    defer ctx.allocator.free(booted.receipt_json);
    defer booted.scope.deinit();
    _ = try booted.scope.status();

    var sh = std.mem.zeroes(dagger.dagger_scope_shutdown_options_t);
    sh.struct_size = @sizeOf(dagger.dagger_scope_shutdown_options_t);
    sh.shutdown_deadline_ms = 5_000;
    sh.settle_ms = 100;
    sh.cancel_ms = 100;
    sh.abort_ms = 100;
    sh.finalize_ms = 100;
    sh.release_ms = 100;
    const rcpt = try booted.scope.shutdown(ctx.allocator, &sh);
    ctx.allocator.free(rcpt);
}

fn opSecretSetRelease(ctx: SessionCtx) !void {
    var h = try ctx.session.setSecret("vault://secret/bench", "bench-sec-1", "benchmark-secret-payload-32bytes");
    h.deinit();
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var warmup: usize = 100;
    var samples: usize = 1000;
    var require_fips: bool = build_options.fips_enabled;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--warmup") and i + 1 < args.len) {
            i += 1;
            warmup = try parseUsizeArg(args[i], 10_000_000);
        } else if (std.mem.eql(u8, args[i], "--samples") and i + 1 < args.len) {
            i += 1;
            samples = try parseUsizeArg(args[i], 10_000_000);
            if (samples == 0) return error.InvalidSamples;
        } else if (std.mem.eql(u8, args[i], "--require-fips")) {
            require_fips = true;
        }
    }

    try dagger.initRuntimeWithFips(.cnsa2_strict, require_fips);

    writeAll(1, "[\n");
    try measureAndEmit(gpa, "abi_version", warmup, samples, true, EmptyCtx{}, opAbiVersion);
    try measureAndEmit(gpa, "fips_status", warmup, samples, false, EmptyCtx{}, opFipsStatus);
    try measureAndEmit(gpa, "cancel_token_lifecycle", warmup, samples, false, EmptyCtx{}, opCancelToken);
    try measureAndEmit(gpa, "scope_boot_status_shutdown", warmup, samples, false, AllocCtx{ .allocator = gpa }, opScopeLifecycle);

    var session = try dagger.CabiSession.open("tls://bench.internal:1234");
    defer session.deinit();
    try measureAndEmit(gpa, "secret_set_release", warmup, samples, false, SessionCtx{ .session = &session }, opSecretSetRelease);
    writeAll(1, "\n]\n");
}
