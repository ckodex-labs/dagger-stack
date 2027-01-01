//! Zone Z3: Thin, zero-crypto Zig SDK (`sdks/zig`) composing the canonical
//! `dagger_sdk` (`ckodex-dagger-sdk-zig/dagger.zig/sdk/lib`) with Zone Z2
//! C11 ABI session/security primitives (`libdagger_zig`).
const std = @import("std");
const c = std.c;
const build_options = @import("build_options");

/// Canonical upstream-parity Zig SDK (builders, Dagger 1.0 schema bindings,
/// module runtime, secrets URI validator, and querybuilder — never duplicated here).
pub const sdk = @import("sdk_core.zig");
pub const resilience = @import("resilience.zig");
pub const gen = @import("gen.zig");
pub const graphql_errors = @import("graphql_errors.zig");
pub const cache = @import("cache.zig");

/// Parses a `DAGGER_SESSION_PORT` value (`1..=65535`) into a strict loopback HTTP session URI.
pub fn parseSessionPortUri(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidSessionPort;
    for (trimmed) |b| {
        if (b < '0' or b > '9') return error.InvalidSessionPort;
    }
    const port = std.fmt.parseUnsigned(u16, trimmed, 10) catch return error.InvalidSessionPort;
    if (port == 0) return error.InvalidSessionPort;
    return std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/query", .{port});
}

pub const EXPECTED_ABI_VERSION: u32 = (1 << 16) | (2 << 8);

/// Typed error set returned by the thin Zig SDK over the C11 ABI.
pub const DaggerError = error{
    DaggerAbiMismatch,
    DaggerInitFailed,
    DaggerFipsUnavailable,
    DaggerCancelTokenFailed,
    DaggerClientOpenFailed,
    DaggerSecretFailed,
    DaggerExecuteFailed,
    DaggerVerifyFailed,
    DaggerScopeBootFailed,
    DaggerScopeDeriveFailed,
    DaggerScopeCancelFailed,
    DaggerScopeHeartbeatFailed,
    DaggerScopeStatusFailed,
    DaggerScopeObservabilityFailed,
    DaggerScopedExecuteFailed,
    DaggerScopeShutdownFailed,
};

threadlocal var last_error_buf: [512]u8 = undefined;
threadlocal var last_error_len: usize = 0;

fn recordLastError(err: ?*const dagger_error_t) void {
    const raw_msg = errorMessage(err);
    const n = @min(raw_msg.len, last_error_buf.len);
    @memcpy(last_error_buf[0..n], raw_msg[0..n]);
    last_error_len = n;
}

/// Returns the human-readable error message from a C ABI `dagger_error_t*`.
pub fn errorMessage(err: ?*const dagger_error_t) []const u8 {
    if (err) |e| {
        return std.mem.span(dagger_error_message(e));
    }
    return "unknown dagger error";
}

/// Returns the most recent C ABI error message recorded on the calling thread.
pub fn lastErrorMessage() []const u8 {
    return last_error_buf[0..last_error_len];
}

/// Options for opening a [`CabiSession`] with TLS/CA/SPIFFE/OIDC configuration.
pub const OpenOptions = struct {
    engine_uri: [*:0]const u8,
    spiffe_socket_path: ?[*:0]const u8 = null,
    ca_pem_path: ?[*:0]const u8 = null,
    oidc_jwks_path: ?[*:0]const u8 = null,
    allow_private_network_issuer: bool = false,
};

/// RAII handle wrapping a scrubbed in-memory Dagger secret (`dagger_handle_release` on `deinit`).
pub const SecretHandle = struct {
    raw: ?*dagger_handle_t,

    pub fn deinit(self: *SecretHandle) void {
        if (self.raw) |r| {
            dagger_handle_release(r);
            self.raw = null;
        }
    }
};

/// Explicitly zeroizes a caller-owned secret plaintext buffer.
pub fn zeroizeSecret(buf: []u8) void {
    std.crypto.secureZero(u8, buf);
}

pub const CryptoProfile = enum(c_int) {
    cnsa2_strict = 1,
    cnsa2_transitional_x509 = 2,
};

pub const DAGGER_OK: c_int = 0;
pub const DAGGER_ERR_SCOPE_DRAINING: c_int = 14;
pub const DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED: c_int = 15;
pub const DAGGER_ERR_SCOPE_QUARANTINED: c_int = 16;
pub const DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION: c_int = 17;

pub const SCOPE_PHASE_SERVING: c_int = 4;
pub const SCOPE_PHASE_CLOSED: c_int = 6;
pub const CANCEL_CAUSE_NONE: c_int = 0;
pub const CANCEL_CAUSE_DEADLINE: c_int = 1;
pub const CANCEL_CAUSE_QUARANTINE: c_int = 7;
pub const CANCEL_LEVEL_SOFT: c_int = 1;
pub const CANCEL_LEVEL_HARD: c_int = 2;
pub const POOL_ISOLATED_PR_RO: c_int = 0;
pub const POOL_PROTECTED_RW: c_int = 1;

pub const dagger_bytes_t = extern struct {
    data: ?[*]const u8,
    len: usize,
};

pub const dagger_fips_info_t = extern struct {
    fips_version: u32,
    post_verified: bool,
    active_profile: c_int,
    module_name: ?[*:0]const u8,
};

pub const dagger_init_options_t = extern struct {
    struct_size: usize,
    flags: u64,
    crypto_profile: c_int,
    require_fips_post: bool,
    simulate_post_failure: bool,
    trusted_root_path: ?[*:0]const u8,
};

pub const dagger_client_options_t = extern struct {
    struct_size: usize,
    flags: u64,
    engine_uri: ?[*:0]const u8,
    spiffe_socket_path: ?[*:0]const u8,
    ca_pem_path: ?[*:0]const u8,
    oidc_jwks_path: ?[*:0]const u8,
    allow_private_network_issuer: bool,
};

pub const dagger_secret_options_t = extern struct {
    struct_size: usize,
    flags: u64,
    provider_uri: ?[*:0]const u8,
    cache_key: ?[*:0]const u8,
    plaintext: ?[*]const u8,
    plaintext_len: usize,
};

pub const dagger_verify_options_t = extern struct {
    struct_size: usize,
    flags: u64,
    artifact_digest_ref: ?[*:0]const u8,
    bundle_path: ?[*:0]const u8,
    trusted_root_path: ?[*:0]const u8,
    require_offline: bool,
};

pub const dagger_event_t = extern struct {
    request_id: u64,
    status: c_int,
    payload: dagger_bytes_t,
};

pub const dagger_scope_options_t = extern struct {
    struct_size: usize,
    flags: u64,
    lease_id: ?[*:0]const u8,
    scope_urn: ?[*:0]const u8,
    capability_lock_sha384: ?[*:0]const u8,
    policy_bundle_sha384: ?[*:0]const u8,
    reset_evidence_json: ?[*:0]const u8,
    deadline_ms: u64,
    evidence_deadline_ms: u64,
    heartbeat_interval_ms: u64,
    budget_wall_ms: u64,
    budget_output_bytes: u64,
    budget_steps: u32,
    budget_checkpoints: u32,
    budget_branches: u32,
    allowed_pool: c_int,
    last_shutdown_cause: c_int,
    allow_network: bool,
};

pub const dagger_scope_derive_options_t = extern struct {
    struct_size: usize,
    flags: u64,
    child_lease_id: ?[*:0]const u8,
    child_scope_urn: ?[*:0]const u8,
    deadline_ms: u64,
    evidence_deadline_ms: u64,
    budget_wall_ms: u64,
    budget_output_bytes: u64,
    budget_steps: u32,
    budget_checkpoints: u32,
    budget_branches: u32,
    allowed_pool: c_int,
    allow_network: bool,
};

pub const dagger_scope_shutdown_options_t = extern struct {
    struct_size: usize,
    flags: u64,
    shutdown_deadline_ms: u64,
    settle_ms: u64,
    cancel_ms: u64,
    abort_ms: u64,
    finalize_ms: u64,
    release_ms: u64,
};

pub const dagger_scope_status_t = extern struct {
    phase: c_int,
    first_cause: c_int,
    effective_cause: c_int,
    cancel_level: c_int,
    deadline_remaining_ms: u64,
    budget_wall_ms_remaining: u64,
    budget_output_bytes_remaining: u64,
    budget_steps_remaining: u32,
    heartbeat_missed: u32,
    open_children: u32,
    cancelled: bool,
};

pub const dagger_client_t = opaque {};
pub const dagger_handle_t = opaque {};
pub const dagger_cancel_token_t = opaque {};
pub const dagger_error_t = opaque {};
pub const dagger_scope_t = opaque {};

extern "c" fn dagger_abi_version() u32;
extern "c" fn dagger_init(opts: *const dagger_init_options_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_fips_status(info_out: *dagger_fips_info_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_client_open(opts: *const dagger_client_options_t, client_out: *?*dagger_client_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_client_close(client: ?*dagger_client_t) void;
extern "c" fn dagger_client_poll_fd(client: ?*const dagger_client_t) c_int;
extern "c" fn dagger_client_wait_handle(client: ?*const dagger_client_t) ?*anyopaque;
extern "c" fn dagger_client_drain_events(client: *dagger_client_t, events_out: [*]dagger_event_t, max_events: usize, count_out: *usize, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_client_set_secret(client: *dagger_client_t, opts: *const dagger_secret_options_t, handle_out: *?*dagger_handle_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_execute_graphql(client: *dagger_client_t, query: [*]const u8, len: usize, cancel: ?*const dagger_cancel_token_t, resp_out: *dagger_bytes_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_eval_submit(client: *dagger_client_t, query: [*]const u8, len: usize, cancel: ?*const dagger_cancel_token_t, request_id_out: *u64, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_cancel_token_new(tok_out: *?*dagger_cancel_token_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_cancel_token_cancel(tok: ?*dagger_cancel_token_t) void;
extern "c" fn dagger_cancel_token_free(tok: ?*dagger_cancel_token_t) void;
extern "c" fn dagger_verify_artifact(client: *dagger_client_t, opts: *const dagger_verify_options_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_boot(opts: *const dagger_scope_options_t, scope_out: *?*dagger_scope_t, receipt_json_out: ?*dagger_bytes_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_derive(parent: *dagger_scope_t, opts: *const dagger_scope_derive_options_t, child_out: *?*dagger_scope_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_cancel(scope: *dagger_scope_t, cause: c_int, level: c_int, detail: ?[*:0]const u8, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_heartbeat(scope: *dagger_scope_t, acked: bool, remote_revoked: bool, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_status(scope: *const dagger_scope_t, status_out: *dagger_scope_status_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_export_observability(scope: *const dagger_scope_t, json_out: *dagger_bytes_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_execute_graphql_scoped(client: *dagger_client_t, scope: *dagger_scope_t, query: [*]const u8, len: usize, resp_out: *dagger_bytes_t, cancel_receipt_out: ?*dagger_bytes_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_shutdown(scope: *dagger_scope_t, opts: *const dagger_scope_shutdown_options_t, receipt_json_out: ?*dagger_bytes_t, err_out: *?*dagger_error_t) c_int;
extern "c" fn dagger_scope_free(scope: ?*dagger_scope_t) void;
extern "c" fn dagger_handle_release(handle: ?*dagger_handle_t) void;
extern "c" fn dagger_bytes_free(bytes: *dagger_bytes_t) void;
extern "c" fn dagger_error_message(err: ?*const dagger_error_t) [*:0]const u8;
extern "c" fn dagger_error_free(err: ?*dagger_error_t) void;

comptime {
    if (@sizeOf(usize) == 8) {
        if (@sizeOf(dagger_bytes_t) != 16) @compileError("dagger_bytes_t size != 16");
        if (@sizeOf(dagger_fips_info_t) != 24) @compileError("dagger_fips_info_t size != 24");
        if (@sizeOf(dagger_init_options_t) != 32) @compileError("dagger_init_options_t size != 32");
        if (@sizeOf(dagger_client_options_t) != 56) @compileError("dagger_client_options_t size != 56");
        if (@sizeOf(dagger_secret_options_t) != 48) @compileError("dagger_secret_options_t size != 48");
        if (@sizeOf(dagger_verify_options_t) != 48) @compileError("dagger_verify_options_t size != 48");
        if (@sizeOf(dagger_event_t) != 32) @compileError("dagger_event_t size != 32");
        if (@sizeOf(dagger_scope_options_t) != 120) @compileError("dagger_scope_options_t size != 120");
        if (@sizeOf(dagger_scope_derive_options_t) != 88) @compileError("dagger_scope_derive_options_t size != 88");
        if (@sizeOf(dagger_scope_shutdown_options_t) != 64) @compileError("dagger_scope_shutdown_options_t size != 64");
        if (@sizeOf(dagger_scope_status_t) != 56) @compileError("dagger_scope_status_t size != 56");
    }
}

/// Verifies the linked C11 ABI library version matches `EXPECTED_ABI_VERSION`.
pub fn checkAbiVersion() DaggerError!void {
    if (dagger_abi_version() != EXPECTED_ABI_VERSION) {
        return error.DaggerAbiMismatch;
    }
}

pub fn initRuntime(profile: CryptoProfile) DaggerError!void {
    return initRuntimeWithFips(profile, true);
}

pub fn initRuntimeWithFips(profile: CryptoProfile, require_fips_post: bool) DaggerError!void {
    try checkAbiVersion();
    var err: ?*dagger_error_t = null;
    defer dagger_error_free(err);
    const opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t),
        .flags = 0,
        .crypto_profile = switch (profile) {
            .cnsa2_strict => 1,
            .cnsa2_transitional_x509 => 2,
        },
        .require_fips_post = require_fips_post,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    if (dagger_init(&opts, &err) != DAGGER_OK) {
        recordLastError(err);
        return error.DaggerInitFailed;
    }
}

pub fn fipsStatus() DaggerError!dagger_fips_info_t {
    var info: dagger_fips_info_t = undefined;
    var err: ?*dagger_error_t = null;
    defer dagger_error_free(err);
    if (dagger_fips_status(&info, &err) != DAGGER_OK) {
        recordLastError(err);
        return error.DaggerFipsUnavailable;
    }
    return info;
}

pub const CancelToken = struct {
    raw: ?*dagger_cancel_token_t,

    pub fn init() DaggerError!CancelToken {
        var tok: ?*dagger_cancel_token_t = null;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        if (dagger_cancel_token_new(&tok, &err) != DAGGER_OK) {
            recordLastError(err);
            return error.DaggerCancelTokenFailed;
        }
        return .{ .raw = tok orelse return error.DaggerCancelTokenFailed };
    }

    pub fn cancel(self: *const CancelToken) void {
        if (self.raw) |r| dagger_cancel_token_cancel(r);
    }

    pub fn deinit(self: *CancelToken) void {
        if (self.raw) |r| {
            dagger_cancel_token_free(r);
            self.raw = null;
        }
    }
};

pub const OwnedEvent = struct {
    request_id: u64,
    status: c_int,
    payload: []const u8,
    raw_payload: dagger_bytes_t,

    pub fn deinit(self: *OwnedEvent) void {
        dagger_bytes_free(&self.raw_payload);
        self.raw_payload = .{ .data = null, .len = 0 };
        self.payload = &.{};
    }
};

pub const OwnedEventBatch = struct {
    items: []OwnedEvent,
    backing: []OwnedEvent,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *OwnedEventBatch) void {
        for (self.items) |*ev| {
            ev.deinit();
        }
        if (self.backing.len > 0) {
            self.allocator.free(self.backing);
        }
        self.items = &.{};
        self.backing = &.{};
    }
};

/// Thin Zone Z3 session bridge delegating transport, FIPS, secret validation,
/// and provenance verification to Zone Z2 `libdagger_zig` over the C11 ABI.
pub const CabiSession = struct {
    raw: ?*dagger_client_t,

    pub fn open(engine_uri: [*:0]const u8) DaggerError!CabiSession {
        return openWithOptions(.{ .engine_uri = engine_uri });
    }

    pub fn openWithOptions(opts: OpenOptions) DaggerError!CabiSession {
        try checkAbiVersion();
        var cli: ?*dagger_client_t = null;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        const copts: dagger_client_options_t = .{
            .struct_size = @sizeOf(dagger_client_options_t),
            .flags = 0,
            .engine_uri = opts.engine_uri,
            .spiffe_socket_path = opts.spiffe_socket_path,
            .ca_pem_path = opts.ca_pem_path,
            .oidc_jwks_path = opts.oidc_jwks_path,
            .allow_private_network_issuer = opts.allow_private_network_issuer,
        };
        if (dagger_client_open(&copts, &cli, &err) != DAGGER_OK) {
            recordLastError(err);
            return error.DaggerClientOpenFailed;
        }
        return .{ .raw = cli orelse return error.DaggerClientOpenFailed };
    }

    pub fn deinit(self: *CabiSession) void {
        if (self.raw) |r| {
            dagger_client_close(r);
            self.raw = null;
        }
    }

    pub fn pollFd(self: *const CabiSession) c_int {
        return dagger_client_poll_fd(self.raw);
    }

    pub fn waitHandle(self: *const CabiSession) ?*anyopaque {
        return dagger_client_wait_handle(self.raw);
    }

    pub fn drainEvents(self: *const CabiSession, allocator: std.mem.Allocator, max_events: usize) !OwnedEventBatch {
        const raw = self.raw orelse return error.DaggerExecuteFailed;
        if (max_events == 0) {
            return .{ .items = &.{}, .backing = &.{}, .allocator = allocator };
        }
        const raw_events = try allocator.alloc(dagger_event_t, max_events);
        defer allocator.free(raw_events);

        const backing = try allocator.alloc(OwnedEvent, max_events);
        errdefer allocator.free(backing);

        var count: usize = 0;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        const rc = dagger_client_drain_events(raw, raw_events.ptr, raw_events.len, &count, &err);
        const drained = @min(count, max_events);
        if (rc != DAGGER_OK or count > max_events) {
            var j: usize = 0;
            while (j < drained) : (j += 1) {
                dagger_bytes_free(&raw_events[j].payload);
                raw_events[j].payload = .{ .data = null, .len = 0 };
            }
            recordLastError(err);
            return error.DaggerExecuteFailed;
        }

        var i: usize = 0;
        while (i < drained) : (i += 1) {
            const raw_payload = raw_events[i].payload;
            raw_events[i].payload = .{ .data = null, .len = 0 };
            const payload: []const u8 = if (raw_payload.data) |d|
                d[0..raw_payload.len]
            else
                &.{};
            backing[i] = .{
                .request_id = raw_events[i].request_id,
                .status = raw_events[i].status,
                .payload = payload,
                .raw_payload = raw_payload,
            };
        }
        return .{
            .items = backing[0..drained],
            .backing = backing,
            .allocator = allocator,
        };
    }

    pub fn evalSubmit(self: *const CabiSession, query: []const u8, cancel_tok: ?CancelToken) DaggerError!u64 {
        const raw = self.raw orelse return error.DaggerExecuteFailed;
        const cancel_raw: ?*const dagger_cancel_token_t = if (cancel_tok) |t|
            t.raw orelse return error.DaggerCancelTokenFailed
        else
            null;
        var request_id: u64 = 0;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        const rc = dagger_eval_submit(
            raw,
            query.ptr,
            query.len,
            cancel_raw,
            &request_id,
            &err,
        );
        if (rc != DAGGER_OK) {
            recordLastError(err);
            return error.DaggerExecuteFailed;
        }
        return request_id;
    }

    pub fn setSecret(self: *const CabiSession, provider_uri: [*:0]const u8, cache_key: ?[*:0]const u8, plaintext: []const u8) DaggerError!SecretHandle {
        const raw = self.raw orelse return error.DaggerSecretFailed;
        var h: ?*dagger_handle_t = null;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        const sopts: dagger_secret_options_t = .{
            .struct_size = @sizeOf(dagger_secret_options_t),
            .flags = 0,
            .provider_uri = provider_uri,
            .cache_key = cache_key,
            .plaintext = if (plaintext.len == 0) null else plaintext.ptr,
            .plaintext_len = plaintext.len,
        };
        if (dagger_client_set_secret(raw, &sopts, &h, &err) != DAGGER_OK) {
            if (h) |leaked| dagger_handle_release(leaked);
            recordLastError(err);
            return error.DaggerSecretFailed;
        }
        return .{ .raw = h orelse return error.DaggerSecretFailed };
    }

    pub fn executeGraphql(self: *const CabiSession, allocator: std.mem.Allocator, query: []const u8, cancel_tok: ?CancelToken) ![]u8 {
        const raw = self.raw orelse return error.DaggerExecuteFailed;
        const cancel_raw: ?*const dagger_cancel_token_t = if (cancel_tok) |t|
            t.raw orelse return error.DaggerCancelTokenFailed
        else
            null;
        var bytes: dagger_bytes_t = .{ .data = null, .len = 0 };
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        const rc = dagger_execute_graphql(
            raw,
            query.ptr,
            query.len,
            cancel_raw,
            &bytes,
            &err,
        );
        if (rc != DAGGER_OK) {
            recordLastError(err);
            return error.DaggerExecuteFailed;
        }
        defer dagger_bytes_free(&bytes);
        return if (bytes.data) |d| try allocator.dupe(u8, d[0..bytes.len]) else try allocator.dupe(u8, "");
    }

    pub fn executeSelection(self: *const CabiSession, allocator: std.mem.Allocator, sel: *const sdk.querybuilder.Selection, cancel_tok: ?CancelToken) ![]u8 {
        const query = try sel.build(allocator);
        defer allocator.free(query);
        return self.executeGraphql(allocator, query, cancel_tok);
    }

    pub fn verifyArtifact(self: *const CabiSession, digest_ref: [*:0]const u8, bundle_path: [*:0]const u8, root_path: [*:0]const u8) DaggerError!void {
        const raw = self.raw orelse return error.DaggerVerifyFailed;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        const vopts: dagger_verify_options_t = .{
            .struct_size = @sizeOf(dagger_verify_options_t),
            .flags = 0,
            .artifact_digest_ref = digest_ref,
            .bundle_path = bundle_path,
            .trusted_root_path = root_path,
            .require_offline = true,
        };
        if (dagger_verify_artifact(raw, &vopts, &err) != DAGGER_OK) {
            recordLastError(err);
            return error.DaggerVerifyFailed;
        }
    }

    pub fn executeGraphqlScoped(
        self: *const CabiSession,
        allocator: std.mem.Allocator,
        scope: *const CabiScope,
        query: []const u8,
    ) ![]u8 {
        const raw = self.raw orelse return error.DaggerScopedExecuteFailed;
        const scope_raw = scope.raw orelse return error.DaggerScopedExecuteFailed;
        var resp: dagger_bytes_t = .{ .data = null, .len = 0 };
        var rcpt: dagger_bytes_t = .{ .data = null, .len = 0 };
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        defer dagger_bytes_free(&rcpt);
        const rc = dagger_execute_graphql_scoped(raw, scope_raw, query.ptr, query.len, &resp, &rcpt, &err);
        if (rc != DAGGER_OK) {
            recordLastError(err);
            return error.DaggerScopedExecuteFailed;
        }
        defer dagger_bytes_free(&resp);
        return if (resp.data) |d| try allocator.dupe(u8, d[0..resp.len]) else try allocator.dupe(u8, "");
    }
};

pub const CabiScope = struct {
    raw: ?*dagger_scope_t,

    pub fn boot(allocator: std.mem.Allocator, opts: *const dagger_scope_options_t) !struct { scope: CabiScope, receipt_json: []u8 } {
        var raw: ?*dagger_scope_t = null;
        var rcpt: dagger_bytes_t = .{ .data = null, .len = 0 };
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        defer dagger_bytes_free(&rcpt);
        if (dagger_scope_boot(opts, &raw, &rcpt, &err) != DAGGER_OK) return error.DaggerScopeBootFailed;
        const json = if (rcpt.data) |d| try allocator.dupe(u8, d[0..rcpt.len]) else try allocator.dupe(u8, "");
        return .{ .scope = .{ .raw = raw orelse return error.DaggerScopeBootFailed }, .receipt_json = json };
    }

    pub fn derive(self: *const CabiScope, opts: *const dagger_scope_derive_options_t) !CabiScope {
        const raw = self.raw orelse return error.DaggerScopeDeriveFailed;
        var child: ?*dagger_scope_t = null;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        if (dagger_scope_derive(raw, opts, &child, &err) != DAGGER_OK) return error.DaggerScopeDeriveFailed;
        return .{ .raw = child orelse return error.DaggerScopeDeriveFailed };
    }

    pub fn cancel(self: *const CabiScope, cause: c_int, level: c_int, detail: ?[*:0]const u8) !void {
        const raw = self.raw orelse return error.DaggerScopeCancelFailed;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        if (dagger_scope_cancel(raw, cause, level, detail, &err) != DAGGER_OK) return error.DaggerScopeCancelFailed;
    }

    pub fn heartbeat(self: *const CabiScope, acked: bool, remote_revoked: bool) !void {
        const raw = self.raw orelse return error.DaggerScopeHeartbeatFailed;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        if (dagger_scope_heartbeat(raw, acked, remote_revoked, &err) != DAGGER_OK) return error.DaggerScopeHeartbeatFailed;
    }

    pub fn status(self: *const CabiScope) !dagger_scope_status_t {
        const raw = self.raw orelse return error.DaggerScopeStatusFailed;
        var st: dagger_scope_status_t = undefined;
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        if (dagger_scope_status(raw, &st, &err) != DAGGER_OK) return error.DaggerScopeStatusFailed;
        return st;
    }

    pub fn exportObservability(self: *const CabiScope, allocator: std.mem.Allocator) ![]u8 {
        const raw = self.raw orelse return error.DaggerScopeObservabilityFailed;
        var out: dagger_bytes_t = .{ .data = null, .len = 0 };
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        defer dagger_bytes_free(&out);
        if (dagger_scope_export_observability(raw, &out, &err) != DAGGER_OK) return error.DaggerScopeObservabilityFailed;
        return if (out.data) |d| try allocator.dupe(u8, d[0..out.len]) else try allocator.dupe(u8, "");
    }

    pub fn shutdown(self: *const CabiScope, allocator: std.mem.Allocator, opts: *const dagger_scope_shutdown_options_t) ![]u8 {
        const raw = self.raw orelse return error.DaggerScopeShutdownFailed;
        var rcpt: dagger_bytes_t = .{ .data = null, .len = 0 };
        var err: ?*dagger_error_t = null;
        defer dagger_error_free(err);
        defer dagger_bytes_free(&rcpt);
        if (dagger_scope_shutdown(raw, opts, &rcpt, &err) != DAGGER_OK) return error.DaggerScopeShutdownFailed;
        return if (rcpt.data) |d| try allocator.dupe(u8, d[0..rcpt.len]) else try allocator.dupe(u8, "");
    }

    pub fn deinit(self: *CabiScope) void {
        if (self.raw) |r| {
            dagger_scope_free(r);
            self.raw = null;
        }
    }
};

fn testTmpPathZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]const u8 {
    const s = try std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

test "thin zig sdk reuses canonical dagger_sdk and runs over Zone Z2 cabi session" {
    try std.testing.expectEqual(@as(u32, (1 << 16) | (2 << 8)), dagger_abi_version());
    try std.testing.expectEqualStrings("v1.0.1", sdk.core.version.engine_version);
    try std.testing.expectEqual(@as(usize, 11), sdk.core.secrets.allowed_secret_schemes.len);
    try std.testing.expect(@hasDecl(sdk.api, "Workspace"));
    try std.testing.expect(@hasDecl(sdk.api, "Changeset"));
    try std.testing.expect(@hasDecl(sdk.api, "Check"));

    try std.testing.expectError(error.DaggerInitFailed, initRuntime(.cnsa2_strict));
    try initRuntimeWithFips(.cnsa2_strict, false);
    const info = try fipsStatus();
    try std.testing.expect(!info.post_verified);
    try std.testing.expectEqual(@as(u32, 0), info.fips_version);
    try std.testing.expectError(error.DaggerClientOpenFailed, CabiSession.open("tcp://10.0.0.9:1234"));

    var sock_buf: [96]u8 = undefined;
    const sock_path = try testTmpPathZ(&sock_buf, "/tmp/sdk-zig-uds-{d}.sock", .{c.getpid()});
    _ = c.unlink(sock_path.ptr);
    const srv_fd = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
    try std.testing.expect(srv_fd >= 0);
    defer {
        _ = c.close(srv_fd);
        _ = c.unlink(sock_path);
    }

    var un: c.sockaddr.un = .{
        .family = c.AF.UNIX,
        .path = std.mem.zeroes([@typeInfo(@TypeOf(@as(c.sockaddr.un, undefined).path)).array.len]u8),
    };
    @memcpy(un.path[0..sock_path.len], sock_path);
    try std.testing.expectEqual(@as(c_int, 0), c.bind(srv_fd, @ptrCast(&un), @sizeOf(c.sockaddr.un)));
    try std.testing.expectEqual(@as(c_int, 0), c.listen(srv_fd, 4));

    const Srv = struct {
        fd: c.fd_t,
        fn run(ctx: @This()) void {
            const conn = c.accept(ctx.fd, null, null);
            if (conn < 0) return;
            defer _ = c.close(conn);
            var buf: [2048]u8 = undefined;
            _ = c.recv(conn, &buf, buf.len, 0);
            const resp =
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1e\r\n{\"data\":{\"zig_sdk\":\"thin-ok\"}}\r\n0\r\n\r\n";
            _ = c.send(conn, resp.ptr, resp.len, 0);
        }
    };
    const thr = try std.Thread.spawn(.{}, Srv.run, .{Srv{ .fd = srv_fd }});

    var uri_buf: [112]u8 = undefined;
    const sock_uri = try testTmpPathZ(&uri_buf, "unix://{s}", .{sock_path});
    var session = try CabiSession.open(sock_uri.ptr);
    defer session.deinit();
    try std.testing.expect(session.pollFd() >= 0);
    if (@import("builtin").os.tag != .windows) {
        try std.testing.expect(session.waitHandle() == null);
    }

    var sel_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer sel_arena.deinit();
    const arena = sel_arena.allocator();

    var sel = try sdk.querybuilder.Selection.root.select(arena, "directory");
    sel = try sel.select(arena, "withNewFile");
    sel = try sel.argStr(arena, "path", "p.txt");
    sel = try sel.argStr(arena, "contents", "zig");
    sel = try sel.select(arena, "id");

    const out = try session.executeSelection(std.testing.allocator, sel, null);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("{\"data\":{\"zig_sdk\":\"thin-ok\"}}", out);

    var sec = try session.setSecret("vault://secret/ci/zig.key", "k1", "val");
    defer sec.deinit();
    try std.testing.expectError(error.DaggerSecretFailed, session.setSecret("env:LEGACY", null, "bad"));
    try std.testing.expect(lastErrorMessage().len > 0);

    var tok = try CancelToken.init();
    defer tok.deinit();
    tok.cancel();
    try std.testing.expectError(error.DaggerExecuteFailed, session.executeSelection(std.testing.allocator, sel, tok));

    const MAX_PATH_BUF: usize = if (@hasDecl(std.fs, "max_path_bytes")) std.fs.max_path_bytes else std.Io.Dir.max_path_bytes;
    var bundle_buf: [MAX_PATH_BUF]u8 = undefined;
    var root_buf: [MAX_PATH_BUF]u8 = undefined;
    const bundle_path = try testTmpPathZ(&bundle_buf, "{s}", .{build_options.fixture_bundle_path});
    const trusted_root_path = try testTmpPathZ(&root_buf, "{s}", .{build_options.fixture_trusted_root_path});
    try std.testing.expectError(
        error.DaggerVerifyFailed,
        session.verifyArtifact(
            "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6",
            "/nonexistent/bundle.json",
            trusted_root_path.ptr,
        ),
    );
    try session.verifyArtifact(
        "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6",
        bundle_path.ptr,
        trusted_root_path.ptr,
    );

    // LIBDAGGER_1.1: Leased Scope parity check (I9, I10, I1-I3, I6, I11-I12)
    var q_opts: dagger_scope_options_t = .{
        .struct_size = @sizeOf(dagger_scope_options_t),
        .flags = 0,
        .lease_id = "zig-root",
        .scope_urn = "urn:ckx:scope:zig-sdk",
        .capability_lock_sha384 = null,
        .policy_bundle_sha384 = null,
        .reset_evidence_json = null,
        .deadline_ms = 5000,
        .evidence_deadline_ms = 500,
        .heartbeat_interval_ms = 500,
        .budget_wall_ms = 5000,
        .budget_output_bytes = 4096,
        .budget_steps = 10,
        .budget_checkpoints = 4,
        .budget_branches = 2,
        .allowed_pool = POOL_ISOLATED_PR_RO,
        .last_shutdown_cause = CANCEL_CAUSE_QUARANTINE,
        .allow_network = false,
    };
    try std.testing.expectError(error.DaggerScopeBootFailed, CabiScope.boot(std.testing.allocator, &q_opts));

    q_opts.last_shutdown_cause = CANCEL_CAUSE_NONE;
    var booted = try CabiScope.boot(std.testing.allocator, &q_opts);
    defer std.testing.allocator.free(booted.receipt_json);
    defer booted.scope.deinit();
    try std.testing.expect(std.mem.indexOf(u8, booted.receipt_json, "readiness") != null);

    var dopts: dagger_scope_derive_options_t = .{
        .struct_size = @sizeOf(dagger_scope_derive_options_t),
        .flags = 0,
        .child_lease_id = "zig-child",
        .child_scope_urn = "urn:ckx:scope:zig-child",
        .deadline_ms = 2000,
        .evidence_deadline_ms = 250,
        .budget_wall_ms = 2000,
        .budget_output_bytes = 1024,
        .budget_steps = 6,
        .budget_checkpoints = 2,
        .budget_branches = 1,
        .allowed_pool = POOL_PROTECTED_RW,
        .allow_network = false,
    };
    try std.testing.expectError(error.DaggerScopeDeriveFailed, booted.scope.derive(&dopts));
    dopts.allowed_pool = POOL_ISOLATED_PR_RO;
    var child = try booted.scope.derive(&dopts);
    defer child.deinit();
    try std.testing.expectError(error.DaggerScopeDeriveFailed, booted.scope.derive(&dopts));

    try booted.scope.cancel(CANCEL_CAUSE_DEADLINE, CANCEL_LEVEL_SOFT, "t");
    try booted.scope.cancel(CANCEL_CAUSE_QUARANTINE, CANCEL_LEVEL_HARD, "q");
    const st = try booted.scope.status();
    try std.testing.expectEqual(CANCEL_CAUSE_DEADLINE, st.first_cause);
    try std.testing.expectEqual(CANCEL_CAUSE_QUARANTINE, st.effective_cause);

    const obs = try booted.scope.exportObservability(std.testing.allocator);
    defer std.testing.allocator.free(obs);
    try std.testing.expect(std.mem.indexOf(u8, obs, "telemetry") != null);

    const sd_opts: dagger_scope_shutdown_options_t = .{
        .struct_size = @sizeOf(dagger_scope_shutdown_options_t),
        .flags = 0,
        .shutdown_deadline_ms = 1000,
        .settle_ms = 300,
        .cancel_ms = 200,
        .abort_ms = 200,
        .finalize_ms = 200,
        .release_ms = 100,
    };
    const sd_json = try booted.scope.shutdown(std.testing.allocator, &sd_opts);
    defer std.testing.allocator.free(sd_json);
    try std.testing.expect(std.mem.indexOf(u8, sd_json, "shutdown") != null);
    const closed_st = try booted.scope.status();
    try std.testing.expectEqual(SCOPE_PHASE_CLOSED, closed_st.phase);
    try std.testing.expectEqual(@as(u32, 0), closed_st.open_children);

    thr.join();
}

test "zig sdk waitHandle and evalSubmit deliver event" {
    try initRuntimeWithFips(.cnsa2_strict, false);

    var sock_buf: [96]u8 = undefined;
    const sock_path = try testTmpPathZ(&sock_buf, "/tmp/sdk-zig-submit-{d}.sock", .{c.getpid()});
    _ = c.unlink(sock_path.ptr);
    const srv_fd = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
    try std.testing.expect(srv_fd >= 0);
    defer {
        _ = c.close(srv_fd);
        _ = c.unlink(sock_path);
    }

    var un: c.sockaddr.un = .{
        .family = c.AF.UNIX,
        .path = std.mem.zeroes([@typeInfo(@TypeOf(@as(c.sockaddr.un, undefined).path)).array.len]u8),
    };
    @memcpy(un.path[0..sock_path.len], sock_path);
    try std.testing.expectEqual(@as(c_int, 0), c.bind(srv_fd, @ptrCast(&un), @sizeOf(c.sockaddr.un)));
    try std.testing.expectEqual(@as(c_int, 0), c.listen(srv_fd, 4));

    const Srv = struct {
        fd: c.fd_t,
        fn run(ctx: @This()) void {
            const conn = c.accept(ctx.fd, null, null);
            if (conn < 0) return;
            defer _ = c.close(conn);
            var buf: [2048]u8 = undefined;
            _ = c.recv(conn, &buf, buf.len, 0);
            const resp =
                "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"data\":{\"zig_submit\":\"sub-ok\"}}";
            _ = c.send(conn, resp.ptr, resp.len, 0);
        }
    };
    const thr = try std.Thread.spawn(.{}, Srv.run, .{Srv{ .fd = srv_fd }});

    var uri_buf: [112]u8 = undefined;
    const sock_uri = try testTmpPathZ(&uri_buf, "unix://{s}", .{sock_path});
    var session = try CabiSession.open(sock_uri.ptr);
    defer session.deinit();
    if (@import("builtin").os.tag != .windows) {
        try std.testing.expect(session.waitHandle() == null);
    }

    const req_id = try session.evalSubmit("{zig_submit}", null);
    try std.testing.expect(req_id > 0);

    var batch: OwnedEventBatch = .{ .items = &.{}, .backing = &.{}, .allocator = std.testing.allocator };
    defer batch.deinit();
    var attempts: usize = 0;
    while (batch.items.len == 0 and attempts < 500) : (attempts += 1) {
        batch.deinit();
        batch = try session.drainEvents(std.testing.allocator, 2);
        if (batch.items.len == 0) {
            var ts: c.timespec = .{ .sec = 0, .nsec = 10_000_000 };
            _ = c.nanosleep(&ts, null);
        }
    }
    try std.testing.expectEqual(@as(usize, 1), batch.items.len);
    try std.testing.expectEqual(req_id, batch.items[0].request_id);
    try std.testing.expectEqual(DAGGER_OK, batch.items[0].status);
    try std.testing.expectEqualStrings("{\"data\":{\"zig_submit\":\"sub-ok\"}}", batch.items[0].payload);
    batch.deinit();

    var cancel_tok = try CancelToken.init();
    defer cancel_tok.deinit();
    cancel_tok.cancel();
    const cancel_req_id = try session.evalSubmit("{zig_submit}", cancel_tok);
    try std.testing.expect(cancel_req_id > req_id);

    var cancel_batch: OwnedEventBatch = .{ .items = &.{}, .backing = &.{}, .allocator = std.testing.allocator };
    defer cancel_batch.deinit();
    var c_attempts: usize = 0;
    while (cancel_batch.items.len == 0 and c_attempts < 500) : (c_attempts += 1) {
        cancel_batch.deinit();
        cancel_batch = try session.drainEvents(std.testing.allocator, 2);
        if (cancel_batch.items.len == 0) {
            var ts: c.timespec = .{ .sec = 0, .nsec = 10_000_000 };
            _ = c.nanosleep(&ts, null);
        }
    }
    try std.testing.expectEqual(@as(usize, 1), cancel_batch.items.len);
    try std.testing.expectEqual(cancel_req_id, cancel_batch.items[0].request_id);
    try std.testing.expectEqual(@as(c_int, 11), cancel_batch.items[0].status);
    cancel_batch.deinit();

    thr.join();
}

test "parseSessionPortUri validates loopback port bounds" {
    const uri1 = try parseSessionPortUri(std.testing.allocator, "8080");
    defer std.testing.allocator.free(uri1);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080/query", uri1);

    const uri2 = try parseSessionPortUri(std.testing.allocator, " 65535 ");
    defer std.testing.allocator.free(uri2);
    try std.testing.expectEqualStrings("http://127.0.0.1:65535/query", uri2);

    try std.testing.expectError(error.InvalidSessionPort, parseSessionPortUri(std.testing.allocator, ""));
    try std.testing.expectError(error.InvalidSessionPort, parseSessionPortUri(std.testing.allocator, "0"));
    try std.testing.expectError(error.InvalidSessionPort, parseSessionPortUri(std.testing.allocator, "65536"));
    try std.testing.expectError(error.InvalidSessionPort, parseSessionPortUri(std.testing.allocator, "+80"));
    try std.testing.expectError(error.InvalidSessionPort, parseSessionPortUri(std.testing.allocator, "not-a-port"));
}

test {
    _ = sdk;
    _ = resilience;
    _ = gen;
    _ = graphql_errors;
    _ = cache;
}
