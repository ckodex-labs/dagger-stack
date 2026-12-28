//! Zone Z2 Zig Leased Scope implementation (invariants I1-I12) for LIBDAGGER_1.1.
//! Uses real OpenSSL 3.5+ ML-DSA-87 signing/verification and SHA-384 digests.
const std = @import("std");
const c = std.c;
const root = @import("root.zig");
const cnsa2 = root.cnsa2_crypto;

pub const SCOPE_RECEIPT_CONTEXT = "ckodex.libdagger.scope-receipt.v1";
pub const SCOPE_LEASE_CTX = "ckodex.libdagger.scope-lease.v1";
pub const RESET_EVIDENCE_CONTEXT = "ckodex.libdagger.reset-evidence.v1";

pub const MAX_OBSERVABILITY_EVENTS: usize = 1024;

pub const DAGGER_OK: c_int = 0;
pub const DAGGER_ERR_INVALID_ARG: c_int = 1;
pub const DAGGER_ERR_STRUCT_SIZE: c_int = 2;
pub const DAGGER_ERR_UNKNOWN_FLAGS: c_int = 3;
pub const DAGGER_ERR_FIPS_POST_FAILED: c_int = 4;
pub const DAGGER_ERR_CRYPTO_POLICY_VIOLATION: c_int = 5;
pub const DAGGER_ERR_CANCELLED: c_int = 11;
pub const DAGGER_ERR_IO: c_int = 12;
pub const DAGGER_ERR_INTERNAL: c_int = 13;
pub const DAGGER_ERR_SCOPE_DRAINING: c_int = 14;
pub const DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED: c_int = 15;
pub const DAGGER_ERR_SCOPE_QUARANTINED: c_int = 16;
pub const DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION: c_int = 17;

pub const PHASE_DECLARED: c_int = 0;
pub const PHASE_RESOLVING: c_int = 1;
pub const PHASE_VERIFIED: c_int = 2;
pub const PHASE_READY: c_int = 3;
pub const PHASE_SERVING: c_int = 4;
pub const PHASE_DRAINING: c_int = 5;
pub const PHASE_CLOSED: c_int = 6;

pub const CAUSE_NONE: c_int = 0;
pub const CAUSE_DEADLINE: c_int = 1;
pub const CAUSE_PARENT_CANCELLED: c_int = 2;
pub const CAUSE_SHUTDOWN: c_int = 3;
pub const CAUSE_BUDGET_EXHAUSTED: c_int = 4;
pub const CAUSE_DRIFT: c_int = 5;
pub const CAUSE_REVOKED: c_int = 6;
pub const CAUSE_QUARANTINE: c_int = 7;

pub const LEVEL_SOFT: c_int = 1;
pub const LEVEL_HARD: c_int = 2;

pub const POOL_ISOLATED_PR_RO: c_int = 0;
pub const POOL_PROTECTED_RW: c_int = 1;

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

comptime {
    if (@sizeOf(usize) == 8) {
        if (@sizeOf(dagger_scope_options_t) != 120) @compileError("dagger_scope_options_t size != 120");
        if (@sizeOf(dagger_scope_derive_options_t) != 88) @compileError("dagger_scope_derive_options_t size != 88");
        if (@sizeOf(dagger_scope_shutdown_options_t) != 64) @compileError("dagger_scope_shutdown_options_t size != 64");
        if (@sizeOf(dagger_scope_status_t) != 56) @compileError("dagger_scope_status_t size != 56");
    }
}

pub const WireScopeHeaders = struct {
    traceparent: []u8,
    lease_id: []u8,
    deadline_remaining_ms: u64,
    lease_token_b64: []u8,

    pub fn deinit(self: *WireScopeHeaders, allocator: std.mem.Allocator) void {
        allocator.free(self.traceparent);
        allocator.free(self.lease_id);
        std.crypto.secureZero(u8, self.lease_token_b64);
        allocator.free(self.lease_token_b64);
    }
};

const ObsEvent = struct {
    seq: u64,
    ts_ms: u64,
    channel: []const u8,
    invariant: []const u8,
    lease_id: []u8,
    scope_urn: []u8,
    phase: []const u8,
    operation: []u8,
    status_ok: bool,
};

const SharedCtx = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(usize),
    signer: cnsa2.MlDsa87Signer,
    next_seq: u64,
    leaf_index: u64,
    last_merkle_root: [96]u8,
    events: std.ArrayListUnmanaged(ObsEvent) = .empty,

    fn create(allocator: std.mem.Allocator) !*SharedCtx {
        var signer = try cnsa2.MlDsa87Signer.generate();
        errdefer signer.deinit();
        const s = try allocator.create(SharedCtx);
        s.* = .{
            .allocator = allocator,
            .refs = std.atomic.Value(usize).init(1),
            .signer = signer,
            .next_seq = 1,
            .leaf_index = 0,
            .last_merkle_root = root.sha384Hex("ckodex.merkle.genesis.v1"),
        };
        return s;
    }

    fn retain(self: *SharedCtx) void {
        _ = self.refs.fetchAdd(1, .seq_cst);
    }

    fn release(self: *SharedCtx) void {
        if (self.refs.fetchSub(1, .seq_cst) == 1) {
            for (self.events.items) |ev| {
                self.allocator.free(ev.lease_id);
                self.allocator.free(ev.scope_urn);
                self.allocator.free(ev.operation);
            }
            self.events.deinit(self.allocator);
            self.signer.deinit();
            self.allocator.destroy(self);
        }
    }

    fn recordLeaf(self: *SharedCtx, data: []const u8) struct { idx: u64, root_hex: [96]u8 } {
        const leaf = root.sha384Hex(data);
        var buf: [192]u8 = undefined;
        @memcpy(buf[0..96], &self.last_merkle_root);
        @memcpy(buf[96..192], &leaf);
        self.last_merkle_root = root.sha384Hex(&buf);
        const idx = self.leaf_index;
        self.leaf_index += 1;
        return .{ .idx = idx, .root_hex = self.last_merkle_root };
    }

    fn emitEvent(
        self: *SharedCtx,
        channel: []const u8,
        invariant: []const u8,
        lease_id: []const u8,
        scope_urn: []const u8,
        phase: c_int,
        operation: []const u8,
        status_ok: bool,
    ) void {
        const lid = self.allocator.dupe(u8, lease_id) catch return;
        const urn = self.allocator.dupe(u8, scope_urn) catch {
            self.allocator.free(lid);
            return;
        };
        const op = self.allocator.dupe(u8, operation) catch {
            self.allocator.free(lid);
            self.allocator.free(urn);
            return;
        };
        if (self.events.items.len < MAX_OBSERVABILITY_EVENTS) {
            self.events.ensureUnusedCapacity(self.allocator, 1) catch {
                self.allocator.free(lid);
                self.allocator.free(urn);
                self.allocator.free(op);
                return;
            };
        } else {
            const old = self.events.orderedRemove(0);
            self.allocator.free(old.lease_id);
            self.allocator.free(old.scope_urn);
            self.allocator.free(old.operation);
        }
        self.events.appendAssumeCapacity(.{
            .seq = self.next_seq,
            .ts_ms = nowUnixMs(),
            .channel = channel,
            .invariant = invariant,
            .lease_id = lid,
            .scope_urn = urn,
            .phase = phaseName(phase),
            .operation = op,
            .status_ok = status_ok,
        });
        self.next_seq += 1;
    }
};

pub const ScopeNode = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(usize),
    shared: *SharedCtx,
    lease_id: []u8,
    scope_urn: []u8,
    parent_urn: ?[]u8,
    lock_sha384: []u8,
    policy_sha384: []u8,
    trace_id: [32]u8,
    span_id: [16]u8,
    phase: c_int,
    first_cause: c_int,
    effective_cause: c_int,
    cancel_level: c_int,
    cancel_cause: c_int = 0,
    cancelled: bool,
    cancelled_atomic: std.atomic.Value(bool) = .init(false),
    deadline_mono_ms: u64,
    evidence_deadline_ms: u64,
    heartbeat_interval_ms: u64,
    heartbeat_missed: u32,
    budget_wall_ms: u64,
    budget_output_bytes: u64,
    budget_steps: u32,
    budget_checkpoints: u32,
    budget_branches: u32,
    allowed_pool: c_int,
    allow_network: bool,
    children: std.ArrayListUnmanaged(*ScopeNode) = .empty,

    pub fn retain(self: *ScopeNode) void {
        _ = self.refs.fetchAdd(1, .seq_cst);
    }

    pub fn release(self: *ScopeNode) void {
        if (self.refs.fetchSub(1, .seq_cst) == 1) {
            for (self.children.items) |ch| {
                ch.release();
            }
            self.children.deinit(self.allocator);
            self.allocator.free(self.lease_id);
            self.allocator.free(self.scope_urn);
            if (self.parent_urn) |pu| self.allocator.free(pu);
            self.allocator.free(self.lock_sha384);
            self.allocator.free(self.policy_sha384);
            self.shared.release();
            self.allocator.destroy(self);
        }
    }

    pub fn remainingMs(self: *const ScopeNode) u64 {
        const now = nowMonotonicMs() orelse return 0;
        if (now >= self.deadline_mono_ms) return 0;
        return self.deadline_mono_ms - now;
    }

    pub fn traceparentAlloc(self: *const ScopeNode, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "00-{s}-{s}-01", .{ self.trace_id, self.span_id });
    }

    pub fn openChildrenCount(self: *const ScopeNode) u32 {
        var total: u32 = 0;
        for (self.children.items) |ch| {
            if (ch.phase != PHASE_CLOSED) {
                total +|= 1;
            }
            total +|= ch.openChildrenCount();
        }
        return total;
    }

    pub fn hasQuarantine(self: *const ScopeNode) bool {
        return self.effective_cause == CAUSE_QUARANTINE;
    }

    pub fn statusSnapshot(self: *const ScopeNode) dagger_scope_status_t {
        return .{
            .phase = self.phase,
            .first_cause = self.first_cause,
            .effective_cause = self.effective_cause,
            .cancel_level = if (self.cancel_level == 0) LEVEL_SOFT else self.cancel_level,
            .deadline_remaining_ms = self.remainingMs(),
            .budget_wall_ms_remaining = self.budget_wall_ms,
            .budget_output_bytes_remaining = self.budget_output_bytes,
            .budget_steps_remaining = self.budget_steps,
            .heartbeat_missed = self.heartbeat_missed,
            .open_children = self.openChildrenCount(),
            .cancelled = self.cancelled,
        };
    }

    pub fn cancel(self: *ScopeNode, cause: c_int, level: c_int) void {
        if (!self.cancelled) {
            self.cancelled = true;
            self.cancelled_atomic.store(true, .seq_cst);
            self.first_cause = cause;
            self.effective_cause = cause;
            self.cancel_cause = cause;
            self.cancel_level = level;
        } else {
            if (causeSeverity(cause) > causeSeverity(self.effective_cause)) {
                self.effective_cause = cause;
                self.cancel_cause = cause;
            }
            if (level == LEVEL_HARD) {
                self.cancel_level = LEVEL_HARD;
            }
        }
        self.shared.emitEvent(
            "decision",
            "I6",
            self.lease_id,
            self.scope_urn,
            self.phase,
            "scope.cancel",
            false,
        );
        for (self.children.items) |ch| {
            const child_cause = if (cause == CAUSE_QUARANTINE) CAUSE_QUARANTINE else CAUSE_PARENT_CANCELLED;
            ch.cancel(child_cause, level);
        }
    }

    pub fn recordHeartbeat(self: *ScopeNode, acked: bool, remote_revoked: bool) void {
        if (acked) {
            self.heartbeat_missed = 0;
        } else {
            self.heartbeat_missed +|= 1;
        }
        self.shared.emitEvent(
            "telemetry",
            "I5",
            self.lease_id,
            self.scope_urn,
            self.phase,
            "scope.heartbeat",
            acked and !remote_revoked,
        );
        if (remote_revoked) {
            self.cancel(CAUSE_REVOKED, LEVEL_HARD);
        } else if (self.heartbeat_missed > 3) {
            self.cancel(CAUSE_PARENT_CANCELLED, LEVEL_HARD);
        }
    }

    pub fn buildWireHeaders(self: *const ScopeNode, allocator: std.mem.Allocator) !WireScopeHeaders {
        const tp = try self.traceparentAlloc(allocator);
        errdefer allocator.free(tp);
        const lid = try allocator.dupe(u8, self.lease_id);
        errdefer allocator.free(lid);
        const rem = self.remainingMs();

        const tok_payload = try std.fmt.allocPrint(
            allocator,
            "scope_lease|id={s}|scope={s}|rem_ms={d}|tp={s}",
            .{ self.lease_id, self.scope_urn, rem, tp },
        );
        defer allocator.free(tok_payload);

        const sig = try self.shared.signer.signWithContext(
            allocator,
            tok_payload,
            SCOPE_LEASE_CTX,
        );
        defer {
            std.crypto.secureZero(u8, sig);
            allocator.free(sig);
        }
        const sig_hex = try allocator.alloc(u8, sig.len * 2);
        defer {
            std.crypto.secureZero(u8, sig_hex);
            allocator.free(sig_hex);
        }
        _ = std.fmt.bufPrint(sig_hex, "{x}", .{sig}) catch return error.OutOfMemory;
        const vk_hex = self.shared.signer.verifyingKeyHex();

        const esc_lid = try jsonEscapeAlloc(allocator, self.lease_id);
        defer allocator.free(esc_lid);
        const esc_urn = try jsonEscapeAlloc(allocator, self.scope_urn);
        defer allocator.free(esc_urn);
        const esc_tp = try jsonEscapeAlloc(allocator, tp);
        defer allocator.free(esc_tp);
        const tok_json = try std.fmt.allocPrint(
            allocator,
            "{{\"lease_id\":\"{s}\",\"scope_urn\":\"{s}\",\"deadline_remaining_ms\":{d},\"traceparent\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
            .{ esc_lid, esc_urn, rem, esc_tp, vk_hex, sig_hex },
        );
        defer {
            std.crypto.secureZero(u8, tok_json);
            allocator.free(tok_json);
        }

        const enc_len = std.base64.standard.Encoder.calcSize(tok_json.len);
        const b64 = try allocator.alloc(u8, enc_len);
        _ = std.base64.standard.Encoder.encode(b64, tok_json);

        return .{
            .traceparent = tp,
            .lease_id = lid,
            .deadline_remaining_ms = rem,
            .lease_token_b64 = b64,
        };
    }

    pub fn emitSignedReceiptJson(
        self: *ScopeNode,
        allocator: std.mem.Allocator,
        kind: []const u8,
        extra_reason: ?[]const u8,
    ) ![]u8 {
        const ts_ms = nowUnixMs();
        const r_input = try std.fmt.allocPrint(
            allocator,
            "{s}|scope={s}|lease={s}|reason={s}|ts={d}",
            .{ kind, self.scope_urn, self.lease_id, extra_reason orelse "", ts_ms },
        );
        defer allocator.free(r_input);
        const r_sha = root.sha384Hex(r_input);

        const msg = try std.fmt.allocPrint(
            allocator,
            "{s}|{s}|{s}|{s}",
            .{ kind, self.scope_urn, self.lease_id, r_sha },
        );
        defer allocator.free(msg);

        const sig = try self.shared.signer.signWithContext(
            allocator,
            msg,
            SCOPE_RECEIPT_CONTEXT,
        );
        defer allocator.free(sig);
        const sig_hex = try allocator.alloc(u8, sig.len * 2);
        defer allocator.free(sig_hex);
        _ = std.fmt.bufPrint(sig_hex, "{x}", .{sig}) catch return error.OutOfMemory;
        const vk_hex = self.shared.signer.verifyingKeyHex();
        const leaf = self.shared.recordLeaf(msg);

        const op_name = try std.fmt.allocPrint(allocator, "scope.receipt.{s}", .{kind});
        defer allocator.free(op_name);
        self.shared.emitEvent(
            "evidence",
            "I8",
            self.lease_id,
            self.scope_urn,
            self.phase,
            op_name,
            !std.mem.eql(u8, kind, "init_failed"),
        );

        const esc_kind = try jsonEscapeAlloc(allocator, kind);
        defer allocator.free(esc_kind);
        const esc_urn = try jsonEscapeAlloc(allocator, self.scope_urn);
        defer allocator.free(esc_urn);
        const esc_lid = try jsonEscapeAlloc(allocator, self.lease_id);
        defer allocator.free(esc_lid);
        return std.fmt.allocPrint(
            allocator,
            "{{\"receipt_kind\":\"{s}\",\"scope_urn\":\"{s}\",\"lease_id\":\"{s}\",\"receipt_sha384\":\"{s}\",\"merkle_leaf_index\":{d},\"merkle_root_sha384\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
            .{ esc_kind, esc_urn, esc_lid, r_sha, leaf.idx, leaf.root_hex, vk_hex, sig_hex },
        );
    }

    pub fn emitCancelledActionReceiptJson(
        self: *ScopeNode,
        allocator: std.mem.Allocator,
        op_digest_hex: []const u8,
    ) ![]u8 {
        const ts_ms = nowUnixMs();
        const cause_str = causeName(self.cancel_cause);
        const r_input = try std.fmt.allocPrint(
            allocator,
            "cancelled_action|scope={s}|lease={s}|cause={s}|op={s}|ts={d}",
            .{ self.scope_urn, self.lease_id, cause_str, op_digest_hex, ts_ms },
        );
        defer allocator.free(r_input);
        const r_sha = root.sha384Hex(r_input);

        const msg = try std.fmt.allocPrint(
            allocator,
            "cancelled_action|{s}|{s}|{s}|{s}|{s}",
            .{ self.scope_urn, self.lease_id, cause_str, op_digest_hex, r_sha },
        );
        defer allocator.free(msg);

        const sig = try self.shared.signer.signWithContext(
            allocator,
            msg,
            SCOPE_RECEIPT_CONTEXT,
        );
        defer allocator.free(sig);
        const sig_hex = try allocator.alloc(u8, sig.len * 2);
        defer allocator.free(sig_hex);
        _ = std.fmt.bufPrint(sig_hex, "{x}", .{sig}) catch return error.OutOfMemory;
        const vk_hex = self.shared.signer.verifyingKeyHex();
        const leaf = self.shared.recordLeaf(msg);

        self.shared.emitEvent(
            "evidence",
            "I8",
            self.lease_id,
            self.scope_urn,
            self.phase,
            "scope.receipt.cancelled_action",
            false,
        );

        const esc_urn = try jsonEscapeAlloc(allocator, self.scope_urn);
        defer allocator.free(esc_urn);
        const esc_lid = try jsonEscapeAlloc(allocator, self.lease_id);
        defer allocator.free(esc_lid);
        const esc_cause = try jsonEscapeAlloc(allocator, cause_str);
        defer allocator.free(esc_cause);
        const esc_op = try jsonEscapeAlloc(allocator, op_digest_hex);
        defer allocator.free(esc_op);
        return std.fmt.allocPrint(
            allocator,
            "{{\"receipt_kind\":\"cancelled_action\",\"scope_urn\":\"{s}\",\"lease_id\":\"{s}\",\"cancel_cause\":\"{s}\",\"operation_digest_sha384\":\"{s}\",\"receipt_sha384\":\"{s}\",\"merkle_leaf_index\":{d},\"merkle_root_sha384\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
            .{ esc_urn, esc_lid, esc_cause, esc_op, r_sha, leaf.idx, leaf.root_hex, vk_hex, sig_hex },
        );
    }

    pub fn shutdown(self: *ScopeNode, allocator: std.mem.Allocator) ![]u8 {
        if (self.phase == PHASE_CLOSED) {
            return error.AlreadyClosed;
        }
        self.phase = PHASE_DRAINING;
        self.shared.emitEvent(
            "execution",
            "I4",
            self.lease_id,
            self.scope_urn,
            self.phase,
            "scope.shutdown.drain",
            true,
        );
        var first_child_err: ?anyerror = null;
        for (self.children.items) |ch| {
            if (ch.phase != PHASE_CLOSED) {
                if (!ch.cancelled) {
                    ch.cancel(CAUSE_SHUTDOWN, LEVEL_SOFT);
                }
                if (ch.shutdown(allocator)) |ch_r| {
                    allocator.free(ch_r);
                } else |err| {
                    var op_buf: [128]u8 = undefined;
                    const op = std.fmt.bufPrint(&op_buf, "scope.shutdown.child_error:{s}", .{@errorName(err)}) catch "scope.shutdown.child_error";
                    self.shared.emitEvent(
                        "decision",
                        "I11",
                        ch.lease_id,
                        ch.scope_urn,
                        ch.phase,
                        op,
                        false,
                    );
                    if (first_child_err == null) first_child_err = err;
                }
            }
        }
        const receipt = try self.emitSignedReceiptJson(allocator, "shutdown", null);
        self.phase = PHASE_CLOSED;
        self.shared.emitEvent(
            "execution",
            "I11",
            self.lease_id,
            self.scope_urn,
            self.phase,
            "scope.shutdown.release",
            first_child_err == null,
        );
        if (first_child_err) |err| {
            allocator.free(receipt);
            return err;
        }
        return receipt;
    }

    pub fn exportObservabilityJson(self: *const ScopeNode, allocator: std.mem.Allocator) ![]u8 {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        errdefer buf.deinit(allocator);
        const tp = try self.traceparentAlloc(allocator);
        defer allocator.free(tp);

        var cancelled_count: usize = 0;
        for (self.shared.events.items) |ev| {
            if (!ev.status_ok) cancelled_count += 1;
        }

        const esc_lease_id = try jsonEscapeAlloc(allocator, self.lease_id);
        defer allocator.free(esc_lease_id);
        const esc_scope_urn = try jsonEscapeAlloc(allocator, self.scope_urn);
        defer allocator.free(esc_scope_urn);
        const esc_phase = try jsonEscapeAlloc(allocator, phaseName(self.phase));
        defer allocator.free(esc_phase);
        const esc_tp = try jsonEscapeAlloc(allocator, tp);
        defer allocator.free(esc_tp);
        const esc_root = try jsonEscapeAlloc(allocator, &self.shared.last_merkle_root);
        defer allocator.free(esc_root);

        const header = try std.fmt.allocPrint(
            allocator,
            "{{\"lease_id\":\"{s}\",\"scope_urn\":\"{s}\",\"phase\":\"{s}\",\"traceparent\":\"{s}\",\"channels\":[\"telemetry\",\"execution\",\"decision\",\"evidence\"],\"evidence_merkle_root_sha384\":\"{s}\",\"cancelled_span_count\":{d},\"quarantined\":{s},\"open_children\":{d},\"event_count\":{d},\"events\":[",
            .{
                esc_lease_id,
                esc_scope_urn,
                esc_phase,
                esc_tp,
                esc_root,
                cancelled_count,
                if (self.hasQuarantine()) "true" else "false",
                self.openChildrenCount(),
                self.shared.events.items.len,
            },
        );
        defer allocator.free(header);
        try buf.appendSlice(allocator, header);

        for (self.shared.events.items, 0..) |ev, idx| {
            if (idx > 0) try buf.append(allocator, ',');
            const ev_channel = try jsonEscapeAlloc(allocator, ev.channel);
            defer allocator.free(ev_channel);
            const ev_inv = try jsonEscapeAlloc(allocator, ev.invariant);
            defer allocator.free(ev_inv);
            const ev_lid = try jsonEscapeAlloc(allocator, ev.lease_id);
            defer allocator.free(ev_lid);
            const ev_urn = try jsonEscapeAlloc(allocator, ev.scope_urn);
            defer allocator.free(ev_urn);
            const ev_phase = try jsonEscapeAlloc(allocator, ev.phase);
            defer allocator.free(ev_phase);
            const ev_op = try jsonEscapeAlloc(allocator, ev.operation);
            defer allocator.free(ev_op);
            const item = try std.fmt.allocPrint(
                allocator,
                "{{\"seq\":{d},\"timestamp_unix_ms\":{d},\"channel\":\"{s}\",\"invariant\":\"{s}\",\"lease_id\":\"{s}\",\"scope_urn\":\"{s}\",\"phase\":\"{s}\",\"operation\":\"{s}\",\"status_ok\":{s}}}",
                .{
                    ev.seq,
                    ev.ts_ms,
                    ev_channel,
                    ev_inv,
                    ev_lid,
                    ev_urn,
                    ev_phase,
                    ev_op,
                    if (ev.status_ok) "true" else "false",
                },
            );
            defer allocator.free(item);
            try buf.appendSlice(allocator, item);
        }
        try buf.appendSlice(allocator, "]}");
        return buf.toOwnedSlice(allocator);
    }

    pub fn recordActionEvent(self: *ScopeNode, status_ok: bool) void {
        self.shared.emitEvent(
            "execution",
            "I8",
            self.lease_id,
            self.scope_urn,
            self.phase,
            "scope.action",
            status_ok,
        );
    }
};

fn jsonEscapeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    for (input) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                var ubuf: [6]u8 = undefined;
                const esc = try std.fmt.bufPrint(&ubuf, "\\u{x:0>4}", .{ch});
                try out.appendSlice(allocator, esc);
            },
            else => try out.append(allocator, ch),
        }
    }
    return try out.toOwnedSlice(allocator);
}

fn nowUnixMs() u64 {
    var ts: c.timespec = .{ .sec = 0, .nsec = 0 };
    if (c.clock_gettime(c.CLOCK.REALTIME, &ts) != 0) return 0;
    if (ts.sec <= 0) return 0;
    const sec_u: u64 = @intCast(ts.sec);
    const nsec_u: u64 = if (ts.nsec > 0) @intCast(ts.nsec) else 0;
    return sec_u *| 1000 +| (nsec_u / 1_000_000);
}

fn nowMonotonicMs() ?u64 {
    var ts: c.timespec = .{ .sec = 0, .nsec = 0 };
    if (c.clock_gettime(c.CLOCK.MONOTONIC, &ts) != 0) return null;
    if (ts.sec < 0) return null;
    const sec_u: u64 = @intCast(ts.sec);
    const nsec_u: u64 = if (ts.nsec > 0) @intCast(ts.nsec) else 0;
    return sec_u *| 1000 +| (nsec_u / 1_000_000);
}

fn causeName(cause: c_int) []const u8 {
    return switch (cause) {
        CAUSE_NONE => "none",
        CAUSE_DEADLINE => "deadline",
        CAUSE_PARENT_CANCELLED => "parent_cancelled",
        CAUSE_SHUTDOWN => "shutdown",
        CAUSE_BUDGET_EXHAUSTED => "budget_exhausted",
        CAUSE_DRIFT => "drift",
        CAUSE_REVOKED => "revoked",
        CAUSE_QUARANTINE => "quarantine",
        else => "unknown",
    };
}

fn phaseName(phase: c_int) []const u8 {
    return switch (phase) {
        PHASE_DECLARED => "declared",
        PHASE_RESOLVING => "resolving",
        PHASE_VERIFIED => "verified",
        PHASE_READY => "ready",
        PHASE_SERVING => "serving",
        PHASE_DRAINING => "draining",
        PHASE_CLOSED => "closed",
        else => "unknown",
    };
}

fn causeSeverity(cause: c_int) u8 {
    return switch (cause) {
        CAUSE_DEADLINE => 1,
        CAUSE_PARENT_CANCELLED => 2,
        CAUSE_SHUTDOWN => 3,
        CAUSE_BUDGET_EXHAUSTED => 4,
        CAUSE_DRIFT => 5,
        CAUSE_REVOKED => 6,
        CAUSE_QUARANTINE => 7,
        else => 0,
    };
}

fn isHumanOrSecops(actor: []const u8) bool {
    return std.mem.startsWith(u8, actor, "human:") or
        std.mem.startsWith(u8, actor, "secops/");
}

fn jsonGetString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .string => |s| s,
        else => null,
    };
}

fn jsonGetRequiredPositiveU64(obj: std.json.ObjectMap, key: []const u8) ?u64 {
    const val = obj.get(key) orelse return null;
    const parsed = switch (val) {
        .integer => |i| std.math.cast(u64, i) orelse return null,
        else => return null,
    };
    if (parsed == 0) return null;
    return parsed;
}

fn isPinnedResetAuthority(
    allocator: std.mem.Allocator,
    trusted_root_json: []const u8,
    actor: []const u8,
    pk_sha384: []const u8,
) bool {
    if (trusted_root_json.len == 0) return false;
    const parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        trusted_root_json,
        .{ .duplicate_field_behavior = .@"error" },
    ) catch return false;
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const auths = parsed.value.object.get("resetAuthorities") orelse return false;
    if (auths != .array or auths.array.items.len == 0) return false;
    for (auths.array.items) |entry| {
        if (entry != .object) continue;
        const a_v = entry.object.get("actor") orelse continue;
        const alg_v = entry.object.get("algorithm") orelse continue;
        const sha_v = entry.object.get("verifyingKeySha384") orelse continue;
        if (a_v != .string or alg_v != .string or sha_v != .string) continue;
        if (!std.mem.eql(u8, alg_v.string, "ML-DSA-87")) continue;
        if (std.mem.eql(u8, a_v.string, actor) and std.ascii.eqlIgnoreCase(sha_v.string, pk_sha384)) {
            return true;
        }
    }
    return false;
}

pub fn verifyResetEvidenceJson(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
    expected_scope_urn: []const u8,
    trusted_root_json: ?[]const u8,
) c_int {
    const trimmed = std.mem.trim(u8, raw_json, " \t\r\n");
    if (trimmed.len < 2 or trimmed[0] != '{' or trimmed[trimmed.len - 1] != '}') {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }
    const parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        trimmed,
        .{ .duplicate_field_behavior = .@"error" },
    ) catch return DAGGER_ERR_SCOPE_QUARANTINED;
    defer parsed.deinit();
    if (parsed.value != .object) {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }
    const obj = parsed.value.object;
    const algorithm = jsonGetString(obj, "algorithm") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    if (!std.mem.eql(u8, algorithm, "ML-DSA-87")) {
        return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
    }
    const scope_urn = jsonGetString(obj, "scope_urn") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    const q_sha = jsonGetString(obj, "quarantined_receipt_sha384") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    const actor = jsonGetString(obj, "approved_by_actor") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    const reason = jsonGetString(obj, "reason") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    const ts = jsonGetRequiredPositiveU64(obj, "issued_at_unix_ms") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    const reset_sha = jsonGetString(obj, "reset_sha384") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    const vk_hex = jsonGetString(obj, "verifying_key_hex") orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    const sig_hex = jsonGetString(obj, "signature_hex") orelse return DAGGER_ERR_SCOPE_QUARANTINED;

    if (!std.mem.eql(u8, scope_urn, expected_scope_urn)) {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }
    if (q_sha.len == 0 or actor.len == 0 or reason.len == 0 or reset_sha.len == 0) {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }
    if (!isHumanOrSecops(actor)) {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }

    const digest_input = std.fmt.allocPrint(
        allocator,
        "reset|scope={s}|q_receipt={s}|actor={s}|reason={s}|ts={d}",
        .{ scope_urn, q_sha, actor, reason, ts },
    ) catch return DAGGER_ERR_INTERNAL;
    defer allocator.free(digest_input);
    const recomputed = root.sha384Hex(digest_input);
    if (!std.mem.eql(u8, &recomputed, reset_sha)) {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }

    if (vk_hex.len != 2592 * 2 or sig_hex.len != 4627 * 2) {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }
    var pk_bytes: [2592]u8 = undefined;
    _ = std.fmt.hexToBytes(&pk_bytes, vk_hex) catch return DAGGER_ERR_SCOPE_QUARANTINED;
    const pk_sha384 = root.sha384Hex(&pk_bytes);
    const root_json = trusted_root_json orelse return DAGGER_ERR_SCOPE_QUARANTINED;
    if (!isPinnedResetAuthority(allocator, root_json, actor, &pk_sha384)) {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    }
    var sig_bytes: [4627]u8 = undefined;
    _ = std.fmt.hexToBytes(&sig_bytes, sig_hex) catch return DAGGER_ERR_SCOPE_QUARANTINED;

    const payload = std.fmt.allocPrint(
        allocator,
        "reset|{s}|{s}|{s}",
        .{ scope_urn, q_sha, reset_sha },
    ) catch return DAGGER_ERR_INTERNAL;
    defer allocator.free(payload);

    cnsa2.verifyMlDsa87(&pk_bytes, payload, RESET_EVIDENCE_CONTEXT, &sig_bytes) catch {
        return DAGGER_ERR_SCOPE_QUARANTINED;
    };
    return DAGGER_OK;
}

pub fn bootScope(
    allocator: std.mem.Allocator,
    opts: *const dagger_scope_options_t,
    lease_id: []const u8,
    scope_urn: []const u8,
    lock_sha: []const u8,
    policy_sha: []const u8,
) !*ScopeNode {
    const now_mono = nowMonotonicMs() orelse return error.ClockFailed;
    const shared = try SharedCtx.create(allocator);
    errdefer shared.release();

    const now_ms = nowUnixMs();
    const trace_seed = try std.fmt.allocPrint(allocator, "zig-cabi|{s}|{s}|{d}", .{ lease_id, scope_urn, now_ms });
    defer allocator.free(trace_seed);
    const trace_hex = root.sha384Hex(trace_seed);

    const node = try allocator.create(ScopeNode);
    errdefer allocator.destroy(node);

    const lid = try allocator.dupe(u8, lease_id);
    errdefer allocator.free(lid);
    const urn = try allocator.dupe(u8, scope_urn);
    errdefer allocator.free(urn);
    const lsha = try allocator.dupe(u8, lock_sha);
    errdefer allocator.free(lsha);
    const psha = try allocator.dupe(u8, policy_sha);
    errdefer allocator.free(psha);

    node.* = .{
        .allocator = allocator,
        .refs = std.atomic.Value(usize).init(1),
        .shared = shared,
        .lease_id = lid,
        .scope_urn = urn,
        .parent_urn = null,
        .lock_sha384 = lsha,
        .policy_sha384 = psha,
        .trace_id = trace_hex[0..32].*,
        .span_id = trace_hex[32..48].*,
        .phase = PHASE_SERVING,
        .first_cause = CAUSE_NONE,
        .effective_cause = CAUSE_NONE,
        .cancel_level = LEVEL_SOFT,
        .cancelled = false,
        .deadline_mono_ms = now_mono +| opts.deadline_ms,
        .evidence_deadline_ms = opts.evidence_deadline_ms,
        .heartbeat_interval_ms = if (opts.heartbeat_interval_ms == 0) 1000 else opts.heartbeat_interval_ms,
        .heartbeat_missed = 0,
        .budget_wall_ms = if (opts.budget_wall_ms == 0) opts.deadline_ms else opts.budget_wall_ms,
        .budget_output_bytes = if (opts.budget_output_bytes == 0) 16 * 1024 * 1024 else opts.budget_output_bytes,
        .budget_steps = if (opts.budget_steps == 0) 100 else opts.budget_steps,
        .budget_checkpoints = if (opts.budget_checkpoints == 0) 16 else opts.budget_checkpoints,
        .budget_branches = if (opts.budget_branches == 0) 8 else opts.budget_branches,
        .allowed_pool = opts.allowed_pool,
        .allow_network = opts.allow_network,
    };

    shared.emitEvent("execution", "I10", node.lease_id, node.scope_urn, PHASE_READY, "scope.boot.phase", true);
    shared.emitEvent("execution", "I10", node.lease_id, node.scope_urn, PHASE_SERVING, "scope.boot.phase", true);
    return node;
}

pub fn deriveScope(
    parent: *ScopeNode,
    opts: *const dagger_scope_derive_options_t,
    child_lease_id: []const u8,
    child_scope_urn: []const u8,
) union(enum) { ok: *ScopeNode, err: c_int } {
    if (parent.phase != PHASE_SERVING or parent.cancelled) {
        parent.shared.emitEvent("decision", "I4", parent.lease_id, parent.scope_urn, parent.phase, "scope.derive.denied", false);
        return .{ .err = DAGGER_ERR_SCOPE_DRAINING };
    }
    if (opts.allowed_pool > parent.allowed_pool or (opts.allow_network and !parent.allow_network)) {
        parent.shared.emitEvent("decision", "I1", parent.lease_id, parent.scope_urn, parent.phase, "scope.derive.denied", false);
        return .{ .err = DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION };
    }
    const parent_rem = parent.remainingMs();
    if (parent_rem == 0) {
        parent.shared.emitEvent("decision", "I2", parent.lease_id, parent.scope_urn, parent.phase, "scope.derive.denied", false);
        return .{ .err = DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION };
    }
    const child_dl_ms = if (opts.deadline_ms == 0) parent_rem else if (opts.deadline_ms > parent_rem) {
        parent.shared.emitEvent("decision", "I2", parent.lease_id, parent.scope_urn, parent.phase, "scope.derive.denied", false);
        return .{ .err = DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION };
    } else opts.deadline_ms;

    const child_ev_dl_ms = if (opts.evidence_deadline_ms == 0) parent.evidence_deadline_ms else if (opts.evidence_deadline_ms > parent.evidence_deadline_ms) {
        parent.shared.emitEvent("decision", "I2", parent.lease_id, parent.scope_urn, parent.phase, "scope.derive.denied", false);
        return .{ .err = DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION };
    } else opts.evidence_deadline_ms;

    if (opts.budget_steps > parent.budget_steps or
        opts.budget_wall_ms > parent.budget_wall_ms or
        opts.budget_checkpoints > parent.budget_checkpoints or
        opts.budget_branches > parent.budget_branches or
        opts.budget_output_bytes > parent.budget_output_bytes)
    {
        parent.shared.emitEvent("decision", "I3", parent.lease_id, parent.scope_urn, parent.phase, "scope.derive.denied", false);
        return .{ .err = DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED };
    }

    const now_mono = nowMonotonicMs() orelse return .{ .err = DAGGER_ERR_INTERNAL };
    const allocator = parent.allocator;
    const child = allocator.create(ScopeNode) catch return .{ .err = DAGGER_ERR_INTERNAL };
    const lid = allocator.dupe(u8, child_lease_id) catch {
        allocator.destroy(child);
        return .{ .err = DAGGER_ERR_INTERNAL };
    };
    const urn = allocator.dupe(u8, child_scope_urn) catch {
        allocator.free(lid);
        allocator.destroy(child);
        return .{ .err = DAGGER_ERR_INTERNAL };
    };
    const purn = allocator.dupe(u8, parent.scope_urn) catch {
        allocator.free(urn);
        allocator.free(lid);
        allocator.destroy(child);
        return .{ .err = DAGGER_ERR_INTERNAL };
    };
    const lsha = allocator.dupe(u8, parent.lock_sha384) catch {
        allocator.free(purn);
        allocator.free(urn);
        allocator.free(lid);
        allocator.destroy(child);
        return .{ .err = DAGGER_ERR_INTERNAL };
    };
    const psha = allocator.dupe(u8, parent.policy_sha384) catch {
        allocator.free(lsha);
        allocator.free(purn);
        allocator.free(urn);
        allocator.free(lid);
        allocator.destroy(child);
        return .{ .err = DAGGER_ERR_INTERNAL };
    };

    const span_seed = std.fmt.allocPrint(allocator, "{s}|{s}|{s}", .{ parent.trace_id, parent.span_id, child_lease_id }) catch {
        allocator.free(psha);
        allocator.free(lsha);
        allocator.free(purn);
        allocator.free(urn);
        allocator.free(lid);
        allocator.destroy(child);
        return .{ .err = DAGGER_ERR_INTERNAL };
    };
    defer allocator.free(span_seed);
    const span_hex = root.sha384Hex(span_seed);

    parent.shared.retain();
    child.* = .{
        .allocator = allocator,
        .refs = std.atomic.Value(usize).init(1),
        .shared = parent.shared,
        .lease_id = lid,
        .scope_urn = urn,
        .parent_urn = purn,
        .lock_sha384 = lsha,
        .policy_sha384 = psha,
        .trace_id = parent.trace_id,
        .span_id = span_hex[0..16].*,
        .phase = PHASE_SERVING,
        .first_cause = CAUSE_NONE,
        .effective_cause = CAUSE_NONE,
        .cancel_level = LEVEL_SOFT,
        .cancelled = false,
        .deadline_mono_ms = @min(parent.deadline_mono_ms, now_mono +| child_dl_ms),
        .evidence_deadline_ms = child_ev_dl_ms,
        .heartbeat_interval_ms = parent.heartbeat_interval_ms,
        .heartbeat_missed = 0,
        .budget_wall_ms = opts.budget_wall_ms,
        .budget_output_bytes = opts.budget_output_bytes,
        .budget_steps = opts.budget_steps,
        .budget_checkpoints = opts.budget_checkpoints,
        .budget_branches = opts.budget_branches,
        .allowed_pool = opts.allowed_pool,
        .allow_network = opts.allow_network,
    };

    child.retain();
    parent.children.append(allocator, child) catch {
        child.release();
        child.release();
        return .{ .err = DAGGER_ERR_INTERNAL };
    };

    // Atomic carve succeeds only after child allocation is registered.
    parent.budget_steps -= opts.budget_steps;
    parent.budget_wall_ms -= opts.budget_wall_ms;
    parent.budget_checkpoints -= opts.budget_checkpoints;
    parent.budget_branches -= opts.budget_branches;
    parent.budget_output_bytes -= opts.budget_output_bytes;

    parent.shared.emitEvent("decision", "I1-I3", child.lease_id, child.scope_urn, PHASE_SERVING, "scope.derive", true);
    return .{ .ok = child };
}

pub fn validateShutdownPlan(opts: *const dagger_scope_shutdown_options_t) bool {
    if (opts.finalize_ms == 0) return false;
    const sum1 = std.math.add(u64, opts.settle_ms, opts.cancel_ms) catch return false;
    const sum2 = std.math.add(u64, sum1, opts.abort_ms) catch return false;
    const sum3 = std.math.add(u64, sum2, opts.finalize_ms) catch return false;
    const sum4 = std.math.add(u64, sum3, opts.release_ms) catch return false;
    return sum4 <= opts.shutdown_deadline_ms;
}

pub fn emitFallbackInitFailedJson(
    allocator: std.mem.Allocator,
    lease_id: []const u8,
    scope_urn: []const u8,
    reason: []const u8,
) ![]u8 {
    var signer = try cnsa2.MlDsa87Signer.generate();
    defer signer.deinit();
    const ts_ms = nowUnixMs();
    const r_input = try std.fmt.allocPrint(
        allocator,
        "init_failed|scope={s}|lease={s}|reason={s}|ts={d}",
        .{ scope_urn, lease_id, reason, ts_ms },
    );
    defer allocator.free(r_input);
    const r_sha = root.sha384Hex(r_input);
    const msg = try std.fmt.allocPrint(allocator, "init_failed|{s}|{s}|{s}", .{ scope_urn, lease_id, r_sha });
    defer allocator.free(msg);
    const sig = try signer.signWithContext(allocator, msg, SCOPE_RECEIPT_CONTEXT);
    defer allocator.free(sig);
    const sig_hex = try allocator.alloc(u8, sig.len * 2);
    defer allocator.free(sig_hex);
    _ = std.fmt.bufPrint(sig_hex, "{x}", .{sig}) catch return error.OutOfMemory;
    const vk_hex = signer.verifyingKeyHex();
    const root_hex = root.sha384Hex(msg);
    const esc_urn = try jsonEscapeAlloc(allocator, scope_urn);
    defer allocator.free(esc_urn);
    const esc_lid = try jsonEscapeAlloc(allocator, lease_id);
    defer allocator.free(esc_lid);
    const esc_reason = try jsonEscapeAlloc(allocator, reason);
    defer allocator.free(esc_reason);
    return std.fmt.allocPrint(
        allocator,
        "{{\"receipt_kind\":\"init_failed\",\"scope_urn\":\"{s}\",\"lease_id\":\"{s}\",\"reason\":\"{s}\",\"receipt_sha384\":\"{s}\",\"merkle_leaf_index\":0,\"merkle_root_sha384\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ esc_urn, esc_lid, esc_reason, r_sha, root_hex, vk_hex, sig_hex },
    );
}

test "verifyResetEvidenceJson rejects duplicate keys, malformed JSON, and non-integer ts" {
    const dup_json =
        "{\"algorithm\":\"ML-DSA-87\",\"algorithm\":\"ML-DSA-87\",\"scope_urn\":\"urn:ckx:s\",\"quarantined_receipt_sha384\":\"a\",\"approved_by_actor\":\"human:op\",\"reason\":\"ok\",\"issued_at_unix_ms\":1,\"reset_sha384\":\"b\",\"verifying_key_hex\":\"c\",\"signature_hex\":\"d\"}";
    try std.testing.expectEqual(
        DAGGER_ERR_SCOPE_QUARANTINED,
        verifyResetEvidenceJson(std.testing.allocator, dup_json, "urn:ckx:s", null),
    );
    try std.testing.expectEqual(
        DAGGER_ERR_SCOPE_QUARANTINED,
        verifyResetEvidenceJson(std.testing.allocator, "{\"algorithm\":\"ML-DSA-87\",", "urn:ckx:s", null),
    );
    const bad_ts =
        "{\"algorithm\":\"ML-DSA-87\",\"scope_urn\":\"urn:ckx:s\",\"quarantined_receipt_sha384\":\"a\",\"approved_by_actor\":\"human:op\",\"reason\":\"ok\",\"issued_at_unix_ms\":\"1\",\"reset_sha384\":\"b\",\"verifying_key_hex\":\"c\",\"signature_hex\":\"d\"}";
    try std.testing.expectEqual(
        DAGGER_ERR_SCOPE_QUARANTINED,
        verifyResetEvidenceJson(std.testing.allocator, bad_ts, "urn:ckx:s", null),
    );
    const zero_ts =
        "{\"algorithm\":\"ML-DSA-87\",\"scope_urn\":\"urn:ckx:s\",\"quarantined_receipt_sha384\":\"a\",\"approved_by_actor\":\"human:op\",\"reason\":\"ok\",\"issued_at_unix_ms\":0,\"reset_sha384\":\"b\",\"verifying_key_hex\":\"c\",\"signature_hex\":\"d\"}";
    try std.testing.expectEqual(
        DAGGER_ERR_SCOPE_QUARANTINED,
        verifyResetEvidenceJson(std.testing.allocator, zero_ts, "urn:ckx:s", null),
    );
    const missing_ts =
        "{\"algorithm\":\"ML-DSA-87\",\"scope_urn\":\"urn:ckx:s\",\"quarantined_receipt_sha384\":\"a\",\"approved_by_actor\":\"human:op\",\"reason\":\"ok\",\"reset_sha384\":\"b\",\"verifying_key_hex\":\"c\",\"signature_hex\":\"d\"}";
    try std.testing.expectEqual(
        DAGGER_ERR_SCOPE_QUARANTINED,
        verifyResetEvidenceJson(std.testing.allocator, missing_ts, "urn:ckx:s", null),
    );
    try std.testing.expect(isHumanOrSecops("human:alice"));
    try std.testing.expect(isHumanOrSecops("secops/oncall"));
    try std.testing.expect(!isHumanOrSecops("agent/human:alice"));
    try std.testing.expect(!isHumanOrSecops("bot/secops"));
}

test "deriveScope enforces monotonic deadlines, evidence deadline, and double-shutdown guard" {
    const sopts: dagger_scope_options_t = .{
        .struct_size = @sizeOf(dagger_scope_options_t),
        .flags = 0,
        .lease_id = "ls-root",
        .scope_urn = "urn:ckx:scope:ls-root",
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
        .allowed_pool = POOL_PROTECTED_RW,
        .last_shutdown_cause = CAUSE_NONE,
        .allow_network = false,
    };
    const node = try bootScope(std.testing.allocator, &sopts, "ls-root", "urn:ckx:scope:ls-root", "l", "p");
    defer node.release();

    const wider_ev: dagger_scope_derive_options_t = .{
        .struct_size = @sizeOf(dagger_scope_derive_options_t),
        .flags = 0,
        .child_lease_id = "ls-child",
        .child_scope_urn = "urn:ckx:scope:ls-child",
        .deadline_ms = 1000,
        .evidence_deadline_ms = 501,
        .budget_wall_ms = 1000,
        .budget_output_bytes = 1024,
        .budget_steps = 2,
        .budget_checkpoints = 1,
        .budget_branches = 1,
        .allowed_pool = POOL_ISOLATED_PR_RO,
        .allow_network = false,
    };
    switch (deriveScope(node, &wider_ev, "ls-child", "urn:ckx:scope:ls-child")) {
        .ok => |ch| {
            ch.release();
            return error.ExpectedEvidenceDeadlineRejection;
        },
        .err => |rc| try std.testing.expectEqual(DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION, rc),
    }

    node.deadline_mono_ms = nowMonotonicMs() orelse return error.ClockFailed;
    const zero_dl: dagger_scope_derive_options_t = .{
        .struct_size = @sizeOf(dagger_scope_derive_options_t),
        .flags = 0,
        .child_lease_id = "ls-child-exp",
        .child_scope_urn = "urn:ckx:scope:ls-child-exp",
        .deadline_ms = 0,
        .evidence_deadline_ms = 200,
        .budget_wall_ms = 1000,
        .budget_output_bytes = 1024,
        .budget_steps = 2,
        .budget_checkpoints = 1,
        .budget_branches = 1,
        .allowed_pool = POOL_ISOLATED_PR_RO,
        .allow_network = false,
    };
    switch (deriveScope(node, &zero_dl, "ls-child-exp", "urn:ckx:scope:ls-child-exp")) {
        .ok => |ch| {
            ch.release();
            return error.ExpectedExpiredParentRejection;
        },
        .err => |rc| try std.testing.expectEqual(DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION, rc),
    }

    const r1 = try node.shutdown(std.testing.allocator);
    std.testing.allocator.free(r1);
    try std.testing.expectError(error.AlreadyClosed, node.shutdown(std.testing.allocator));
}

test "exportObservabilityJson and emitFallbackInitFailedJson escape special JSON characters" {
    const sopts: dagger_scope_options_t = .{
        .struct_size = @sizeOf(dagger_scope_options_t),
        .flags = 0,
        .lease_id = "lease\"\\1\n",
        .scope_urn = "urn:ckx:scope:\"esc\"",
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
        .last_shutdown_cause = CAUSE_NONE,
        .allow_network = false,
    };
    const node = try bootScope(std.testing.allocator, &sopts, "lease\"\\1\n", "urn:ckx:scope:\"esc\"", "l", "p");
    defer node.release();

    const obs_json = try node.exportObservabilityJson(std.testing.allocator);
    defer std.testing.allocator.free(obs_json);
    const parsed_obs = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, obs_json, .{ .duplicate_field_behavior = .@"error" });
    defer parsed_obs.deinit();
    try std.testing.expectEqualStrings("lease\"\\1\n", parsed_obs.value.object.get("lease_id").?.string);

    const fb_json = try emitFallbackInitFailedJson(std.testing.allocator, "lid\"1", "urn\\2", "bad\n\"reason\"");
    defer std.testing.allocator.free(fb_json);
    const parsed_fb = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, fb_json, .{ .duplicate_field_behavior = .@"error" });
    defer parsed_fb.deinit();
    try std.testing.expectEqualStrings("bad\n\"reason\"", parsed_fb.value.object.get("reason").?.string);
}

test "emitCancelledActionReceiptJson binds operation_digest_sha384 and cancel_cause" {
    const sopts: dagger_scope_options_t = .{
        .struct_size = @sizeOf(dagger_scope_options_t),
        .flags = 0,
        .lease_id = "ls-cancel-bind",
        .scope_urn = "urn:ckx:scope:ls-cancel-bind",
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
        .last_shutdown_cause = CAUSE_NONE,
        .allow_network = false,
    };
    const node = try bootScope(std.testing.allocator, &sopts, "ls-cancel-bind", "urn:ckx:scope:ls-cancel-bind", "l", "p");
    defer node.release();

    node.cancel(CAUSE_REVOKED, LEVEL_HARD);
    const op_digest = root.sha384Hex("{ version }");
    const r_json = try node.emitCancelledActionReceiptJson(std.testing.allocator, &op_digest);
    defer std.testing.allocator.free(r_json);

    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, r_json, .{ .duplicate_field_behavior = .@"error" });
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("cancelled_action", obj.get("receipt_kind").?.string);
    try std.testing.expectEqualStrings("revoked", obj.get("cancel_cause").?.string);
    try std.testing.expectEqualStrings(&op_digest, obj.get("operation_digest_sha384").?.string);
    try std.testing.expectEqualStrings("ML-DSA-87", obj.get("algorithm").?.string);
    try std.testing.expectEqual(@as(i64, 0), obj.get("merkle_leaf_index").?.integer);

    const other_digest = root.sha384Hex("{ ping }");
    const r_json2 = try node.emitCancelledActionReceiptJson(std.testing.allocator, &other_digest);
    defer std.testing.allocator.free(r_json2);
    const parsed2 = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, r_json2, .{ .duplicate_field_behavior = .@"error" });
    defer parsed2.deinit();
    try std.testing.expectEqual(@as(i64, 1), parsed2.value.object.get("merkle_leaf_index").?.integer);
    try std.testing.expect(!std.mem.eql(u8, obj.get("receipt_sha384").?.string, parsed2.value.object.get("receipt_sha384").?.string));
}
