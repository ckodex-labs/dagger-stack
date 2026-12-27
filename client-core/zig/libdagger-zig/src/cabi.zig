const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const root = @import("root.zig");
const ls = @import("leased_scope.zig");
const c = std.c;

const alloc = std.heap.c_allocator;

pub const DAGGER_ABI_MAJOR: u32 = 1;
pub const DAGGER_ABI_MINOR: u32 = 1;
pub const DAGGER_ABI_PATCH: u32 = 0;

pub const DAGGER_OK: c_int = 0;
pub const DAGGER_ERR_INVALID_ARG: c_int = 1;
pub const DAGGER_ERR_STRUCT_SIZE: c_int = 2;
pub const DAGGER_ERR_UNKNOWN_FLAGS: c_int = 3;
pub const DAGGER_ERR_FIPS_POST_FAILED: c_int = 4;
pub const DAGGER_ERR_CRYPTO_POLICY_VIOLATION: c_int = 5;
pub const DAGGER_ERR_SECRET_TOO_LARGE: c_int = 6;
extern "c" fn ferror(stream: *c.FILE) c_int;

pub const DAGGER_ERR_SECRET_URI_INVALID: c_int = 7;
pub const DAGGER_ERR_OIDC_FORBIDDEN: c_int = 9;
pub const DAGGER_ERR_SLSA_UNVERIFIED: c_int = 10;
pub const DAGGER_ERR_CANCELLED: c_int = 11;
pub const DAGGER_ERR_IO: c_int = 12;
pub const DAGGER_ERR_INTERNAL: c_int = 13;
pub const DAGGER_ERR_SCOPE_DRAINING: c_int = 14;
pub const DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED: c_int = 15;
pub const DAGGER_ERR_SCOPE_QUARANTINED: c_int = 16;
pub const DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION: c_int = 17;

pub const CRYPTO_CNSA2_STRICT: c_int = 1;
pub const CRYPTO_CNSA2_TRANSITIONAL_X509: c_int = 2;

const module_name_fips_cstr: [*:0]const u8 = "OpenSSL/AWS-LC FIPS";
const module_name_debug_cstr: [*:0]const u8 = "OpenSSL/AWS-LC (non-FIPS debug build)";
const empty_cstr: [*:0]const u8 = "";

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

pub const dagger_error_t = struct {
    msg: [:0]u8,
};

pub const dagger_handle_t = struct {
    id: u64,
};

pub const dagger_cancel_token_t = struct {
    cancelled: std.atomic.Value(bool),
};

const ArgPair = struct {
    key: []u8,
    val: []u8,
};

const QueryNode = struct {
    field: []u8,
    args: std.ArrayListUnmanaged(ArgPair) = .empty,
};

pub const dagger_query_builder_t = struct {
    nodes: std.ArrayListUnmanaged(QueryNode) = .empty,
};

const PendingEvent = struct {
    request_id: u64,
    status: c_int,
    payload: []u8,
};

pub const dagger_client_t = struct {
    engine_uri: []u8,
    ca_pem_path: ?[]u8,
    pipe_read_fd: c_int,
    pipe_write_fd: c_int,
    next_request_id: u64,
    pending_mu: RuntimeLock = .{},
    pending_events: std.ArrayListUnmanaged(PendingEvent) = .empty,
};

pub const dagger_eval_complete_cb = ?*const fn (
    userdata: ?*anyopaque,
    status: c_int,
    result: dagger_bytes_t,
    err: ?*dagger_error_t,
) callconv(.c) void;

pub const dagger_log_cb = ?*const fn (
    userdata: ?*anyopaque,
    line: ?[*]const u8,
    line_len: usize,
) callconv(.c) void;

const RuntimeLock = struct {
    mu: if (builtin.os.tag == .windows) std.atomic.Value(bool) else c.pthread_mutex_t =
        if (builtin.os.tag == .windows) .init(false) else c.PTHREAD_MUTEX_INITIALIZER,

    fn lock(self: *RuntimeLock) void {
        if (builtin.os.tag == .windows) {
            while (self.mu.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
                std.atomic.spinLoopHint();
            }
        } else {
            _ = c.pthread_mutex_lock(&self.mu);
        }
    }

    fn unlock(self: *RuntimeLock) void {
        if (builtin.os.tag == .windows) {
            self.mu.store(false, .release);
        } else {
            _ = c.pthread_mutex_unlock(&self.mu);
        }
    }
};
var g_runtime_mu: RuntimeLock = .{};
var g_scope_mu: RuntimeLock = .{};
var g_initialized: bool = false;
var g_fips_version: u32 = 0;
var g_post_verified: bool = false;
var g_live_fips_enforced: bool = false;
var g_active_profile: c_int = CRYPTO_CNSA2_STRICT;
var g_trusted_root_json: ?[]u8 = null;

fn clearErr(err_out: ?*?*dagger_error_t) void {
    if (err_out) |out| {
        out.* = null;
    }
}

fn setErr(err_out: ?*?*dagger_error_t, msg: []const u8) void {
    const out = err_out orelse return;
    const err_obj = alloc.create(dagger_error_t) catch {
        out.* = null;
        return;
    };
    const buf = alloc.allocSentinel(u8, msg.len, 0) catch {
        alloc.destroy(err_obj);
        out.* = null;
        return;
    };
    @memcpy(buf, msg);
    err_obj.* = .{ .msg = buf };
    out.* = err_obj;
}

fn dupeZ(slice: []const u8) ![:0]u8 {
    const buf = try alloc.allocSentinel(u8, slice.len, 0);
    @memcpy(buf, slice);
    return buf;
}

fn allocBytes(slice: []const u8) !dagger_bytes_t {
    const buf = try dupeZ(slice);
    return .{ .data = buf.ptr, .len = slice.len };
}

fn appendJsonEscaped(buf: *std.ArrayListUnmanaged(u8), s: []const u8) !void {
    const hex_digits = "0123456789abcdef";
    try buf.append(alloc, '"');
    for (s) |ch| {
        switch (ch) {
            '\\' => try buf.appendSlice(alloc, "\\\\"),
            '"' => try buf.appendSlice(alloc, "\\\""),
            0x08 => try buf.appendSlice(alloc, "\\b"),
            0x0c => try buf.appendSlice(alloc, "\\f"),
            '\n' => try buf.appendSlice(alloc, "\\n"),
            '\r' => try buf.appendSlice(alloc, "\\r"),
            '\t' => try buf.appendSlice(alloc, "\\t"),
            0x00...0x07, 0x0b, 0x0e...0x1f => {
                const esc = [_]u8{ '\\', 'u', '0', '0', hex_digits[ch >> 4], hex_digits[ch & 0x0f] };
                try buf.appendSlice(alloc, &esc);
            },
            else => try buf.append(alloc, ch),
        }
    }
    try buf.append(alloc, '"');
}

const MAX_CONFIG_FILE_BYTES: usize = 16 * 1024 * 1024;

fn readFileIfExists(path_z: [*:0]const u8) !?[]u8 {
    const f = c.fopen(path_z, "rb") orelse return null;
    defer _ = c.fclose(f);
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(alloc);
    var chunk: [4096]u8 = undefined;
    while (true) {
        const n = c.fread(&chunk, 1, chunk.len, f);
        if (n > 0) {
            if (buf.items.len > MAX_CONFIG_FILE_BYTES or n > MAX_CONFIG_FILE_BYTES - buf.items.len) {
                return error.FileTooLarge;
            }
            try buf.appendSlice(alloc, chunk[0..n]);
        }
        if (n < chunk.len) {
            if (ferror(f) != 0) return error.IoFailed;
            break;
        }
    }
    return try buf.toOwnedSlice(alloc);
}

fn isSuccessHttpStatus(head: []const u8) bool {
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..line_end];
    const prefix = if (std.mem.startsWith(u8, status_line, "HTTP/1.1 "))
        "HTTP/1.1 "
    else if (std.mem.startsWith(u8, status_line, "HTTP/1.0 "))
        "HTTP/1.0 "
    else
        return false;
    if (status_line.len < prefix.len + 3) return false;
    const code_slice = status_line[prefix.len .. prefix.len + 3];
    for (code_slice) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    const code = std.fmt.parseInt(u16, code_slice, 10) catch return false;
    if (code < 200 or code > 299) return false;
    if (status_line.len > prefix.len + 3 and status_line[prefix.len + 3] != ' ') {
        return false;
    }
    return true;
}

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

fn hasCrLfOrNul(s: []const u8) bool {
    return std.mem.indexOfAny(u8, s, "\r\n\x00") != null;
}

fn isDigitsOnly(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    return true;
}

const ResponseFraming = struct {
    is_chunked: bool,
    content_length: ?usize,
};

fn parseHttpResponseFraming(head: []const u8) !ResponseFraming {
    for (head, 0..) |ch, idx| {
        if (ch == '\r') {
            if (idx + 1 >= head.len or head[idx + 1] != '\n') return error.MalformedHttp;
        } else if (ch == '\n') {
            if (idx == 0 or head[idx - 1] != '\r') return error.MalformedHttp;
        }
    }
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next(); // status line
    var is_chunked = false;
    var content_length: ?usize = null;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.MalformedHttp;
        const name = line[0..colon];
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            var toks = std.mem.splitScalar(u8, val, ',');
            while (toks.next()) |raw_tok| {
                const tok = std.mem.trim(u8, raw_tok, " \t");
                if (tok.len == 0) return error.MalformedHttp;
                if (std.ascii.eqlIgnoreCase(tok, "chunked")) {
                    if (is_chunked) return error.MalformedHttp;
                    is_chunked = true;
                } else {
                    return error.UnsupportedTransferEncoding;
                }
            }
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (!isDigitsOnly(val)) return error.MalformedHttp;
            const cl_val = std.fmt.parseInt(usize, val, 10) catch return error.MalformedHttp;
            if (cl_val > ClientWire.MAX_HTTP_RESPONSE_BYTES) return error.ResponseTooLarge;
            if (content_length != null) return error.MalformedHttp;
            content_length = cl_val;
        }
    }
    if (is_chunked and content_length != null) return error.MalformedHttp;
    return .{
        .is_chunked = is_chunked,
        .content_length = content_length,
    };
}

fn hasChunkedTransferEncoding(head: []const u8) !bool {
    return (try parseHttpResponseFraming(head)).is_chunked;
}

fn setPipeNonBlocking(fd: c.fd_t) bool {
    const o_nonblock_flag: c_int = @intCast(@as(u32, @bitCast(c.O{ .NONBLOCK = true })));
    const flags = c.fcntl(fd, c.F.GETFL, @as(c_int, 0));
    if (flags < 0) return false;
    return c.fcntl(fd, c.F.SETFL, flags | o_nonblock_flag) == 0;
}

fn isValidGraphqlIdent(s: []const u8) bool {
    if (s.len == 0) return false;
    const first = s[0];
    if (!((first >= 'A' and first <= 'Z') or (first >= 'a' and first <= 'z') or first == '_')) {
        return false;
    }
    for (s[1..]) |ch| {
        const ok = (ch >= 'A' and ch <= 'Z') or
            (ch >= 'a' and ch <= 'z') or
            (ch >= '0' and ch <= '9') or
            ch == '_';
        if (!ok) return false;
    }
    return true;
}

pub fn decodeChunkedBody(raw: []const u8) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(alloc);
    var pos: usize = 0;
    const max_chunked_bytes: usize = 64 * 1024 * 1024;
    while (true) {
        const rel = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse return error.MalformedChunk;
        const size_line = raw[pos..rel];
        const semi = std.mem.indexOfScalar(u8, size_line, ';') orelse size_line.len;
        const trimmed = std.mem.trim(u8, size_line[0..semi], " \t");
        if (trimmed.len == 0) return error.MalformedChunk;
        for (trimmed) |ch| {
            if (!std.ascii.isHex(ch)) return error.MalformedChunk;
        }
        const chunk_len = std.fmt.parseInt(usize, trimmed, 16) catch return error.ChunkTooLarge;
        pos = rel + 2;
        if (chunk_len == 0) {
            if (raw.len - pos < 2) return error.MalformedChunk;
            if (raw[pos] == '\r' and raw[pos + 1] == '\n') {
                if (pos + 2 != raw.len) return error.MalformedChunk;
                return try out.toOwnedSlice(alloc);
            }
            while (true) {
                const tr_end = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse return error.MalformedChunk;
                if (tr_end == pos) {
                    if (tr_end + 2 != raw.len) return error.MalformedChunk;
                    return try out.toOwnedSlice(alloc);
                }
                pos = tr_end + 2;
            }
        }
        if (chunk_len > max_chunked_bytes or out.items.len > max_chunked_bytes - chunk_len) {
            return error.ChunkTooLarge;
        }
        if (raw.len - pos < 2 or chunk_len > raw.len - pos - 2) return error.TruncatedChunk;
        try out.appendSlice(alloc, raw[pos .. pos + chunk_len]);
        pos += chunk_len;
        if (raw[pos] != '\r' or raw[pos + 1] != '\n') return error.MalformedChunk;
        pos += 2;
    }
}

fn sendNoSigpipe(fd: c.fd_t, data: []const u8) isize {
    const flags: u32 = if (builtin.os.tag == .linux) c.MSG.NOSIGNAL else 0;
    return c.send(fd, data.ptr, data.len, flags);
}

const ClientWire = union(enum) {
    raw: c.fd_t,
    tls: *root.cnsa2_crypto.Cnsa2TlsStream,

    const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

    fn sendAll(self: ClientWire, data: []const u8) !void {
        switch (self) {
            .raw => |fd| {
                var sent: usize = 0;
                while (sent < data.len) {
                    const n = sendNoSigpipe(fd, data[sent..]);
                    if (n <= 0) return error.WriteFailed;
                    sent += @intCast(n);
                }
            },
            .tls => |s| try s.writeAll(data),
        }
    }

    fn recvSome(self: ClientWire, buf: []u8) !usize {
        return switch (self) {
            .raw => |fd| {
                const n = c.recv(fd, buf.ptr, buf.len, 0);
                if (n < 0) return error.ReadFailed;
                return @intCast(n);
            },
            .tls => |s| s.read(buf) catch return error.ReadFailed,
        };
    }
};

fn buildGraphqlHttpRequest(
    host_header: []const u8,
    path: []const u8,
    query: []const u8,
    scope_headers: ?*const ls.WireScopeHeaders,
    require_token: bool,
) ![]u8 {
    if (hasCrLfOrNul(host_header) or hasCrLfOrNul(path)) {
        return error.InvalidHeaderValue;
    }

    var body_buf: std.ArrayListUnmanaged(u8) = .empty;
    defer body_buf.deinit(alloc);
    try body_buf.appendSlice(alloc, "{\"query\":");
    try appendJsonEscaped(&body_buf, query);
    try body_buf.append(alloc, '}');

    const token_c = c.getenv("DAGGER_SESSION_TOKEN");
    const token_slice: []const u8 = if (token_c) |tp| std.mem.trim(u8, std.mem.span(tp), " \t\r\n") else "";
    if (require_token and token_slice.len == 0) {
        return error.MissingSessionToken;
    }
    var auth_hdr: []u8 = try alloc.dupe(u8, "");
    defer alloc.free(auth_hdr);
    if (token_slice.len > 0) {
        const auth_plain = try std.fmt.allocPrint(alloc, "{s}:", .{token_slice});
        defer alloc.free(auth_plain);
        const enc_len = std.base64.standard.Encoder.calcSize(auth_plain.len);
        const auth_b64 = try alloc.alloc(u8, enc_len);
        defer alloc.free(auth_b64);
        _ = std.base64.standard.Encoder.encode(auth_b64, auth_plain);
        alloc.free(auth_hdr);
        auth_hdr = try std.fmt.allocPrint(alloc, "Authorization: Basic {s}\r\n", .{auth_b64});
    }

    var extra_hdr: []u8 = try alloc.dupe(u8, "");
    defer alloc.free(extra_hdr);
    if (scope_headers) |wh| {
        if (hasCrLfOrNul(wh.lease_id) or hasCrLfOrNul(wh.traceparent) or hasCrLfOrNul(wh.lease_token_b64)) {
            return error.InvalidHeaderValue;
        }
        alloc.free(extra_hdr);
        extra_hdr = try std.fmt.allocPrint(
            alloc,
            "traceparent: {s}\r\nx-ckx-lease-id: {s}\r\nx-ckx-lease-deadline-ms: {d}\r\nx-ckx-lease-token: {s}\r\n",
            .{ wh.traceparent, wh.lease_id, wh.deadline_remaining_ms, wh.lease_token_b64 },
        );
    } else if (c.getenv("TRACEPARENT")) |ptr| {
        const tp = std.mem.trim(u8, std.mem.span(ptr), " \t\r\n");
        if (tp.len > 0 and !hasCrLfOrNul(tp)) {
            alloc.free(extra_hdr);
            extra_hdr = try std.fmt.allocPrint(alloc, "traceparent: {s}\r\n", .{tp});
        }
    }

    return try std.fmt.allocPrint(
        alloc,
        "POST {s} HTTP/1.1\r\nHost: {s}\r\n{s}{s}Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ path, host_header, auth_hdr, extra_hdr, body_buf.items.len, body_buf.items },
    );
}

fn executeHttp1OnWire(
    wire: ClientWire,
    host_header: []const u8,
    path: []const u8,
    query: []const u8,
    scope_headers: ?*const ls.WireScopeHeaders,
    require_token: bool,
) ![]u8 {
    const req = try buildGraphqlHttpRequest(host_header, path, query, scope_headers, require_token);
    defer alloc.free(req);
    try wire.sendAll(req);

    var raw_resp: std.ArrayListUnmanaged(u8) = .empty;
    defer raw_resp.deinit(alloc);
    var header_end: ?usize = null;
    var chunk: [4096]u8 = undefined;
    while (true) {
        const n = try wire.recvSome(&chunk);
        if (n == 0) break;
        if (raw_resp.items.len > ClientWire.MAX_HTTP_RESPONSE_BYTES or
            n > ClientWire.MAX_HTTP_RESPONSE_BYTES - raw_resp.items.len)
        {
            return error.ResponseTooLarge;
        }
        try raw_resp.appendSlice(alloc, chunk[0..n]);
        if (header_end == null) {
            if (std.mem.indexOf(u8, raw_resp.items, "\r\n\r\n")) |pos| {
                if (pos > MAX_HTTP_HEADER_BYTES) return error.HeadersTooLarge;
                header_end = pos;
            } else if (raw_resp.items.len > MAX_HTTP_HEADER_BYTES) {
                return error.HeadersTooLarge;
            }
        }
    }

    const sep = header_end orelse return error.MalformedHttp;
    const head = raw_resp.items[0..sep];
    const resp_body = raw_resp.items[sep + 4 ..];
    if (!isSuccessHttpStatus(head)) {
        return error.HttpErrorStatus;
    }

    const framing = try parseHttpResponseFraming(head);
    if (framing.is_chunked) {
        return try decodeChunkedBody(resp_body);
    }
    if (framing.content_length) |cl| {
        if (resp_body.len != cl) return error.MalformedHttp;
    }
    const out = try alloc.alloc(u8, resp_body.len);
    @memcpy(out, resp_body);
    return out;
}

fn executeHttp1OnFd(
    fd: c.fd_t,
    host_header: []const u8,
    path: []const u8,
    query: []const u8,
    scope_headers: ?*const ls.WireScopeHeaders,
    require_token: bool,
) ![]u8 {
    return executeHttp1OnWire(.{ .raw = fd }, host_header, path, query, scope_headers, require_token);
}

fn drainOneWakeByteNonBlocking(fd: c.fd_t) void {
    if (fd < 0) return;
    var pfd = [_]c.pollfd{.{
        .fd = fd,
        .events = c.POLL.IN,
        .revents = 0,
    }};
    while (true) {
        const rc = c.poll(&pfd, 1, 0);
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        if (rc > 0 and (pfd[0].revents & c.POLL.IN) != 0) {
            var byte: [1]u8 = .{0};
            while (true) {
                const n = c.read(fd, &byte, 1);
                if (n < 0 and std.posix.errno(n) == .INTR) continue;
                break;
            }
        }
        break;
    }
}

const MAX_PENDING_EVENTS: usize = 4096;
const DEFAULT_SESSION_TIMEOUT_SECS: i64 = 3600;

fn resolveSessionTimeoutSecs() i64 {
    const raw_opt = c.getenv("DAGGER_SESSION_TIMEOUT_SECS") orelse return DEFAULT_SESSION_TIMEOUT_SECS;
    const raw = std.mem.trim(u8, std.mem.span(raw_opt), " \t\r\n");
    const parsed = std.fmt.parseInt(i64, raw, 10) catch return DEFAULT_SESSION_TIMEOUT_SECS;
    return @min(@max(parsed, 1), 86_400);
}

fn setClientSocketTimeouts(fd: c.fd_t, secs: i64) void {
    const tv: c.timeval = .{ .sec = secs, .usec = 0 };
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.RCVTIMEO, &tv, @sizeOf(c.timeval));
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.SNDTIMEO, &tv, @sizeOf(c.timeval));
    if (builtin.os.tag == .macos) {
        const one: c_int = 1;
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
}

fn executeLoopbackHttp(engine_uri: []const u8, query: []const u8, scope_headers: ?*const ls.WireScopeHeaders) ![]u8 {
    const rest = if (std.mem.startsWith(u8, engine_uri, "http://"))
        engine_uri["http://".len..]
    else
        return error.InvalidUri;

    const slash_idx = std.mem.indexOfScalar(u8, rest, '/');
    const host_port = if (slash_idx) |idx| rest[0..idx] else rest;
    const path = if (slash_idx) |idx| rest[idx..] else "/query";

    const colon_idx = std.mem.lastIndexOfScalar(u8, host_port, ':') orelse return error.InvalidUri;
    const host = host_port[0..colon_idx];
    const port_str = host_port[colon_idx + 1 ..];
    if (!std.mem.eql(u8, host, "127.0.0.1") and !std.mem.eql(u8, host, "localhost")) {
        return error.NonLoopbackHttpForbidden;
    }
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidUri;

    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    defer _ = c.close(fd);

    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) {
        return error.ConnectFailed;
    }
    setClientSocketTimeouts(fd, resolveSessionTimeoutSecs());

    return try executeHttp1OnFd(fd, host_port, path, query, scope_headers, true);
}

fn executeUnixSocket(engine_uri: []const u8, query: []const u8, scope_headers: ?*const ls.WireScopeHeaders) ![]u8 {
    const rest = if (std.mem.startsWith(u8, engine_uri, "unix://"))
        engine_uri["unix://".len..]
    else
        return error.InvalidUri;
    const q_idx = std.mem.indexOfScalar(u8, rest, '?') orelse rest.len;
    const sock_path = rest[0..q_idx];
    if (sock_path.len == 0 or sock_path[0] != '/') return error.InvalidUri;

    var un: c.sockaddr.un = .{
        .family = c.AF.UNIX,
        .path = std.mem.zeroes([@typeInfo(@TypeOf(@as(c.sockaddr.un, undefined).path)).array.len]u8),
    };
    if (sock_path.len >= un.path.len) return error.InvalidUri;
    @memcpy(un.path[0..sock_path.len], sock_path);

    const fd = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    defer _ = c.close(fd);

    if (c.connect(fd, @ptrCast(&un), @sizeOf(c.sockaddr.un)) != 0) {
        return error.ConnectFailed;
    }
    setClientSocketTimeouts(fd, resolveSessionTimeoutSecs());
    return try executeHttp1OnFd(fd, "dagger.local", "/query", query, scope_headers, false);
}

fn parseQueryParam(query_str: []const u8, target: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query_str, '&');
    while (it.next()) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
        if (std.mem.eql(u8, kv[0..eq], target)) {
            return kv[eq + 1 ..];
        }
    }
    return null;
}

fn fileExistsZ(path_z: [:0]const u8) bool {
    const f = c.fopen(path_z.ptr, "rb") orelse return false;
    _ = c.fclose(f);
    return true;
}

fn parseIpv4Be(host: []const u8) ?u32 {
    if (std.mem.eql(u8, host, "localhost")) return std.mem.nativeToBig(u32, 0x7f000001);
    var parts: [4]u8 = undefined;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        if (idx >= 4) return null;
        parts[idx] = std.fmt.parseInt(u8, seg, 10) catch return null;
        idx += 1;
    }
    if (idx != 4) return null;
    const val: u32 = (@as(u32, parts[0]) << 24) |
        (@as(u32, parts[1]) << 16) |
        (@as(u32, parts[2]) << 8) |
        @as(u32, parts[3]);
    return std.mem.nativeToBig(u32, val);
}

fn executeTlsGraphql(client: *dagger_client_t, query: []const u8, scope_headers: ?*const ls.WireScopeHeaders) ![]u8 {
    const uri = client.engine_uri;
    const rest = if (std.mem.startsWith(u8, uri, "tls://"))
        uri["tls://".len..]
    else if (std.mem.startsWith(u8, uri, "https://"))
        uri["https://".len..]
    else
        return error.InvalidUri;

    const q_idx = std.mem.indexOfScalar(u8, rest, '?');
    const base_part = if (q_idx) |qi| rest[0..qi] else rest;
    const q_part = if (q_idx) |qi| rest[qi + 1 ..] else "";

    const slash_idx = std.mem.indexOfScalar(u8, base_part, '/');
    const host_port = if (slash_idx) |si| base_part[0..si] else base_part;
    const path = if (slash_idx) |si| base_part[si..] else "/query";

    const colon_idx = std.mem.lastIndexOfScalar(u8, host_port, ':');
    const host = if (colon_idx) |ci| host_port[0..ci] else host_port;
    const port: u16 = if (colon_idx) |ci|
        std.fmt.parseInt(u16, host_port[ci + 1 ..], 10) catch return error.InvalidUri
    else
        443;

    const ca_opt = parseQueryParam(q_part, "ca_path") orelse client.ca_pem_path;
    const ca_slice = ca_opt orelse return error.CryptoPolicyViolation;
    const ca_z = try dupeZ(ca_slice);
    defer alloc.free(ca_z);

    if (!fileExistsZ(ca_z)) {
        return error.IoFailed;
    }

    const cert_z: ?[:0]u8 = if (parseQueryParam(q_part, "cert_path")) |cp|
        if (cp.len > 0) try dupeZ(cp) else null
    else
        null;
    defer if (cert_z) |cz| alloc.free(cz);

    const key_z: ?[:0]u8 = if (parseQueryParam(q_part, "key_path")) |kp|
        if (kp.len > 0) try dupeZ(kp) else null
    else
        null;
    defer if (key_z) |kz| alloc.free(kz);

    g_runtime_mu.lock();
    const active_prof = g_active_profile;
    g_runtime_mu.unlock();
    const profile: root.cnsa2_crypto.Cnsa2Profile = if (active_prof == CRYPTO_CNSA2_TRANSITIONAL_X509)
        .transitional
    else
        .strict;

    var cli_ctx = try root.cnsa2_crypto.Cnsa2TlsClientCtx.initFromFiles(
        alloc,
        ca_z,
        if (cert_z) |cz| cz else null,
        if (key_z) |kz| kz else null,
        profile,
    );
    defer cli_ctx.deinit();

    const ip_be = if (std.mem.eql(u8, host, "localhost"))
        std.mem.nativeToBig(u32, 0x7f000001)
    else
        parseIpv4Be(host) orelse return error.InvalidUri;
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = ip_be,
    };
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) {
        _ = c.close(fd);
        return error.ConnectFailed;
    }
    const session_timeout = resolveSessionTimeoutSecs();
    setClientSocketTimeouts(fd, @min(session_timeout, 15));

    const host_z = try dupeZ(host);
    defer alloc.free(host_z);
    var tls_stream = cli_ctx.connectFd(fd, host_z) catch |err| {
        _ = c.close(fd);
        return err;
    };
    defer tls_stream.deinit();
    setClientSocketTimeouts(fd, session_timeout);

    return try executeHttp1OnWire(.{ .tls = &tls_stream }, host_port, path, query, scope_headers, cert_z == null or key_z == null);
}

fn executeForClientScoped(
    client: *dagger_client_t,
    query: []const u8,
    scope_headers: ?*const ls.WireScopeHeaders,
) ![]u8 {
    if (std.mem.startsWith(u8, client.engine_uri, "http://")) {
        return executeLoopbackHttp(client.engine_uri, query, scope_headers);
    }
    if (std.mem.startsWith(u8, client.engine_uri, "unix://")) {
        return executeUnixSocket(client.engine_uri, query, scope_headers);
    }
    if (std.mem.startsWith(u8, client.engine_uri, "tls://") or
        std.mem.startsWith(u8, client.engine_uri, "https://"))
    {
        return executeTlsGraphql(client, query, scope_headers);
    }
    return error.InvalidUri;
}

fn executeForClient(client: *dagger_client_t, query: []const u8) ![]u8 {
    return executeForClientScoped(client, query, null);
}

export fn dagger_abi_version() callconv(.c) u32 {
    return (DAGGER_ABI_MAJOR << 16) | (DAGGER_ABI_MINOR << 8) | DAGGER_ABI_PATCH;
}

fn resetRuntimeState() void {
    if (g_trusted_root_json) |old| {
        alloc.free(old);
        g_trusted_root_json = null;
    }
    g_initialized = false;
    g_fips_version = 0;
    g_post_verified = false;
    g_live_fips_enforced = false;
    g_active_profile = CRYPTO_CNSA2_STRICT;
}

export fn dagger_init(
    opts_ptr: ?*const dagger_init_options_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const opts = opts_ptr orelse {
        setErr(err_out, "dagger_init: options must not be NULL");
        return DAGGER_ERR_INVALID_ARG;
    };
    if (opts.struct_size != @sizeOf(dagger_init_options_t)) {
        setErr(err_out, "dagger_init: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts.flags != 0) {
        setErr(err_out, "dagger_init: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    if (opts.crypto_profile != CRYPTO_CNSA2_STRICT and opts.crypto_profile != CRYPTO_CNSA2_TRANSITIONAL_X509) {
        setErr(err_out, "dagger_init: crypto profile violates CNSA 2.0 policy");
        return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
    }
    g_runtime_mu.lock();
    defer g_runtime_mu.unlock();
    if (opts.simulate_post_failure) {
        resetRuntimeState();
        setErr(err_out, "dagger_init: FIPS 140-3 POST self-test failed");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    var new_trusted_root: ?[]u8 = null;
    if (opts.trusted_root_path) |tr_c| {
        if (tr_c[0] != 0) {
            const tr_raw = (readFileIfExists(tr_c) catch {
                resetRuntimeState();
                setErr(err_out, "dagger_init: failed reading trusted_root_path");
                return DAGGER_ERR_SLSA_UNVERIFIED;
            }) orelse {
                resetRuntimeState();
                setErr(err_out, "dagger_init: trusted_root_path not found");
                return DAGGER_ERR_SLSA_UNVERIFIED;
            };
            root.validateTrustedRootJson(alloc, tr_raw) catch {
                alloc.free(tr_raw);
                resetRuntimeState();
                setErr(err_out, "dagger_init: trusted_root.json rejected");
                return DAGGER_ERR_SLSA_UNVERIFIED;
            };
            new_trusted_root = tr_raw;
        }
    }
    const require_live_fips = build_options.fips_enabled or (builtin.mode != .debug) or opts.require_fips_post;
    if (require_live_fips) {
        root.cnsa2_crypto.assertFipsPostIfRequired(true) catch {
            if (new_trusted_root) |tr| alloc.free(tr);
            resetRuntimeState();
            setErr(err_out, "dagger_init: live FIPS 140-3 provider not enabled");
            return DAGGER_ERR_FIPS_POST_FAILED;
        };
        if (g_trusted_root_json) |old| alloc.free(old);
        g_trusted_root_json = new_trusted_root;
        g_fips_version = 30000;
        g_post_verified = true;
        g_live_fips_enforced = true;
    } else {
        if (g_trusted_root_json) |old| alloc.free(old);
        g_trusted_root_json = new_trusted_root;
        g_fips_version = 0;
        g_post_verified = false;
        g_live_fips_enforced = false;
    }
    g_active_profile = opts.crypto_profile;
    g_initialized = true;
    return DAGGER_OK;
}

export fn dagger_fips_status(
    info_out_ptr: ?*dagger_fips_info_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const info_out = info_out_ptr orelse {
        setErr(err_out, "dagger_fips_status: info_out must not be NULL");
        return DAGGER_ERR_INVALID_ARG;
    };
    g_runtime_mu.lock();
    defer g_runtime_mu.unlock();
    if (!g_initialized) {
        setErr(err_out, "dagger_fips_status: module not initialized");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    info_out.* = .{
        .fips_version = g_fips_version,
        .post_verified = g_post_verified,
        .active_profile = g_active_profile,
        .module_name = if (g_live_fips_enforced) module_name_fips_cstr else module_name_debug_cstr,
    };
    return DAGGER_OK;
}

export fn dagger_client_open(
    opts_ptr: ?*const dagger_client_options_t,
    client_out_ptr: ?*?*dagger_client_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const opts = opts_ptr orelse {
        setErr(err_out, "dagger_client_open: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    };
    const client_out = client_out_ptr orelse {
        setErr(err_out, "dagger_client_open: NULL client_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    client_out.* = null;

    g_runtime_mu.lock();
    const is_ready = g_initialized and (builtin.mode == .debug or g_post_verified);
    g_runtime_mu.unlock();
    if (!is_ready) {
        setErr(err_out, "dagger_client_open: FIPS POST required");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    if (opts.struct_size != @sizeOf(dagger_client_options_t)) {
        setErr(err_out, "dagger_client_open: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts.flags != 0) {
        setErr(err_out, "dagger_client_open: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    const uri_c = opts.engine_uri orelse {
        setErr(err_out, "dagger_client_open: engine_uri is required");
        return DAGGER_ERR_INVALID_ARG;
    };
    const uri = std.mem.span(uri_c);
    if (uri.len == 0) {
        setErr(err_out, "dagger_client_open: engine_uri is required");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (std.mem.startsWith(u8, uri, "tcp://")) {
        setErr(err_out, "dagger_client_open: unauthenticated tcp:// forbidden");
        return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
    }
    if (std.mem.startsWith(u8, uri, "http://") and
        !std.mem.startsWith(u8, uri, "http://127.0.0.1:") and
        !std.mem.startsWith(u8, uri, "http://localhost:"))
    {
        setErr(err_out, "dagger_client_open: non-loopback http:// forbidden");
        return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
    }
    if (std.mem.startsWith(u8, uri, "unix://")) {
        const rest = uri["unix://".len..];
        if (rest.len == 0 or rest[0] != '/') {
            setErr(err_out, "dagger_client_open: invalid unix:// socket path");
            return DAGGER_ERR_INVALID_ARG;
        }
    }
    if (opts.oidc_jwks_path) |jwks_c| {
        const jwks_s = std.mem.span(jwks_c);
        if (jwks_s.len > 0) {
            const jwks_raw = readFileIfExists(jwks_c) catch {
                setErr(err_out, "dagger_client_open: failed reading oidc_jwks_path");
                return DAGGER_ERR_OIDC_FORBIDDEN;
            } orelse {
                setErr(err_out, "dagger_client_open: oidc_jwks_path not found");
                return DAGGER_ERR_OIDC_FORBIDDEN;
            };
            defer alloc.free(jwks_raw);
            _ = root.validateJwksJson(jwks_raw) catch {
                setErr(err_out, "dagger_client_open: JWKS violates CNSA 2.0 policy");
                return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
            };
        }
    }

    var fds: [2]c_int = .{ -1, -1 };
    if (c.pipe(&fds) != 0) {
        setErr(err_out, "dagger_client_open: pipe creation failed");
        return DAGGER_ERR_IO;
    }
    if (!setPipeNonBlocking(fds[0]) or !setPipeNonBlocking(fds[1])) {
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        setErr(err_out, "dagger_client_open: failed setting wake pipe non-blocking");
        return DAGGER_ERR_IO;
    }

    const uri_copy = alloc.alloc(u8, uri.len) catch {
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        return DAGGER_ERR_INTERNAL;
    };
    @memcpy(uri_copy, uri);

    var ca_copy: ?[]u8 = null;
    if (opts.ca_pem_path) |ca_c| {
        const ca_s = std.mem.span(ca_c);
        if (ca_s.len > 0) {
            ca_copy = alloc.dupe(u8, ca_s) catch {
                alloc.free(uri_copy);
                _ = c.close(fds[0]);
                _ = c.close(fds[1]);
                return DAGGER_ERR_INTERNAL;
            };
        }
    }

    const client = alloc.create(dagger_client_t) catch {
        if (ca_copy) |cc| alloc.free(cc);
        alloc.free(uri_copy);
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        return DAGGER_ERR_INTERNAL;
    };
    client.* = .{
        .engine_uri = uri_copy,
        .ca_pem_path = ca_copy,
        .pipe_read_fd = fds[0],
        .pipe_write_fd = fds[1],
        .next_request_id = 1,
    };
    client_out.* = client;
    return DAGGER_OK;
}

export fn dagger_client_close(client_opt: ?*dagger_client_t) callconv(.c) void {
    const client = client_opt orelse return;
    for (client.pending_events.items) |ev| {
        alloc.free(ev.payload);
    }
    client.pending_events.deinit(alloc);
    if (client.pipe_read_fd >= 0) _ = c.close(client.pipe_read_fd);
    if (client.pipe_write_fd >= 0) _ = c.close(client.pipe_write_fd);
    if (client.ca_pem_path) |cc| alloc.free(cc);
    alloc.free(client.engine_uri);
    alloc.destroy(client);
}

export fn dagger_client_poll_fd(client_opt: ?*const dagger_client_t) callconv(.c) c_int {
    const client = client_opt orelse return -1;
    return client.pipe_read_fd;
}

export fn dagger_client_drain_events(
    client_opt: ?*dagger_client_t,
    events_out_opt: ?[*]dagger_event_t,
    max_events: usize,
    count_out_opt: ?*usize,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const client = client_opt orelse {
        setErr(err_out, "dagger_client_drain_events: NULL client");
        return DAGGER_ERR_INVALID_ARG;
    };
    const events_out = events_out_opt orelse {
        setErr(err_out, "dagger_client_drain_events: NULL events_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    const count_out = count_out_opt orelse {
        setErr(err_out, "dagger_client_drain_events: NULL count_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    if (max_events == 0) {
        setErr(err_out, "dagger_client_drain_events: max_events == 0");
        return DAGGER_ERR_INVALID_ARG;
    }
    count_out.* = 0;

    client.pending_mu.lock();
    defer client.pending_mu.unlock();
    var drained: usize = 0;
    while (drained < max_events and client.pending_events.items.len > 0) {
        const next = client.pending_events.items[0];
        var payload_bytes = allocBytes(next.payload) catch {
            setErr(err_out, "dagger_client_drain_events: out of memory");
            return DAGGER_ERR_INTERNAL;
        };
        var wake: [1]u8 = .{0};
        const r_rc = blk: while (true) {
            const n = c.read(client.pipe_read_fd, &wake, 1);
            if (n < 0 and std.posix.errno(n) == .INTR) continue;
            break :blk n;
        };
        if (r_rc != 1) {
            dagger_bytes_free(&payload_bytes);
            setErr(err_out, "dagger_client_drain_events: read pipe failed");
            return DAGGER_ERR_IO;
        }
        const ev = client.pending_events.orderedRemove(0);
        alloc.free(ev.payload);
        events_out[drained] = .{
            .request_id = ev.request_id,
            .status = ev.status,
            .payload = payload_bytes,
        };
        drained += 1;
        count_out.* = drained;
    }
    return DAGGER_OK;
}

export fn dagger_client_set_secret(
    client_opt: ?*dagger_client_t,
    opts_opt: ?*const dagger_secret_options_t,
    secret_handle_out_opt: ?*?*dagger_handle_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const client = client_opt orelse {
        setErr(err_out, "dagger_client_set_secret: NULL client");
        return DAGGER_ERR_INVALID_ARG;
    };
    const opts = opts_opt orelse {
        setErr(err_out, "dagger_client_set_secret: NULL opts");
        return DAGGER_ERR_INVALID_ARG;
    };
    const handle_out = secret_handle_out_opt orelse {
        setErr(err_out, "dagger_client_set_secret: NULL handle_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    handle_out.* = null;

    if (opts.struct_size != @sizeOf(dagger_secret_options_t)) {
        setErr(err_out, "dagger_client_set_secret: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts.flags != 0) {
        setErr(err_out, "dagger_client_set_secret: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    const uri_c = opts.provider_uri orelse {
        setErr(err_out, "dagger_client_set_secret: missing provider_uri");
        return DAGGER_ERR_SECRET_URI_INVALID;
    };
    const uri = std.mem.span(uri_c);
    root.validateSecretSpec(uri, opts.plaintext_len) catch |err| switch (err) {
        root.ClientError.SecretTooLarge => {
            setErr(err_out, "dagger_client_set_secret: exceeds 128000 bytes");
            return DAGGER_ERR_SECRET_TOO_LARGE;
        },
        else => {
            setErr(err_out, "dagger_client_set_secret: invalid provider URI");
            return DAGGER_ERR_SECRET_URI_INVALID;
        },
    };
    if (opts.plaintext == null and opts.plaintext_len > 0) {
        setErr(err_out, "dagger_client_set_secret: NULL plaintext with non-zero plaintext_len");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts.plaintext) |pt| {
        if (opts.plaintext_len > 0) {
            const tmp = alloc.alloc(u8, opts.plaintext_len) catch return DAGGER_ERR_INTERNAL;
            @memcpy(tmp, pt[0..opts.plaintext_len]);
            std.crypto.secureZero(u8, tmp);
            alloc.free(tmp);
        }
    }

    const h = alloc.create(dagger_handle_t) catch return DAGGER_ERR_INTERNAL;
    client.pending_mu.lock();
    const id = client.next_request_id;
    client.next_request_id += 1;
    client.pending_mu.unlock();
    h.* = .{ .id = id };
    handle_out.* = h;
    return DAGGER_OK;
}

export fn dagger_query_builder_new(
    builder_out_opt: ?*?*dagger_query_builder_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const builder_out = builder_out_opt orelse {
        setErr(err_out, "dagger_query_builder_new: NULL builder_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    const b = alloc.create(dagger_query_builder_t) catch return DAGGER_ERR_INTERNAL;
    b.* = .{};
    builder_out.* = b;
    return DAGGER_OK;
}

export fn dagger_query_builder_select(
    builder_opt: ?*dagger_query_builder_t,
    field_name_opt: ?[*:0]const u8,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const builder = builder_opt orelse {
        setErr(err_out, "dagger_query_builder_select: NULL builder");
        return DAGGER_ERR_INVALID_ARG;
    };
    const field_c = field_name_opt orelse {
        setErr(err_out, "dagger_query_builder_select: NULL field_name");
        return DAGGER_ERR_INVALID_ARG;
    };
    const field = std.mem.span(field_c);
    if (!isValidGraphqlIdent(field)) {
        setErr(err_out, "dagger_query_builder_select: invalid GraphQL field identifier");
        return DAGGER_ERR_INVALID_ARG;
    }
    const copy = alloc.alloc(u8, field.len) catch return DAGGER_ERR_INTERNAL;
    @memcpy(copy, field);
    builder.nodes.append(alloc, .{ .field = copy }) catch {
        alloc.free(copy);
        return DAGGER_ERR_INTERNAL;
    };
    return DAGGER_OK;
}

export fn dagger_query_builder_arg_str(
    builder_opt: ?*dagger_query_builder_t,
    arg_name_opt: ?[*:0]const u8,
    arg_value_opt: ?[*:0]const u8,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const builder = builder_opt orelse {
        setErr(err_out, "dagger_query_builder_arg_str: NULL builder");
        return DAGGER_ERR_INVALID_ARG;
    };
    const k_c = arg_name_opt orelse return DAGGER_ERR_INVALID_ARG;
    const v_c = arg_value_opt orelse return DAGGER_ERR_INVALID_ARG;
    if (builder.nodes.items.len == 0) return DAGGER_ERR_INVALID_ARG;

    const k = std.mem.span(k_c);
    const v = std.mem.span(v_c);
    if (!isValidGraphqlIdent(k)) {
        setErr(err_out, "dagger_query_builder_arg_str: invalid GraphQL argument identifier");
        return DAGGER_ERR_INVALID_ARG;
    }
    const kc = alloc.alloc(u8, k.len) catch return DAGGER_ERR_INTERNAL;
    const vc = alloc.alloc(u8, v.len) catch {
        alloc.free(kc);
        return DAGGER_ERR_INTERNAL;
    };
    @memcpy(kc, k);
    @memcpy(vc, v);
    const last_idx = builder.nodes.items.len - 1;
    builder.nodes.items[last_idx].args.append(alloc, .{ .key = kc, .val = vc }) catch {
        alloc.free(kc);
        alloc.free(vc);
        return DAGGER_ERR_INTERNAL;
    };
    return DAGGER_OK;
}

export fn dagger_query_builder_build(
    builder_opt: ?*const dagger_query_builder_t,
    graphql_out_opt: ?*dagger_bytes_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const builder = builder_opt orelse return DAGGER_ERR_INVALID_ARG;
    const out = graphql_out_opt orelse return DAGGER_ERR_INVALID_ARG;
    if (builder.nodes.items.len == 0) return DAGGER_ERR_INVALID_ARG;

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(alloc);
    buf.append(alloc, '{') catch return DAGGER_ERR_INTERNAL;
    for (builder.nodes.items, 0..) |node, idx| {
        if (!isValidGraphqlIdent(node.field)) {
            setErr(err_out, "dagger_query_builder_build: invalid GraphQL field identifier");
            return DAGGER_ERR_INVALID_ARG;
        }
        if (idx > 0) buf.append(alloc, '{') catch return DAGGER_ERR_INTERNAL;
        buf.appendSlice(alloc, node.field) catch return DAGGER_ERR_INTERNAL;
        if (node.args.items.len > 0) {
            buf.append(alloc, '(') catch return DAGGER_ERR_INTERNAL;
            for (node.args.items, 0..) |arg, aidx| {
                if (!isValidGraphqlIdent(arg.key)) {
                    setErr(err_out, "dagger_query_builder_build: invalid GraphQL argument identifier");
                    return DAGGER_ERR_INVALID_ARG;
                }
                if (aidx > 0) buf.append(alloc, ',') catch return DAGGER_ERR_INTERNAL;
                buf.appendSlice(alloc, arg.key) catch return DAGGER_ERR_INTERNAL;
                buf.append(alloc, ':') catch return DAGGER_ERR_INTERNAL;
                appendJsonEscaped(&buf, arg.val) catch return DAGGER_ERR_INTERNAL;
            }
            buf.append(alloc, ')') catch return DAGGER_ERR_INTERNAL;
        }
    }
    var i: usize = 0;
    while (i < builder.nodes.items.len) : (i += 1) {
        buf.append(alloc, '}') catch return DAGGER_ERR_INTERNAL;
    }

    out.* = allocBytes(buf.items) catch return DAGGER_ERR_INTERNAL;
    return DAGGER_OK;
}

export fn dagger_query_builder_free(builder_opt: ?*dagger_query_builder_t) callconv(.c) void {
    const builder = builder_opt orelse return;
    for (builder.nodes.items) |*node| {
        alloc.free(node.field);
        for (node.args.items) |arg| {
            alloc.free(arg.key);
            alloc.free(arg.val);
        }
        node.args.deinit(alloc);
    }
    builder.nodes.deinit(alloc);
    alloc.destroy(builder);
}

export fn dagger_execute_graphql(
    client_opt: ?*dagger_client_t,
    query_ptr: ?[*]const u8,
    query_len: usize,
    cancel_opt: ?*const dagger_cancel_token_t,
    response_out_opt: ?*dagger_bytes_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const client = client_opt orelse return DAGGER_ERR_INVALID_ARG;
    const q_ptr = query_ptr orelse return DAGGER_ERR_INVALID_ARG;
    const resp_out = response_out_opt orelse return DAGGER_ERR_INVALID_ARG;
    if (query_len == 0) return DAGGER_ERR_INVALID_ARG;

    if (cancel_opt) |tok| {
        if (tok.cancelled.load(.seq_cst)) {
            setErr(err_out, "dagger_execute_graphql: cancelled");
            return DAGGER_ERR_CANCELLED;
        }
    }

    const payload = executeForClient(client, q_ptr[0..query_len]) catch |err| {
        if (err == error.CryptoPolicyViolation or err == error.MissingSessionToken) {
            setErr(err_out, "dagger_execute_graphql: crypto policy violation");
            return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
        }
        if (err == error.InvalidUri) {
            setErr(err_out, "dagger_execute_graphql: invalid or unsupported engine URI");
            return DAGGER_ERR_INVALID_ARG;
        }
        setErr(err_out, "dagger_execute_graphql: session I/O failure");
        return DAGGER_ERR_IO;
    };
    defer alloc.free(payload);
    resp_out.* = allocBytes(payload) catch return DAGGER_ERR_INTERNAL;
    return DAGGER_OK;
}

export fn dagger_eval_async(
    client_opt: ?*dagger_client_t,
    query_ptr: ?[*]const u8,
    query_len: usize,
    cancel_opt: ?*const dagger_cancel_token_t,
    on_complete: dagger_eval_complete_cb,
    on_log: dagger_log_cb,
    userdata: ?*anyopaque,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const client = client_opt orelse return DAGGER_ERR_INVALID_ARG;
    const q_ptr = query_ptr orelse return DAGGER_ERR_INVALID_ARG;
    if (query_len == 0) return DAGGER_ERR_INVALID_ARG;

    if (cancel_opt) |tok| {
        if (tok.cancelled.load(.seq_cst)) {
            if (on_complete) |cb| {
                cb(userdata, DAGGER_ERR_CANCELLED, .{ .data = null, .len = 0 }, null);
            }
            return DAGGER_ERR_CANCELLED;
        }
    }

    if (on_log) |log_cb| {
        const msg = "libdagger-zig: executing graphql";
        log_cb(userdata, msg.ptr, msg.len);
    }

    const payload = executeForClient(client, q_ptr[0..query_len]) catch |err| {
        const rc: c_int = if (err == error.CryptoPolicyViolation or err == error.MissingSessionToken)
            DAGGER_ERR_CRYPTO_POLICY_VIOLATION
        else if (err == error.InvalidUri)
            DAGGER_ERR_INVALID_ARG
        else
            DAGGER_ERR_IO;
        setErr(err_out, "dagger_eval_async: session failure");
        if (on_complete) |cb| {
            cb(userdata, rc, .{ .data = null, .len = 0 }, null);
        }
        return rc;
    };

    const cb_payload: ?[]u8 = if (on_complete != null)
        alloc.dupe(u8, payload) catch {
            alloc.free(payload);
            return DAGGER_ERR_INTERNAL;
        }
    else
        null;
    defer if (cb_payload) |cp| alloc.free(cp);

    const write_ok = blk: {
        client.pending_mu.lock();
        defer client.pending_mu.unlock();
        const req_id = client.next_request_id;
        client.next_request_id += 1;

        if (client.pending_events.items.len >= MAX_PENDING_EVENTS) {
            const evicted = client.pending_events.orderedRemove(0);
            alloc.free(evicted.payload);
            drainOneWakeByteNonBlocking(client.pipe_read_fd);
        }
        client.pending_events.append(alloc, .{
            .request_id = req_id,
            .status = DAGGER_OK,
            .payload = payload,
        }) catch {
            alloc.free(payload);
            return DAGGER_ERR_INTERNAL;
        };

        const wake: [1]u8 = .{1};
        const w_rc = wblk: while (true) {
            const n = c.write(client.pipe_write_fd, &wake, 1);
            if (n < 0 and std.posix.errno(n) == .INTR) continue;
            break :wblk n;
        };
        if (w_rc != 1) {
            if (client.pending_events.pop()) |pushed| {
                alloc.free(pushed.payload);
            }
            break :blk false;
        }
        break :blk true;
    };

    if (!write_ok) {
        setErr(err_out, "dagger_eval_async: failed signaling poll fd");
        return DAGGER_ERR_IO;
    }

    if (on_complete) |cb| {
        if (cb_payload) |cp| {
            cb(userdata, DAGGER_OK, .{ .data = cp.ptr, .len = cp.len }, null);
        }
    }
    return DAGGER_OK;
}

export fn dagger_cancel_token_new(
    token_out_opt: ?*?*dagger_cancel_token_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const out = token_out_opt orelse return DAGGER_ERR_INVALID_ARG;
    const tok = alloc.create(dagger_cancel_token_t) catch return DAGGER_ERR_INTERNAL;
    tok.* = .{ .cancelled = std.atomic.Value(bool).init(false) };
    out.* = tok;
    return DAGGER_OK;
}

export fn dagger_cancel_token_cancel(token_opt: ?*dagger_cancel_token_t) callconv(.c) void {
    const tok = token_opt orelse return;
    tok.cancelled.store(true, .seq_cst);
}

export fn dagger_cancel_token_free(token_opt: ?*dagger_cancel_token_t) callconv(.c) void {
    const tok = token_opt orelse return;
    alloc.destroy(tok);
}

export fn dagger_verify_artifact(
    client_opt: ?*dagger_client_t,
    opts_opt: ?*const dagger_verify_options_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    if (client_opt == null) return DAGGER_ERR_INVALID_ARG;
    const opts = opts_opt orelse return DAGGER_ERR_INVALID_ARG;
    if (opts.struct_size != @sizeOf(dagger_verify_options_t)) return DAGGER_ERR_STRUCT_SIZE;
    if (opts.flags != 0) return DAGGER_ERR_UNKNOWN_FLAGS;
    if (!opts.require_offline) {
        setErr(err_out, "dagger_verify_artifact: online TUF resolution is forbidden");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    }
    const ref_c = opts.artifact_digest_ref orelse {
        setErr(err_out, "dagger_verify_artifact: missing artifact_digest_ref");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    };
    const ref_s = std.mem.span(ref_c);
    if (!root.validateImmutableDigestRef(ref_s)) {
        setErr(err_out, "dagger_verify_artifact: immutable @sha256:<64-hex> digest required");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    }
    const b_c = opts.bundle_path orelse {
        setErr(err_out, "dagger_verify_artifact: bundle_path required");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    };
    const tr_c = opts.trusted_root_path orelse {
        setErr(err_out, "dagger_verify_artifact: trusted_root_path required");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    };
    if (b_c[0] == 0 or tr_c[0] == 0) {
        setErr(err_out, "dagger_verify_artifact: bundle_path and trusted_root_path must be non-empty");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    }

    const tr_raw = (readFileIfExists(tr_c) catch {
        setErr(err_out, "dagger_verify_artifact: failed reading trusted_root_path");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    }) orelse {
        setErr(err_out, "dagger_verify_artifact: missing trusted_root_path file");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    };
    defer alloc.free(tr_raw);
    const tr_trimmed = std.mem.trim(u8, tr_raw, " \t\r\n");
    if (tr_trimmed.len == 0 or tr_trimmed[0] != '{') {
        setErr(err_out, "dagger_verify_artifact: trusted_root.json must be a JSON object");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    }
    root.validateTrustedRootJson(alloc, tr_trimmed) catch {
        setErr(err_out, "dagger_verify_artifact: trusted_root.json rejected");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    };

    const bundle_raw = (readFileIfExists(b_c) catch {
        setErr(err_out, "dagger_verify_artifact: failed reading bundle_path");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    }) orelse {
        setErr(err_out, "dagger_verify_artifact: missing bundle_path file");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    };
    defer alloc.free(bundle_raw);
    const bundle_trimmed = std.mem.trim(u8, bundle_raw, " \t\r\n");
    if (bundle_trimmed.len == 0 or bundle_trimmed[0] != '{') {
        setErr(err_out, "dagger_verify_artifact: offline bundle must be a JSON object");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    }
    root.cnsa2_crypto.verifySignedOfflineBundle(alloc, ref_s, bundle_trimmed, tr_trimmed) catch |err| {
        if (err == root.cnsa2_crypto.CryptoError.CryptoPolicyViolation) {
            setErr(err_out, "dagger_verify_artifact: forbidden non-CNSA 2.0 bundle signature algorithm");
            return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
        }
        setErr(err_out, "dagger_verify_artifact: offline ML-DSA-87 bundle verification failed");
        return DAGGER_ERR_SLSA_UNVERIFIED;
    };
    return DAGGER_OK;
}

// ============================================================================
// LIBDAGGER_1.1: Leased Scope C11 ABI exports
// ============================================================================

export fn dagger_scope_boot(
    opts_opt: ?*const ls.dagger_scope_options_t,
    scope_out_opt: ?*?*ls.ScopeNode,
    receipt_json_out_opt: ?*dagger_bytes_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    if (receipt_json_out_opt) |ro| {
        ro.* = .{ .data = null, .len = 0 };
    }
    if (scope_out_opt) |so| {
        so.* = null;
    }
    g_runtime_mu.lock();
    const is_ready = g_initialized and (builtin.mode == .debug or g_post_verified);
    g_runtime_mu.unlock();
    if (!is_ready) {
        setErr(err_out, "dagger_scope_boot: FIPS POST required before booting scope");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    const opts = opts_opt orelse {
        setErr(err_out, "dagger_scope_boot: NULL opts");
        return DAGGER_ERR_INVALID_ARG;
    };
    const scope_out = scope_out_opt orelse {
        setErr(err_out, "dagger_scope_boot: NULL scope_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    if (opts.struct_size != @sizeOf(ls.dagger_scope_options_t)) {
        setErr(err_out, "dagger_scope_boot: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts.flags != 0) {
        setErr(err_out, "dagger_scope_boot: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    const lease_id_c = opts.lease_id orelse {
        setErr(err_out, "dagger_scope_boot: lease_id is required");
        return DAGGER_ERR_INVALID_ARG;
    };
    const scope_urn_c = opts.scope_urn orelse {
        setErr(err_out, "dagger_scope_boot: scope_urn is required");
        return DAGGER_ERR_INVALID_ARG;
    };
    const lease_id_raw = std.mem.span(lease_id_c);
    const scope_urn_raw = std.mem.span(scope_urn_c);
    if (hasCrLfOrNul(lease_id_raw) or hasCrLfOrNul(scope_urn_raw)) {
        setErr(err_out, "dagger_scope_boot: lease_id and scope_urn must not contain CR, LF, or NUL");
        return DAGGER_ERR_INVALID_ARG;
    }
    const lease_id = std.mem.trim(u8, lease_id_raw, " \t");
    const scope_urn = std.mem.trim(u8, scope_urn_raw, " \t");
    if (lease_id.len == 0 or scope_urn.len == 0) {
        setErr(err_out, "dagger_scope_boot: lease_id and scope_urn must be non-empty");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts.deadline_ms == 0 or opts.evidence_deadline_ms == 0) {
        setErr(err_out, "dagger_scope_boot: deadline_ms and evidence_deadline_ms must be > 0");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts.allowed_pool != ls.POOL_ISOLATED_PR_RO and opts.allowed_pool != ls.POOL_PROTECTED_RW) {
        setErr(err_out, "dagger_scope_boot: invalid allowed_pool");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts.last_shutdown_cause < 0 or opts.last_shutdown_cause > ls.CAUSE_QUARANTINE) {
        setErr(err_out, "dagger_scope_boot: invalid last_shutdown_cause");
        return DAGGER_ERR_INVALID_ARG;
    }

    // I9: Quarantine History Gate
    if (opts.last_shutdown_cause == ls.CAUSE_QUARANTINE) {
        var gate_rc: c_int = DAGGER_ERR_SCOPE_QUARANTINED;
        var reason: []const u8 = "I9 history gate: last shutdown cause was Quarantine without reset evidence";
        if (opts.reset_evidence_json) |rj_c| {
            const rj = std.mem.trim(u8, std.mem.span(rj_c), " \t\r\n");
            if (rj.len > 0) {
                g_runtime_mu.lock();
                const tr_copy: ?[]u8 = if (g_trusted_root_json) |tr| (alloc.dupe(u8, tr) catch null) else null;
                g_runtime_mu.unlock();
                defer if (tr_copy) |tc| alloc.free(tc);
                gate_rc = ls.verifyResetEvidenceJson(alloc, rj, scope_urn, tr_copy);
                if (gate_rc == DAGGER_ERR_CRYPTO_POLICY_VIOLATION) {
                    reason = "reset evidence algorithm must be ML-DSA-87";
                } else if (gate_rc != DAGGER_OK) {
                    reason = "reset evidence verification failed";
                }
            }
        }
        if (gate_rc != DAGGER_OK) {
            if (receipt_json_out_opt) |ro| {
                const json = ls.emitFallbackInitFailedJson(alloc, lease_id, scope_urn, reason) catch {
                    setErr(err_out, reason);
                    return gate_rc;
                };
                defer alloc.free(json);
                ro.* = allocBytes(json) catch {
                    setErr(err_out, reason);
                    return gate_rc;
                };
            }
            setErr(err_out, reason);
            return gate_rc;
        }
    }

    const lock_sha = if (opts.capability_lock_sha384) |p|
        if (p[0] != 0) std.mem.span(p) else "sha384:default-lock"
    else
        "sha384:default-lock";
    const policy_sha = if (opts.policy_bundle_sha384) |p|
        if (p[0] != 0) std.mem.span(p) else "sha384:default-policy"
    else
        "sha384:default-policy";

    const node = ls.bootScope(alloc, opts, lease_id, scope_urn, lock_sha, policy_sha) catch {
        setErr(err_out, "dagger_scope_boot: failed booting scope");
        return DAGGER_ERR_INTERNAL;
    };
    if (receipt_json_out_opt) |ro| {
        const json = node.emitSignedReceiptJson(alloc, "readiness", null) catch {
            node.release();
            setErr(err_out, "dagger_scope_boot: failed signing readiness receipt");
            return DAGGER_ERR_INTERNAL;
        };
        defer alloc.free(json);
        ro.* = allocBytes(json) catch {
            node.release();
            return DAGGER_ERR_INTERNAL;
        };
    }
    scope_out.* = node;
    return DAGGER_OK;
}

export fn dagger_scope_derive(
    parent_opt: ?*ls.ScopeNode,
    opts_opt: ?*const ls.dagger_scope_derive_options_t,
    child_out_opt: ?*?*ls.ScopeNode,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    if (child_out_opt) |co| {
        co.* = null;
    }
    const parent = parent_opt orelse {
        setErr(err_out, "dagger_scope_derive: NULL parent");
        return DAGGER_ERR_INVALID_ARG;
    };
    const opts = opts_opt orelse {
        setErr(err_out, "dagger_scope_derive: NULL opts");
        return DAGGER_ERR_INVALID_ARG;
    };
    const child_out = child_out_opt orelse {
        setErr(err_out, "dagger_scope_derive: NULL child_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    if (opts.struct_size != @sizeOf(ls.dagger_scope_derive_options_t)) {
        setErr(err_out, "dagger_scope_derive: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts.flags != 0) {
        setErr(err_out, "dagger_scope_derive: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    const cid_c = opts.child_lease_id orelse return DAGGER_ERR_INVALID_ARG;
    const curn_c = opts.child_scope_urn orelse return DAGGER_ERR_INVALID_ARG;
    const cid_raw = std.mem.span(cid_c);
    const curn_raw = std.mem.span(curn_c);
    if (hasCrLfOrNul(cid_raw) or hasCrLfOrNul(curn_raw)) {
        setErr(err_out, "dagger_scope_derive: child_lease_id and child_scope_urn must not contain CR, LF, or NUL");
        return DAGGER_ERR_INVALID_ARG;
    }
    const cid = std.mem.trim(u8, cid_raw, " \t");
    const curn = std.mem.trim(u8, curn_raw, " \t");
    if (cid.len == 0 or curn.len == 0) {
        setErr(err_out, "dagger_scope_derive: child_lease_id and child_scope_urn required");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts.allowed_pool != ls.POOL_ISOLATED_PR_RO and opts.allowed_pool != ls.POOL_PROTECTED_RW) {
        setErr(err_out, "dagger_scope_derive: invalid allowed_pool");
        return DAGGER_ERR_INVALID_ARG;
    }
    g_scope_mu.lock();
    defer g_scope_mu.unlock();
    switch (ls.deriveScope(parent, opts, cid, curn)) {
        .ok => |child| {
            child_out.* = child;
            return DAGGER_OK;
        },
        .err => |rc| {
            setErr(err_out, "dagger_scope_derive: rejected by Leased Scope invariant");
            return rc;
        },
    }
}

export fn dagger_scope_cancel(
    scope_opt: ?*ls.ScopeNode,
    cause: c_int,
    level: c_int,
    detail_opt: ?[*:0]const u8,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    _ = detail_opt;
    clearErr(err_out);
    const scope = scope_opt orelse {
        setErr(err_out, "dagger_scope_cancel: NULL scope");
        return DAGGER_ERR_INVALID_ARG;
    };
    if (cause < 1 or cause > ls.CAUSE_QUARANTINE) {
        setErr(err_out, "dagger_scope_cancel: invalid cancel cause");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (level != ls.LEVEL_SOFT and level != ls.LEVEL_HARD) {
        setErr(err_out, "dagger_scope_cancel: invalid cancel level");
        return DAGGER_ERR_INVALID_ARG;
    }
    g_scope_mu.lock();
    defer g_scope_mu.unlock();
    scope.cancel(cause, level);
    return DAGGER_OK;
}

export fn dagger_scope_heartbeat(
    scope_opt: ?*ls.ScopeNode,
    acked: bool,
    remote_revoked: bool,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const scope = scope_opt orelse {
        setErr(err_out, "dagger_scope_heartbeat: NULL scope");
        return DAGGER_ERR_INVALID_ARG;
    };
    g_scope_mu.lock();
    defer g_scope_mu.unlock();
    scope.recordHeartbeat(acked, remote_revoked);
    return DAGGER_OK;
}

export fn dagger_scope_status(
    scope_opt: ?*const ls.ScopeNode,
    status_out_opt: ?*ls.dagger_scope_status_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const scope = scope_opt orelse {
        setErr(err_out, "dagger_scope_status: NULL scope");
        return DAGGER_ERR_INVALID_ARG;
    };
    const out = status_out_opt orelse {
        setErr(err_out, "dagger_scope_status: NULL status_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    g_scope_mu.lock();
    defer g_scope_mu.unlock();
    out.* = scope.statusSnapshot();
    return DAGGER_OK;
}

export fn dagger_scope_export_observability(
    scope_opt: ?*const ls.ScopeNode,
    json_out_opt: ?*dagger_bytes_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    const scope = scope_opt orelse {
        setErr(err_out, "dagger_scope_export_observability: NULL scope");
        return DAGGER_ERR_INVALID_ARG;
    };
    const out = json_out_opt orelse {
        setErr(err_out, "dagger_scope_export_observability: NULL json_out");
        return DAGGER_ERR_INVALID_ARG;
    };
    const json = blk: {
        g_scope_mu.lock();
        defer g_scope_mu.unlock();
        break :blk scope.exportObservabilityJson(alloc) catch return DAGGER_ERR_INTERNAL;
    };
    defer alloc.free(json);
    out.* = allocBytes(json) catch return DAGGER_ERR_INTERNAL;
    return DAGGER_OK;
}

export fn dagger_execute_graphql_scoped(
    client_opt: ?*dagger_client_t,
    scope_opt: ?*ls.ScopeNode,
    query_ptr: ?[*]const u8,
    query_len: usize,
    response_out_opt: ?*dagger_bytes_t,
    cancel_receipt_out_opt: ?*dagger_bytes_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    if (response_out_opt) |ro| {
        ro.* = .{ .data = null, .len = 0 };
    }
    if (cancel_receipt_out_opt) |co| {
        co.* = .{ .data = null, .len = 0 };
    }
    const client = client_opt orelse return DAGGER_ERR_INVALID_ARG;
    const scope = scope_opt orelse return DAGGER_ERR_INVALID_ARG;
    const q_ptr = query_ptr orelse return DAGGER_ERR_INVALID_ARG;
    const resp_out = response_out_opt orelse return DAGGER_ERR_INVALID_ARG;
    if (query_len == 0) return DAGGER_ERR_INVALID_ARG;

    const ScopePrep = union(enum) {
        proceed: ls.WireScopeHeaders,
        cancelled,
        receipt_err,
        internal_err,
    };
    const prep: ScopePrep = blk: {
        g_scope_mu.lock();
        defer g_scope_mu.unlock();
        if (scope.cancelled or scope.remainingMs() == 0) {
            if (!scope.cancelled) {
                scope.cancel(ls.CAUSE_DEADLINE, ls.LEVEL_HARD);
            }
            var receipt_failed = false;
            if (cancel_receipt_out_opt) |co| {
                if (scope.emitSignedReceiptJson(alloc, "cancelled_action", "cancelled")) |j| {
                    defer alloc.free(j);
                    if (allocBytes(j)) |bytes| {
                        co.* = bytes;
                    } else |_| {
                        receipt_failed = true;
                    }
                } else |_| {
                    receipt_failed = true;
                }
            }
            scope.recordActionEvent(false);
            if (receipt_failed) {
                break :blk .receipt_err;
            }
            break :blk .cancelled;
        }
        const wh = scope.buildWireHeaders(alloc) catch break :blk .internal_err;
        break :blk .{ .proceed = wh };
    };
    var wire = switch (prep) {
        .proceed => |wh| wh,
        .cancelled => {
            setErr(err_out, "dagger_execute_graphql_scoped: scope cancelled");
            return DAGGER_ERR_CANCELLED;
        },
        .receipt_err => {
            setErr(err_out, "dagger_execute_graphql_scoped: failed emitting cancellation receipt");
            return DAGGER_ERR_INTERNAL;
        },
        .internal_err => return DAGGER_ERR_INTERNAL,
    };
    defer wire.deinit(alloc);

    const payload = executeForClientScoped(client, q_ptr[0..query_len], &wire) catch |err| {
        g_scope_mu.lock();
        scope.recordActionEvent(false);
        g_scope_mu.unlock();
        if (err == error.CryptoPolicyViolation or err == error.MissingSessionToken) {
            setErr(err_out, "dagger_execute_graphql_scoped: crypto policy violation");
            return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
        }
        if (err == error.InvalidUri) {
            setErr(err_out, "dagger_execute_graphql_scoped: invalid engine URI");
            return DAGGER_ERR_INVALID_ARG;
        }
        setErr(err_out, "dagger_execute_graphql_scoped: session I/O failure");
        return DAGGER_ERR_IO;
    };
    defer alloc.free(payload);
    g_scope_mu.lock();
    scope.recordActionEvent(true);
    g_scope_mu.unlock();
    resp_out.* = allocBytes(payload) catch return DAGGER_ERR_INTERNAL;
    return DAGGER_OK;
}

export fn dagger_scope_shutdown(
    scope_opt: ?*ls.ScopeNode,
    opts_opt: ?*const ls.dagger_scope_shutdown_options_t,
    receipt_json_out_opt: ?*dagger_bytes_t,
    err_out: ?*?*dagger_error_t,
) callconv(.c) c_int {
    clearErr(err_out);
    if (receipt_json_out_opt) |ro| {
        ro.* = .{ .data = null, .len = 0 };
    }
    const scope = scope_opt orelse {
        setErr(err_out, "dagger_scope_shutdown: NULL scope");
        return DAGGER_ERR_INVALID_ARG;
    };
    const opts = opts_opt orelse {
        setErr(err_out, "dagger_scope_shutdown: NULL opts");
        return DAGGER_ERR_INVALID_ARG;
    };
    if (opts.struct_size != @sizeOf(ls.dagger_scope_shutdown_options_t)) {
        setErr(err_out, "dagger_scope_shutdown: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts.flags != 0) {
        setErr(err_out, "dagger_scope_shutdown: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    if (!ls.validateShutdownPlan(opts)) {
        setErr(err_out, "I12: invalid shutdown plan phase budgets");
        return DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION;
    }
    const json = blk: {
        g_scope_mu.lock();
        defer g_scope_mu.unlock();
        break :blk scope.shutdown(alloc) catch |err| {
            if (err == error.AlreadyClosed) {
                setErr(err_out, "dagger_scope_shutdown: scope already closed");
                return DAGGER_ERR_SCOPE_DRAINING;
            }
            return DAGGER_ERR_INTERNAL;
        };
    };
    defer alloc.free(json);
    if (receipt_json_out_opt) |ro| {
        ro.* = allocBytes(json) catch return DAGGER_ERR_INTERNAL;
    }
    return DAGGER_OK;
}

export fn dagger_scope_free(scope_opt: ?*ls.ScopeNode) callconv(.c) void {
    const scope = scope_opt orelse return;
    g_scope_mu.lock();
    defer g_scope_mu.unlock();
    scope.release();
}

export fn dagger_handle_release(handle_opt: ?*dagger_handle_t) callconv(.c) void {
    const h = handle_opt orelse return;
    alloc.destroy(h);
}

export fn dagger_bytes_free(bytes_opt: ?*dagger_bytes_t) callconv(.c) void {
    const b = bytes_opt orelse return;
    if (b.data) |ptr| {
        const slice: [:0]u8 = @constCast(ptr[0..b.len :0]);
        alloc.free(slice);
        b.data = null;
    }
    b.len = 0;
}

export fn dagger_error_message(err_opt: ?*const dagger_error_t) callconv(.c) [*:0]const u8 {
    const err_obj = err_opt orelse return empty_cstr;
    return err_obj.msg.ptr;
}

export fn dagger_error_free(err_opt: ?*dagger_error_t) callconv(.c) void {
    const err_obj = err_opt orelse return;
    alloc.free(err_obj.msg);
    alloc.destroy(err_obj);
}

test "cabi decodes RFC 9112 chunked HTTP bodies" {
    const raw = "1d\r\n{\"data\":{\"version\":\"v1.0.0\"}}\r\n0\r\n\r\n";
    const decoded = try decodeChunkedBody(raw);
    defer alloc.free(decoded);
    try std.testing.expectEqualStrings("{\"data\":{\"version\":\"v1.0.0\"}}", decoded);
}

fn testTmpPathZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]const u8 {
    const s = try std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

test "cabi executes unix:// domain socket GraphQL query" {
    var sock_buf: [96]u8 = undefined;
    const sock_path = try testTmpPathZ(&sock_buf, "/tmp/ckx-zig-uds-{d}.sock", .{c.getpid()});
    _ = c.unlink(sock_path.ptr);

    const srv_fd = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
    try std.testing.expect(srv_fd >= 0);
    defer {
        _ = c.close(srv_fd);
        _ = c.unlink(sock_path.ptr);
    }

    var un: c.sockaddr.un = .{
        .family = c.AF.UNIX,
        .path = std.mem.zeroes([@typeInfo(@TypeOf(@as(c.sockaddr.un, undefined).path)).array.len]u8),
    };
    @memcpy(un.path[0..sock_path.len], sock_path);
    try std.testing.expectEqual(@as(c_int, 0), c.bind(srv_fd, @ptrCast(&un), @sizeOf(c.sockaddr.un)));
    try std.testing.expectEqual(@as(c_int, 0), c.listen(srv_fd, 4));

    const SrvCtx = struct {
        fd: c.fd_t,
        fn run(ctx: @This()) void {
            const conn = c.accept(ctx.fd, null, null);
            if (conn < 0) return;
            defer _ = c.close(conn);
            var buf: [2048]u8 = undefined;
            _ = c.recv(conn, &buf, buf.len, 0);
            const resp =
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 25\r\nConnection: close\r\n\r\n{\"data\":{\"zig_uds\":\"ok\"}}";
            _ = c.send(conn, resp.ptr, resp.len, 0);
        }
    };
    const thr = try std.Thread.spawn(.{}, SrvCtx.run, .{SrvCtx{ .fd = srv_fd }});

    var err: ?*dagger_error_t = null;
    const init_opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t),
        .flags = 0,
        .crypto_profile = CRYPTO_CNSA2_STRICT,
        .require_fips_post = build_options.fips_enabled,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_init(&init_opts, &err));

    var uri_buf: [112]u8 = undefined;
    const sock_uri = try testTmpPathZ(&uri_buf, "unix://{s}", .{sock_path});
    const copts: dagger_client_options_t = .{
        .struct_size = @sizeOf(dagger_client_options_t),
        .flags = 0,
        .engine_uri = sock_uri.ptr,
        .spiffe_socket_path = null,
        .ca_pem_path = null,
        .oidc_jwks_path = null,
        .allow_private_network_issuer = false,
    };
    var cli: ?*dagger_client_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_open(&copts, &cli, &err));
    defer dagger_client_close(cli);

    var resp: dagger_bytes_t = .{ .data = null, .len = 0 };
    const q = "{zig_uds}";
    try std.testing.expectEqual(
        DAGGER_OK,
        dagger_execute_graphql(cli, q.ptr, q.len, null, &resp, &err),
    );
    defer dagger_bytes_free(&resp);
    try std.testing.expectEqualStrings("{\"data\":{\"zig_uds\":\"ok\"}}", resp.data.?[0..resp.len]);
    thr.join();
}

test "cabi fails closed on missing ca_path, omitted ca_path, and missing or non-json offline bundles" {
    var err: ?*dagger_error_t = null;
    const init_opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t),
        .flags = 0,
        .crypto_profile = CRYPTO_CNSA2_STRICT,
        .require_fips_post = build_options.fips_enabled,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_init(&init_opts, &err));

    // 1. Missing ca_path file on tls:// fails closed with DAGGER_ERR_IO
    const copts_missing_ca: dagger_client_options_t = .{
        .struct_size = @sizeOf(dagger_client_options_t),
        .flags = 0,
        .engine_uri = "tls://127.0.0.1:9?ca_path=/nonexistent/ckx-ca.pem",
        .spiffe_socket_path = null,
        .ca_pem_path = null,
        .oidc_jwks_path = null,
        .allow_private_network_issuer = false,
    };
    var cli: ?*dagger_client_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_open(&copts_missing_ca, &cli, &err));
    defer dagger_client_close(cli);

    var resp: dagger_bytes_t = .{ .data = null, .len = 0 };
    const q = "{version}";
    try std.testing.expectEqual(DAGGER_ERR_IO, dagger_execute_graphql(cli, q.ptr, q.len, null, &resp, &err));
    dagger_error_free(err);
    err = null;

    // 2. Omitted ca_path on tls:// fails closed with DAGGER_ERR_CRYPTO_POLICY_VIOLATION
    const copts_no_ca: dagger_client_options_t = .{
        .struct_size = @sizeOf(dagger_client_options_t),
        .flags = 0,
        .engine_uri = "tls://127.0.0.1:9",
        .spiffe_socket_path = null,
        .ca_pem_path = null,
        .oidc_jwks_path = null,
        .allow_private_network_issuer = false,
    };
    var cli2: ?*dagger_client_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_open(&copts_no_ca, &cli2, &err));
    defer dagger_client_close(cli2);
    try std.testing.expectEqual(
        DAGGER_ERR_CRYPTO_POLICY_VIOLATION,
        dagger_execute_graphql(cli2, q.ptr, q.len, null, &resp, &err),
    );
    dagger_error_free(err);
    err = null;

    // 3. Valid conformance fixture passes; missing or mismatched fails closed
    const valid_ref = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    const good_vopts: dagger_verify_options_t = .{
        .struct_size = @sizeOf(dagger_verify_options_t),
        .flags = 0,
        .artifact_digest_ref = valid_ref,
        .bundle_path = "../../../specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json",
        .trusted_root_path = "../../../specs/conformance/airgap-fixtures/trusted-root.json",
        .require_offline = true,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_verify_artifact(cli, &good_vopts, &err));

    var bad_vopts = good_vopts;
    bad_vopts.bundle_path = "/nonexistent/bundle.json";
    try std.testing.expectEqual(DAGGER_ERR_SLSA_UNVERIFIED, dagger_verify_artifact(cli, &bad_vopts, &err));
    dagger_error_free(err);
    err = null;

    bad_vopts = good_vopts;
    bad_vopts.trusted_root_path = "/nonexistent/trusted-root.json";
    try std.testing.expectEqual(DAGGER_ERR_SLSA_UNVERIFIED, dagger_verify_artifact(cli, &bad_vopts, &err));
    dagger_error_free(err);
    err = null;

    bad_vopts = good_vopts;
    bad_vopts.artifact_digest_ref = "registry.internal.corp/dagger/engine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    try std.testing.expectEqual(DAGGER_ERR_SLSA_UNVERIFIED, dagger_verify_artifact(cli, &bad_vopts, &err));
    dagger_error_free(err);
}

test "cabi dagger_verify_artifact verifies mldsa87 signed bundle file and rejects tamper" {
    var root_buf: [96]u8 = undefined;
    var bundle_buf: [96]u8 = undefined;
    const root_path = try testTmpPathZ(&root_buf, "/tmp/ckx-zig-cabi-root-{d}.json", .{c.getpid()});
    const bundle_path = try testTmpPathZ(&bundle_buf, "/tmp/ckx-zig-cabi-bundle-{d}.json", .{c.getpid()});
    defer {
        _ = c.unlink(root_path.ptr);
        _ = c.unlink(bundle_path.ptr);
    }

    const writeAll = struct {
        fn file(path: [:0]const u8, data: []const u8) !void {
            const fd = c.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, @as(c.mode_t, 0o644));
            if (fd < 0) return error.IoFailed;
            defer _ = c.close(fd);
            _ = c.write(fd, data.ptr, data.len);
        }
    }.file;

    var signer = try root.cnsa2_crypto.MlDsa87Signer.generate();
    defer signer.deinit();
    const vk_sha384 = root.sha384Hex(&signer.pk_bytes);
    const root_json = try std.fmt.allocPrint(
        alloc,
        "{{\"offlineOnly\":true,\"tufRequired\":false,\"tlogs\":[{{\"hashAlgorithm\":\"SHA2_384\"}}],\"trustedSigners\":[{{\"algorithm\":\"ML-DSA-87\",\"verifyingKeySha384\":\"{s}\"}}]}}",
        .{vk_sha384},
    );
    defer alloc.free(root_json);
    try writeAll(root_path, root_json);
    const digest_ref: [:0]const u8 =
        "registry.internal.corp/app@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    const payload_sha = root.sha384Hex("slsa-v1.0-predicate");
    const msg = try std.fmt.allocPrint(alloc, "{s}|{s}", .{ digest_ref, payload_sha });
    defer alloc.free(msg);
    const sig = try signer.signWithContext(alloc, msg, root.cnsa2_crypto.OFFLINE_BUNDLE_CONTEXT);
    defer alloc.free(sig);
    try std.testing.expectEqual(@as(usize, 4627), sig.len);
    const vk_hex = signer.verifyingKeyHex();
    const sig_hex = std.fmt.bytesToHex(sig[0..4627], .lower);

    const good_json = try std.fmt.allocPrint(
        alloc,
        "{{\"artifact_digest_ref\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"payload_sha384\":\"{s}\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ digest_ref, payload_sha, vk_hex, sig_hex },
    );
    defer alloc.free(good_json);
    try writeAll(bundle_path, good_json);

    var err: ?*dagger_error_t = null;
    const init_opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t),
        .flags = 0,
        .crypto_profile = CRYPTO_CNSA2_STRICT,
        .require_fips_post = build_options.fips_enabled,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_init(&init_opts, &err));

    const copts: dagger_client_options_t = .{
        .struct_size = @sizeOf(dagger_client_options_t),
        .flags = 0,
        .engine_uri = "unix:///tmp/unused-verify.sock",
        .spiffe_socket_path = null,
        .ca_pem_path = null,
        .oidc_jwks_path = null,
        .allow_private_network_issuer = false,
    };
    var cli: ?*dagger_client_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_open(&copts, &cli, &err));
    defer dagger_client_close(cli);

    const vopts: dagger_verify_options_t = .{
        .struct_size = @sizeOf(dagger_verify_options_t),
        .flags = 0,
        .artifact_digest_ref = digest_ref.ptr,
        .bundle_path = bundle_path.ptr,
        .trusted_root_path = root_path.ptr,
        .require_offline = true,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_verify_artifact(cli, &vopts, &err));

    // Tampered bundle must fail closed with DAGGER_ERR_SLSA_UNVERIFIED
    const bad_json = try std.fmt.allocPrint(
        alloc,
        "{{\"artifact_digest_ref\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"payload_sha384\":\"{s}\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ digest_ref, root.sha384Hex("evil"), vk_hex, sig_hex },
    );
    defer alloc.free(bad_json);
    try writeAll(bundle_path, bad_json);
    try std.testing.expectEqual(DAGGER_ERR_SLSA_UNVERIFIED, dagger_verify_artifact(cli, &vopts, &err));
    dagger_error_free(err);
    err = null;

    // Unpinned rogue ML-DSA-87 signer (valid signature, key absent from trustedSigners) must fail closed
    var rogue = try root.cnsa2_crypto.MlDsa87Signer.generate();
    defer rogue.deinit();
    const rogue_sig = try rogue.signWithContext(alloc, msg, root.cnsa2_crypto.OFFLINE_BUNDLE_CONTEXT);
    defer alloc.free(rogue_sig);
    try std.testing.expectEqual(@as(usize, 4627), rogue_sig.len);
    const rogue_vk_hex = rogue.verifyingKeyHex();
    const rogue_sig_hex = std.fmt.bytesToHex(rogue_sig[0..4627], .lower);
    const rogue_json = try std.fmt.allocPrint(
        alloc,
        "{{\"artifact_digest_ref\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"payload_sha384\":\"{s}\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ digest_ref, payload_sha, rogue_vk_hex, rogue_sig_hex },
    );
    defer alloc.free(rogue_json);
    try writeAll(bundle_path, rogue_json);
    try std.testing.expectEqual(DAGGER_ERR_SLSA_UNVERIFIED, dagger_verify_artifact(cli, &vopts, &err));
    dagger_error_free(err);
    err = null;

    // In non-FIPS debug mode, require_fips_post = true must fail closed
    if (!build_options.fips_enabled and builtin.mode == .debug) {
        const strict_init: dagger_init_options_t = .{
            .struct_size = @sizeOf(dagger_init_options_t),
            .flags = 0,
            .crypto_profile = CRYPTO_CNSA2_STRICT,
            .require_fips_post = true,
            .simulate_post_failure = false,
            .trusted_root_path = null,
        };
        try std.testing.expectEqual(DAGGER_ERR_FIPS_POST_FAILED, dagger_init(&strict_init, &err));
        dagger_error_free(err);
    }
}

test "cabi executes real strict cnsa2 tls:// graphql session over MLKEM1024 mTLS" {
    const pid = c.getpid();
    var p_bufs: [6][96]u8 = undefined;
    const ca_cert_p = try testTmpPathZ(&p_bufs[0], "/tmp/ckx-cabi-tls-{d}-ca.pem", .{pid});
    const ca_key_p = try testTmpPathZ(&p_bufs[1], "/tmp/ckx-cabi-tls-{d}-ca.key", .{pid});
    const srv_cert_p = try testTmpPathZ(&p_bufs[2], "/tmp/ckx-cabi-tls-{d}-srv.pem", .{pid});
    const srv_key_p = try testTmpPathZ(&p_bufs[3], "/tmp/ckx-cabi-tls-{d}-srv.key", .{pid});
    const cli_cert_p = try testTmpPathZ(&p_bufs[4], "/tmp/ckx-cabi-tls-{d}-cli.pem", .{pid});
    const cli_key_p = try testTmpPathZ(&p_bufs[5], "/tmp/ckx-cabi-tls-{d}-cli.key", .{pid});
    defer {
        for ([_][:0]const u8{ ca_cert_p, ca_key_p, srv_cert_p, srv_key_p, cli_cert_p, cli_key_p }) |p| {
            _ = c.unlink(p.ptr);
        }
    }

    const ca = try root.cnsa2_crypto.writeMlDsa87CertPemForTest(ca_cert_p, ca_key_p, "CKODEX CABI CA", null, true, null, null, 1);
    defer {
        root.cnsa2_crypto.ossl.X509_free(ca.cert);
        root.cnsa2_crypto.ossl.EVP_PKEY_free(ca.key);
    }
    const srv_m = try root.cnsa2_crypto.writeMlDsa87CertPemForTest(
        srv_cert_p,
        srv_key_p,
        "127.0.0.1",
        "spiffe://ckodex.internal/engines/protected-rw",
        false,
        ca.cert,
        ca.key,
        2,
    );
    defer {
        root.cnsa2_crypto.ossl.X509_free(srv_m.cert);
        root.cnsa2_crypto.ossl.EVP_PKEY_free(srv_m.key);
    }
    const cli_m = try root.cnsa2_crypto.writeMlDsa87CertPemForTest(
        cli_cert_p,
        cli_key_p,
        "cabi-client",
        "spiffe://ckodex.internal/ci/protected/main",
        false,
        ca.cert,
        ca.key,
        3,
    );
    defer {
        root.cnsa2_crypto.ossl.X509_free(cli_m.cert);
        root.cnsa2_crypto.ossl.EVP_PKEY_free(cli_m.key);
    }

    var srv_ctx = try root.cnsa2_crypto.Cnsa2TlsServerCtx.initFromFiles(
        alloc,
        ca_cert_p,
        srv_cert_p,
        srv_key_p,
        .strict,
        true,
    );
    defer srv_ctx.deinit();

    const listen_fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    try std.testing.expect(listen_fd >= 0);
    defer _ = c.close(listen_fd);
    const bind_addr: c.sockaddr.in = .{
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    try std.testing.expectEqual(@as(c_int, 0), c.bind(listen_fd, @ptrCast(&bind_addr), @sizeOf(c.sockaddr.in)));
    try std.testing.expectEqual(@as(c_int, 0), c.listen(listen_fd, 4));
    var bound: c.sockaddr.in = undefined;
    var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(@as(c_int, 0), c.getsockname(listen_fd, @ptrCast(&bound), &blen));
    const port = std.mem.bigToNative(u16, bound.port);

    const SrvCtx = struct {
        ctx: *root.cnsa2_crypto.Cnsa2TlsServerCtx,
        fd: c.fd_t,
        fn run(sctx: @This()) void {
            const conn = c.accept(sctx.fd, null, null);
            if (conn < 0) return;
            var tls = sctx.ctx.acceptFd(conn) catch {
                _ = c.close(conn);
                return;
            };
            defer tls.deinit();
            var buf: [2048]u8 = undefined;
            _ = tls.read(&buf) catch 0;
            const body = "{\"data\":{\"tls_cabi\":\"strict-cnsa2-ok\"}}";
            var resp_buf: [512]u8 = undefined;
            const resp = std.fmt.bufPrint(
                &resp_buf,
                "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ body.len, body },
            ) catch return;
            _ = tls.writeAll(resp) catch {};
        }
    };
    const thr = try std.Thread.spawn(.{}, SrvCtx.run, .{SrvCtx{ .ctx = &srv_ctx, .fd = listen_fd }});

    var err: ?*dagger_error_t = null;
    const init_opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t),
        .flags = 0,
        .crypto_profile = CRYPTO_CNSA2_STRICT,
        .require_fips_post = build_options.fips_enabled,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_init(&init_opts, &err));

    const tls_uri = try std.fmt.allocPrint(
        alloc,
        "tls://localhost:{d}?ca_path={s}&cert_path={s}&key_path={s}\x00",
        .{ port, ca_cert_p, cli_cert_p, cli_key_p },
    );
    defer alloc.free(tls_uri);
    const copts: dagger_client_options_t = .{
        .struct_size = @sizeOf(dagger_client_options_t),
        .flags = 0,
        .engine_uri = tls_uri[0 .. tls_uri.len - 1 :0].ptr,
        .spiffe_socket_path = null,
        .ca_pem_path = null,
        .oidc_jwks_path = null,
        .allow_private_network_issuer = false,
    };
    var cli: ?*dagger_client_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_open(&copts, &cli, &err));
    defer dagger_client_close(cli);

    var resp: dagger_bytes_t = .{ .data = null, .len = 0 };
    const q = "{tls_cabi}";
    try std.testing.expectEqual(DAGGER_OK, dagger_execute_graphql(cli, q.ptr, q.len, null, &resp, &err));
    defer dagger_bytes_free(&resp);
    try std.testing.expectEqualStrings("{\"data\":{\"tls_cabi\":\"strict-cnsa2-ok\"}}", resp.data.?[0..resp.len]);
    thr.join();
}

test "cabi adversarial null, struct_size, flags, double-free, and secret bounds with zero leaks" {
    var err: ?*dagger_error_t = null;

    // 1. Null options & wrong struct_size & unknown flags
    try std.testing.expectEqual(DAGGER_ERR_INVALID_ARG, dagger_init(null, &err));
    dagger_error_free(err);
    err = null;

    var init_opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t) - 1,
        .flags = 0,
        .crypto_profile = CRYPTO_CNSA2_STRICT,
        .require_fips_post = build_options.fips_enabled,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    try std.testing.expectEqual(DAGGER_ERR_STRUCT_SIZE, dagger_init(&init_opts, &err));
    dagger_error_free(err);
    err = null;

    init_opts.struct_size = @sizeOf(dagger_init_options_t);
    init_opts.flags = 1;
    try std.testing.expectEqual(DAGGER_ERR_UNKNOWN_FLAGS, dagger_init(&init_opts, &err));
    dagger_error_free(err);
    err = null;

    init_opts.flags = 0;
    try std.testing.expectEqual(DAGGER_OK, dagger_init(&init_opts, &err));

    // 2. Double dagger_bytes_free & null frees safely no-op
    var b = try allocBytes("zero-leak-test");
    dagger_bytes_free(&b);
    try std.testing.expectEqual(@as(?[*]const u8, null), b.data);
    try std.testing.expectEqual(@as(usize, 0), b.len);
    dagger_bytes_free(&b);
    dagger_bytes_free(null);
    dagger_client_close(null);
    dagger_handle_release(null);
    dagger_cancel_token_free(null);
    dagger_query_builder_free(null);
    dagger_scope_free(null);
    dagger_error_free(null);

    // 3. Oversized secret & null plaintext with non-zero length fail closed
    const copts: dagger_client_options_t = .{
        .struct_size = @sizeOf(dagger_client_options_t),
        .flags = 0,
        .engine_uri = "unix:///tmp/unused-adv.sock",
        .spiffe_socket_path = null,
        .ca_pem_path = null,
        .oidc_jwks_path = null,
        .allow_private_network_issuer = false,
    };
    var cli: ?*dagger_client_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_open(&copts, &cli, &err));
    defer dagger_client_close(cli);

    var h: ?*dagger_handle_t = null;
    const sopts_big: dagger_secret_options_t = .{
        .struct_size = @sizeOf(dagger_secret_options_t),
        .flags = 0,
        .provider_uri = "vault://secret/ci/big",
        .cache_key = null,
        .plaintext = null,
        .plaintext_len = root.SECRET_MAX_BYTES + 1,
    };
    try std.testing.expectEqual(DAGGER_ERR_SECRET_TOO_LARGE, dagger_client_set_secret(cli, &sopts_big, &h, &err));
    try std.testing.expectEqual(@as(?*dagger_handle_t, null), h);
    dagger_error_free(err);
    err = null;

    const sopts_null_nz: dagger_secret_options_t = .{
        .struct_size = @sizeOf(dagger_secret_options_t),
        .flags = 0,
        .provider_uri = "vault://secret/ci/null",
        .cache_key = null,
        .plaintext = null,
        .plaintext_len = 16,
    };
    try std.testing.expectEqual(DAGGER_ERR_INVALID_ARG, dagger_client_set_secret(cli, &sopts_null_nz, &h, &err));
    try std.testing.expectEqual(@as(?*dagger_handle_t, null), h);
    dagger_error_free(err);
    err = null;

    // 4. Zero-len with null plaintext succeeds
    const sopts_zero: dagger_secret_options_t = .{
        .struct_size = @sizeOf(dagger_secret_options_t),
        .flags = 0,
        .provider_uri = "vault://secret/ci/empty",
        .cache_key = null,
        .plaintext = null,
        .plaintext_len = 0,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_client_set_secret(cli, &sopts_zero, &h, &err));
    try std.testing.expect(h != null);
    dagger_handle_release(h);

    // 5. deriveScope leak check using std.testing.allocator
    const sopts: ls.dagger_scope_options_t = .{
        .struct_size = @sizeOf(ls.dagger_scope_options_t),
        .flags = 0,
        .lease_id = "adv-root",
        .scope_urn = "urn:ckx:scope:adv-root",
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
        .allowed_pool = ls.POOL_ISOLATED_PR_RO,
        .last_shutdown_cause = ls.CAUSE_NONE,
        .allow_network = false,
    };
    const root_scope = try ls.bootScope(std.testing.allocator, &sopts, "adv-root", "urn:ckx:scope:adv-root", "l", "p");
    defer root_scope.release();
    const bad_dopts: ls.dagger_scope_derive_options_t = .{
        .struct_size = @sizeOf(ls.dagger_scope_derive_options_t),
        .flags = 0,
        .child_lease_id = "adv-child",
        .child_scope_urn = "urn:ckx:scope:adv-child",
        .deadline_ms = 2000,
        .evidence_deadline_ms = 250,
        .budget_wall_ms = 2000,
        .budget_output_bytes = 1024,
        .budget_steps = 999,
        .budget_checkpoints = 1,
        .budget_branches = 1,
        .allowed_pool = ls.POOL_ISOLATED_PR_RO,
        .allow_network = false,
    };
    switch (ls.deriveScope(root_scope, &bad_dopts, "adv-child", "urn:ckx:scope:adv-child")) {
        .ok => |ch| {
            ch.release();
            return error.ExpectedBudgetRejection;
        },
        .err => |rc| try std.testing.expectEqual(DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED, rc),
    }
}

test "decodeChunkedBody rejects overflow, non-hex length, and missing trailer CRLF" {
    try std.testing.expectError(error.ChunkTooLarge, decodeChunkedBody("ffffffffffffffff\r\n"));
    try std.testing.expectError(error.MalformedChunk, decodeChunkedBody("+4\r\ntest\r\n0\r\n\r\n"));
    try std.testing.expectError(error.MalformedChunk, decodeChunkedBody("1_0\r\n0123456789abcdef\r\n0\r\n\r\n"));
    try std.testing.expectError(error.MalformedChunk, decodeChunkedBody("4\r\ntest\r\n0\r\n"));
    try std.testing.expectError(error.MalformedChunk, decodeChunkedBody("4\r\ntest\r\n0\r\n\r\ntrailing"));

    const with_trailer = "4\r\ntest\r\n0\r\nX-Trailer: ok\r\n\r\n";
    const decoded_tr = try decodeChunkedBody(with_trailer);
    defer alloc.free(decoded_tr);
    try std.testing.expectEqualStrings("test", decoded_tr);

    try std.testing.expect(isSuccessHttpStatus("HTTP/1.1 200 OK\r\nContent-Length: 0"));
    try std.testing.expect(isSuccessHttpStatus("HTTP/1.0 204\r\n"));
    try std.testing.expect(!isSuccessHttpStatus("HTTP/1.1 2000 OK\r\n"));
    try std.testing.expect(!isSuccessHttpStatus("HTTP/1.1 200x OK\r\n"));
    try std.testing.expect(!isSuccessHttpStatus("HTTP/1.1 302 Found\r\n"));
    try std.testing.expect(!(try hasChunkedTransferEncoding("HTTP/1.1 200 OK\r\nX-Note: transfer-encoding: chunked")));
    try std.testing.expect(try hasChunkedTransferEncoding("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked"));
    try std.testing.expectError(
        error.UnsupportedTransferEncoding,
        hasChunkedTransferEncoding("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked"),
    );
}

test "cabi query_builder validates GraphQL identifiers and builds escaped query" {
    var err: ?*dagger_error_t = null;
    var qb: ?*dagger_query_builder_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_query_builder_new(&qb, &err));
    defer dagger_query_builder_free(qb);

    try std.testing.expectEqual(DAGGER_ERR_INVALID_ARG, dagger_query_builder_select(qb, "evil} {", &err));
    dagger_error_free(err);
    err = null;
    try std.testing.expectEqual(DAGGER_ERR_INVALID_ARG, dagger_query_builder_select(qb, "123field", &err));
    dagger_error_free(err);
    err = null;

    try std.testing.expectEqual(DAGGER_OK, dagger_query_builder_select(qb, "container", &err));
    try std.testing.expectEqual(DAGGER_ERR_INVALID_ARG, dagger_query_builder_arg_str(qb, "bad-arg", "v", &err));
    dagger_error_free(err);
    err = null;

    try std.testing.expectEqual(DAGGER_OK, dagger_query_builder_select(qb, "from", &err));
    try std.testing.expectEqual(DAGGER_OK, dagger_query_builder_arg_str(qb, "address", "alpine\"3\n", &err));

    var out: dagger_bytes_t = .{ .data = null, .len = 0 };
    try std.testing.expectEqual(DAGGER_OK, dagger_query_builder_build(qb, &out, &err));
    defer dagger_bytes_free(&out);
    try std.testing.expectEqualStrings("{container{from(address:\"alpine\\\"3\\n\")}}", out.data.?[0..out.len]);
}

test "cabi loopback http, eval_async, drain_events, and execute_graphql_scoped" {
    const srv_fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    try std.testing.expect(srv_fd >= 0);
    defer _ = c.close(srv_fd);
    const bind_addr: c.sockaddr.in = .{
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    try std.testing.expectEqual(@as(c_int, 0), c.bind(srv_fd, @ptrCast(&bind_addr), @sizeOf(c.sockaddr.in)));
    try std.testing.expectEqual(@as(c_int, 0), c.listen(srv_fd, 8));
    var bound: c.sockaddr.in = undefined;
    var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(@as(c_int, 0), c.getsockname(srv_fd, @ptrCast(&bound), &blen));
    const port = std.mem.bigToNative(u16, bound.port);

    const LoopbackMock = struct {
        fd: c.fd_t,
        saw_lease_hdr: std.atomic.Value(bool) = .init(false),
        stop: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            while (!self.stop.load(.seq_cst)) {
                const conn = c.accept(self.fd, null, null);
                if (conn < 0) continue;
                defer _ = c.close(conn);
                if (self.stop.load(.seq_cst)) break;
                var req_buf: std.ArrayListUnmanaged(u8) = .empty;
                defer req_buf.deinit(alloc);
                var buf: [4096]u8 = undefined;
                while (req_buf.items.len < 65536) {
                    const n = c.recv(conn, &buf, buf.len, 0);
                    if (n <= 0) break;
                    req_buf.appendSlice(alloc, buf[0..@intCast(n)]) catch break;
                    if (std.mem.indexOf(u8, req_buf.items, "\r\n\r\n")) |sep| {
                        const has_body = std.mem.indexOfScalar(u8, req_buf.items[sep + 4 ..], '}') != null;
                        if (has_body) break;
                    }
                }
                const req = req_buf.items;
                if (std.mem.indexOf(u8, req, "x-ckx-lease-id: cabi-scope-1") != null and
                    std.mem.indexOf(u8, req, "x-ckx-lease-token: ") != null and
                    std.mem.indexOf(u8, req, "traceparent: 00-") != null)
                {
                    self.saw_lease_hdr.store(true, .seq_cst);
                }
                const resp =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"data\":{\"loop\":\"ok!\"}}";
                _ = sendNoSigpipe(conn, resp);
            }
        }
    };
    var mock = LoopbackMock{ .fd = srv_fd };
    const thr = try std.Thread.spawn(.{}, LoopbackMock.run, .{&mock});
    defer {
        mock.stop.store(true, .seq_cst);
        const w = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (w >= 0) {
            const addr: c.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            _ = c.connect(w, @ptrCast(&addr), @sizeOf(c.sockaddr.in));
            _ = c.close(w);
        }
        thr.join();
    }

    var err: ?*dagger_error_t = null;
    const init_opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t),
        .flags = 0,
        .crypto_profile = CRYPTO_CNSA2_STRICT,
        .require_fips_post = build_options.fips_enabled,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_init(&init_opts, &err));

    const env_c = struct {
        extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
        extern "c" fn unsetenv(name: [*:0]const u8) c_int;
    };
    _ = env_c.setenv("DAGGER_SESSION_TOKEN", "unit-test-loopback-fixture", 1);
    defer _ = env_c.unsetenv("DAGGER_SESSION_TOKEN");

    var uri_buf: [64]u8 = undefined;
    const uri_z = try testTmpPathZ(&uri_buf, "http://127.0.0.1:{d}/query", .{port});
    const copts: dagger_client_options_t = .{
        .struct_size = @sizeOf(dagger_client_options_t),
        .flags = 0,
        .engine_uri = uri_z.ptr,
        .spiffe_socket_path = null,
        .ca_pem_path = null,
        .oidc_jwks_path = null,
        .allow_private_network_issuer = false,
    };
    var cli: ?*dagger_client_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_open(&copts, &cli, &err));
    defer dagger_client_close(cli);

    // 1. Plain loopback http:// execute_graphql
    var resp: dagger_bytes_t = .{ .data = null, .len = 0 };
    const q = "{loop}";
    try std.testing.expectEqual(DAGGER_OK, dagger_execute_graphql(cli, q.ptr, q.len, null, &resp, &err));
    defer dagger_bytes_free(&resp);
    try std.testing.expectEqualStrings("{\"data\":{\"loop\":\"ok!\"}}", resp.data.?[0..resp.len]);

    // 2. eval_async + poll_fd + drain_events
    const CbState = struct {
        logged: bool = false,
        completed_status: c_int = -1,
        fn onLog(ud: ?*anyopaque, _: ?[*]const u8, len: usize) callconv(.c) void {
            const st: *@This() = @ptrCast(@alignCast(ud orelse return));
            st.logged = len > 0;
        }
        fn onComplete(ud: ?*anyopaque, status: c_int, res: dagger_bytes_t, _: ?*dagger_error_t) callconv(.c) void {
            const st: *@This() = @ptrCast(@alignCast(ud orelse return));
            st.completed_status = if (res.len > 0) status else -2;
        }
    };
    var cb_state = CbState{};
    try std.testing.expectEqual(
        DAGGER_OK,
        dagger_eval_async(cli, q.ptr, q.len, null, CbState.onComplete, CbState.onLog, &cb_state, &err),
    );
    try std.testing.expect(cb_state.logged);
    try std.testing.expectEqual(DAGGER_OK, cb_state.completed_status);

    var pfd = [_]c.pollfd{.{ .fd = dagger_client_poll_fd(cli), .events = c.POLL.IN, .revents = 0 }};
    try std.testing.expect(c.poll(&pfd, 1, 50) > 0);
    var evs: [4]dagger_event_t = undefined;
    var ev_count: usize = 0;
    try std.testing.expectEqual(DAGGER_OK, dagger_client_drain_events(cli, &evs, evs.len, &ev_count, &err));
    try std.testing.expectEqual(@as(usize, 1), ev_count);
    defer dagger_bytes_free(&evs[0].payload);
    try std.testing.expectEqual(DAGGER_OK, evs[0].status);
    try std.testing.expectEqualStrings("{\"data\":{\"loop\":\"ok!\"}}", evs[0].payload.data.?[0..evs[0].payload.len]);

    // Cancelled token path for eval_async
    var ctok: ?*dagger_cancel_token_t = null;
    try std.testing.expectEqual(DAGGER_OK, dagger_cancel_token_new(&ctok, &err));
    defer dagger_cancel_token_free(ctok);
    dagger_cancel_token_cancel(ctok);
    try std.testing.expectEqual(
        DAGGER_ERR_CANCELLED,
        dagger_eval_async(cli, q.ptr, q.len, ctok, null, null, null, &err),
    );

    // 3. execute_graphql_scoped active + cancelled receipt + double-shutdown guard
    const sopts: ls.dagger_scope_options_t = .{
        .struct_size = @sizeOf(ls.dagger_scope_options_t),
        .flags = 0,
        .lease_id = "cabi-scope-1",
        .scope_urn = "urn:ckx:scope:cabi-1",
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
        .allowed_pool = ls.POOL_ISOLATED_PR_RO,
        .last_shutdown_cause = ls.CAUSE_NONE,
        .allow_network = true,
    };
    var scope: ?*ls.ScopeNode = null;
    var ready_receipt: dagger_bytes_t = .{ .data = null, .len = 0 };
    try std.testing.expectEqual(DAGGER_OK, dagger_scope_boot(&sopts, &scope, &ready_receipt, &err));
    defer dagger_bytes_free(&ready_receipt);
    defer dagger_scope_free(scope);

    var sresp: dagger_bytes_t = .{ .data = null, .len = 0 };
    var creceipt: dagger_bytes_t = .{ .data = null, .len = 0 };
    try std.testing.expectEqual(
        DAGGER_OK,
        dagger_execute_graphql_scoped(cli, scope, q.ptr, q.len, &sresp, &creceipt, &err),
    );
    defer dagger_bytes_free(&sresp);
    try std.testing.expectEqualStrings("{\"data\":{\"loop\":\"ok!\"}}", sresp.data.?[0..sresp.len]);
    try std.testing.expect(mock.saw_lease_hdr.load(.seq_cst));

    try std.testing.expectEqual(DAGGER_OK, dagger_scope_cancel(scope, ls.CAUSE_SHUTDOWN, ls.LEVEL_SOFT, null, &err));
    try std.testing.expectEqual(
        DAGGER_ERR_CANCELLED,
        dagger_execute_graphql_scoped(cli, scope, q.ptr, q.len, &sresp, &creceipt, &err),
    );
    defer dagger_bytes_free(&creceipt);
    dagger_error_free(err);
    err = null;
    try std.testing.expect(creceipt.len > 0);
    try std.testing.expect(std.mem.indexOf(u8, creceipt.data.?[0..creceipt.len], "\"receipt_kind\":\"cancelled_action\"") != null);

    const sd_opts: ls.dagger_scope_shutdown_options_t = .{
        .struct_size = @sizeOf(ls.dagger_scope_shutdown_options_t),
        .flags = 0,
        .shutdown_deadline_ms = 1000,
        .settle_ms = 100,
        .cancel_ms = 100,
        .abort_ms = 100,
        .finalize_ms = 100,
        .release_ms = 100,
    };
    var sd_rcpt: dagger_bytes_t = .{ .data = null, .len = 0 };
    try std.testing.expectEqual(DAGGER_OK, dagger_scope_shutdown(scope, &sd_opts, &sd_rcpt, &err));
    dagger_bytes_free(&sd_rcpt);
    try std.testing.expectEqual(DAGGER_ERR_SCOPE_DRAINING, dagger_scope_shutdown(scope, &sd_opts, &sd_rcpt, &err));
    dagger_error_free(err);
}

test "appendJsonEscaped escapes all RFC 8259 control characters" {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(alloc);
    const input = "a\"b\\c\x00\x08\x0c\n\r\t\x1f";
    try appendJsonEscaped(&buf, input);
    try std.testing.expectEqualStrings(
        "\"a\\\"b\\\\c\\u0000\\b\\f\\n\\r\\t\\u001f\"",
        buf.items,
    );
}

test "cabi enforces HTTP header cap, strict Content-Length framing, and rejects CR/LF/NUL injection" {
    // 1. parseHttpResponseFraming rejects duplicate/conflicting CL, non-digit CL, and TE+CL
    try std.testing.expectError(
        error.MalformedHttp,
        parseHttpResponseFraming("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4"),
    );
    try std.testing.expectError(
        error.MalformedHttp,
        parseHttpResponseFraming("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 9"),
    );
    try std.testing.expectError(
        error.MalformedHttp,
        parseHttpResponseFraming("HTTP/1.1 200 OK\r\nContent-Length: +4"),
    );
    try std.testing.expectError(
        error.MalformedHttp,
        parseHttpResponseFraming("HTTP/1.1 200 OK\r\nContent-Length: 1_0"),
    );
    try std.testing.expectError(
        error.MalformedHttp,
        parseHttpResponseFraming("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4"),
    );
    const ok_fr = try parseHttpResponseFraming("HTTP/1.1 200 OK\r\nContent-Length: 42");
    try std.testing.expect(!ok_fr.is_chunked);
    try std.testing.expectEqual(@as(?usize, 42), ok_fr.content_length);

    // 2. buildGraphqlHttpRequest rejects embedded CR/LF/NUL in host, path, and WireScopeHeaders
    try std.testing.expectError(
        error.InvalidHeaderValue,
        buildGraphqlHttpRequest("127.0.0.1\r\nX-Evil: 1", "/query", "{version}", null, false),
    );
    try std.testing.expectError(
        error.InvalidHeaderValue,
        buildGraphqlHttpRequest("127.0.0.1:8080", "/query\nX-Evil: 1", "{version}", null, false),
    );
    try std.testing.expectError(
        error.InvalidHeaderValue,
        buildGraphqlHttpRequest("127.0.0.1:8080", "/query\x00evil", "{version}", null, false),
    );
    const bad_wh_lease = ls.WireScopeHeaders{
        .traceparent = try alloc.dupe(u8, "00-00000000000000000000000000000001-0000000000000001-01"),
        .lease_id = try alloc.dupe(u8, "lease\r\nX-Evil: 1"),
        .deadline_remaining_ms = 1000,
        .lease_token_b64 = try alloc.dupe(u8, "dG9r"),
    };
    defer {
        alloc.free(bad_wh_lease.traceparent);
        alloc.free(bad_wh_lease.lease_id);
        alloc.free(bad_wh_lease.lease_token_b64);
    }
    try std.testing.expectError(
        error.InvalidHeaderValue,
        buildGraphqlHttpRequest("127.0.0.1:8080", "/query", "{version}", &bad_wh_lease, false),
    );

    const bad_wh_tp = ls.WireScopeHeaders{
        .traceparent = try alloc.dupe(u8, "00-abc\nX-Evil: 1"),
        .lease_id = try alloc.dupe(u8, "ok-lease"),
        .deadline_remaining_ms = 1000,
        .lease_token_b64 = try alloc.dupe(u8, "dG9r"),
    };
    defer {
        alloc.free(bad_wh_tp.traceparent);
        alloc.free(bad_wh_tp.lease_id);
        alloc.free(bad_wh_tp.lease_token_b64);
    }
    try std.testing.expectError(
        error.InvalidHeaderValue,
        buildGraphqlHttpRequest("127.0.0.1:8080", "/query", "{version}", &bad_wh_tp, false),
    );

    const bad_wh_tok = ls.WireScopeHeaders{
        .traceparent = try alloc.dupe(u8, "00-00000000000000000000000000000001-0000000000000001-01"),
        .lease_id = try alloc.dupe(u8, "ok-lease"),
        .deadline_remaining_ms = 1000,
        .lease_token_b64 = try alloc.dupe(u8, "tok\x00bad"),
    };
    defer {
        alloc.free(bad_wh_tok.traceparent);
        alloc.free(bad_wh_tok.lease_id);
        alloc.free(bad_wh_tok.lease_token_b64);
    }
    try std.testing.expectError(
        error.InvalidHeaderValue,
        buildGraphqlHttpRequest("127.0.0.1:8080", "/query", "{version}", &bad_wh_tok, false),
    );

    // 3. dagger_scope_boot rejects embedded and trailing CR/LF in lease_id
    var err: ?*dagger_error_t = null;
    const init_opts: dagger_init_options_t = .{
        .struct_size = @sizeOf(dagger_init_options_t),
        .flags = 0,
        .crypto_profile = CRYPTO_CNSA2_STRICT,
        .require_fips_post = build_options.fips_enabled,
        .simulate_post_failure = false,
        .trusted_root_path = null,
    };
    try std.testing.expectEqual(DAGGER_OK, dagger_init(&init_opts, &err));
    const bad_sopts: ls.dagger_scope_options_t = .{
        .struct_size = @sizeOf(ls.dagger_scope_options_t),
        .flags = 0,
        .lease_id = "lease-1\r\nX-Injected: 1",
        .scope_urn = "urn:ckx:scope:bad",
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
        .allowed_pool = ls.POOL_ISOLATED_PR_RO,
        .last_shutdown_cause = ls.CAUSE_NONE,
        .allow_network = false,
    };
    var sc: ?*ls.ScopeNode = null;
    try std.testing.expectEqual(DAGGER_ERR_INVALID_ARG, dagger_scope_boot(&bad_sopts, &sc, null, &err));
    dagger_error_free(err);
    err = null;

    var trail_sopts = bad_sopts;
    trail_sopts.lease_id = "lease-1\n";
    try std.testing.expectEqual(DAGGER_ERR_INVALID_ARG, dagger_scope_boot(&trail_sopts, &sc, null, &err));
    dagger_error_free(err);
    err = null;

    // 4. executeHttp1OnWire rejects oversized header block (> 64 KiB) before \r\n\r\n
    var fds: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
    var stop_writer = std.atomic.Value(bool).init(false);
    const OversizedCtx = struct {
        fd: c.fd_t,
        stop: *const std.atomic.Value(bool),
        fn run(ctx: @This()) void {
            defer _ = c.close(ctx.fd);
            var req_buf: [2048]u8 = undefined;
            _ = c.recv(ctx.fd, &req_buf, req_buf.len, 0);
            const hdr = "HTTP/1.1 200 OK\r\nX-Pad: ";
            _ = sendNoSigpipe(ctx.fd, hdr);
            var pad: [4096]u8 = undefined;
            @memset(&pad, 'a');
            var sent: usize = 0;
            while (!ctx.stop.load(.seq_cst) and sent < MAX_HTTP_HEADER_BYTES + 8192) : (sent += pad.len) {
                if (sendNoSigpipe(ctx.fd, &pad) <= 0) break;
            }
            if (!ctx.stop.load(.seq_cst)) {
                _ = sendNoSigpipe(ctx.fd, "\r\n\r\n");
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, OversizedCtx.run, .{OversizedCtx{ .fd = fds[1], .stop = &stop_writer }});
    const res = executeHttp1OnFd(fds[0], "dagger.local", "/query", "{version}", null, false);
    stop_writer.store(true, .seq_cst);
    _ = c.close(fds[0]);
    thr.join();
    try std.testing.expectError(error.HeadersTooLarge, res);
}

test "parseHttpResponseFraming rejects empty and trailing-comma Transfer-Encoding" {
    const empty_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n";
    try std.testing.expectError(error.MalformedHttp, parseHttpResponseFraming(empty_te));

    const trailing_comma_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\n";
    try std.testing.expectError(error.MalformedHttp, parseHttpResponseFraming(trailing_comma_te));
}
