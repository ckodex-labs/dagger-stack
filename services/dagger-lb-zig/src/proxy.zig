const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const lb = @import("root.zig");
const merkle = @import("merkle.zig");
const cnsa2 = @import("cnsa2_crypto");

pub const LB_AUDIT_CONTEXT = "ckodex.dagger-lb.audit.v1";

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_GATE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_INFLIGHT: usize = 256;
const MAX_RETAINED_AUDIT_RECORDS: usize = 1024;

fn setSocketTimeouts(fd: c.fd_t, secs: i64) void {
    const tv: c.timeval = .{ .sec = @intCast(secs), .usec = 0 };
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.RCVTIMEO, &tv, @sizeOf(c.timeval));
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.SNDTIMEO, &tv, @sizeOf(c.timeval));
    if (builtin.os.tag == .macos) {
        const one: c_int = 1;
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
}

fn sendNoSigpipe(fd: c.fd_t, data: []const u8) void {
    const flags: u32 = if (builtin.os.tag == .linux) c.MSG.NOSIGNAL else 0;
    var sent: usize = 0;
    while (sent < data.len) {
        const n = c.send(fd, data.ptr + sent, data.len - sent, flags);
        if (n <= 0) return;
        sent += @intCast(n);
    }
}

pub const TlsConfig = struct {
    ca_path: [:0]const u8,
    cert_path: [:0]const u8,
    key_path: [:0]const u8,
    profile: cnsa2.Cnsa2Profile = .strict,
    require_client_auth: bool = true,
};

pub const UpstreamTlsConfig = struct {
    ca_path: [:0]const u8,
    cert_path: [:0]const u8,
    key_path: [:0]const u8,
    profile: cnsa2.Cnsa2Profile = .strict,
    server_name_override: ?[:0]const u8 = null,
};

pub const GovernanceConfig = struct {
    gate_addr: ?[]const u8 = null,
    upstream_tls: ?UpstreamTlsConfig = null,
    svid_reload_secs: u64 = 0,
    upstream_timeout_secs: i64 = 3600,
    h2_idle_timeout_secs: i64 = 3600,
};

pub const HTTP2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const SignedAuditRecord = struct {
    json_line: []u8,
    signature: []u8,
    verifying_key_hex: [5184]u8,
};

const SpinLock = struct {
    state: std.atomic.Value(bool) = .init(false),

    fn lock(self: *SpinLock) void {
        while (self.state.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlock(self: *SpinLock) void {
        self.state.store(false, .release);
    }
};

const HttpRequest = struct {
    method: []const u8,
    path: []const u8,
    headers_raw: []const u8,
    body: []const u8,

    fn header(self: HttpRequest, target_name: []const u8) ?[]const u8 {
        var lines = std.mem.splitSequence(u8, self.headers_raw, "\r\n");
        _ = lines.next(); // request line
        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const k = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(k, target_name)) {
                return std.mem.trim(u8, line[colon + 1 ..], " \t");
            }
        }
        return null;
    }
};

pub const DaggerLoadBalancerServer = struct {
    allocator: std.mem.Allocator,
    srv_fd: c.fd_t,
    bind_ip_be: u32,
    port: u16,
    stop: std.atomic.Value(bool),
    mu: SpinLock,
    router: *lb.RendezvousRouter,
    tls_cfg: ?TlsConfig,
    tls_ctx: ?cnsa2.Cnsa2TlsServerCtx,
    gov_cfg: GovernanceConfig,
    last_svid_check_s: i64,
    last_svid_mtime_s: i64,
    signer: cnsa2.MlDsa87Signer,
    recorder: merkle.MerkleFlightRecorder,
    audit_leaves: std.ArrayList([]u8),
    signed_records: std.ArrayList(SignedAuditRecord),
    inflight: std.atomic.Value(usize),
    thread: ?std.Thread,

    pub fn initStart(
        allocator: std.mem.Allocator,
        router: *lb.RendezvousRouter,
    ) !*DaggerLoadBalancerServer {
        return initStartGoverned(
            allocator,
            std.mem.nativeToBig(u32, 0x7f000001),
            0,
            router,
            null,
            .{},
        );
    }

    pub fn initStartTls(
        allocator: std.mem.Allocator,
        router: *lb.RendezvousRouter,
        tls_cfg: TlsConfig,
    ) !*DaggerLoadBalancerServer {
        return initStartGoverned(
            allocator,
            std.mem.nativeToBig(u32, 0x7f000001),
            0,
            router,
            tls_cfg,
            .{},
        );
    }

    pub fn initStartGoverned(
        allocator: std.mem.Allocator,
        bind_ip_be: u32,
        bind_port: u16,
        router: *lb.RendezvousRouter,
        tls_cfg_opt: ?TlsConfig,
        gov_cfg: GovernanceConfig,
    ) !*DaggerLoadBalancerServer {
        var tls_ctx_opt: ?cnsa2.Cnsa2TlsServerCtx = null;
        var initial_mtime: i64 = 0;
        if (tls_cfg_opt) |tls_cfg| {
            tls_ctx_opt = try cnsa2.Cnsa2TlsServerCtx.initFromFiles(
                allocator,
                tls_cfg.ca_path,
                tls_cfg.cert_path,
                tls_cfg.key_path,
                tls_cfg.profile,
                tls_cfg.require_client_auth,
            );
            initial_mtime = fileMtimeSum(tls_cfg.ca_path, tls_cfg.cert_path, tls_cfg.key_path);
        }
        errdefer if (tls_ctx_opt) |*ctx| ctx.deinit();

        var signer = try cnsa2.MlDsa87Signer.generate();
        errdefer signer.deinit();

        const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (fd < 0) return error.SocketFailed;
        errdefer _ = c.close(fd);

        var reuse: c_int = 1;
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, &reuse, @sizeOf(c_int));

        const bind_addr: c.sockaddr.in = .{
            .port = std.mem.nativeToBig(u16, bind_port),
            .addr = bind_ip_be,
        };
        if (c.bind(fd, @ptrCast(&bind_addr), @sizeOf(c.sockaddr.in)) != 0) {
            return error.BindFailed;
        }
        if (c.listen(fd, 64) != 0) {
            return error.ListenFailed;
        }

        var bound: c.sockaddr.in = undefined;
        var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
        if (c.getsockname(fd, @ptrCast(&bound), &blen) != 0) {
            return error.GetsocknameFailed;
        }

        const self = try allocator.create(DaggerLoadBalancerServer);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .srv_fd = fd,
            .bind_ip_be = bind_ip_be,
            .port = std.mem.bigToNative(u16, bound.port),
            .stop = .init(false),
            .mu = .{},
            .router = router,
            .tls_cfg = tls_cfg_opt,
            .tls_ctx = tls_ctx_opt,
            .gov_cfg = gov_cfg,
            .last_svid_check_s = nowUnixS(),
            .last_svid_mtime_s = initial_mtime,
            .signer = signer,
            .recorder = merkle.MerkleFlightRecorder.init(allocator),
            .audit_leaves = .empty,
            .signed_records = .empty,
            .inflight = .init(0),
            .thread = null,
        };
        self.thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    fn maybeReloadSvid(self: *DaggerLoadBalancerServer) void {
        if (self.gov_cfg.svid_reload_secs == 0) return;
        const tls_cfg = self.tls_cfg orelse return;
        const now = nowUnixS();
        if (now - self.last_svid_check_s < @as(i64, @intCast(self.gov_cfg.svid_reload_secs))) return;
        self.last_svid_check_s = now;

        const mtime_sum = fileMtimeSum(tls_cfg.ca_path, tls_cfg.cert_path, tls_cfg.key_path);
        if (mtime_sum == self.last_svid_mtime_s) return;

        var fresh = cnsa2.Cnsa2TlsServerCtx.initFromFiles(
            self.allocator,
            tls_cfg.ca_path,
            tls_cfg.cert_path,
            tls_cfg.key_path,
            tls_cfg.profile,
            tls_cfg.require_client_auth,
        ) catch return; // Fail closed: retain last-good TLS context on invalid rotation.

        self.mu.lock();
        if (self.tls_ctx) |*old| old.deinit();
        self.tls_ctx = fresh;
        self.last_svid_mtime_s = mtime_sum;
        self.mu.unlock();
        _ = &fresh;
    }

    pub fn shutdown(self: *DaggerLoadBalancerServer) void {
        self.stop.store(true, .seq_cst);
        // Self-wake loopback dial so accept() unblocks cleanly on Darwin & Linux
        const wake_fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (wake_fd >= 0) {
            const addr: c.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, self.port),
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            _ = c.connect(wake_fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in));
            _ = c.close(wake_fd);
        }
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        var wait_ticks: usize = 0;
        while (self.inflight.load(.seq_cst) > 0 and wait_ticks < 500) : (wait_ticks += 1) {
            const ts: c.timespec = .{ .sec = 0, .nsec = 10_000_000 };
            _ = c.nanosleep(&ts, null);
        }
        _ = c.close(self.srv_fd);
        if (self.tls_ctx) |*ctx| ctx.deinit();
        self.signer.deinit();
        for (self.audit_leaves.items) |leaf| {
            self.allocator.free(leaf);
        }
        self.audit_leaves.deinit(self.allocator);
        for (self.signed_records.items) |rec| {
            self.allocator.free(rec.json_line);
            self.allocator.free(rec.signature);
        }
        self.signed_records.deinit(self.allocator);
        self.recorder.deinit();
        self.allocator.destroy(self);
    }

    pub fn auditCount(self: *DaggerLoadBalancerServer) usize {
        self.mu.lock();
        defer self.mu.unlock();
        return self.recorder.count();
    }

    pub fn auditRootHex(self: *DaggerLoadBalancerServer) [96]u8 {
        self.mu.lock();
        defer self.mu.unlock();
        return self.recorder.rootHex();
    }

    pub fn auditProof(self: *DaggerLoadBalancerServer, index: usize) !struct {
        proof: merkle.MerkleInclusionProof,
        leaf: []const u8,
        json_line: []const u8,
        signature: []const u8,
        verifying_key_bytes: [2592]u8,
    } {
        self.mu.lock();
        defer self.mu.unlock();
        const proof = try self.recorder.inclusionProof(index);
        const rec = self.signed_records.items[index];
        return .{
            .proof = proof,
            .leaf = self.audit_leaves.items[index],
            .json_line = rec.json_line,
            .signature = rec.signature,
            .verifying_key_bytes = self.signer.pk_bytes,
        };
    }

    fn recordAudit(
        self: *DaggerLoadBalancerServer,
        spiffe_id: []const u8,
        session_uuid: []const u8,
        pool: lb.EnginePool,
        engine_id: []const u8,
        verdict: []const u8,
    ) void {
        const line = lb.formatAu12Json(
            self.allocator,
            spiffe_id,
            session_uuid,
            pool,
            engine_id,
            verdict,
        ) catch return;
        const sig = self.signer.signWithContext(self.allocator, line, LB_AUDIT_CONTEXT) catch {
            self.allocator.free(line);
            return;
        };
        const vk_hex = self.signer.verifyingKeyHex();
        var digest: [48]u8 = undefined;
        std.crypto.hash.sha2.Sha384.hash(line, &digest, .{});
        const payload_sha384 = std.fmt.bytesToHex(digest, .lower);
        const sig_hex = std.fmt.bytesToHex(sig[0..4627], .lower);
        const leaf = std.fmt.allocPrint(
            self.allocator,
            "{s}|{s}|{s}",
            .{ payload_sha384, vk_hex, sig_hex },
        ) catch {
            self.allocator.free(line);
            self.allocator.free(sig);
            return;
        };

        self.mu.lock();
        defer self.mu.unlock();
        _ = self.recorder.append(leaf) catch {
            self.allocator.free(line);
            self.allocator.free(sig);
            self.allocator.free(leaf);
            return;
        };
        if (self.audit_leaves.items.len >= MAX_RETAINED_AUDIT_RECORDS) {
            const old_leaf = self.audit_leaves.orderedRemove(0);
            self.allocator.free(old_leaf);
        }
        self.audit_leaves.append(self.allocator, leaf) catch {
            self.allocator.free(leaf);
        };
        if (self.signed_records.items.len >= MAX_RETAINED_AUDIT_RECORDS) {
            const old_rec = self.signed_records.orderedRemove(0);
            self.allocator.free(old_rec.json_line);
            self.allocator.free(old_rec.signature);
        }
        self.signed_records.append(self.allocator, .{
            .json_line = line,
            .signature = sig,
            .verifying_key_hex = vk_hex,
        }) catch {
            self.allocator.free(line);
            self.allocator.free(sig);
        };
    }

    const ConnTask = struct {
        server: *DaggerLoadBalancerServer,
        client_fd: c.fd_t,
    };

    fn handleConnectionWorker(task: ConnTask) void {
        const self = task.server;
        const client_fd = task.client_fd;
        defer _ = self.inflight.fetchSub(1, .seq_cst);
        setSocketTimeouts(client_fd, 15);
        if (self.tls_ctx) |*ctx| {
            var tls_stream = ctx.acceptFd(client_fd) catch {
                _ = c.close(client_fd);
                return;
            };
            defer tls_stream.deinit();
            setSocketTimeouts(client_fd, self.gov_cfg.upstream_timeout_secs);
            var io: ClientIo = .{ .tls = &tls_stream };
            self.handleStream(&io, tls_stream.peer_spiffe_id);
        } else {
            defer _ = c.close(client_fd);
            setSocketTimeouts(client_fd, self.gov_cfg.upstream_timeout_secs);
            var io: ClientIo = .{ .raw = client_fd };
            self.handleStream(&io, null);
        }
    }

    fn acceptLoop(self: *DaggerLoadBalancerServer) void {
        while (!self.stop.load(.seq_cst)) {
            const client_fd = c.accept(self.srv_fd, null, null);
            if (client_fd < 0) continue;
            if (self.stop.load(.seq_cst)) {
                _ = c.close(client_fd);
                break;
            }
            if (self.inflight.load(.seq_cst) == 0) {
                self.maybeReloadSvid();
            }
            const prev = self.inflight.fetchAdd(1, .seq_cst);
            if (prev >= MAX_INFLIGHT) {
                _ = self.inflight.fetchSub(1, .seq_cst);
                setSocketTimeouts(client_fd, 5);
                writeSimpleResponse(client_fd, "503 Service Unavailable", "{\"error\":\"concurrency ceiling reached\"}", &.{});
                _ = c.close(client_fd);
                continue;
            }
            const thr = std.Thread.spawn(.{}, handleConnectionWorker, .{ConnTask{
                .server = self,
                .client_fd = client_fd,
            }}) catch {
                _ = self.inflight.fetchSub(1, .seq_cst);
                _ = c.close(client_fd);
                continue;
            };
            thr.detach();
        }
    }

    fn handleStream(
        self: *DaggerLoadBalancerServer,
        io: *ClientIo,
        mtls_peer_spiffe: ?[]const u8,
    ) void {
        var buf = self.allocator.alloc(u8, MAX_HEADER_BYTES) catch return;
        defer self.allocator.free(buf);
        var total: usize = 0;
        var header_end: ?usize = null;

        while (total < buf.len) {
            const n = io.recvSome(buf[total..]);
            if (n <= 0) break;
            total += @intCast(n);
            if (total >= HTTP2_PREFACE.len and std.mem.eql(u8, buf[0..HTTP2_PREFACE.len], HTTP2_PREFACE)) {
                self.handleH2Stream(io, buf[0..total], mtls_peer_spiffe);
                return;
            }
            if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n")) |pos| {
                header_end = pos;
                break;
            }
        }
        const hend = header_end orelse {
            writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"malformed http\"}");
            return;
        };

        const headers_raw = buf[0..hend];
        // Reject bare LF or bare CR anywhere inside HTTP/1.1 header block (request smuggling defense).
        for (headers_raw, 0..) |ch, idx| {
            if (ch == '\r') {
                if (idx + 1 >= headers_raw.len or headers_raw[idx + 1] != '\n') {
                    writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"bare CR header injection rejected\"}");
                    return;
                }
            } else if (ch == '\n') {
                if (idx == 0 or headers_raw[idx - 1] != '\r') {
                    writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"bare LF header injection rejected\"}");
                    return;
                }
            }
        }
        const first_line_end = std.mem.indexOf(u8, headers_raw, "\r\n") orelse hend;
        const req_line = headers_raw[0..first_line_end];
        var parts = std.mem.splitScalar(u8, req_line, ' ');
        const method = parts.next() orelse "GET";
        const path = parts.next() orelse "/";
        if (std.mem.indexOfAny(u8, method, "\r\n") != null or std.mem.indexOfAny(u8, path, "\r\n") != null) {
            writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"CRLF injection rejected\"}");
            return;
        }

        const pre_req: HttpRequest = .{
            .method = method,
            .path = path,
            .headers_raw = headers_raw,
            .body = buf[hend + 4 .. total],
        };

        var has_te = false;
        var parsed_cl: ?usize = null;
        {
            var h_it = std.mem.splitSequence(u8, headers_raw, "\r\n");
            _ = h_it.next();
            while (h_it.next()) |line| {
                const colon = std.mem.indexOfScalar(u8, line, ':') orelse {
                    writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"malformed header line\"}");
                    return;
                };
                const raw_name = line[0..colon];
                if (raw_name.len == 0) {
                    writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"empty header name\"}");
                    return;
                }
                for (raw_name) |nb| {
                    if (nb <= 0x20 or nb == 0x7f) {
                        writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"invalid whitespace or control char in header name\"}");
                        return;
                    }
                }
                const k = raw_name;
                const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(k, "transfer-encoding")) {
                    has_te = true;
                } else if (std.ascii.eqlIgnoreCase(k, "content-length")) {
                    const cl_val = std.fmt.parseInt(usize, v, 10) catch {
                        writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"invalid content-length\"}");
                        return;
                    };
                    if (cl_val > MAX_BODY_BYTES) {
                        writeSimpleIoResponse(io, "413 Payload Too Large", "{\"error\":\"body too large\"}");
                        return;
                    }
                    if (parsed_cl != null) {
                        writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"duplicate content-length header\"}");
                        return;
                    }
                    parsed_cl = cl_val;
                }
            }
        }
        if (has_te) {
            if (parsed_cl != null) {
                writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"ambiguous transfer-encoding and content-length\"}");
            } else {
                writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"transfer-encoding not supported on HTTP/1.1 gateway\"}");
            }
            return;
        }

        var full_body: ?[]u8 = null;
        defer if (full_body) |fb| self.allocator.free(fb);
        var body_slice: []const u8 = pre_req.body;
        if (parsed_cl) |content_len| {
            if (pre_req.body.len < content_len) {
                var body_buf = self.allocator.alloc(u8, content_len) catch {
                    writeSimpleIoResponse(io, "503 Service Unavailable", "{\"error\":\"out of memory\"}");
                    return;
                };
                @memcpy(body_buf[0..pre_req.body.len], pre_req.body);
                var got: usize = pre_req.body.len;
                while (got < content_len) {
                    const n = io.recvSome(body_buf[got..content_len]);
                    if (n <= 0) {
                        self.allocator.free(body_buf);
                        writeSimpleIoResponse(io, "400 Bad Request", "{\"error\":\"truncated body\"}");
                        return;
                    }
                    got += @intCast(n);
                }
                full_body = body_buf;
                body_slice = body_buf;
            } else {
                body_slice = pre_req.body[0..content_len];
            }
        }

        const req: HttpRequest = .{
            .method = method,
            .path = path,
            .headers_raw = headers_raw,
            .body = body_slice,
        };

        if (std.mem.eql(u8, req.path, "/healthz")) {
            writeSimpleIoResponse(io, "200 OK", "{\"status\":\"ok\"}");
            return;
        }

        const hdr_spiffe = req.header("x-ckodex-spiffe-id") orelse "";
        const spiffe_id: []const u8 = if (self.tls_ctx != null) blk: {
            const cert_id = mtls_peer_spiffe orelse {
                self.recordAudit(hdr_spiffe, "anonymous-session", .isolated_pr_ro, "NONE", "DENY");
                writeSimpleIoResponse(io, "403 Forbidden", "{\"error\":\"client X.509-SVID missing SPIFFE URI SAN\"}");
                return;
            };
            if (hdr_spiffe.len > 0 and !std.mem.eql(u8, hdr_spiffe, cert_id)) {
                self.recordAudit(cert_id, "anonymous-session", .isolated_pr_ro, "NONE", "DENY");
                writeSimpleIoResponse(io, "403 Forbidden", "{\"error\":\"SPIFFE header spoofing mismatch\"}");
                return;
            }
            break :blk cert_id;
        } else hdr_spiffe;

        if (!std.mem.startsWith(u8, spiffe_id, "spiffe://ckodex.internal/")) {
            self.recordAudit(spiffe_id, "anonymous-session", .isolated_pr_ro, "NONE", "DENY");
            writeSimpleIoResponse(io, "403 Forbidden", "{\"error\":\"untrusted SPIFFE identity\"}");
            return;
        }

        const session_uuid = req.header("x-docker-expose-session-uuid") orelse
            (req.header("x-dagger-session-id") orelse "anonymous-session");
        const workspace = req.header("x-ckodex-workspace") orelse "default-workspace";
        const check_target = req.header("x-ckodex-check-target") orelse "default-check";
        const branch_tier = req.header("x-ckodex-branch-tier") orelse "pr";
        const policy_epoch = req.header("x-ckodex-policy-epoch") orelse "epoch-default";
        const scope_lease_id = req.header("x-ckx-lease-id");
        const scope_dl_raw = req.header("x-ckx-lease-deadline-ms");
        const traceparent_hdr = req.header("traceparent");
        const scope_tok_hdr = req.header("x-ckx-lease-token");

        var scope_timeout_secs: i64 = 10;
        if (scope_dl_raw) |dl_str| {
            const parsed_ms = std.fmt.parseInt(u64, std.mem.trim(u8, dl_str, " \t\r\n"), 10) catch 0;
            if (parsed_ms == 0) {
                self.recordAudit(spiffe_id, session_uuid, .isolated_pr_ro, "NONE", "DENY");
                writeSimpleIoResponse(io, "408 Request Timeout", "{\"error\":\"Leased Scope deadline expired or malformed\"}");
                return;
            }
            const clamped_s: u64 = @max(1, @min(10, (parsed_ms + 999) / 1000));
            scope_timeout_secs = @intCast(clamped_s);
        }

        var protected_branch = false;
        if (std.mem.eql(u8, branch_tier, "protected")) {
            protected_branch = true;
        } else if (!std.mem.eql(u8, branch_tier, "pr")) {
            self.recordAudit(spiffe_id, session_uuid, .isolated_pr_ro, "NONE", "DENY");
            writeSimpleIoResponse(io, "403 Forbidden", "{\"error\":\"invalid branch tier\"}");
            return;
        }

        const pool: lb.EnginePool = if (protected_branch) .protected_rw else .isolated_pr_ro;
        if (protected_branch and !std.mem.startsWith(u8, spiffe_id, "spiffe://ckodex.internal/ci/protected/")) {
            self.recordAudit(spiffe_id, session_uuid, pool, "NONE", "DENY");
            writeSimpleIoResponse(io, "403 Forbidden", "{\"error\":\"caller identity forbidden from protected pool\"}");
            return;
        }
        const part_key = lb.cachePartitionKey(
            self.allocator,
            spiffe_id,
            pool,
            policy_epoch,
            check_target,
        ) catch {
            self.recordAudit(spiffe_id, session_uuid, pool, "NONE", "DENY");
            writeSimpleIoResponse(
                io,
                "400 Bad Request",
                "{\"error\":\"invalid cache partition parameters\"}",
            );
            return;
        };
        defer self.allocator.free(part_key);

        var gate_root: ?[]u8 = null;
        defer if (gate_root) |r| self.allocator.free(r);
        if (self.gov_cfg.gate_addr) |gate_addr| {
            const gate_dec = consultCkodexGate(
                self.allocator,
                gate_addr,
                spiffe_id,
                branch_tier,
                workspace,
                check_target,
                policy_epoch,
                scope_lease_id,
            ) catch {
                self.recordAudit(spiffe_id, session_uuid, pool, "NONE", "DENY");
                writeSimpleIoResponse(io, "503 Service Unavailable", "{\"error\":\"ckodex-gate unavailable\"}");
                return;
            };
            if (!gate_dec.allowed) {
                gate_dec.deinit(self.allocator);
                self.recordAudit(spiffe_id, session_uuid, pool, "NONE", "DENY");
                writeSimpleIoResponse(io, "403 Forbidden", "{\"error\":\"ckodex-gate denied route\"}");
                return;
            }
            gate_root = gate_dec.merkle_root_sha384;
        }

        self.mu.lock();
        const dec_res = self.router.authorizeAndRoute(
            spiffe_id,
            session_uuid,
            workspace,
            check_target,
            protected_branch,
        );
        var endpoint_opt: ?[]const u8 = null;
        if (dec_res) |d| {
            for (self.router.engines) |n| {
                if (std.mem.eql(u8, n.engine_id, d.engine_id)) {
                    endpoint_opt = n.endpoint;
                    break;
                }
            }
        } else |_| {}
        self.mu.unlock();

        const decision = dec_res catch |err| {
            self.recordAudit(spiffe_id, session_uuid, pool, "NONE", "DENY");
            const status = switch (err) {
                lb.LbError.NoHealthyEngine => "503 Service Unavailable",
                else => "403 Forbidden",
            };
            writeSimpleIoResponse(io, status, "{\"error\":\"routing denied\"}");
            return;
        };

        const ep = endpoint_opt orelse {
            writeSimpleIoResponse(io, "502 Bad Gateway", "{\"error\":\"missing endpoint\"}");
            return;
        };

        const up_resp = forwardUpstream(
            self.allocator,
            ep,
            self.gov_cfg.upstream_tls,
            req.method,
            req.path,
            if (decision.cache_read_only) "read-only" else "read-write",
            part_key,
            policy_epoch,
            traceparent_hdr,
            scope_lease_id,
            scope_dl_raw,
            scope_tok_hdr,
            scope_timeout_secs,
            req.body,
        ) catch {
            writeSimpleIoResponse(io, "502 Bad Gateway", "{\"error\":\"upstream failed\"}");
            return;
        };
        defer self.allocator.free(up_resp);

        if (std.mem.eql(u8, req.path, "/shutdown")) {
            self.mu.lock();
            _ = self.router.releasePin(session_uuid);
            self.mu.unlock();
        }

        if (std.mem.indexOf(u8, up_resp, "\r\n\r\n")) |sep| {
            const gate_hdr = if (gate_root) |gr|
                std.fmt.allocPrint(self.allocator, "\r\nX-Ckodex-Gate-Receipt-Root: {s}", .{gr}) catch null
            else
                null;
            defer if (gate_hdr) |gh| self.allocator.free(gh);
            const gate_suffix = gate_hdr orelse "";
            const out = if (self.tls_ctx != null)
                std.fmt.allocPrint(
                    self.allocator,
                    "{s}\r\nX-Ckodex-Selected-Engine: {s}\r\nX-Ckodex-Pool: {s}\r\nX-Ckodex-Cache-Partition: {s}\r\nX-Ckodex-Auth-Identity: {s}{s}\r\n\r\n{s}",
                    .{ up_resp[0..sep], decision.engine_id, decision.pool.asStr(), part_key, spiffe_id, gate_suffix, up_resp[sep + 4 ..] },
                )
            else
                std.fmt.allocPrint(
                    self.allocator,
                    "{s}\r\nX-Ckodex-Selected-Engine: {s}\r\nX-Ckodex-Pool: {s}\r\nX-Ckodex-Cache-Partition: {s}{s}\r\n\r\n{s}",
                    .{ up_resp[0..sep], decision.engine_id, decision.pool.asStr(), part_key, gate_suffix, up_resp[sep + 4 ..] },
                );
            if (out) |buf_out| {
                defer self.allocator.free(buf_out);
                io.sendAll(buf_out);
            } else |_| {
                io.sendAll(up_resp);
            }
        } else {
            io.sendAll(up_resp);
        }

        self.recordAudit(spiffe_id, session_uuid, decision.pool, decision.engine_id, "ALLOW");
    }

    fn readHpackIntZig(data: []const u8, pos: *usize, prefix_bits: u3) ?usize {
        if (pos.* >= data.len) return null;
        const first = data[pos.*];
        pos.* += 1;
        const mask: u8 = @intCast((@as(u16, 1) << prefix_bits) - 1);
        var val: usize = @intCast(first & mask);
        if (val < mask) return val;
        var shift: u6 = 0;
        while (pos.* < data.len) {
            const b = data[pos.*];
            pos.* += 1;
            if (shift > 28) return null;
            val += @as(usize, b & 0x7f) << @intCast(shift);
            if ((b & 0x80) == 0) return val;
            shift += 7;
        }
        return null;
    }

    const H2Headers = struct {
        branch_tier: []const u8 = "pr",
        hdr_spiffe: []const u8 = "",
        session_uuid: []const u8 = "h2-session",
        workspace: []const u8 = "default-workspace",
        check_target: []const u8 = "h2-grpc",
        stream_id: u32 = 1,
        arena: ?std.heap.ArenaAllocator = null,

        fn deinit(self: *H2Headers) void {
            if (self.arena) |*a| a.deinit();
        }
    };

    const HuffEntry = struct { code: u32, len: u8 };

    fn decodeHpackHuffmanZig(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
        const table = [_]HuffEntry{
            .{ .code = 0x1ff8, .len = 13 },    .{ .code = 0x7fffd8, .len = 23 },   .{ .code = 0xfffffe2, .len = 28 },  .{ .code = 0xfffffe3, .len = 28 },
            .{ .code = 0xfffffe4, .len = 28 }, .{ .code = 0xfffffe5, .len = 28 },  .{ .code = 0xfffffe6, .len = 28 },  .{ .code = 0xfffffe7, .len = 28 },
            .{ .code = 0xfffffe8, .len = 28 }, .{ .code = 0xffffea, .len = 24 },   .{ .code = 0x3ffffffc, .len = 30 }, .{ .code = 0xfffffe9, .len = 28 },
            .{ .code = 0xfffffea, .len = 28 }, .{ .code = 0x3ffffffd, .len = 30 }, .{ .code = 0xfffffeb, .len = 28 },  .{ .code = 0xfffffec, .len = 28 },
            .{ .code = 0xfffffed, .len = 28 }, .{ .code = 0xfffffee, .len = 28 },  .{ .code = 0xfffffef, .len = 28 },  .{ .code = 0xffffff0, .len = 28 },
            .{ .code = 0xffffff1, .len = 28 }, .{ .code = 0xffffff2, .len = 28 },  .{ .code = 0x3ffffffe, .len = 30 }, .{ .code = 0xffffff3, .len = 28 },
            .{ .code = 0xffffff4, .len = 28 }, .{ .code = 0xffffff5, .len = 28 },  .{ .code = 0xffffff6, .len = 28 },  .{ .code = 0xffffff7, .len = 28 },
            .{ .code = 0xffffff8, .len = 28 }, .{ .code = 0xffffff9, .len = 28 },  .{ .code = 0xffffffa, .len = 28 },  .{ .code = 0xffffffb, .len = 28 },
            .{ .code = 0x14, .len = 6 },       .{ .code = 0x3f8, .len = 10 },      .{ .code = 0x3f9, .len = 10 },      .{ .code = 0xffa, .len = 12 },
            .{ .code = 0x1ff9, .len = 13 },    .{ .code = 0x15, .len = 6 },        .{ .code = 0xf8, .len = 8 },        .{ .code = 0x7fa, .len = 11 },
            .{ .code = 0x3fa, .len = 10 },     .{ .code = 0x3fb, .len = 10 },      .{ .code = 0xf9, .len = 8 },        .{ .code = 0x7fb, .len = 11 },
            .{ .code = 0xfa, .len = 8 },       .{ .code = 0x16, .len = 6 },        .{ .code = 0x17, .len = 6 },        .{ .code = 0x18, .len = 6 },
            .{ .code = 0x0, .len = 5 },        .{ .code = 0x1, .len = 5 },         .{ .code = 0x2, .len = 5 },         .{ .code = 0x19, .len = 6 },
            .{ .code = 0x1a, .len = 6 },       .{ .code = 0x1b, .len = 6 },        .{ .code = 0x1c, .len = 6 },        .{ .code = 0x1d, .len = 6 },
            .{ .code = 0x1e, .len = 6 },       .{ .code = 0x1f, .len = 6 },        .{ .code = 0x5c, .len = 7 },        .{ .code = 0xfb, .len = 8 },
            .{ .code = 0x7ffc, .len = 15 },    .{ .code = 0x20, .len = 6 },        .{ .code = 0xffb, .len = 12 },      .{ .code = 0x3fc, .len = 10 },
            .{ .code = 0x1ffa, .len = 13 },    .{ .code = 0x21, .len = 6 },        .{ .code = 0x5d, .len = 7 },        .{ .code = 0x5e, .len = 7 },
            .{ .code = 0x5f, .len = 7 },       .{ .code = 0x60, .len = 7 },        .{ .code = 0x61, .len = 7 },        .{ .code = 0x62, .len = 7 },
            .{ .code = 0x63, .len = 7 },       .{ .code = 0x64, .len = 7 },        .{ .code = 0x65, .len = 7 },        .{ .code = 0x66, .len = 7 },
            .{ .code = 0x67, .len = 7 },       .{ .code = 0x68, .len = 7 },        .{ .code = 0x69, .len = 7 },        .{ .code = 0x6a, .len = 7 },
            .{ .code = 0x6b, .len = 7 },       .{ .code = 0x6c, .len = 7 },        .{ .code = 0x6d, .len = 7 },        .{ .code = 0x6e, .len = 7 },
            .{ .code = 0x6f, .len = 7 },       .{ .code = 0x70, .len = 7 },        .{ .code = 0x71, .len = 7 },        .{ .code = 0x72, .len = 7 },
            .{ .code = 0xfc, .len = 8 },       .{ .code = 0x73, .len = 7 },        .{ .code = 0xfd, .len = 8 },        .{ .code = 0x1ffb, .len = 13 },
            .{ .code = 0x7fff0, .len = 19 },   .{ .code = 0x1ffc, .len = 13 },     .{ .code = 0x3ffc, .len = 14 },     .{ .code = 0x22, .len = 6 },
            .{ .code = 0x7ffd, .len = 15 },    .{ .code = 0x3, .len = 5 },         .{ .code = 0x23, .len = 6 },        .{ .code = 0x4, .len = 5 },
            .{ .code = 0x24, .len = 6 },       .{ .code = 0x5, .len = 5 },         .{ .code = 0x25, .len = 6 },        .{ .code = 0x26, .len = 6 },
            .{ .code = 0x27, .len = 6 },       .{ .code = 0x6, .len = 5 },         .{ .code = 0x74, .len = 7 },        .{ .code = 0x75, .len = 7 },
            .{ .code = 0x28, .len = 6 },       .{ .code = 0x29, .len = 6 },        .{ .code = 0x2a, .len = 6 },        .{ .code = 0x7, .len = 5 },
            .{ .code = 0x2b, .len = 6 },       .{ .code = 0x76, .len = 7 },        .{ .code = 0x2c, .len = 6 },        .{ .code = 0x8, .len = 5 },
            .{ .code = 0x9, .len = 5 },        .{ .code = 0x2d, .len = 6 },        .{ .code = 0x77, .len = 7 },        .{ .code = 0x78, .len = 7 },
            .{ .code = 0x79, .len = 7 },       .{ .code = 0x7a, .len = 7 },        .{ .code = 0x7b, .len = 7 },        .{ .code = 0x7ffe, .len = 15 },
            .{ .code = 0x7fc, .len = 11 },     .{ .code = 0x3ffd, .len = 14 },     .{ .code = 0x1ffd, .len = 13 },     .{ .code = 0xffffffc, .len = 28 },
            .{ .code = 0xfffe6, .len = 20 },   .{ .code = 0x3fffd2, .len = 22 },   .{ .code = 0xfffe7, .len = 20 },    .{ .code = 0xfffe8, .len = 20 },
            .{ .code = 0x3fffd3, .len = 22 },  .{ .code = 0x3fffd4, .len = 22 },   .{ .code = 0x3fffd5, .len = 22 },   .{ .code = 0x7fffd9, .len = 23 },
            .{ .code = 0x3fffd6, .len = 22 },  .{ .code = 0x7fffda, .len = 23 },   .{ .code = 0x7fffdb, .len = 23 },   .{ .code = 0x7fffdc, .len = 23 },
            .{ .code = 0x7fffdd, .len = 23 },  .{ .code = 0x7fffde, .len = 23 },   .{ .code = 0xffffeb, .len = 24 },   .{ .code = 0x7fffdf, .len = 23 },
            .{ .code = 0xffffec, .len = 24 },  .{ .code = 0xffffed, .len = 24 },   .{ .code = 0x3fffd7, .len = 22 },   .{ .code = 0x7fffe0, .len = 23 },
            .{ .code = 0xffffee, .len = 24 },  .{ .code = 0x7fffe1, .len = 23 },   .{ .code = 0x7fffe2, .len = 23 },   .{ .code = 0x7fffe3, .len = 23 },
            .{ .code = 0x7fffe4, .len = 23 },  .{ .code = 0x1fffdc, .len = 21 },   .{ .code = 0x3fffd8, .len = 22 },   .{ .code = 0x7fffe5, .len = 23 },
            .{ .code = 0x3fffd9, .len = 22 },  .{ .code = 0x7fffe6, .len = 23 },   .{ .code = 0x7fffe7, .len = 23 },   .{ .code = 0xffffef, .len = 24 },
            .{ .code = 0x3fffda, .len = 22 },  .{ .code = 0x1fffdd, .len = 21 },   .{ .code = 0xfffe9, .len = 20 },    .{ .code = 0x3fffdb, .len = 22 },
            .{ .code = 0x3fffdc, .len = 22 },  .{ .code = 0x7fffe8, .len = 23 },   .{ .code = 0x7fffe9, .len = 23 },   .{ .code = 0x1fffde, .len = 21 },
            .{ .code = 0x7fffea, .len = 23 },  .{ .code = 0x3fffdd, .len = 22 },   .{ .code = 0x3fffde, .len = 22 },   .{ .code = 0xfffff0, .len = 24 },
            .{ .code = 0x1fffdf, .len = 21 },  .{ .code = 0x3fffdf, .len = 22 },   .{ .code = 0x7fffeb, .len = 23 },   .{ .code = 0x7fffec, .len = 23 },
            .{ .code = 0x1fffe0, .len = 21 },  .{ .code = 0x1fffe1, .len = 21 },   .{ .code = 0x3fffe0, .len = 22 },   .{ .code = 0x1fffe2, .len = 21 },
            .{ .code = 0x7fffed, .len = 23 },  .{ .code = 0x3fffe1, .len = 22 },   .{ .code = 0x7fffee, .len = 23 },   .{ .code = 0x7fffef, .len = 23 },
            .{ .code = 0xfffea, .len = 20 },   .{ .code = 0x3fffe2, .len = 22 },   .{ .code = 0x3fffe3, .len = 22 },   .{ .code = 0x3fffe4, .len = 22 },
            .{ .code = 0x7ffff0, .len = 23 },  .{ .code = 0x3fffe5, .len = 22 },   .{ .code = 0x3fffe6, .len = 22 },   .{ .code = 0x7ffff1, .len = 23 },
            .{ .code = 0x3ffffe0, .len = 26 }, .{ .code = 0x3ffffe1, .len = 26 },  .{ .code = 0xfffeb, .len = 20 },    .{ .code = 0x7fff1, .len = 19 },
            .{ .code = 0x3fffe7, .len = 22 },  .{ .code = 0x7ffff2, .len = 23 },   .{ .code = 0x3fffe8, .len = 22 },   .{ .code = 0x1ffffec, .len = 25 },
            .{ .code = 0x3ffffe2, .len = 26 }, .{ .code = 0x3ffffe3, .len = 26 },  .{ .code = 0x3ffffe4, .len = 26 },  .{ .code = 0x7ffffde, .len = 27 },
            .{ .code = 0x7ffffdf, .len = 27 }, .{ .code = 0x3ffffe5, .len = 26 },  .{ .code = 0xfffff1, .len = 24 },   .{ .code = 0x1ffffed, .len = 25 },
            .{ .code = 0x7fff2, .len = 19 },   .{ .code = 0x1fffe3, .len = 21 },   .{ .code = 0x3ffffe6, .len = 26 },  .{ .code = 0x7ffffe0, .len = 27 },
            .{ .code = 0x7ffffe1, .len = 27 }, .{ .code = 0x3ffffe7, .len = 26 },  .{ .code = 0x7ffffe2, .len = 27 },  .{ .code = 0xfffff2, .len = 24 },
            .{ .code = 0x1fffe4, .len = 21 },  .{ .code = 0x1fffe5, .len = 21 },   .{ .code = 0x3ffffe8, .len = 26 },  .{ .code = 0x3ffffe9, .len = 26 },
            .{ .code = 0xffffffd, .len = 28 }, .{ .code = 0x7ffffe3, .len = 27 },  .{ .code = 0x7ffffe4, .len = 27 },  .{ .code = 0x7ffffe5, .len = 27 },
            .{ .code = 0xfffec, .len = 20 },   .{ .code = 0xfffff3, .len = 24 },   .{ .code = 0xfffed, .len = 20 },    .{ .code = 0x1fffe6, .len = 21 },
            .{ .code = 0x3fffe9, .len = 22 },  .{ .code = 0x1fffe7, .len = 21 },   .{ .code = 0x1fffe8, .len = 21 },   .{ .code = 0x7ffff3, .len = 23 },
            .{ .code = 0x3fffea, .len = 22 },  .{ .code = 0x3fffeb, .len = 22 },   .{ .code = 0x1ffffee, .len = 25 },  .{ .code = 0x1ffffef, .len = 25 },
            .{ .code = 0xfffff4, .len = 24 },  .{ .code = 0xfffff5, .len = 24 },   .{ .code = 0x3ffffea, .len = 26 },  .{ .code = 0x7ffff4, .len = 23 },
            .{ .code = 0x3ffffeb, .len = 26 }, .{ .code = 0x7ffffe6, .len = 27 },  .{ .code = 0x3ffffec, .len = 26 },  .{ .code = 0x3ffffed, .len = 26 },
            .{ .code = 0x7ffffe7, .len = 27 }, .{ .code = 0x7ffffe8, .len = 27 },  .{ .code = 0x7ffffe9, .len = 27 },  .{ .code = 0x7ffffea, .len = 27 },
            .{ .code = 0x7ffffeb, .len = 27 }, .{ .code = 0xffffffe, .len = 28 },  .{ .code = 0x7ffffec, .len = 27 },  .{ .code = 0x7ffffed, .len = 27 },
            .{ .code = 0x7ffffee, .len = 27 }, .{ .code = 0x7ffffef, .len = 27 },  .{ .code = 0x7fffff0, .len = 27 },  .{ .code = 0x3ffffee, .len = 26 },
        };
        var out = std.ArrayList(u8).empty;
        errdefer out.deinit(allocator);
        var cur: u64 = 0;
        var cur_bits: u8 = 0;
        for (input) |byte| {
            cur = (cur << 8) | @as(u64, byte);
            cur_bits += 8;
            while (true) {
                var matched = false;
                if (cur_bits >= 5) {
                    for (table, 0..) |entry, sym| {
                        if (entry.len <= cur_bits) {
                            const shift: u6 = @intCast(cur_bits - entry.len);
                            const mask: u64 = (@as(u64, 1) << @intCast(entry.len)) - 1;
                            if (((cur >> shift) & mask) == @as(u64, entry.code)) {
                                try out.append(allocator, @intCast(sym));
                                cur_bits -= entry.len;
                                if (cur_bits == 0) {
                                    cur = 0;
                                } else {
                                    const rem_mask: u64 = (@as(u64, 1) << @intCast(cur_bits)) - 1;
                                    cur &= rem_mask;
                                }
                                matched = true;
                                break;
                            }
                        }
                    }
                }
                if (!matched) break;
            }
            if (cur_bits >= 30) return error.InvalidHpackHuffman;
        }
        if (cur_bits > 7) return error.InvalidHpackHuffman;
        if (cur_bits > 0) {
            const eos_mask: u64 = (@as(u64, 1) << @intCast(cur_bits)) - 1;
            if (cur != eos_mask) return error.InvalidHpackHuffman;
        }
        return out.toOwnedSlice(allocator);
    }

    fn parseH2InitialHeaders(parent_alloc: std.mem.Allocator, initial_bytes: []const u8) !H2Headers {
        const arena_val = std.heap.ArenaAllocator.init(parent_alloc);
        var out: H2Headers = .{ .arena = arena_val };
        errdefer out.deinit();
        const alloc = if (out.arena) |*a| a.allocator() else return error.OutOfMemory;
        if (initial_bytes.len < HTTP2_PREFACE.len) return error.MalformedH2Headers;

        var hblock = std.ArrayList(u8).empty;
        var in_headers = false;
        var finished = false;
        var off: usize = HTTP2_PREFACE.len;
        while (off + 9 <= initial_bytes.len) {
            const flen: usize = (@as(usize, initial_bytes[off]) << 16) |
                (@as(usize, initial_bytes[off + 1]) << 8) |
                @as(usize, initial_bytes[off + 2]);
            const ftype = initial_bytes[off + 3];
            const flags = initial_bytes[off + 4];
            const sid: u32 = (@as(u32, initial_bytes[off + 5] & 0x7f) << 24) |
                (@as(u32, initial_bytes[off + 6]) << 16) |
                (@as(u32, initial_bytes[off + 7]) << 8) |
                @as(u32, initial_bytes[off + 8]);
            off += 9;
            if (off + flen > initial_bytes.len) return error.MalformedH2Headers;
            const payload = initial_bytes[off .. off + flen];
            off += flen;

            if (!in_headers) {
                if (ftype != 0x01) continue;
                in_headers = true;
                out.stream_id = if (sid == 0) 1 else sid;
                var slice = payload;
                var pad_len: usize = 0;
                if ((flags & 0x08) != 0) {
                    if (slice.len == 0) return error.MalformedH2Headers;
                    pad_len = slice[0];
                    slice = slice[1..];
                }
                if ((flags & 0x20) != 0) {
                    if (slice.len < 5) return error.MalformedH2Headers;
                    slice = slice[5..];
                }
                if (pad_len > slice.len) return error.MalformedH2Headers;
                slice = slice[0 .. slice.len - pad_len];
                if (hblock.items.len + slice.len > MAX_HEADER_BYTES) return error.MalformedH2Headers;
                try hblock.appendSlice(alloc, slice);
                if ((flags & 0x04) != 0) {
                    finished = true;
                    break;
                }
            } else {
                if (ftype != 0x09 or sid != out.stream_id) return error.MalformedH2Headers;
                if (hblock.items.len + payload.len > MAX_HEADER_BYTES) return error.MalformedH2Headers;
                try hblock.appendSlice(alloc, payload);
                if ((flags & 0x04) != 0) {
                    finished = true;
                    break;
                }
            }
        }
        if (!finished) return error.MalformedH2Headers;

        const slice = hblock.items;
        var pos: usize = 0;
        while (pos < slice.len) {
            const b = slice[pos];
            if ((b & 0x80) != 0) {
                _ = readHpackIntZig(slice, &pos, 7) orelse return error.MalformedH2Headers;
                continue;
            }
            const prefix: u3 = if ((b & 0xc0) == 0x40) 6 else if ((b & 0xe0) == 0x20) {
                _ = readHpackIntZig(slice, &pos, 5) orelse return error.MalformedH2Headers;
                continue;
            } else 4;
            const name_idx = readHpackIntZig(slice, &pos, prefix) orelse return error.MalformedH2Headers;
            var name_str: []const u8 = "";
            if (name_idx == 0) {
                if (pos >= slice.len) return error.MalformedH2Headers;
                const huff_n = (slice[pos] & 0x80) != 0;
                const nlen = readHpackIntZig(slice, &pos, 7) orelse return error.MalformedH2Headers;
                if (pos + nlen > slice.len) return error.MalformedH2Headers;
                const raw_n = slice[pos .. pos + nlen];
                pos += nlen;
                name_str = if (huff_n) try decodeHpackHuffmanZig(alloc, raw_n) else raw_n;
            }
            if (pos >= slice.len) return error.MalformedH2Headers;
            const huff_v = (slice[pos] & 0x80) != 0;
            const vlen = readHpackIntZig(slice, &pos, 7) orelse return error.MalformedH2Headers;
            if (pos + vlen > slice.len) return error.MalformedH2Headers;
            const raw_v = slice[pos .. pos + vlen];
            pos += vlen;
            const val_str = if (huff_v) try decodeHpackHuffmanZig(alloc, raw_v) else raw_v;
            if (name_str.len == 0) continue;

            if (std.ascii.eqlIgnoreCase(name_str, "x-ckodex-branch-tier")) {
                out.branch_tier = val_str;
            } else if (std.ascii.eqlIgnoreCase(name_str, "x-ckodex-spiffe-id")) {
                out.hdr_spiffe = val_str;
            } else if (std.ascii.eqlIgnoreCase(name_str, "x-docker-expose-session-uuid") or
                std.ascii.eqlIgnoreCase(name_str, "x-dagger-session-id"))
            {
                out.session_uuid = val_str;
            } else if (std.ascii.eqlIgnoreCase(name_str, "x-ckodex-workspace")) {
                out.workspace = val_str;
            } else if (std.ascii.eqlIgnoreCase(name_str, "x-ckodex-check-target")) {
                out.check_target = val_str;
            }
        }
        return out;
    }

    fn hasCompleteH2Headers(buf: []const u8) bool {
        if (buf.len < HTTP2_PREFACE.len) return false;
        var off: usize = HTTP2_PREFACE.len;
        var in_headers = false;
        var hdr_sid: u32 = 0;
        while (off + 9 <= buf.len) {
            const flen: usize = (@as(usize, buf[off]) << 16) |
                (@as(usize, buf[off + 1]) << 8) |
                @as(usize, buf[off + 2]);
            const ftype = buf[off + 3];
            const flags = buf[off + 4];
            const sid: u32 = (@as(u32, buf[off + 5] & 0x7f) << 24) |
                (@as(u32, buf[off + 6]) << 16) |
                (@as(u32, buf[off + 7]) << 8) |
                @as(u32, buf[off + 8]);
            off += 9;
            if (off + flen > buf.len) return false;
            off += flen;
            if (!in_headers) {
                if (ftype == 0x01) {
                    in_headers = true;
                    hdr_sid = sid;
                    if ((flags & 0x04) != 0) return true;
                }
            } else {
                if (ftype != 0x09 or sid != hdr_sid) return true;
                if ((flags & 0x04) != 0) return true;
            }
        }
        return false;
    }
    fn handleH2Stream(
        self: *DaggerLoadBalancerServer,
        io: *ClientIo,
        initial_bytes: []const u8,
        mtls_peer_spiffe: ?[]const u8,
    ) void {
        var replay = std.ArrayList(u8).empty;
        defer replay.deinit(self.allocator);
        replay.appendSlice(self.allocator, initial_bytes) catch return;
        var chunk: [4096]u8 = undefined;
        while (!hasCompleteH2Headers(replay.items) and replay.items.len < 65536) {
            const n = io.recvSome(&chunk);
            if (n <= 0) break;
            replay.appendSlice(self.allocator, chunk[0..@intCast(n)]) catch break;
        }
        var h2h = parseH2InitialHeaders(self.allocator, replay.items) catch {
            self.recordAudit("", "h2-malformed", .isolated_pr_ro, "NONE", "DENY");
            writeH2ErrorIo(io, 1, "400", "2", "malformed HTTP/2 HPACK headers");
            return;
        };
        defer h2h.deinit();

        const spiffe_id: []const u8 = if (self.tls_ctx != null) blk: {
            const cert_id = mtls_peer_spiffe orelse {
                self.recordAudit(h2h.hdr_spiffe, h2h.session_uuid, .isolated_pr_ro, "NONE", "DENY");
                writeH2ErrorIo(io, h2h.stream_id, "403", "7", "client X.509-SVID missing SPIFFE URI SAN");
                return;
            };
            if (h2h.hdr_spiffe.len > 0 and !std.mem.eql(u8, h2h.hdr_spiffe, cert_id)) {
                self.recordAudit(cert_id, h2h.session_uuid, .isolated_pr_ro, "NONE", "DENY");
                writeH2ErrorIo(io, h2h.stream_id, "403", "7", "SPIFFE header spoofing mismatch");
                return;
            }
            break :blk cert_id;
        } else if (h2h.hdr_spiffe.len > 0) h2h.hdr_spiffe else {
            self.recordAudit("", h2h.session_uuid, .isolated_pr_ro, "NONE", "DENY");
            writeH2ErrorIo(io, h2h.stream_id, "403", "7", "missing client SPIFFE identity");
            return;
        };

        if (!std.mem.startsWith(u8, spiffe_id, "spiffe://ckodex.internal/")) {
            self.recordAudit(spiffe_id, h2h.session_uuid, .isolated_pr_ro, "NONE", "DENY");
            writeH2ErrorIo(io, h2h.stream_id, "403", "7", "untrusted SPIFFE identity");
            return;
        }

        var protected_branch = false;
        if (std.mem.eql(u8, h2h.branch_tier, "protected")) {
            protected_branch = true;
        } else if (!std.mem.eql(u8, h2h.branch_tier, "pr")) {
            self.recordAudit(spiffe_id, h2h.session_uuid, .isolated_pr_ro, "NONE", "DENY");
            writeH2ErrorIo(io, h2h.stream_id, "403", "7", "invalid branch tier");
            return;
        }

        const pool: lb.EnginePool = if (protected_branch) .protected_rw else .isolated_pr_ro;
        if (protected_branch and !std.mem.startsWith(u8, spiffe_id, "spiffe://ckodex.internal/ci/protected/")) {
            self.recordAudit(spiffe_id, h2h.session_uuid, pool, "NONE", "DENY");
            writeH2ErrorIo(io, h2h.stream_id, "403", "7", "caller identity forbidden from protected pool");
            return;
        }

        if (self.gov_cfg.gate_addr) |gate_addr| {
            const gate_dec = consultCkodexGate(
                self.allocator,
                gate_addr,
                spiffe_id,
                h2h.branch_tier,
                h2h.workspace,
                h2h.check_target,
                "epoch-default",
                null,
            ) catch {
                self.recordAudit(spiffe_id, h2h.session_uuid, pool, "NONE", "DENY");
                writeH2ErrorIo(io, h2h.stream_id, "503", "14", "ckodex-gate unavailable");
                return;
            };
            defer gate_dec.deinit(self.allocator);
            if (!gate_dec.allowed) {
                self.recordAudit(spiffe_id, h2h.session_uuid, pool, "NONE", "DENY");
                writeH2ErrorIo(io, h2h.stream_id, "403", "7", "ckodex-gate denied route");
                return;
            }
        }

        self.mu.lock();
        const dec_res = self.router.authorizeAndRoute(
            spiffe_id,
            h2h.session_uuid,
            h2h.workspace,
            h2h.check_target,
            protected_branch,
        );
        var endpoint_opt: ?[]const u8 = null;
        if (dec_res) |d| {
            for (self.router.engines) |n| {
                if (std.mem.eql(u8, n.engine_id, d.engine_id)) {
                    endpoint_opt = n.endpoint;
                    break;
                }
            }
        } else |_| {}
        self.mu.unlock();

        const decision = dec_res catch {
            self.recordAudit(spiffe_id, h2h.session_uuid, pool, "NONE", "DENY");
            writeH2ErrorIo(io, h2h.stream_id, "503", "14", "no healthy backend engine");
            return;
        };
        const ep = endpoint_opt orelse {
            writeH2ErrorIo(io, h2h.stream_id, "502", "14", "missing backend endpoint");
            return;
        };

        const hp = parseHostPort(ep) catch {
            writeH2ErrorIo(io, h2h.stream_id, "502", "14", "invalid backend endpoint");
            return;
        };
        const up_fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (up_fd < 0) {
            writeH2ErrorIo(io, h2h.stream_id, "502", "14", "upstream socket failed");
            return;
        }
        const up_addr: c.sockaddr.in = .{
            .port = std.mem.nativeToBig(u16, hp.port),
            .addr = hp.ip_be,
        };
        if (c.connect(up_fd, @ptrCast(&up_addr), @sizeOf(c.sockaddr.in)) != 0) {
            _ = c.close(up_fd);
            writeH2ErrorIo(io, h2h.stream_id, "502", "14", "upstream connect failed");
            return;
        }
        setSocketTimeouts(up_fd, 10);

        if (self.gov_cfg.upstream_tls) |ut| {
            const sni = ut.server_name_override orelse "localhost";
            var cli_ctx = cnsa2.Cnsa2TlsClientCtx.initFromFiles(
                self.allocator,
                ut.ca_path,
                ut.cert_path,
                ut.key_path,
                ut.profile,
            ) catch {
                _ = c.close(up_fd);
                writeH2ErrorIo(io, h2h.stream_id, "502", "14", "upstream TLS init failed");
                return;
            };
            defer cli_ctx.deinit();
            var tls_up = cli_ctx.connectFd(up_fd, sni) catch {
                _ = c.close(up_fd);
                writeH2ErrorIo(io, h2h.stream_id, "502", "14", "upstream TLS handshake failed");
                return;
            };
            defer tls_up.deinit();
            tls_up.writeAll(replay.items) catch return;
            self.recordAudit(spiffe_id, h2h.session_uuid, decision.pool, decision.engine_id, "ALLOW");
            var up_io: ClientIo = .{ .tls = &tls_up };
            pumpBidirectional(io, &up_io);
        } else {
            defer _ = c.close(up_fd);
            _ = c.send(up_fd, replay.items.ptr, replay.items.len, 0);
            self.recordAudit(spiffe_id, h2h.session_uuid, decision.pool, decision.engine_id, "ALLOW");
            var up_io: ClientIo = .{ .raw = up_fd };
            pumpBidirectional(io, &up_io);
        }
    }
};

const ClientIo = union(enum) {
    raw: c.fd_t,
    tls: *cnsa2.Cnsa2TlsStream,

    fn recvSome(self: *ClientIo, buf: []u8) isize {
        return switch (self.*) {
            .raw => |fd| c.recv(fd, @ptrCast(buf.ptr), buf.len, 0),
            .tls => |s| blk: {
                const n = s.read(buf) catch break :blk -1;
                break :blk @intCast(n);
            },
        };
    }

    fn sendAll(self: *ClientIo, data: []const u8) void {
        switch (self.*) {
            .raw => |fd| sendNoSigpipe(fd, data),
            .tls => |s| {
                s.writeAll(data) catch {};
            },
        }
    }
};

fn writeSimpleIoResponse(io: *ClientIo, status: []const u8, body: []const u8) void {
    var buf: [2048]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &buf,
        "HTTP/1.1 {s}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ status, body.len, body },
    ) catch return;
    io.sendAll(msg);
}

fn nowUnixS() i64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.REALTIME, &ts);
    return @intCast(ts.sec);
}

fn fileMtimeSum(ca: [:0]const u8, cert: [:0]const u8, key: [:0]const u8) i64 {
    var total: i64 = 0;
    const paths = [_][:0]const u8{ ca, cert, key };
    for (paths) |p| {
        if (builtin.os.tag == .linux) {
            const linux = std.os.linux;
            var stx: linux.Statx = undefined;
            if (linux.statx(linux.AT.FDCWD, p.ptr, 0, .{ .MTIME = true }, &stx) == 0) {
                total +%= stx.mtime.sec;
            }
        } else {
            var st: c.Stat = undefined;
            if (c.stat(p.ptr, &st) == 0) {
                const msec: i64 = if (@hasField(c.Stat, "mtimespec"))
                    @intCast(st.mtimespec.sec)
                else
                    @intCast(st.mtim.sec);
                total +%= msec;
            }
        }
    }
    return total;
}

pub const HostPort = struct {
    ip_be: u32,
    port: u16,
};

pub fn parseHostPort(ep: []const u8) !HostPort {
    const colon = std.mem.lastIndexOfScalar(u8, ep, ':') orelse return error.InvalidEndpoint;
    const host = ep[0..colon];
    const port = try std.fmt.parseInt(u16, ep[colon + 1 ..], 10);
    if (host.len == 0 or std.mem.eql(u8, host, "localhost")) {
        return .{ .ip_be = std.mem.nativeToBig(u32, 0x7f000001), .port = port };
    }
    if (std.mem.eql(u8, host, "0.0.0.0")) {
        return .{ .ip_be = 0, .port = port };
    }
    var parts: [4]u8 = undefined;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        if (idx >= 4) return error.InvalidEndpoint;
        parts[idx] = std.fmt.parseInt(u8, seg, 10) catch return error.InvalidEndpoint;
        idx += 1;
    }
    if (idx != 4) return error.InvalidEndpoint;
    const val: u32 = (@as(u32, parts[0]) << 24) |
        (@as(u32, parts[1]) << 16) |
        (@as(u32, parts[2]) << 8) |
        @as(u32, parts[3]);
    return .{ .ip_be = std.mem.nativeToBig(u32, val), .port = port };
}

const GateDecision = struct {
    allowed: bool,
    merkle_root_sha384: ?[]u8 = null,

    fn deinit(self: GateDecision, allocator: std.mem.Allocator) void {
        if (self.merkle_root_sha384) |r| allocator.free(r);
    }
};

fn appendJsonEscaped(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    try buf.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '\\' => try buf.appendSlice(allocator, "\\\\"),
            '"' => try buf.appendSlice(allocator, "\\\""),
            '\n' => try buf.appendSlice(allocator, "\\n"),
            '\r' => try buf.appendSlice(allocator, "\\r"),
            '\t' => try buf.appendSlice(allocator, "\\t"),
            0x00...0x08, 0x0b...0x0c, 0x0e...0x1f => {
                var esc: [6]u8 = undefined;
                const written = try std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{ch});
                try buf.appendSlice(allocator, written);
            },
            else => try buf.append(allocator, ch),
        }
    }
    try buf.append(allocator, '"');
}

fn consultCkodexGate(
    allocator: std.mem.Allocator,
    gate_addr: []const u8,
    spiffe_id: []const u8,
    branch_tier: []const u8,
    workspace: []const u8,
    check_target: []const u8,
    policy_epoch: []const u8,
    scope_lease_id: ?[]const u8,
) !GateDecision {
    const hp = try parseHostPort(gate_addr);
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    defer _ = c.close(fd);

    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, hp.port),
        .addr = hp.ip_be,
    };
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) {
        return error.ConnectFailed;
    }
    setSocketTimeouts(fd, 3);

    var body_buf = std.ArrayList(u8).empty;
    defer body_buf.deinit(allocator);
    try body_buf.appendSlice(allocator, "{\"spiffe_id\":");
    try appendJsonEscaped(&body_buf, allocator, spiffe_id);
    try body_buf.appendSlice(allocator, ",\"branch_tier\":");
    try appendJsonEscaped(&body_buf, allocator, branch_tier);
    try body_buf.appendSlice(allocator, ",\"workspace\":");
    try appendJsonEscaped(&body_buf, allocator, workspace);
    try body_buf.appendSlice(allocator, ",\"check_target\":");
    try appendJsonEscaped(&body_buf, allocator, check_target);
    try body_buf.appendSlice(allocator, ",\"policy_epoch\":");
    try appendJsonEscaped(&body_buf, allocator, policy_epoch);
    if (scope_lease_id) |sid| {
        if (sid.len > 0) {
            try body_buf.appendSlice(allocator, ",\"scope_lease_id\":");
            try appendJsonEscaped(&body_buf, allocator, sid);
        }
    }
    try body_buf.appendSlice(allocator, ",\"artifact_ref\":null,\"anti_violations\":[]}");
    const body = body_buf.items;

    const req = try std.fmt.allocPrint(
        allocator,
        "POST /v1/authorize-route HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ gate_addr, body.len, body },
    );
    defer allocator.free(req);
    sendNoSigpipe(fd, req);

    var resp = std.ArrayList(u8).empty;
    defer resp.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = c.recv(fd, @ptrCast(&tmp), tmp.len, 0);
        if (n <= 0) break;
        const nu: usize = @intCast(n);
        if (resp.items.len + nu > MAX_GATE_RESPONSE_BYTES) return error.ResponseTooLarge;
        try resp.appendSlice(allocator, tmp[0..nu]);
    }
    const sep = std.mem.indexOf(u8, resp.items, "\r\n\r\n") orelse return error.MalformedResponse;
    const resp_head = resp.items[0..sep];
    const is_200 = std.mem.startsWith(u8, resp_head, "HTTP/1.1 200") or
        std.mem.startsWith(u8, resp_head, "HTTP/1.0 200");
    if (!is_200) {
        return .{ .allowed = false, .merkle_root_sha384 = null };
    }
    const resp_body = resp.items[sep + 4 ..];
    const GateJson = struct {
        allowed: bool = false,
        merkle_root_sha384: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(GateJson, allocator, resp_body, .{
        .ignore_unknown_fields = true,
    }) catch return error.MalformedResponse;
    defer parsed.deinit();
    const root_copy: ?[]u8 = if (parsed.value.allowed)
        if (parsed.value.merkle_root_sha384) |r| try allocator.dupe(u8, r) else null
    else
        null;
    return .{ .allowed = parsed.value.allowed, .merkle_root_sha384 = root_copy };
}

fn writeH2FrameRaw(io: *ClientIo, ftype: u8, flags: u8, sid: u32, payload: []const u8) void {
    const len = payload.len;
    const hdr = [9]u8{
        @intCast((len >> 16) & 0xff),
        @intCast((len >> 8) & 0xff),
        @intCast(len & 0xff),
        ftype,
        flags,
        @intCast((sid >> 24) & 0x7f),
        @intCast((sid >> 16) & 0xff),
        @intCast((sid >> 8) & 0xff),
        @intCast(sid & 0xff),
    };
    io.sendAll(&hdr);
    if (payload.len > 0) io.sendAll(payload);
}

fn appendHpackLit(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, k: []const u8, v: []const u8) void {
    buf.append(allocator, 0x00) catch return;
    buf.append(allocator, @intCast(k.len)) catch return;
    buf.appendSlice(allocator, k) catch return;
    buf.append(allocator, @intCast(v.len)) catch return;
    buf.appendSlice(allocator, v) catch return;
}

fn writeH2ErrorIo(io: *ClientIo, sid: u32, http_status: []const u8, grpc_status: []const u8, msg: []const u8) void {
    writeH2FrameRaw(io, 0x04, 0x00, 0, &[_]u8{});
    var block = std.ArrayList(u8).empty;
    defer block.deinit(std.heap.c_allocator);
    appendHpackLit(&block, std.heap.c_allocator, ":status", http_status);
    appendHpackLit(&block, std.heap.c_allocator, "content-type", "application/grpc");
    appendHpackLit(&block, std.heap.c_allocator, "grpc-status", grpc_status);
    appendHpackLit(&block, std.heap.c_allocator, "grpc-message", msg);
    writeH2FrameRaw(io, 0x01, 0x05, sid, block.items);
    const goaway = [8]u8{
        @intCast((sid >> 24) & 0x7f),
        @intCast((sid >> 16) & 0xff),
        @intCast((sid >> 8) & 0xff),
        @intCast(sid & 0xff),
        0,
        0,
        0,
        0,
    };
    writeH2FrameRaw(io, 0x07, 0x00, 0, &goaway);
}

fn setFdNonBlocking(fd: c.fd_t) void {
    const o_nonblock_flag: c_int = if (builtin.os.tag == .macos) 0x0004 else 0x0800;
    const flags = c.fcntl(fd, c.F.GETFL, @as(c_int, 0));
    if (flags >= 0) {
        _ = c.fcntl(fd, c.F.SETFL, flags | o_nonblock_flag);
    }
}

fn ioFd(io: *ClientIo) c.fd_t {
    return switch (io.*) {
        .raw => |fd| fd,
        .tls => |s| s.fd,
    };
}

fn ioReadNonBlocking(io: *ClientIo, buf: []u8) cnsa2.NonBlockIoResult {
    return switch (io.*) {
        .tls => |s| s.readNonBlocking(buf),
        .raw => |fd| blk: {
            const n = c.recv(fd, @ptrCast(buf.ptr), buf.len, 0);
            if (n > 0) break :blk .{ .data = @intCast(n) };
            if (n == 0) break :blk .eof;
            const e = std.posix.errno(n);
            if (e == .AGAIN or e == .INTR) break :blk .would_block;
            break :blk .err;
        },
    };
}

fn ioWriteNonBlocking(io: *ClientIo, buf: []const u8) cnsa2.NonBlockIoResult {
    return switch (io.*) {
        .tls => |s| s.writeNonBlocking(buf),
        .raw => |fd| blk: {
            const flags: u32 = if (builtin.os.tag == .linux) c.MSG.NOSIGNAL else 0;
            const n = c.send(fd, buf.ptr, buf.len, flags);
            if (n > 0) break :blk .{ .data = @intCast(n) };
            if (n == 0) break :blk .eof;
            const e = std.posix.errno(n);
            if (e == .AGAIN or e == .INTR) break :blk .would_block;
            break :blk .err;
        },
    };
}

fn pumpBidirectional(client: *ClientIo, upstream: *ClientIo) void {
    setFdNonBlocking(ioFd(client));
    setFdNonBlocking(ioFd(upstream));

    var c2u = std.ArrayList(u8).empty;
    defer c2u.deinit(std.heap.c_allocator);
    var u2c = std.ArrayList(u8).empty;
    defer u2c.deinit(std.heap.c_allocator);
    var tmp: [16 * 1024]u8 = undefined;
    var c_eof = false;
    var u_eof = false;
    var last_activity_s: i64 = nowUnixS();
    var sleep_ns: u64 = 1_000_000;

    while (!(c_eof and u_eof) and (nowUnixS() - last_activity_s) < 3600) {
        var progressed = false;

        if (!c_eof and c2u.items.len < 65536) {
            switch (ioReadNonBlocking(client, &tmp)) {
                .data => |n| {
                    c2u.appendSlice(std.heap.c_allocator, tmp[0..n]) catch {};
                    progressed = true;
                },
                .eof, .err => {
                    c_eof = true;
                    progressed = true;
                },
                .would_block => {},
            }
        }
        if (c2u.items.len > 0) {
            switch (ioWriteNonBlocking(upstream, c2u.items)) {
                .data => |n| {
                    const rem = c2u.items.len - n;
                    std.mem.copyForwards(u8, c2u.items[0..rem], c2u.items[n..]);
                    c2u.items.len = rem;
                    progressed = true;
                },
                .eof, .err => {
                    u_eof = true;
                    c2u.clearRetainingCapacity();
                    progressed = true;
                },
                .would_block => {},
            }
        }

        if (!u_eof and u2c.items.len < 65536) {
            switch (ioReadNonBlocking(upstream, &tmp)) {
                .data => |n| {
                    u2c.appendSlice(std.heap.c_allocator, tmp[0..n]) catch {};
                    progressed = true;
                },
                .eof, .err => {
                    u_eof = true;
                    progressed = true;
                },
                .would_block => {},
            }
        }
        if (u2c.items.len > 0) {
            switch (ioWriteNonBlocking(client, u2c.items)) {
                .data => |n| {
                    const rem = u2c.items.len - n;
                    std.mem.copyForwards(u8, u2c.items[0..rem], u2c.items[n..]);
                    u2c.items.len = rem;
                    progressed = true;
                },
                .eof, .err => {
                    c_eof = true;
                    u2c.clearRetainingCapacity();
                    progressed = true;
                },
                .would_block => {},
            }
        }

        if (progressed) {
            last_activity_s = nowUnixS();
            sleep_ns = 1_000_000;
        } else {
            const ts: c.timespec = .{ .sec = 0, .nsec = @intCast(sleep_ns) };
            _ = c.nanosleep(&ts, null);
            sleep_ns = if (sleep_ns < 10_000_000) @min(sleep_ns * 2, 10_000_000) else 10_000_000;
        }
    }
}

fn appendOptionalSafeHeader(
    buf: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    name: []const u8,
    val_opt: ?[]const u8,
) !void {
    const val = val_opt orelse return;
    if (val.len == 0 or std.mem.indexOfAny(u8, val, "\r\n") != null) return;
    try buf.appendSlice(allocator, name);
    try buf.appendSlice(allocator, ": ");
    try buf.appendSlice(allocator, val);
    try buf.appendSlice(allocator, "\r\n");
}

fn forwardUpstream(
    allocator: std.mem.Allocator,
    endpoint: []const u8,
    upstream_tls: ?UpstreamTlsConfig,
    method: []const u8,
    path: []const u8,
    cache_mode: []const u8,
    cache_partition: []const u8,
    policy_epoch: []const u8,
    traceparent_hdr: ?[]const u8,
    scope_lease_id: ?[]const u8,
    scope_dl_raw: ?[]const u8,
    scope_tok_hdr: ?[]const u8,
    timeout_secs: i64,
    body: []const u8,
) ![]u8 {
    const hp = try parseHostPort(endpoint);
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;

    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, hp.port),
        .addr = hp.ip_be,
    };
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) {
        _ = c.close(fd);
        return error.ConnectFailed;
    }
    setSocketTimeouts(fd, timeout_secs);

    var extra_hdrs = std.ArrayList(u8).empty;
    defer extra_hdrs.deinit(allocator);
    try appendOptionalSafeHeader(&extra_hdrs, allocator, "traceparent", traceparent_hdr);
    try appendOptionalSafeHeader(&extra_hdrs, allocator, "x-ckx-lease-id", scope_lease_id);
    try appendOptionalSafeHeader(&extra_hdrs, allocator, "x-ckx-lease-deadline-ms", scope_dl_raw);
    try appendOptionalSafeHeader(&extra_hdrs, allocator, "x-ckx-lease-token", scope_tok_hdr);

    const req = try std.fmt.allocPrint(
        allocator,
        "{s} {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\nContent-Length: {d}\r\nX-Ckodex-Cache-Mode: {s}\r\nX-Ckodex-Cache-Partition: {s}\r\nX-Ckodex-Policy-Epoch: {s}\r\n{s}\r\n{s}",
        .{ method, path, endpoint, body.len, cache_mode, cache_partition, policy_epoch, extra_hdrs.items, body },
    );
    defer allocator.free(req);

    var resp = std.ArrayList(u8).empty;
    errdefer resp.deinit(allocator);
    var tmp: [4096]u8 = undefined;

    if (upstream_tls) |ut| {
        const sni = ut.server_name_override orelse "localhost";
        var cli_ctx = cnsa2.Cnsa2TlsClientCtx.initFromFiles(
            allocator,
            ut.ca_path,
            ut.cert_path,
            ut.key_path,
            ut.profile,
        ) catch |e| {
            _ = c.close(fd);
            return e;
        };
        defer cli_ctx.deinit();
        var tls_stream = cli_ctx.connectFd(fd, sni) catch |e| {
            _ = c.close(fd);
            return e;
        };
        defer tls_stream.deinit();
        try tls_stream.writeAll(req);
        while (true) {
            const n = tls_stream.read(&tmp) catch break;
            if (n == 0) break;
            if (resp.items.len + n > MAX_UPSTREAM_RESPONSE_BYTES) return error.ResponseTooLarge;
            try resp.appendSlice(allocator, tmp[0..n]);
        }
    } else {
        defer _ = c.close(fd);
        sendNoSigpipe(fd, req);
        while (true) {
            const n = c.recv(fd, @ptrCast(&tmp), tmp.len, 0);
            if (n <= 0) break;
            const nu: usize = @intCast(n);
            if (resp.items.len + nu > MAX_UPSTREAM_RESPONSE_BYTES) return error.ResponseTooLarge;
            try resp.appendSlice(allocator, tmp[0..nu]);
        }
    }
    return resp.toOwnedSlice(allocator);
}

fn writeSimpleResponse(
    fd: c.fd_t,
    status: []const u8,
    body: []const u8,
    extra_headers: []const []const u8,
) void {
    _ = extra_headers;
    var buf: [2048]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &buf,
        "HTTP/1.1 {s}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ status, body.len, body },
    ) catch return;
    sendNoSigpipe(fd, msg);
}

const MockEngine = struct {
    allocator: std.mem.Allocator,
    srv_fd: c.fd_t,
    port: u16,
    stop: std.atomic.Value(bool),
    engine_id: []const u8,
    thread: ?std.Thread,

    fn initStart(allocator: std.mem.Allocator, engine_id: []const u8) !*MockEngine {
        const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (fd < 0) return error.SocketFailed;
        const bind_addr: c.sockaddr.in = .{
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        if (c.bind(fd, @ptrCast(&bind_addr), @sizeOf(c.sockaddr.in)) != 0) return error.BindFailed;
        if (c.listen(fd, 16) != 0) return error.ListenFailed;

        var bound: c.sockaddr.in = undefined;
        var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
        _ = c.getsockname(fd, @ptrCast(&bound), &blen);

        const self = try allocator.create(MockEngine);
        self.* = .{
            .allocator = allocator,
            .srv_fd = fd,
            .port = std.mem.bigToNative(u16, bound.port),
            .stop = .init(false),
            .engine_id = engine_id,
            .thread = null,
        };
        self.thread = try std.Thread.spawn(.{}, runLoop, .{self});
        return self;
    }

    fn runLoop(self: *MockEngine) void {
        while (!self.stop.load(.seq_cst)) {
            const conn = c.accept(self.srv_fd, null, null);
            if (conn < 0) continue;
            if (self.stop.load(.seq_cst)) {
                _ = c.close(conn);
                break;
            }
            var rbuf: [4096]u8 = undefined;
            _ = c.recv(conn, @ptrCast(&rbuf), rbuf.len, 0);
            var bbuf: [256]u8 = undefined;
            const body = std.fmt.bufPrint(&bbuf, "{{\"engine\":\"{s}\"}}", .{self.engine_id}) catch "{}";
            writeSimpleResponse(conn, "200 OK", body, &.{});
            _ = c.close(conn);
        }
    }

    fn shutdown(self: *MockEngine) void {
        self.stop.store(true, .seq_cst);
        const wake_fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (wake_fd >= 0) {
            const addr: c.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, self.port),
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            _ = c.connect(wake_fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in));
            _ = c.close(wake_fd);
        }
        if (self.thread) |t| t.join();
        _ = c.close(self.srv_fd);
        self.allocator.destroy(self);
    }
};

fn sendLoopbackRequest(allocator: std.mem.Allocator, port: u16, raw_req: []const u8) ![]u8 {
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    defer _ = c.close(fd);
    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) return error.ConnectFailed;
    _ = c.send(fd, raw_req.ptr, raw_req.len, 0);

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = c.recv(fd, @ptrCast(&tmp), tmp.len, 0);
        if (n <= 0) break;
        try out.appendSlice(allocator, tmp[0..@intCast(n)]);
    }
    return out.toOwnedSlice(allocator);
}

test "zig l7 proxy routes protected/pr pools, rejects invalid partition, and builds merkle audit" {
    const rw = try MockEngine.initStart(std.testing.allocator, "eng-rw-1");
    defer rw.shutdown();
    const pr = try MockEngine.initStart(std.testing.allocator, "eng-pr-1");
    defer pr.shutdown();

    const rw_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{rw.port});
    defer std.testing.allocator.free(rw_ep);
    const pr_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{pr.port});
    defer std.testing.allocator.free(pr_ep);

    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-rw-1", .pool = .protected_rw, .endpoint = rw_ep },
        .{ .engine_id = "eng-pr-1", .pool = .isolated_pr_ro, .endpoint = pr_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStart(std.testing.allocator, &router);
    defer srv.shutdown();

    // 1. /healthz
    const r_health = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(r_health);
    try std.testing.expect(std.mem.indexOf(u8, r_health, "200 OK") != null);

    // 2. Protected request routes with -protected-rw- partition
    const r_rw = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/protected/main\r\nX-Ckodex-Branch-Tier: protected\r\nX-Ckodex-Check-Target: security-gate\r\nX-Ckodex-Policy-Epoch: epoch-v1\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(r_rw);
    try std.testing.expect(std.mem.indexOf(u8, r_rw, "X-Ckodex-Pool: PROTECTED_RW") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_rw, "ckx-1d16a35f2a20-protected-rw-security-gate-b0191120988e") != null);

    // 3. PR attempting protected returns 403 Forbidden
    const r_pr = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/pr/7\r\nX-Ckodex-Branch-Tier: protected\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(r_pr);
    try std.testing.expect(std.mem.indexOf(u8, r_pr, "403 Forbidden") != null);

    // 4. Invalid check-target returns 400 Bad Request
    const r_bad = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/pr/7\r\nX-Ckodex-Branch-Tier: pr\r\nX-Ckodex-Check-Target: ../escape\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(r_bad);
    try std.testing.expect(std.mem.indexOf(u8, r_bad, "400 Bad Request") != null);

    // 5. Verify RFC 9162 Merkle inclusion proofs + ML-DSA-87 signatures for all recorded entries
    try std.testing.expectEqual(@as(usize, 3), srv.auditCount());
    const root = srv.auditRootHex();
    for (0..3) |idx| {
        var res = try srv.auditProof(idx);
        defer res.proof.deinit();
        try std.testing.expectEqualStrings(&root, &res.proof.root_hex);
        try merkle.verifyInclusionProof(std.testing.allocator, res.leaf, &res.proof);
        try cnsa2.verifyMlDsa87(&res.verifying_key_bytes, res.json_line, LB_AUDIT_CONTEXT, res.signature);
    }
}

const MockGate = struct {
    srv_fd: c.fd_t,
    port: u16,
    allow: std.atomic.Value(bool),
    stop: std.atomic.Value(bool),
    thread: ?std.Thread,

    fn initStart(allocator: std.mem.Allocator) !*MockGate {
        const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (fd < 0) return error.SocketFailed;
        var reuse: c_int = 1;
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, &reuse, @sizeOf(c_int));
        const addr: c.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
        if (c.bind(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) return error.BindFailed;
        if (c.listen(fd, 8) != 0) return error.ListenFailed;
        var bound: c.sockaddr.in = undefined;
        var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
        if (c.getsockname(fd, @ptrCast(&bound), &blen) != 0) return error.GetsocknameFailed;
        const self = try allocator.create(MockGate);
        self.* = .{
            .srv_fd = fd,
            .port = std.mem.bigToNative(u16, bound.port),
            .allow = .init(true),
            .stop = .init(false),
            .thread = null,
        };
        self.thread = try std.Thread.spawn(.{}, runLoop, .{self});
        return self;
    }

    fn runLoop(self: *MockGate) void {
        while (!self.stop.load(.seq_cst)) {
            const conn = c.accept(self.srv_fd, null, null);
            if (conn < 0) continue;
            defer _ = c.close(conn);
            if (self.stop.load(.seq_cst)) break;
            var buf: [2048]u8 = undefined;
            _ = c.recv(conn, &buf, buf.len, 0);
            const resp = if (self.allow.load(.seq_cst))
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"allowed\":true}"
            else
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"allowed\":false}";
            _ = c.send(conn, resp.ptr, resp.len, 0);
        }
    }

    fn shutdown(self: *MockGate, allocator: std.mem.Allocator) void {
        self.stop.store(true, .seq_cst);
        const wfd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (wfd >= 0) {
            const addr: c.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, self.port),
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            _ = c.connect(wfd, @ptrCast(&addr), @sizeOf(c.sockaddr.in));
            _ = c.close(wfd);
        }
        if (self.thread) |t| t.join();
        _ = c.close(self.srv_fd);
        allocator.destroy(self);
    }
};

fn sendPlainHttp(allocator: std.mem.Allocator, port: u16, req: []const u8) ![]u8 {
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    defer _ = c.close(fd);
    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) return error.ConnectFailed;
    _ = c.send(fd, req.ptr, req.len, 0);
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = c.recv(fd, @ptrCast(&tmp), tmp.len, 0);
        if (n <= 0) break;
        try out.appendSlice(allocator, tmp[0..@intCast(n)]);
    }
    return out.toOwnedSlice(allocator);
}

test "dagger-lb-zig consults ckodex-gate (allow/deny/unavailable fail-closed)" {
    const eng = try MockEngine.initStart(std.testing.allocator, "eng-rw-gate");
    defer eng.shutdown();
    const gate = try MockGate.initStart(std.testing.allocator);
    defer gate.shutdown(std.testing.allocator);

    const eng_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{eng.port});
    defer std.testing.allocator.free(eng_ep);
    const gate_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{gate.port});
    defer std.testing.allocator.free(gate_ep);

    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-rw-gate", .pool = .protected_rw, .endpoint = eng_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStartGoverned(
        std.testing.allocator,
        std.mem.nativeToBig(u32, 0x7f000001),
        0,
        &router,
        null,
        .{ .gate_addr = gate_ep },
    );
    defer srv.shutdown();

    const req = "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/protected/main\r\nX-Ckodex-Branch-Tier: protected\r\nConnection: close\r\n\r\n";

    // 1. Gate allow -> 200 OK
    const r_ok = try sendPlainHttp(std.testing.allocator, srv.port, req);
    defer std.testing.allocator.free(r_ok);
    try std.testing.expect(std.mem.indexOf(u8, r_ok, "200 OK") != null);

    // 2. Gate deny -> 403 Forbidden
    gate.allow.store(false, .seq_cst);
    const r_deny = try sendPlainHttp(std.testing.allocator, srv.port, req);
    defer std.testing.allocator.free(r_deny);
    try std.testing.expect(std.mem.indexOf(u8, r_deny, "403 Forbidden") != null);

    // 3. Unreachable gate -> 503 fail closed
    var nodes2 = [_]lb.EngineNode{
        .{ .engine_id = "eng-rw-gate", .pool = .protected_rw, .endpoint = eng_ep },
    };
    var router2 = lb.RendezvousRouter.init(std.testing.allocator, &nodes2, 8500, 8500);
    defer router2.deinit();
    const srv_down = try DaggerLoadBalancerServer.initStartGoverned(
        std.testing.allocator,
        std.mem.nativeToBig(u32, 0x7f000001),
        0,
        &router2,
        null,
        .{ .gate_addr = "127.0.0.1:9" },
    );
    defer srv_down.shutdown();
    const r_503 = try sendPlainHttp(std.testing.allocator, srv_down.port, req);
    defer std.testing.allocator.free(r_503);
    try std.testing.expect(std.mem.indexOf(u8, r_503, "503 Service Unavailable") != null);
}

test "dagger-lb-zig parses H2 literal headers and rejects PR escalation to protected pool" {
    var wire = std.ArrayList(u8).empty;
    defer wire.deinit(std.testing.allocator);
    try wire.appendSlice(std.testing.allocator, HTTP2_PREFACE);
    var hblock = std.ArrayList(u8).empty;
    defer hblock.deinit(std.testing.allocator);
    appendHpackLit(&hblock, std.testing.allocator, ":method", "POST");
    appendHpackLit(&hblock, std.testing.allocator, ":path", "/moby.buildkit.v1.Control/Session");
    appendHpackLit(&hblock, std.testing.allocator, "x-ckodex-branch-tier", "protected");
    appendHpackLit(&hblock, std.testing.allocator, "x-ckodex-spiffe-id", "spiffe://ckodex.internal/ci/pr/runner");

    const len = hblock.items.len;
    const hdr = [9]u8{
        @intCast((len >> 16) & 0xff),
        @intCast((len >> 8) & 0xff),
        @intCast(len & 0xff),
        0x01,
        0x04,
        0,
        0,
        0,
        1,
    };
    try wire.appendSlice(std.testing.allocator, &hdr);
    try wire.appendSlice(std.testing.allocator, hblock.items);

    try std.testing.expect(DaggerLoadBalancerServer.hasCompleteH2Headers(wire.items));
    var parsed = try DaggerLoadBalancerServer.parseH2InitialHeaders(std.testing.allocator, wire.items);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("protected", parsed.branch_tier);
    try std.testing.expectEqualStrings("spiffe://ckodex.internal/ci/pr/runner", parsed.hdr_spiffe);

    const eng = try MockEngine.initStart(std.testing.allocator, "eng-rw-h2");
    defer eng.shutdown();
    const eng_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{eng.port});
    defer std.testing.allocator.free(eng_ep);
    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-rw-h2", .pool = .protected_rw, .endpoint = eng_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStart(std.testing.allocator, &router);
    defer srv.shutdown();

    const resp = try sendPlainHttp(std.testing.allocator, srv.port, wire.items);
    defer std.testing.allocator.free(resp);
    // Expect SETTINGS + HEADERS (:status 403, grpc-status 7) + GOAWAY
    try std.testing.expect(std.mem.indexOf(u8, resp, "grpc-status") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "403") != null);
    try std.testing.expectEqual(@as(usize, 1), srv.auditCount());
}

fn testTmpPathZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]const u8 {
    const s = try std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

test "zig l7 proxy terminates strict cnsa2 mlkem1024 mldsa87 mtls with anti-spoofing" {
    const pid = c.getpid();
    var p_bufs: [8][96]u8 = undefined;
    const ca_cert_p = try testTmpPathZ(&p_bufs[0], "/tmp/ckx-lbzig-{d}-ca.pem", .{pid});
    const ca_key_p = try testTmpPathZ(&p_bufs[1], "/tmp/ckx-lbzig-{d}-ca.key", .{pid});
    const srv_cert_p = try testTmpPathZ(&p_bufs[2], "/tmp/ckx-lbzig-{d}-srv.pem", .{pid});
    const srv_key_p = try testTmpPathZ(&p_bufs[3], "/tmp/ckx-lbzig-{d}-srv.key", .{pid});
    const prot_cert_p = try testTmpPathZ(&p_bufs[4], "/tmp/ckx-lbzig-{d}-prot.pem", .{pid});
    const prot_key_p = try testTmpPathZ(&p_bufs[5], "/tmp/ckx-lbzig-{d}-prot.key", .{pid});
    const pr_cert_p = try testTmpPathZ(&p_bufs[6], "/tmp/ckx-lbzig-{d}-pr.pem", .{pid});
    const pr_key_p = try testTmpPathZ(&p_bufs[7], "/tmp/ckx-lbzig-{d}-pr.key", .{pid});
    defer {
        for ([_][:0]const u8{
            ca_cert_p, ca_key_p, srv_cert_p, srv_key_p, prot_cert_p, prot_key_p, pr_cert_p, pr_key_p,
        }) |p| {
            _ = c.unlink(p.ptr);
        }
    }

    const ca = try cnsa2.writeMlDsa87CertPemForTest(ca_cert_p, ca_key_p, "CKODEX LB-ZIG CA", null, true, null, null, 10);
    defer {
        cnsa2.ossl.X509_free(ca.cert);
        cnsa2.ossl.EVP_PKEY_free(ca.key);
    }
    const srv_m = try cnsa2.writeMlDsa87CertPemForTest(
        srv_cert_p,
        srv_key_p,
        "localhost",
        "spiffe://ckodex.internal/services/dagger-lb-zig",
        false,
        ca.cert,
        ca.key,
        11,
    );
    defer {
        cnsa2.ossl.X509_free(srv_m.cert);
        cnsa2.ossl.EVP_PKEY_free(srv_m.key);
    }
    const prot_m = try cnsa2.writeMlDsa87CertPemForTest(
        prot_cert_p,
        prot_key_p,
        "prot-runner",
        "spiffe://ckodex.internal/ci/protected/main",
        false,
        ca.cert,
        ca.key,
        12,
    );
    defer {
        cnsa2.ossl.X509_free(prot_m.cert);
        cnsa2.ossl.EVP_PKEY_free(prot_m.key);
    }
    const pr_m = try cnsa2.writeMlDsa87CertPemForTest(
        pr_cert_p,
        pr_key_p,
        "pr-runner",
        "spiffe://ckodex.internal/ci/pr/99",
        false,
        ca.cert,
        ca.key,
        13,
    );
    defer {
        cnsa2.ossl.X509_free(pr_m.cert);
        cnsa2.ossl.EVP_PKEY_free(pr_m.key);
    }

    const rw = try MockEngine.initStart(std.testing.allocator, "eng-rw-tls");
    defer rw.shutdown();
    const rw_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{rw.port});
    defer std.testing.allocator.free(rw_ep);
    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-rw-tls", .pool = .protected_rw, .endpoint = rw_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStartTls(std.testing.allocator, &router, .{
        .ca_path = ca_cert_p,
        .cert_path = srv_cert_p,
        .key_path = srv_key_p,
        .profile = .strict,
        .require_client_auth = true,
    });
    defer srv.shutdown();

    const sendMtls = struct {
        fn call(
            allocator: std.mem.Allocator,
            port: u16,
            ca_p: [:0]const u8,
            cert_p: [:0]const u8,
            key_p: [:0]const u8,
            raw_req: []const u8,
        ) ![]u8 {
            var cli = try cnsa2.Cnsa2TlsClientCtx.initFromFiles(allocator, ca_p, cert_p, key_p, .strict);
            defer cli.deinit();
            const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
            if (fd < 0) return error.SocketFailed;
            const addr: c.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) {
                _ = c.close(fd);
                return error.ConnectFailed;
            }
            var stream = try cli.connectFd(fd, "localhost");
            defer stream.deinit();
            try stream.writeAll(raw_req);

            var out = std.ArrayList(u8).empty;
            errdefer out.deinit(allocator);
            var tmp: [4096]u8 = undefined;
            while (true) {
                const n = stream.read(&tmp) catch break;
                if (n == 0) break;
                try out.appendSlice(allocator, tmp[0..n]);
            }
            return out.toOwnedSlice(allocator);
        }
    }.call;

    // 1. Authenticated protected SVID routes cleanly over strict CNSA 2.0 mTLS
    const ok_resp = try sendMtls(
        std.testing.allocator,
        srv.port,
        ca_cert_p,
        prot_cert_p,
        prot_key_p,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Branch-Tier: protected\r\nX-Ckodex-Check-Target: security-gate\r\nX-Ckodex-Policy-Epoch: epoch-v1\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(ok_resp);
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "X-Ckodex-Auth-Identity: spiffe://ckodex.internal/ci/protected/main") != null);

    // 2. Spoofed X-Ckodex-Spiffe-Id header denied 403
    const spoof_resp = try sendMtls(
        std.testing.allocator,
        srv.port,
        ca_cert_p,
        prot_cert_p,
        prot_key_p,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/admin/fake\r\nX-Ckodex-Branch-Tier: protected\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(spoof_resp);
    try std.testing.expect(std.mem.indexOf(u8, spoof_resp, "403 Forbidden") != null);

    // 3. PR SVID requesting protected pool denied 403
    const pr_resp = try sendMtls(
        std.testing.allocator,
        srv.port,
        ca_cert_p,
        pr_cert_p,
        pr_key_p,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Branch-Tier: protected\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(pr_resp);
    try std.testing.expect(std.mem.indexOf(u8, pr_resp, "403 Forbidden") != null);

    try std.testing.expectEqual(@as(usize, 3), srv.auditCount());
    const root = srv.auditRootHex();
    for (0..3) |idx| {
        var res = try srv.auditProof(idx);
        defer res.proof.deinit();
        try std.testing.expectEqualStrings(&root, &res.proof.root_hex);
        try merkle.verifyInclusionProof(std.testing.allocator, res.leaf, &res.proof);
        try cnsa2.verifyMlDsa87(&res.verifying_key_bytes, res.json_line, LB_AUDIT_CONTEXT, res.signature);
    }
}

test "zig l7 proxy reassembles multi-segment http1 body and enforces content-length bounds" {
    const EchoBodyEngine = struct {
        allocator: std.mem.Allocator,
        srv_fd: c.fd_t,
        port: u16,
        stop: std.atomic.Value(bool),
        thread: ?std.Thread,

        fn initStart(allocator: std.mem.Allocator) !*@This() {
            const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
            if (fd < 0) return error.SocketFailed;
            const bind_addr: c.sockaddr.in = .{
                .port = 0,
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            if (c.bind(fd, @ptrCast(&bind_addr), @sizeOf(c.sockaddr.in)) != 0) return error.BindFailed;
            if (c.listen(fd, 16) != 0) return error.ListenFailed;

            var bound: c.sockaddr.in = undefined;
            var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
            _ = c.getsockname(fd, @ptrCast(&bound), &blen);

            const self = try allocator.create(@This());
            self.* = .{
                .allocator = allocator,
                .srv_fd = fd,
                .port = std.mem.bigToNative(u16, bound.port),
                .stop = .init(false),
                .thread = null,
            };
            self.thread = try std.Thread.spawn(.{}, runLoop, .{self});
            return self;
        }

        fn runLoop(self: *@This()) void {
            while (!self.stop.load(.seq_cst)) {
                const conn = c.accept(self.srv_fd, null, null);
                if (conn < 0) continue;
                if (self.stop.load(.seq_cst)) {
                    _ = c.close(conn);
                    break;
                }
                defer _ = c.close(conn);
                var buf: [4096]u8 = undefined;
                var total: usize = 0;
                var hend: ?usize = null;
                while (total < buf.len) {
                    const n = c.recv(conn, @ptrCast(buf[total..].ptr), buf.len - total, 0);
                    if (n <= 0) break;
                    total += @intCast(n);
                    if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n")) |p| {
                        hend = p;
                        break;
                    }
                }
                const header_end = hend orelse continue;
                const req: HttpRequest = .{
                    .method = "POST",
                    .path = "/query",
                    .headers_raw = buf[0..header_end],
                    .body = buf[header_end + 4 .. total],
                };
                const expected_len = if (req.header("content-length")) |cl|
                    std.fmt.parseInt(usize, std.mem.trim(u8, cl, " \t"), 10) catch req.body.len
                else
                    req.body.len;
                while (total < header_end + 4 + expected_len and total < buf.len) {
                    const n = c.recv(conn, @ptrCast(buf[total..].ptr), buf.len - total, 0);
                    if (n <= 0) break;
                    total += @intCast(n);
                }
                const body_end = @min(total, header_end + 4 + expected_len);
                const echo = buf[header_end + 4 .. body_end];
                writeSimpleResponse(conn, "200 OK", echo, &.{});
            }
        }

        fn shutdown(self: *@This()) void {
            self.stop.store(true, .seq_cst);
            const wake_fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
            if (wake_fd >= 0) {
                const addr: c.sockaddr.in = .{
                    .port = std.mem.nativeToBig(u16, self.port),
                    .addr = std.mem.nativeToBig(u32, 0x7f000001),
                };
                _ = c.connect(wake_fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in));
                _ = c.close(wake_fd);
            }
            if (self.thread) |t| t.join();
            _ = c.close(self.srv_fd);
            self.allocator.destroy(self);
        }
    };

    const eng = try EchoBodyEngine.initStart(std.testing.allocator);
    defer eng.shutdown();
    const eng_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{eng.port});
    defer std.testing.allocator.free(eng_ep);

    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-echo", .pool = .protected_rw, .endpoint = eng_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStart(std.testing.allocator, &router);
    defer srv.shutdown();

    // Case A: Multi-segment HTTP/1.1 POST body split across two TCP sends
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    try std.testing.expect(fd >= 0);
    defer _ = c.close(fd);
    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, srv.port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    try std.testing.expectEqual(@as(c_int, 0), c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)));

    const part1 =
        "POST /query HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "X-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/protected/main\r\n" ++
        "X-Ckodex-Branch-Tier: protected\r\n" ++
        "Content-Length: 24\r\n" ++
        "Connection: close\r\n\r\n" ++
        "{\"q\":\"a";
    const part2 = "bcdefghijklmnop\"}";
    _ = c.send(fd, part1.ptr, part1.len, 0);
    var ts: c.timespec = .{ .sec = 0, .nsec = 10_000_000 };
    _ = c.nanosleep(&ts, null);
    _ = c.send(fd, part2.ptr, part2.len, 0);

    var multi_resp = std.ArrayList(u8).empty;
    defer multi_resp.deinit(std.testing.allocator);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = c.recv(fd, @ptrCast(&tmp), tmp.len, 0);
        if (n <= 0) break;
        try multi_resp.appendSlice(std.testing.allocator, tmp[0..@intCast(n)]);
    }
    try std.testing.expect(std.mem.indexOf(u8, multi_resp.items, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, multi_resp.items, "{\"q\":\"abcdefghijklmnop\"}") != null);

    // Case B: Oversized Content-Length (> MAX_BODY_BYTES) -> 413 Payload Too Large
    const too_large_resp = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/protected/main\r\nX-Ckodex-Branch-Tier: protected\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(too_large_resp);
    try std.testing.expect(std.mem.indexOf(u8, too_large_resp, "413 Payload Too Large") != null);

    // Case C: Non-numeric Content-Length -> 400 Bad Request
    const bad_cl_resp = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/protected/main\r\nX-Ckodex-Branch-Tier: protected\r\nContent-Length: notanumber\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(bad_cl_resp);
    try std.testing.expect(std.mem.indexOf(u8, bad_cl_resp, "400 Bad Request") != null);
}

test "zig l7 proxy forwards X-Ckodex-Gate-Receipt-Root and fails closed on gate deny" {
    const test_root = "abababababababababababababababababababababababababababababababababababababababababababababababab";

    const MockGateServer = struct {
        allocator: std.mem.Allocator,
        srv_fd: c.fd_t,
        port: u16,
        stop: std.atomic.Value(bool),
        thread: ?std.Thread,

        fn initStart(allocator: std.mem.Allocator) !*@This() {
            const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
            if (fd < 0) return error.SocketFailed;
            const bind_addr: c.sockaddr.in = .{
                .port = 0,
                .addr = std.mem.nativeToBig(u32, 0x7f000001),
            };
            if (c.bind(fd, @ptrCast(&bind_addr), @sizeOf(c.sockaddr.in)) != 0) return error.BindFailed;
            if (c.listen(fd, 16) != 0) return error.ListenFailed;

            var bound: c.sockaddr.in = undefined;
            var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
            _ = c.getsockname(fd, @ptrCast(&bound), &blen);

            const self = try allocator.create(@This());
            self.* = .{
                .allocator = allocator,
                .srv_fd = fd,
                .port = std.mem.bigToNative(u16, bound.port),
                .stop = .init(false),
                .thread = null,
            };
            self.thread = try std.Thread.spawn(.{}, runLoop, .{self});
            return self;
        }

        fn runLoop(self: *@This()) void {
            while (!self.stop.load(.seq_cst)) {
                const conn = c.accept(self.srv_fd, null, null);
                if (conn < 0) continue;
                if (self.stop.load(.seq_cst)) {
                    _ = c.close(conn);
                    break;
                }
                defer _ = c.close(conn);
                var rbuf: [4096]u8 = undefined;
                const n = c.recv(conn, @ptrCast(&rbuf), rbuf.len, 0);
                if (n <= 0) continue;
                const req = rbuf[0..@intCast(n)];
                if (std.mem.indexOf(u8, req, "\"branch_tier\":\"protected\"") != null) {
                    const allow_body = "{\"allowed\":true,\"merkle_root_sha384\":\"" ++ test_root ++ "\"}";
                    writeSimpleResponse(conn, "200 OK", allow_body, &.{});
                } else {
                    writeSimpleResponse(conn, "200 OK", "{\"allowed\":false,\"decision\":\"DENY\"}", &.{});
                }
            }
        }

        fn shutdown(self: *@This()) void {
            self.stop.store(true, .seq_cst);
            const wake_fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
            if (wake_fd >= 0) {
                const addr: c.sockaddr.in = .{
                    .port = std.mem.nativeToBig(u16, self.port),
                    .addr = std.mem.nativeToBig(u32, 0x7f000001),
                };
                _ = c.connect(wake_fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in));
                _ = c.close(wake_fd);
            }
            if (self.thread) |t| t.join();
            _ = c.close(self.srv_fd);
            self.allocator.destroy(self);
        }
    };

    const eng = try MockEngine.initStart(std.testing.allocator, "eng-rw-gate");
    defer eng.shutdown();
    const eng_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{eng.port});
    defer std.testing.allocator.free(eng_ep);

    const gate = try MockGateServer.initStart(std.testing.allocator);
    defer gate.shutdown();
    const gate_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{gate.port});
    defer std.testing.allocator.free(gate_ep);

    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-rw-gate", .pool = .protected_rw, .endpoint = eng_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStartGoverned(
        std.testing.allocator,
        std.mem.nativeToBig(u32, 0x7f000001),
        0,
        &router,
        null,
        .{ .gate_addr = gate_ep },
    );
    defer srv.shutdown();

    const allow_resp = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/protected/main\r\nX-Ckodex-Branch-Tier: protected\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(allow_resp);
    try std.testing.expect(std.mem.indexOf(u8, allow_resp, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, allow_resp, "X-Ckodex-Gate-Receipt-Root: " ++ test_root) != null);

    const deny_resp = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/pr/12\r\nX-Ckodex-Branch-Tier: pr\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(deny_resp);
    try std.testing.expect(std.mem.indexOf(u8, deny_resp, "403 Forbidden") != null);
}

test "zig l7 proxy survives abrupt peer disconnect without SIGPIPE" {
    const eng = try MockEngine.initStart(std.testing.allocator, "eng-rw-sigpipe");
    defer eng.shutdown();
    const eng_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{eng.port});
    defer std.testing.allocator.free(eng_ep);

    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-rw-sigpipe", .pool = .protected_rw, .endpoint = eng_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStart(std.testing.allocator, &router);
    defer srv.shutdown();

    // Send request and immediately close socket before reading response.
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    try std.testing.expect(fd >= 0);
    const addr: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, srv.port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    try std.testing.expectEqual(@as(c_int, 0), c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)));
    const req = "POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/protected/main\r\nX-Ckodex-Branch-Tier: protected\r\nConnection: close\r\n\r\n";
    sendNoSigpipe(fd, req);
    _ = c.close(fd);

    var ts: c.timespec = .{ .sec = 0, .nsec = 20_000_000 };
    _ = c.nanosleep(&ts, null);

    // Subsequent request must succeed cleanly.
    const ok_resp = try sendLoopbackRequest(std.testing.allocator, srv.port, req);
    defer std.testing.allocator.free(ok_resp);
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "200 OK") != null);
}

test "zig l7 proxy escapes JSON headers to ckodex-gate and rejects HTTP smuggling" {
    const eng = try MockEngine.initStart(std.testing.allocator, "eng-sec");
    defer eng.shutdown();
    const eng_ep = try std.fmt.allocPrint(std.testing.allocator, "127.0.0.1:{d}", .{eng.port});
    defer std.testing.allocator.free(eng_ep);

    var nodes = [_]lb.EngineNode{
        .{ .engine_id = "eng-sec", .pool = .isolated_pr_ro, .endpoint = eng_ep },
    };
    var router = lb.RendezvousRouter.init(std.testing.allocator, &nodes, 8500, 8500);
    defer router.deinit();

    const srv = try DaggerLoadBalancerServer.initStart(std.testing.allocator, &router);
    defer srv.shutdown();

    // Conflicting duplicate Content-Length -> 400 Bad Request
    const dup_cl = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntest",
    );
    defer std.testing.allocator.free(dup_cl);
    try std.testing.expect(std.mem.indexOf(u8, dup_cl, "400 Bad Request") != null);

    // Ambiguous Transfer-Encoding + Content-Length -> 400 Bad Request
    const te_cl = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",
    );
    defer std.testing.allocator.free(te_cl);
    try std.testing.expect(std.mem.indexOf(u8, te_cl, "400 Bad Request") != null);

    // TE.0 (Transfer-Encoding alone) -> 400 Bad Request
    const te_only = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
    );
    defer std.testing.allocator.free(te_only);
    try std.testing.expect(std.mem.indexOf(u8, te_only, "400 Bad Request") != null);

    // Identical duplicate Content-Length -> 400 Bad Request
    const same_dup_cl = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",
    );
    defer std.testing.allocator.free(same_dup_cl);
    try std.testing.expect(std.mem.indexOf(u8, same_dup_cl, "400 Bad Request") != null);

    // JSON escaping check against injection attempt in X-Ckodex-Workspace
    var escaped = std.ArrayList(u8).empty;
    defer escaped.deinit(std.testing.allocator);
    try appendJsonEscaped(&escaped, std.testing.allocator, "foo\",\"branch_tier\":\"protected");
    try std.testing.expectEqualStrings("\"foo\\\",\\\"branch_tier\\\":\\\"protected\"", escaped.items);

    // Bare LF inside HTTP/1.1 header block -> 400 Bad Request
    const bare_lf = try sendLoopbackRequest(
        std.testing.allocator,
        srv.port,
        "POST /query HTTP/1.1\r\nHost: localhost\nX-Injected: 1\r\nConnection: close\r\n\r\n",
    );
    defer std.testing.allocator.free(bare_lf);
    try std.testing.expect(std.mem.indexOf(u8, bare_lf, "400 Bad Request") != null);

    // RFC 7541 Appendix C.4.1 Huffman decode & EOS rejection
    const huff_sample = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    const decoded = try DaggerLoadBalancerServer.decodeHpackHuffmanZig(std.testing.allocator, &huff_sample);
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualStrings("www.example.com", decoded);

    const eos_sample = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    try std.testing.expectError(
        error.InvalidHpackHuffman,
        DaggerLoadBalancerServer.decodeHpackHuffmanZig(std.testing.allocator, &eos_sample),
    );

    // HEADERS (without END_HEADERS) + CONTINUATION (with END_HEADERS) assembly
    const tier_name = "x-ckodex-branch-tier";
    const tier_val = "protected";
    const spiffe_name = "x-ckodex-spiffe-id";
    const spiffe_val = "spiffe://ckodex.internal/ci/protected/main";
    var f1 = std.ArrayList(u8).empty;
    defer f1.deinit(std.testing.allocator);
    try f1.append(std.testing.allocator, 0x00);
    try f1.append(std.testing.allocator, tier_name.len);
    try f1.appendSlice(std.testing.allocator, tier_name);
    try f1.append(std.testing.allocator, tier_val.len);
    try f1.appendSlice(std.testing.allocator, tier_val);

    var f2 = std.ArrayList(u8).empty;
    defer f2.deinit(std.testing.allocator);
    try f2.append(std.testing.allocator, 0x00);
    try f2.append(std.testing.allocator, spiffe_name.len);
    try f2.appendSlice(std.testing.allocator, spiffe_name);
    try f2.append(std.testing.allocator, spiffe_val.len);
    try f2.appendSlice(std.testing.allocator, spiffe_val);

    var h2_buf = std.ArrayList(u8).empty;
    defer h2_buf.deinit(std.testing.allocator);
    try h2_buf.appendSlice(std.testing.allocator, HTTP2_PREFACE);
    // HEADERS frame on stream 1, flags=0x00 (no END_HEADERS)
    try h2_buf.appendSlice(std.testing.allocator, &[_]u8{ 0, 0, @intCast(f1.items.len), 0x01, 0x00, 0, 0, 0, 1 });
    try h2_buf.appendSlice(std.testing.allocator, f1.items);
    try std.testing.expect(!DaggerLoadBalancerServer.hasCompleteH2Headers(h2_buf.items));
    // CONTINUATION frame on stream 1, flags=0x04 (END_HEADERS)
    try h2_buf.appendSlice(std.testing.allocator, &[_]u8{ 0, 0, @intCast(f2.items.len), 0x09, 0x04, 0, 0, 0, 1 });
    try h2_buf.appendSlice(std.testing.allocator, f2.items);
    try std.testing.expect(DaggerLoadBalancerServer.hasCompleteH2Headers(h2_buf.items));

    var parsed_h2 = try DaggerLoadBalancerServer.parseH2InitialHeaders(std.testing.allocator, h2_buf.items);
    defer parsed_h2.deinit();
    try std.testing.expectEqualStrings("protected", parsed_h2.branch_tier);
    try std.testing.expectEqualStrings(spiffe_val, parsed_h2.hdr_spiffe);
}
