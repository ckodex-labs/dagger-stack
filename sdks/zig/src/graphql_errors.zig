//! Structured GraphQL error and Dagger `EXEC_ERROR` extension parser for `sdks/zig`.
//! Uses `std.json.parseFromSlice` with explicit `deinit` and zero panics on malformed input.
const std = @import("std");

pub const GraphQlErrorLocation = struct {
    line: u32,
    column: u32,
};

pub const GraphQlPathSegment = union(enum) {
    field: []const u8,
    index: u32,
};

pub const GraphQlExecError = struct {
    cmd: []const []const u8,
    exit_code: i32,
    stdout: []const u8,
    stderr: []const u8,
};

pub const GraphQlExtension = union(enum) {
    exec_error: GraphQlExecError,
    other: ?[]const u8,
};

pub const GraphQlErrorMessage = struct {
    message: []const u8,
    locations: []const GraphQlErrorLocation,
    path: []const GraphQlPathSegment,
    extensions: ?GraphQlExtension,
};

pub const ParseError = error{
    EmptyPayload,
    InvalidJson,
    InvalidEnvelope,
    InvalidErrorsField,
    InvalidErrorEntry,
    InvalidPathSegment,
    OutOfMemory,
};

/// Owns all memory for parsed GraphQL errors. Call `deinit()` when done.
pub const ParsedGraphQlErrors = struct {
    arena: std.heap.ArenaAllocator,
    errors: []const GraphQlErrorMessage,

    pub fn deinit(self: *ParsedGraphQlErrors) void {
        self.arena.deinit();
        self.errors = &.{};
    }

    pub fn findExecError(self: *const ParsedGraphQlErrors) ?*const GraphQlExecError {
        for (self.errors) |*entry| {
            if (entry.extensions) |*ext| {
                switch (ext.*) {
                    .exec_error => |*exec| return exec,
                    .other => {},
                }
            }
        }
        return null;
    }
};

fn parseLocation(val: std.json.Value) ?GraphQlErrorLocation {
    if (val != .object) return null;
    const line_val = val.object.get("line") orelse return null;
    const col_val = val.object.get("column") orelse return null;
    if (line_val != .integer or col_val != .integer) return null;
    if (line_val.integer < 0 or col_val.integer < 0) return null;
    if (line_val.integer > std.math.maxInt(u32) or col_val.integer > std.math.maxInt(u32)) return null;
    return .{
        .line = @intCast(line_val.integer),
        .column = @intCast(col_val.integer),
    };
}

fn parsePathSegment(allocator: std.mem.Allocator, val: std.json.Value) ParseError!GraphQlPathSegment {
    return switch (val) {
        .string => |s| .{ .field = try allocator.dupe(u8, s) },
        .integer => |n| {
            if (n < 0 or n > std.math.maxInt(u32)) return error.InvalidPathSegment;
            return .{ .index = @intCast(n) };
        },
        else => error.InvalidPathSegment,
    };
}

fn parseExtensions(allocator: std.mem.Allocator, val: std.json.Value) ParseError!?GraphQlExtension {
    if (val == .null) return null;
    if (val != .object) return error.InvalidErrorEntry;
    const type_val = val.object.get("_type") orelse {
        return .{ .other = null };
    };
    if (type_val != .string) {
        return .{ .other = null };
    }
    const kind = std.mem.trim(u8, type_val.string, " \t\r\n");
    if (!std.mem.eql(u8, kind, "EXEC_ERROR")) {
        return .{ .other = if (kind.len > 0) try allocator.dupe(u8, kind) else null };
    }

    var cmd_list: []const []const u8 = &.{};
    if (val.object.get("cmd")) |cmd_val| {
        if (cmd_val == .array) {
            const tmp = try allocator.alloc([]const u8, cmd_val.array.items.len);
            var n: usize = 0;
            for (cmd_val.array.items) |item| {
                if (item != .string) continue;
                tmp[n] = try allocator.dupe(u8, item.string);
                n += 1;
            }
            cmd_list = tmp[0..n];
        }
    }

    var exit_code: i32 = -1;
    if (val.object.get("exitCode")) |ec_val| {
        if (ec_val == .integer) {
            if (ec_val.integer >= std.math.minInt(i32) and ec_val.integer <= std.math.maxInt(i32)) {
                exit_code = @intCast(ec_val.integer);
            }
        }
    }

    const stdout: []const u8 = if (val.object.get("stdout")) |out_val|
        if (out_val == .string) try allocator.dupe(u8, out_val.string) else ""
    else
        "";

    const stderr: []const u8 = if (val.object.get("stderr")) |err_val|
        if (err_val == .string) try allocator.dupe(u8, err_val.string) else ""
    else
        "";

    return .{
        .exec_error = .{
            .cmd = cmd_list,
            .exit_code = exit_code,
            .stdout = stdout,
            .stderr = stderr,
        },
    };
}

/// Parses the top-level `"errors"` array from a GraphQL JSON response payload.
/// Returns an empty `ParsedGraphQlErrors` when `"errors"` is absent, null, or empty.
pub fn parseGraphQlErrors(backing_allocator: std.mem.Allocator, payload: []const u8) ParseError!ParsedGraphQlErrors {
    const trimmed = std.mem.trim(u8, payload, " \t\r\n");
    if (trimmed.len == 0) return error.EmptyPayload;

    var arena = std.heap.ArenaAllocator.init(backing_allocator);
    errdefer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, trimmed, .{}) catch {
        return error.InvalidJson;
    };
    if (parsed.value != .object) return error.InvalidEnvelope;

    const errors_val = parsed.value.object.get("errors") orelse {
        return .{ .arena = arena, .errors = &.{} };
    };
    if (errors_val == .null) {
        return .{ .arena = arena, .errors = &.{} };
    }
    if (errors_val != .array) return error.InvalidErrorsField;
    if (errors_val.array.items.len == 0) {
        return .{ .arena = arena, .errors = &.{} };
    }

    const out = try a.alloc(GraphQlErrorMessage, errors_val.array.items.len);
    for (errors_val.array.items, 0..) |item, i| {
        if (item != .object) return error.InvalidErrorEntry;
        const msg_val = item.object.get("message");
        const message: []const u8 = if (msg_val) |mv|
            if (mv == .string) try a.dupe(u8, mv.string) else ""
        else
            "";

        var locations: []const GraphQlErrorLocation = &.{};
        if (item.object.get("locations")) |loc_val| {
            if (loc_val == .array) {
                const tmp = try a.alloc(GraphQlErrorLocation, loc_val.array.items.len);
                var n: usize = 0;
                for (loc_val.array.items) |lv| {
                    if (parseLocation(lv)) |loc| {
                        tmp[n] = loc;
                        n += 1;
                    }
                }
                locations = tmp[0..n];
            }
        }

        var path: []const GraphQlPathSegment = &.{};
        if (item.object.get("path")) |path_val| {
            if (path_val == .array) {
                const tmp = try a.alloc(GraphQlPathSegment, path_val.array.items.len);
                for (path_val.array.items, 0..) |pv, j| {
                    tmp[j] = try parsePathSegment(a, pv);
                }
                path = tmp;
            }
        }

        const ext: ?GraphQlExtension = if (item.object.get("extensions")) |ev|
            try parseExtensions(a, ev)
        else
            null;

        out[i] = .{
            .message = message,
            .locations = locations,
            .path = path,
            .extensions = ext,
        };
    }

    return .{
        .arena = arena,
        .errors = out,
    };
}

test "parseGraphQlErrors parses EXEC_ERROR extension and metadata" {
    const payload =
        \\{
        \\  "data": null,
        \\  "errors": [{
        \\    "message": "process failed: exit code 42",
        \\    "locations": [{"line": 3, "column": 7}],
        \\    "path": ["container", "withExec", 0, "stdout"],
        \\    "extensions": {
        \\      "_type": "EXEC_ERROR",
        \\      "cmd": ["sh", "-c", "exit 42"],
        \\      "exitCode": 42,
        \\      "stdout": "hello-out",
        \\      "stderr": "hello-err"
        \\    }
        \\  }]
        \\}
    ;
    var res = try parseGraphQlErrors(std.testing.allocator, payload);
    defer res.deinit();

    try std.testing.expectEqual(@as(usize, 1), res.errors.len);
    const e = res.errors[0];
    try std.testing.expectEqualStrings("process failed: exit code 42", e.message);
    try std.testing.expectEqual(@as(usize, 1), e.locations.len);
    try std.testing.expectEqual(@as(u32, 3), e.locations[0].line);
    try std.testing.expectEqual(@as(u32, 7), e.locations[0].column);
    try std.testing.expectEqual(@as(usize, 4), e.path.len);
    try std.testing.expectEqualStrings("container", e.path[0].field);
    try std.testing.expectEqual(@as(u32, 0), e.path[2].index);

    const exec = res.findExecError() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 42), exec.exit_code);
    try std.testing.expectEqual(@as(usize, 3), exec.cmd.len);
    try std.testing.expectEqualStrings("exit 42", exec.cmd[2]);
    try std.testing.expectEqualStrings("hello-out", exec.stdout);
    try std.testing.expectEqualStrings("hello-err", exec.stderr);
}

test "parseGraphQlErrors handles empty, other extension, and malformed inputs" {
    for ([_][]const u8{
        \\{"data":{"version":"v1.0.1"}}
        ,
        \\{"data":{},"errors":null}
        ,
        \\{"data":{},"errors":[]}
        ,
    }) |ok_payload| {
        var ok = try parseGraphQlErrors(std.testing.allocator, ok_payload);
        defer ok.deinit();
        try std.testing.expectEqual(@as(usize, 0), ok.errors.len);
    }

    var other = try parseGraphQlErrors(
        std.testing.allocator,
        \\{"errors":[{"message":"custom","extensions":{"_type":"CUSTOM_ERR"}}]}
        ,
    );
    defer other.deinit();
    try std.testing.expectEqual(@as(usize, 1), other.errors.len);
    try std.testing.expect(other.findExecError() == null);
    try std.testing.expectEqualStrings("CUSTOM_ERR", other.errors[0].extensions.?.other.?);

    try std.testing.expectError(error.EmptyPayload, parseGraphQlErrors(std.testing.allocator, ""));
    try std.testing.expectError(error.InvalidJson, parseGraphQlErrors(std.testing.allocator, "{bad-json"));
    try std.testing.expectError(error.InvalidEnvelope, parseGraphQlErrors(std.testing.allocator, "[]"));
    try std.testing.expectError(error.InvalidErrorsField, parseGraphQlErrors(std.testing.allocator, "{\"errors\":\"nope\"}"));
    try std.testing.expectError(error.InvalidPathSegment, parseGraphQlErrors(std.testing.allocator, "{\"errors\":[{\"path\":[true]}]}"));
}
