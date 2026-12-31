//! Standalone in-repo Dagger v1.0.0 core definitions, secret scheme registry,
//! GraphQL Selection builder, and core API markers for `sdks/zig` (zero sibling dependency).
const std = @import("std");

pub const core = struct {
    pub const version = struct {
        pub const engine_version: []const u8 = "v1.0.0";
    };

    pub const secrets = struct {
        pub const allowed_secret_schemes = [_][]const u8{
            "aws+ps://",
            "aws+sm://",
            "cmd://",
            "doppler://",
            "env://",
            "file://",
            "gcp://",
            "libsecret://",
            "llmconfig://",
            "op://",
            "vault://",
        };
    };
};

pub const api = struct {
    pub const Workspace = struct {};
    pub const Changeset = struct {};
    pub const Check = struct {};
};

/// GraphQL query execution adapter implemented by transport layers (e.g. `CabiSession`).
pub const GraphQLClient = struct {
    ctx: *anyopaque,
    query_fn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, gql_query: []const u8) anyerror![]u8,
    allocator: std.mem.Allocator,

    pub fn query(self: *GraphQLClient, gql_query: []const u8) ![]u8 {
        return self.query_fn(self.ctx, self.allocator, gql_query);
    }
};

pub const querybuilder = struct {
    pub const ArgValue = union(enum) {
        eager: []const u8,
    };

    pub const Arg = struct {
        name: []const u8,
        value: []const u8,
        is_raw: bool = false,
    };

    /// Validates GraphQL identifiers strictly against `^[_A-Za-z][_0-9A-Za-z]*$`.
    pub fn isValidGraphqlIdent(name: []const u8) bool {
        if (name.len == 0) return false;
        const first = name[0];
        if (!(first == '_' or (first >= 'A' and first <= 'Z') or (first >= 'a' and first <= 'z'))) {
            return false;
        }
        for (name[1..]) |ch| {
            if (!(ch == '_' or (ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9'))) {
                return false;
            }
        }
        return true;
    }

    pub fn writeJsonEscaped(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, s: []const u8) !void {
        try buf.append(allocator, '"');
        for (s) |ch| {
            switch (ch) {
                '"' => try buf.appendSlice(allocator, "\\\""),
                '\\' => try buf.appendSlice(allocator, "\\\\"),
                0x08 => try buf.appendSlice(allocator, "\\b"),
                0x0c => try buf.appendSlice(allocator, "\\f"),
                '\n' => try buf.appendSlice(allocator, "\\n"),
                '\r' => try buf.appendSlice(allocator, "\\r"),
                '\t' => try buf.appendSlice(allocator, "\\t"),
                else => if (ch < 0x20) {
                    const hex = "0123456789abcdef";
                    try buf.appendSlice(allocator, &.{
                        '\\',
                        'u',
                        '0',
                        '0',
                        hex[(ch >> 4) & 0x0f],
                        hex[ch & 0x0f],
                    });
                } else {
                    try buf.append(allocator, ch);
                },
            }
        }
        try buf.append(allocator, '"');
    }

    pub fn serializeString(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        errdefer buf.deinit(allocator);
        try writeJsonEscaped(&buf, allocator, s);
        return try buf.toOwnedSlice(allocator);
    }

    pub fn serializeEnum(allocator: std.mem.Allocator, name: []const u8) ![]u8 {
        if (!isValidGraphqlIdent(name)) return error.InvalidGraphqlIdentifier;
        return try allocator.dupe(u8, name);
    }

    pub fn serializeStringList(allocator: std.mem.Allocator, items: []const []const u8) ![]u8 {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        errdefer buf.deinit(allocator);
        try buf.append(allocator, '[');
        for (items, 0..) |item, i| {
            if (i > 0) try buf.append(allocator, ',');
            try writeJsonEscaped(&buf, allocator, item);
        }
        try buf.append(allocator, ']');
        return try buf.toOwnedSlice(allocator);
    }

    pub const InputSerializeError = error{
        OutOfMemory,
        NoSpaceLeft,
        InvalidGraphqlFloat,
        InvalidGraphqlIdentifier,
    };

    pub fn writeInputValue(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, value: anytype) InputSerializeError!void {
        const T = @TypeOf(value);
        switch (@typeInfo(T)) {
            .bool => try buf.appendSlice(allocator, if (value) "true" else "false"),
            .int, .comptime_int => {
                var tmp: [32]u8 = undefined;
                const s = try std.fmt.bufPrint(&tmp, "{d}", .{value});
                try buf.appendSlice(allocator, s);
            },
            .float, .comptime_float => {
                if (!std.math.isFinite(value)) return error.InvalidGraphqlFloat;
                var tmp: [64]u8 = undefined;
                const s = try std.fmt.bufPrint(&tmp, "{d}", .{value});
                try buf.appendSlice(allocator, s);
            },
            .@"enum" => {
                const tag = @tagName(value);
                if (!isValidGraphqlIdent(tag)) return error.InvalidGraphqlIdentifier;
                try buf.appendSlice(allocator, tag);
            },
            .optional => {
                if (value) |v| {
                    try writeInputValue(buf, allocator, v);
                } else {
                    try buf.appendSlice(allocator, "null");
                }
            },
            .pointer => |ptr| {
                if (ptr.size == .slice and ptr.child == u8) {
                    try writeJsonEscaped(buf, allocator, value);
                } else if (ptr.size == .slice) {
                    try buf.append(allocator, '[');
                    for (value, 0..) |elem, i| {
                        if (i > 0) try buf.append(allocator, ',');
                        try writeInputValue(buf, allocator, elem);
                    }
                    try buf.append(allocator, ']');
                } else {
                    @compileError("unsupported pointer type for GraphQL input serialization");
                }
            },
            .@"struct" => |info| {
                try buf.append(allocator, '{');
                var first = true;
                inline for (comptime if (@hasField(@TypeOf(info), "field_names")) info.field_names else info.fields) |field_entry| {
                    const field_name = if (@typeInfo(@TypeOf(field_entry)) == .pointer) field_entry else field_entry.name;
                    if (!isValidGraphqlIdent(field_name)) return error.InvalidGraphqlIdentifier;
                    if (!first) try buf.append(allocator, ',');
                    first = false;
                    try buf.appendSlice(allocator, field_name);
                    try buf.append(allocator, ':');
                    try writeInputValue(buf, allocator, @field(value, field_name));
                }
                try buf.append(allocator, '}');
            },
            else => @compileError("unsupported type for GraphQL input serialization"),
        }
    }

    pub fn serializeInputList(allocator: std.mem.Allocator, items: anytype) ![]u8 {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        errdefer buf.deinit(allocator);
        try writeInputValue(&buf, allocator, items);
        return try buf.toOwnedSlice(allocator);
    }

    pub const Selection = struct {
        parent: ?*const Selection = null,
        name: ?[]const u8 = null,
        args: []const Arg = &.{},

        pub const root: Selection = .{};

        pub fn select(self: *const Selection, allocator: std.mem.Allocator, name: []const u8) !*Selection {
            if (!isValidGraphqlIdent(name)) return error.InvalidGraphqlIdentifier;
            const node = try allocator.create(Selection);
            node.* = .{
                .parent = self,
                .name = name,
                .args = &.{},
            };
            return node;
        }

        pub fn arg(self: *const Selection, allocator: std.mem.Allocator, name: []const u8, value: ArgValue) !*Selection {
            if (!isValidGraphqlIdent(name)) return error.InvalidGraphqlIdentifier;
            const node = try allocator.create(Selection);
            var new_args = try allocator.alloc(Arg, self.args.len + 1);
            @memcpy(new_args[0..self.args.len], self.args);
            new_args[self.args.len] = switch (value) {
                .eager => |lit| .{ .name = name, .value = lit, .is_raw = true },
            };
            node.* = .{
                .parent = self.parent,
                .name = self.name,
                .args = new_args,
            };
            return node;
        }

        pub fn argStr(self: *const Selection, allocator: std.mem.Allocator, name: []const u8, value: []const u8) !*Selection {
            if (!isValidGraphqlIdent(name)) return error.InvalidGraphqlIdentifier;
            const node = try allocator.create(Selection);
            var new_args = try allocator.alloc(Arg, self.args.len + 1);
            @memcpy(new_args[0..self.args.len], self.args);
            new_args[self.args.len] = .{ .name = name, .value = value, .is_raw = false };
            node.* = .{
                .parent = self.parent,
                .name = self.name,
                .args = new_args,
            };
            return node;
        }

        pub fn build(self: *const Selection, allocator: std.mem.Allocator) ![]u8 {
            var chain: std.ArrayListUnmanaged(*const Selection) = .empty;
            defer chain.deinit(allocator);
            var cur: ?*const Selection = self;
            while (cur) |node| {
                if (node.name) |nm| {
                    if (!isValidGraphqlIdent(nm)) return error.InvalidGraphqlIdentifier;
                    try chain.append(allocator, node);
                }
                cur = node.parent;
            }
            var out: std.ArrayListUnmanaged(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.append(allocator, '{');
            var i = chain.items.len;
            while (i > 0) {
                i -= 1;
                const node = chain.items[i];
                const nm = node.name orelse continue;
                if (i + 1 < chain.items.len) try out.append(allocator, '{');
                try out.appendSlice(allocator, nm);
                if (node.args.len > 0) {
                    try out.append(allocator, '(');
                    for (node.args, 0..) |a, idx| {
                        if (!isValidGraphqlIdent(a.name)) return error.InvalidGraphqlIdentifier;
                        if (idx > 0) try out.append(allocator, ',');
                        try out.appendSlice(allocator, a.name);
                        try out.append(allocator, ':');
                        if (a.is_raw) {
                            try out.appendSlice(allocator, a.value);
                        } else {
                            try writeJsonEscaped(&out, allocator, a.value);
                        }
                    }
                    try out.append(allocator, ')');
                }
            }
            var k: usize = 0;
            while (k < chain.items.len) : (k += 1) {
                try out.append(allocator, '}');
            }
            return try out.toOwnedSlice(allocator);
        }
    };
};

test "writeJsonEscaped escapes all control chars < 0x20" {
    const alloc = std.testing.allocator;
    const raw = "\x00\x08\x0c\n\r\t\x1f\"\\ok";
    const escaped = try querybuilder.serializeString(alloc, raw);
    defer alloc.free(escaped);
    try std.testing.expectEqualStrings("\"\\u0000\\b\\f\\n\\r\\t\\u001f\\\"\\\\ok\"", escaped);
}

test "Selection validates GraphQL identifiers on select, arg, and build" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try std.testing.expectError(error.InvalidGraphqlIdentifier, querybuilder.Selection.root.select(arena, ""));
    try std.testing.expectError(error.InvalidGraphqlIdentifier, querybuilder.Selection.root.select(arena, "1bad"));
    try std.testing.expectError(error.InvalidGraphqlIdentifier, querybuilder.Selection.root.select(arena, "a{b}"));

    const valid = try querybuilder.Selection.root.select(arena, "version");
    try std.testing.expectError(error.InvalidGraphqlIdentifier, valid.argStr(arena, "bad-name", "v"));

    // Directly forged Selection must still be rejected by build().
    const forged_field: querybuilder.Selection = .{ .name = "version} {secret" };
    try std.testing.expectError(error.InvalidGraphqlIdentifier, forged_field.build(arena));
    const forged_arg: querybuilder.Selection = .{
        .name = "file",
        .args = &.{.{ .name = "path:1,x", .value = "a" }},
    };
    try std.testing.expectError(error.InvalidGraphqlIdentifier, forged_arg.build(arena));
}
