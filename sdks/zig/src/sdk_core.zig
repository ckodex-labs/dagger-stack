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

pub const querybuilder = struct {
    pub const Arg = struct {
        name: []const u8,
        value: []const u8,
    };

    pub const Selection = struct {
        parent: ?*const Selection = null,
        name: ?[]const u8 = null,
        args: []const Arg = &.{},

        pub const root: Selection = .{};

        pub fn select(self: *const Selection, allocator: std.mem.Allocator, name: []const u8) !*Selection {
            const node = try allocator.create(Selection);
            node.* = .{
                .parent = self,
                .name = name,
                .args = &.{},
            };
            return node;
        }

        pub fn argStr(self: *const Selection, allocator: std.mem.Allocator, name: []const u8, value: []const u8) !*Selection {
            const node = try allocator.create(Selection);
            var new_args = try allocator.alloc(Arg, self.args.len + 1);
            @memcpy(new_args[0..self.args.len], self.args);
            new_args[self.args.len] = .{ .name = name, .value = value };
            node.* = .{
                .parent = self.parent,
                .name = self.name,
                .args = new_args,
            };
            return node;
        }

        fn writeJsonEscaped(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, s: []const u8) !void {
            try buf.append(allocator, '"');
            for (s) |ch| {
                switch (ch) {
                    '"' => try buf.appendSlice(allocator, "\\\""),
                    '\\' => try buf.appendSlice(allocator, "\\\\"),
                    '\n' => try buf.appendSlice(allocator, "\\n"),
                    '\r' => try buf.appendSlice(allocator, "\\r"),
                    '\t' => try buf.appendSlice(allocator, "\\t"),
                    else => try buf.append(allocator, ch),
                }
            }
            try buf.append(allocator, '"');
        }

        pub fn build(self: *const Selection, allocator: std.mem.Allocator) ![]u8 {
            var chain: std.ArrayListUnmanaged(*const Selection) = .empty;
            defer chain.deinit(allocator);
            var cur: ?*const Selection = self;
            while (cur) |node| {
                if (node.name != null) {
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
                        if (idx > 0) try out.append(allocator, ',');
                        try out.appendSlice(allocator, a.name);
                        try out.append(allocator, ':');
                        try writeJsonEscaped(&out, allocator, a.value);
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
