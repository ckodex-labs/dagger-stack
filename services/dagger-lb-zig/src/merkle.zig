const std = @import("std");

pub const MerkleError = error{
    IndexOutOfBounds,
    InvalidProof,
    InvalidHex,
    OutOfMemory,
};

pub fn leafHash(data: []const u8) [48]u8 {
    var h = std.crypto.hash.sha2.Sha384.init(.{});
    h.update(&[_]u8{0x00});
    h.update(data);
    var out: [48]u8 = undefined;
    h.final(&out);
    return out;
}

pub fn nodeHash(left: *const [48]u8, right: *const [48]u8) [48]u8 {
    var h = std.crypto.hash.sha2.Sha384.init(.{});
    h.update(&[_]u8{0x01});
    h.update(left);
    h.update(right);
    var out: [48]u8 = undefined;
    h.final(&out);
    return out;
}

fn splitPow2(n: usize) usize {
    std.debug.assert(n > 1);
    const shift: std.math.Log2Int(usize) = @intCast(@bitSizeOf(usize) - 1 - @clz(n - 1));
    return @as(usize, 1) << shift;
}

fn computeMth(leaves: []const [48]u8) [48]u8 {
    if (leaves.len == 0) {
        var out: [48]u8 = undefined;
        std.crypto.hash.sha2.Sha384.hash("", &out, .{});
        return out;
    }
    if (leaves.len == 1) {
        return leaves[0];
    }
    const k = splitPow2(leaves.len);
    const left = computeMth(leaves[0..k]);
    const right = computeMth(leaves[k..]);
    return nodeHash(&left, &right);
}

fn buildPath(
    allocator: std.mem.Allocator,
    m: usize,
    leaves: []const [48]u8,
    out: *std.ArrayList([48]u8),
) !void {
    if (leaves.len <= 1) return;
    const k = splitPow2(leaves.len);
    if (m < k) {
        try buildPath(allocator, m, leaves[0..k], out);
        try out.append(allocator, computeMth(leaves[k..]));
    } else {
        try buildPath(allocator, m - k, leaves[k..], out);
        try out.append(allocator, computeMth(leaves[0..k]));
    }
}

fn reconstructRoot(
    leaf: [48]u8,
    index: usize,
    tree_size: usize,
    path: []const [48]u8,
) ?[48]u8 {
    if (tree_size == 1) {
        return if (index == 0 and path.len == 0) leaf else null;
    }
    if (path.len == 0) return null;
    const sibling = path[path.len - 1];
    const rest = path[0 .. path.len - 1];
    const k = splitPow2(tree_size);
    if (index < k) {
        const left = reconstructRoot(leaf, index, k, rest) orelse return null;
        return nodeHash(&left, &sibling);
    } else {
        const right = reconstructRoot(leaf, index - k, tree_size - k, rest) orelse return null;
        return nodeHash(&sibling, &right);
    }
}

pub fn toHex96(digest: *const [48]u8) [96]u8 {
    const hex_chars = "0123456789abcdef";
    var out: [96]u8 = undefined;
    for (digest, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out;
}

pub fn fromHex96(hex_str: []const u8) MerkleError![48]u8 {
    if (hex_str.len != 96) return MerkleError.InvalidHex;
    var out: [48]u8 = undefined;
    for (0..48) |i| {
        out[i] = std.fmt.parseInt(u8, hex_str[i * 2 .. i * 2 + 2], 16) catch
            return MerkleError.InvalidHex;
    }
    return out;
}

pub const MerkleInclusionProof = struct {
    allocator: std.mem.Allocator,
    leaf_index: usize,
    tree_size: usize,
    leaf_hash_hex: [96]u8,
    audit_path_hex: [][96]u8,
    root_hex: [96]u8,

    pub fn deinit(self: *MerkleInclusionProof) void {
        self.allocator.free(self.audit_path_hex);
    }
};

pub const MerkleFlightRecorder = struct {
    allocator: std.mem.Allocator,
    leaves: std.ArrayList([48]u8),

    pub fn init(allocator: std.mem.Allocator) MerkleFlightRecorder {
        return .{
            .allocator = allocator,
            .leaves = .empty,
        };
    }

    pub fn deinit(self: *MerkleFlightRecorder) void {
        self.leaves.deinit(self.allocator);
    }

    pub fn count(self: *const MerkleFlightRecorder) usize {
        return self.leaves.items.len;
    }

    pub fn rootHex(self: *const MerkleFlightRecorder) [96]u8 {
        const root = computeMth(self.leaves.items);
        return toHex96(&root);
    }

    pub fn append(self: *MerkleFlightRecorder, payload: []const u8) !struct { index: usize, root: [96]u8 } {
        const idx = self.leaves.items.len;
        try self.leaves.append(self.allocator, leafHash(payload));
        return .{ .index = idx, .root = self.rootHex() };
    }

    pub fn inclusionProof(self: *const MerkleFlightRecorder, index: usize) !MerkleInclusionProof {
        if (index >= self.leaves.items.len) return MerkleError.IndexOutOfBounds;
        var path_raw = std.ArrayList([48]u8).empty;
        defer path_raw.deinit(self.allocator);
        try buildPath(self.allocator, index, self.leaves.items, &path_raw);

        const hex_path = try self.allocator.alloc([96]u8, path_raw.items.len);
        for (path_raw.items, 0..) |h, i| {
            hex_path[i] = toHex96(&h);
        }

        return .{
            .allocator = self.allocator,
            .leaf_index = index,
            .tree_size = self.leaves.items.len,
            .leaf_hash_hex = toHex96(&self.leaves.items[index]),
            .audit_path_hex = hex_path,
            .root_hex = self.rootHex(),
        };
    }
};

pub fn verifyInclusionProof(
    allocator: std.mem.Allocator,
    leaf_bytes: []const u8,
    proof: *const MerkleInclusionProof,
) MerkleError!void {
    if (proof.tree_size == 0 or proof.leaf_index >= proof.tree_size) {
        return MerkleError.InvalidProof;
    }
    const lh = leafHash(leaf_bytes);
    const lh_hex = toHex96(&lh);
    if (!std.mem.eql(u8, &lh_hex, &proof.leaf_hash_hex)) {
        return MerkleError.InvalidProof;
    }
    const expected_root = try fromHex96(&proof.root_hex);
    const path = try allocator.alloc([48]u8, proof.audit_path_hex.len);
    defer allocator.free(path);
    for (proof.audit_path_hex, 0..) |h, i| {
        path[i] = try fromHex96(&h);
    }
    const reconstructed = reconstructRoot(lh, proof.leaf_index, proof.tree_size, path) orelse
        return MerkleError.InvalidProof;
    if (!std.mem.eql(u8, &reconstructed, &expected_root)) {
        return MerkleError.InvalidProof;
    }
}

test "rfc9162 sha384 merkle recorder verifies all sizes and matches golden rust root" {
    const sizes = [_]usize{ 1, 2, 3, 5, 8 };
    for (sizes) |sz| {
        var rec = MerkleFlightRecorder.init(std.testing.allocator);
        defer rec.deinit();

        for (0..sz) |i| {
            const payload = try std.fmt.allocPrint(std.testing.allocator, "leaf-{d}", .{i});
            defer std.testing.allocator.free(payload);
            _ = try rec.append(payload);
        }

        if (sz == 3) {
            const r = rec.rootHex();
            try std.testing.expectEqualStrings(
                "6631a828e51877ed1860afd312fbabba8f977179197fc700d543421c056c74913e3f08f43be72dc54fab07110a20e746",
                &r,
            );
        }

        for (0..sz) |i| {
            var proof = try rec.inclusionProof(i);
            defer proof.deinit();
            const payload = try std.fmt.allocPrint(std.testing.allocator, "leaf-{d}", .{i});
            defer std.testing.allocator.free(payload);
            try verifyInclusionProof(std.testing.allocator, payload, &proof);
            try std.testing.expectError(
                MerkleError.InvalidProof,
                verifyInclusionProof(std.testing.allocator, "tampered", &proof),
            );
        }
    }
}
