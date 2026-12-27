const std = @import("std");

pub const cnsa2_crypto = @import("cnsa2_crypto.zig");

comptime {
    _ = @import("cabi.zig");
    if (@import("builtin").os.tag == .linux) {
        asm (".section .note.GNU-stack,\"\",@progbits");
    }
}

pub const SECRET_MAX_BYTES: usize = 128_000;

pub const allowed_secret_schemes = [_][]const u8{
    "env://",
    "file://",
    "cmd://",
    "vault://",
    "op://",
    "doppler://",
    "aws+sm://",
    "aws+ps://",
    "gcp://",
    "libsecret://",
    "llmconfig://",
};

pub const ClientError = error{
    InvalidSecretUri,
    SecretTooLarge,
    CryptoPolicyViolation,
};

pub fn validateSecretSpec(uri: []const u8, plaintext_len: usize) ClientError!void {
    if (plaintext_len > SECRET_MAX_BYTES) {
        return ClientError.SecretTooLarge;
    }
    for (allowed_secret_schemes) |scheme| {
        if (std.mem.startsWith(u8, uri, scheme) and uri.len > scheme.len) {
            return;
        }
    }
    return ClientError.InvalidSecretUri;
}

/// Computes lowercase hex FIPS 180-4 SHA-384 digest into `out`.
pub fn sha384Hex(data: []const u8) [96]u8 {
    var digest: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(data, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

/// Derives a Dagger 1.0 Secret cache key: uses explicit `cache_key` if non-empty,
/// otherwise computes the SHA-384 hex digest of `plaintext`.
pub fn deriveSecretCacheKey(allocator: std.mem.Allocator, explicit_cache_key: ?[]const u8, plaintext: []const u8) ![]u8 {
    if (explicit_cache_key) |k| {
        if (k.len > 0) {
            return try allocator.dupe(u8, k);
        }
    }
    const hex_digest = sha384Hex(plaintext);
    return try allocator.dupe(u8, &hex_digest);
}

/// Validates `<repo>@sha256:<64-lowercase-hex>`.
pub fn validateImmutableDigestRef(digest_ref: []const u8) bool {
    const marker = "@sha256:";
    const idx = std.mem.lastIndexOf(u8, digest_ref, marker) orelse return false;
    if (idx == 0) return false;
    const hex_part = digest_ref[idx + marker.len ..];
    if (hex_part.len != 64) return false;
    for (hex_part) |b| {
        const is_lower_hex = (b >= '0' and b <= '9') or (b >= 'a' and b <= 'f');
        if (!is_lower_hex) return false;
    }
    return true;
}

pub fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        var matched = true;
        for (0..needle.len) |j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(needle[j])) {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

const banned_crypto_tokens = [_][]const u8{
    "es" ++ "256",
    "p-" ++ "256",
    "p2" ++ "56",
    "secp" ++ "256r1",
    "prime" ++ "256v1",
    "ed" ++ "25519",
    "ed" ++ "dsa",
    "x25" ++ "519",
    "x25519" ++ "mlkem768",
    "curve" ++ "25519",
    "rs" ++ "256",
    "ps" ++ "256",
    "ml-dsa-" ++ "44",
    "ml-dsa-" ++ "65",
};

fn hasBannedCryptoToken(s: []const u8) bool {
    for (banned_crypto_tokens) |bad| {
        if (containsAsciiIgnoreCase(s, bad)) return true;
    }
    return false;
}

fn jsonTreeHasBannedCrypto(val: std.json.Value) bool {
    return switch (val) {
        .string => |s| hasBannedCryptoToken(s),
        .array => |arr| blk: {
            for (arr.items) |item| {
                if (jsonTreeHasBannedCrypto(item)) break :blk true;
            }
            break :blk false;
        },
        .object => |obj| blk: {
            var it = obj.iterator();
            while (it.next()) |entry| {
                if (hasBannedCryptoToken(entry.key_ptr.*)) break :blk true;
                if (jsonTreeHasBannedCrypto(entry.value_ptr.*)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

fn isHex96(s: []const u8) bool {
    if (s.len != 96) return false;
    for (s) |b| {
        if (!std.ascii.isHex(b)) return false;
    }
    return true;
}

fn validateRsaModulusMin3072Bits(n_b64url: []const u8) ClientError!void {
    if (n_b64url.len == 0) return ClientError.CryptoPolicyViolation;
    const dec_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(n_b64url) catch
        return ClientError.CryptoPolicyViolation;
    if (dec_len < 384 or dec_len > 2048) return ClientError.CryptoPolicyViolation;
    var buf: [2048]u8 = undefined;
    std.base64.url_safe_no_pad.Decoder.decode(buf[0..dec_len], n_b64url) catch
        return ClientError.CryptoPolicyViolation;
    var sig = buf[0..dec_len];
    while (sig.len > 0 and sig[0] == 0) {
        sig = sig[1..];
    }
    if (sig.len < 384) return ClientError.CryptoPolicyViolation;
    if (sig.len == 384 and (sig[0] & 0x80) == 0) return ClientError.CryptoPolicyViolation;
}

fn validateMlDsa87PubKeyB64Url(pub_b64url: []const u8) ClientError!void {
    if (pub_b64url.len == 0) return ClientError.CryptoPolicyViolation;
    const dec_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(pub_b64url) catch
        return ClientError.CryptoPolicyViolation;
    if (dec_len != 2592) return ClientError.CryptoPolicyViolation;
    var buf: [2592]u8 = undefined;
    std.base64.url_safe_no_pad.Decoder.decode(&buf, pub_b64url) catch
        return ClientError.CryptoPolicyViolation;
}

/// Validates RFC 8615 JWKS JSON against CNSA 2.0 (zero 256-bit ECC; requires P-384/RSA>=3072/ML-DSA-87 + kid).
pub fn validateJwksJson(raw: []const u8) ClientError!usize {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const parsed = std.json.parseFromSlice(
        std.json.Value,
        std.heap.c_allocator,
        trimmed,
        .{ .duplicate_field_behavior = .@"error" },
    ) catch return ClientError.CryptoPolicyViolation;
    defer parsed.deinit();

    if (parsed.value != .object) return ClientError.CryptoPolicyViolation;
    if (jsonTreeHasBannedCrypto(parsed.value)) return ClientError.CryptoPolicyViolation;

    const keys_val = parsed.value.object.get("keys") orelse return ClientError.CryptoPolicyViolation;
    if (keys_val != .array or keys_val.array.items.len == 0) {
        return ClientError.CryptoPolicyViolation;
    }

    var kids: usize = 0;
    for (keys_val.array.items) |item| {
        if (item != .object) return ClientError.CryptoPolicyViolation;
        const obj = item.object;

        const kid_val = obj.get("kid") orelse return ClientError.CryptoPolicyViolation;
        if (kid_val != .string or std.mem.trim(u8, kid_val.string, " \t\r\n").len == 0) {
            return ClientError.CryptoPolicyViolation;
        }
        kids += 1;

        const kty_val = obj.get("kty") orelse return ClientError.CryptoPolicyViolation;
        if (kty_val != .string) return ClientError.CryptoPolicyViolation;
        const kty = kty_val.string;

        const alg_val = obj.get("alg") orelse return ClientError.CryptoPolicyViolation;
        if (alg_val != .string) return ClientError.CryptoPolicyViolation;
        const alg = alg_val.string;

        if (std.mem.eql(u8, kty, "EC")) {
            const crv_val = obj.get("crv") orelse return ClientError.CryptoPolicyViolation;
            if (crv_val != .string or !std.mem.eql(u8, crv_val.string, "P-384")) {
                return ClientError.CryptoPolicyViolation;
            }
            if (!std.mem.eql(u8, alg, "ES384")) {
                return ClientError.CryptoPolicyViolation;
            }
        } else if (std.mem.eql(u8, kty, "RSA")) {
            if (obj.get("crv") != null) return ClientError.CryptoPolicyViolation;
            if (!std.mem.eql(u8, alg, "RS384") and
                !std.mem.eql(u8, alg, "PS384") and
                !std.mem.eql(u8, alg, "RS512") and
                !std.mem.eql(u8, alg, "PS512"))
            {
                return ClientError.CryptoPolicyViolation;
            }
            const n_val = obj.get("n") orelse return ClientError.CryptoPolicyViolation;
            if (n_val != .string) return ClientError.CryptoPolicyViolation;
            try validateRsaModulusMin3072Bits(n_val.string);
        } else if (std.mem.eql(u8, kty, "AKP")) {
            if (obj.get("crv") != null) return ClientError.CryptoPolicyViolation;
            if (!std.mem.eql(u8, alg, "ML-DSA-87")) {
                return ClientError.CryptoPolicyViolation;
            }
            const pub_val = obj.get("pub") orelse return ClientError.CryptoPolicyViolation;
            if (pub_val != .string) return ClientError.CryptoPolicyViolation;
            try validateMlDsa87PubKeyB64Url(pub_val.string);
        } else {
            return ClientError.CryptoPolicyViolation;
        }
    }
    if (kids == 0) return ClientError.CryptoPolicyViolation;
    return kids;
}

/// Validates offline Private Sigstore `trusted_root.json` payload strictly against CNSA 2.0.
pub fn validateTrustedRootJson(allocator: std.mem.Allocator, raw: []const u8) !void {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        trimmed,
        .{ .duplicate_field_behavior = .@"error" },
    ) catch return ClientError.CryptoPolicyViolation;
    defer parsed.deinit();

    if (parsed.value != .object) return ClientError.CryptoPolicyViolation;
    if (jsonTreeHasBannedCrypto(parsed.value)) return ClientError.CryptoPolicyViolation;

    const obj = parsed.value.object;
    const offline_v = obj.get("offlineOnly") orelse return ClientError.CryptoPolicyViolation;
    if (offline_v != .bool or !offline_v.bool) return ClientError.CryptoPolicyViolation;

    const tuf_v = obj.get("tufRequired") orelse return ClientError.CryptoPolicyViolation;
    if (tuf_v != .bool or tuf_v.bool) return ClientError.CryptoPolicyViolation;

    if (obj.get("tlogs")) |tlogs_v| {
        if (tlogs_v != .array) return ClientError.CryptoPolicyViolation;
        for (tlogs_v.array.items) |tl| {
            if (tl != .object) return ClientError.CryptoPolicyViolation;
            if (tl.object.get("hashAlgorithm")) |h| {
                if (h != .string or !std.mem.eql(u8, h.string, "SHA2_384")) {
                    return ClientError.CryptoPolicyViolation;
                }
            }
        }
    }

    const signers_v = obj.get("trustedSigners") orelse return ClientError.CryptoPolicyViolation;
    if (signers_v != .array or signers_v.array.items.len == 0) {
        return ClientError.CryptoPolicyViolation;
    }
    for (signers_v.array.items) |signer| {
        if (signer != .object) return ClientError.CryptoPolicyViolation;
        const alg_v = signer.object.get("algorithm") orelse return ClientError.CryptoPolicyViolation;
        if (alg_v != .string or !std.mem.eql(u8, alg_v.string, "ML-DSA-87")) {
            return ClientError.CryptoPolicyViolation;
        }
        const sha_v = signer.object.get("verifyingKeySha384") orelse return ClientError.CryptoPolicyViolation;
        if (sha_v != .string or !isHex96(sha_v.string)) {
            return ClientError.CryptoPolicyViolation;
        }
    }
}

pub const CryptoNegotiationSpec = struct {
    tls_version: []const u8,
    tls_cipher: []const u8,
    kex_group: []const u8,
    signature_algorithm: []const u8,
    is_transitional_x509_or_oidc: bool,
    has_valid_derogation: bool,

    pub fn validate(self: CryptoNegotiationSpec) ClientError!void {
        if (!std.mem.eql(u8, self.tls_version, "TLSv1.3")) {
            return ClientError.CryptoPolicyViolation;
        }
        if (!std.mem.eql(u8, self.tls_cipher, "TLS_AES_256_GCM_SHA384")) {
            return ClientError.CryptoPolicyViolation;
        }
        if (!std.mem.eql(u8, self.kex_group, "MLKEM1024") and
            !std.mem.eql(u8, self.kex_group, "SecP384r1MLKEM1024"))
        {
            return ClientError.CryptoPolicyViolation;
        }
        if (std.mem.eql(u8, self.signature_algorithm, "ML-DSA-87")) {
            return;
        }
        if (std.mem.eql(u8, self.signature_algorithm, "ECDSA-P384-SHA384") or
            std.mem.eql(u8, self.signature_algorithm, "ES384") or
            std.mem.eql(u8, self.signature_algorithm, "RSA-PSS-SHA384") or
            std.mem.eql(u8, self.signature_algorithm, "RSA-PSS-SHA512"))
        {
            if (self.is_transitional_x509_or_oidc and self.has_valid_derogation) {
                return;
            }
            return ClientError.CryptoPolicyViolation;
        }
        return ClientError.CryptoPolicyViolation;
    }
};

test "validates Dagger 1.0 secret URI schemes and 128KB cap" {
    try validateSecretSpec("vault://secret/ci/app.token", 64);
    try std.testing.expectError(ClientError.InvalidSecretUri, validateSecretSpec("env:LEGACY", 8));
    try std.testing.expectError(ClientError.SecretTooLarge, validateSecretSpec("file:///tmp/k", SECRET_MAX_BYTES + 1));
}

test "enforces CNSA 2.0 and rejects 256-bit ECC and TLS 1.2" {
    const valid = CryptoNegotiationSpec{
        .tls_version = "TLSv1.3",
        .tls_cipher = "TLS_AES_256_GCM_SHA384",
        .kex_group = "MLKEM1024",
        .signature_algorithm = "ML-DSA-87",
        .is_transitional_x509_or_oidc = false,
        .has_valid_derogation = false,
    };
    try valid.validate();

    const bad_tls = CryptoNegotiationSpec{
        .tls_version = "TLSv1.2",
        .tls_cipher = "TLS_AES_256_GCM_SHA384",
        .kex_group = "MLKEM1024",
        .signature_algorithm = "ML-DSA-87",
        .is_transitional_x509_or_oidc = false,
        .has_valid_derogation = false,
    };
    try std.testing.expectError(ClientError.CryptoPolicyViolation, bad_tls.validate());

    const bad_kex = CryptoNegotiationSpec{
        .tls_version = "TLSv1.3",
        .tls_cipher = "TLS_AES_256_GCM_SHA384",
        .kex_group = "X25519MLKEM768",
        .signature_algorithm = "ML-DSA-87",
        .is_transitional_x509_or_oidc = false,
        .has_valid_derogation = false,
    };
    try std.testing.expectError(ClientError.CryptoPolicyViolation, bad_kex.validate());
}

test "sha384, secret cache key, digest ref, jwks, and trusted_root parity" {
    const h = sha384Hex("abc");
    try std.testing.expectEqualStrings(
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        &h,
    );

    const k1 = try deriveSecretCacheKey(std.testing.allocator, "rotated-cache", "plaintext-1");
    defer std.testing.allocator.free(k1);
    try std.testing.expectEqualStrings("rotated-cache", k1);

    const k2 = try deriveSecretCacheKey(std.testing.allocator, null, "abc");
    defer std.testing.allocator.free(k2);
    try std.testing.expectEqualStrings(&h, k2);

    try std.testing.expect(validateImmutableDigestRef(
        "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6",
    ));
    try std.testing.expect(!validateImmutableDigestRef("registry.internal.corp/dagger/engine:latest"));
    try std.testing.expect(!validateImmutableDigestRef("registry.internal.corp/dagger/engine@sha256:abcd"));

    const good_jwks = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"alg\":\"ES384\",\"kid\":\"k1\"}]}";
    try std.testing.expectEqual(@as(usize, 1), try validateJwksJson(good_jwks));
    const bad_jwks = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"alg\":\"ES256\",\"kid\":\"k1\"}]}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(bad_jwks));
    const bad_case_jwks = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"p-256\",\"alg\":\"es256\",\"kid\":\"k1\"}]}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(bad_case_jwks));
    const dup_jwks = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"alg\":\"ES384\",\"alg\":\"ES384\",\"kid\":\"k1\"}]}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(dup_jwks));
    const mixed_jwks = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"alg\":\"ES384\",\"kid\":\"k1\"},{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"kid\":\"k2\"}]}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(mixed_jwks));

    const good_root = "{\"offlineOnly\": true, \"tufRequired\": false, \"trustedSigners\": [{\"algorithm\": \"ML-DSA-87\", \"verifyingKeySha384\": \"0a1b7123e318d953f97672870f5c617a23c2246de0a2ee6cdc907535724e2c25278ef03d3c36479c74f834a73df6d2da\"}]}";
    try validateTrustedRootJson(std.testing.allocator, good_root);
    const bad_root = "{\"offlineOnly\": false, \"tufRequired\": true}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateTrustedRootJson(std.testing.allocator, bad_root));
    const spoof_root = "{\"offlineOnly\": false, \"tufRequired\": true, \"note\": \"\\\"offlineOnly\\\":true,\\\"tufRequired\\\":false,\\\"trustedSigners\\\":[]\"}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateTrustedRootJson(std.testing.allocator, spoof_root));
    const dup_root = "{\"offlineOnly\": true, \"offlineOnly\": true, \"tufRequired\": false, \"trustedSigners\": [{\"algorithm\": \"ML-DSA-87\", \"verifyingKeySha384\": \"0a1b7123e318d953f97672870f5c617a23c2246de0a2ee6cdc907535724e2c25278ef03d3c36479c74f834a73df6d2da\"}]}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateTrustedRootJson(std.testing.allocator, dup_root));
    const lower_bad_root = "{\"offlineOnly\": true, \"tufRequired\": false, \"trustedSigners\": [{\"algorithm\": \"ed25519\", \"verifyingKeySha384\": \"0a1b7123e318d953f97672870f5c617a23c2246de0a2ee6cdc907535724e2c25278ef03d3c36479c74f834a73df6d2da\"}]}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateTrustedRootJson(std.testing.allocator, lower_bad_root));
}

test "validateJwksJson enforces RSA >= 3072 bits and strict kty/crv/alg binding" {
    // Valid 3072-bit RSA modulus (384 bytes, MSB set)
    var rsa3072: [384]u8 = undefined;
    @memset(&rsa3072, 0xaa);
    rsa3072[0] = 0x80;
    var n3072: [std.base64.url_safe_no_pad.Encoder.calcSize(384)]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&n3072, &rsa3072);

    const good_rsa_rs384 = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"keys\":[{{\"kty\":\"RSA\",\"alg\":\"RS384\",\"kid\":\"r1\",\"n\":\"{s}\"}}]}}",
        .{n3072},
    );
    defer std.testing.allocator.free(good_rsa_rs384);
    try std.testing.expectEqual(@as(usize, 1), try validateJwksJson(good_rsa_rs384));

    const good_rsa_ps384 = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"keys\":[{{\"kty\":\"RSA\",\"alg\":\"PS384\",\"kid\":\"r2\",\"n\":\"{s}\"}}]}}",
        .{n3072},
    );
    defer std.testing.allocator.free(good_rsa_ps384);
    try std.testing.expectEqual(@as(usize, 1), try validateJwksJson(good_rsa_ps384));

    // Weak 2048-bit RSA modulus (256 bytes) -> rejected
    var rsa2048: [256]u8 = undefined;
    @memset(&rsa2048, 0xaa);
    rsa2048[0] = 0x80;
    var n2048: [std.base64.url_safe_no_pad.Encoder.calcSize(256)]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&n2048, &rsa2048);
    const weak_rsa = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"keys\":[{{\"kty\":\"RSA\",\"alg\":\"RS384\",\"kid\":\"r-weak\",\"n\":\"{s}\"}}]}}",
        .{n2048},
    );
    defer std.testing.allocator.free(weak_rsa);
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(weak_rsa));

    // Leading-zero-padded 384-byte RSA modulus (<3072 significant bits) -> rejected
    var rsa_padded = rsa3072;
    rsa_padded[0] = 0x00;
    var n_padded: [std.base64.url_safe_no_pad.Encoder.calcSize(384)]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&n_padded, &rsa_padded);
    const padded_rsa = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"keys\":[{{\"kty\":\"RSA\",\"alg\":\"PS384\",\"kid\":\"r-pad\",\"n\":\"{s}\"}}]}}",
        .{n_padded},
    );
    defer std.testing.allocator.free(padded_rsa);
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(padded_rsa));

    // Missing MSB on 384-byte RSA modulus (3071 bits) -> rejected
    var rsa3071 = rsa3072;
    rsa3071[0] = 0x7f;
    var n3071: [std.base64.url_safe_no_pad.Encoder.calcSize(384)]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&n3071, &rsa3071);
    const short_msb_rsa = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"keys\":[{{\"kty\":\"RSA\",\"alg\":\"RS384\",\"kid\":\"r-3071\",\"n\":\"{s}\"}}]}}",
        .{n3071},
    );
    defer std.testing.allocator.free(short_msb_rsa);
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(short_msb_rsa));

    // Missing n on RSA -> rejected
    try std.testing.expectError(
        ClientError.CryptoPolicyViolation,
        validateJwksJson("{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS384\",\"kid\":\"r-non\"}]}"),
    );

    // Mismatched kty/alg and missing kty/alg -> rejected
    try std.testing.expectError(
        ClientError.CryptoPolicyViolation,
        validateJwksJson("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"alg\":\"RS384\",\"kid\":\"m1\"}]}"),
    );
    const rsa_es384 = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"keys\":[{{\"kty\":\"RSA\",\"alg\":\"ES384\",\"kid\":\"m2\",\"n\":\"{s}\"}}]}}",
        .{n3072},
    );
    defer std.testing.allocator.free(rsa_es384);
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateJwksJson(rsa_es384));
    try std.testing.expectError(
        ClientError.CryptoPolicyViolation,
        validateJwksJson("{\"keys\":[{\"crv\":\"P-384\",\"alg\":\"ES384\",\"kid\":\"m3\"}]}"),
    );
    try std.testing.expectError(
        ClientError.CryptoPolicyViolation,
        validateJwksJson("{\"keys\":[{\"alg\":\"ES384\",\"kid\":\"m4\"}]}"),
    );
    try std.testing.expectError(
        ClientError.CryptoPolicyViolation,
        validateJwksJson("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"kid\":\"m5\"}]}"),
    );
    try std.testing.expectError(
        ClientError.CryptoPolicyViolation,
        validateJwksJson("{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"ML-DSA-87\",\"kid\":\"m6\"}]}"),
    );
    try std.testing.expectError(
        ClientError.CryptoPolicyViolation,
        validateJwksJson("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"alg\":\"ML-DSA-87\",\"kid\":\"m7\"}]}"),
    );
}

test {
    std.testing.refAllDecls(@This());
}
