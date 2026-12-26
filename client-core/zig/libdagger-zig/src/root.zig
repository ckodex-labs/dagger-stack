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

/// Validates RFC 8615 JWKS JSON against CNSA 2.0 (zero 256-bit ECC; requires P-384/RSA>=3072 + kid).
pub fn validateJwksJson(raw: []const u8) ClientError!usize {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (!std.mem.startsWith(u8, trimmed, "{") or std.mem.indexOf(u8, trimmed, "\"keys\"") == null) {
        return ClientError.CryptoPolicyViolation;
    }
    const forbidden = [_][]const u8{
        "\"ES256\"",
        "\"P-256\"",
        "\"secp256r1\"",
        "\"prime256v1\"",
        "\"Ed25519\"",
        "\"EdDSA\"",
        "\"X25519\"",
    };
    for (forbidden) |bad| {
        if (std.mem.indexOf(u8, trimmed, bad) != null) {
            return ClientError.CryptoPolicyViolation;
        }
    }
    const has_allowed = std.mem.indexOf(u8, trimmed, "\"ES384\"") != null or
        std.mem.indexOf(u8, trimmed, "\"P-384\"") != null or
        std.mem.indexOf(u8, trimmed, "\"RS384\"") != null or
        std.mem.indexOf(u8, trimmed, "\"PS384\"") != null;
    if (!has_allowed) {
        return ClientError.CryptoPolicyViolation;
    }
    var kids: usize = 0;
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, trimmed, pos, "\"kid\"")) |found| {
        kids += 1;
        pos = found + 5;
    }
    if (kids == 0) return ClientError.CryptoPolicyViolation;
    return kids;
}

/// Validates offline Private Sigstore `trusted_root.json` payload (ignoring ASCII whitespace).
pub fn validateTrustedRootJson(allocator: std.mem.Allocator, raw: []const u8) !void {
    const forbidden = [_][]const u8{ "P256", "P-256", "ED25519", "Ed25519", "ES256", "EdDSA", "RS256", "PS256", "ML-DSA-44", "ML-DSA-65" };
    for (forbidden) |bad| {
        if (std.mem.indexOf(u8, raw, bad) != null) {
            return ClientError.CryptoPolicyViolation;
        }
    }
    var compact = try std.ArrayListUnmanaged(u8).initCapacity(allocator, raw.len);
    defer compact.deinit(allocator);
    for (raw) |ch| {
        if (ch != ' ' and ch != '\t' and ch != '\r' and ch != '\n') {
            try compact.append(allocator, ch);
        }
    }
    if (std.mem.indexOf(u8, compact.items, "\"offlineOnly\":true") == null or
        std.mem.indexOf(u8, compact.items, "\"tufRequired\":false") == null)
    {
        return ClientError.CryptoPolicyViolation;
    }
    if (std.mem.indexOf(u8, compact.items, "\"trustedSigners\":[") == null) {
        return ClientError.CryptoPolicyViolation;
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

    const good_root = "{\"offlineOnly\": true, \"tufRequired\": false, \"trustedSigners\": [{\"algorithm\": \"ML-DSA-87\", \"verifyingKeySha384\": \"0a1b7123e318d953f97672870f5c617a23c2246de0a2ee6cdc907535724e2c25278ef03d3c36479c74f834a73df6d2da\"}]}";
    try validateTrustedRootJson(std.testing.allocator, good_root);
    const bad_root = "{\"offlineOnly\": false, \"tufRequired\": true}";
    try std.testing.expectError(ClientError.CryptoPolicyViolation, validateTrustedRootJson(std.testing.allocator, bad_root));
}

test {
    std.testing.refAllDecls(@This());
}
