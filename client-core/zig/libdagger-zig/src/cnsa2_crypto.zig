const std = @import("std");
const builtin = @import("builtin");
const c = std.c;

/// Explicit C ABI bindings to OpenSSL 3.5+ / AWS-LC FIPS (zero `@cImport` dependency in Zig 0.17+).
pub const ossl = struct {
    pub const OSSL_LIB_CTX = opaque {};
    pub const SSL_METHOD = opaque {};
    pub const SSL_CTX = opaque {};
    pub const SSL = opaque {};
    pub const SSL_CIPHER = opaque {};
    pub const X509 = opaque {};
    pub const X509_NAME = opaque {};
    pub const X509_EXTENSION = opaque {};
    pub const X509_STORE = opaque {};
    pub const X509_STORE_CTX = opaque {};
    pub const X509_VERIFY_PARAM = opaque {};
    pub const OPENSSL_STACK = opaque {};
    pub const ASN1_INTEGER = opaque {};
    pub const ASN1_TIME = opaque {};
    pub const EVP_PKEY = opaque {};
    pub const EVP_PKEY_CTX = opaque {};
    pub const EVP_SIGNATURE = opaque {};
    pub const EVP_MD = opaque {};
    pub const EVP_CIPHER = opaque {};
    pub const BIO = opaque {};
    pub const LHASH_OF_CONF_VALUE = opaque {};
    pub const X509V3_CTX = opaque {};

    pub const OSSL_PARAM = extern struct {
        key: ?[*:0]const u8,
        data_type: c_uint,
        data: ?*anyopaque,
        data_size: usize,
        return_size: usize,
    };

    pub const TLS1_3_VERSION: c_long = 0x0304;
    pub const SSL_FILETYPE_PEM: c_int = 1;
    pub const SSL_VERIFY_NONE: c_int = 0x00;
    pub const SSL_VERIFY_PEER: c_int = 0x01;
    pub const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;
    pub const SSL_ERROR_NONE: c_int = 0;
    pub const SSL_ERROR_WANT_READ: c_int = 2;
    pub const SSL_ERROR_WANT_WRITE: c_int = 3;
    pub const SSL_ERROR_ZERO_RETURN: c_int = 6;
    pub const SSL_TLSEXT_ERR_OK: c_int = 0;
    pub const SSL_TLSEXT_ERR_NOACK: c_int = 3;
    pub const OPENSSL_NPN_NEGOTIATED: c_int = 1;

    pub const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
    pub const TLSEXT_NAMETYPE_host_name: c_long = 0;
    pub const SSL_CTRL_SET_GROUPS_LIST: c_int = 92;
    pub const SSL_CTRL_SET_SIGALGS_LIST: c_int = 98;
    pub const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
    pub const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
    pub const SSL_CTRL_GET_NEGOTIATED_GROUP: c_int = 134;

    pub const OSSL_PARAM_OCTET_STRING: c_uint = 5;
    pub const OSSL_SIGNATURE_PARAM_CONTEXT_STRING: [*:0]const u8 = "context-string";

    pub const NID_commonName: c_int = 13;
    pub const NID_subject_alt_name: c_int = 85;
    pub const NID_basic_constraints: c_int = 87;
    pub const NID_X9_62_id_ecPublicKey: c_int = 408;
    pub const NID_rsaEncryption: c_int = 6;
    pub const NID_secp384r1: c_int = 715;
    pub const MBSTRING_ASC: c_int = 0x1001;

    pub extern "c" fn TLS_server_method() ?*const SSL_METHOD;
    pub extern "c" fn TLS_client_method() ?*const SSL_METHOD;
    pub extern "c" fn SSL_CTX_new(meth: *const SSL_METHOD) ?*SSL_CTX;
    pub extern "c" fn SSL_CTX_up_ref(ctx: *SSL_CTX) c_int;
    pub extern "c" fn SSL_CTX_free(ctx: *SSL_CTX) void;
    pub extern "c" fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn SSL_CTX_set_ciphersuites(ctx: *SSL_CTX, str: [*:0]const u8) c_int;
    pub extern "c" fn SSL_CTX_use_certificate_chain_file(ctx: *SSL_CTX, file: [*:0]const u8) c_int;
    pub extern "c" fn SSL_CTX_use_PrivateKey_file(ctx: *SSL_CTX, file: [*:0]const u8, kind: c_int) c_int;
    pub extern "c" fn SSL_CTX_check_private_key(ctx: *const SSL_CTX) c_int;
    pub extern "c" fn SSL_CTX_load_verify_locations(ctx: *SSL_CTX, cafile: [*:0]const u8, capath: ?[*:0]const u8) c_int;
    pub extern "c" fn SSL_CTX_set_verify(ctx: *SSL_CTX, mode: c_int, cb: ?*const anyopaque) void;
    pub extern "c" fn SSL_CTX_set_alpn_protos(ctx: *SSL_CTX, protos: [*]const u8, protos_len: c_uint) c_int;
    pub extern "c" fn SSL_CTX_set_alpn_select_cb(
        ctx: *SSL_CTX,
        cb: *const fn (
            ssl: *SSL,
            out: *[*]const u8,
            outlen: *u8,
            in: [*]const u8,
            inlen: c_uint,
            arg: ?*anyopaque,
        ) callconv(.c) c_int,
        arg: ?*anyopaque,
    ) void;
    pub extern "c" fn SSL_select_next_proto(
        out: *[*]u8,
        outlen: *u8,
        server: [*]const u8,
        server_len: c_uint,
        client: [*]const u8,
        client_len: c_uint,
    ) c_int;

    pub extern "c" fn SSL_new(ctx: *SSL_CTX) ?*SSL;
    pub extern "c" fn SSL_free(ssl: *SSL) void;
    pub extern "c" fn SSL_set_fd(ssl: *SSL, fd: c_int) c_int;
    pub extern "c" fn SSL_ctrl(ssl: *SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn SSL_get0_param(ssl: *SSL) ?*X509_VERIFY_PARAM;
    pub extern "c" fn X509_VERIFY_PARAM_set1_ip_asc(param: *X509_VERIFY_PARAM, ipasc: [*:0]const u8) c_int;
    pub extern "c" fn SSL_set1_host(ssl: *SSL, hostname: [*:0]const u8) c_int;
    pub extern "c" fn SSL_accept(ssl: *SSL) c_int;
    pub extern "c" fn SSL_connect(ssl: *SSL) c_int;
    pub extern "c" fn SSL_read(ssl: *SSL, buf: *anyopaque, num: c_int) c_int;
    pub extern "c" fn SSL_write(ssl: *SSL, buf: *const anyopaque, num: c_int) c_int;
    pub extern "c" fn SSL_pending(ssl: *const SSL) c_int;
    pub extern "c" fn SSL_has_pending(ssl: *const SSL) c_int;
    pub extern "c" fn SSL_shutdown(ssl: *SSL) c_int;
    pub extern "c" fn SSL_get_error(ssl: *const SSL, ret: c_int) c_int;
    pub extern "c" fn SSL_version(ssl: *const SSL) c_int;
    pub extern "c" fn SSL_get_current_cipher(ssl: *const SSL) ?*const SSL_CIPHER;
    pub extern "c" fn SSL_CIPHER_get_name(cipher: *const SSL_CIPHER) ?[*:0]const u8;
    pub extern "c" fn SSL_group_to_name(ssl: *SSL, id: c_int) ?[*:0]const u8;
    pub extern "c" fn SSL_get1_peer_certificate(ssl: *const SSL) ?*X509;
    pub extern "c" fn SSL_get0_verified_chain(ssl: *const SSL) ?*const OPENSSL_STACK;
    pub extern "c" fn SSL_get_peer_cert_chain(ssl: *const SSL) ?*const OPENSSL_STACK;
    pub extern "c" fn OPENSSL_sk_new_null() ?*OPENSSL_STACK;
    pub extern "c" fn OPENSSL_sk_free(sk: *OPENSSL_STACK) void;
    pub extern "c" fn OPENSSL_sk_push(sk: *OPENSSL_STACK, data: ?*const anyopaque) c_int;
    pub extern "c" fn OPENSSL_sk_num(sk: *const OPENSSL_STACK) c_int;
    pub extern "c" fn OPENSSL_sk_value(sk: *const OPENSSL_STACK, idx: c_int) ?*anyopaque;

    pub extern "c" fn CRYPTO_free(ptr: ?*anyopaque, file: [*:0]const u8, line: c_int) void;

    pub const OPENSSL_INIT_LOAD_CONFIG: u64 = 0x00000040;
    pub extern "c" fn OPENSSL_init_crypto(opts: u64, settings: ?*const anyopaque) c_int;
    pub extern "c" fn EVP_default_properties_is_fips_enabled(libctx: ?*OSSL_LIB_CTX) c_int;
    pub extern "c" fn EVP_PKEY_CTX_new_from_name(libctx: ?*OSSL_LIB_CTX, name: [*:0]const u8, propquery: ?[*:0]const u8) ?*EVP_PKEY_CTX;
    pub extern "c" fn EVP_PKEY_CTX_new_from_pkey(libctx: ?*OSSL_LIB_CTX, pkey: *EVP_PKEY, propquery: ?[*:0]const u8) ?*EVP_PKEY_CTX;
    pub extern "c" fn EVP_PKEY_CTX_free(ctx: *EVP_PKEY_CTX) void;
    pub extern "c" fn EVP_PKEY_keygen_init(ctx: *EVP_PKEY_CTX) c_int;
    pub extern "c" fn EVP_PKEY_keygen(ctx: *EVP_PKEY_CTX, ppkey: *?*EVP_PKEY) c_int;
    pub extern "c" fn EVP_PKEY_free(pkey: *EVP_PKEY) void;
    pub extern "c" fn EVP_PKEY_is_a(pkey: *const EVP_PKEY, name: [*:0]const u8) c_int;
    pub extern "c" fn EVP_PKEY_get_base_id(pkey: *const EVP_PKEY) c_int;
    pub extern "c" fn EVP_PKEY_get_bits(pkey: *const EVP_PKEY) c_int;
    pub extern "c" fn EVP_PKEY_get_utf8_string_param(
        pkey: *const EVP_PKEY,
        key_name: [*:0]const u8,
        str: [*]u8,
        max_buf_sz: usize,
        out_len: *usize,
    ) c_int;
    pub extern "c" fn EVP_PKEY_get_raw_public_key(pkey: *const EVP_PKEY, pub_buf: [*]u8, len: *usize) c_int;
    pub extern "c" fn EVP_PKEY_new_raw_public_key_ex(
        libctx: ?*OSSL_LIB_CTX,
        keytype: [*:0]const u8,
        propq: ?[*:0]const u8,
        key: [*]const u8,
        keylen: usize,
    ) ?*EVP_PKEY;
    pub extern "c" fn EVP_SIGNATURE_fetch(ctx: ?*OSSL_LIB_CTX, algorithm: [*:0]const u8, properties: ?[*:0]const u8) ?*EVP_SIGNATURE;
    pub extern "c" fn EVP_SIGNATURE_free(signature: *EVP_SIGNATURE) void;
    pub extern "c" fn EVP_PKEY_sign_message_init(ctx: *EVP_PKEY_CTX, algo: *EVP_SIGNATURE, params: [*]const OSSL_PARAM) c_int;
    pub extern "c" fn EVP_PKEY_sign(ctx: *EVP_PKEY_CTX, sig: ?[*]u8, siglen: *usize, tbs: [*]const u8, tbslen: usize) c_int;
    pub extern "c" fn EVP_PKEY_verify_message_init(ctx: *EVP_PKEY_CTX, algo: *EVP_SIGNATURE, params: [*]const OSSL_PARAM) c_int;
    pub extern "c" fn EVP_PKEY_verify(ctx: *EVP_PKEY_CTX, sig: [*]const u8, siglen: usize, tbs: [*]const u8, tbslen: usize) c_int;

    pub extern "c" fn X509_new() ?*X509;
    pub extern "c" fn X509_free(x: *X509) void;
    pub extern "c" fn X509_get0_pubkey(x: *const X509) ?*EVP_PKEY;
    pub extern "c" fn X509_set_version(x: *X509, version: c_long) c_int;
    pub extern "c" fn X509_get_serialNumber(x: *X509) *ASN1_INTEGER;
    pub extern "c" fn ASN1_INTEGER_set(a: *ASN1_INTEGER, v: c_long) c_int;
    pub extern "c" fn X509_getm_notBefore(x: *const X509) *ASN1_TIME;
    pub extern "c" fn X509_getm_notAfter(x: *const X509) *ASN1_TIME;
    pub extern "c" fn X509_gmtime_adj(s: *ASN1_TIME, adj: c_long) ?*ASN1_TIME;
    pub extern "c" fn X509_set_pubkey(x: *X509, pkey: *EVP_PKEY) c_int;
    pub extern "c" fn X509_get_subject_name(a: *const X509) ?*X509_NAME;
    pub extern "c" fn X509_set_issuer_name(x: *X509, name: *X509_NAME) c_int;
    pub extern "c" fn X509_NAME_add_entry_by_NID(
        name: *X509_NAME,
        nid: c_int,
        type_: c_int,
        bytes: [*:0]const u8,
        len: c_int,
        loc: c_int,
        set: c_int,
    ) c_int;
    pub extern "c" fn X509V3_EXT_conf_nid(
        conf: ?*LHASH_OF_CONF_VALUE,
        ctx: ?*X509V3_CTX,
        ext_nid: c_int,
        value: [*:0]const u8,
    ) ?*X509_EXTENSION;
    pub extern "c" fn X509_EXTENSION_free(ext: *X509_EXTENSION) void;
    pub extern "c" fn X509_add_ext(x: *X509, ex: *X509_EXTENSION, loc: c_int) c_int;
    pub extern "c" fn X509_sign(x: *X509, pkey: *EVP_PKEY, md: ?*const EVP_MD) c_int;
    pub extern "c" fn i2d_X509(a: *const X509, out: *?[*]u8) c_int;
    pub extern "c" fn X509_STORE_new() ?*X509_STORE;
    pub extern "c" fn X509_STORE_free(xs: *X509_STORE) void;
    pub extern "c" fn X509_STORE_load_locations(s: *X509_STORE, file: ?[*:0]const u8, dir: ?[*:0]const u8) c_int;
    pub extern "c" fn X509_STORE_CTX_new() ?*X509_STORE_CTX;
    pub extern "c" fn X509_STORE_CTX_free(ctx: *X509_STORE_CTX) void;
    pub extern "c" fn X509_STORE_CTX_init(ctx: *X509_STORE_CTX, trust_store: *X509_STORE, target: *X509, untrusted: ?*OPENSSL_STACK) c_int;
    pub extern "c" fn X509_verify_cert(ctx: *X509_STORE_CTX) c_int;
    pub extern "c" fn X509_STORE_CTX_get0_chain(ctx: *const X509_STORE_CTX) ?*const OPENSSL_STACK;

    pub extern "c" fn BIO_new_file(filename: [*:0]const u8, mode: [*:0]const u8) ?*BIO;
    pub extern "c" fn BIO_free(a: *BIO) c_int;
    pub extern "c" fn PEM_read_bio_X509(bp: *BIO, x: ?*?*X509, cb: ?*const anyopaque, u: ?*anyopaque) ?*X509;
    pub extern "c" fn PEM_write_bio_X509(bp: *BIO, x: *const X509) c_int;
    pub extern "c" fn PEM_write_bio_PrivateKey(
        bp: *BIO,
        x: *const EVP_PKEY,
        enc: ?*const EVP_CIPHER,
        kstr: ?[*:0]const u8,
        klen: c_int,
        cb: ?*const anyopaque,
        u: ?*anyopaque,
    ) c_int;
};

pub const CryptoError = error{
    CryptoPolicyViolation,
    FipsPostFailed,
    SlsaUnverified,
    TlsHandshakeFailed,
    SpiffeMissingOrAmbiguous,
    OpenSslFailed,
    IoFailed,
    OutOfMemory,
};

pub const Cnsa2Profile = enum {
    /// Strict CNSA 2.0: `MLKEM1024` KEX and `ML-DSA-87` signatures ONLY.
    strict,
    /// Transitional X.509 derogation: `MLKEM1024:SecP384r1MLKEM1024` + `ML-DSA-87` / P-384 / RSA >= 3072.
    transitional,

    pub fn ciphersuites(self: Cnsa2Profile) [*:0]const u8 {
        _ = self;
        return "TLS_AES_256_GCM_SHA384";
    }

    pub fn groupsList(self: Cnsa2Profile) [*:0]const u8 {
        return switch (self) {
            .strict => "MLKEM1024",
            .transitional => "MLKEM1024:SecP384r1MLKEM1024",
        };
    }

    pub fn sigalgsList(self: Cnsa2Profile) [*:0]const u8 {
        return switch (self) {
            .strict => "ML-DSA-87",
            .transitional => "ML-DSA-87:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512",
        };
    }

    pub fn groupAllowed(self: Cnsa2Profile, negotiated: []const u8) bool {
        return switch (self) {
            .strict => std.mem.eql(u8, negotiated, "MLKEM1024"),
            .transitional => std.mem.eql(u8, negotiated, "MLKEM1024") or
                std.mem.eql(u8, negotiated, "SecP384r1MLKEM1024"),
        };
    }
};

/// Verifies OpenSSL FIPS provider state when compiled with `-Dfips=true`.
pub fn assertFipsPostIfRequired(require_fips: bool) CryptoError!void {
    if (!require_fips) return;
    _ = ossl.OPENSSL_init_crypto(ossl.OPENSSL_INIT_LOAD_CONFIG, null);
    if (ossl.EVP_default_properties_is_fips_enabled(null) != 1) {
        return CryptoError.FipsPostFailed;
    }
}

fn configureCnsa2Ctx(ctx: *ossl.SSL_CTX, profile: Cnsa2Profile) CryptoError!void {
    if (ossl.SSL_CTX_ctrl(ctx, ossl.SSL_CTRL_SET_MIN_PROTO_VERSION, ossl.TLS1_3_VERSION, null) != 1) {
        return CryptoError.OpenSslFailed;
    }
    if (ossl.SSL_CTX_ctrl(ctx, ossl.SSL_CTRL_SET_MAX_PROTO_VERSION, ossl.TLS1_3_VERSION, null) != 1) {
        return CryptoError.OpenSslFailed;
    }
    if (ossl.SSL_CTX_set_ciphersuites(ctx, profile.ciphersuites()) != 1) {
        return CryptoError.OpenSslFailed;
    }
    if (ossl.SSL_CTX_ctrl(
        ctx,
        ossl.SSL_CTRL_SET_GROUPS_LIST,
        0,
        @ptrCast(@constCast(profile.groupsList())),
    ) != 1) {
        return CryptoError.OpenSslFailed;
    }
    if (ossl.SSL_CTX_ctrl(
        ctx,
        ossl.SSL_CTRL_SET_SIGALGS_LIST,
        0,
        @ptrCast(@constCast(profile.sigalgsList())),
    ) != 1) {
        return CryptoError.OpenSslFailed;
    }
}

fn verifyCertSpki(cert: *const ossl.X509, profile: Cnsa2Profile) CryptoError!void {
    const pkey = ossl.X509_get0_pubkey(cert) orelse return CryptoError.CryptoPolicyViolation;
    if (ossl.EVP_PKEY_is_a(pkey, "ML-DSA-87") == 1) return;
    if (profile == .strict) {
        return CryptoError.CryptoPolicyViolation;
    }
    const base_id = ossl.EVP_PKEY_get_base_id(pkey);
    if (base_id == ossl.NID_X9_62_id_ecPublicKey) {
        var grp_buf: [64]u8 = undefined;
        var out_len: usize = 0;
        if (ossl.EVP_PKEY_get_utf8_string_param(pkey, "group", &grp_buf, grp_buf.len, &out_len) == 1) {
            const grp = std.mem.sliceTo(grp_buf[0..@min(out_len, grp_buf.len)], 0);
            if (std.mem.eql(u8, grp, "P-384") or std.mem.eql(u8, grp, "secp384r1")) {
                return;
            }
        }
        return CryptoError.CryptoPolicyViolation;
    }
    if (base_id == ossl.NID_rsaEncryption or ossl.EVP_PKEY_is_a(pkey, "RSA-PSS") == 1) {
        if (ossl.EVP_PKEY_get_bits(pkey) >= 3072) return;
        return CryptoError.CryptoPolicyViolation;
    }
    return CryptoError.CryptoPolicyViolation;
}

fn verifyPeerSpki(ssl: *const ossl.SSL, profile: Cnsa2Profile, require_peer: bool) CryptoError!void {
    const peer = ossl.SSL_get1_peer_certificate(ssl) orelse {
        if (require_peer) return CryptoError.CryptoPolicyViolation;
        return;
    };
    defer ossl.X509_free(peer);
    try verifyCertSpki(peer, profile);

    const chain_opt = ossl.SSL_get0_verified_chain(ssl) orelse ossl.SSL_get_peer_cert_chain(ssl);
    if (chain_opt) |chain| {
        const count = ossl.OPENSSL_sk_num(chain);
        if (count < 0) return CryptoError.CryptoPolicyViolation;
        var i: c_int = 0;
        while (i < count) : (i += 1) {
            const elem = ossl.OPENSSL_sk_value(chain, i) orelse return CryptoError.CryptoPolicyViolation;
            const cert: *const ossl.X509 = @ptrCast(@alignCast(elem));
            try verifyCertSpki(cert, profile);
        }
    }
}

/// Verifies a server certificate chain file against `ca_path`, enforces `profile` SPKI on every
/// certificate in the verified chain, and checks that the leaf carries a single `spiffe://` URI SAN.
pub fn validateServerCertCaAndSan(
    allocator: std.mem.Allocator,
    ca_path: [:0]const u8,
    cert_path: [:0]const u8,
    profile: Cnsa2Profile,
    require_spiffe_san: bool,
) CryptoError!void {
    const bio = ossl.BIO_new_file(cert_path.ptr, "rb") orelse return CryptoError.CryptoPolicyViolation;
    defer _ = ossl.BIO_free(bio);

    const leaf = ossl.PEM_read_bio_X509(bio, null, null, null) orelse return CryptoError.CryptoPolicyViolation;
    defer ossl.X509_free(leaf);

    var intermediates: std.ArrayList(*ossl.X509) = .empty;
    defer {
        for (intermediates.items) |ic| ossl.X509_free(ic);
        intermediates.deinit(allocator);
    }
    const untrusted = ossl.OPENSSL_sk_new_null() orelse return CryptoError.OpenSslFailed;
    defer ossl.OPENSSL_sk_free(untrusted);
    while (ossl.PEM_read_bio_X509(bio, null, null, null)) |extra| {
        intermediates.append(allocator, extra) catch {
            ossl.X509_free(extra);
            return CryptoError.OutOfMemory;
        };
        if (ossl.OPENSSL_sk_push(untrusted, extra) <= 0) {
            return CryptoError.OpenSslFailed;
        }
    }

    const store = ossl.X509_STORE_new() orelse return CryptoError.OpenSslFailed;
    defer ossl.X509_STORE_free(store);
    if (ossl.X509_STORE_load_locations(store, ca_path.ptr, null) != 1) {
        return CryptoError.CryptoPolicyViolation;
    }

    const sctx = ossl.X509_STORE_CTX_new() orelse return CryptoError.OpenSslFailed;
    defer ossl.X509_STORE_CTX_free(sctx);
    if (ossl.X509_STORE_CTX_init(sctx, store, leaf, untrusted) != 1) {
        return CryptoError.OpenSslFailed;
    }
    if (ossl.X509_verify_cert(sctx) != 1) {
        return CryptoError.CryptoPolicyViolation;
    }

    const chain = ossl.X509_STORE_CTX_get0_chain(sctx) orelse return CryptoError.CryptoPolicyViolation;
    const count = ossl.OPENSSL_sk_num(chain);
    if (count <= 0) return CryptoError.CryptoPolicyViolation;
    var i: c_int = 0;
    while (i < count) : (i += 1) {
        const elem = ossl.OPENSSL_sk_value(chain, i) orelse return CryptoError.CryptoPolicyViolation;
        const cert: *const ossl.X509 = @ptrCast(@alignCast(elem));
        try verifyCertSpki(cert, profile);
    }

    if (require_spiffe_san) {
        var der_ptr: ?[*]u8 = null;
        const der_len = ossl.i2d_X509(leaf, @ptrCast(&der_ptr));
        if (der_len <= 0) return CryptoError.CryptoPolicyViolation;
        const dp = der_ptr orelse return CryptoError.CryptoPolicyViolation;
        defer ossl.CRYPTO_free(dp, "cnsa2_crypto.zig", @src().line);
        const spiffe = (extractSpiffeUriSan(allocator, dp[0..@intCast(der_len)]) catch |err| switch (err) {
            error.OutOfMemory => return CryptoError.OutOfMemory,
        }) orelse return CryptoError.SpiffeMissingOrAmbiguous;
        defer allocator.free(spiffe);
        if (!std.mem.startsWith(u8, spiffe, "spiffe://")) {
            return CryptoError.SpiffeMissingOrAmbiguous;
        }
    }
}

fn isIpLiteral(host: []const u8) bool {
    if (host.len == 0) return false;
    if (std.mem.indexOfScalar(u8, host, ':') != null) {
        for (host) |ch| {
            const ok = std.ascii.isHex(ch) or ch == ':' or ch == '.';
            if (!ok) return false;
        }
        return true;
    }
    var parts: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        if (seg.len == 0 or seg.len > 3) return false;
        for (seg) |ch| {
            if (ch < '0' or ch > '9') return false;
        }
        _ = std.fmt.parseInt(u8, seg, 10) catch return false;
        parts += 1;
    }
    return parts == 4;
}

fn verifyNegotiatedHandshake(ssl: *ossl.SSL, profile: Cnsa2Profile, require_peer: bool) CryptoError!void {
    if (ossl.SSL_version(ssl) != ossl.TLS1_3_VERSION) {
        return CryptoError.CryptoPolicyViolation;
    }
    const cipher_ptr = ossl.SSL_get_current_cipher(ssl) orelse return CryptoError.CryptoPolicyViolation;
    const cipher_name_c = ossl.SSL_CIPHER_get_name(cipher_ptr) orelse return CryptoError.CryptoPolicyViolation;
    const cipher_name = std.mem.span(cipher_name_c);
    if (!std.mem.eql(u8, cipher_name, "TLS_AES_256_GCM_SHA384")) {
        return CryptoError.CryptoPolicyViolation;
    }
    const grp_id: c_int = @intCast(ossl.SSL_ctrl(ssl, ossl.SSL_CTRL_GET_NEGOTIATED_GROUP, 0, null));
    if (grp_id <= 0) return CryptoError.CryptoPolicyViolation;
    const grp_name_c = ossl.SSL_group_to_name(ssl, grp_id) orelse return CryptoError.CryptoPolicyViolation;
    const grp_name = std.mem.span(grp_name_c);
    if (!profile.groupAllowed(grp_name)) {
        return CryptoError.CryptoPolicyViolation;
    }
    try verifyPeerSpki(ssl, profile, require_peer);
}

const DerSlice = struct {
    tag: u8,
    val: []const u8,
    rest: []const u8,
};

fn readDerTlv(data: []const u8) ?DerSlice {
    if (data.len < 2) return null;
    const tag = data[0];
    if ((tag & 0x1f) == 0x1f) return null;
    const len_b = data[1];
    var len: usize = 0;
    var hdr_len: usize = 2;
    if (len_b < 0x80) {
        len = len_b;
    } else {
        const octs: usize = @intCast(len_b & 0x7f);
        if (octs == 0 or octs > 4 or data.len < 2 + octs) return null;
        if (data[2] == 0) return null;
        for (data[2 .. 2 + octs]) |b| {
            len = (len << 8) | @as(usize, b);
        }
        if (len < 0x80) return null;
        hdr_len = 2 + octs;
    }
    const end = std.math.add(usize, hdr_len, len) catch return null;
    if (end > data.len) return null;
    return .{
        .tag = tag,
        .val = data[hdr_len..end],
        .rest = data[end..],
    };
}

/// Strictly parses DER X.509v3 `subjectAltName` (`2.5.29.17`) and returns the SPIFFE URI
/// SAN (`[6] IA5String`, tag `0x86`) ONLY when exactly one `spiffe://` URI exists.
pub fn extractSpiffeUriSan(allocator: std.mem.Allocator, cert_der: []const u8) !?[]u8 {
    const outer = readDerTlv(cert_der) orelse return null;
    if (outer.tag != 0x30) return null;
    const tbs = readDerTlv(outer.val) orelse return null;
    if (tbs.tag != 0x30) return null;

    var cur = tbs.val;
    if (cur.len > 0 and cur[0] == 0xA0) {
        const ver = readDerTlv(cur) orelse return null;
        cur = ver.rest;
    }
    const expected = [_]u8{ 0x02, 0x30, 0x30, 0x30, 0x30, 0x30 };
    for (expected) |exp| {
        const field = readDerTlv(cur) orelse return null;
        if (field.tag != exp) return null;
        cur = field.rest;
    }

    var spiffe_uris: std.ArrayList([]u8) = .empty;
    defer {
        for (spiffe_uris.items) |u| allocator.free(u);
        spiffe_uris.deinit(allocator);
    }

    while (cur.len > 0) {
        const item = readDerTlv(cur) orelse return null;
        cur = item.rest;
        switch (item.tag) {
            0x81, 0x82 => {},
            0xA3 => {
                const exts = readDerTlv(item.val) orelse return null;
                if (exts.tag != 0x30) return null;
                var exts_cur = exts.val;
                while (exts_cur.len > 0) {
                    const ext = readDerTlv(exts_cur) orelse return null;
                    exts_cur = ext.rest;
                    if (ext.tag != 0x30) return null;
                    const oid = readDerTlv(ext.val) orelse return null;
                    if (oid.tag != 0x06) return null;
                    if (!std.mem.eql(u8, oid.val, &[_]u8{ 0x55, 0x1d, 0x11 })) continue;

                    var ext_cur = oid.rest;
                    if (ext_cur.len > 0 and ext_cur[0] == 0x01) {
                        const crit = readDerTlv(ext_cur) orelse return null;
                        ext_cur = crit.rest;
                    }
                    const oct = readDerTlv(ext_cur) orelse return null;
                    if (oct.tag != 0x04) return null;
                    const gn = readDerTlv(oct.val) orelse return null;
                    if (gn.tag != 0x30) return null;

                    var gn_cur = gn.val;
                    while (gn_cur.len > 0) {
                        const name = readDerTlv(gn_cur) orelse return null;
                        gn_cur = name.rest;
                        if (name.tag == 0x86 and std.mem.startsWith(u8, name.val, "spiffe://")) {
                            for (name.val) |b| {
                                if (b < 0x21 or b > 0x7e) return null;
                            }
                            const copy = try allocator.dupe(u8, name.val);
                            try spiffe_uris.append(allocator, copy);
                        }
                    }
                }
            },
            else => return null,
        }
    }

    if (spiffe_uris.items.len == 1) {
        const res = spiffe_uris.items[0];
        spiffe_uris.items.len = 0;
        return res;
    }
    return null;
}

pub const NonBlockHandshakeStep = enum {
    connected,
    want_read,
    want_write,
    err,
};

pub const NonBlockIoResult = union(enum) {
    data: usize,
    would_block,
    eof,
    err,
};

pub const NonBlockIoResultEx = union(enum) {
    data: usize,
    eof,
    want_read,
    want_write,
    err,
};

const ALPN_SERVER_PROTOS = "\x02h2\x08http/1.1";

fn alpnSelectCb(
    _: *ossl.SSL,
    out: *[*]const u8,
    outlen: *u8,
    in: [*]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    var selected: [*]u8 = undefined;
    var selected_len: u8 = 0;
    const rc = ossl.SSL_select_next_proto(
        &selected,
        &selected_len,
        ALPN_SERVER_PROTOS.ptr,
        ALPN_SERVER_PROTOS.len,
        in,
        inlen,
    );
    if (rc == ossl.OPENSSL_NPN_NEGOTIATED) {
        out.* = selected;
        outlen.* = selected_len;
        return ossl.SSL_TLSEXT_ERR_OK;
    }
    return ossl.SSL_TLSEXT_ERR_NOACK;
}

pub const Cnsa2TlsStream = struct {
    allocator: std.mem.Allocator,
    ssl: *ossl.SSL,
    fd: c.fd_t,
    peer_spiffe_id: ?[]u8,

    pub fn hasPending(self: *const Cnsa2TlsStream) bool {
        return ossl.SSL_has_pending(self.ssl) == 1 or ossl.SSL_pending(self.ssl) > 0;
    }

    pub fn read(self: *Cnsa2TlsStream, buf: []u8) CryptoError!usize {
        if (buf.len == 0) return 0;
        const max_chunk: usize = @intCast(std.math.maxInt(c_int));
        const req_len: c_int = @intCast(@min(buf.len, max_chunk));
        const n = ossl.SSL_read(self.ssl, buf.ptr, req_len);
        if (n > 0) return @intCast(n);
        const code = ossl.SSL_get_error(self.ssl, n);
        if (code == ossl.SSL_ERROR_ZERO_RETURN) return 0;
        return CryptoError.IoFailed;
    }

    pub fn readNonBlocking(self: *Cnsa2TlsStream, buf: []u8) NonBlockIoResult {
        if (buf.len == 0) return .{ .data = 0 };
        const max_chunk: usize = @intCast(std.math.maxInt(c_int));
        const req_len: c_int = @intCast(@min(buf.len, max_chunk));
        const n = ossl.SSL_read(self.ssl, buf.ptr, req_len);
        if (n > 0) return .{ .data = @intCast(n) };
        const code = ossl.SSL_get_error(self.ssl, n);
        if (code == ossl.SSL_ERROR_WANT_READ or code == ossl.SSL_ERROR_WANT_WRITE) return .would_block;
        if (code == ossl.SSL_ERROR_ZERO_RETURN) return .eof;
        return .err;
    }

    pub fn readNonBlockingEx(self: *Cnsa2TlsStream, buf: []u8) NonBlockIoResultEx {
        if (buf.len == 0) return .{ .data = 0 };
        const max_chunk: usize = @intCast(std.math.maxInt(c_int));
        const req_len: c_int = @intCast(@min(buf.len, max_chunk));
        const n = ossl.SSL_read(self.ssl, buf.ptr, req_len);
        if (n > 0) return .{ .data = @intCast(n) };
        const code = ossl.SSL_get_error(self.ssl, n);
        if (code == ossl.SSL_ERROR_WANT_READ) return .want_read;
        if (code == ossl.SSL_ERROR_WANT_WRITE) return .want_write;
        if (code == ossl.SSL_ERROR_ZERO_RETURN) return .eof;
        return .err;
    }

    pub fn writeAll(self: *Cnsa2TlsStream, data: []const u8) CryptoError!void {
        const max_chunk: usize = @intCast(std.math.maxInt(c_int));
        var offset: usize = 0;
        while (offset < data.len) {
            const rem = data[offset..];
            const req_len: c_int = @intCast(@min(rem.len, max_chunk));
            const n = ossl.SSL_write(self.ssl, rem.ptr, req_len);
            if (n <= 0) return CryptoError.IoFailed;
            offset += @intCast(n);
        }
    }

    pub fn writeNonBlocking(self: *Cnsa2TlsStream, data: []const u8) NonBlockIoResult {
        if (data.len == 0) return .{ .data = 0 };
        const max_chunk: usize = @intCast(std.math.maxInt(c_int));
        const req_len: c_int = @intCast(@min(data.len, max_chunk));
        const n = ossl.SSL_write(self.ssl, data.ptr, req_len);
        if (n > 0) return .{ .data = @intCast(n) };
        const code = ossl.SSL_get_error(self.ssl, n);
        if (code == ossl.SSL_ERROR_WANT_READ or code == ossl.SSL_ERROR_WANT_WRITE) return .would_block;
        if (code == ossl.SSL_ERROR_ZERO_RETURN) return .eof;
        return .err;
    }

    pub fn writeNonBlockingEx(self: *Cnsa2TlsStream, data: []const u8) NonBlockIoResultEx {
        if (data.len == 0) return .{ .data = 0 };
        const max_chunk: usize = @intCast(std.math.maxInt(c_int));
        const req_len: c_int = @intCast(@min(data.len, max_chunk));
        const n = ossl.SSL_write(self.ssl, data.ptr, req_len);
        if (n > 0) return .{ .data = @intCast(n) };
        const code = ossl.SSL_get_error(self.ssl, n);
        if (code == ossl.SSL_ERROR_WANT_READ) return .want_read;
        if (code == ossl.SSL_ERROR_WANT_WRITE) return .want_write;
        if (code == ossl.SSL_ERROR_ZERO_RETURN) return .eof;
        return .err;
    }

    pub fn stepConnect(self: *Cnsa2TlsStream) NonBlockHandshakeStep {
        const rc = ossl.SSL_connect(self.ssl);
        if (rc == 1) return .connected;
        const code = ossl.SSL_get_error(self.ssl, rc);
        if (code == ossl.SSL_ERROR_WANT_READ) return .want_read;
        if (code == ossl.SSL_ERROR_WANT_WRITE) return .want_write;
        return .err;
    }

    pub fn verifyClientHandshake(self: *Cnsa2TlsStream, profile: Cnsa2Profile) CryptoError!void {
        try verifyNegotiatedHandshake(self.ssl, profile, true);
    }

    pub fn closeGracefully(self: *Cnsa2TlsStream) void {
        _ = ossl.SSL_shutdown(self.ssl);
    }

    pub fn deinit(self: *Cnsa2TlsStream) void {
        self.closeGracefully();
        ossl.SSL_free(self.ssl);
        _ = c.close(self.fd);
        if (self.peer_spiffe_id) |s| self.allocator.free(s);
    }
};

pub const Cnsa2TlsServerCtx = struct {
    allocator: std.mem.Allocator,
    ctx: *ossl.SSL_CTX,
    profile: Cnsa2Profile,
    require_client_auth: bool,

    pub fn initFromFiles(
        allocator: std.mem.Allocator,
        ca_path: [:0]const u8,
        cert_path: [:0]const u8,
        key_path: [:0]const u8,
        profile: Cnsa2Profile,
        require_client_auth: bool,
    ) CryptoError!Cnsa2TlsServerCtx {
        const method = ossl.TLS_server_method() orelse return CryptoError.OpenSslFailed;
        const ctx = ossl.SSL_CTX_new(method) orelse return CryptoError.OpenSslFailed;
        errdefer ossl.SSL_CTX_free(ctx);

        try configureCnsa2Ctx(ctx, profile);
        if (ossl.SSL_CTX_use_certificate_chain_file(ctx, cert_path.ptr) != 1) {
            return CryptoError.CryptoPolicyViolation;
        }
        if (ossl.SSL_CTX_use_PrivateKey_file(ctx, key_path.ptr, ossl.SSL_FILETYPE_PEM) != 1) {
            return CryptoError.CryptoPolicyViolation;
        }
        if (ossl.SSL_CTX_check_private_key(ctx) != 1) {
            return CryptoError.CryptoPolicyViolation;
        }
        if (ossl.SSL_CTX_load_verify_locations(ctx, ca_path.ptr, null) != 1) {
            return CryptoError.CryptoPolicyViolation;
        }
        const vmode: c_int = if (require_client_auth)
            ossl.SSL_VERIFY_PEER | ossl.SSL_VERIFY_FAIL_IF_NO_PEER_CERT
        else
            ossl.SSL_VERIFY_NONE;
        ossl.SSL_CTX_set_verify(ctx, vmode, null);
        ossl.SSL_CTX_set_alpn_select_cb(ctx, alpnSelectCb, null);

        return .{
            .allocator = allocator,
            .ctx = ctx,
            .profile = profile,
            .require_client_auth = require_client_auth,
        };
    }

    pub fn cloneRef(self: *Cnsa2TlsServerCtx) CryptoError!Cnsa2TlsServerCtx {
        if (ossl.SSL_CTX_up_ref(self.ctx) != 1) return CryptoError.OpenSslFailed;
        return self.*;
    }

    pub fn deinit(self: *Cnsa2TlsServerCtx) void {
        ossl.SSL_CTX_free(self.ctx);
    }

    pub fn acceptFd(self: *Cnsa2TlsServerCtx, fd: c.fd_t) CryptoError!Cnsa2TlsStream {
        const ssl = ossl.SSL_new(self.ctx) orelse return CryptoError.OpenSslFailed;
        errdefer ossl.SSL_free(ssl);

        if (ossl.SSL_set_fd(ssl, fd) != 1) return CryptoError.OpenSslFailed;
        if (ossl.SSL_accept(ssl) != 1) return CryptoError.TlsHandshakeFailed;
        try verifyNegotiatedHandshake(ssl, self.profile, self.require_client_auth);

        var spiffe: ?[]u8 = null;
        errdefer if (spiffe) |s| self.allocator.free(s);
        if (ossl.SSL_get1_peer_certificate(ssl)) |peer| {
            defer ossl.X509_free(peer);
            var der_ptr: ?[*]u8 = null;
            const der_len = ossl.i2d_X509(peer, @ptrCast(&der_ptr));
            if (der_len > 0) {
                if (der_ptr) |dp| {
                    defer ossl.CRYPTO_free(dp, "cnsa2_crypto.zig", @src().line);
                    spiffe = extractSpiffeUriSan(self.allocator, dp[0..@intCast(der_len)]) catch |err| switch (err) {
                        error.OutOfMemory => return CryptoError.OutOfMemory,
                    };
                }
            }
        }

        return .{
            .allocator = self.allocator,
            .ssl = ssl,
            .fd = fd,
            .peer_spiffe_id = spiffe,
        };
    }
};

pub const Cnsa2TlsClientCtx = struct {
    allocator: std.mem.Allocator,
    ctx: *ossl.SSL_CTX,
    profile: Cnsa2Profile,

    pub fn initFromFiles(
        allocator: std.mem.Allocator,
        ca_path: [:0]const u8,
        cert_path_opt: ?[:0]const u8,
        key_path_opt: ?[:0]const u8,
        profile: Cnsa2Profile,
    ) CryptoError!Cnsa2TlsClientCtx {
        if ((cert_path_opt == null) != (key_path_opt == null)) {
            return CryptoError.CryptoPolicyViolation;
        }
        const method = ossl.TLS_client_method() orelse return CryptoError.OpenSslFailed;
        const ctx = ossl.SSL_CTX_new(method) orelse return CryptoError.OpenSslFailed;
        errdefer ossl.SSL_CTX_free(ctx);

        try configureCnsa2Ctx(ctx, profile);
        if (ossl.SSL_CTX_set_alpn_protos(ctx, ALPN_SERVER_PROTOS.ptr, ALPN_SERVER_PROTOS.len) != 0) {
            return CryptoError.OpenSslFailed;
        }
        if (ossl.SSL_CTX_load_verify_locations(ctx, ca_path.ptr, null) != 1) {
            return CryptoError.CryptoPolicyViolation;
        }
        ossl.SSL_CTX_set_verify(ctx, ossl.SSL_VERIFY_PEER, null);
        if (cert_path_opt) |cp| {
            const kp = key_path_opt orelse return CryptoError.CryptoPolicyViolation;
            if (ossl.SSL_CTX_use_certificate_chain_file(ctx, cp.ptr) != 1) {
                return CryptoError.CryptoPolicyViolation;
            }
            if (ossl.SSL_CTX_use_PrivateKey_file(ctx, kp.ptr, ossl.SSL_FILETYPE_PEM) != 1) {
                return CryptoError.CryptoPolicyViolation;
            }
            if (ossl.SSL_CTX_check_private_key(ctx) != 1) {
                return CryptoError.CryptoPolicyViolation;
            }
        }

        return .{
            .allocator = allocator,
            .ctx = ctx,
            .profile = profile,
        };
    }

    pub fn deinit(self: *Cnsa2TlsClientCtx) void {
        ossl.SSL_CTX_free(self.ctx);
    }

    pub fn initClientStream(
        self: *Cnsa2TlsClientCtx,
        fd: c.fd_t,
        server_name: [:0]const u8,
    ) CryptoError!Cnsa2TlsStream {
        const ssl = ossl.SSL_new(self.ctx) orelse return CryptoError.OpenSslFailed;
        errdefer ossl.SSL_free(ssl);

        if (ossl.SSL_set_fd(ssl, fd) != 1) return CryptoError.OpenSslFailed;
        if (isIpLiteral(server_name)) {
            const param = ossl.SSL_get0_param(ssl) orelse return CryptoError.OpenSslFailed;
            if (ossl.X509_VERIFY_PARAM_set1_ip_asc(param, server_name.ptr) != 1) {
                return CryptoError.CryptoPolicyViolation;
            }
        } else {
            if (ossl.SSL_ctrl(
                ssl,
                ossl.SSL_CTRL_SET_TLSEXT_HOSTNAME,
                ossl.TLSEXT_NAMETYPE_host_name,
                @ptrCast(@constCast(server_name.ptr)),
            ) != 1) {
                return CryptoError.OpenSslFailed;
            }
            if (ossl.SSL_set1_host(ssl, server_name.ptr) != 1) {
                return CryptoError.CryptoPolicyViolation;
            }
        }
        return .{
            .allocator = self.allocator,
            .ssl = ssl,
            .fd = fd,
            .peer_spiffe_id = null,
        };
    }

    pub fn connectFd(
        self: *Cnsa2TlsClientCtx,
        fd: c.fd_t,
        server_name: [:0]const u8,
    ) CryptoError!Cnsa2TlsStream {
        const ssl = ossl.SSL_new(self.ctx) orelse return CryptoError.OpenSslFailed;
        errdefer ossl.SSL_free(ssl);

        if (ossl.SSL_set_fd(ssl, fd) != 1) return CryptoError.OpenSslFailed;
        if (isIpLiteral(server_name)) {
            const param = ossl.SSL_get0_param(ssl) orelse return CryptoError.OpenSslFailed;
            if (ossl.X509_VERIFY_PARAM_set1_ip_asc(param, server_name.ptr) != 1) {
                return CryptoError.CryptoPolicyViolation;
            }
        } else {
            if (ossl.SSL_ctrl(
                ssl,
                ossl.SSL_CTRL_SET_TLSEXT_HOSTNAME,
                ossl.TLSEXT_NAMETYPE_host_name,
                @ptrCast(@constCast(server_name.ptr)),
            ) != 1) {
                return CryptoError.OpenSslFailed;
            }
            if (ossl.SSL_set1_host(ssl, server_name.ptr) != 1) {
                return CryptoError.CryptoPolicyViolation;
            }
        }
        if (ossl.SSL_connect(ssl) != 1) return CryptoError.TlsHandshakeFailed;
        try verifyNegotiatedHandshake(ssl, self.profile, true);

        return .{
            .allocator = self.allocator,
            .ssl = ssl,
            .fd = fd,
            .peer_spiffe_id = null,
        };
    }
};

fn buildContextParams(context: []const u8) [2]ossl.OSSL_PARAM {
    return .{
        .{
            .key = ossl.OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            .data_type = ossl.OSSL_PARAM_OCTET_STRING,
            .data = @ptrCast(@constCast(context.ptr)),
            .data_size = context.len,
            .return_size = 0,
        },
        .{
            .key = null,
            .data_type = 0,
            .data = null,
            .data_size = 0,
            .return_size = 0,
        },
    };
}

/// FIPS 204 `ML-DSA-87` signer backed by OpenSSL 3.5 EVP API.
pub const MlDsa87Signer = struct {
    pkey: *ossl.EVP_PKEY,
    pk_bytes: [2592]u8,

    pub fn generate() CryptoError!MlDsa87Signer {
        const kctx = ossl.EVP_PKEY_CTX_new_from_name(null, "ML-DSA-87", null) orelse
            return CryptoError.OpenSslFailed;
        defer ossl.EVP_PKEY_CTX_free(kctx);

        if (ossl.EVP_PKEY_keygen_init(kctx) != 1) return CryptoError.OpenSslFailed;
        var pkey_opt: ?*ossl.EVP_PKEY = null;
        if (ossl.EVP_PKEY_keygen(kctx, &pkey_opt) != 1) {
            return CryptoError.OpenSslFailed;
        }
        const pkey = pkey_opt orelse return CryptoError.OpenSslFailed;
        errdefer ossl.EVP_PKEY_free(pkey);

        var pk_bytes: [2592]u8 = undefined;
        var pk_len: usize = pk_bytes.len;
        if (ossl.EVP_PKEY_get_raw_public_key(pkey, &pk_bytes, &pk_len) != 1 or pk_len != 2592) {
            return CryptoError.OpenSslFailed;
        }
        return .{
            .pkey = pkey,
            .pk_bytes = pk_bytes,
        };
    }

    pub fn deinit(self: *MlDsa87Signer) void {
        ossl.EVP_PKEY_free(self.pkey);
    }

    pub fn verifyingKeyHex(self: *const MlDsa87Signer) [5184]u8 {
        return std.fmt.bytesToHex(self.pk_bytes, .lower);
    }

    pub fn signWithContext(
        self: *const MlDsa87Signer,
        allocator: std.mem.Allocator,
        message: []const u8,
        context: []const u8,
    ) CryptoError![]u8 {
        if (context.len > 255) return CryptoError.CryptoPolicyViolation;
        const sig_alg = ossl.EVP_SIGNATURE_fetch(null, "ML-DSA-87", null) orelse
            return CryptoError.OpenSslFailed;
        defer ossl.EVP_SIGNATURE_free(sig_alg);

        const sctx = ossl.EVP_PKEY_CTX_new_from_pkey(null, self.pkey, null) orelse
            return CryptoError.OpenSslFailed;
        defer ossl.EVP_PKEY_CTX_free(sctx);

        const params = buildContextParams(context);
        if (ossl.EVP_PKEY_sign_message_init(sctx, sig_alg, &params) != 1) {
            return CryptoError.OpenSslFailed;
        }

        var sig_len: usize = 0;
        if (ossl.EVP_PKEY_sign(sctx, null, &sig_len, message.ptr, message.len) != 1 or sig_len == 0) {
            return CryptoError.OpenSslFailed;
        }
        const orig_len = sig_len;
        const sig_buf = allocator.alloc(u8, orig_len) catch return CryptoError.OutOfMemory;
        errdefer allocator.free(sig_buf);
        if (ossl.EVP_PKEY_sign(sctx, sig_buf.ptr, &sig_len, message.ptr, message.len) != 1) {
            return CryptoError.OpenSslFailed;
        }
        if (sig_len != orig_len) {
            return CryptoError.OpenSslFailed;
        }
        return sig_buf;
    }
};

pub fn verifyMlDsa87(
    pk_bytes: []const u8,
    message: []const u8,
    context: []const u8,
    sig_bytes: []const u8,
) CryptoError!void {
    if (context.len > 255) return CryptoError.CryptoPolicyViolation;
    if (pk_bytes.len != 2592 or sig_bytes.len != 4627) {
        return CryptoError.SlsaUnverified;
    }
    const pkey = ossl.EVP_PKEY_new_raw_public_key_ex(
        null,
        "ML-DSA-87",
        null,
        pk_bytes.ptr,
        pk_bytes.len,
    ) orelse return CryptoError.SlsaUnverified;
    defer ossl.EVP_PKEY_free(pkey);

    const sig_alg = ossl.EVP_SIGNATURE_fetch(null, "ML-DSA-87", null) orelse
        return CryptoError.OpenSslFailed;
    defer ossl.EVP_SIGNATURE_free(sig_alg);

    const vctx = ossl.EVP_PKEY_CTX_new_from_pkey(null, pkey, null) orelse
        return CryptoError.OpenSslFailed;
    defer ossl.EVP_PKEY_CTX_free(vctx);

    const params = buildContextParams(context);
    if (ossl.EVP_PKEY_verify_message_init(vctx, sig_alg, &params) != 1) {
        return CryptoError.SlsaUnverified;
    }
    if (ossl.EVP_PKEY_verify(vctx, sig_bytes.ptr, sig_bytes.len, message.ptr, message.len) != 1) {
        return CryptoError.SlsaUnverified;
    }
}

pub const OFFLINE_BUNDLE_CONTEXT = "ckodex.libdagger.slsa.bundle.v1";

pub const SignedOfflineBundle = struct {
    artifact_digest_ref: []const u8,
    algorithm: []const u8,
    payload_sha384: []const u8,
    verifying_key_hex: []const u8,
    signature_hex: []const u8,
};

fn decodeHexAlloc(allocator: std.mem.Allocator, hex_str: []const u8) ![]u8 {
    if (hex_str.len == 0 or hex_str.len % 2 != 0) return CryptoError.SlsaUnverified;
    const out = allocator.alloc(u8, hex_str.len / 2) catch return CryptoError.OutOfMemory;
    errdefer allocator.free(out);
    _ = std.fmt.hexToBytes(out, hex_str) catch return CryptoError.SlsaUnverified;
    return out;
}

fn isLowerHex96(s: []const u8) bool {
    if (s.len != 96) return false;
    for (s) |b| {
        const ok = (b >= '0' and b <= '9') or (b >= 'a' and b <= 'f');
        if (!ok) return false;
    }
    return true;
}

fn verifyPinnedSignerInRoot(
    allocator: std.mem.Allocator,
    trusted_root_json: []const u8,
    pk_sha384: []const u8,
) CryptoError!void {
    const parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        trusted_root_json,
        .{ .duplicate_field_behavior = .@"error" },
    ) catch return CryptoError.SlsaUnverified;
    defer parsed.deinit();
    if (parsed.value != .object) return CryptoError.SlsaUnverified;
    const offline_v = parsed.value.object.get("offlineOnly") orelse return CryptoError.CryptoPolicyViolation;
    if (offline_v != .bool or !offline_v.bool) return CryptoError.CryptoPolicyViolation;
    const tuf_v = parsed.value.object.get("tufRequired") orelse return CryptoError.CryptoPolicyViolation;
    if (tuf_v != .bool or tuf_v.bool) return CryptoError.CryptoPolicyViolation;
    const tlogs_v = parsed.value.object.get("tlogs") orelse return CryptoError.SlsaUnverified;
    if (tlogs_v != .array or tlogs_v.array.items.len == 0) return CryptoError.SlsaUnverified;
    var has_sha384_tlog = false;
    for (tlogs_v.array.items) |tl| {
        if (tl != .object) continue;
        const h = tl.object.get("hashAlgorithm") orelse continue;
        if (h == .string and std.mem.eql(u8, h.string, "SHA2_384")) {
            has_sha384_tlog = true;
            break;
        }
    }
    if (!has_sha384_tlog) return CryptoError.CryptoPolicyViolation;
    const signers_val = parsed.value.object.get("trustedSigners") orelse return CryptoError.SlsaUnverified;
    if (signers_val != .array or signers_val.array.items.len == 0) return CryptoError.SlsaUnverified;
    for (signers_val.array.items) |entry| {
        if (entry != .object) continue;
        const alg_v = entry.object.get("algorithm") orelse continue;
        const sha_v = entry.object.get("verifyingKeySha384") orelse continue;
        if (alg_v != .string or sha_v != .string) continue;
        if (!std.mem.eql(u8, alg_v.string, "ML-DSA-87")) continue;
        if (std.ascii.eqlIgnoreCase(sha_v.string, pk_sha384)) {
            return;
        }
    }
    return CryptoError.SlsaUnverified;
}

/// Parses and cryptographically verifies a `SignedOfflineBundle` JSON document against
/// `expected_digest_ref` and a pinned `trusted_root_json`. Rejects forbidden algorithms
/// (`Ed25519`, `ES256`, etc.) with `CryptoPolicyViolation`, rejects unpinned signers with
/// `SlsaUnverified`, and enforces `ML-DSA-87` signature verification.
pub fn verifySignedOfflineBundle(
    allocator: std.mem.Allocator,
    expected_digest_ref: []const u8,
    bundle_json: []const u8,
    trusted_root_json: []const u8,
) CryptoError!void {
    const trimmed = std.mem.trim(u8, bundle_json, " \t\r\n");
    if (!std.mem.startsWith(u8, trimmed, "{") or !std.mem.endsWith(u8, trimmed, "}")) {
        return CryptoError.SlsaUnverified;
    }
    const parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        trimmed,
        .{ .duplicate_field_behavior = .@"error" },
    ) catch return CryptoError.SlsaUnverified;
    defer parsed.deinit();
    if (parsed.value != .object) return CryptoError.SlsaUnverified;
    const obj = parsed.value.object;
    const getStr = struct {
        fn get(m: std.json.ObjectMap, k: []const u8) ?[]const u8 {
            const v = m.get(k) orelse return null;
            return if (v == .string) v.string else null;
        }
    }.get;
    const artifact_digest_ref = getStr(obj, "artifact_digest_ref") orelse return CryptoError.SlsaUnverified;
    const algorithm = getStr(obj, "algorithm") orelse return CryptoError.SlsaUnverified;
    const payload_sha384 = getStr(obj, "payload_sha384") orelse return CryptoError.SlsaUnverified;
    const verifying_key_hex = getStr(obj, "verifying_key_hex") orelse return CryptoError.SlsaUnverified;
    const signature_hex = getStr(obj, "signature_hex") orelse return CryptoError.SlsaUnverified;

    if (!std.mem.eql(u8, artifact_digest_ref, expected_digest_ref)) {
        return CryptoError.SlsaUnverified;
    }
    if (!std.mem.eql(u8, algorithm, "ML-DSA-87")) {
        return CryptoError.CryptoPolicyViolation;
    }
    if (!isLowerHex96(payload_sha384)) {
        return CryptoError.SlsaUnverified;
    }

    const pk = try decodeHexAlloc(allocator, verifying_key_hex);
    defer allocator.free(pk);
    const sig = try decodeHexAlloc(allocator, signature_hex);
    defer allocator.free(sig);

    var pk_digest: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(pk, &pk_digest, .{});
    const pk_sha384 = std.fmt.bytesToHex(pk_digest, .lower);
    try verifyPinnedSignerInRoot(allocator, trusted_root_json, &pk_sha384);

    const msg = std.fmt.allocPrint(allocator, "{s}|{s}", .{ artifact_digest_ref, payload_sha384 }) catch
        return CryptoError.OutOfMemory;
    defer allocator.free(msg);

    try verifyMlDsa87(pk, msg, OFFLINE_BUNDLE_CONTEXT, sig);
}

/// Test/fixture helper issuing a signed X.509v3 `ML-DSA-87` PEM cert + key file pair using
/// OpenSSL 3.5's Pure `ML-DSA-87` EVP API (no subprocesses required).
pub fn writeMlDsa87CertPemForTest(
    cert_path: [:0]const u8,
    key_path: [:0]const u8,
    cn: [:0]const u8,
    spiffe_san_opt: ?[:0]const u8,
    is_ca: bool,
    issuer_cert_opt: ?*ossl.X509,
    issuer_key_opt: ?*ossl.EVP_PKEY,
    serial: c_long,
) !struct { cert: *ossl.X509, key: *ossl.EVP_PKEY } {
    if (!builtin.is_test) @compileError("writeMlDsa87CertPemForTest is restricted to test builds");
    const signer = try MlDsa87Signer.generate();
    const pkey = signer.pkey;
    errdefer ossl.EVP_PKEY_free(pkey);

    const cert = ossl.X509_new() orelse return error.OpenSslFailed;
    errdefer ossl.X509_free(cert);

    if (ossl.X509_set_version(cert, 2) != 1) return error.OpenSslFailed;
    if (ossl.ASN1_INTEGER_set(ossl.X509_get_serialNumber(cert), serial) != 1) return error.OpenSslFailed;
    if (ossl.X509_gmtime_adj(ossl.X509_getm_notBefore(cert), -60) == null) return error.OpenSslFailed;
    if (ossl.X509_gmtime_adj(ossl.X509_getm_notAfter(cert), 3600) == null) return error.OpenSslFailed;
    if (ossl.X509_set_pubkey(cert, pkey) != 1) return error.OpenSslFailed;

    const subj = ossl.X509_get_subject_name(cert) orelse return error.OpenSslFailed;
    if (ossl.X509_NAME_add_entry_by_NID(
        subj,
        ossl.NID_commonName,
        ossl.MBSTRING_ASC,
        cn.ptr,
        -1,
        -1,
        0,
    ) != 1) return error.OpenSslFailed;
    const iss_name = if (issuer_cert_opt) |ic| ossl.X509_get_subject_name(ic) orelse subj else subj;
    if (ossl.X509_set_issuer_name(cert, iss_name) != 1) return error.OpenSslFailed;

    if (is_ca) {
        const bc = ossl.X509V3_EXT_conf_nid(
            null,
            null,
            ossl.NID_basic_constraints,
            "critical,CA:TRUE",
        ) orelse return error.OpenSslFailed;
        defer ossl.X509_EXTENSION_free(bc);
        if (ossl.X509_add_ext(cert, bc, -1) != 1) return error.OpenSslFailed;
    }
    if (spiffe_san_opt) |san| {
        var san_buf: [512]u8 = undefined;
        const san_slice = try std.fmt.bufPrint(san_buf[0 .. san_buf.len - 1], "URI:{s},DNS:localhost", .{san});
        san_buf[san_slice.len] = 0;
        const san_val: [:0]const u8 = san_buf[0..san_slice.len :0];
        const ext = ossl.X509V3_EXT_conf_nid(null, null, ossl.NID_subject_alt_name, san_val.ptr) orelse
            return error.OpenSslFailed;
        defer ossl.X509_EXTENSION_free(ext);
        if (ossl.X509_add_ext(cert, ext, -1) != 1) return error.OpenSslFailed;
    }

    const sign_key = issuer_key_opt orelse pkey;
    if (ossl.X509_sign(cert, sign_key, null) <= 0) return error.OpenSslFailed;

    const cbio = ossl.BIO_new_file(cert_path.ptr, "wb") orelse return error.IoFailed;
    defer _ = ossl.BIO_free(cbio);
    if (ossl.PEM_write_bio_X509(cbio, cert) != 1) return error.IoFailed;

    const kbio = ossl.BIO_new_file(key_path.ptr, "wb") orelse return error.IoFailed;
    defer _ = ossl.BIO_free(kbio);
    if (ossl.PEM_write_bio_PrivateKey(kbio, pkey, null, null, 0, null, null) != 1) {
        return error.IoFailed;
    }

    return .{ .cert = cert, .key = pkey };
}

test "mldsa87 signs verifies with context and verifies signed offline bundles" {
    var signer = try MlDsa87Signer.generate();
    defer signer.deinit();

    const vk_hex = signer.verifyingKeyHex();
    const sig = try signer.signWithContext(std.testing.allocator, "ref|sha384", OFFLINE_BUNDLE_CONTEXT);
    defer std.testing.allocator.free(sig);

    try verifyMlDsa87(&signer.pk_bytes, "ref|sha384", OFFLINE_BUNDLE_CONTEXT, sig);
    try std.testing.expectError(
        CryptoError.SlsaUnverified,
        verifyMlDsa87(&signer.pk_bytes, "ref|tampered", OFFLINE_BUNDLE_CONTEXT, sig),
    );
    try std.testing.expectError(
        CryptoError.SlsaUnverified,
        verifyMlDsa87(&signer.pk_bytes, "ref|sha384", "wrong.ctx", sig),
    );

    const digest_ref = "registry.internal.corp/app@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    const payload_sha = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
    const msg = try std.fmt.allocPrint(std.testing.allocator, "{s}|{s}", .{ digest_ref, payload_sha });
    defer std.testing.allocator.free(msg);
    const b_sig = try signer.signWithContext(std.testing.allocator, msg, OFFLINE_BUNDLE_CONTEXT);
    defer std.testing.allocator.free(b_sig);
    try std.testing.expectEqual(@as(usize, 4627), b_sig.len);
    const b_sig_hex = std.fmt.bytesToHex(b_sig[0..4627], .lower);

    var oversized_ctx: [256]u8 = undefined;
    @memset(&oversized_ctx, 'x');
    try std.testing.expectError(
        CryptoError.CryptoPolicyViolation,
        signer.signWithContext(std.testing.allocator, msg, &oversized_ctx),
    );
    try std.testing.expectError(
        CryptoError.CryptoPolicyViolation,
        verifyMlDsa87(&signer.pk_bytes, msg, &oversized_ctx, b_sig),
    );

    const bundle_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"artifact_digest_ref\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"payload_sha384\":\"{s}\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ digest_ref, payload_sha, vk_hex, b_sig_hex },
    );
    defer std.testing.allocator.free(bundle_json);
    var pk_dig: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(&signer.pk_bytes, &pk_dig, .{});
    const vk_sha384 = std.fmt.bytesToHex(pk_dig, .lower);
    const root_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"offlineOnly\":true,\"tufRequired\":false,\"tlogs\":[{{\"hashAlgorithm\":\"SHA2_384\"}}],\"trustedSigners\":[{{\"algorithm\":\"ML-DSA-87\",\"verifyingKeySha384\":\"{s}\"}}]}}",
        .{vk_sha384},
    );
    defer std.testing.allocator.free(root_json);
    try verifySignedOfflineBundle(std.testing.allocator, digest_ref, bundle_json, root_json);

    const bad_alg_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"artifact_digest_ref\":\"{s}\",\"algorithm\":\"Ed25519\",\"payload_sha384\":\"{s}\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ digest_ref, payload_sha, vk_hex, b_sig_hex },
    );
    defer std.testing.allocator.free(bad_alg_json);
    try std.testing.expectError(
        CryptoError.CryptoPolicyViolation,
        verifySignedOfflineBundle(std.testing.allocator, digest_ref, bad_alg_json, root_json),
    );

    const online_root_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"offlineOnly\":false,\"tufRequired\":false,\"tlogs\":[{{\"hashAlgorithm\":\"SHA2_384\"}}],\"trustedSigners\":[{{\"algorithm\":\"ML-DSA-87\",\"verifyingKeySha384\":\"{s}\"}}]}}",
        .{vk_sha384},
    );
    defer std.testing.allocator.free(online_root_json);
    try std.testing.expectError(
        CryptoError.CryptoPolicyViolation,
        verifySignedOfflineBundle(std.testing.allocator, digest_ref, bundle_json, online_root_json),
    );

    const weak_tlog_root = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"offlineOnly\":true,\"tufRequired\":false,\"tlogs\":[{{\"hashAlgorithm\":\"SHA2_256\"}}],\"trustedSigners\":[{{\"algorithm\":\"ML-DSA-87\",\"verifyingKeySha384\":\"{s}\"}}]}}",
        .{vk_sha384},
    );
    defer std.testing.allocator.free(weak_tlog_root);
    try std.testing.expectError(
        CryptoError.CryptoPolicyViolation,
        verifySignedOfflineBundle(std.testing.allocator, digest_ref, bundle_json, weak_tlog_root),
    );

    const dup_bundle_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"artifact_digest_ref\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"algorithm\":\"ML-DSA-87\",\"payload_sha384\":\"{s}\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ digest_ref, payload_sha, vk_hex, b_sig_hex },
    );
    defer std.testing.allocator.free(dup_bundle_json);
    try std.testing.expectError(
        CryptoError.SlsaUnverified,
        verifySignedOfflineBundle(std.testing.allocator, digest_ref, dup_bundle_json, root_json),
    );

    const bad_sha_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"artifact_digest_ref\":\"{s}\",\"algorithm\":\"ML-DSA-87\",\"payload_sha384\":\"not-a-sha384\",\"verifying_key_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{ digest_ref, vk_hex, b_sig_hex },
    );
    defer std.testing.allocator.free(bad_sha_json);
    try std.testing.expectError(
        CryptoError.SlsaUnverified,
        verifySignedOfflineBundle(std.testing.allocator, digest_ref, bad_sha_json, root_json),
    );

    const dup_root_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"offlineOnly\":true,\"offlineOnly\":true,\"tufRequired\":false,\"tlogs\":[{{\"hashAlgorithm\":\"SHA2_384\"}}],\"trustedSigners\":[{{\"algorithm\":\"ML-DSA-87\",\"verifyingKeySha384\":\"{s}\"}}]}}",
        .{vk_sha384},
    );
    defer std.testing.allocator.free(dup_root_json);
    try std.testing.expectError(
        CryptoError.SlsaUnverified,
        verifySignedOfflineBundle(std.testing.allocator, digest_ref, bundle_json, dup_root_json),
    );
}

fn testTmpPathZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]const u8 {
    const s = try std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

test "strict cnsa2 mldsa87 mlkem1024 mtls succeeds and rejects tls12 x25519 and p256" {
    const pid = c.getpid();
    var p_bufs: [6][96]u8 = undefined;
    const ca_cert_p = try testTmpPathZ(&p_bufs[0], "/tmp/ckx-zig-{d}-ca.pem", .{pid});
    const ca_key_p = try testTmpPathZ(&p_bufs[1], "/tmp/ckx-zig-{d}-ca.key", .{pid});
    const srv_cert_p = try testTmpPathZ(&p_bufs[2], "/tmp/ckx-zig-{d}-srv.pem", .{pid});
    const srv_key_p = try testTmpPathZ(&p_bufs[3], "/tmp/ckx-zig-{d}-srv.key", .{pid});
    const cli_cert_p = try testTmpPathZ(&p_bufs[4], "/tmp/ckx-zig-{d}-cli.pem", .{pid});
    const cli_key_p = try testTmpPathZ(&p_bufs[5], "/tmp/ckx-zig-{d}-cli.key", .{pid});
    defer {
        for ([_][:0]const u8{ ca_cert_p, ca_key_p, srv_cert_p, srv_key_p, cli_cert_p, cli_key_p }) |p| {
            _ = c.unlink(p.ptr);
        }
    }

    const ca = try writeMlDsa87CertPemForTest(ca_cert_p, ca_key_p, "CKODEX ML-DSA-87 CA", null, true, null, null, 1);
    defer {
        ossl.X509_free(ca.cert);
        ossl.EVP_PKEY_free(ca.key);
    }
    const srv_m = try writeMlDsa87CertPemForTest(
        srv_cert_p,
        srv_key_p,
        "localhost",
        "spiffe://ckodex.internal/service/zig-test",
        false,
        ca.cert,
        ca.key,
        2,
    );
    defer {
        ossl.X509_free(srv_m.cert);
        ossl.EVP_PKEY_free(srv_m.key);
    }
    const cli_m = try writeMlDsa87CertPemForTest(
        cli_cert_p,
        cli_key_p,
        "zig-client",
        "spiffe://ckodex.internal/ci/protected/main",
        false,
        ca.cert,
        ca.key,
        3,
    );
    defer {
        ossl.X509_free(cli_m.cert);
        ossl.EVP_PKEY_free(cli_m.key);
    }

    var srv_ctx = try Cnsa2TlsServerCtx.initFromFiles(
        std.testing.allocator,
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
    try std.testing.expectEqual(@as(c_int, 0), c.listen(listen_fd, 16));
    var bound: c.sockaddr.in = undefined;
    var blen: c.socklen_t = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(@as(c_int, 0), c.getsockname(listen_fd, @ptrCast(&bound), &blen));
    const port = std.mem.bigToNative(u16, bound.port);

    const SrvRunner = struct {
        ctx: *Cnsa2TlsServerCtx,
        fd: c.fd_t,
        stop: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            while (!self.stop.load(.seq_cst)) {
                const conn = c.accept(self.fd, null, null);
                if (conn < 0) continue;
                if (self.stop.load(.seq_cst)) {
                    _ = c.close(conn);
                    break;
                }
                if (self.ctx.acceptFd(conn)) |s_val| {
                    var s = s_val;
                    var buf: [256]u8 = undefined;
                    const n = s.read(&buf) catch 0;
                    _ = s.writeAll(buf[0..n]) catch {};
                    s.deinit();
                } else |_| {
                    _ = c.close(conn);
                }
            }
        }
    };
    var runner = SrvRunner{ .ctx = &srv_ctx, .fd = listen_fd };
    const thr = try std.Thread.spawn(.{}, SrvRunner.run, .{&runner});
    defer {
        runner.stop.store(true, .seq_cst);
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

    // 1. Valid Strict CNSA 2.0 (MLKEM1024 + ML-DSA-87 mTLS) succeeds
    var cli_ctx = try Cnsa2TlsClientCtx.initFromFiles(
        std.testing.allocator,
        ca_cert_p,
        cli_cert_p,
        cli_key_p,
        .strict,
    );
    defer cli_ctx.deinit();
    const fd1 = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    const dst: c.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    try std.testing.expectEqual(@as(c_int, 0), c.connect(fd1, @ptrCast(&dst), @sizeOf(c.sockaddr.in)));
    var tls1 = try cli_ctx.connectFd(fd1, "localhost");
    try tls1.writeAll("cnsa2-zig-ok");
    var rbuf: [64]u8 = undefined;
    const rn = try tls1.read(&rbuf);
    try std.testing.expectEqualStrings("cnsa2-zig-ok", rbuf[0..rn]);
    tls1.deinit();

    // 2. Negative: TLS 1.2 client fails closed
    const bad_tls12_meth = ossl.TLS_client_method() orelse return error.OpenSslFailed;
    const bad_tls12_ctx = ossl.SSL_CTX_new(bad_tls12_meth) orelse return error.OpenSslFailed;
    defer ossl.SSL_CTX_free(bad_tls12_ctx);
    const tls_v1_2: c_long = 0x0303;
    _ = ossl.SSL_CTX_ctrl(bad_tls12_ctx, ossl.SSL_CTRL_SET_MAX_PROTO_VERSION, tls_v1_2, null);
    const fd2 = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    _ = c.connect(fd2, @ptrCast(&dst), @sizeOf(c.sockaddr.in));
    const ssl2 = ossl.SSL_new(bad_tls12_ctx) orelse return error.OpenSslFailed;
    defer {
        ossl.SSL_free(ssl2);
        _ = c.close(fd2);
    }
    _ = ossl.SSL_set_fd(ssl2, fd2);
    try std.testing.expect(ossl.SSL_connect(ssl2) != 1);

    // 3. Negative: X25519 / P-256 only client fails closed against MLKEM1024 server
    const bad_ecc_meth = ossl.TLS_client_method() orelse return error.OpenSslFailed;
    const bad_ecc_ctx = ossl.SSL_CTX_new(bad_ecc_meth) orelse return error.OpenSslFailed;
    defer ossl.SSL_CTX_free(bad_ecc_ctx);
    _ = ossl.SSL_CTX_ctrl(bad_ecc_ctx, ossl.SSL_CTRL_SET_MIN_PROTO_VERSION, ossl.TLS1_3_VERSION, null);
    _ = ossl.SSL_CTX_ctrl(bad_ecc_ctx, ossl.SSL_CTRL_SET_GROUPS_LIST, 0, @ptrCast(@constCast("X25519:P-256")));
    _ = ossl.SSL_CTX_use_certificate_chain_file(bad_ecc_ctx, cli_cert_p.ptr);
    _ = ossl.SSL_CTX_use_PrivateKey_file(bad_ecc_ctx, cli_key_p.ptr, ossl.SSL_FILETYPE_PEM);
    const fd3 = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    _ = c.connect(fd3, @ptrCast(&dst), @sizeOf(c.sockaddr.in));
    const ssl3 = ossl.SSL_new(bad_ecc_ctx) orelse return error.OpenSslFailed;
    defer {
        ossl.SSL_free(ssl3);
        _ = c.close(fd3);
    }
    _ = ossl.SSL_set_fd(ssl3, fd3);
    try std.testing.expect(ossl.SSL_connect(ssl3) != 1);
}
