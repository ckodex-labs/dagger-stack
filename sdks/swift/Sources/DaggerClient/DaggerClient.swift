import CDaggerABI
import Dispatch
import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public let daggerSecretMaxBytes: Int = Int(DAGGER_SECRET_MAX_BYTES)
public let daggerExpectedABIVersion: UInt32 = (DAGGER_ABI_MAJOR << 16) | (DAGGER_ABI_MINOR << 8) | DAGGER_ABI_PATCH

public enum DaggerStatusCode: Int32, Sendable, Equatable {
    case ok = 0
    case invalidArg = 1
    case structSize = 2
    case unknownFlags = 3
    case fipsPostFailed = 4
    case cryptoPolicyViolation = 5
    case secretTooLarge = 6
    case secretUriInvalid = 7
    case spiffeUnavailable = 8
    case oidcForbidden = 9
    case slsaUnverified = 10
    case cancelled = 11
    case io = 12
    case `internal` = 13
    case scopeDraining = 14
    case scopeBudgetExhausted = 15
    case scopeQuarantined = 16
    case scopeAuthorityViolation = 17
}

public enum ScopePhase: Int32, Sendable, Equatable {
    case declared = 0
    case resolving = 1
    case verified = 2
    case ready = 3
    case serving = 4
    case draining = 5
    case closed = 6
}

public enum ScopeCancelCause: Int32, Sendable, Equatable {
    case none = 0
    case deadline = 1
    case parentCancelled = 2
    case shutdown = 3
    case budgetExhausted = 4
    case drift = 5
    case revoked = 6
    case quarantine = 7
}

public enum ScopeCancelLevel: Int32, Sendable, Equatable {
    case soft = 1
    case hard = 2
}

public enum ScopePoolTier: Int32, Sendable, Equatable {
    case isolatedPrRo = 0
    case protectedRw = 1
}

public struct ScopeStatus: Sendable, Equatable {
    public let phase: ScopePhase
    public let firstCause: ScopeCancelCause
    public let effectiveCause: ScopeCancelCause
    public let cancelLevel: ScopeCancelLevel
    public let deadlineRemainingMs: UInt64
    public let budgetWallMsRemaining: UInt64
    public let budgetOutputBytesRemaining: UInt64
    public let budgetStepsRemaining: UInt32
    public let heartbeatMissed: UInt32
    public let openChildren: UInt32
    public let cancelled: Bool
}

public enum DaggerError: Swift.Error, Sendable, Equatable, CustomStringConvertible {
    case libraryLoadFailed(String)
    case symbolNotFound(String)
    case abiError(code: Int32, message: String)
    case abiErrorWithReceipt(code: Int32, message: String, receiptJSON: String)
    case ioError(String)
    case circuitOpen

    public var statusCode: Int32? {
        switch self {
        case let .abiError(code, _):
            return code
        case let .abiErrorWithReceipt(code, _, _):
            return code
        default:
            return nil
        }
    }

    public var receiptJSON: String? {
        if case let .abiErrorWithReceipt(_, _, receipt) = self {
            return receipt
        }
        return nil
    }

    public var description: String {
        switch self {
        case .libraryLoadFailed(let m): return "libraryLoadFailed(\(m))"
        case .symbolNotFound(let s): return "symbolNotFound(\(s))"
        case .abiError(let c, let m): return "abiError(\(c): \(m))"
        case .abiErrorWithReceipt(let c, let m, let r): return "abiErrorWithReceipt(\(c): \(m), receiptBytes=\(r.utf8.count))"
        case .ioError(let m): return "ioError(\(m))"
        case .circuitOpen: return "circuitOpen"
        }
    }
}

public enum CryptoProfile: Int32, Sendable, Equatable {
    case cnsa2Strict = 1
    case cnsa2TransitionalX509 = 2
}

public enum BackendKind: String, Sendable, CaseIterable {
    case rustFFI = "rust-ffi"
    case zigCABI = "zig-cabi"
}

public struct FipsInfo: Sendable, Equatable {
    public let fipsVersion: UInt32
    public let postVerified: Bool
    public let activeProfile: CryptoProfile
    public let moduleName: String
}

public struct DaggerEvent: Sendable, Equatable {
    public let requestId: UInt64
    public let status: Int32
    public let payload: String
}

private typealias FnABIVersion = @convention(c) () -> UInt32
private typealias FnInit = @convention(c) (UnsafePointer<dagger_init_options_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnFipsStatus = @convention(c) (UnsafeMutablePointer<dagger_fips_info_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnClientOpen = @convention(c) (UnsafePointer<dagger_client_options_t>?, UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnClientClose = @convention(c) (OpaquePointer?) -> Void
private typealias FnClientPollFD = @convention(c) (OpaquePointer?) -> Int32
private typealias FnClientWaitHandle = @convention(c) (OpaquePointer?) -> UnsafeMutableRawPointer?
private typealias FnClientDrainEvents = @convention(c) (OpaquePointer?, UnsafeMutablePointer<dagger_event_t>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnClientSetSecret = @convention(c) (OpaquePointer?, UnsafePointer<dagger_secret_options_t>?, UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnQueryBuilderNew = @convention(c) (UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnQueryBuilderSelect = @convention(c) (OpaquePointer?, UnsafePointer<CChar>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnQueryBuilderArgStr = @convention(c) (OpaquePointer?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnQueryBuilderBuild = @convention(c) (OpaquePointer?, UnsafeMutablePointer<dagger_bytes_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnQueryBuilderFree = @convention(c) (OpaquePointer?) -> Void
private typealias FnExecuteGraphQL = @convention(c) (OpaquePointer?, UnsafePointer<CChar>?, Int, OpaquePointer?, UnsafeMutablePointer<dagger_bytes_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnEvalAsync = @convention(c) (OpaquePointer?, UnsafePointer<CChar>?, Int, OpaquePointer?, dagger_eval_complete_cb?, dagger_log_cb?, UnsafeMutableRawPointer?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnEvalSubmit = @convention(c) (OpaquePointer?, UnsafePointer<CChar>?, Int, OpaquePointer?, UnsafeMutablePointer<UInt64>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnCancelTokenNew = @convention(c) (UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnCancelTokenCancel = @convention(c) (OpaquePointer?) -> Void
private typealias FnCancelTokenFree = @convention(c) (OpaquePointer?) -> Void
private typealias FnVerifyArtifact = @convention(c) (OpaquePointer?, UnsafePointer<dagger_verify_options_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeBoot = @convention(c) (UnsafePointer<dagger_scope_options_t>?, UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<dagger_bytes_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeDerive = @convention(c) (OpaquePointer?, UnsafePointer<dagger_scope_derive_options_t>?, UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeCancel = @convention(c) (OpaquePointer?, dagger_cancel_cause_t, dagger_cancel_level_t, UnsafePointer<CChar>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeHeartbeat = @convention(c) (OpaquePointer?, Bool, Bool, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeStatus = @convention(c) (OpaquePointer?, UnsafeMutablePointer<dagger_scope_status_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeExportObs = @convention(c) (OpaquePointer?, UnsafeMutablePointer<dagger_bytes_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnExecuteGraphQLScoped = @convention(c) (OpaquePointer?, OpaquePointer?, UnsafePointer<CChar>?, Int, UnsafeMutablePointer<dagger_bytes_t>?, UnsafeMutablePointer<dagger_bytes_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeShutdown = @convention(c) (OpaquePointer?, UnsafePointer<dagger_scope_shutdown_options_t>?, UnsafeMutablePointer<dagger_bytes_t>?, UnsafeMutablePointer<OpaquePointer?>?) -> dagger_status_t
private typealias FnScopeFree = @convention(c) (OpaquePointer?) -> Void
private typealias FnHandleRelease = @convention(c) (OpaquePointer?) -> Void
private typealias FnBytesFree = @convention(c) (UnsafeMutablePointer<dagger_bytes_t>?) -> Void
private typealias FnErrorMessage = @convention(c) (OpaquePointer?) -> UnsafePointer<CChar>?
private typealias FnErrorFree = @convention(c) (OpaquePointer?) -> Void

private func loadVTable(_ dl: UnsafeMutableRawPointer) throws -> dagger_vtable_t {
    var vt = dagger_vtable_t()
    var missing = [CChar](repeating: 0, count: 128)
    let rc = missing.withUnsafeMutableBufferPointer { buf in
        dagger_load_vtable(dl, &vt, buf.baseAddress, buf.count)
    }
    guard rc == 0 else {
        let len = missing.firstIndex(of: 0) ?? missing.count
        let bytes = missing[..<len].map { UInt8(bitPattern: $0) }
        let name = String(decoding: bytes, as: UTF8.self)
        throw DaggerError.symbolNotFound(name.isEmpty ? "unknown" : name)
    }
    return vt
}

private func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) throws -> R) rethrows -> R {
    guard let value else {
        return try body(nil)
    }
    return try value.withCString { ptr in
        try body(ptr)
    }
}

private func withValidatedCString<R>(_ value: String, field: String, _ body: (UnsafePointer<CChar>) throws -> R) throws -> R {
    if value.utf8.contains(0) {
        throw DaggerError.abiError(
            code: DaggerStatusCode.invalidArg.rawValue,
            message: "embedded NUL byte rejected before FFI in '\(field)'"
        )
    }
    return try value.withCString { ptr in
        try body(ptr)
    }
}

private func withOptionalValidatedCString<R>(_ value: String?, field: String, _ body: (UnsafePointer<CChar>?) throws -> R) throws -> R {
    guard let value else {
        return try body(nil)
    }
    return try withValidatedCString(value, field: field) { ptr in
        try body(ptr)
    }
}

private final class HandleBorrowBox: @unchecked Sendable {
    private let cond = NSCondition()
    private var handle: OpaquePointer?
    private var closing = false
    private var activeBorrows = 0

    init(handle: OpaquePointer) {
        self.handle = handle
    }

    func borrow<R>(_ body: (OpaquePointer) throws -> R) throws -> R {
        cond.lock()
        guard !closing, let h = handle else {
            cond.unlock()
            throw handleClosedError()
        }
        activeBorrows += 1
        cond.unlock()
        defer {
            cond.lock()
            activeBorrows -= 1
            if activeBorrows == 0 {
                cond.broadcast()
            }
            cond.unlock()
        }
        return try body(h)
    }

    func takeForClose() -> OpaquePointer? {
        cond.lock()
        closing = true
        while activeBorrows > 0 {
            cond.wait()
        }
        let h = handle
        handle = nil
        cond.unlock()
        return h
    }
}

/// Dynamic loader and binding table for Zone Z2 C11 `libdagger` shared libraries
/// (`liblibdagger_ffi` in Rust or `libdagger_zig` in Zig).
public final class LibDagger: @unchecked Sendable {
    private let dlHandle: UnsafeMutableRawPointer

    fileprivate let fnABIVersion: FnABIVersion
    fileprivate let fnInit: FnInit
    fileprivate let fnFipsStatus: FnFipsStatus
    fileprivate let fnClientOpen: FnClientOpen
    fileprivate let fnClientClose: FnClientClose
    fileprivate let fnClientPollFD: FnClientPollFD
    fileprivate let fnClientWaitHandle: FnClientWaitHandle
    fileprivate let fnClientDrainEvents: FnClientDrainEvents
    fileprivate let fnClientSetSecret: FnClientSetSecret
    fileprivate let fnQueryBuilderNew: FnQueryBuilderNew
    fileprivate let fnQueryBuilderSelect: FnQueryBuilderSelect
    fileprivate let fnQueryBuilderArgStr: FnQueryBuilderArgStr
    fileprivate let fnQueryBuilderBuild: FnQueryBuilderBuild
    fileprivate let fnQueryBuilderFree: FnQueryBuilderFree
    fileprivate let fnExecuteGraphQL: FnExecuteGraphQL
    fileprivate let fnEvalAsync: FnEvalAsync
    fileprivate let fnEvalSubmit: FnEvalSubmit
    fileprivate let fnCancelTokenNew: FnCancelTokenNew
    fileprivate let fnCancelTokenCancel: FnCancelTokenCancel
    fileprivate let fnCancelTokenFree: FnCancelTokenFree
    fileprivate let fnVerifyArtifact: FnVerifyArtifact
    fileprivate let fnScopeBoot: FnScopeBoot
    fileprivate let fnScopeDerive: FnScopeDerive
    fileprivate let fnScopeCancel: FnScopeCancel
    fileprivate let fnScopeHeartbeat: FnScopeHeartbeat
    fileprivate let fnScopeStatus: FnScopeStatus
    fileprivate let fnScopeExportObs: FnScopeExportObs
    fileprivate let fnExecuteGraphQLScoped: FnExecuteGraphQLScoped
    fileprivate let fnScopeShutdown: FnScopeShutdown
    fileprivate let fnScopeFree: FnScopeFree
    fileprivate let fnHandleRelease: FnHandleRelease
    fileprivate let fnBytesFree: FnBytesFree
    fileprivate let fnErrorMessage: FnErrorMessage
    fileprivate let fnErrorFree: FnErrorFree

    public static var sharedExtension: String {
        #if os(macOS)
        return "dylib"
        #else
        return "so"
        #endif
    }

    public static func defaultLibraryPath(backend: BackendKind, repoRoot: URL? = nil) -> String {
        let root: URL
        if let repoRoot {
            root = repoRoot
        } else {
            // sdks/swift/Sources/DaggerClient/DaggerClient.swift -> repo root
            root = URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
        }
        let ext = sharedExtension
        switch backend {
        case .rustFFI:
            return root.appendingPathComponent("client-core/rust/target-cabi/debug/liblibdagger_ffi.\(ext)").path
        case .zigCABI:
            return root.appendingPathComponent("client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.\(ext)").path
        }
    }

    private static let defaultFeedURL = "https://ckodex-labs.github.io/dagger-stack/"

    public static func resolveDefaultLibraryPath() throws -> String {
        let env = ProcessInfo.processInfo.environment
        var candidates: [String] = []
        if let override = env["DAGGER_LIB_PATH"]?.trimmingCharacters(in: .whitespacesAndNewlines), !override.isEmpty {
            candidates.append(override)
        }
        let home = env["HOME"] ?? FileManager.default.homeDirectoryForCurrentUser.path
        #if os(macOS)
        #if arch(arm64)
        let platformDir = "darwin-arm64"
        #else
        let platformDir = "darwin-x64"
        #endif
        let libNames = ["liblibdagger_ffi.dylib"]
        #else
        #if arch(arm64)
        let platformDir = "linux-arm64"
        #else
        let platformDir = "linux-x64"
        #endif
        let libNames = ["libdagger.so.1", "liblibdagger_ffi.so"]
        #endif
        if !home.isEmpty {
            for libName in libNames {
                candidates.append("\(home)/.local/lib/ckodex-dagger/\(platformDir)/\(libName)")
            }
        }
        let fm = FileManager.default
        for candidate in candidates {
            var isDir: ObjCBool = false
            if fm.fileExists(atPath: candidate, isDirectory: &isDir), !isDir.boolValue {
                return candidate
            }
        }
        let searched = candidates.joined(separator: ", ")
        throw DaggerError.libraryLoadFailed(
            "native libdagger library (\(libNames.joined(separator: ", "))) not found; searched: \(searched). Install a signed native bundle from \(defaultFeedURL) or set DAGGER_LIB_PATH."
        )
    }

    public static func openDefault() throws -> LibDagger {
        try LibDagger(libraryPath: resolveDefaultLibraryPath())
    }

    public init(libraryPath: String) throws {
        guard let h = dlopen(libraryPath, RTLD_NOW | RTLD_LOCAL) else {
            let reason = dlerror().map { String(cString: $0) } ?? "unknown dlopen error"
            throw DaggerError.libraryLoadFailed("\(libraryPath): \(reason)")
        }
        var initialized = false
        defer {
            if !initialized {
                dlclose(h)
            }
        }
        self.dlHandle = h
        let vt = try loadVTable(h)
        guard
            let fnABIVersion = vt.abi_version,
            let fnInit = vt.init_fn,
            let fnFipsStatus = vt.fips_status,
            let fnClientOpen = vt.client_open,
            let fnClientClose = vt.client_close,
            let fnClientPollFD = vt.client_poll_fd,
            let fnClientWaitHandle = vt.client_wait_handle,
            let fnClientDrainEvents = vt.client_drain_events,
            let fnClientSetSecret = vt.client_set_secret,
            let fnQueryBuilderNew = vt.query_builder_new,
            let fnQueryBuilderSelect = vt.query_builder_select,
            let fnQueryBuilderArgStr = vt.query_builder_arg_str,
            let fnQueryBuilderBuild = vt.query_builder_build,
            let fnQueryBuilderFree = vt.query_builder_free,
            let fnExecuteGraphQL = vt.execute_graphql,
            let fnEvalAsync = vt.eval_async,
            let fnEvalSubmit = vt.eval_submit,
            let fnCancelTokenNew = vt.cancel_token_new,
            let fnCancelTokenCancel = vt.cancel_token_cancel,
            let fnCancelTokenFree = vt.cancel_token_free,
            let fnVerifyArtifact = vt.verify_artifact,
            let fnScopeBoot = vt.scope_boot,
            let fnScopeDerive = vt.scope_derive,
            let fnScopeCancel = vt.scope_cancel,
            let fnScopeHeartbeat = vt.scope_heartbeat,
            let fnScopeStatus = vt.scope_status,
            let fnScopeExportObs = vt.scope_export_observability,
            let fnExecuteGraphQLScoped = vt.execute_graphql_scoped,
            let fnScopeShutdown = vt.scope_shutdown,
            let fnScopeFree = vt.scope_free,
            let fnHandleRelease = vt.handle_release,
            let fnBytesFree = vt.bytes_free,
            let fnErrorMessage = vt.error_message,
            let fnErrorFree = vt.error_free
        else {
            throw DaggerError.symbolNotFound("dagger_vtable_incomplete")
        }
        self.fnABIVersion = fnABIVersion
        self.fnInit = fnInit
        self.fnFipsStatus = fnFipsStatus
        self.fnClientOpen = fnClientOpen
        self.fnClientClose = fnClientClose
        self.fnClientPollFD = fnClientPollFD
        self.fnClientWaitHandle = fnClientWaitHandle
        self.fnClientDrainEvents = fnClientDrainEvents
        self.fnClientSetSecret = fnClientSetSecret
        self.fnQueryBuilderNew = fnQueryBuilderNew
        self.fnQueryBuilderSelect = fnQueryBuilderSelect
        self.fnQueryBuilderArgStr = fnQueryBuilderArgStr
        self.fnQueryBuilderBuild = fnQueryBuilderBuild
        self.fnQueryBuilderFree = fnQueryBuilderFree
        self.fnExecuteGraphQL = fnExecuteGraphQL
        self.fnEvalAsync = fnEvalAsync
        self.fnEvalSubmit = fnEvalSubmit
        self.fnCancelTokenNew = fnCancelTokenNew
        self.fnCancelTokenCancel = fnCancelTokenCancel
        self.fnCancelTokenFree = fnCancelTokenFree
        self.fnVerifyArtifact = fnVerifyArtifact
        self.fnScopeBoot = fnScopeBoot
        self.fnScopeDerive = fnScopeDerive
        self.fnScopeCancel = fnScopeCancel
        self.fnScopeHeartbeat = fnScopeHeartbeat
        self.fnScopeStatus = fnScopeStatus
        self.fnScopeExportObs = fnScopeExportObs
        self.fnExecuteGraphQLScoped = fnExecuteGraphQLScoped
        self.fnScopeShutdown = fnScopeShutdown
        self.fnScopeFree = fnScopeFree
        self.fnHandleRelease = fnHandleRelease
        self.fnBytesFree = fnBytesFree
        self.fnErrorMessage = fnErrorMessage
        self.fnErrorFree = fnErrorFree
        initialized = true
    }

    deinit {
        dlclose(dlHandle)
    }

    fileprivate func extractError(_ status: dagger_status_t, _ errPtr: OpaquePointer?, receiptJSON: String? = nil) -> DaggerError? {
        let code = Int32(status.rawValue)
        guard code == DaggerStatusCode.ok.rawValue else {
            defer {
                if let e = errPtr { fnErrorFree(e) }
            }
            let msg: String
            if let e = errPtr, let cstr = fnErrorMessage(e) {
                msg = String(cString: cstr)
            } else {
                msg = "dagger C ABI error code \(code)"
            }
            if let receiptJSON, !receiptJSON.isEmpty {
                return .abiErrorWithReceipt(code: code, message: msg, receiptJSON: receiptJSON)
            }
            return .abiError(code: code, message: msg)
        }
        if let e = errPtr {
            fnErrorFree(e)
        }
        return nil
    }

    fileprivate func checkStatus(_ status: dagger_status_t, _ errPtr: OpaquePointer?, receiptJSON: String? = nil) throws {
        if let err = extractError(status, errPtr, receiptJSON: receiptJSON) {
            throw err
        }
    }

    public func abiVersion() -> UInt32 {
        fnABIVersion()
    }

    public func initialize(
        profile: CryptoProfile = .cnsa2Strict,
        requireFipsPost: Bool = true,
        simulatePostFailure: Bool = false,
        trustedRootPath: String? = nil
    ) throws {
        var errPtr: OpaquePointer? = nil
        let status = try withOptionalValidatedCString(trustedRootPath, field: "trustedRootPath") { rootC in
            var opts = dagger_init_options_t(
                struct_size: MemoryLayout<dagger_init_options_t>.size,
                flags: 0,
                crypto_profile: dagger_crypto_profile_t(rawValue: UInt32(profile.rawValue)),
                require_fips_post: requireFipsPost,
                simulate_post_failure: simulatePostFailure,
                trusted_root_path: rootC
            )
            return fnInit(&opts, &errPtr)
        }
        try checkStatus(status, errPtr)
    }

    public func fipsStatus() throws -> FipsInfo {
        var info = dagger_fips_info_t()
        var errPtr: OpaquePointer? = nil
        let status = fnFipsStatus(&info, &errPtr)
        try checkStatus(status, errPtr)
        guard let profile = CryptoProfile(rawValue: Int32(info.active_profile.rawValue)) else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.internal.rawValue,
                message: "unknown dagger_crypto_profile_t raw value: \(info.active_profile.rawValue)"
            )
        }
        let modName = info.module_name.map { String(cString: $0) } ?? ""
        return FipsInfo(
            fipsVersion: info.fips_version,
            postVerified: info.post_verified,
            activeProfile: profile,
            moduleName: modName
        )
    }

    public func openClient(
        engineURI: String,
        spiffeSocketPath: String? = nil,
        caPemPath: String? = nil,
        oidcJwksPath: String? = nil,
        allowPrivateNetworkIssuer: Bool = false
    ) throws -> DaggerClient {
        var cliPtr: OpaquePointer? = nil
        var errPtr: OpaquePointer? = nil
        let status: dagger_status_t = try withValidatedCString(engineURI, field: "engineURI") { uriC in
            try withOptionalValidatedCString(spiffeSocketPath, field: "spiffeSocketPath") { spiffeC in
                try withOptionalValidatedCString(caPemPath, field: "caPemPath") { caC in
                    try withOptionalValidatedCString(oidcJwksPath, field: "oidcJwksPath") { jwksC in
                        var opts = dagger_client_options_t(
                            struct_size: MemoryLayout<dagger_client_options_t>.size,
                            flags: 0,
                            engine_uri: uriC,
                            spiffe_socket_path: spiffeC,
                            ca_pem_path: caC,
                            oidc_jwks_path: jwksC,
                            allow_private_network_issuer: allowPrivateNetworkIssuer
                        )
                        return fnClientOpen(&opts, &cliPtr, &errPtr)
                    }
                }
            }
        }
        try checkStatus(status, errPtr)
        guard let handle = cliPtr else {
            throw DaggerError.ioError("dagger_client_open returned null handle")
        }
        return DaggerClient(lib: self, handle: handle)
    }

    public func newCancelToken() throws -> CancelToken {
        var tokPtr: OpaquePointer? = nil
        var errPtr: OpaquePointer? = nil
        let status = fnCancelTokenNew(&tokPtr, &errPtr)
        try checkStatus(status, errPtr)
        guard let handle = tokPtr else {
            throw DaggerError.ioError("dagger_cancel_token_new returned null handle")
        }
        return CancelToken(lib: self, handle: handle)
    }

    public func newQueryBuilder() throws -> QueryBuilder {
        var qbPtr: OpaquePointer? = nil
        var errPtr: OpaquePointer? = nil
        let status = fnQueryBuilderNew(&qbPtr, &errPtr)
        try checkStatus(status, errPtr)
        guard let handle = qbPtr else {
            throw DaggerError.ioError("dagger_query_builder_new returned null handle")
        }
        return QueryBuilder(lib: self, handle: handle)
    }
}

private func handleClosedError() -> DaggerError {
    .abiError(code: DaggerStatusCode.invalidArg.rawValue, message: "handle closed")
}

public final class CancelToken: @unchecked Sendable {
    fileprivate let lib: LibDagger
    private let box: HandleBorrowBox

    fileprivate init(lib: LibDagger, handle: OpaquePointer) {
        self.lib = lib
        self.box = HandleBorrowBox(handle: handle)
    }

    deinit {
        close()
    }

    public func close() {
        if let h = box.takeForClose() {
            lib.fnCancelTokenFree(h)
        }
    }

    fileprivate func withHandle<R>(_ body: (OpaquePointer) throws -> R) throws -> R {
        try box.borrow(body)
    }

    public func cancel() {
        try? box.borrow { h in
            lib.fnCancelTokenCancel(h)
        }
    }
}

public final class QueryBuilder: @unchecked Sendable {
    private let lib: LibDagger
    private let lock = NSLock()
    private var handle: OpaquePointer?

    fileprivate init(lib: LibDagger, handle: OpaquePointer) {
        self.lib = lib
        self.handle = handle
    }

    deinit {
        close()
    }

    public func close() {
        lock.lock()
        let h = handle
        handle = nil
        lock.unlock()
        if let h {
            lib.fnQueryBuilderFree(h)
        }
    }

    @discardableResult
    public func select(_ fieldName: String) throws -> QueryBuilder {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { throw handleClosedError() }
        var errPtr: OpaquePointer? = nil
        let status = try withValidatedCString(fieldName, field: "fieldName") { fC in
            lib.fnQueryBuilderSelect(h, fC, &errPtr)
        }
        try lib.checkStatus(status, errPtr)
        return self
    }

    @discardableResult
    public func arg(_ name: String, _ value: String) throws -> QueryBuilder {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { throw handleClosedError() }
        var errPtr: OpaquePointer? = nil
        let status = try withValidatedCString(name, field: "name") { kC in
            try withValidatedCString(value, field: "value") { vC in
                lib.fnQueryBuilderArgStr(h, kC, vC, &errPtr)
            }
        }
        try lib.checkStatus(status, errPtr)
        return self
    }

    public func build() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { throw handleClosedError() }
        var bytes = dagger_bytes_t()
        var errPtr: OpaquePointer? = nil
        defer { lib.fnBytesFree(&bytes) }
        let status = lib.fnQueryBuilderBuild(h, &bytes, &errPtr)
        try lib.checkStatus(status, errPtr)
        guard let ptr = bytes.data, bytes.len > 0 else {
            return ""
        }
        let data = Data(bytes: ptr, count: bytes.len)
        return String(decoding: data, as: UTF8.self)
    }
}

private final class EvalAsyncState: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    private var didComplete = false
    private var callReturned = false
    private var released = false
    private var pendingCallbackError: DaggerError?
    let lib: LibDagger
    private let continuation: CheckedContinuation<String, Swift.Error>
    private let onLog: (@Sendable (String) -> Void)?

    init(
        lib: LibDagger,
        continuation: CheckedContinuation<String, Swift.Error>,
        onLog: (@Sendable (String) -> Void)?
    ) {
        self.lib = lib
        self.continuation = continuation
        self.onLog = onLog
    }

    func emitLog(_ line: String) {
        onLog?(line)
    }

    /// Returns true if the caller must release the retained `EvalAsyncState` reference.
    func finishFromCallback(result: Result<String, Swift.Error>) -> Bool {
        let shouldResume: Bool
        let releaseNow: Bool
        lock.lock()
        didComplete = true
        if !resumed {
            resumed = true
            shouldResume = true
        } else {
            shouldResume = false
        }
        releaseNow = callReturned && !released
        if releaseNow {
            released = true
        }
        lock.unlock()
        if shouldResume {
            continuation.resume(with: result)
        }
        return releaseNow
    }

    /// Handles a callback error with `err == NULL`: if `dagger_eval_async` is still
    /// on the stack, defer resuming so `err_out` can supply the exact error message.
    /// Returns true if the caller must release the retained `EvalAsyncState` reference.
    func finishFromCallbackWithoutErrorPtr(code: Int32) -> Bool {
        let fallback = DaggerError.abiError(code: code, message: "async eval failed (code=\(code))")
        var resumeError: DaggerError?
        let releaseNow: Bool
        lock.lock()
        didComplete = true
        if callReturned {
            if !resumed {
                resumed = true
                resumeError = fallback
            }
            releaseNow = !released
            if releaseNow {
                released = true
            }
        } else {
            pendingCallbackError = fallback
            releaseNow = false
        }
        lock.unlock()
        if let resumeError {
            continuation.resume(throwing: resumeError)
        }
        return releaseNow
    }

    /// Called after `dagger_eval_async` returns. Preserves `err_out` error details
    /// even when the synchronous callback passed `err == NULL`.
    /// Returns true if the caller must release the retained `EvalAsyncState` reference.
    func finishAfterCallReturned(statusCode: Int32, callError: DaggerError?) -> Bool {
        var resumeError: DaggerError?
        let releaseNow: Bool
        lock.lock()
        callReturned = true
        if let callError, !resumed {
            resumed = true
            resumeError = callError
        } else if statusCode != DaggerStatusCode.ok.rawValue, !resumed {
            resumed = true
            resumeError = pendingCallbackError ?? .abiError(code: statusCode, message: "async eval failed (code=\(statusCode))")
        } else if let pendingCallbackError, !resumed {
            resumed = true
            resumeError = pendingCallbackError
        }
        releaseNow = !released && (didComplete || statusCode != DaggerStatusCode.ok.rawValue)
        if releaseNow {
            released = true
        }
        lock.unlock()
        if let resumeError {
            continuation.resume(throwing: resumeError)
        }
        return releaseNow
    }

    /// Fails closed if the Swift wrapper aborts before invoking the C ABI function.
    /// Returns true if the caller must release the retained `EvalAsyncState` reference.
    func failBeforeCall(error: Swift.Error) -> Bool {
        let shouldResume: Bool
        let releaseNow: Bool
        lock.lock()
        callReturned = true
        if !resumed {
            resumed = true
            shouldResume = true
        } else {
            shouldResume = false
        }
        releaseNow = !released
        if releaseNow {
            released = true
        }
        lock.unlock()
        if shouldResume {
            continuation.resume(throwing: error)
        }
        return releaseNow
    }
}

private func evalCompleteTrampoline(
    _ userdata: UnsafeMutableRawPointer?,
    _ status: dagger_status_t,
    _ result: dagger_bytes_t,
    _ err: OpaquePointer?
) {
    guard let userdata else { return }
    let unmanaged = Unmanaged<EvalAsyncState>.fromOpaque(userdata)
    let state = unmanaged.takeUnretainedValue()
    let code = Int32(status.rawValue)
    let shouldRelease: Bool
    if code == DaggerStatusCode.ok.rawValue {
        let payload: String
        if let ptr = result.data, result.len > 0 {
            payload = String(decoding: Data(bytes: ptr, count: result.len), as: UTF8.self)
        } else {
            payload = ""
        }
        shouldRelease = state.finishFromCallback(result: .success(payload))
    } else if let err, let cstr = state.lib.fnErrorMessage(err) {
        let message = String(cString: cstr)
        shouldRelease = state.finishFromCallback(result: .failure(DaggerError.abiError(code: code, message: message)))
    } else {
        shouldRelease = state.finishFromCallbackWithoutErrorPtr(code: code)
    }
    if shouldRelease {
        unmanaged.release()
    }
}

private func evalLogTrampoline(
    _ userdata: UnsafeMutableRawPointer?,
    _ line: UnsafePointer<UInt8>?,
    _ lineLen: Int
) {
    guard let userdata, let line, lineLen > 0 else { return }
    let state = Unmanaged<EvalAsyncState>.fromOpaque(userdata).takeUnretainedValue()
    let text = String(decoding: Data(bytes: line, count: lineLen), as: UTF8.self)
    state.emitLog(text)
}

public final class DaggerClient: @unchecked Sendable {
    public let lib: LibDagger
    private let box: HandleBorrowBox

    fileprivate init(lib: LibDagger, handle: OpaquePointer) {
        self.lib = lib
        self.box = HandleBorrowBox(handle: handle)
    }

    deinit {
        close()
    }

    public func close() {
        if let h = box.takeForClose() {
            lib.fnClientClose(h)
        }
    }

    public var pollFD: Int32 {
        (try? box.borrow { h in lib.fnClientPollFD(h) }) ?? -1
    }

    public var waitHandle: UnsafeMutableRawPointer? {
        (try? box.borrow { h in lib.fnClientWaitHandle(h) }) ?? nil
    }

    private func ensureSameLibrary(_ cancelToken: CancelToken) throws {
        guard cancelToken.lib === self.lib else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "cancelToken belongs to a different LibDagger instance"
            )
        }
    }

    private func ensureSameLibrary(_ scope: DaggerScope) throws {
        guard scope.lib === self.lib else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "scope belongs to a different libdagger instance"
            )
        }
    }

    public func evalSubmit(_ query: String, cancelToken: CancelToken? = nil) throws -> UInt64 {
        if let cancelToken {
            try ensureSameLibrary(cancelToken)
        }
        return try box.borrow { h in
            var requestId: UInt64 = 0
            var errPtr: OpaquePointer? = nil
            let queryBytes = Array(query.utf8)
            let status: dagger_status_t
            if let cancelToken {
                status = try cancelToken.withHandle { tokH in
                    queryBytes.withUnsafeBytes { rawBuf in
                        let ptr = rawBuf.bindMemory(to: CChar.self).baseAddress
                        return lib.fnEvalSubmit(h, ptr, queryBytes.count, tokH, &requestId, &errPtr)
                    }
                }
            } else {
                status = queryBytes.withUnsafeBytes { rawBuf in
                    let ptr = rawBuf.bindMemory(to: CChar.self).baseAddress
                    return lib.fnEvalSubmit(h, ptr, queryBytes.count, nil, &requestId, &errPtr)
                }
            }
            try lib.checkStatus(status, errPtr)
            return requestId
        }
    }

    public func executeGraphQL(_ query: String, cancelToken: CancelToken? = nil) throws -> String {
        if let cancelToken {
            try ensureSameLibrary(cancelToken)
        }
        return try box.borrow { h in
            var resp = dagger_bytes_t()
            var errPtr: OpaquePointer? = nil
            defer { lib.fnBytesFree(&resp) }
            let queryBytes = Array(query.utf8)
            let status: dagger_status_t
            if let cancelToken {
                status = try cancelToken.withHandle { tokH in
                    queryBytes.withUnsafeBytes { rawBuf in
                        let ptr = rawBuf.bindMemory(to: CChar.self).baseAddress
                        return lib.fnExecuteGraphQL(h, ptr, queryBytes.count, tokH, &resp, &errPtr)
                    }
                }
            } else {
                status = queryBytes.withUnsafeBytes { rawBuf in
                    let ptr = rawBuf.bindMemory(to: CChar.self).baseAddress
                    return lib.fnExecuteGraphQL(h, ptr, queryBytes.count, nil, &resp, &errPtr)
                }
            }
            try lib.checkStatus(status, errPtr)
            guard let ptr = resp.data, resp.len > 0 else {
                return ""
            }
            return String(decoding: Data(bytes: ptr, count: resp.len), as: UTF8.self)
        }
    }

    public func evalAsync(
        _ query: String,
        cancelToken: CancelToken? = nil,
        onLog: (@Sendable (String) -> Void)? = nil
    ) async throws -> String {
        if let cancelToken {
            try ensureSameLibrary(cancelToken)
        }
        let token = try cancelToken ?? lib.newCancelToken()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let state = EvalAsyncState(lib: self.lib, continuation: continuation, onLog: onLog)
                let retained = Unmanaged.passRetained(state)
                DispatchQueue.global(qos: .userInitiated).async { [self, state, retained, query, token] in
                    let ud = retained.toOpaque()
                    var invokedFFI = false
                    var errPtr: OpaquePointer? = nil
                    let queryBytes = Array(query.utf8)
                    do {
                        let status: dagger_status_t = try self.box.borrow { h in
                            try token.withHandle { tokH in
                                queryBytes.withUnsafeBytes { rawBuf in
                                    let ptr = rawBuf.bindMemory(to: CChar.self).baseAddress
                                    invokedFFI = true
                                    return self.lib.fnEvalAsync(
                                        h,
                                        ptr,
                                        queryBytes.count,
                                        tokH,
                                        evalCompleteTrampoline,
                                        evalLogTrampoline,
                                        ud,
                                        &errPtr
                                    )
                                }
                            }
                        }
                        let callErr = self.lib.extractError(status, errPtr)
                        if state.finishAfterCallReturned(statusCode: Int32(status.rawValue), callError: callErr) {
                            retained.release()
                        }
                    } catch {
                        if invokedFFI {
                            if state.finishAfterCallReturned(statusCode: DaggerStatusCode.internal.rawValue, callError: error as? DaggerError) {
                                retained.release()
                            }
                        } else if state.failBeforeCall(error: error) {
                            retained.release()
                        }
                    }
                }
            }
        } onCancel: {
            token.cancel()
        }
    }

    public func drainEvents(maxEvents: Int = 16) throws -> [DaggerEvent] {
        try box.borrow { h in
            guard maxEvents > 0 else {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.invalidArg.rawValue,
                    message: "maxEvents must be > 0, got \(maxEvents)"
                )
            }
            var buf = [dagger_event_t](repeating: dagger_event_t(), count: maxEvents)
            defer {
                for idx in 0..<buf.count {
                    if buf[idx].payload.data != nil {
                        lib.fnBytesFree(&buf[idx].payload)
                        buf[idx].payload = dagger_bytes_t(data: nil, len: 0)
                    }
                }
            }
            var count: Int = 0
            var errPtr: OpaquePointer? = nil
            let status = buf.withUnsafeMutableBufferPointer { ptr in
                lib.fnClientDrainEvents(h, ptr.baseAddress, maxEvents, &count, &errPtr)
            }
            try lib.checkStatus(status, errPtr)
            guard count >= 0 && count <= maxEvents else {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.internal.rawValue,
                    message: "dagger_client_drain_events returned count \(count) outside [0, \(maxEvents)]"
                )
            }
            var events: [DaggerEvent] = []
            events.reserveCapacity(count)
            for idx in 0..<count {
                let ev = buf[idx]
                let payload: String
                if let p = ev.payload.data, ev.payload.len > 0 {
                    payload = String(decoding: Data(bytes: p, count: ev.payload.len), as: UTF8.self)
                } else {
                    payload = ""
                }
                lib.fnBytesFree(&buf[idx].payload)
                buf[idx].payload = dagger_bytes_t(data: nil, len: 0)
                events.append(DaggerEvent(
                    requestId: ev.request_id,
                    status: Int32(ev.status.rawValue),
                    payload: payload
                ))
            }
            return events
        }
    }

    public func setSecret(providerURI: String, plaintext: Data, cacheKey: String? = nil) throws {
        try box.borrow { h in
            var secretHandle: OpaquePointer? = nil
            var errPtr: OpaquePointer? = nil
            defer {
                if let sh = secretHandle {
                    lib.fnHandleRelease(sh)
                }
            }
            var secretCopy = Array(plaintext)
            defer {
                if !secretCopy.isEmpty {
                    secretCopy.withUnsafeMutableBytes { rawBuf in
                        if let base = rawBuf.baseAddress {
                            dagger_secure_zero(base, rawBuf.count)
                        }
                    }
                }
            }
            let status: dagger_status_t = try withValidatedCString(providerURI, field: "providerURI") { uriC in
                try withOptionalValidatedCString(cacheKey, field: "cacheKey") { keyC in
                    secretCopy.withUnsafeBytes { rawBuf in
                        let bytesPtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                        var opts = dagger_secret_options_t(
                            struct_size: MemoryLayout<dagger_secret_options_t>.size,
                            flags: 0,
                            provider_uri: uriC,
                            cache_key: keyC,
                            plaintext: bytesPtr,
                            plaintext_len: secretCopy.count
                        )
                        return lib.fnClientSetSecret(h, &opts, &secretHandle, &errPtr)
                    }
                }
            }
            try lib.checkStatus(status, errPtr)
        }
    }

    public func verifyArtifact(
        digestRef: String,
        bundlePath: String,
        trustedRootPath: String,
        requireOffline: Bool = true
    ) throws {
        try box.borrow { h in
            var errPtr: OpaquePointer? = nil
            let status: dagger_status_t = try withValidatedCString(digestRef, field: "digestRef") { refC in
                try withValidatedCString(bundlePath, field: "bundlePath") { bundleC in
                    try withValidatedCString(trustedRootPath, field: "trustedRootPath") { rootC in
                        var opts = dagger_verify_options_t(
                            struct_size: MemoryLayout<dagger_verify_options_t>.size,
                            flags: 0,
                            artifact_digest_ref: refC,
                            bundle_path: bundleC,
                            trusted_root_path: rootC,
                            require_offline: requireOffline
                        )
                        return lib.fnVerifyArtifact(h, &opts, &errPtr)
                    }
                }
            }
            try lib.checkStatus(status, errPtr)
        }
    }

    public func executeGraphQLScoped(scope: DaggerScope, query: String) throws -> String {
        try ensureSameLibrary(scope)
        return try box.borrow { h in
            var resp = dagger_bytes_t(data: nil, len: 0)
            var cancelRcpt = dagger_bytes_t(data: nil, len: 0)
            var errPtr: OpaquePointer? = nil
            defer {
                lib.fnBytesFree(&resp)
                lib.fnBytesFree(&cancelRcpt)
            }
            let qBytes = Array(query.utf8)
            let status = try scope.withHandle { scopeH in
                qBytes.withUnsafeBytes { rawBuf in
                    let ptr = rawBuf.bindMemory(to: CChar.self).baseAddress
                    return lib.fnExecuteGraphQLScoped(h, scopeH, ptr, qBytes.count, &resp, &cancelRcpt, &errPtr)
                }
            }
            let rcptStr: String?
            if let rData = cancelRcpt.data, cancelRcpt.len > 0 {
                rcptStr = String(decoding: UnsafeBufferPointer(start: rData, count: cancelRcpt.len), as: UTF8.self)
            } else {
                rcptStr = nil
            }
            try lib.checkStatus(status, errPtr, receiptJSON: rcptStr)
            guard let data = resp.data, resp.len > 0 else { return "" }
            return String(decoding: UnsafeBufferPointer(start: data, count: resp.len), as: UTF8.self)
        }
    }
}

public final class DaggerScope: @unchecked Sendable {
    fileprivate let lib: LibDagger
    private let box: HandleBorrowBox

    fileprivate init(lib: LibDagger, handle: OpaquePointer) {
        self.lib = lib
        self.box = HandleBorrowBox(handle: handle)
    }

    deinit {
        close()
    }

    public func close() {
        if let h = box.takeForClose() {
            lib.fnScopeFree(h)
        }
    }

    fileprivate func withHandle<R>(_ body: (OpaquePointer) throws -> R) throws -> R {
        try box.borrow(body)
    }

    public func derive(
        childLeaseId: String,
        childScopeURN: String,
        deadlineMs: UInt64 = 2000,
        evidenceDeadlineMs: UInt64 = 250,
        budgetSteps: UInt32 = 4,
        budgetWallMs: UInt64 = 2000,
        budgetOutputBytes: UInt64 = 1024,
        budgetCheckpoints: UInt32 = 2,
        budgetBranches: UInt32 = 1,
        allowedPool: ScopePoolTier = .isolatedPrRo,
        allowNetwork: Bool = false
    ) throws -> DaggerScope {
        try box.borrow { h in
            var childPtr: OpaquePointer? = nil
            var errPtr: OpaquePointer? = nil
            let status = try withValidatedCString(childLeaseId, field: "childLeaseId") { cidC in
                try withValidatedCString(childScopeURN, field: "childScopeURN") { curnC in
                    var opts = dagger_scope_derive_options_t(
                        struct_size: MemoryLayout<dagger_scope_derive_options_t>.size,
                        flags: 0,
                        child_lease_id: cidC,
                        child_scope_urn: curnC,
                        deadline_ms: deadlineMs,
                        evidence_deadline_ms: evidenceDeadlineMs,
                        budget_wall_ms: budgetWallMs,
                        budget_output_bytes: budgetOutputBytes,
                        budget_steps: budgetSteps,
                        budget_checkpoints: budgetCheckpoints,
                        budget_branches: budgetBranches,
                        allowed_pool: dagger_pool_tier_t(rawValue: UInt32(allowedPool.rawValue)),
                        allow_network: allowNetwork
                    )
                    return lib.fnScopeDerive(h, &opts, &childPtr, &errPtr)
                }
            }
            try lib.checkStatus(status, errPtr)
            guard let c = childPtr else {
                throw DaggerError.abiError(code: DaggerStatusCode.internal.rawValue, message: "null child scope")
            }
            return DaggerScope(lib: lib, handle: c)
        }
    }

    public func cancel(cause: ScopeCancelCause, level: ScopeCancelLevel, detail: String = "") throws {
        try box.borrow { h in
            var errPtr: OpaquePointer? = nil
            let status = try withValidatedCString(detail, field: "detail") { detC in
                lib.fnScopeCancel(
                    h,
                    dagger_cancel_cause_t(rawValue: UInt32(cause.rawValue)),
                    dagger_cancel_level_t(rawValue: UInt32(level.rawValue)),
                    detC,
                    &errPtr
                )
            }
            try lib.checkStatus(status, errPtr)
        }
    }

    public func heartbeat(acked: Bool, remoteRevoked: Bool = false) throws {
        try box.borrow { h in
            var errPtr: OpaquePointer? = nil
            let status = lib.fnScopeHeartbeat(h, acked, remoteRevoked, &errPtr)
            try lib.checkStatus(status, errPtr)
        }
    }

    public func status() throws -> ScopeStatus {
        try box.borrow { h in
            var raw = dagger_scope_status_t(
                phase: DAGGER_SCOPE_PHASE_DECLARED,
                first_cause: DAGGER_CANCEL_CAUSE_NONE,
                effective_cause: DAGGER_CANCEL_CAUSE_NONE,
                cancel_level: DAGGER_CANCEL_LEVEL_SOFT,
                deadline_remaining_ms: 0,
                budget_wall_ms_remaining: 0,
                budget_output_bytes_remaining: 0,
                budget_steps_remaining: 0,
                heartbeat_missed: 0,
                open_children: 0,
                cancelled: false
            )
            var errPtr: OpaquePointer? = nil
            let st = lib.fnScopeStatus(h, &raw, &errPtr)
            try lib.checkStatus(st, errPtr)
            guard
                let phase = ScopePhase(rawValue: Int32(raw.phase.rawValue)),
                let firstCause = ScopeCancelCause(rawValue: Int32(raw.first_cause.rawValue)),
                let effectiveCause = ScopeCancelCause(rawValue: Int32(raw.effective_cause.rawValue)),
                let cancelLevel = ScopeCancelLevel(rawValue: Int32(raw.cancel_level.rawValue))
            else {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.internal.rawValue,
                    message: "unknown dagger_scope_status_t enum value (phase=\(raw.phase.rawValue), first=\(raw.first_cause.rawValue), effective=\(raw.effective_cause.rawValue), level=\(raw.cancel_level.rawValue))"
                )
            }
            return ScopeStatus(
                phase: phase,
                firstCause: firstCause,
                effectiveCause: effectiveCause,
                cancelLevel: cancelLevel,
                deadlineRemainingMs: raw.deadline_remaining_ms,
                budgetWallMsRemaining: raw.budget_wall_ms_remaining,
                budgetOutputBytesRemaining: raw.budget_output_bytes_remaining,
                budgetStepsRemaining: raw.budget_steps_remaining,
                heartbeatMissed: raw.heartbeat_missed,
                openChildren: raw.open_children,
                cancelled: raw.cancelled
            )
        }
    }

    public func exportObservability() throws -> String {
        try box.borrow { h in
            var out = dagger_bytes_t(data: nil, len: 0)
            var errPtr: OpaquePointer? = nil
            defer { lib.fnBytesFree(&out) }
            let st = lib.fnScopeExportObs(h, &out, &errPtr)
            try lib.checkStatus(st, errPtr)
            guard let data = out.data, out.len > 0 else { return "" }
            return String(decoding: UnsafeBufferPointer(start: data, count: out.len), as: UTF8.self)
        }
    }

    public func shutdown(
        shutdownDeadlineMs: UInt64 = 1000,
        settleMs: UInt64 = 300,
        cancelMs: UInt64 = 200,
        abortMs: UInt64 = 200,
        finalizeMs: UInt64 = 200,
        releaseMs: UInt64 = 100
    ) throws -> String {
        try box.borrow { h in
            var opts = dagger_scope_shutdown_options_t(
                struct_size: MemoryLayout<dagger_scope_shutdown_options_t>.size,
                flags: 0,
                shutdown_deadline_ms: shutdownDeadlineMs,
                settle_ms: settleMs,
                cancel_ms: cancelMs,
                abort_ms: abortMs,
                finalize_ms: finalizeMs,
                release_ms: releaseMs
            )
            var rcpt = dagger_bytes_t(data: nil, len: 0)
            var errPtr: OpaquePointer? = nil
            defer { lib.fnBytesFree(&rcpt) }
            let st = lib.fnScopeShutdown(h, &opts, &rcpt, &errPtr)
            try lib.checkStatus(st, errPtr)
            guard let data = rcpt.data, rcpt.len > 0 else { return "" }
            return String(decoding: UnsafeBufferPointer(start: data, count: rcpt.len), as: UTF8.self)
        }
    }
}

extension LibDagger {
    public func bootScope(
        leaseId: String,
        scopeURN: String,
        deadlineMs: UInt64 = 5000,
        evidenceDeadlineMs: UInt64 = 500,
        heartbeatIntervalMs: UInt64 = 500,
        budgetSteps: UInt32 = 10,
        budgetWallMs: UInt64 = 5000,
        budgetOutputBytes: UInt64 = 4096,
        budgetCheckpoints: UInt32 = 4,
        budgetBranches: UInt32 = 2,
        allowedPool: ScopePoolTier = .isolatedPrRo,
        lastShutdownCause: ScopeCancelCause = .none,
        capabilityLockSha384: String? = nil,
        policyBundleSha384: String? = nil,
        resetEvidenceJSON: String? = nil,
        allowNetwork: Bool = false
    ) throws -> (scope: DaggerScope, receiptJSON: String) {
        var scopePtr: OpaquePointer? = nil
        var rcpt = dagger_bytes_t(data: nil, len: 0)
        var errPtr: OpaquePointer? = nil
        defer { fnBytesFree(&rcpt) }
        let st = try withValidatedCString(leaseId, field: "leaseId") { lidC in
            try withValidatedCString(scopeURN, field: "scopeURN") { urnC in
                try withOptionalValidatedCString(capabilityLockSha384, field: "capabilityLockSha384") { capC in
                    try withOptionalValidatedCString(policyBundleSha384, field: "policyBundleSha384") { polC in
                        try withOptionalValidatedCString(resetEvidenceJSON, field: "resetEvidenceJSON") { resetC in
                            var opts = dagger_scope_options_t(
                                struct_size: MemoryLayout<dagger_scope_options_t>.size,
                                flags: 0,
                                lease_id: lidC,
                                scope_urn: urnC,
                                capability_lock_sha384: capC,
                                policy_bundle_sha384: polC,
                                reset_evidence_json: resetC,
                                deadline_ms: deadlineMs,
                                evidence_deadline_ms: evidenceDeadlineMs,
                                heartbeat_interval_ms: heartbeatIntervalMs,
                                budget_wall_ms: budgetWallMs,
                                budget_output_bytes: budgetOutputBytes,
                                budget_steps: budgetSteps,
                                budget_checkpoints: budgetCheckpoints,
                                budget_branches: budgetBranches,
                                allowed_pool: dagger_pool_tier_t(rawValue: UInt32(allowedPool.rawValue)),
                                last_shutdown_cause: dagger_cancel_cause_t(rawValue: UInt32(lastShutdownCause.rawValue)),
                                allow_network: allowNetwork
                            )
                            return fnScopeBoot(&opts, &scopePtr, &rcpt, &errPtr)
                        }
                    }
                }
            }
        }
        let rcptStr: String
        if let data = rcpt.data, rcpt.len > 0 {
            rcptStr = String(decoding: UnsafeBufferPointer(start: data, count: rcpt.len), as: UTF8.self)
        } else {
            rcptStr = ""
        }
        try checkStatus(st, errPtr, receiptJSON: rcptStr.isEmpty ? nil : rcptStr)
        guard let sp = scopePtr else {
            throw DaggerError.abiError(code: DaggerStatusCode.internal.rawValue, message: "null scope")
        }
        return (DaggerScope(lib: self, handle: sp), rcptStr)
    }
}
