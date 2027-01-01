import DaggerClient
import Foundation
import XCTest

#if canImport(Darwin)
import Darwin
private let sockStream: Int32 = SOCK_STREAM
private let afInet: Int32 = AF_INET
private func sysClose(_ fd: Int32) { _ = Darwin.close(fd) }
#elseif canImport(Glibc)
import Glibc
private let sockStream: Int32 = Int32(SOCK_STREAM.rawValue)
private let afInet: Int32 = AF_INET
private func sysClose(_ fd: Int32) { _ = Glibc.close(fd) }
#endif

private final class LockedArray<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [T] = []

    func append(_ value: T) {
        lock.lock()
        storage.append(value)
        lock.unlock()
    }

    var values: [T] {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

private final class LoopbackGraphQLServer: @unchecked Sendable {
    let port: UInt16
    let capturedRequests = LockedArray<String>()
    private let listenFD: Int32
    private let doneSem = DispatchSemaphore(value: 0)

    init(expectedRequests: Int, responder: @escaping @Sendable (Int, String) -> String) throws {
        let fd = socket(afInet, sockStream, 0)
        guard fd >= 0 else {
            throw XCTSkip("socket() failed")
        }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var acceptTimeout = timeval(tv_sec: 10, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &acceptTimeout, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        #if canImport(Darwin)
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        #endif
        addr.sin_family = sa_family_t(afInet)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRC = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0, listen(fd, 8) == 0 else {
            sysClose(fd)
            throw XCTSkip("bind/listen failed")
        }

        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRC = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &boundLen)
            }
        }
        guard nameRC == 0 else {
            sysClose(fd)
            throw XCTSkip("getsockname failed")
        }

        self.listenFD = fd
        self.port = UInt16(bigEndian: bound.sin_port)

        DispatchQueue.global(qos: .userInitiated).async { [self] in
            defer {
                sysClose(self.listenFD)
                self.doneSem.signal()
            }
            for idx in 0..<expectedRequests {
                let conn = accept(self.listenFD, nil, nil)
                if conn < 0 { break }
                var recvTimeout = timeval(tv_sec: 5, tv_usec: 0)
                _ = setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &recvTimeout, socklen_t(MemoryLayout<timeval>.size))
                var raw = Data()
                var buf = [UInt8](repeating: 0, count: 8192)
                let headerSep = Data("\r\n\r\n".utf8)
                var headerEnd: Int? = nil
                var contentLength = 0
                while raw.count < 65536 {
                    let n = recv(conn, &buf, buf.count, 0)
                    if n <= 0 { break }
                    raw.append(contentsOf: buf[0..<n])
                    if headerEnd == nil, let range = raw.range(of: headerSep) {
                        headerEnd = range.upperBound
                        let headText = String(decoding: raw[..<range.lowerBound], as: UTF8.self)
                        for line in headText.split(separator: "\r\n") {
                            if line.lowercased().hasPrefix("content-length:") {
                                let val = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                                contentLength = Int(val) ?? 0
                            }
                        }
                    }
                    if let hEnd = headerEnd, raw.count - hEnd >= contentLength {
                        break
                    }
                }
                let reqText = String(decoding: raw, as: UTF8.self)
                self.capturedRequests.append(reqText)
                let body = responder(idx, reqText)
                let httpResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                let respBytes = Array(httpResp.utf8)
                var sent = 0
                while sent < respBytes.count {
                    let w = respBytes.withUnsafeBytes { raw in
                        send(conn, raw.baseAddress!.advanced(by: sent), respBytes.count - sent, 0)
                    }
                    if w <= 0 { break }
                    sent += w
                }
                sysClose(conn)
            }
        }
    }

    func wait() {
        doneSem.wait()
    }
}

func testLibraryPath(backend: BackendKind) -> String {
    let envKey = backend == .rustFFI ? "CKX_RUST_LIB" : "CKX_ZIG_LIB"
    if let overridePath = ProcessInfo.processInfo.environment[envKey], !overridePath.isEmpty {
        return overridePath
    }
    return LibDagger.defaultLibraryPath(backend: backend)
}

final class DaggerClientTests: XCTestCase {
    func testUniversalCabiParityOnRustAndZig() async throws {
        for backend in BackendKind.allCases {
            try await verifyBackendParity(backend)
        }

        // D-02: cross-library cancel token affinity must fail closed
        let rustLib = try LibDagger(libraryPath: testLibraryPath(backend: .rustFFI))
        let zigLib = try LibDagger(libraryPath: testLibraryPath(backend: .zigCABI))
        try rustLib.initialize(profile: .cnsa2Strict, requireFipsPost: false, simulatePostFailure: false)
        try zigLib.initialize(profile: .cnsa2Strict, requireFipsPost: false, simulatePostFailure: false)
        let rustClient = try rustLib.openClient(engineURI: "http://127.0.0.1:1/query")
        let zigToken = try zigLib.newCancelToken()
        defer {
            zigToken.close()
            rustClient.close()
        }
        do {
            _ = try rustClient.executeGraphQL("{version}", cancelToken: zigToken)
            XCTFail("executeGraphQL must reject foreign CancelToken")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.invalidArg.rawValue)
        }
        do {
            _ = try rustClient.evalSubmit("{version}", cancelToken: zigToken)
            XCTFail("evalSubmit must reject foreign CancelToken")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.invalidArg.rawValue)
        }
        do {
            _ = try await rustClient.evalAsync("{version}", cancelToken: zigToken)
            XCTFail("evalAsync must reject foreign CancelToken")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.invalidArg.rawValue)
        }
    }

    private func verifyBackendParity(_ backend: BackendKind) async throws {
        let libPath = testLibraryPath(backend: backend)
        let lib = try LibDagger(libraryPath: libPath)

        XCTAssertEqual(lib.abiVersion(), daggerExpectedABIVersion, "\(backend.rawValue): bad ABI version")

        // 1. Fail-closed FIPS POST check
        do {
            try lib.initialize(simulatePostFailure: true)
            XCTFail("\(backend.rawValue): FIPS POST failure should have been rejected")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.fipsPostFailed.rawValue)
        }

        // 2. Strict CNSA 2.0 init + truthful fipsStatus (non-FIPS debug rejects requireFipsPost=true)
        do {
            try lib.initialize(profile: .cnsa2Strict, requireFipsPost: true, simulatePostFailure: false)
            XCTFail("\(backend.rawValue): non-FIPS debug library must fail closed on requireFipsPost=true")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.fipsPostFailed.rawValue)
        }
        try lib.initialize(profile: .cnsa2Strict, requireFipsPost: false, simulatePostFailure: false)
        let info = try lib.fipsStatus()
        XCTAssertFalse(info.postVerified)
        XCTAssertEqual(info.fipsVersion, 0)
        XCTAssertTrue(info.moduleName.contains("non-FIPS debug build"))

        // 3. Reject plaintext tcp:// engine URI
        do {
            _ = try lib.openClient(engineURI: "tcp://10.0.0.5:1234")
            XCTFail("\(backend.rawValue): tcp:// should have been rejected")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.cryptoPolicyViolation.rawValue)
        }

        // 4. Generated full-schema Swift API + QueryBuilder + Secret + Async against loopback server
        let server = try LoopbackGraphQLServer(expectedRequests: 8) { idx, _ in
            switch idx {
            case 0: return #"{"data":{"cacheVolume":{"id":"cache-vol-1"}}}"#
            case 1: return #"{"data":{"container":{"from":{"withMountedCache":{"withExec":{"stdout":"swift-gen-ok"}}}}}}"#
            case 2: return #"{"data":{"directory":{"dockerBuild":{"id":"ctr-swift-1"}}}}"#
            case 3: return #"{"data":{"version":"v1.0.0"}}"#
            case 4: return #"{"data":{"raw_qb":"ok"}}"#
            case 5: return #"{"data":{"swift_async":"ok"}}"#
            case 6: return #"{"data":{"swift_submit":"ok"}}"#
            default: return #"{"data":{"swift_scoped":"ok"}}"#
            }
        }

        let client = try lib.openClient(engineURI: "http://127.0.0.1:\(server.port)/query")

        // Secret URI validation (Dagger 1.0 provider:// scheme & 128,000-byte limit)
        do {
            try client.setSecret(providerURI: "DEPLOY_TOKEN", plaintext: Data("tok".utf8))
            XCTFail("\(backend.rawValue): bare secret name should fail")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.secretUriInvalid.rawValue)
        }

        do {
            try client.setSecret(
                providerURI: "env://DEPLOY_TOKEN",
                plaintext: Data(repeating: 0x41, count: daggerSecretMaxBytes + 1)
            )
            XCTFail("\(backend.rawValue): oversized secret should fail")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.secretTooLarge.rawValue)
        }

        try client.setSecret(
            providerURI: "vault://secret/ci/artifacts.token",
            plaintext: Data("s3cr3t".utf8),
            cacheKey: "ci-token-v1"
        )

        // Generated 100%-schema Swift fluent API
        let q = client.query()
        let cacheId = try q.cacheVolume(key: "cargo-registry-locked").id()
        XCTAssertEqual(cacheId, "cache-vol-1")

        let stdout = try q
            .container()
            .from(address: "registry.internal.corp/toolchains/rust-hardened@sha256:0000000000000000000000000000000000000000000000000000000000000000")
            .withMountedCache(
                path: "/root/.cargo/registry",
                cache: cacheId,
                sharing: .LOCKED
            )
            .withExec(
                args: ["cargo", "test", "--offline"],
                disableDaggerInDagger: true,
                insecureRootCapabilities: false
            )
            .stdout()
        XCTAssertEqual(stdout, "swift-gen-ok")

        let builtId = try q
            .directory()
            .dockerBuild(buildArgs: [BuildArg(name: "ENV", value: "airgap")])
            .id()
        XCTAssertEqual(builtId, "ctr-swift-1")

        let ver = try q.version()
        XCTAssertEqual(ver, "v1.0.0")

        // Low-level C11 QueryBuilder
        let qb = try lib.newQueryBuilder()
        try qb.select("version")
        let builtQuery = try qb.build()
        XCTAssertTrue(builtQuery.contains("version"))
        let qbResp = try client.executeGraphQL(builtQuery)
        XCTAssertTrue(qbResp.contains("raw_qb"))

        // Async eval + Swift Concurrency + pollFD + drainEvents
        let logs = LockedArray<String>()
        let asyncPayload = try await client.evalAsync("{swift_async}") { line in
            logs.append(line)
        }
        XCTAssertTrue(asyncPayload.contains("swift_async"))
        XCTAssertFalse(logs.values.isEmpty)
        XCTAssertGreaterThanOrEqual(client.pollFD, 0)

        let events = try client.drainEvents()
        XCTAssertEqual(events.count, 1)
        if let firstEvent = events.first {
            XCTAssertTrue(firstEvent.payload.contains("swift_async"))
        }

        // LIBDAGGER_1.2: waitHandle (nil on POSIX) + non-blocking evalSubmit
        #if !os(Windows)
        XCTAssertNil(client.waitHandle)
        #endif
        let submitId = try client.evalSubmit("{swift_submit}")
        XCTAssertGreaterThan(submitId, 0)
        var submitEvents: [DaggerEvent] = []
        let submitDeadline = Date().addingTimeInterval(5.0)
        while submitEvents.isEmpty && Date() < submitDeadline {
            submitEvents = try client.drainEvents()
            if submitEvents.isEmpty {
                try await Task.sleep(nanoseconds: 10_000_000)
            }
        }
        XCTAssertEqual(submitEvents.count, 1)
        if let firstSubmit = submitEvents.first {
            XCTAssertEqual(firstSubmit.requestId, submitId)
            XCTAssertEqual(firstSubmit.status, DaggerStatusCode.ok.rawValue)
            XCTAssertTrue(firstSubmit.payload.contains("swift_submit"))
        }

        let preCancelSubmitTok = try lib.newCancelToken()
        preCancelSubmitTok.cancel()
        let cancelSubmitId = try client.evalSubmit("{swift_submit_cancel}", cancelToken: preCancelSubmitTok)
        XCTAssertGreaterThan(cancelSubmitId, submitId)
        var cancelSubmitEvents: [DaggerEvent] = []
        let cancelSubmitDeadline = Date().addingTimeInterval(5.0)
        while cancelSubmitEvents.isEmpty && Date() < cancelSubmitDeadline {
            cancelSubmitEvents = try client.drainEvents()
            if cancelSubmitEvents.isEmpty {
                try await Task.sleep(nanoseconds: 10_000_000)
            }
        }
        XCTAssertEqual(cancelSubmitEvents.count, 1)
        if let firstCancel = cancelSubmitEvents.first {
            XCTAssertEqual(firstCancel.requestId, cancelSubmitId)
            XCTAssertEqual(firstCancel.status, DaggerStatusCode.cancelled.rawValue)
        }

        // Pre-cancelled CancelToken must reject cleanly without I/O
        let cancelTok = try lib.newCancelToken()
        cancelTok.cancel()
        do {
            _ = try client.executeGraphQL("{version}", cancelToken: cancelTok)
            XCTFail("\(backend.rawValue): cancelled query must fail")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.cancelled.rawValue)
        }

        // LIBDAGGER_1.1: Leased Scope parity (with receipt JSON carried in DaggerError on non-OK)
        do {
            _ = try lib.bootScope(leaseId: "sw-q", scopeURN: "urn:ckx:scope:swift", lastShutdownCause: .quarantine)
            XCTFail("\(backend.rawValue): I9 quarantine boot must fail closed")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.scopeQuarantined.rawValue)
            XCTAssertTrue(err.receiptJSON?.contains("init_failed") ?? false, "\(backend.rawValue): expected init_failed receipt in error, got \(err)")
        }

        let (rootScope, bootReceipt) = try lib.bootScope(leaseId: "sw-root", scopeURN: "urn:ckx:scope:swift")
        XCTAssertTrue(bootReceipt.contains("readiness"))
        let childScope = try rootScope.derive(childLeaseId: "sw-child", childScopeURN: "urn:ckx:scope:sw-child", budgetSteps: 6)
        let scopedResp = try client.executeGraphQLScoped(scope: childScope, query: "{swift_scoped}")
        XCTAssertTrue(scopedResp.contains("swift_scoped"))
        try rootScope.cancel(cause: .deadline, level: .soft, detail: "t")
        try rootScope.cancel(cause: .quarantine, level: .hard, detail: "q")
        let scopeSt = try rootScope.status()
        XCTAssertEqual(scopeSt.firstCause, .deadline)
        XCTAssertEqual(scopeSt.effectiveCause, .quarantine)
        do {
            _ = try client.executeGraphQLScoped(scope: rootScope, query: "{swift_after_cancel}")
            XCTFail("\(backend.rawValue): cancelled scope must fail closed")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.cancelled.rawValue)
            XCTAssertTrue(err.receiptJSON?.contains("cancelled_action") ?? false, "\(backend.rawValue): expected cancelled_action receipt in error, got \(err)")
        }
        let obs = try rootScope.exportObservability()
        XCTAssertTrue(obs.contains("telemetry") && obs.contains("evidence"))
        let sdReceipt = try rootScope.shutdown()
        XCTAssertTrue(sdReceipt.contains("shutdown"))
        let closedSt = try rootScope.status()
        XCTAssertEqual(closedSt.phase, .closed)
        XCTAssertEqual(closedSt.openChildren, 0)

        // Negative tests: drainEvents bounds & evalAsync error/err_out preservation + closed client
        for badMax in [0, -1] {
            do {
                _ = try client.drainEvents(maxEvents: badMax)
                XCTFail("\(backend.rawValue): drainEvents(\(badMax)) must fail closed")
            } catch let err as DaggerError {
                XCTAssertEqual(err.statusCode, DaggerStatusCode.invalidArg.rawValue)
            }
        }
        let deadClient = try lib.openClient(engineURI: "http://127.0.0.1:1/query")
        do {
            _ = try await deadClient.evalAsync("{unreachable}")
            XCTFail("\(backend.rawValue): unreachable evalAsync must fail")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.io.rawValue)
            XCTAssertFalse(
                err.description.contains("async eval failed (code="),
                "\(backend.rawValue): expected err_out message preserved instead of generic fallback: \(err)"
            )
        }
        deadClient.close()
        do {
            _ = try await deadClient.evalAsync("{after_close}")
            XCTFail("\(backend.rawValue): evalAsync on closed client must fail")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.invalidArg.rawValue)
        }

        server.wait()
        let reqs = server.capturedRequests.values
        XCTAssertEqual(reqs.count, 8)
        XCTAssertTrue(reqs[1].contains("withMountedCache") && reqs[1].contains("sharing:LOCKED"))
        XCTAssertTrue(reqs[1].contains("withExec") && reqs[1].contains("disableDaggerInDagger:true"))
        XCTAssertTrue(reqs[2].contains("dockerBuild"))
        XCTAssertTrue(reqs[7].contains("traceparent:"))
        XCTAssertTrue(reqs[7].contains("x-ckx-lease-id:"))
        XCTAssertTrue(reqs[7].contains("x-ckx-lease-deadline-ms:"))
        XCTAssertTrue(reqs[7].contains("x-ckx-lease-token:"))
    }

    func testLiveDaggerEngine() throws {
        guard let portStr = ProcessInfo.processInfo.environment["DAGGER_SESSION_PORT"], !portStr.isEmpty else {
            throw XCTSkip("DAGGER_SESSION_PORT not set; run via `dagger api with-session swift test --filter testLiveDaggerEngine`")
        }

        for backend in BackendKind.allCases {
            let lib = try LibDagger(libraryPath: testLibraryPath(backend: backend))
            try lib.initialize(profile: .cnsa2Strict, requireFipsPost: false, simulatePostFailure: false)
            let client = try lib.openClient(engineURI: "http://127.0.0.1:\(portStr)/query")

            let version = try client.query().version()
            let expectedVer = ProcessInfo.processInfo.environment["EXPECTED_DAGGER_VERSION"] ?? "v1.0."
            XCTAssertTrue(version.contains(expectedVer), "\(backend.rawValue): unexpected version '\(version)' (expected '\(expectedVer)')")

            let content = try client
                .query()
                .directory()
                .withNewFile(path: "swift-sdk.txt", contents: "swift-cabi-live")
                .file(path: "swift-sdk.txt")
                .contents()
            XCTAssertEqual(content, "swift-cabi-live")
            print("LIVE PASS: Swift 6 -> \(backend.rawValue) -> Dagger engine (\(version))")
        }
    }

    func testVerifyDogfoodedReleaseBundleOnRustAndZig() throws {
        guard let dirPath = ProcessInfo.processInfo.environment["CKX_RELEASE_BUNDLE_DIR"], !dirPath.isEmpty else {
            throw XCTSkip("CKX_RELEASE_BUNDLE_DIR not set; run via `make release-dogfood`")
        }
        let dir = URL(fileURLWithPath: dirPath)
        let manifestData = try Data(contentsOf: dir.appendingPathComponent("release-manifest.json"))
        let manifest = try JSONSerialization.jsonObject(with: manifestData) as? [String: Any]
        guard let digestRef = manifest?["artifact_digest_ref"] as? String else {
            XCTFail("release-manifest.json missing artifact_digest_ref")
            return
        }
        let bundleURL = dir.appendingPathComponent("bundle.mldsa87.json")
        let rootURL = dir.appendingPathComponent("trusted-root.json")

        let tamperedURL = dir.appendingPathComponent(".tmp-swift-tampered-bundle.json")
        let bundleRaw = try String(contentsOf: bundleURL, encoding: .utf8)
        let tamperedRaw = bundleRaw.replacingOccurrences(of: "\"ML-DSA-87\"", with: "\"Ed25519\"")
        try tamperedRaw.write(to: tamperedURL, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tamperedURL) }

        for backend in BackendKind.allCases {
            let lib = try LibDagger(libraryPath: testLibraryPath(backend: backend))
            try lib.initialize(profile: .cnsa2Strict, requireFipsPost: false, simulatePostFailure: false)
            let client = try lib.openClient(engineURI: "http://127.0.0.1:9/query")

            try client.verifyArtifact(
                digestRef: digestRef,
                bundlePath: bundleURL.path,
                trustedRootPath: rootURL.path,
                requireOffline: true
            )

            do {
                try client.verifyArtifact(
                    digestRef: digestRef,
                    bundlePath: tamperedURL.path,
                    trustedRootPath: rootURL.path,
                    requireOffline: true
                )
                XCTFail("\(backend.rawValue): tampered Ed25519 bundle must be rejected")
            } catch let err as DaggerError {
                XCTAssertNotEqual(err.statusCode, DaggerStatusCode.ok.rawValue)
            }
            print("CROSS-LANGUAGE RELEASE VERIFY PASS: Swift 6 -> \(backend.rawValue) verified \(digestRef)")
        }
    }
}
