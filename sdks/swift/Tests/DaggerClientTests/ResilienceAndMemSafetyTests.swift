import DaggerClient
import Foundation
import XCTest

final class ResilienceAndMemSafetyTests: XCTestCase {
    func testIsRetryableStatusFailClosed() {
        XCTAssertTrue(isRetryableStatus(DaggerStatusCode.io.rawValue))
        let nonRetryable: [DaggerStatusCode] = [
            .ok,
            .invalidArg,
            .structSize,
            .unknownFlags,
            .fipsPostFailed,
            .cryptoPolicyViolation,
            .secretTooLarge,
            .secretUriInvalid,
            .spiffeUnavailable,
            .oidcForbidden,
            .slsaUnverified,
            .cancelled,
            .internal,
            .scopeDraining,
            .scopeBudgetExhausted,
            .scopeQuarantined,
            .scopeAuthorityViolation,
        ]
        for code in nonRetryable {
            XCTAssertFalse(isRetryableStatus(code.rawValue), "\(code) must fail closed")
        }
    }

    func testRetryPolicyDeterministicBackoff() {
        let policy = RetryPolicy(maxAttempts: 5, baseDelayMs: 10, maxDelayMs: 50, jitterPercent: 25)
        let d0a = policy.delayMs(forAttempt: 0)
        let d0b = policy.delayMs(forAttempt: 0)
        XCTAssertEqual(d0a, d0b)
        XCTAssertGreaterThanOrEqual(d0a, 10)
        XCTAssertLessThanOrEqual(d0a, 50)
        for attempt in 0..<10 {
            XCTAssertLessThanOrEqual(policy.delayMs(forAttempt: attempt), 50)
        }
        // Cap maxAttempts and saturate delay math at extreme bounds.
        let extreme = RetryPolicy(
            maxAttempts: daggerMaxRetryAttempts + 500,
            baseDelayMs: UInt64.max - 1,
            maxDelayMs: UInt64.max,
            jitterPercent: 100
        )
        XCTAssertEqual(extreme.maxAttempts, daggerMaxRetryAttempts)
        let dExtreme = extreme.delayMs(forAttempt: Int.max)
        XCTAssertGreaterThanOrEqual(dExtreme, extreme.baseDelayMs)
        XCTAssertLessThanOrEqual(dExtreme, extreme.maxDelayMs)
    }

    func testCircuitBreakerTransitions() {
        final class FakeClock: @unchecked Sendable {
            private let lock = NSLock()
            private var value: TimeInterval = 1000.0
            func now() -> TimeInterval { lock.lock(); defer { lock.unlock() }; return value }
            func advance(_ seconds: TimeInterval) { lock.lock(); value += seconds; lock.unlock() }
        }
        let clock = FakeClock()
        let cb = CircuitBreaker(failureThreshold: 2, openCooldownSeconds: 5.0, nowProvider: { clock.now() })

        XCTAssertEqual(cb.state, .closed)
        XCTAssertTrue(cb.allow())
        cb.recordFailure()
        XCTAssertEqual(cb.state, .closed)
        cb.recordFailure()
        XCTAssertEqual(cb.state, .open)
        XCTAssertFalse(cb.allow())

        clock.advance(4.0)
        XCTAssertEqual(cb.state, .open)
        clock.advance(1.0)
        XCTAssertEqual(cb.state, .halfOpen)
        XCTAssertTrue(cb.allow())
        cb.recordFailure()
        XCTAssertEqual(cb.state, .open)

        clock.advance(5.0)
        XCTAssertEqual(cb.state, .halfOpen)
        XCTAssertTrue(cb.allow())
        // Single-probe admission blocks concurrent second probe in HalfOpen.
        XCTAssertFalse(cb.allow())
        // Non-retryable release frees probe slot without closing/opening.
        cb.releaseProbe()
        XCTAssertEqual(cb.state, .halfOpen)
        XCTAssertTrue(cb.allow())
        cb.recordSuccess()
        XCTAssertEqual(cb.state, .closed)
        XCTAssertTrue(cb.allow())
    }

    func testExecuteResilientReleasesHalfOpenProbeOnNonRetryableError() {
        final class FakeClock: @unchecked Sendable {
            private let lock = NSLock()
            private var value: TimeInterval = 2000.0
            func now() -> TimeInterval { lock.lock(); defer { lock.unlock() }; return value }
            func advance(_ seconds: TimeInterval) { lock.lock(); value += seconds; lock.unlock() }
        }
        let clock = FakeClock()
        let cb = CircuitBreaker(failureThreshold: 1, openCooldownSeconds: 5.0, nowProvider: { clock.now() })
        let policy = RetryPolicy(maxAttempts: 2, baseDelayMs: 0, maxDelayMs: 0, jitterPercent: 0)
        cb.recordFailure()
        clock.advance(5.0)
        XCTAssertEqual(cb.state, .halfOpen)
        do {
            _ = try executeResilient(policy: policy, breaker: cb) { () -> String in
                throw DaggerError.abiError(code: DaggerStatusCode.invalidArg.rawValue, message: "bad input")
            }
            XCTFail("expected invalidArg error")
        } catch let err as DaggerError {
            XCTAssertEqual(err.statusCode, DaggerStatusCode.invalidArg.rawValue)
        } catch {
            XCTFail("unexpected error \(error)")
        }
        XCTAssertEqual(cb.state, .halfOpen)
        XCTAssertTrue(cb.allow())
    }

    func testExecuteResilientRetriesAndSecurityFailClosed() throws {
        let policy = RetryPolicy(maxAttempts: 4, baseDelayMs: 1, maxDelayMs: 5, jitterPercent: 0)
        let cb = CircuitBreaker(failureThreshold: 5, openCooldownSeconds: 10.0)

        var attempts = 0
        let ok = try executeResilient(policy: policy, breaker: cb) {
            attempts += 1
            if attempts < 3 {
                throw DaggerError.abiError(code: DaggerStatusCode.io.rawValue, message: "transient")
            }
            return "recovered"
        }
        XCTAssertEqual(ok, "recovered")
        XCTAssertEqual(attempts, 3)

        let securityCodes: [DaggerStatusCode] = [
            .fipsPostFailed,
            .cryptoPolicyViolation,
            .slsaUnverified,
            .scopeQuarantined,
            .cancelled,
        ]
        for sec in securityCodes {
            var calls = 0
            do {
                _ = try executeResilient(policy: policy, breaker: cb) { () -> String in
                    calls += 1
                    throw DaggerError.abiError(code: sec.rawValue, message: "blocked")
                }
                XCTFail("expected error for \(sec)")
            } catch let err as DaggerError {
                XCTAssertEqual(err.statusCode, sec.rawValue)
                XCTAssertEqual(calls, 1)
            }
        }
    }

    func testMemSafetyOnRustAndZig() throws {
        for backend in BackendKind.allCases {
            let lib = try LibDagger(libraryPath: testLibraryPath(backend: backend))
            try lib.initialize(profile: .cnsa2Strict, requireFipsPost: false, simulatePostFailure: false)

            // 1. DaggerClient double-close & use-after-close
            let client = try lib.openClient(engineURI: "http://127.0.0.1:1/query")
            client.close()
            client.close()
            XCTAssertEqual(client.pollFD, -1)
            assertHandleClosed(backend) { _ = try client.executeGraphQL("{version}") }
            assertHandleClosed(backend) { _ = try client.drainEvents() }
            assertHandleClosed(backend) { try client.setSecret(providerURI: "vault://k", plaintext: Data("x".utf8)) }

            // 2. QueryBuilder double-close & use-after-close
            let qb = try lib.newQueryBuilder()
            qb.close()
            qb.close()
            assertHandleClosed(backend) { try qb.select("version") }
            assertHandleClosed(backend) { _ = try qb.build() }

            // 3. CancelToken double-close & cancel-after-close
            let tok = try lib.newCancelToken()
            tok.close()
            tok.close()
            tok.cancel()

            // 4. DaggerScope double-close & use-after-close
            let (scope, _) = try lib.bootScope(leaseId: "sw-ms", scopeURN: "urn:ckx:scope:sw-ms")
            scope.close()
            scope.close()
            assertHandleClosed(backend) { _ = try scope.status() }
            assertHandleClosed(backend) { try scope.cancel(cause: .deadline, level: .soft, detail: "t") }

            // 5. Oversized secret & interior NUL rejection on live client
            let live = try lib.openClient(engineURI: "http://127.0.0.1:1/query")
            defer { live.close() }
            do {
                try live.setSecret(providerURI: "env://TOO_BIG", plaintext: Data(repeating: 0x41, count: daggerSecretMaxBytes + 1))
                XCTFail("\(backend.rawValue): oversized secret must fail")
            } catch let err as DaggerError {
                XCTAssertEqual(err.statusCode, DaggerStatusCode.secretTooLarge.rawValue)
            }
            do {
                try live.setSecret(providerURI: "vault\0://secret/x", plaintext: Data("abc".utf8))
                XCTFail("\(backend.rawValue): interior NUL provider URI must fail")
            } catch is DaggerError {
                // expected
            }

            // 6. Circuit open rejects executeGraphQLResilient with dedicated non-retryable error
            let openCB = CircuitBreaker(failureThreshold: 1, openCooldownSeconds: 10.0)
            openCB.recordFailure()
            do {
                _ = try live.executeGraphQLResilient("{version}", breaker: openCB)
                XCTFail("\(backend.rawValue): open circuit must reject")
            } catch let err as DaggerError {
                XCTAssertEqual(err, .circuitOpen)
                XCTAssertNil(err.statusCode)
            }

            // 7. Concurrent close() + operations stress test across clients and scopes
            let group = DispatchGroup()
            for idx in 0..<8 {
                let stressCli = try lib.openClient(engineURI: "http://127.0.0.1:1/query")
                let (stressScope, _) = try lib.bootScope(leaseId: "sw-stress-\(idx)", scopeURN: "urn:ckx:scope:sw-stress-\(idx)")
                group.enter()
                DispatchQueue.global().async {
                    defer { group.leave() }
                    _ = try? stressCli.drainEvents(maxEvents: 2)
                }
                group.enter()
                DispatchQueue.global().async {
                    defer { group.leave() }
                    _ = stressCli.pollFD
                }
                group.enter()
                DispatchQueue.global().async {
                    defer { group.leave() }
                    _ = try? stressScope.status()
                }
                group.enter()
                DispatchQueue.global().async {
                    defer { group.leave() }
                    stressCli.close()
                    stressCli.close()
                    stressScope.close()
                    stressScope.close()
                }
            }
            XCTAssertEqual(group.wait(timeout: .now() + 10.0), .success)
        }
    }

    private func assertHandleClosed(_ backend: BackendKind, _ body: () throws -> Void) {
        do {
            try body()
            XCTFail("\(backend.rawValue): expected handle closed error")
        } catch let err as DaggerError {
            XCTAssertEqual(err, .abiError(code: DaggerStatusCode.invalidArg.rawValue, message: "handle closed"))
        } catch {
            XCTFail("\(backend.rawValue): unexpected error \(error)")
        }
    }

    func testGraphQlErrorParserPositiveAndNegative() {
        let execJSON = """
        {"errors":[{"message":"command failed","locations":[{"line":2,"column":5}],"path":["container","withExec",0],"extensions":{"_type":"EXEC_ERROR","cmd":["sh","-c","exit 7"],"exitCode":7,"stdout":"out","stderr":"boom"}}]}
        """
        let errors = parseGraphQlErrors(from: execJSON)
        XCTAssertEqual(errors.count, 1)
        XCTAssertEqual(errors[0].message, "command failed")
        XCTAssertEqual(errors[0].locations, [GraphQlErrorLocation(line: 2, column: 5)])
        XCTAssertEqual(errors[0].path, [.field("container"), .field("withExec"), .index(0)])

        let domain = GraphQlDomainError(message: "exec failed", errors: errors)
        XCTAssertEqual(domain.execError, GraphQlExecError(cmd: ["sh", "-c", "exit 7"], exitCode: 7, stdout: "out", stderr: "boom"))

        let otherJSON = """
        {"errors":[{"message":"invalid field","extensions":{"_type":"GRAPHQL_VALIDATION_FAILED"}}]}
        """
        let other = parseGraphQlErrors(from: otherJSON)
        XCTAssertEqual(other.count, 1)
        XCTAssertEqual(other[0].extensions, .other(kind: "GRAPHQL_VALIDATION_FAILED"))

        XCTAssertTrue(parseGraphQlErrors(from: "{\"data\":{\"version\":\"1\"}}").isEmpty)
        XCTAssertTrue(parseGraphQlErrors(from: "").isEmpty)
        XCTAssertTrue(parseGraphQlErrors(from: "{not-json").isEmpty)
    }

    func testSessionPortUriAndCacheHelpers() throws {
        // parseSessionPortUri positive
        XCTAssertEqual(try parseSessionPortUri("8080"), "http://127.0.0.1:8080/query")
        XCTAssertEqual(try parseSessionPortUri(" 65535 "), "http://127.0.0.1:65535/query")
        XCTAssertEqual(try parseSessionPortUri("1"), "http://127.0.0.1:1/query")

        // parseSessionPortUri negative
        for bad in ["", " ", "0", "65536", "-1", "+80", "not-a-port", "8080/query"] {
            XCTAssertThrowsError(try parseSessionPortUri(bad), "expected rejection for '\(bad)'")
        }

        // CacheKeyBuilder positive & negative
        let key = try CacheKeyBuilder().segment("cargo").segment("registry").segment("ci-v1.0_a").build()
        XCTAssertEqual(key, "cargo:registry:ci-v1.0_a")
        XCTAssertEqual(try CacheKeyBuilder.validate(String(repeating: "a", count: CacheKeyBuilder.maxLength)).count, CacheKeyBuilder.maxLength)
        for badKey in ["", "bad key", "bad/key", "bad;key", "bad\0key", String(repeating: "a", count: CacheKeyBuilder.maxLength + 1)] {
            XCTAssertThrowsError(try CacheKeyBuilder.validate(badKey), "expected rejection for key '\(badKey)'")
        }

        // CacheMountSpec positive & negative
        let spec = try CacheMountSpec(path: "/root/.cargo/registry", cacheKey: "cargo:registry:default", sharing: .LOCKED)
        XCTAssertEqual(spec.path, "/root/.cargo/registry")
        XCTAssertEqual(spec.sharing, .LOCKED)
        for badPath in ["", "relative/cache", "/cache/../secret", "/cache/\0evil", "/cache/\nline"] {
            XCTAssertThrowsError(try CacheMountSpec(path: badPath, cacheKey: "valid-key"), "expected rejection for path '\(badPath)'")
        }

        // CachePresets
        XCTAssertEqual(try CachePresets.cargoRegistry().sharing, .LOCKED)
        XCTAssertEqual(try CachePresets.cargoGit().sharing, .LOCKED)
        XCTAssertEqual(try CachePresets.goMod().sharing, .LOCKED)
        XCTAssertEqual(try CachePresets.goBuild().sharing, .SHARED)
        XCTAssertEqual(try CachePresets.zigGlobal().sharing, .LOCKED)
        XCTAssertEqual(try CachePresets.dotnetNuget().sharing, .LOCKED)
        XCTAssertEqual(try CachePresets.swiftPm().sharing, .LOCKED)
        XCTAssertEqual(try CachePresets.pip().sharing, .LOCKED)
    }

    func testResolveDefaultLibraryPath() throws {
        let fm = FileManager.default
        let tmpDir = fm.temporaryDirectory.appendingPathComponent("ckx-swift-bundle-\(UUID().uuidString)")
        try fm.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmpDir) }

        let prevLib = getenv("DAGGER_LIB_PATH").map { String(cString: $0) }
        let prevHome = getenv("HOME").map { String(cString: $0) }
        defer {
            if let prevLib { setenv("DAGGER_LIB_PATH", prevLib, 1) } else { unsetenv("DAGGER_LIB_PATH") }
            if let prevHome { setenv("HOME", prevHome, 1) } else { unsetenv("HOME") }
        }

        let fakeLib = tmpDir.appendingPathComponent("liblibdagger_ffi.dylib")
        try Data().write(to: fakeLib)
        setenv("DAGGER_LIB_PATH", fakeLib.path, 1)
        setenv("HOME", tmpDir.path, 1)
        XCTAssertEqual(try LibDagger.resolveDefaultLibraryPath(), fakeLib.path)

        unsetenv("DAGGER_LIB_PATH")
        XCTAssertThrowsError(try LibDagger.resolveDefaultLibraryPath()) { error in
            XCTAssertTrue(String(describing: error).contains("https://ckodex-labs.github.io/dagger-stack/"))
        }
    }
}
