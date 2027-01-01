import Foundation

public struct CacheKeyBuilder: Sendable, Equatable {
    public static let maxLength = 128

    private var segments: [String] = []

    public init() {}

    public func segment(_ value: String) throws -> CacheKeyBuilder {
        guard !value.isEmpty else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "cache key segment must not be empty"
            )
        }
        try Self.validateCharacters(value)
        var copy = self
        copy.segments.append(value)
        return copy
    }

    public func build() throws -> String {
        guard !segments.isEmpty else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "cache key must contain at least one segment"
            )
        }
        return try Self.validate(segments.joined(separator: ":"))
    }

    public static func validate(_ key: String) throws -> String {
        guard !key.isEmpty else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "cache key must not be empty"
            )
        }
        guard key.utf8.count <= maxLength else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "cache key length \(key.utf8.count) exceeds maximum \(maxLength)"
            )
        }
        try validateCharacters(key)
        return key
    }

    private static func validateCharacters(_ value: String) throws {
        for byte in value.utf8 {
            let allowed = (byte >= 0x61 && byte <= 0x7A) // a-z
                || (byte >= 0x41 && byte <= 0x5A)        // A-Z
                || (byte >= 0x30 && byte <= 0x39)        // 0-9
                || byte == 0x2E                          // .
                || byte == 0x5F                          // _
                || byte == 0x3A                          // :
                || byte == 0x2D                          // -
            if !allowed {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.invalidArg.rawValue,
                    message: "cache key contains invalid byte 0x\(String(byte, radix: 16, uppercase: true)); allowed set is [a-zA-Z0-9._:-]"
                )
            }
        }
    }
}

public struct CacheMountSpec: Sendable, Equatable {
    public let path: String
    public let cacheKey: String
    public let sharing: CacheSharingMode
    public let source: String?
    public let owner: String?

    public init(
        path: String,
        cacheKey: String,
        sharing: CacheSharingMode = .LOCKED,
        source: String? = nil,
        owner: String? = nil
    ) throws {
        self.path = try Self.validateMountPath(path)
        self.cacheKey = try CacheKeyBuilder.validate(cacheKey)
        self.sharing = sharing
        self.source = source
        self.owner = owner
    }

    public static func validateMountPath(_ path: String) throws -> String {
        guard !path.isEmpty else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "cache mount path must not be empty"
            )
        }
        guard path.hasPrefix("/") else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "cache mount path '\(path)' must be an absolute POSIX path"
            )
        }
        for scalar in path.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7F {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.invalidArg.rawValue,
                    message: "cache mount path contains control character U+\(String(scalar.value, radix: 16, uppercase: true))"
                )
            }
        }
        for component in path.split(separator: "/") {
            if component == ".." {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.invalidArg.rawValue,
                    message: "cache mount path '\(path)' must not contain '..' traversal segments"
                )
            }
        }
        return path
    }
}

public enum CachePresets {
    public static func cargoRegistry(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("cargo").segment("registry").segment(scope).build()
        return try CacheMountSpec(path: "/root/.cargo/registry", cacheKey: key, sharing: .LOCKED)
    }

    public static func cargoGit(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("cargo").segment("git").segment(scope).build()
        return try CacheMountSpec(path: "/root/.cargo/git", cacheKey: key, sharing: .LOCKED)
    }

    public static func goMod(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("go").segment("mod").segment(scope).build()
        return try CacheMountSpec(path: "/go/pkg/mod", cacheKey: key, sharing: .LOCKED)
    }

    public static func goBuild(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("go").segment("build").segment(scope).build()
        return try CacheMountSpec(path: "/root/.cache/go-build", cacheKey: key, sharing: .SHARED)
    }

    public static func zigGlobal(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("zig").segment("global").segment(scope).build()
        return try CacheMountSpec(path: "/root/.cache/zig", cacheKey: key, sharing: .LOCKED)
    }

    public static func dotnetNuget(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("dotnet").segment("nuget").segment(scope).build()
        return try CacheMountSpec(path: "/root/.nuget/packages", cacheKey: key, sharing: .LOCKED)
    }

    public static func swiftPm(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("swift").segment("pm").segment(scope).build()
        return try CacheMountSpec(path: "/root/.cache/org.swift.swiftpm", cacheKey: key, sharing: .LOCKED)
    }

    public static func pip(scope: String = "default") throws -> CacheMountSpec {
        let key = try CacheKeyBuilder().segment("pip").segment("cache").segment(scope).build()
        return try CacheMountSpec(path: "/root/.cache/pip", cacheKey: key, sharing: .LOCKED)
    }
}

/// Parses a `DAGGER_SESSION_PORT` value (`1..=65535`) into a strict loopback HTTP session URI.
public func parseSessionPortUri(_ raw: String) throws -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
          trimmed.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
          let port = UInt16(trimmed),
          port > 0
    else {
        throw DaggerError.abiError(
            code: DaggerStatusCode.invalidArg.rawValue,
            message: "invalid DAGGER_SESSION_PORT '\(trimmed)': expected integer 1..=65535"
        )
    }
    return "http://127.0.0.1:\(port)/query"
}
