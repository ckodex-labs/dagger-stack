import Foundation

public struct GraphQlErrorLocation: Sendable, Equatable {
    public let line: UInt32
    public let column: UInt32

    public init(line: UInt32, column: UInt32) {
        self.line = line
        self.column = column
    }
}

public enum GraphQlPathSegment: Sendable, Equatable {
    case field(String)
    case index(UInt32)
}

public struct GraphQlExecError: Sendable, Equatable {
    public let cmd: [String]
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(cmd: [String], exitCode: Int32, stdout: String, stderr: String) {
        self.cmd = cmd
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

public enum GraphQlExtension: Sendable, Equatable {
    case execError(GraphQlExecError)
    case other(kind: String?)
}

public struct GraphQlErrorMessage: Sendable, Equatable {
    public let message: String
    public let locations: [GraphQlErrorLocation]
    public let path: [GraphQlPathSegment]
    public let extensions: GraphQlExtension?

    public init(
        message: String,
        locations: [GraphQlErrorLocation] = [],
        path: [GraphQlPathSegment] = [],
        extensions: GraphQlExtension? = nil
    ) {
        self.message = message
        self.locations = locations
        self.path = path
        self.extensions = extensions
    }
}

public struct GraphQlDomainError: Swift.Error, Sendable, Equatable, CustomStringConvertible {
    public let message: String
    public let errors: [GraphQlErrorMessage]

    public var execError: GraphQlExecError? {
        for err in errors {
            if case let .execError(exec) = err.extensions {
                return exec
            }
        }
        return nil
    }

    public init(message: String, errors: [GraphQlErrorMessage]) {
        self.message = message
        self.errors = errors
    }

    public var description: String {
        "GraphQlDomainError(\(message), count=\(errors.count))"
    }
}

public func parseGraphQlErrors(from json: String) -> [GraphQlErrorMessage] {
    guard let data = json.data(using: .utf8),
          let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let rawErrors = root["errors"] as? [Any]
    else {
        return []
    }

    var parsed: [GraphQlErrorMessage] = []
    parsed.reserveCapacity(rawErrors.count)

    for entry in rawErrors {
        guard let obj = entry as? [String: Any] else { continue }
        let message = (obj["message"] as? String) ?? ""

        var locations: [GraphQlErrorLocation] = []
        if let rawLocs = obj["locations"] as? [[String: Any]] {
            locations.reserveCapacity(rawLocs.count)
            for loc in rawLocs {
                let line = uint32Value(loc["line"]) ?? 0
                let col = uint32Value(loc["column"]) ?? 0
                locations.append(GraphQlErrorLocation(line: line, column: col))
            }
        }

        var path: [GraphQlPathSegment] = []
        if let rawPath = obj["path"] as? [Any] {
            path.reserveCapacity(rawPath.count)
            for seg in rawPath {
                if let str = seg as? String {
                    path.append(.field(str))
                } else if let idx = uint32Value(seg) {
                    path.append(.index(idx))
                }
            }
        }

        var extensions: GraphQlExtension?
        if let ext = obj["extensions"] as? [String: Any] {
            let kind = ext["_type"] as? String
            let isExec = kind == "EXEC_ERROR" || ext["exitCode"] != nil
            if isExec {
                let cmd = (ext["cmd"] as? [Any])?.compactMap { $0 as? String } ?? []
                let exitCode = int32Value(ext["exitCode"]) ?? 0
                let stdout = (ext["stdout"] as? String) ?? ""
                let stderr = (ext["stderr"] as? String) ?? ""
                extensions = .execError(GraphQlExecError(
                    cmd: cmd,
                    exitCode: exitCode,
                    stdout: stdout,
                    stderr: stderr
                ))
            } else {
                extensions = .other(kind: kind)
            }
        }

        parsed.append(GraphQlErrorMessage(
            message: message,
            locations: locations,
            path: path,
            extensions: extensions
        ))
    }

    return parsed
}

private func uint32Value(_ any: Any?) -> UInt32? {
    if let n = any as? NSNumber {
        guard CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let v = n.int64Value
        guard v >= 0 && v <= Int64(UInt32.max) else { return nil }
        return UInt32(v)
    }
    return nil
}

private func int32Value(_ any: Any?) -> Int32? {
    if let n = any as? NSNumber {
        guard CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let v = n.int64Value
        guard v >= Int64(Int32.min) && v <= Int64(Int32.max) else { return nil }
        return Int32(v)
    }
    return nil
}
