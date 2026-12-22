import Foundation

/// All names are resolved against saved records before the first DNS lookup.
/// A failed lookup, including a missing local proxy on another device, is fatal.
struct SSHRoute: Sendable, Equatable {
    let target: Server
    let jumps: [Server]

    init(target: Server, jumps: [Server] = []) {
        self.target = target
        self.jumps = jumps
    }
}

struct JumpFailure: LocalizedError {
    let name: String
    let cause: Error
    var errorDescription: String? { tr("Jump server") + " · " + name + "\n" + cause.localizedDescription }
}

extension ClientStore {
    func route(to target: Server) throws -> SSHRoute {
        try requireCurrent(target)
        var jumps = [Server]()
        var visited = Set<UUID>()
        var endpoints = Set<String>()
        var cached: [Server]?
        func serversByID() throws -> [Server] {
            if let cached { return cached }
            let all = try servers()
            cached = all
            return all
        }
        func visit(_ server: Server) throws {
            guard visited.count < 9, visited.insert(server.id).inserted,
                  endpoints.insert(server.endpoint).inserted else { throw ClientError.jumpLoop }
            #if os(macOS)
            let options = try openSSHOptions(for: server)
            if let digest = server.localProxyDigest, digest != options.proxyDigest {
                throw ClientError.proxyUnavailable
            }
            if options.hasProxy {
                guard server.jumpID == nil else { throw ClientError.proxyUnavailable }
                for spec in try options.jumpSpecs() {
                    var matches = [Server]()
                    for candidate in try serversByID() where spec.matchesAccount(candidate) {
                        let alias = try openSSHOptions(for: candidate).alias
                        if [candidate.host, candidate.name, alias].contains(where: {
                            !$0.isEmpty && $0.caseInsensitiveCompare(spec.host) == .orderedSame
                        }) { matches.append(candidate) }
                    }
                    guard matches.count == 1, let jump = matches.first else {
                        throw JumpFailure(name: spec.host, cause: ClientError.jumpMissing)
                    }
                    try visit(jump)
                }
            }
            #else
            guard server.localProxyDigest == nil else { throw ClientError.proxyUnavailable }
            #endif
            if let id = server.jumpID {
                guard let jump = try serversByID().first(where: { $0.id == id }) else {
                    throw ClientError.jumpMissing
                }
                try visit(jump)
            }
            if server.id != target.id { jumps.append(server) }
        }
        try visit(target)
        return SSHRoute(target: target, jumps: jumps)
    }
}

#if os(macOS)
/// Interpret a small, explicit SSH forwarding grammar. Never evaluate shell text.
struct JumpSpec {
    let host: String
    let user: String?
    let port: Int?

    init(_ value: String, user overrideUser: String? = nil, port overridePort: Int? = nil) throws {
        guard OpenSSHOptions.validJump(Substring(value)) else { throw ClientError.proxyUnsupported }
        let parts = value.split(separator: "@")
        guard let address = parts.last, parts.count == 1 || overrideUser == nil else {
            throw ClientError.proxyUnsupported
        }
        user = parts.count == 2 ? String(parts[0]) : overrideUser
        let suffix: Substring
        if let end = address.firstIndex(of: "]") {
            host = String(address[..<end].dropFirst())
            suffix = address[end...].dropFirst()
        } else if let separator = address.firstIndex(of: ":") {
            host = String(address[..<separator])
            suffix = address[separator...]
        } else {
            host = String(address)
            suffix = ""
        }
        guard suffix.isEmpty || overridePort == nil else { throw ClientError.proxyUnsupported }
        port = suffix.isEmpty ? overridePort : Int(suffix.dropFirst())
    }

    func matchesAccount(_ candidate: Server) -> Bool {
        (port == nil || candidate.port == port) && (user == nil || candidate.user == user)
    }
}

extension OpenSSHOptions {
    var hasProxy: Bool { !proxyCommand.isEmpty || !proxyJump.isEmpty }
    var proxyDigest: String? {
        hasProxy ? fingerprint(Data((proxyJump + "\u{0}" + proxyCommand).utf8)) : nil
    }

    func jumpSpecs() throws -> [JumpSpec] {
        guard invalidField == nil else { throw ClientError.proxyUnsupported }
        if !proxyJump.isEmpty {
            return try proxyJump.split(separator: ",").map { try JumpSpec(String($0)) }
        }
        if proxyCommand.isEmpty { return [] }
        let words = proxyCommand.split(separator: " ").map(String.init)
        guard words.first == "ssh" || words.first == "/usr/bin/ssh" else { throw ClientError.proxyUnsupported }
        var arguments = words.dropFirst()
        var forward = false
        var name: String?
        var port: Int?
        var user: String?
        while let word = arguments.popFirst() {
            switch word {
            case "-W":
                guard !forward, let destination = arguments.popFirst(),
                      ["%h:%p", "[%h]:%p"].contains(destination) else { throw ClientError.proxyUnsupported }
                forward = true
            case "-p", "-l":
                guard let value = arguments.popFirst() else { throw ClientError.proxyUnsupported }
                if word == "-p" {
                    guard port == nil, Self.validPort(value) else { throw ClientError.proxyUnsupported }
                    port = Int(value)
                } else {
                    guard user == nil, Self.token(value, allowing: "-._+") else { throw ClientError.proxyUnsupported }
                    user = value
                }
            default:
                guard name == nil, !word.hasPrefix("-") else { throw ClientError.proxyUnsupported }
                name = word
            }
        }
        guard forward, let name else { throw ClientError.proxyUnsupported }
        return [try JumpSpec(name, user: user, port: port)]
    }
}
#endif
