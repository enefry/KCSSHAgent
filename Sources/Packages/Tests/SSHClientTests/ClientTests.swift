import Testing
import Foundation
import CryptoKit
import Synchronization
import SSHProtocolKit
import SecretKit
@testable import VaultKit
@testable import SSHClient

private final class MemoryVaultStorage: VaultStorage {
    private let rows = Mutex([VaultKit.Collection: [String: Data]]())

    func list(_ collection: VaultKit.Collection) -> [String: Data] {
        rows.withLock { $0[collection] ?? [:] }
    }

    func read(_ collection: VaultKit.Collection, _ id: String) -> Data? {
        rows.withLock { $0[collection]?[id] }
    }

    func put(_ collection: VaultKit.Collection, _ id: String, _ value: Data, replacing: Data?) throws {
        try rows.withLock {
            guard $0[collection]?[id] == replacing else { throw VaultError.conflict }
            $0[collection, default: [:]][id] = value
        }
    }

    func remove(_ collection: VaultKit.Collection, _ id: String) {
        rows.withLock { $0[collection]?[id] = nil }
    }

    func syncToPeer(_ peer: MemoryVaultStorage) {
        let synced = rows.withLock { store in
            store.filter { $0.key.sync }
        }
        peer.rows.withLock { target in
            for (kind, items) in synced { target[kind] = items }
        }
    }
}

struct ClientTests {
    @Test func passwordInputCharacters() {
        #expect(PasswordInputCheck.findings("").isEmpty)
        #expect(PasswordInputCheck.findings("aZ0123") == [.alphanumeric])
        #expect(PasswordInputCheck.findings("ab'!-") == [.punctuation])
        #expect(PasswordInputCheck.findings("ab１２３") == [.unicode])
        #expect(PasswordInputCheck.findings("a\u{200B}b") == [.whitespace, .unicode])
        #expect(PasswordInputCheck.findings(" a!，\n") == [.whitespace, .unicode, .punctuation])
    }

    @Test func identityAndPasswordScope() throws {
        var server = Server(host: "test.invalid", user: "user", key: "default")
        let saved = server.credentialID
        let host = server.trustID
        #expect(server.chosenKey(local: "local") == "local")
        #expect(server.chosenKey(local: nil) == "default")
        server.name = "New label"
        #expect(server.credentialID == saved)
        server.user = "other"
        #expect(server.credentialID != saved)
        #expect(server.trustID == host)
        server.user = "user"
        server.port = 2200
        #expect(server.trustID != host)
        #expect(server.credentialID != saved)
        server.port = 0
        #expect(throws: ClientError.invalid) { try server.checked() }
        server.port = 22
        server.host = "a\u{0}b"
        #expect(throws: ClientError.invalid) { try server.checked() }
        #expect(Server.normalizeHost(" [2001:db8::1] \n") == "2001:db8::1")
        let v6 = try Server(host: Server.normalizeHost("[2001:db8::1]"), user: "root").checked()
        #expect(v6.address == "root@[2001:db8::1]:22")
        #expect(throws: ClientError.invalid) {
            try Server(host: "[2001:db8::1]", user: "root").checked()
        }
        #expect(throws: ClientError.invalid) {
            try Server(host: "example.invalid:2222", user: "root").checked()
        }
    }

    #if os(macOS)
    @Test func hostProofStopsAtNewKeysAndChecksNegotiatedHost() throws {
        let host = Data("fixture key".utf8)
        let signature = Data("signature".utf8)
        let banner = Data("notice\r\nSSH-2.0-fixture\r\n".utf8)
        func packet(_ type: UInt8, _ fields: [Data]) -> Data {
            let body = fields.reduce(Data([4, type])) { $0 + $1.framed }
            return (body + Data(repeating: 0, count: 4)).framed
        }
        let prefix = banner + packet(20, []) + packet(31, [Data([1]), Data([2])])
        for message: UInt8 in [31, 33] {
            let reply = packet(message, [host, Data([3]), signature])
            let proof = try #require(try HandshakeCapture.decode(prefix + reply, hostKey: host))
            #expect(proof.key == host && proof.signature == signature)
            #expect(try HandshakeCapture.decode(prefix + reply, hostKey: Data([4])) == nil)
            #expect(try HandshakeCapture.decode(prefix + packet(21, []) + reply, hostKey: host) == nil)
            for count in 0..<reply.count {
                let truncated = prefix + reply.prefix(count)
                #expect((try? HandshakeCapture.decode(truncated, hostKey: host)) == nil)
            }
        }
        #expect(try HandshakeCapture.decode(banner + Data([0, 0, 0, 1, 255]), hostKey: host) == nil)
    }
    #endif

    @Test func truncatedAgentResponse() {
        #expect(throws: ClientError.agent) {
            try SSHBlob.signature(Data([0,0,0,9,1]), for: Data())
        }
    }

    @MainActor @Test func independentPrompts() async throws {
        let queue = Prompts()
        let first = Task { try await queue.ask(.password, "first") }
        while queue.requests.isEmpty { await Task.yield() }
        let second = Task { try await queue.ask(.password, "second") }
        while queue.requests.count < 2 { await Task.yield() }
        first.cancel()
        _ = await first.result
        #expect(queue.requests.count == 1)
        let request = try #require(queue.requests.first)
        #expect(request.text == "second")
        queue.finish(request.id, "value")
        #expect(try await second.value == "value")

        let trust = Task { try await queue.ask(.trust, "host") }
        while queue.requests.isEmpty { await Task.yield() }
        let vault = Task { try await queue.ask(.vault, "vault") }
        while queue.requests.count < 2 { await Task.yield() }
        queue.cancelSecrets()
        await #expect(throws: CancellationError.self) { _ = try await vault.value }
        #expect(queue.requests.count == 1 && queue.requests.first?.kind == .trust)
        queue.cancelAll()
        await #expect(throws: CancellationError.self) { _ = try await trust.value }
        #expect(queue.requests.isEmpty)
    }

    @MainActor @Test(arguments: [VaultAlgorithm.p384, .ed25519])
    func vaultTerminalEnablesAndSignsWithSinglePrompt(algorithm: VaultAlgorithm) async throws {
        let macStorage = MemoryVaultStorage()
        let phoneStorage = MemoryVaultStorage()
        let macVault = VaultStore(storage: macStorage)
        let masterPassword = "correct-horse-battery-staple"
        try await macVault.perform(.initialize(masterPassword))
        try await macVault.perform(.create("Test Key", "", "", algorithm), password: masterPassword)
        macStorage.syncToPeer(phoneStorage)

        let phoneVault = VaultStore(storage: phoneStorage)
        await phoneVault.reloadSecrets()
        let entry = try #require(phoneVault.snapshot.entries.first)
        #expect(!entry.enabled)

        let blob = OpenSSHPublicKeyWriter().data(secret: entry.secret)
        let identity = Identity(name: entry.secret.name, blob: blob)
        let server = Server(host: "host.invalid", user: "deploy")
        let challenge = Data("ssh-userauth-challenge".utf8)

        var promptsSeen = [String]()
        await #expect(throws: VaultError.password) {
            _ = try await KeyProvider.signWithVault(phoneVault, data: challenge, identity: identity, server: server) { reason in
                promptsSeen.append(reason)
                return "wrong-password-12345"
            }
        }
        #expect(promptsSeen.count == 1)
        #expect(try #require(phoneVault.snapshot.entries.first).enabled == false)

        promptsSeen.removeAll()
        let firstSig = try await KeyProvider.signWithVault(phoneVault, data: challenge, identity: identity, server: server) { reason in
            promptsSeen.append(reason)
            return masterPassword
        }
        #expect(promptsSeen.count == 1)
        #expect(promptsSeen.first?.contains(identity.id) == true)
        #expect(try #require(phoneVault.snapshot.entries.first).enabled == true)
        #expect(!firstSig.isEmpty)

        promptsSeen.removeAll()
        let secondSig = try await KeyProvider.signWithVault(phoneVault, data: challenge, identity: identity, server: server) { reason in
            promptsSeen.append(reason)
            return masterPassword
        }
        #expect(promptsSeen.count == 1)
        #expect(promptsSeen.first == server.address + "\n" + identity.id)
        #expect(!secondSig.isEmpty)

        await #expect(throws: VaultError.revoked) {
            _ = try await KeyProvider.signWithVault(phoneVault, data: challenge, identity: identity, server: server) { _ in
                phoneVault.lock()
                return masterPassword
            }
        }
    }

    #if os(macOS)
    struct TestKey: Secret {
        let id = UUID()
        let name = "fixture"
        let publicKey: Data
        let attributes: Attributes
    }

    private static let fixture = ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"]

    @Test(.enabled(if: fixture != nil), arguments: ["offer", "disconnect", "signing", "signed", "password"])
    func authenticationFailureStage(_ stage: String) async throws {
        let signingKey = Curve25519.Signing.PrivateKey()
        let key = TestKey(publicKey: signingKey.publicKey.rawRepresentation,
                          attributes: Attributes(keyType: .ed25519, authentication: .presenceRequired))
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: try #require(Self.fixture))
        let useKey = stage == "signing" || stage == "signed"
        peer.arguments = [useKey ? blob.base64EncodedString() : "password"] +
            (stage == "disconnect" ? [] : ["--report-rejection"])
        let pipe = Pipe()
        peer.standardOutput = pipe
        peer.standardError = Pipe()
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let line = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try #require(line.count == 2)
        let server = Server(host: "127.0.0.1", port: try #require(Int(line[0])), user: "fixture",
                            key: stage == "offer" ? "different-default" : fingerprint(blob))
        let signatures = Mutex(0)
        let transport = Transport(route: SSHRoute(target: server), output: { _ in }) { _, host in
            guard fingerprint(host) == line[1] else { throw ClientError.hostChanged }
            if stage == "password" { return .password(Data("rejected-test-only".utf8)) }
            return .key(blob) { message, _ in
                signatures.withLock { $0 += 1 }
                if stage == "signing" { throw ClientError.agentRefused }
                return try signingKey.signature(for: message)
            }
        }
        defer { transport.stop() }
        let message = await withCheckedContinuation { continuation in
            transport.start(ready: { Issue.record("Unexpected login") },
                            ended: { continuation.resume(returning: $0) })
        }
        #expect(message.contains(server.address))
        #expect(!message.contains("rejected-test-only"))
        #expect(!message.contains(blob.base64EncodedString()))
        #expect(message.contains(fingerprint(blob)) == (stage != "password"))
        #expect(signatures.withLock { $0 } == (useKey ? 1 : 0))
        #expect(message.contains(tr("No local signing approval was requested.")) == (stage == "offer" || stage == "disconnect"))
        switch stage {
        case "offer":
            #expect(message.contains(tr("The server rejected this public key for this user. Check the username and selected key.")))
            #expect(message.contains(tr("This device only")))
            #expect(message.contains("libssh2 (-18)"))
        case "disconnect":
            #expect(message.contains(tr("Public key authentication failed before signing.")))
            #expect(message.contains(tr("No SSH authentication reply.")))
            #expect(message.contains("libssh2 (-19)"))
        case "signing":
            #expect(message.contains(ClientError.agentRefused.localizedDescription))
            #expect(!message.contains("libssh2"))
        case "signed":
            #expect(message.contains(tr("SSH authentication failed after signing.")))
            #expect(message.contains("SSH_MSG_USERAUTH_FAILURE"))
            #expect(message.contains(tr("Default key")))
        default:
            #expect(message.contains(tr("SSH password authentication failed.")))
            #expect(message.contains("libssh2 (-18)"))
        }
    }

    @Test(.enabled(if: fixture != nil),
          arguments: ["password", "ed25519", "jump-ed25519", "p384", "paused", "immediate-close", "slow-approval"])
    func loopback(method: String) async throws {
        let ed = Curve25519.Signing.PrivateKey()
        let ec = P384.Signing.PrivateKey()
        let viaJump = method == "jump-ed25519"
        let usesEd25519 = method == "ed25519" || viaJump || method == "slow-approval"
        let key = TestKey(publicKey: usesEd25519 ? ed.publicKey.rawRepresentation : ec.publicKey.x963Representation,
                          attributes: Attributes(keyType: usesEd25519 ? .ed25519 : .ecdsa384,
                                                 authentication: .presenceRequired))
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: try #require(Self.fixture))
        let usesPassword = method == "password" || method == "paused" || method == "immediate-close"
        var arguments = [usesPassword ? "password" : blob.base64EncodedString()]
        if viaJump { arguments.append("--jump") }
        if method == "immediate-close" { arguments.append("--close-immediately") }
        if method == "slow-approval" { arguments.append("--slow-auth") }
        peer.arguments = arguments
        let pipe = Pipe()
        peer.standardOutput = pipe
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let line = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try #require(line.count == (viaJump ? 4 : 2))
        let server = Server(host: "127.0.0.1", port: try #require(Int(line[0])), user: "fixture")
        let route: SSHRoute
        if viaJump {
            let target = Server(host: "127.0.0.1", port: try #require(Int(line[2])), user: "target", jumpID: server.id)
            route = SSHRoute(target: target, jumps: [server])
        } else {
            route = SSHRoute(target: server)
        }
        let priorities = Mutex([(TaskPriority, qos_class_t)]())
        let received = Mutex(Data())
        let paused = Mutex(method == "paused")
        let transport = Transport(route: route, output: { data in received.withLock { $0.append(data) } },
                                  outputPaused: { paused.withLock { $0 } }) { hop, host in
            priorities.withLock { $0.append((Task.currentPriority, qos_class_self())) }
            guard fingerprint(host) == line[hop.id == server.id ? 1 : 3] else { throw ClientError.hostChanged }
            if usesPassword { return .password(Data("fixture-only".utf8)) }
            return .key(blob) { message, proof in
                #if os(macOS)
                let proof = try #require(proof)
                #expect(proof.key == host)
                var auth = SSHBlob(message)
                let id = try auth.field()
                let bind = Data([27]) + Data("session-bind@openssh.com".utf8).framed
                    + host.framed + id.framed + proof.signature.framed + Data([0])
                let parsed = try SSHAgentInputParser().parse(data: bind.framed)
                guard case .protocolExtension(.openSSH(.sessionBind(let verified))) = parsed,
                      verified.hostKey == host, verified.sessionID == id else { throw ClientError.login }
                #endif
                if method == "slow-approval" {
                    // Exceed libssh2's 20s network API timeout to prove user approval wait is excluded.
                    try await Task.sleep(for: .milliseconds(20_500))
                }
                priorities.withLock { $0.append((Task.currentPriority, qos_class_self())) }
                let raw = try usesEd25519 ? ed.signature(for: message) : ec.signature(for: message).rawRepresentation
                return try SSHBlob.signature(OpenSSHSignatureWriter().data(secret: key, signature: raw), for: blob)
            }
        }
        defer { transport.stop() }
        let result = await withCheckedContinuation { continuation in
            transport.start {
                transport.requestProbe()
                transport.resize(columns: 98, rows: 32)
                transport.send(Data("测试\r".utf8))
                if method == "paused" {
                    DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(200)) {
                        #expect(received.withLock { $0.isEmpty })
                        paused.withLock { $0 = false }
                    }
                }
            } ended: { reason in continuation.resume(returning: reason) }
        }
        #expect(received.withLock { $0 } == Data("ready:测试\r".utf8), "Session ended: \(result)")
        #expect(result == tr("Disconnected"))
        let observed = priorities.withLock { $0 }
        let callbacksPerHop = usesPassword ? 1 : 2
        #expect(observed.count == (route.jumps.count + 1) * callbacksPerHop)
        for (priority, qos) in observed {
            #expect(priority >= .userInitiated)
            #expect(qos == QOS_CLASS_USER_INITIATED || qos == QOS_CLASS_USER_INTERACTIVE)
        }
    }

    @Test(.enabled(if: fixture != nil))
    func stopInterruptsPendingAuthenticationImmediately() async throws {
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: try #require(Self.fixture))
        peer.arguments = ["password"]
        let pipe = Pipe()
        peer.standardOutput = pipe
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let line = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try #require(line.count == 2)
        let server = Server(host: "127.0.0.1", port: try #require(Int(line[0])), user: "fixture")
        let (enteredStream, enteredSink) = AsyncStream<Void>.makeStream()
        let (endedStream, endedSink) = AsyncStream<Void>.makeStream()
        let transport = Transport(route: SSHRoute(target: server), output: { _ in }) { _, _ in
            enteredSink.yield(())
            try await Task.sleep(for: .seconds(60))
            return .password(Data("fixture-only".utf8))
        }
        transport.start(ready: {}, ended: { _ in endedSink.yield(()) })
        var enteredIterator = enteredStream.makeAsyncIterator()
        _ = await enteredIterator.next()
        let stopStart = ContinuousClock.now
        transport.stop()
        var endedIterator = endedStream.makeAsyncIterator()
        _ = await endedIterator.next()
        #expect(stopStart.duration(to: .now) < .milliseconds(500))
    }
    #endif
}
