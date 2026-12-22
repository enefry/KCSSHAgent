import Foundation
import Testing
import SecretKit
import CryptoKit
import LocalAuthentication
@testable import CertificateKit
import SSHProtocolKit
@testable import VaultKit
@testable import SecretAgentKit
@testable import SSHClient

@Suite @MainActor struct VaultSigningTests {
    @Test(arguments: [false, true])
    func tenIndependentAgentSignatures(sshLogin: Bool) async throws {
        let vault = VaultStore(storage: EphemeralStorage())
        let password = "ephemeral example only"
        try await vault.perform(.initialize(password))
        try await vault.perform(.create("name", "test public note", "test secret note", .p384), password: password)
        let key = try #require(vault.secrets.first)
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let list = SecretStoreList()
        list.add(store: vault)
        let certs = CertificateStore()
        let host = Curve25519.Signing.PrivateKey()
        let hostBlob = "ssh-ed25519".lengthAndData + host.publicKey.rawRepresentation.lengthAndData
        let algorithm = "ecdsa-sha2-nistp384"
        let tool = sshLogin ? "ssh" : "ssh-keygen"
        let target: SigningRequestTarget = sshLogin
            ? .connection(.init(username: "git", hasSignature: true, publicKeyAlgorithm: algorithm, publicKey: blob,
                                hostKey: hostBlob, host: nil, verified: true))
            : .signature(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data()))
        func source(_ pid: Int32) -> SigningRequestProvenance {
            var trace = SigningRequestProvenance(root: .init(pid: pid, processName: tool, appName: nil,
                iconURL: nil, path: "/usr/bin/" + tool, validSignature: true, parentPID: 42, signingIdentity: "apple:" + tool))
            trace.chain.append(.init(pid: 42, processName: "Test", appName: "Test", iconURL: nil, path: "/Test.app",
                validSignature: true, parentPID: nil, signingIdentity: "team:Test"))
            return trace
        }
        let request = SignatureRequest(secret: AnySecret(key), provenance: source(43), target: target)
        let reference = try #require(PolicyRequest(request).key)
        #expect(reference.id.storageKey == "vault:" + key.id)
        #expect(reference.fingerprint == key.fingerprint)
        var rule = AuthorizationRule(request)
        rule.minutes = 15
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [rule])
        var prompts = 0
        vault.requestPassword = { _ in prompts += 1; return password }
        handler.challenge = { _, context, reason in
            try await vault.preparePassword(for: key, context: context, reason: reason)
        }
        handler.onLock = { vault.lock() }
        handler.onInvalidate = { vault.invalidate($0) }
        let parser = SSHAgentInputParser()
        let tasks = try (0..<10).map { i in
            let peer = source(Int32(i + 100))
            let agent = Agent(storeList: list, certificateStore: certs, authenticationHandler: handler)
            let payload: Data
            let binding: SSHAgent.Request?
            if sshLogin {
                // Each socket gets a different session and its own signed binding.
                let session = Data(SHA256.hash(data: Data([UInt8(i)])))
                let signature = try "ssh-ed25519".lengthAndData + host.signature(for: session).lengthAndData
                var extensionFrame = Data([27]) + "session-bind@openssh.com".lengthAndData + hostBlob.lengthAndData
                extensionFrame += session.lengthAndData + signature.lengthAndData + Data([0])
                binding = try parser.parse(data: extensionFrame.lengthAndData)
                let hostbound = i.isMultiple(of: 2)
                let method = hostbound ? "publickey-hostbound-v00@openssh.com" : "publickey"
                var auth = session.lengthAndData + Data([50]) + "git".lengthAndData + "ssh-connection".lengthAndData
                auth += method.lengthAndData + Data([1]) + algorithm.lengthAndData + blob.lengthAndData
                if hostbound { auth += hostBlob.lengthAndData }
                payload = auth
            } else {
                binding = nil
                payload = Data("SSHSIG".utf8) + "git".lengthAndData + Data().lengthAndData +
                    "sha512".lengthAndData + Data(repeating: UInt8(i), count: 64).lengthAndData
            }
            let frame = Data([13]) + blob.lengthAndData + payload.lengthAndData + Data(repeating: 0, count: 4)
            let request = try parser.parse(data: frame.lengthAndData)
            return Task {
                if let binding {
                    let success = await agent.handle(request: binding, provenance: peer, hosts: nil)
                    try #require(success.last == 6)
                }
                let identities = await agent.handle(request: .requestIdentities, provenance: peer, hosts: nil)
                #expect(identities.range(of: Data("note".utf8)) == nil)
                let response = await agent.handle(request: request, provenance: peer, hosts: nil)
                let body = try OpenSSHReader(data: response).readNextChunkAsSubReader()
                #expect(try body.readNextBytes(as: UInt8.self) == 14)
                let wrapper = try body.readNextChunkAsSubReader()
                #expect(try wrapper.readNextChunkAsString() == "ecdsa-sha2-nistp384")
                let rs = try wrapper.readNextChunkAsSubReader()
                func integer() throws -> Data {
                    let bytes = try rs.readNextChunk().drop(while: { $0 == 0 })
                    guard bytes.count <= 48 else { throw VaultError.invalid }
                    return Data(repeating: 0, count: 48 - bytes.count) + bytes
                }
                let raw = try integer() + integer()
                let signature = try P384.Signing.ECDSASignature(rawRepresentation: raw)
                let verifier = try P384.Signing.PublicKey(x963Representation: key.publicKey)
                #expect(verifier.isValidSignature(signature, for: payload))
                return raw
            }
        }
        var results = Set<Data>()
        for task in tasks { results.insert(try await task.value) }
        #expect(results.count == 10)
        #expect(prompts == 1)
        #expect(handler.uses == 10)
        #expect(handler.reuses == 9)
        #expect(handler.grants[rule.scope]?.uses == 10)
        #expect(handler.activity.allSatisfy { $0.rule.scope == rule.scope })
        handler.lock()
        #expect(handler.grants.isEmpty)
    }
}

extension VaultSigningTests {
    @Test func remotePasswordChangeKeepsPublishedKeys() async throws {
        try await checkPasswordChange(hardware: false)
    }

    @Test(.enabled(if: SecureEnclave.isAvailable))
    func remotePasswordChangeKeepsDeviceUnlock() async throws {
        try await checkPasswordChange(hardware: true)
    }

    private func checkPasswordChange(hardware: Bool) async throws {
        let source = EphemeralStorage(), local = EphemeralStorage()
        let alice = VaultRepository(storage: source), bob = VaultStore(storage: local)
        let old = "old test password", new = "new test password"
        let master = SymmetricKey(size: .bits256)
        let h = try await Task.detached { try VaultHeader.create(master, password: old).envelope }.value
        try source.put(.header, h.account, h.bytes, replacing: nil)
        for algorithm in VaultAlgorithm.allCases {
            try await alice.create(master, expected: h.bytes.digest, name: algorithm.name,
                                   note: "", secretNote: "", algorithm: algorithm)
        }
        for collection in VaultKit.Collection.allCases where collection.sync {
            for (id, bytes) in source.list(collection) { try local.put(collection, id, bytes, replacing: nil) }
        }
        await bob.reloadSecrets()
        #expect(bob.secrets.isEmpty)
        let keys = bob.snapshot.entries.map(\.secret)
        try await bob.perform(.enable(keys), password: old)
        let key = try #require(keys.first)
        let index = local.list(.index)
        let anchor = local.read(.anchor, h.account)
        if hardware {
            // Ephemeral SEP key without user-presence UI, as in DeviceWrapTests.
            let device = try SecureEnclave.P256.KeyAgreement.PrivateKey()
            let wrap = try DeviceWrap.seal(master: master, header: h, mode: .userPresence, key: device)
            try local.put(.device, h.account, JSONEncoder().encode(wrap), replacing: nil)
            await bob.reloadSecrets()
        }
        let stores = SecretStoreList()
        stores.add(store: bob)
        let directory = try makeDirectory("rewrap")
        defer { try? FileManager.default.removeItem(at: directory) }
        func publish() throws -> Set<Data> {
            let writer = PublicKeyFileStoreController(publicKeysURL: directory, certificatesURL: directory)
            try writer.generatePublicKeys(for: stores.allSecrets, clear: true)
            let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            return try Set(files.map { try Data(contentsOf: $0) })
        }
        let files = try publish()
        #expect(files.count == keys.count)
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        let agent = Agent(storeList: stores, certificateStore: .init(), authenticationHandler: handler)
        let request = SSHAgent.Request.signRequest(.init(keyBlob: OpenSSHPublicKeyWriter().data(secret: key),
                                                        dataToSign: .init(raw: Data([1]), decoded: nil)))
        let generation = handler.generation
        bob.onInvalidated = { [weak handler] in handler?.lock() }
        handler.onInvalidate = { [weak bob] in bob?.invalidate($0) }
        var password = old
        var prompts = 0
        bob.requestPassword = { _ in prompts += 1; return password }
        handler.challenge = { _, context, reason in
            context.interactionNotAllowed = true
            if hardware { return true }
            return try await bob.preparePassword(for: key, context: context, reason: reason)
        }
        try await alice.changePassword(expected: h.bytes.digest, old: old, new: new)
        let next = try #require(source.read(.header, h.account))
        try local.put(.header, h.account, next, replacing: h.bytes)
        await bob.reloadSecrets()
        #expect(handler.generation != generation)
        #expect(bob.secrets == keys)
        #expect(try publish() == files)
        #expect(local.list(.index) == index)
        #expect(local.read(.anchor, h.account) == anchor)
        let identities = await agent.handle(request: .requestIdentities, provenance: .test, hosts: nil)
        #expect(identities.range(of: key.publicKey) != nil)
        #expect(handler.confirmations == 0)
        if !hardware {
            #expect(await agent.handle(request: request, provenance: .test, hosts: nil).last == 5)
            #expect(prompts == 1)
            #expect(local.read(.anchor, h.account) == anchor)
            password = new
        }
        let result = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(result[4] == SSHAgent.Response.agentSignResponse.rawValue)
        #expect(prompts == (hardware ? 0 : 2))
        #expect(local.read(.anchor, h.account) == Data.be(UInt64(2)) + next.digest)
        let restarted = VaultStore(storage: local)
        await restarted.reloadSecrets()
        #expect(restarted.secrets == keys)
        #expect(restarted.snapshot.mode == (hardware ? .userPresence : .password))
    }

    private func makeDirectory(_ name: String) throws -> URL {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        // Keep Unix socket paths short and never take over a previous run's directory.
        let parent = root.appending(path: ".noindex/tmp")
        let directory = parent.appending(path: "\(name)-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        return directory
    }

    @Test func previousAgentDirectoryDoesNotBlockReruns() throws {
        let previous = try makeDirectory("agent-test")
        defer { try? FileManager.default.removeItem(at: previous) }
        let marker = previous.appending(path: "keep")
        try Data([42]).write(to: marker)
        let current = try makeDirectory("agent-test")
        defer { try? FileManager.default.removeItem(at: current) }
        #expect(current != previous)
        #expect(try Data(contentsOf: marker) == Data([42]))
    }

    @Test(arguments: [false, true])
    func cleanupKeepsUnrelatedFilesAndLinks(linkedParent: Bool) throws {
        let root = try makeDirectory("public file test")
        let manager = FileManager.default
        defer { try? manager.removeItem(at: root) }
        let parent = root.appending(path: "parent")
        let alias = root.appending(path: "alias")
        try manager.createDirectory(at: parent, withIntermediateDirectories: false)
        try manager.createSymbolicLink(at: alias, withDestinationURL: parent)
        let directory = (linkedParent ? alias : parent).appending(path: "PublicKeys")
        try manager.createDirectory(at: directory, withIntermediateDirectories: false)
        let other = directory.appending(path: "personal.pub")
        try Data("unchanged".utf8).write(to: other)
        let link = directory.appending(path: String(repeating: "f", count: 32) + ".pub")
        try manager.createSymbolicLink(at: link, withDestinationURL: other)
        let store = PublicKeyFileStoreController(publicKeysURL: directory, certificatesURL: directory)
        let record = try SSHKeyRecord.create(vault: .random16(), master: .init(size: .bits256),
                                             name: "alias", note: "public", secretNote: "private")
        try store.generatePublicKeys(for: [AnySecret(record.secret)], clear: true)
        let files = try manager.contentsOfDirectory(atPath: directory.path)
        let name = try #require(files.first { $0 != link.lastPathComponent && $0 != other.lastPathComponent })
        let url = directory.appending(path: name)
        #expect(try Data(contentsOf: url) == Data((record.secret.openSSH + "\n").utf8))
        try store.generatePublicKeys(for: [], clear: true)
        #expect(!manager.fileExists(atPath: url.path))
        #expect(try manager.destinationOfSymbolicLink(atPath: link.path) == other.path)
        #expect(try Data(contentsOf: other) == Data("unchanged".utf8))
    }
}


extension VaultSigningTests {
    /// System OpenSSH talks to a private test socket. No account, network, or production Keychain is used.
    private func withLocalAgent(name: String, algorithm: VaultAlgorithm, login: Bool = false,
                                run: (Client, VaultSecret) async throws -> Void) async throws {
        let directory = try makeDirectory(name)
        let manager = FileManager.default
        defer { try? manager.removeItem(at: directory) }
        let socket = directory.appending(path: "test.sock").path
        let vault = VaultStore(storage: EphemeralStorage())
        let password = "test password only"
        try await vault.perform(.initialize(password))
        try await vault.perform(.create("alias", "note", "private", algorithm), password: password)
        let key = try #require(vault.secrets.first)
        let file = directory.appending(path: "key.pub")
        try Data((key.openSSH + "\n").utf8).write(to: file)
        let list = SecretStoreList()
        list.add(store: vault)
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        vault.requestPassword = { _ in password }
        handler.challenge = { _, context, reason in
            try await vault.preparePassword(for: key, context: context, reason: reason)
        }
        let controller = try SocketController(path: socket)
        let service = Task {
            for await session in controller.sessions {
                let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: handler)
                let parser = SSHAgentInputParser()
                for await data in session.messages {
                    let request = try parser.parse(data: data)
                    await agent.handle(request: request, session: session, hosts: nil)
                }
            }
        }
        defer { service.cancel() }
        try await run(Client(directory: directory, socket: socket), key)
        #expect(handler.uses == 1)
        #expect(handler.confirmations == 1)
        let scope = try #require(handler.activity.first?.rule.scope)
        if login {
            #expect(scope.operation.hasPrefix("SSH fixture @ SHA256:"))
            // A SwiftPM test runner is not a signed KCSSH application.
            #expect(!scope.reusable)
        } else { #expect(scope.operation == "SSHSIG · git") }
    }

    private struct Client {
        let directory: URL
        let socket: String
        var publicKey: String { directory.appending(path: "key.pub").path }

        // No inherited agent socket, user signing key, Git config, credential helper or hooks.
        @MainActor func run(_ tool: String, _ arguments: [String], input: String = "") async throws -> String {
            let process = Process()
            process.currentDirectoryURL = directory
            process.executableURL = URL(filePath: "/usr/bin/" + tool)
            process.environment = [
                "SSH_AUTH_SOCK": socket, "SSH_ASKPASS_REQUIRE": "never", "HOME": directory.path,
                "PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CEILING_DIRECTORIES": directory.deletingLastPathComponent().path
            ]
            process.arguments = arguments
            let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
            process.standardInput = stdin
            process.standardOutput = stdout
            process.standardError = stderr
            try process.run()
            defer { if process.isRunning { process.terminate() } }
            try stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8))
            try stdin.fileHandleForWriting.close()
            let end = ContinuousClock.now.advanced(by: .seconds(15))
            while process.isRunning && .now < end { try await Task.sleep(for: .milliseconds(20)) }
            try #require(!process.isRunning, "OpenSSH/Git client timed out")
            let diagnostics = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            try #require(process.terminationStatus == 0, "\(diagnostics)")
            return String(decoding: stdout.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }

    @Test func sshIdentityCanBeReusedAcrossHosts() throws {
        let config = try #require(ClientConfiguration(socket: "/dir with spaces/agent", publicKey: "/keys/test.pub"))
        #expect(config.sshIdentity == """
            IdentityAgent "/dir with spaces/agent"
            IdentityFile "/keys/test.pub"
            IdentitiesOnly yes
        """)
        for host in ["work", "home"] {
            #expect(config.ssh(host: host) == "Host \(host)\n" + config.sshIdentity)
        }
    }

    @Test func configurationRejectsHostDirectivesAndWildcards() throws {
        let config = try #require(ClientConfiguration(socket: "/dir with spaces/agent", publicKey: "/keys/test.pub"))
        for host in ["", "-option", "*", "git@host", "name\nProxyCommand other", "name other", "?", "a#comment"] {
            #expect(config.ssh(host: host) == nil)
        }
        #expect(config.ssh(host: "2001:db8::1") != nil)
        #expect(ClientConfiguration(socket: "/tmp/$HOME", publicKey: "/keys/test.pub") == nil)
        #expect(ClientConfiguration(socket: "/tmp/sock", publicKey: "/keys/test\nother.pub") == nil)
    }

    @Test func localOpenSSHAgentRoundTrip() async throws {
        try await withLocalAgent(name: "agent-test", algorithm: .p384) { client, _ in
            let config = try #require(ClientConfiguration(socket: client.socket, publicKey: client.publicKey))
            let settings = try #require(config.ssh(host: "server.invalid"))
            let file = client.directory.appending(path: "ssh_config")
            try Data((settings + "\n").utf8).write(to: file)
            let expanded = try await client.run("ssh", ["-F", file.path, "-G", "server.invalid"])
            #expect(expanded.contains("identityagent " + client.socket))
            #expect(expanded.contains("identityfile " + client.publicKey))
            #expect(expanded.contains("identitiesonly yes"))
            let armor = try await client.run("ssh-keygen", ["-Y", "sign", "-f", client.publicKey, "-n", "git"],
                                             input: "sample message")
            #expect(armor.contains("BEGIN SSH SIGNATURE"))
        }
    }

    @Test(arguments: VaultAlgorithm.allCases)
    func verifiesGitCommit(algorithm: VaultAlgorithm) async throws {
        try await withLocalAgent(name: "git-test-" + String(algorithm.rawValue), algorithm: algorithm) { client, key in
            let signers = client.directory.appending(path: "allowed_signers")
            try Data(("test@example.invalid " + key.openSSH + "\n").utf8).write(to: signers)
            _ = try await client.run("git", ["init", "--bare", "--quiet", "--template=", "."])
            let tree = try await client.run("git", ["hash-object", "-w", "-t", "tree", "--stdin"])
            let alternate = client.directory.appending(path: "user's key.pub")
            try Data((key.openSSH + "\n").utf8).write(to: alternate)
            let config = try #require(ClientConfiguration(socket: client.socket, publicKey: alternate.path))
            let script = "set -e\nunset SSH_AUTH_SOCK\n" + config.agentEnvironment + "\n" + config.git + "\nprint -r -- \"$SSH_AUTH_SOCK\""
            let actual = try await client.run("env", ["/bin/zsh", "-f", "-c", script])
            #expect(actual == client.socket)
            #expect(try await client.run("git", ["config", "--local", "user.signingkey"]) == alternate.path)
            #expect(try await client.run("git", ["config", "--local", "commit.gpgsign"]) == "true")
            let settings = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                            "-c", "gpg.ssh.allowedSignersFile=" + signers.path, "-c", "core.hooksPath=/dev/null"]
            let commit = try await client.run("git", settings + ["commit-tree", "-S", tree, "-m", "test"])
            _ = try await client.run("git", settings + ["verify-commit", commit])
            let signed = try await client.run("git", ["cat-file", "commit", commit])
            #expect(signed.contains("gpgsig -----BEGIN SSH SIGNATURE-----"))
        }
    }
}

extension VaultSigningTests {
    /// Real Git and ssh-keygen clients, with a fixed test origin because an
    /// XCTest runner need not have a verifiable enclosing application.
    @Test func gitApprovalCollectionWindows() async throws {
        let directory = try makeDirectory("git-queue")
        defer { try? FileManager.default.removeItem(at: directory) }
        let client = Client(directory: directory, socket: directory.appending(path: "test.sock").path)
        let vault = VaultStore(storage: EphemeralStorage())
        let password = "isolated queue benchmark"
        try await vault.perform(.initialize(password))
        try await vault.perform(.create("fixture", "", "", .ed25519), password: password)
        let key = try #require(vault.secrets.first)
        let stores = SecretStoreList()
        stores.add(store: vault)
        let app = try #require(SigningIdentity("TEAM:fixture"))
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(.init(rules: [
            .init(application: app, scope: .all(.signature), decision: .ask)
        ]), replacing: nil)
        let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        handler.interactive = true
        var arrivals = [ContinuousClock.Instant]()
        var batches = [(id: UUID, count: Int, frozen: ContinuousClock.Instant)]()
        handler.approvals.onChange = { [weak handler] in
            guard let panel = handler?.approvals.panels.first, panel.authenticating,
                  batches.last?.id != panel.id else { return }
            batches.append((panel.id, panel.count, .now))
        }
        var intervals = [Duration]()
        vault.requestPassword = { _ in password }
        handler.challenge = { _, context, reason in
            if let received = arrivals.first { intervals.append(received.duration(to: .now)) }
            return try await vault.preparePassword(for: key, context: context, reason: reason)
        }
        handler.onInvalidate = { vault.invalidate($0) }
        var origin = SigningRequestProvenance(root: .init(pid: 3, processName: "ssh-keygen", appName: nil,
            iconURL: nil, path: "/usr/bin/ssh-keygen", validSignature: true, parentPID: 2,
            signingIdentity: "apple:ssh-keygen", startTime: 3))
        origin.chain.append(.init(pid: 2, processName: "git", appName: nil, iconURL: nil, path: "/usr/bin/git",
                                  validSignature: true, parentPID: 1, signingIdentity: "apple:git", startTime: 2))
        origin.chain.append(.init(pid: 1, processName: "Fixture", appName: "Fixture", iconURL: nil, path: "/Fixture.app",
                                  validSignature: true, parentPID: nil, signingIdentity: "TEAM:fixture", startTime: 1))
        let controller = try SocketController(path: client.socket)
        let service = Task {
            for await session in controller.sessions {
                let job = Task {
                    defer { session.close() }
                    let agent = Agent(storeList: stores, certificateStore: CertificateStore(), authenticationHandler: handler)
                    for await frame in session.frames {
                        guard session.provenance.chain.first?.path == "/usr/bin/ssh-keygen",
                              let request = try? SSHAgentInputParser().parse(data: frame.data) else { return }
                        if case .signRequest = request { arrivals.append(frame.received) }
                        await agent.handle(request: request, provenance: origin, hosts: nil, received: frame.received,
                                           connected: session.connected, deliver: session.writeImmediately)
                    }
                }
                session.onClose = { job.cancel() }
            }
        }
        defer { service.cancel(); handler.lock() }
        try Data((key.openSSH + "\n").utf8).write(to: URL(filePath: client.publicKey))
        let allowed = directory.appending(path: "allowed")
        try Data(("test@example.invalid " + key.openSSH + "\n").utf8).write(to: allowed)
        _ = try await client.run("git", ["init", "--bare", "--quiet", "--template=", "."])
        let tree = try await client.run("git", ["hash-object", "-w", "-t", "tree", "--stdin"])
        let args = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "-c", "gpg.format=ssh", "-c", "user.signingkey=" + client.publicKey,
                    "-c", "gpg.ssh.allowedSignersFile=" + allowed.path, "-c", "core.hooksPath=/dev/null"]
        for milliseconds in [40, 50, 60] {
            handler.approvals.collection = .milliseconds(milliseconds)
            for size in [1, 3] {
                arrivals.removeAll()
                batches.removeAll()
                intervals.removeAll()
                let before = handler.confirmations
                let tasks = (0..<size).map { index in Task {
                    try await client.run("git", args + ["commit-tree", "-S", tree, "-m", "test \(milliseconds) \(size) \(index)"])
                } }
                for job in tasks {
                    let commit = try await job.value
                    _ = try await client.run("git", args + ["verify-commit", commit])
                }
                let delay = try #require(intervals.first)
                let first = try #require(arrivals.min())
                let last = try #require(arrivals.max())
                let freeze = try #require(batches.first?.frozen)
                let prompts = handler.confirmations - before
                #expect((1...size).contains(prompts) && delay >= .milliseconds(milliseconds))
                #expect(arrivals.count == size && batches.count == prompts)
                #expect(batches.map(\.count).reduce(0, +) == size)
                if last > freeze { #expect(prompts > 1) }
                #expect(handler.grants.isEmpty)
                print("Git approval collection=\(milliseconds)ms requests=\(size) prompts=\(prompts) firstChallenge=\(delay) " +
                      "arrivalSpread=\(first.duration(to: last)) firstFreeze=\(first.duration(to: freeze)) batches=\(batches.map(\.count))")
            }
        }
        #expect(handler.uses == 12 && handler.reuses == 0)
    }
}

extension VaultSigningTests {
    @Test func openSSHUserCertificates() async throws {
        let directory = try makeDirectory("certificates")
        defer { try? FileManager.default.removeItem(at: directory) }
        func keygen(_ arguments: [String]) async throws {
            let status = try await Task.detached {
                let tool = Process()
                tool.executableURL = URL(filePath: "/usr/bin/ssh-keygen")
                tool.currentDirectoryURL = directory
                tool.arguments = ["-q"] + arguments
                try tool.run()
                tool.waitUntilExit()
                return tool.terminationStatus
            }.value
            try #require(status == 0)
        }
        let vault = VaultStore(storage: EphemeralStorage())
        let password = "isolated certificate test"
        try await vault.perform(.initialize(password))
        for algorithm in [VaultAlgorithm.ed25519, .p384] {
            try await vault.perform(.create("user", "", "", algorithm), password: password)
        }
        try #require(vault.secrets.count == 2)
        let stores = SecretStoreList()
        stores.add(store: vault)
        let certWriter = OpenSSHCertificateWriter()
        for type in ["ed25519", "rsa", "ecdsa"] {
            let options = type == "ecdsa" ? ["-b", "521"] : []
            try await keygen(["-t", type, "-N", "", "-f", type] + options)
            let line = try String(contentsOf: directory.appending(path: type + ".pub"), encoding: .utf8)
            let ca = try #require(Data(base64Encoded: String(line.split(separator: " ")[1])))
            for key in vault.secrets {
                let name = type + "-" + key.keyType.description.replacingOccurrences(of: "/", with: "-")
                try Data((key.openSSH + "\n").utf8).write(to: directory.appending(path: name + ".pub"))
                try await keygen(["-s", type, "-I", "user", "-n", "git", name + ".pub"])
                let file = try Data(contentsOf: directory.appending(path: name + "-cert.pub"))
                let cert = try OpenSSHCertificateParser().parse(data: file)
                #expect(certWriter.data(publicKey: cert.signingKey) == ca)
                let blob = OpenSSHPublicKeyWriter().data(secret: key)
                #expect(certWriter.data(publicKey: cert.publicKey) == blob)
                if key.keyType == .ed25519 {
                    #expect(cert.type == .ed25519 && cert.publicKey.curveName.isEmpty && blob.count == 51)
                }
                let row = Certificate(openSSHCertificate: cert, rawData: file)
                let certificates = CertificateStore(testCertificates: [row])
                #expect(certificates.certificates(for: key) == [row])
                var login = Data([1]).lengthAndData + Data([50]) + "git".lengthAndData
                login += "ssh-connection".lengthAndData + "publickey".lengthAndData + Data([1])
                login += cert.type.rawValue.lengthAndData + cert.data.lengthAndData
                let body = Data([13]) + cert.data.lengthAndData + login.lengthAndData + Data(repeating: 0, count: 4)
                let parsed = try SSHAgentInputParser().parse(data: body.lengthAndData)
                guard case .signRequest(let input) = parsed else { Issue.record("Missing sign request"); return }
                #expect(input.isCertificate && input.keyBlob == blob)
                let agent = Agent(storeList: stores, certificateStore: certificates,
                                  authenticationHandler: .init(settingsStore: .init(), testing: []))
                let target = try agent.resolve(input, hosts: nil)
                guard case .connection(let info) = target else { Issue.record("Missing login"); return }
                #expect(info.limitation == .certificate && !info.verified)
                let item = SignatureRequest(secret: AnySecret(key), provenance: .test, target: target)
                #expect(PolicyRequest(item).target == nil && !AuthorizationScope(item).reusable)
            }
        }
    }
}

extension VaultSigningTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func embeddedTerminalAgentLogin() async throws {
        let fixture = try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"])
        try await withLocalAgent(name: "terminal", algorithm: .p384, login: true) { client, secret in
            let agent = MacAgent(path: client.socket)
            let keys = try await agent.identities()
            let identity = try #require(keys.first)
            #expect(identity.id == secret.fingerprint)
            let peer = Process()
            peer.executableURL = URL(fileURLWithPath: fixture)
            peer.arguments = [identity.blob.base64EncodedString()]
            let pipe = Pipe()
            peer.standardOutput = pipe
            try peer.run()
            defer { if peer.isRunning { peer.terminate() } }
            let info = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
            try #require(info.count == 2)
            let host = String(info[1])
            let server = Server(host: "127.0.0.1", port: try #require(Int(info[0])), user: "fixture")
            let (bytes, sink) = AsyncStream<Data>.makeStream()
            let transport = Transport(route: SSHRoute(target: server), output: { sink.yield($0) }) { _, hostKey in
                guard fingerprint(hostKey) == host else { throw ClientError.hostChanged }
                return .key(identity.blob) { try await agent.sign($0, key: identity.blob, proof: $1) }
            }
            defer { transport.stop() }
            transport.start {
                transport.resize(columns: 98, rows: 32)
                transport.send(Data("测试\r".utf8))
            } ended: { _ in sink.finish() }
            var result = Data()
            for await chunk in bytes { result.append(chunk) }
            #expect(result == Data("ready:测试\r".utf8))
        }
    }
}

extension VaultSigningTests {
    @Test func missingTerminalAgentOffersRestart() async throws {
        let directory = try makeDirectory("absent")
        defer { try? FileManager.default.removeItem(at: directory) }
        let agent = MacAgent(path: directory.appending(path: "test.sock").path)
        await #expect(throws: ClientError.agentNotListening) { try await agent.identities() }
        await #expect(throws: ClientError.agent) { try await MacAgent(path: "").identities() }
    }

    @Test func terminalWaitsForStartingAgent() async throws {
        let directory = try makeDirectory("startup")
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = directory.appending(path: "test.sock").path
        let listener = Task {
            try await Task.sleep(for: .milliseconds(150))
            let controller = try SocketController(path: path)
            defer { withExtendedLifetime(controller) {} }
            var sessions = controller.sessions.makeAsyncIterator()
            let session = try #require(await sessions.next())
            defer { session.close() }
            var frames = session.frames.makeAsyncIterator()
            let request = try #require(await frames.next())
            #expect(request.data == Data([0, 0, 0, 1, 11]))
            try await session.write(Data([0, 0, 0, 5, 12, 0, 0, 0, 0]))
        }
        defer { listener.cancel() }
        let keys = try await MacAgent(path: path).identities()
        #expect(keys.isEmpty)
        try await listener.value
    }

    @Test func cancelledTerminalClosesPendingAgentRequest() async throws {
        let directory = try makeDirectory("cancel")
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = directory.appending(path: "test.sock").path
        let controller = try SocketController(path: path)
        let agent = MacAgent(path: path)
        var failedEarly: Error?
        let request = Task {
            do { return try await agent.identities() }
            catch {
                failedEarly = error
                throw error
            }
        }
        defer { request.cancel() }
        let accept = Task {
            var sessions = controller.sessions.makeAsyncIterator()
            return await sessions.next()
        }
        defer { accept.cancel() }
        var accepted: SocketController.Session?
        for _ in 0..<100 {
            if let failedEarly { throw failedEarly }
            try await Task.sleep(for: .milliseconds(20))
            // Yield to see if accept completed
            if let ready = await withTaskGroup(of: SocketController.Session??.self, returning: SocketController.Session??.self, body: { group in
                group.addTask { await accept.value }
                group.addTask { try? await Task.sleep(for: .milliseconds(5)); return nil }
                let first = await group.next() ?? nil
                group.cancelAll()
                return first
            }) {
                accepted = ready
                break
            }
        }
        let session = try #require(accepted)
        defer { session.close() }
        var frames = session.frames.makeAsyncIterator()
        _ = try #require(await frames.next())
        var didClose = false
        session.onClose = { didClose = true }
        request.cancel()
        for _ in 0..<50 {
            if didClose { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(didClose)
        session.close()
        _ = try? await request.value
    }
}
