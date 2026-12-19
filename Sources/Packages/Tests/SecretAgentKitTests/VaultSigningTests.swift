import Foundation
import Testing
import SecretKit
import CryptoKit
import CertificateKit
import SSHProtocolKit
@testable import VaultKit
@testable import SecretAgentKit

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
        var rule = AuthorizationRule(.init(secret: AnySecret(key), provenance: source(43), target: target))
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
    @Test func cleanupKeepsUnrelatedFilesAndLinks() throws {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let directory = root.appending(path: ".noindex/tmp/public file test")
        let manager = FileManager.default
        try manager.createDirectory(at: directory.deletingLastPathComponent(), withIntermediateDirectories: true)
        try manager.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? manager.removeItem(at: directory) }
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
    private func withLocalAgent(name: String, algorithm: VaultAlgorithm,
                                run: (Client, VaultSecret) async throws -> Void) async throws {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let directory = root.appending(path: ".noindex/tmp/" + name)
        let manager = FileManager.default
        try manager.createDirectory(at: directory.deletingLastPathComponent(), withIntermediateDirectories: true)
        try manager.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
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
                    await agent.handle(request: request, provenance: session.provenance, hosts: nil,
                                       connected: session.connected, deliver: session.write)
                }
            }
        }
        defer { service.cancel() }
        try await run(Client(directory: directory, socket: socket), key)
        #expect(handler.uses == 1)
        #expect(handler.confirmations == 1)
        #expect(handler.activity.first?.rule.scope.operation == "SSHSIG · git")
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
