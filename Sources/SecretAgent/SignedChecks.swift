#if DEBUG && KCSSH_SIGNED_CHECKS
import Foundation
import AppKit
import SwiftUI
import CryptoKit
import LocalAuthentication
import Security
import SecretKit
import SSHProtocolKit
@testable import CertificateKit
@testable import SecretAgentKit
@testable import VaultKit

/// This entry point exists only in the dedicated signed integration build.
/// No runtime switch on the shipping app can enter this mode.
@main @MainActor enum SignedChecks {
    enum Failure: Error { case unexpected, timeout }
    static let namespace = "kcssh-integration"

    static func emit(_ line: String) {
        FileHandle.standardOutput.write(Data((line + "\n").utf8))
    }

    static func main() async {
        guard CommandLine.arguments.count == 4, CommandLine.arguments[1] == "--signed-checks",
              ["keychain", "memory"].contains(CommandLine.arguments[3]),
              let host = Data(base64Encoded: CommandLine.arguments[2]), host.count == 51,
              host.starts(with: Data("ssh-ed25519".utf8).framed) else {
            exit(EXIT_FAILURE)
        }
        let id = UUID(), peerID = UUID()
        let memory = CommandLine.arguments[3] == "memory"
        emit(memory ? "TRACE storage=in-memory" : "TRACE storage=Keychain")
        let files: any PolicyStorage = memory ? PolicyMemory() : PolicyFiles(verificationID: id)
        let storage: any VaultStorage = memory ? EphemeralStorage() : SystemVaultStorage(verificationID: id)
        let peerStorage: any VaultStorage = memory ? EphemeralStorage() : SystemVaultStorage(verificationID: peerID)
        let sockets = (0..<3).map { _ in
            URL.homeDirectory.appending(path: "check-" + UUID().uuidString.prefix(12) + ".sock")
        }
        var failed = false
        do {
            try await check(storage, peerStorage, files, sockets, host)
            if !memory { try checkKeychainAttributes(id, peerID, removed: false) }
        } catch {
            if let failure = error as? PolicyFailure { emit("FAIL \(failure)") }
            let status = (error as? KeychainError)?.statusCode.map(Int.init) ?? (error as NSError).code
            emit("FAIL \(String(reflecting: type(of: error))) \(status)")
            failed = true
        }
        // Clean up exclusively in this run's unique service names, even on a failed assertion.
        do {
            try (files as? PolicyFiles)?.removeVerificationData(id)
        } catch { emit("FAIL policy cleanup"); failed = true }
        for store in [storage, peerStorage] {
            for collection in VaultKit.Collection.allCases {
                do {
                    for key in try store.list(collection).keys { try store.remove(collection, key) }
                    guard try store.list(collection).isEmpty else { throw Failure.unexpected }
                } catch { emit("FAIL cleanup \(collection.rawValue)"); failed = true }
            }
        }
        if !memory {
            do { try checkKeychainAttributes(id, peerID, removed: true) }
            catch { emit("FAIL Keychain cleanup verification"); failed = true }
        }
        for socket in sockets where FileManager.default.fileExists(atPath: socket.path) {
            do { try FileManager.default.removeItem(at: socket) }
            catch { emit("FAIL socket cleanup"); failed = true }
        }
        if failed { exit(EXIT_FAILURE) }
        emit("PASS temporary items removed")
    }

    /// Read only attributes in our two random namespaces. Check both sync domains
    /// independently of the storage implementation, including after cleanup.
    private static func checkKeychainAttributes(_ id: UUID, _ peerID: UUID, removed: Bool) throws {
        guard let group = AgentKeychain.accessGroup else { throw VaultError.signing }
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        func check(_ service: String, sync: Bool, count: ClosedRange<Int>) throws {
            let query: [CFString: Any] = [
                kSecClass: kSecClassGenericPassword, kSecUseDataProtectionKeychain: true,
                kSecAttrAccessGroup: group, kSecAttrService: service,
                kSecAttrSynchronizable: kSecAttrSynchronizableAny, kSecReturnAttributes: true,
                kSecMatchLimit: kSecMatchLimitAll, kSecUseAuthenticationContext: context
            ]
            var result: CFTypeRef?
            let status = unsafe SecItemCopyMatching(KeychainDictionary(query), &result)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeychainError(statusCode: status)
            }
            let rows = status == errSecItemNotFound ? [] : result as? [[CFString: Any]]
            let protection = sync ? kSecAttrAccessibleWhenUnlocked : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            guard let rows, removed ? rows.isEmpty : count.contains(rows.count),
                  rows.allSatisfy({ row in
                      row[kSecAttrAccessGroup] as? String == group &&
                      row[kSecAttrService] as? String == service &&
                      row[kSecAttrSynchronizable] as? Bool == sync &&
                      row[kSecAttrAccessible] as? String == protection as String &&
                      row[kSecValueData] == nil
                  }) else {
                let kind = service.hasPrefix("app.kcssh.policy.") ? "policy" : String(service.split(separator: ".").last ?? "")
                emit("FAIL Keychain attributes \(kind), rows=\(rows?.count ?? -1)")
                throw Failure.unexpected
            }
        }
        for storeID in [id, peerID] {
            let prefix = "app.kcssh.v1.verification." + storeID.uuidString + "."
            let deletions = storeID == id ? 2 : 1
            try check(prefix + "header", sync: true, count: 1...1)
            try check(prefix + "key", sync: true, count: 1...1)
            try check(prefix + "deletion", sync: true, count: deletions...deletions)
            try check(prefix + "index", sync: false, count: 1...1)
            try check(prefix + "anchor", sync: false, count: 1...Int.max)
            try check(prefix + "device", sync: false, count: 0...0)
            try check(prefix + "pending", sync: false, count: 0...0)
        }
        try check("app.kcssh.policy.verification." + id.uuidString, sync: false, count: 1...1)
        emit(removed ? "PASS no remaining items in either Keychain domain across 15 test services"
                     : "PASS Keychain sync enabled for header, key and deletion, device-only for index, anchors and policy")
    }

    static func check(_ storage: any VaultStorage, _ peerStorage: any VaultStorage, _ files: any PolicyStorage,
                      _ sockets: [URL], _ host: Data) async throws {
        guard AgentKeychain.accessGroup != nil else { throw VaultError.signing }
        let parser = try await XPCAgentInputParser()
        guard case .requestIdentities = try await parser.parse(data: Data([0, 0, 0, 1, 11])) else {
            throw Failure.unexpected
        }
        emit("PASS signed parser XPC")
        let rules = AuthorizationStore(storage: files)
        let anchor = try rules.save([], replacing: nil)
        let updated = try rules.save([], replacing: anchor)
        guard try rules.load().0 == updated else { throw Failure.unexpected }
        emit("PASS encrypted policy commit and reload")

        let password = UUID().uuidString
        let original = VaultStore(storage: storage)
        try await original.perform(.initialize(password))
        try await original.perform(.create("integration", "readable", "private", .p384), password: password)
        guard let first = original.secrets.first, let header = original.snapshot.headerDigest,
              try storage.list(.key).count == 1, try storage.list(.header).count == 1 else {
            throw Failure.unexpected
        }
        let repo = VaultRepository(storage: storage)
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        let master = try await repo.unlock(expected: header, password: password,
                                           context: AuthenticationReference(value: context))
        try await repo.edit(first, master: master, expected: header, name: "开发服务器", note: "用于测试环境的 SSH 登录与 Git 签名", secretNote: nil)
        let vault = VaultStore(storage: storage)
        await vault.reloadSecrets()
        guard let key = vault.secrets.first, key.fingerprint == first.fingerprint,
              vault.snapshot.entries.first?.note == "用于测试环境的 SSH 登录与 Git 签名", try storage.list(.key).count == 1,
              try await repo.readNote(key, master: master, expected: header) == "private",
              try storage.list(.device).isEmpty else { throw Failure.unexpected }
        emit("PASS vault create, edit, reload and note separation")

        let list = SecretStoreList()
        list.add(store: vault)
        vault.requestPassword = { _ in password }
        defer { vault.lock() }
        try await receiveFixtures(sockets[0], key, vault, list, files, updated)
        if storage is EphemeralStorage {
            try await renderWindows(vault, key, files)
        }
        try await receiveFixtures(sockets[1], key, vault, list, files, rules.load().0, host: host)
        let backupPassword = UUID().uuidString
        let backup = try await repo.backup(key, master: master, expected: header, password: backupPassword)
        try await testSecondStore(storage, peerStorage, files, sockets[2], host, password, header, master)
        let current = try await repo.snapshot()
        guard let newHeader = current.headerDigest else { throw Failure.unexpected }
        try await repo.delete(key, master: master, expected: newHeader)
        await vault.reloadSecrets()
        guard vault.lastError == nil, vault.secrets.isEmpty, try storage.list(.key).isEmpty,
              try storage.list(.deletion).count == 2 else { throw Failure.unexpected }
        emit("PASS authenticated deletion")
        let verified = try await backup.verifiedFingerprint(password: backupPassword)
        guard verified == key.fingerprint else { throw Failure.unexpected }
        let recovered = try await repo.restore(backup, master: master, expected: newHeader,
                                               password: backupPassword, confirmedFingerprint: verified)
        await vault.reloadSecrets()
        guard recovered.id != key.id, recovered.fingerprint == key.fingerprint, vault.secrets.isEmpty,
              vault.snapshot.entries.count == 1, vault.snapshot.entries.first?.note == "用于测试环境的 SSH 登录与 Git 签名",
              try await repo.readNote(recovered, master: master, expected: newHeader) == "private" else {
            throw Failure.unexpected
        }
        emit("PASS encrypted backup survived rotation and deletion, restored disabled under new ID")
    }

    /// Only test data is injected. Do not install a login item, start Runtime or show any windows.
    static func renderWindows(_ vault: VaultStore, _ key: VaultSecret, _ files: any PolicyStorage) async throws {
        _ = NSApplication.shared.setActivationPolicy(.prohibited)
        let runtime = Runtime(vault: vault, handler: AuthenticationHandler(settingsStore: .init(), policyStorage: files),
                              certificates: CertificateStore(testCertificates: []))
        let rect = NSRect(x: 0, y: 0, width: 870, height: 600)
        for tab in 0...2 {
            let window = NSWindow(contentRect: rect, styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: .aqua)
            defer { window.close() }
            let view = NSHostingView(rootView: VaultWindow(runtime: runtime, selection: key.id, tab: tab))
            view.wantsLayer = true
            window.contentView = view
            view.frame = rect
            try await Task.sleep(for: .milliseconds(150))
            view.layoutSubtreeIfNeeded()
            view.displayIfNeeded()
            guard let image = view.bitmapImageRepForCachingDisplay(in: view.bounds), let layer = view.layer,
                  let context = NSGraphicsContext(bitmapImageRep: image)?.cgContext else { throw Failure.unexpected }
            context.setFillColor(NSColor.windowBackgroundColor.cgColor)
            context.fill(view.bounds)
            if view.isFlipped {
                context.translateBy(x: 0, y: view.bounds.height)
                context.scaleBy(x: 1, y: -1)
            }
            layer.render(in: context)
            guard let png = image.representation(using: .png, properties: [:]), png.count > 5000 else { throw Failure.unexpected }
            emit("VIEW\t\(tab)\t\(png.base64EncodedString())")
        }
        emit("PASS off-screen vault, authorization and device settings views")
    }

    // Mirror only the synchronizable records into a separate, isolated Keychain namespace.
    // This verifies local device isolation without claiming to test actual iCloud delivery.
    static func testSecondStore(_ source: any VaultStorage, _ other: any VaultStorage, _ files: any PolicyStorage,
                                _ socket: URL, _ host: Data, _ password: String, _ header: Data,
                                _ master: SymmetricKey) async throws {
        let repo = VaultRepository(storage: source)
        try await repo.create(master, expected: header, name: "other", note: "note", secretNote: "encrypted",
                              algorithm: .ed25519)
        let before = try source.list(.key)
        let next = UUID().uuidString
        try await repo.changePassword(expected: header, old: password, new: next)
        guard try source.list(.key) == before else { throw Failure.unexpected }
        for collection in VaultKit.Collection.allCases where collection.sync {
            for (account, bytes) in try source.list(collection) {
                try other.put(collection, account, bytes, replacing: nil)
            }
        }
        let mirror = VaultStore(storage: other)
        defer { mirror.lock() }
        await mirror.reloadSecrets()
        let keys = mirror.snapshot.entries.map(\.secret)
        guard let digest = mirror.snapshot.headerDigest, digest != header, keys.count == 2, mirror.secrets.isEmpty,
              let ed = keys.first(where: { $0.keyType == .ed25519 }) else { throw Failure.unexpected }
        do {
            try await mirror.perform(.enable(keys), password: password)
            throw Failure.unexpected
        } catch VaultError.password {}
        guard mirror.secrets.isEmpty, try other.list(.index).isEmpty, try other.list(.device).isEmpty else {
            throw Failure.unexpected
        }
        try await mirror.perform(.enable(keys), password: next)
        guard mirror.secrets.count == 2 else { throw Failure.unexpected }
        try await mirror.perform(.disable(ed))
        guard !mirror.secrets.contains(ed), try await repo.snapshot().entries.allSatisfy(\.enabled) else {
            throw Failure.unexpected
        }
        try await mirror.perform(.enable([ed]), password: next)
        mirror.requestPassword = { _ in next }
        let stores = SecretStoreList()
        stores.add(store: mirror)
        emit("PASS password change, stale password rejection, isolated batch activation and local disable")
        try await receiveFixtures(socket, ed, mirror, stores, files, AuthorizationStore(storage: files).load().0, host: host)
        try await repo.delete(ed, master: master, expected: digest)
        guard let marker = try source.read(.deletion, ed.id) else { throw Failure.unexpected }
        try other.put(.deletion, ed.id, marker, replacing: nil)
        await mirror.reloadSecrets()
        guard mirror.snapshot.pendingDeletions == 1, !mirror.secrets.contains(ed) else { throw Failure.unexpected }
        try await VaultRepository(storage: other).retryDeletions(master: master, expected: digest)
        guard try other.read(.key, ed.id) == nil else { throw Failure.unexpected }
        emit("PASS early deletion marker disabled the mirrored key before cleanup")
    }

    private static func burst(_ socket: URL, _ controller: SocketController, _ handler: AuthenticationHandler,
                              _ key: VaultSecret, _ stores: SecretStoreList, _ certificates: CertificateStore,
                              _ vault: VaultStore, _ scope: AuthorizationScope) async throws {
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let payload = Data("SSHSIG".utf8) + Data(namespace.utf8).framed + Data().framed + Data("sha512".utf8).framed
        var allowed = Set((1...10).map { index in
            let message = Data("KCSSHAgent signed integration burst\(index)".utf8)
            return payload + Data(SHA512.hash(data: message)).framed
        })
        var peers = Set<pid_t>()
        var jobs = [Task<Void, any Error>]()
        defer { for job in jobs { job.cancel() } }
        emit("BURST\t\(socket.path)\t\(key.openSSH)\t\(key.fingerprint)")
        for await session in controller.sessions {
            let job = Task<Void, any Error> {
                defer { session.close() }
                let parser = try await XPCAgentInputParser()
                let agent = Agent(storeList: stores, certificateStore: certificates, authenticationHandler: handler)
                for await frame in session.messages {
                    let request = try await parser.parse(data: frame)
                    switch request {
                    case .requestIdentities: break
                    case .signRequest(let signature):
                        guard !signature.isCertificate, signature.keyBlob == blob,
                              allowed.remove(signature.dataToSign.raw) != nil,
                              let peer = session.provenance.chain.first, peers.insert(peer.pid).inserted,
                              peer.path == "/usr/bin/ssh-keygen", peer.validSignature,
                              let target = try agent.resolve(signature, hosts: nil),
                              AuthorizationScope(.init(secret: AnySecret(key), provenance: session.provenance,
                                                       target: target)) == scope else { throw Failure.unexpected }
                    default: throw Failure.unexpected
                    }
                    await vault.reloadSecrets()
                    let response = await agent.handle(request: request, provenance: session.provenance, hosts: nil,
                                                      connected: session.connected, deliver: session.write)
                    if case .signRequest = request {
                        guard response.count > 5, response[4] == 14 else { throw Failure.unexpected }
                        return
                    }
                }
                throw Failure.timeout
            }
            jobs.append(job)
            if jobs.count == 10 { break }
        }
        for job in jobs { try await job.value }
        guard allowed.isEmpty, peers.count == 10, handler.uses == 21, handler.confirmations == 3,
              handler.reuses == 18, handler.grants[scope]?.uses == 10 else { throw Failure.unexpected }
        emit("PASS 10 simultaneous processes, 1 new challenge, 9 reuses")
    }

    static func receiveFixtures(_ socket: URL, _ key: VaultSecret, _ vault: VaultStore,
                                _ stores: SecretStoreList, _ files: any PolicyStorage, _ anchor: Data,
                                host: Data? = nil) async throws {
        let controller = try SocketController(path: socket.path)
        let certificates = CertificateStore(testCertificates: [])
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let payload = Data(namespace.utf8).framed + Data().framed + Data("sha512".utf8).framed
        let service = Task<Void, any Error> {
            var notices = SigningNotices()
            var notifications = 0
            @MainActor func makeHandler() throws -> AuthenticationHandler {
                let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: files)
                guard !handler.policyUnavailable else { throw Failure.unexpected }
                handler.challenge = { candidate, context, reason in
                    guard let selected = candidate.base as? VaultSecret, selected == key else { throw Failure.unexpected }
                    return try await vault.preparePassword(for: key, context: context, reason: reason)
                }
                handler.onInvalidate = { vault.invalidate($0) }
                handler.onSuccess = { rule, reused in
                    if notices.record(rule, reused: reused) == .send { notifications += 1 }
                }
                return handler
            }
            var handler = try makeHandler()
            defer { handler.lock() }
            var peers = Set<pid_t>()
            var scope: AuthorizationScope?
            // One default approval, ten processes under the new rule, then a request after revocation.
            var bindings = Set<Data>()
            let event = host == nil ? "READY" : "LOGIN"
            @MainActor func next() { emit("\(event)\t\(socket.path)\t\(key.openSSH)\t\(key.fingerprint)\t\(peers.count)") }
            next()
            for await session in controller.sessions {
                defer { session.close() }
                var bound: Data?
                let parser = try await XPCAgentInputParser()
                let agent = Agent(storeList: stores, certificateStore: certificates, authenticationHandler: handler)
                for await frame in session.messages {
                    let request = try await parser.parse(data: frame)
                    switch request {
                    case .requestIdentities: break
                    case .protocolExtension(.openSSH(.sessionBind(let binding))):
                        guard let host, binding.hostKey == host, !binding.forwarding, !binding.sessionID.isEmpty,
                              bound == nil, bindings.insert(binding.sessionID).inserted else { throw Failure.unexpected }
                        bound = binding.sessionID
                    case .signRequest(let signature):
                        if let host {
                            guard !signature.isCertificate, signature.keyBlob == blob,
                                  case .sshConnection(let login) = signature.dataToSign.decoded,
                                  login.username == "fixture", login.publicKey == blob, login.sessionID == bound,
                                  login.hostKey.isEmpty || login.hostKey == host else { throw Failure.unexpected }
                            break
                        }
                        let message = Data("KCSSHAgent signed integration fixture\(peers.count)".utf8)
                        let expected = Data("SSHSIG".utf8) + payload + Data(SHA512.hash(data: message)).framed
                        guard !signature.isCertificate, signature.keyBlob == blob, signature.dataToSign.raw == expected else {
                            throw Failure.unexpected
                        }
                    default: throw Failure.unexpected
                    }
                    await vault.reloadSecrets()
                    let response = await agent.handle(request: request, provenance: session.provenance, hosts: nil,
                                                      connected: session.connected, deliver: session.write)
                    guard case .signRequest = request else { continue }
                    guard response.count > 5, response[4] == 14, let peer = session.provenance.chain.first,
                          peer.path == (host == nil ? "/usr/bin/ssh-keygen" : "/usr/bin/ssh"),
                          peer.validSignature, peers.insert(peer.pid).inserted, var rule = handler.activity.first?.rule,
                          host == nil ? rule.scope.operation == "SSHSIG · " + namespace :
                              rule.scope.operation.hasPrefix("SSH fixture @ SHA256:") else {
                        throw Failure.unexpected
                    }
                    if let scope {
                        guard scope == rule.scope else { throw Failure.unexpected }
                        if host != nil {
                            if peers.count == 3 {
                                guard bindings.count == 3, handler.uses == (scope.reusable ? 2 : 3),
                                      handler.confirmations == (scope.reusable ? 1 : 3),
                                      handler.reuses == (scope.reusable ? 1 : 0) else { throw Failure.unexpected }
                                emit("PASS \(key.keyType) login, three unique SSH session bindings, reuses=\(handler.reuses)")
                                return
                            }
                        } else if !scope.reusable {
                            guard handler.confirmations == 2, handler.uses == 2, handler.reuses == 0,
                                  handler.grants.isEmpty else { throw Failure.unexpected }
                            emit("PASS restricted chain required separate approvals")
                            return
                        }
                        if peers.count == 11 {
                            guard handler.confirmations == 1, handler.uses == 10, handler.reuses == 9,
                                  handler.grants[scope]?.uses == 10, notifications == 1 else { throw Failure.unexpected }
                            emit("PASS 10 distinct processes, 1 password challenge, 9 reuses, 1 notification decision")
                            handler.revoke(scope)
                        } else if peers.count == 12 {
                            guard handler.confirmations == 2, handler.uses == 11, handler.reuses == 9,
                                  handler.grants[scope]?.uses == 1, notifications == 2 else { throw Failure.unexpected }
                            emit("PASS revocation required a fresh approval")
                            handler.revoke(scope)
                            try await burst(socket, controller, handler, key, stores, certificates, vault, scope)
                            guard notifications == 3 else { throw Failure.unexpected }
                            return
                        }
                    } else {
                        guard handler.confirmations == 1, handler.uses == 1, handler.grants.isEmpty else {
                            throw Failure.unexpected
                        }
                        scope = rule.scope
                        let chain = session.provenance.chain
                        emit("TRACE chain=\(chain.count) verified=\(session.provenance.intact) app=\(chain.last?.appName != nil)")
                        if host != nil && chain.last?.appName != nil && session.provenance.intact && !rule.scope.reusable {
                            throw Failure.unexpected
                        }
                        if let restriction = rule.scope.restriction {
                            emit("TRACE " + restriction.reason)
                        } else {
                            // Seed only this random test policy. Never register a rule for the running app.
                            rule.minutes = 15
                            rule.notices = .first
                            handler.lock()
                            _ = try AuthorizationStore(storage: files).save([rule], replacing: anchor)
                            handler = try makeHandler()
                            guard handler.rules == [rule] else { throw Failure.unexpected }
                            emit("PASS signed origin and encrypted 15-minute policy reload")
                        }
                    }
                    next()
                    break
                }
            }
            throw Failure.timeout
        }
        let timeout = Task {
            try await Task.sleep(for: .seconds(45))
            service.cancel()
        }
        defer { timeout.cancel(); service.cancel() }
        try await service.value
    }
}
#endif
