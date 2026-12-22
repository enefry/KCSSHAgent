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
@testable import SSHClient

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
        let interactive = ProcessInfo.processInfo.environment["KCSSH_TEST_TOUCH_ID"] == "1"
        if interactive {
            let probe = LAContext()
            guard !memory, SecureEnclave.isAvailable,
                  unsafe probe.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
                  probe.biometryType == .touchID else {
                emit("FAIL Touch ID unavailable or storage is not Keychain")
                exit(EXIT_FAILURE)
            }
        }
        emit(memory ? "TRACE storage=in-memory" : "TRACE storage=Keychain")
        let files: any PolicyStorage = memory ? PolicyMemory() : PolicyFiles(verificationID: id)
        let storage: any VaultStorage = memory ? EphemeralStorage() : SystemVaultStorage(verificationID: id)
        let peerStorage: any VaultStorage = memory ? EphemeralStorage() : SystemVaultStorage(verificationID: peerID)
        let sockets = (0..<4).map { _ in
            URL.homeDirectory.appending(path: "check-" + UUID().uuidString.prefix(12) + ".sock")
        }
        var failed = false
        do {
            if !memory, ProcessInfo.processInfo.environment["KCSSH_TEST_GROUP_LIMIT"] == "1" {
                try checkGroupLimit(storage)
            }
            try await check(storage, peerStorage, files, sockets, host, interactive: interactive)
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

    // Opt-in probe of local Keychain write/read capacity, not proof of cloud delivery.
    private static func checkGroupLimit(_ storage: any VaultStorage) throws {
        let account = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased() + "." + UUID().uuidString
        func accepts(_ count: Int) throws -> Bool {
            let data = Data(repeating: 0x61, count: count)
            do {
                try storage.put(.groupSnapshot, account, data, replacing: nil)
            } catch let error as KeychainError {
                guard error.statusCode == errSecParam || error.statusCode == errSecDataTooLarge else { throw error }
                return false
            }
            guard try storage.read(.groupSnapshot, account) == data else { throw Failure.unexpected }
            try storage.remove(.groupSnapshot, account)
            return true
        }
        let cap = 16_384
        var low = 0, high = cap
        if try accepts(GroupSnapshot.limit) {
            low = GroupSnapshot.limit
            if try !accepts(low + 1) { high = low }
            else if try accepts(cap) { low = cap }
        } else { high = GroupSnapshot.limit - 1 }
        while low < high {
            let size = (low + high + 1) / 2
            if try accepts(size) { low = size } else { high = size - 1 }
        }
        emit("TRACE synchronizable Keychain local bytes=\(low) probe ceiling=\(cap)")
        guard low >= GroupSnapshot.limit else { throw Failure.unexpected }
    }

    /// Read only attributes in our two random namespaces. Check both sync domains
    /// independently of the storage implementation, including after cleanup.
    private static func checkKeychainAttributes(_ id: UUID, _ peerID: UUID, removed: Bool) throws {
        guard let group = AgentKeychain.accessGroup, let bundleID = Bundle.main.bundleIdentifier,
              bundleID.hasSuffix(".SecretAgent") else { throw VaultError.signing }
        // Independently verify the actual service names against the signed Agent's ID.
        let base = String(bundleID.dropLast(".SecretAgent".count))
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
                let kind = service.hasPrefix(base + ".policy.") ? "policy" : String(service.split(separator: ".").last ?? "")
                emit("FAIL Keychain attributes \(kind), rows=\(rows?.count ?? -1)")
                throw Failure.unexpected
            }
        }
        for storeID in [id, peerID] {
            let prefix = base + ".v1.verification." + storeID.uuidString + "."
            let deletions = storeID == id ? 2 : 1
            try check(prefix + "header", sync: true, count: 1...1)
            try check(prefix + "key", sync: true, count: 1...1)
            try check(prefix + "deletion", sync: true, count: deletions...deletions)
            try check(prefix + "groupSigningMetadata", sync: true, count: 1...1)
            try check(prefix + "groupSnapshot", sync: true, count: 1...1)
            try check(prefix + "groupTrust", sync: false, count: 1...1)
            try check(prefix + "groupDraft", sync: false, count: storeID == id ? 1...1 : 0...0)
            try check(prefix + "index", sync: false, count: 1...1)
            try check(prefix + "anchor", sync: false, count: 1...Int.max)
            try check(prefix + "device", sync: false, count: 0...0)
            try check(prefix + "pending", sync: false, count: 0...0)
        }
        try check(base + ".policy.verification." + id.uuidString, sync: false, count: 1...1)
        emit(removed ? "PASS no remaining items in either Keychain domain across 23 test services"
                     : "PASS Keychain sync enabled for header, key, deletion and groups, device-only for trust, index, anchors and policy")
    }

    static func check(_ storage: any VaultStorage, _ peerStorage: any VaultStorage, _ files: any PolicyStorage,
                      _ sockets: [URL], _ host: Data, interactive: Bool) async throws {
        guard AgentKeychain.accessGroup != nil else { throw VaultError.signing }
        let parser = try await XPCAgentInputParser()
        guard case .requestIdentities = try await parser.parse(data: Data([0, 0, 0, 1, 11])) else {
            throw Failure.unexpected
        }
        emit("PASS signed parser XPC")
        let rules = AuthorizationStore(storage: files)
        let anchor = try rules.save(PolicySnapshot(), replacing: nil)
        let updated = try rules.save(PolicySnapshot(), replacing: anchor)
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
        if storage is EphemeralStorage {
            try await checkTerminal(sockets[3], key, vault, list)
        }
        try await receiveFixtures(sockets[0], key, vault, list, files, updated,
                                  enrollmentPassword: interactive ? password : nil)
        if interactive {
            guard vault.snapshot.mode == .currentBiometrics, try storage.list(.device).count == 1 else {
                throw Failure.unexpected
            }
            try await vault.perform(.forget)
            guard vault.snapshot.mode == .password, try storage.list(.device).isEmpty else {
                throw Failure.unexpected
            }
            emit("PASS temporary Secure Enclave enrollment removed, using test password again")
        }
        if storage is EphemeralStorage {
            try await renderWindows(vault, key, storage: storage, header: header, master: master)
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

    /// Exercise the signed app's real audit token, XPC parser and socket protocol.
    /// Each synthetic server exchange has a new session ID and an isolated test key.
    private static func checkTerminal(_ socket: URL, _ key: VaultSecret, _ vault: VaultStore,
                                      _ stores: SecretStoreList) async throws {
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(PolicySnapshot(), replacing: nil)
        let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        handler.managementAuthentication = { _ in true }
        handler.challenge = { _, context, reason in
            try await vault.preparePassword(for: key, context: context, reason: reason)
        }
        handler.onInvalidate = { vault.invalidate($0) }
        let controller = try SocketController(path: socket.path)
        let service = Task {
            for await session in controller.sessions {
                defer { session.close() }
                let parser = try await XPCAgentInputParser()
                let agent = Agent(storeList: stores, certificateStore: CertificateStore(testCertificates: []),
                                  authenticationHandler: handler)
                for await frame in session.messages {
                    let request = try await parser.parse(data: frame)
                    await agent.handle(request: request, session: session, hosts: nil)
                }
            }
        }
        defer { service.cancel(); handler.lock() }
        let client = MacAgent(path: socket.path)
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let host = Curve25519.Signing.PrivateKey()
        let kind = Data("ssh-ed25519".utf8).framed
        let hostKey = kind + host.publicKey.rawRepresentation.framed
        func login(_ user: String, valid: Bool = true) async throws -> AuthorizationRule {
            let id = Data(SHA256.hash(data: Data(UUID().uuidString.utf8)))
            let signature = try host.signature(for: valid ? id : Data())
            let proof = HostProof(key: hostKey, signature: kind + signature.framed)
            var message = id.framed + Data([50]) + Data(user.utf8).framed
            message += Data("ssh-connection".utf8).framed + Data("publickey".utf8).framed + Data([1])
            message += Data("ecdsa-sha2-nistp384".utf8).framed + blob.framed
            _ = try await client.sign(message, key: blob, proof: proof)
            guard let rule = handler.activity.first?.rule else { throw Failure.unexpected }
            return rule
        }
        let first = try await login("fixture")
        guard let draft = PolicyDraft(handler.catalog, activity: first), draft.range == .exact,
              draft.username == "fixture", draft.host == fingerprint(hostKey),
              let scope = draft.scope, scope == first.applicationRule?.scope else {
            emit("FAIL terminal scope: " + (first.scope.restrictionReason ?? "no matching draft"))
            throw Failure.unexpected
        }
        let saved = ApplicationRule(application: draft.app, name: draft.name, scope: scope, keyName: key.name,
                                    decision: .fiveMinutes, notices: .first)
        try await handler.editRule(saved, in: draft.catalog, remove: false)
        let current = PolicyDraft(handler.catalog, activity: first)
        guard current?.decision == .fiveMinutes, current?.notices == .first else { throw Failure.unexpected }
        _ = try await login("fixture")
        _ = try await login("fixture")
        guard handler.reuses == 1, handler.grants[first.scope]?.uses == 2 else { throw Failure.unexpected }
        let other = try await login("another")
        let restricted = try await login("fixture", valid: false)
        guard other.scope != first.scope, handler.reuses == 1, restricted.scope.restriction == .target(.invalidBinding),
              PolicyDraft(handler.catalog, activity: restricted) == nil,
              restricted.managementKey == draft.key, restricted.application == draft.app else { throw Failure.unexpected }
        let runtime = Runtime(vault: vault, handler: handler, certificates: CertificateStore(testCertificates: []))
        for (index, item) in [first, restricted].enumerated() {
            let view = NSHostingView(rootView: ActivityAuthorization(runtime: runtime, rule: item))
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: view.fittingSize),
                                  styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            defer { window.close() }
            window.contentView = view
            view.wantsLayer = true
            try await Task.sleep(for: .milliseconds(150))
            view.layoutSubtreeIfNeeded()
            view.displayIfNeeded()
            guard let image = view.bitmapImageRepForCachingDisplay(in: view.bounds), let layer = view.layer,
                  let context = NSGraphicsContext(bitmapImageRep: image)?.cgContext else { throw Failure.unexpected }
            if view.isFlipped {
                context.translateBy(x: 0, y: view.bounds.height)
                context.scaleBy(x: 1, y: -1)
            }
            layer.render(in: context)
            guard let png = image.representation(using: .png, properties: [:]), png.count > 5000 else {
                throw Failure.unexpected
            }
            emit("VIEW\t\(26 + index)\t\(png.base64EncodedString())")
        }
        handler.revoke(first.scope)
        guard handler.activeGrants.isEmpty, handler.catalog.rule(draft.app, scope) == saved else { throw Failure.unexpected }
        let previous = handler.confirmations
        _ = try await login("fixture")
        guard handler.confirmations == previous + 1, handler.grants[first.scope]?.uses == 1,
              let event = handler.activity.first else { throw Failure.unexpected }
        runtime.navigation.activityEvent = event
        guard !runtime.canNavigate else { throw Failure.unexpected }
        runtime.lock()
        guard runtime.navigation.activityEvent == nil, handler.activity.isEmpty,
              handler.activeGrants.isEmpty, runtime.canNavigate else { throw Failure.unexpected }
        emit("PASS signed terminal binding, quick rule, reuse, separate user, restricted proof, revocation and lock")
    }

    /// Only test data is injected. Do not install a login item, start Runtime or show any windows.
    static func renderWindows(_ vault: VaultStore, _ key: VaultSecret, storage: any VaultStorage,
                              header: Data, master: SymmetricKey) async throws {
        _ = NSApplication.shared.setActivationPolicy(.prohibited)
        var origin = SigningRequestProvenance(root: .init(
            pid: 2, processName: "ssh-keygen", appName: nil, iconURL: nil, path: "/usr/bin/ssh-keygen",
            validSignature: true, parentPID: 1, signingIdentity: "apple:ssh-keygen", startTime: 2))
        origin.chain.append(.init(pid: 1, processName: "Terminal", appName: "Terminal", iconURL: nil,
                                  path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
                                  validSignature: true, parentPID: nil, signingIdentity: "apple:com.apple.Terminal", startTime: 1))
        let target = SigningRequestTarget.signature(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data()))
        var rule = AuthorizationRule(.init(secret: AnySecret(key), provenance: origin, target: target))
        rule.minutes = 15
        guard let saved = rule.applicationRule, let reference = saved.scope.key,
              storage is EphemeralStorage else { throw Failure.unexpected }
        // Keep UI fixtures separate from the SSH and synchronization scenarios.
        let copy = EphemeralStorage()
        for kind in VaultKit.Collection.allCases {
            for (id, bytes) in try storage.list(kind) { try copy.put(kind, id, bytes, replacing: nil) }
        }
        let repo = VaultRepository(storage: copy)
        // This member exists only on the simulated peer. Its signed reference
        // must remain visible and selected while the local key is unavailable.
        try await repo.create(master, expected: header, name: "Peer", note: "", secretNote: "", algorithm: .ed25519)
        guard let remote = try await repo.snapshot().entries.first(where: { entry in
            !vault.snapshot.entries.contains { $0.secret.id == entry.secret.id }
        })?.secret else { throw Failure.unexpected }
        let group = try await repo.saveGroup(name: "Development", members: [key, remote], replacing: nil,
                                             expected: header, master: master)
        var policy = PolicySnapshot()
        try policy.receive(await repo.groups(expected: header))
        policy.rules = [saved,
            ApplicationRule(application: saved.application, scope: .group(group.id, .login), decision: .fiveMinutes),
            ApplicationRule(application: saved.application, scope: .all(.login), decision: .thirtyMinutes)]
        try await repo.saveGroup(name: "Development", members: [remote], replacing: group, expected: header, master: master)
        try policy.receive(await repo.groups(expected: header))
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(policy, replacing: nil)
        let manager = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        let runtime = Runtime(vault: vault, handler: manager, certificates: CertificateStore(testCertificates: []))
        manager.managementAuthentication = { _ in true }
        manager.challenge = { _, _, _ in true }
        guard manager.pendingGroupReviews == 1, manager.catalog.pending.count == 1 else { throw Failure.unexpected }
        // A newly initialized library has no keys and no local authorization policy yet.
        let empty = Runtime(vault: VaultStore(storage: EphemeralStorage()),
                            handler: AuthenticationHandler(settingsStore: .init(), policyStorage: PolicyMemory()),
                            certificates: CertificateStore(testCertificates: []))
        try await empty.vault.perform(.initialize(UUID().uuidString))
        guard empty.handler.policyUnavailable, empty.vault.snapshot.hasHeader,
              empty.vault.snapshot.entries.isEmpty else { throw Failure.unexpected }
        // Render multiple rows without changing the local vault or its signing policy.
        try await repo.disable(remote)
        for name in ["Server 10", "Server 2"] {
            try await repo.create(master, expected: header, name: name, note: "", secretNote: "", algorithm: .ed25519)
        }
        let library = Runtime(vault: VaultStore(storage: copy),
                              handler: AuthenticationHandler(settingsStore: .init(), policyStorage: PolicyMemory()),
                              certificates: CertificateStore(testCertificates: []))
        await library.vault.reloadSecrets()
        let entries = library.vault.snapshot.entries
        guard KeyLibraryView.results(in: entries, search: " server ").map({ $0.secret.name }) == ["Server 2", "Server 10"],
              KeyLibraryView.results(in: entries, search: remote.fingerprint).map(\.id) == [remote.id],
              KeyLibraryView.results(in: entries, search: "no-such-key").isEmpty else { throw Failure.unexpected }
        let navigation = runtime.navigation
        let pages: [WorkspacePage] = [.key(key.id), .authorization, .settings, .activity, .integrations,
                                      .hardware, .key(key.id), .authorization, .key(key.id), .about, .library,
                                      .library, .library, .authorization, .authorization, .authorization,
                                      .authorization, .authorization, .authorization, .library, .library, .library]
        guard let entry = vault.snapshot.entries.first else {
            throw Failure.unexpected
        }
        navigation.reconcile(vault.snapshot.entries)
        guard navigation.page == .library else { throw Failure.unexpected }
        navigation.search = key.name
        navigation.page = .key(key.id)
        navigation.reconcile(entries)
        guard navigation.page == .key(key.id), navigation.sidebarPage == .library else { throw Failure.unexpected }
        navigation.reconcile(entries.filter { $0.id != key.id })
        guard navigation.page == .library, navigation.search == key.name else { throw Failure.unexpected }
        navigation.page = .key(key.id)
        emit("PASS library search, natural order, detail selection and return after removal")
        navigation.create(in: vault)
        guard case .vault(.create) = navigation.editor, !runtime.canNavigate else { throw Failure.unexpected }
        let editorID = navigation.editID
        for lock in [false, true] {
            let pending = Task { try await runtime.prompt.ask(reason: "临时签名请求") {} }
            for _ in 0..<100 where !runtime.reviewing { try await Task.sleep(for: .milliseconds(5)) }
            guard runtime.reviewing, !runtime.canNavigate else { throw Failure.unexpected }
            if lock { runtime.lock() } else { runtime.prompt.finish(nil) }
            guard case .failure(let error) = await pending.result, error is CancellationError, !runtime.reviewing else {
                throw Failure.unexpected
            }
            if lock {
                guard navigation.editor == nil, navigation.editID != editorID else { throw Failure.unexpected }
            } else {
                guard case .vault(.create) = navigation.editor, navigation.editID == editorID else { throw Failure.unexpected }
            }
        }
        navigation.finishEdit(editorID, message: "过期", created: "stale")
        guard navigation.status == nil, navigation.page == .key(key.id) else { throw Failure.unexpected }
        emit("PASS review cancellation preserves editor, lock cancels prompt and discards editor")
        navigation.page = .settings
        navigation.search = "other"
        navigation.create(in: vault)
        let creationID = navigation.editID
        navigation.invalidateVaultEditor()
        navigation.finishEdit(creationID, message: "完成", created: key.id)
        guard navigation.page == .key(key.id), navigation.search.isEmpty,
              navigation.editor == nil, navigation.status == "完成" else { throw Failure.unexpected }
        emit("PASS completed creation selects the new key, stale completion ignored after lock")
        navigation.reset()
        guard navigation.page == .library, runtime.canNavigate else { throw Failure.unexpected }
        let request = SignatureRequest(secret: AnySecret(key), provenance: origin, target: target)
        manager.begin(request)
        let approval = try await manager.authenticatedContext(for: request, context: manager.context(for: request))
        try manager.validate(request, context: approval, generation: manager.generation)
        try manager.prepareDelivery(request)
        manager.signed(request)
        manager.release(approval, for: request)
        manager.end(request)
        guard manager.activeGrants.count == 1 else { throw Failure.unexpected }
        var snapshots = Set<Data>()
        for (tab, page) in pages.enumerated() {
            let scenario = tab >= 19 ? library : ((11...12).contains(tab) ? empty : runtime)
            let navigation = scenario.navigation
            navigation.page = page
            switch tab {
            case 6: navigation.editor = .vault(.create)
            case 7:
                guard let saved = rule.applicationRule else { throw Failure.unexpected }
                navigation.editor = .rule(PolicyDraft(runtime.handler.catalog, rule: saved))
            case 8: navigation.editor = .vault(.edit(entry))
            case 13: navigation.showAuthorizations(reference)
            case 14: navigation.authorizationTab = .groups
            case 15: navigation.authorizationTab = .changes
            case 16: navigation.authorizationTab = .global
            case 17: navigation.editor = .group(GroupEdit(catalog: manager.catalog, group: manager.catalog.groups.first, local: false))
            case 18: navigation.editor = .rule(PolicyDraft(manager.catalog, app: saved.application, name: "Terminal"))
            case 21: navigation.search = "no-such-key"
            default: navigation.editor = nil
            }
            var prompt: Task<String, any Error>?
            if tab == 10 {
                prompt = Task { try await runtime.prompt.ask(reason: "Terminal · 开发服务器 · Git 签名") {} }
                for _ in 0..<100 where !runtime.reviewing { try await Task.sleep(for: .milliseconds(5)) }
                guard runtime.reviewing else { throw Failure.unexpected }
            }
            defer { prompt?.cancel() }
            let rect = switch tab {
            case 8, 12, 13, 20: NSRect(x: 0, y: 0, width: 820, height: 540)
            case 10: NSRect(x: 0, y: 0, width: 600, height: 390)
            default: NSRect(x: 0, y: 0, width: 1000, height: 690)
            }
            let window = NSWindow(contentRect: rect, styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: tab == 8 ? .darkAqua : .aqua)
            defer { window.close() }
            let controller = NSHostingController(rootView: tab == 10
                ? AnyView(PasswordPanel(prompt: scenario.prompt, ticket: scenario.prompt.id).padding(24))
                : AnyView(VaultWindow(runtime: scenario)))
            window.contentViewController = controller
            let view = controller.view
            view.wantsLayer = true
            window.setContentSize(rect.size)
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
            if scenario === empty {
                // The orange notice must span the top of the detail pane. Sample
                // its padding, away from the label and button, in the light fixture.
                let inset = Int(8 * CGFloat(image.pixelsHigh) / rect.height)
                guard let color = image.colorAt(x: image.pixelsWide - inset, y: inset)?.usingColorSpace(.sRGB),
                      color.redComponent > color.blueComponent + 0.02 else {
                    emit("FAIL misplaced authorization notice at \(rect.size)")
                    throw Failure.unexpected
                }
            }
            guard let png = image.representation(using: .png, properties: [:]), png.count > 5000 else { throw Failure.unexpected }
            guard navigation.page == page, snapshots.insert(Data(SHA256.hash(data: png))).inserted else {
                emit("FAIL unchanged workspace page \(tab)")
                throw Failure.unexpected
            }
            // Approval snapshots use indices 13–15 and 22.
            let index = tab >= 19 ? tab + 4 : (tab >= 13 ? tab + 3 : tab)
            emit("VIEW\t\(index)\t\(png.base64EncodedString())")
        }
        emit("PASS workspace navigation, \(pages.count) off-screen views including password and empty library")
        let ids = Set(manager.catalog.pending.map(\.id))
        try await manager.reviewChanges(ids, allow: false)
        guard manager.pendingGroupReviews == 0, manager.activeGrants.count == 1,
              manager.catalog.effective(saved.application, key: reference, operation: .login).limited else {
            throw Failure.unexpected
        }
        manager.revoke(rule.scope)
        guard manager.activeGrants.isEmpty else { throw Failure.unexpected }
        emit("PASS app, key, group, review and active management share a policy and grant store")
        var loginPolicy = manager.snapshot
        loginPolicy.edit(saved, remove: true)
        try await renderApprovals(vault, key, origin, target, loginPolicy)
    }

    private static func renderApprovals(_ vault: VaultStore, _ key: VaultSecret,
                                        _ origin: SigningRequestProvenance, _ target: SigningRequestTarget,
                                        _ loginPolicy: PolicySnapshot) async throws {
        let storage = PolicyMemory()
        _ = try AuthorizationStore(storage: storage).save(loginPolicy, replacing: nil)
        let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: storage)
        handler.interactive = true
        let runtime = Runtime(vault: vault, handler: handler, certificates: CertificateStore(testCertificates: []))
        let prompt = runtime.prompt
        handler.challenge = { _, _, reason in
            let answer = try await prompt.ask(reason: reason, owner: handler.approvals.panels.first?.id) {}
            return answer == "fixture"
        }
        defer { handler.challenge = nil; handler.lock() }
        func submit(_ target: SigningRequestTarget?, from source: SigningRequestProvenance? = nil) -> Task<Void, any Error> {
            Task {
                let request = SignatureRequest(secret: AnySecret(key), provenance: source ?? origin, target: target)
                handler.begin(request)
                defer { handler.end(request) }
                let context = try await handler.authenticatedContext(for: request, context: handler.context(for: request))
                defer { handler.release(context, for: request) }
                try handler.validate(request, context: context, generation: handler.generation)
                try handler.prepareDelivery(request)
                handler.signed(request)
            }
        }
        func render(_ index: Int) async throws {
            let window = NSWindow(contentRect: .init(x: 0, y: 0, width: 570, height: 650),
                                  styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            defer { window.close() }
            let view = NSHostingView(rootView: PendingRequestsView(queue: handler.approvals, prompt: prompt))
            window.contentView = view
            window.setContentSize(.init(width: 570, height: 650))
            view.wantsLayer = true
            try await Task.sleep(for: .milliseconds(120))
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
            guard let png = image.representation(using: .png, properties: [:]), png.count > 5000 else {
                throw Failure.unexpected
            }
            emit("PASS approval view \(index)")
            emit("VIEW\t\(index)\t\(png.base64EncodedString())")
        }
        let first = submit(target)
        let restricted = submit(nil)
        for _ in 0..<100 where handler.approvals.panels.count != 2 { try await Task.sleep(for: .milliseconds(5)) }
        guard let panel = handler.approvals.panels.first, panel.mode == .first else { throw Failure.unexpected }
        try await render(13)
        guard handler.approvals.approve(panel, minutes: 5, remember: nil, edited: true) else { throw Failure.unexpected }
        for _ in 0..<100 where prompt.reason == nil { try await Task.sleep(for: .milliseconds(5)) }
        runtime.workspaceClosed()
        guard prompt.owner == panel.id, prompt.reason != nil else { throw Failure.unexpected }
        try await render(14)
        prompt.finish("fixture")
        try await first.value
        guard handler.approvals.panels.first?.mode == .restricted else { throw Failure.unexpected }
        try await render(15)
        handler.approvals.rejectAll()
        guard case .failure = await restricted.result else { throw Failure.unexpected }
        handler.pause(.sleep)
        handler.resume(.sleep)
        guard let expiry = handler.activeGrants.first?.expiry else { throw Failure.unexpected }
        let restore = submit(target)
        for _ in 0..<100 where prompt.reason == nil { try await Task.sleep(for: .milliseconds(5)) }
        runtime.workspaceClosed()
        guard let recovery = handler.approvals.panels.first, recovery.mode == .restore,
              prompt.owner == recovery.id, prompt.reason != nil else { throw Failure.unexpected }
        let ticket = prompt.id
        let later = submit(target)
        for _ in 0..<100 where handler.approvals.panels.first?.count != 2 { try await Task.sleep(for: .milliseconds(5)) }
        guard handler.approvals.panels.first?.count == 2 else { throw Failure.unexpected }
        restore.cancel()
        guard case .failure(let error) = await restore.result, error is CancellationError,
              handler.approvals.panels.first?.id == recovery.id, prompt.id == ticket,
              prompt.owner == recovery.id, prompt.reason != nil else { throw Failure.unexpected }
        prompt.finish("fixture")
        try await later.value
        guard handler.confirmations == 1, handler.activeGrants.first?.expiry == expiry,
              handler.approvals.panels.isEmpty else { throw Failure.unexpected }
        emit("PASS shared recovery retains the password prompt and expiry after the first caller disconnects")
        emit("PASS independent approval panels, management closure preserves signing and recovery input")

        var login = origin
        login.chain[0] = .init(pid: 2, processName: "ssh", appName: nil, iconURL: nil, path: "/usr/bin/ssh",
                               validSignature: true, parentPID: 1, signingIdentity: "apple:ssh", startTime: 2)
        handler.matchedMode = { .full }
        let limited = submit(.connection(.init(username: "git", hasSignature: true,
            publicKeyAlgorithm: "ecdsa-sha2-nistp384", publicKey: key.publicKey,
            hostKey: Data([1]), host: "fixture.invalid", verified: true)), from: login)
        for _ in 0..<100 where handler.approvals.panels.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        guard let review = handler.approvals.panels.first, review.mode == .full, review.locallyLimited,
              review.matchedMinutes == 30, review.minutes == 5, review.maximum == 5, !review.canSave else {
            throw Failure.unexpected
        }
        try await render(22)
        handler.approvals.rejectAll()
        guard case .failure = await limited.result else { throw Failure.unexpected }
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
        let members = try await repo.snapshot().entries.map(\.secret)
        let signedGroup = try await repo.saveGroup(name: "Test group", members: members, replacing: nil,
                                                   expected: header, master: master)
        let next = UUID().uuidString
        try await repo.changePassword(expected: header, old: password, new: next)
        guard try source.list(.key) == before else { throw Failure.unexpected }
        for collection in VaultKit.Collection.allCases where collection.sync {
            for (account, bytes) in try source.list(collection) {
                try other.put(collection, account, bytes, replacing: nil)
            }
        }
        guard try other.list(.groupTrust).isEmpty, try other.list(.groupDraft).isEmpty else {
            throw Failure.unexpected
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
        let background = try await VaultRepository(storage: other).groups(expected: digest)
        var verified = PolicySnapshot()
        try verified.receive(background)
        guard verified.checkpoints[signedGroup.id]?.head == signedGroup else { throw Failure.unexpected }
        emit("PASS pinned group verification on independent store after password change")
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
                    let response = await agent.handle(request: request, session: session, hosts: nil)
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
                                host: Data? = nil, enrollmentPassword: String? = nil) async throws {
        let controller = try SocketController(path: socket.path)
        let certificates = CertificateStore(testCertificates: [])
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let payload = Data(namespace.utf8).framed + Data().framed + Data("sha512".utf8).framed
        let service = Task<Void, any Error> {
            var notices = SigningNotices()
            var notifications = 0
            var biometricRequests = 0
            var userCancelled = false
            @MainActor func makeHandler() throws -> AuthenticationHandler {
                let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: files)
                guard !handler.policyUnavailable else { throw Failure.unexpected }
                handler.challenge = { candidate, context, reason in
                    guard let selected = candidate.base as? VaultSecret, selected == key else { throw Failure.unexpected }
                    if vault.snapshot.mode == .currentBiometrics {
                        guard enrollmentPassword != nil, biometricRequests < 2 else { throw Failure.unexpected }
                        biometricRequests += 1
                        let cancel = biometricRequests == 2
                        context.localizedCancelTitle = cancel ? "点此取消" : "取消"
                        context.localizedFallbackTitle = ""
                        let instruction = cancel ? "请点「点此取消」· KCSSH 测试 3/3 · 验证拒绝签名" :
                            "KCSSH 测试 2/3 · 请使用触控 ID 为临时密钥签名"
                        emit(cancel ? "ACTION 3 cancel the test signature" : "ACTION 2 approve the test signature")
                        do {
                            return try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                                                    localizedReason: instruction + "\n" + reason)
                        } catch let error as LAError where error.code == .userCancel && cancel {
                            userCancelled = true
                            throw error
                        }
                    }
                    return try await vault.preparePassword(for: key, context: context, reason: reason)
                }
                // Only this dedicated test binary answers the isolated fixture's first-use panel.
                handler.interactive = true
                handler.approvals.onChange = { [weak handler] in
                    guard let queue = handler?.approvals, let current = queue.panels.first,
                          current.needsChoice, !current.authenticating else { return }
                    Task { @MainActor in
                        guard queue.panels.first?.revision == current.revision,
                              queue.panels.first?.authenticating == false else { return }
                        queue.approve(current, minutes: 0, remember: nil, edited: false)
                    }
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
            @MainActor func next() {
                let action = enrollmentPassword != nil && peers.count == 11 ? "DENY" : event
                emit("\(action)\t\(socket.path)\t\(key.openSSH)\t\(key.fingerprint)\t\(peers.count)")
            }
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
                    let response = await agent.handle(request: request, session: session, hosts: nil)
                    guard case .signRequest = request else { continue }
                    if enrollmentPassword != nil && peers.count == 11 {
                        if !userCancelled {
                            emit("FAIL expected a user cancellation, got SSH response \(response.dropFirst(4).first ?? 0)")
                        }
                        guard userCancelled, biometricRequests == 2, response == Data([0, 0, 0, 1, 5]),
                              handler.grants.isEmpty, handler.uses == 10, handler.confirmations == 2,
                              notifications == 1 else { throw Failure.unexpected }
                        emit("PASS user cancellation rejected the signature without a grant or success notice")
                        return
                    }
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
                            if enrollmentPassword != nil {
                                guard biometricRequests == 1 else { throw Failure.unexpected }
                                emit("PASS 10 distinct processes, 1 Touch ID challenge, 9 reuses, 1 notification decision")
                            } else {
                                emit("PASS 10 distinct processes, 1 password challenge, 9 reuses, 1 notification decision")
                            }
                            handler.revoke(scope)
                            if enrollmentPassword != nil {
                                // Allow time to lift the finger before the explicit denial check.
                                try await Task.sleep(for: .seconds(3))
                            }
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
                            guard enrollmentPassword == nil else { throw Failure.unexpected }
                        } else {
                            // Seed only this random test policy. Never register a rule for the running app.
                            rule.minutes = 15
                            rule.notices = .first
                            handler.lock()
                            if let enrollmentPassword {
                                emit("ACTION 1 approve Touch ID for temporary Secure Enclave enrollment")
                                try await vault.perform(.remember(.currentBiometrics, enrollmentPassword))
                                guard vault.snapshot.mode == .currentBiometrics else { throw Failure.unexpected }
                                emit("PASS Touch ID enrollment and Secure Enclave unwrap")
                            }
                            guard let saved = rule.applicationRule else { throw Failure.unexpected }
                            _ = try AuthorizationStore(storage: files).save(PolicySnapshot(rules: [saved]), replacing: anchor)
                            handler = try makeHandler()
                            guard handler.rules.compactMap(\.applicationRule) == [saved] else { throw Failure.unexpected }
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
            try await Task.sleep(for: .seconds(enrollmentPassword == nil ? 45 : 300))
            service.cancel()
        }
        defer { timeout.cancel(); service.cancel() }
        try await service.value
    }
}
#endif
