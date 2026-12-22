import Foundation
import CryptoKit
import Observation
import SecretKit
import LocalAuthentication

// LAContext has reference semantics. Only one biometric evaluation may own it at a time.
struct AuthenticationReference: @unchecked Sendable { let value: LAContext }

/// The management window and signing service share one instance in the login item.
/// No API returns a private key, password or vault root to another process.
@Observable @MainActor public final class VaultStore: SecretStore {
    public let id = UUID()
    public var name: String { String(appLocalized: .workspaceIcloud) }
    public var isAvailable: Bool { lastError == nil }
    public private(set) var snapshot = VaultSnapshot.empty
    public private(set) var lastError: String?
    public private(set) var secrets: [VaultSecret] = []
    // Names are cached by the verified revision, never by display text or UUID alone.
    public private(set) var groupNames: [GroupRevision: String] = [:]
    public var onGroupSync: ((GroupSync) -> Bool)?
    public private(set) var groupSyncError: String?
    public var onKeysRevoked: (([VaultSecret]) -> Void)?
    public var onInvalidated: (() -> Void)?
    #if os(macOS)
    public var prepareVaultRetirement: ((String) throws -> @MainActor () throws -> Void)?

    public func rebuildPlan() async throws -> VaultRebuildPlan {
        guard operation == nil else { throw VaultError.busy }
        return try await repository.rebuildPlan(expected: requireHeader())
    }
    #endif
    public var requestPassword: ((String) async throws -> String)?
    private let repository: VaultRepository
    private var version = UUID()
    private var pendingManagement: LAContext?
    private var operation: Task<ManagementOutput?, any Error>?
    public private(set) var enrollmentWarning: String?
    private var refreshID = UUID()

    private final class SigningAccess {
        let id: String
        let digest: Data
        let field: SymmetricKey
        init(secret: VaultSecret, field: SymmetricKey) {
            id = secret.id
            digest = secret.revisionDigest
            self.field = field
        }
    }
    private let signingAccess = NSMapTable<LAContext, SigningAccess>(keyOptions: [.weakMemory, .objectPointerPersonality],
                                                                    valueOptions: .strongMemory)
    public init() { repository = VaultRepository() }
    init(storage: any VaultStorage) { repository = VaultRepository(storage: storage) }

    package func passwordCheckDigest() async throws -> Data {
        try await repository.passwordCheckDigest()
    }

    package func verifyPassword(_ password: String, expected: Data) async throws {
        guard operation == nil else { throw VaultError.busy }
        let generation = version
        try await repository.verifyPassword(password, expected: expected)
        try Task.checkCancellation()
        guard generation == version else { throw VaultError.revoked }
    }

    public func lock() {
        version = UUID()
        operation?.cancel()
        pendingManagement?.invalidate()
        pendingManagement = nil
        groupNames.removeAll()
        signingAccess.removeAllObjects()
    }

    public func invalidate(_ context: LAContext) {
        signingAccess.removeObject(forKey: context)
    }

    private func revoke(_ removed: [VaultSecret]) {
        guard !removed.isEmpty else { return }
        let ids = Set(removed.map(\.id))
        for case let context as LAContext in signingAccess.keyEnumerator().allObjects {
            if let access = signingAccess.object(forKey: context), ids.contains(access.id) {
                signingAccess.removeObject(forKey: context)
                context.invalidate()
            }
        }
        if let onKeysRevoked { onKeysRevoked(removed) }
        else { onInvalidated?() }
    }

    private func withdraw(_ secret: VaultSecret) {
        secrets.removeAll { $0.id == secret.id }
        revoke([secret])
        NotificationCenter.default.post(name: .secretStoreReloaded, object: self)
    }

    private func requireHeader() throws -> Data {
        guard lastError == nil, let digest = snapshot.headerDigest else { throw VaultError.missing }
        return digest
    }

    private var completedRefresh: UUID?

    public func refreshForResume() async -> Bool {
        guard operation == nil else { return false }
        let previous = completedRefresh
        await reloadSecrets()
        return lastError == nil && completedRefresh != previous && completedRefresh == refreshID
    }

    public func reloadSecrets() async {
        // A snapshot taken between enabling keys and optional enrollment would
        // interpret our own change as a remote revocation and cancel the prompt.
        // Each signing operation still checks current storage independently.
        guard operation == nil else { return }
        let request = UUID()
        refreshID = request
        let original = snapshot
        let recovering = lastError != nil
        let old = secrets
        do {
            let next = try await repository.snapshot()
            guard refreshID == request else { return }
            if let digest = next.headerDigest, onGroupSync != nil {
                let generation = version
                do {
                    let changes = try await repository.groups(expected: digest)
                    guard request == refreshID, version == generation else { return }
                    if onGroupSync?(changes) == true {
                        try await repository.acknowledgeGroups(changes)
                        guard request == refreshID, version == generation else { return }
                    }
                    groupSyncError = nil
                } catch {
                    guard request == refreshID, version == generation else { return }
                    groupSyncError = error.localizedDescription
                }
            }
            completedRefresh = request
            snapshot = next
            lastError = nil
            secrets = next.entries.filter(\.enabled).map(\.secret)
        } catch {
            guard refreshID == request else { return }
            lastError = error.localizedDescription
            secrets = []
        }
        if original.headerDigest != snapshot.headerDigest || original.mode != snapshot.mode || lastError != nil {
            lock()
            onInvalidated?()
        } else {
            revoke(old.filter { !secrets.contains($0) })
        }
        // During a failed read the Agent exposes no identities, but leaves files
        // intact. Reconcile files on recovery even when the result is still empty.
        if lastError == nil, old != secrets || recovering {
            NotificationCenter.default.post(name: .secretStoreReloaded, object: self)
        }
    }

    public enum ManagementOutput: Sendable {
        case note(String)
        case backup(KeyBackup)
        case batchBackup(KeyBatchBackup)
        case restoredCount(Int)
    }

    public enum Command: Sendable {
        case backup(VaultSecret, password: String)
        case backupBatch([VaultSecret])
        case restoreBatch(KeyBatchBackup, sourcePassword: String, confirmedFingerprints: [String])
        case restore(KeyBackup, password: String, confirmedFingerprint: String)
        case initialize(String)
        #if os(macOS)
        case rebuild(VaultRebuildPlan, newPassword: String)
        #endif
        case changePassword(String, String)
        case remember(DeviceMode, String)
        case forget
        case create(String, String, String, VaultAlgorithm)
        case enable([VaultSecret])
        case disable(VaultSecret)
        case edit(VaultSecret, String, String, String?)
        case reveal(VaultSecret)
        case delete(VaultSecret)
        case retryDeletions
        case revealGroups([GroupRevision])
        case resolveGroup(GroupRevision, GroupRevision, name: String?, members: [VaultSecret], preserving: Set<PolicyKey> = [])
        case saveGroup(name: String?, members: [VaultSecret], replacing: GroupRevision?, preserving: Set<PolicyKey> = [])
        case mergeGroup(base: GroupRevision, local: GroupRevision, remote: GroupRevision)
    }

    private func authenticate(_ context: LAContext, reason: String, biometric: Bool = false) async throws {
        let policy: LAPolicy = biometric ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        guard try await context.evaluatePolicy(policy, localizedReason: reason) else { throw VaultError.revoked }
    }

    @discardableResult
    public func perform(_ command: Command, password: String? = nil,
                        rememberOnSuccess: DeviceMode? = nil) async throws -> ManagementOutput? {
        guard operation == nil else { throw VaultError.busy }
        try Task.checkCancellation()
        enrollmentWarning = nil
        let revoking: Bool
        switch command {
        case .disable(let secret):
            guard rememberOnSuccess == nil else { throw VaultError.invalid }
            revoking = true
            withdraw(secret)
        case .forget:
            guard rememberOnSuccess == nil else { throw VaultError.invalid }
            revoking = true
            lock()
            onInvalidated?()
        case .initialize, .enable:
            guard rememberOnSuccess != .password else { throw VaultError.invalid }
            revoking = false
        default:
            guard rememberOnSuccess == nil else { throw VaultError.invalid }
            revoking = false
        }
        refreshID = UUID()
        let before = version
        let work = Task { try await apply(command, password: password, rememberOnSuccess: rememberOnSuccess) }
        operation = work
        // Revocation immediately closes the editor via onInvalidated. Its
        // disappearance must not cancel the requested device-only removal.
        let result = await withTaskCancellationHandler {
            await work.result
        } onCancel: { if !revoking { work.cancel() } }
        operation = nil
        switch command {
        case .reveal, .backup, .backupBatch:
            try Task.checkCancellation()
            guard before == version else { throw VaultError.revoked }
            return try result.get()
        default: break
        }
        // A partially completed change must be reflected even if a later device-only write failed.
        await reloadSecrets()
        return try result.get()
    }

    private func apply(_ command: Command, password: String?, rememberOnSuccess: DeviceMode?) async throws -> ManagementOutput? {
        if case .forget = command {
            try await repository.forget()
            return nil
        }
        if case .disable(let secret) = command {
            try await repository.disable(secret)
            return nil
        }
        try Task.checkCancellation()
        let context = LAContext()
        let generation = version
        pendingManagement = context
        defer {
            if pendingManagement === context {
                pendingManagement = nil
                context.invalidate()
            }
        }
        func check() throws {
            try Task.checkCancellation()
            guard version == generation else { throw VaultError.revoked }
        }
        func enroll(_ mode: DeviceMode, expected: Data, password: String) async throws {
            try check()
            try await authenticate(context, reason: String(appLocalized: .vaultReasonQuick), biometric: mode == .currentBiometrics)
            try check()
            try await repository.enroll(mode, expected: expected, password: password, context: AuthenticationReference(value: context))
        }
        func offerEnrollment(_ password: String, expected: Data) async {
            guard let mode = rememberOnSuccess else { return }
            do { try await enroll(mode, expected: expected, password: password) }
            catch { enrollmentWarning = String(appLocalized: .vaultEnrollmentWarning) }
        }
        switch command {
        case .initialize(let password):
            let expected = try await repository.initialize(password: password)
            await offerEnrollment(password, expected: expected)
        #if os(macOS)
        case .rebuild(let plan, let newPassword):
            guard try requireHeader() == plan.header else { throw VaultError.conflict }
            let fresh = try await repository.prepareRebuild(password: newPassword)
            try check()
            try await authenticate(context, reason: String(appLocalized: .vaultRebuild),
                                   biometric: password == nil && snapshot.mode == .currentBiometrics)
            try check()
            let master = try await repository.unlock(expected: plan.header, password: password,
                                                       context: AuthenticationReference(value: context))
            try check()
            let retirePolicy = try prepareVaultRetirement?(plan.vault)
            try await repository.clearForRebuild(plan, master: master)
            do {
                try retirePolicy?()
                _ = try await repository.install(fresh)
            } catch { throw VaultError.rebuildIncomplete }
        #endif
        case .remember(let mode, let password):
            try await enroll(mode, expected: requireHeader(), password: password)
        case .changePassword(let old, let new):
            let expected = try requireHeader()
            try await authenticate(context, reason: String(appLocalized: .vaultReasonPassword))
            try check()
            try await repository.changePassword(expected: expected, old: old, new: new)
        default:
            let expected = try requireHeader()
            let reason: String
            switch command {
            case .backup(let key, let passphrase):
                guard let password, password != passphrase, passphrase.count >= 12, passphrase.utf8.count <= 1024
                else { throw VaultError.backupPassword }
                reason = String(appLocalized: .vaultReasonBackup(fingerprint: key.fingerprint))
            case .backupBatch(let selected):
                guard let password, !password.isEmpty else { throw VaultError.locked }
                reason = String(appLocalized: .vaultReasonBackup(fingerprint: "iCloud × \(selected.count)"))
            case .restore, .restoreBatch:
                guard let password, !password.isEmpty else { throw VaultError.locked }
                reason = String(appLocalized: .vaultReasonRestore)
            case .reveal: reason = String(appLocalized: .vaultReveal)
            case .retryDeletions: reason = String(appLocalized: .vaultReasonCleanup)
            case .delete: reason = String(appLocalized: .vaultReasonDelete)
            case .enable: reason = String(appLocalized: .vaultReasonEnable)
            case .edit, .saveGroup, .mergeGroup, .resolveGroup, .revealGroups: reason = String(appLocalized: .vaultReasonEdit)
            default: reason = String(appLocalized: .vaultReasonCreate)
            }
            let passwordConfirms: Bool = switch command {
            case .create, .enable: password != nil
            default: false
            }
            if !passwordConfirms {
                try await authenticate(context, reason: reason, biometric: password == nil && snapshot.mode == .currentBiometrics)
            }
            try check()
            if case .backupBatch(let selected) = command {
                guard let password else { throw VaultError.locked }
                let archive = try await repository.backupBatch(selected, expected: expected, password: password)
                try check()
                return .batchBackup(archive)
            }
            let master = try await repository.unlock(expected: expected, password: password, context: AuthenticationReference(value: context))
            try check()
            switch command {
            case .create(let name, let note, let privateNote, let algorithm):
                try await repository.create(master, expected: expected, name: name, note: note,
                                            secretNote: privateNote, algorithm: algorithm)
            case .enable(let selected):
                try await repository.enable(selected, master: master, expected: expected)
                if let password { await offerEnrollment(password, expected: expected) }
            case .edit(let secret, let name, let note, let privateNote):
                try await repository.edit(secret, master: master, expected: expected, name: name, note: note, secretNote: privateNote)
            case .reveal(let secret):
                let result = try await repository.readNote(secret, master: master, expected: expected)
                try check()
                return .note(result)
            case .backup(let secret, let passphrase):
                let backup = try await repository.backup(secret, master: master, expected: expected, password: passphrase)
                try check()
                return .backup(backup)
            case .restore(let backup, let passphrase, let fingerprint):
                try await repository.restore(backup, master: master, expected: expected,
                                             password: passphrase, confirmedFingerprint: fingerprint)
            case .restoreBatch(let archive, let sourcePassword, let fingerprints):
                let count = try await repository.restoreBatch(archive, master: master, expected: expected,
                                                              password: sourcePassword, confirmedFingerprints: fingerprints)
                return .restoredCount(count)
            case .delete(let secret):
                withdraw(secret)
                try await repository.delete(secret, master: master, expected: expected)
            case .saveGroup(let name, let members, let prior, let preserving):
                let saved = try await repository.saveGroup(name: name, members: members, replacing: prior,
                                                           preserving: preserving, expected: expected, master: master)
                try check()
                groupNames = groupNames.filter { $0.key.id != saved.id }
                groupNames[saved] = name
            case .resolveGroup(let first, let second, let name, let members, let preserving):
                let saved = try await repository.resolveGroup(first, second, name: name, members: members,
                                                               preserving: preserving, expected: expected, master: master)
                try check()
                groupNames = groupNames.filter { $0.key.id != saved.id }
                groupNames[saved] = name
            case .revealGroups(let groups):
                var names: [GroupRevision: String] = [:]
                for group in groups where !group.deleted {
                    names[group] = try await repository.groupName(group, expected: expected, master: master)
                    try check()
                }
                groupNames = names
            case .mergeGroup(let base, let local, let remote):
                _ = try await repository.mergeGroup(base: base, local: local, remote: remote,
                                                    expected: expected, master: master)
            case .retryDeletions:
                try await repository.retryDeletions(master: master, expected: expected)
            default: throw VaultError.invalid
            }
        }
        return nil
    }

    public func preparePassword(for secret: VaultSecret, context: LAContext, reason: String) async throws -> Bool {
        guard let requestPassword else { throw VaultError.locked }
        return try await preparePassword(for: secret, context: context, reason: reason, prompt: requestPassword)
    }

    private func preparePassword(for secret: VaultSecret, context: LAContext, reason: String,
                                 prompt requestPassword: (String) async throws -> String) async throws -> Bool {
        let generation = version
        let expected = try requireHeader()
        guard snapshot.mode == .password else { throw VaultError.locked }
        let password = try await requestPassword(reason)
        try Task.checkCancellation()
        guard generation == version, secrets.contains(secret) else { throw VaultError.revoked }
        let master = try await repository.unlock(expected: expected, password: password, context: AuthenticationReference(value: context))
        let field = try await repository.signingField(secret, master: master, expected: expected)
        try Task.checkCancellation()
        guard generation == version, secrets.contains(secret) else { throw VaultError.revoked }
        signingAccess.setObject(SigningAccess(secret: secret, field: field), forKey: context)
        return true
    }

    // Used when there is no local Agent socket (iOS). Binds each unlock to a single key,
    // enables it in the same pass on first use, and releases all material immediately after signing.
    package func signForTerminal(_ data: Data, fingerprint: String, enableReason: String, signReason: String,
                                 prompt: @escaping @MainActor @Sendable (String) async throws -> String) async throws -> (VaultSecret, Data) {
        guard operation == nil else { throw VaultError.busy }
        await reloadSecrets()
        guard lastError == nil else { throw VaultError.missing }
        let matches = snapshot.entries.filter { $0.secret.fingerprint == fingerprint }
        guard matches.count == 1, let entry = matches.first else { throw VaultError.revoked }
        let context = LAContext()
        defer { invalidate(context); context.invalidate() }
        if !entry.enabled {
            let generation = version
            let expected = try requireHeader()
            let password = try await prompt(enableReason)
            try Task.checkCancellation()
            guard operation == nil else { throw VaultError.busy }
            guard generation == version else { throw VaultError.revoked }
            let reference = AuthenticationReference(value: context)
            let work = Task { () throws -> (VaultSecret, Data) in
                let master = try await repository.unlock(expected: expected, password: password, context: reference)
                try Task.checkCancellation()
                guard generation == version else { throw VaultError.revoked }
                try await repository.enable([entry.secret], master: master, expected: expected)
                let field = try await repository.signingField(entry.secret, master: master, expected: expected)
                try Task.checkCancellation()
                guard generation == version else { throw VaultError.revoked }
                let signature = try await repository.sign(data, secret: entry.secret, field: field, expected: expected)
                guard generation == version else { throw VaultError.revoked }
                return (entry.secret, signature)
            }
            let placeholder = Task<ManagementOutput?, any Error> { _ = try await work.value; return nil }
            operation = placeholder
            let outcome = await withTaskCancellationHandler {
                await work.result
            } onCancel: { work.cancel() }
            _ = await placeholder.result
            operation = nil
            await reloadSecrets()
            try Task.checkCancellation()
            guard generation == version else { throw VaultError.revoked }
            let (signedSecret, signature) = try outcome.get()
            guard secrets.contains(signedSecret) else { throw VaultError.revoked }
            return (signedSecret, signature)
        }
        let key = entry.secret
        guard secrets.contains(key) else { throw VaultError.revoked }
        if snapshot.mode == .password {
            _ = try await preparePassword(for: key, context: context, reason: signReason, prompt: prompt)
        } else {
            try await authenticate(context, reason: signReason, biometric: snapshot.mode == .currentBiometrics)
        }
        try Task.checkCancellation()
        let signature = try await sign(data, using: key, reference: AuthenticationReference(value: context))
        return (key, signature)
    }

    nonisolated public func sign(data: Data, with secret: VaultSecret, for provenance: SigningRequestProvenance,
                     target: SigningRequestTarget?, context: LAContext?) async throws -> Data {
        guard let context else { throw VaultError.locked }
        return try await sign(data, using: secret, reference: AuthenticationReference(value: context))
    }

    private func sign(_ data: Data, using secret: VaultSecret, reference: AuthenticationReference) async throws -> Data {
        let context = reference.value
        let generation = version
        guard secrets.contains(secret) else { throw VaultError.revoked }
        let expected = try requireHeader()
        let field: SymmetricKey
        if let access = signingAccess.object(forKey: context), access.digest == secret.revisionDigest {
            field = access.field
        } else {
            guard snapshot.mode != .password else { throw SigningAccessExpired() }
            do {
                let master = try await repository.unlock(expected: expected, password: nil, context: reference)
                field = try await repository.signingField(secret, master: master, expected: expected)
            } catch let error as LAError where error.code == .invalidContext {
                throw SigningAccessExpired()
            }
        }
        try Task.checkCancellation()
        guard version == generation, secrets.contains(secret) else { throw VaultError.revoked }
        let result = try await repository.sign(data, secret: secret, field: field, expected: expected)
        guard version == generation, secrets.contains(secret) else { throw VaultError.revoked }
        return result
    }
}
