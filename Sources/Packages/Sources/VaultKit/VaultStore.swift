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
    public let name = String(localized: .workspaceIcloud)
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
    }

    public enum Command: Sendable {
        case backup(VaultSecret, password: String)
        case restore(KeyBackup, password: String, confirmedFingerprint: String)
        case initialize(String)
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
        case .reveal, .backup:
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
            try await authenticate(context, reason: String(localized: .vaultReasonQuick), biometric: mode == .currentBiometrics)
            try check()
            try await repository.enroll(mode, expected: expected, password: password, context: AuthenticationReference(value: context))
        }
        func offerEnrollment(_ password: String, expected: Data) async {
            guard let mode = rememberOnSuccess else { return }
            do { try await enroll(mode, expected: expected, password: password) }
            catch { enrollmentWarning = String(localized: .vaultEnrollmentWarning) }
        }
        switch command {
        case .initialize(let password):
            let expected = try await repository.initialize(password: password)
            await offerEnrollment(password, expected: expected)
        case .remember(let mode, let password):
            try await enroll(mode, expected: requireHeader(), password: password)
        case .changePassword(let old, let new):
            let expected = try requireHeader()
            try await authenticate(context, reason: String(localized: .vaultReasonPassword))
            try check()
            try await repository.changePassword(expected: expected, old: old, new: new)
        default:
            let expected = try requireHeader()
            let reason: String
            switch command {
            case .backup(let key, let passphrase):
                guard let password, password != passphrase, passphrase.count >= 12, passphrase.utf8.count <= 1024
                else { throw VaultError.backupPassword }
                reason = String(localized: .vaultReasonBackup(fingerprint: key.fingerprint))
            case .restore:
                guard password != nil else { throw VaultError.locked }
                reason = String(localized: .vaultReasonRestore)
            case .reveal: reason = String(localized: .vaultReveal)
            case .retryDeletions: reason = String(localized: .vaultReasonCleanup)
            case .delete: reason = String(localized: .vaultReasonDelete)
            case .enable: reason = String(localized: .vaultReasonEnable)
            case .edit, .saveGroup, .mergeGroup, .resolveGroup, .revealGroups: reason = String(localized: .vaultReasonEdit)
            default: reason = String(localized: .vaultReasonCreate)
            }
            let passwordConfirms: Bool = switch command {
            case .create, .enable: password != nil
            default: false
            }
            if !passwordConfirms {
                try await authenticate(context, reason: reason, biometric: password == nil && snapshot.mode == .currentBiometrics)
            }
            try check()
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
        let generation = version
        let expected = try requireHeader()
        guard snapshot.mode == .password, let requestPassword else { throw VaultError.locked }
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
