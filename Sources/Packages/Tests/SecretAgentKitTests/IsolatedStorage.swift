#if SWIFT_PACKAGE || (DEBUG && KCSSH_SIGNED_CHECKS)
import Foundation
import Synchronization
@testable import VaultKit
@testable import SecretAgentKit

final class EphemeralStorage: VaultStorage {
    private let all = Mutex([VaultKit.Collection: [String: Data]]())

    func list(_ collection: VaultKit.Collection) -> [String: Data] {
        all.withLock { $0[collection] ?? [:] }
    }

    func read(_ collection: VaultKit.Collection, _ id: String) -> Data? {
        all.withLock { $0[collection]?[id] }
    }

    func put(_ collection: VaultKit.Collection, _ id: String, _ value: Data, replacing: Data?) throws {
        try all.withLock {
            guard $0[collection]?[id] == replacing else { throw VaultError.conflict }
            $0[collection, default: [:]][id] = value
        }
    }

    func remove(_ collection: VaultKit.Collection, _ id: String) {
        all.withLock { $0[collection]?[id] = nil }
    }
}

final class PolicyMemory: PolicyStorage {
    var anchor: Data?
    var files = [UUID: Data]()
    var failCommit = false
    var loseAcknowledgement = false
    var locked = false
    var damageStaging = false
    func read() throws -> Data? {
        guard !locked else { throw PolicyFailure.locked }
        return anchor
    }
    func commit(_ data: Data, replacing: Data?) throws {
        guard !failCommit, anchor == replacing else { throw PolicyFailure.stale }
        anchor = data
        if loseAcknowledgement { throw PolicyFailure.unavailable }
    }
    func load(_ id: UUID) throws -> Data {
        guard let file = files[id] else { throw PolicyFailure.unavailable }
        return file
    }
    func stage(_ data: Data, id: UUID) { files[id] = damageStaging ? Data(data.dropLast()) : data }
    func discard(_ id: UUID) { files[id] = nil }
}

#endif
