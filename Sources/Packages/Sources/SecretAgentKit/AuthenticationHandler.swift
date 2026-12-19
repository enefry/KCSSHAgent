@unsafe @preconcurrency import LocalAuthentication
import SecretKit
import Foundation
import SettingsKit

/// In-memory authorization bound to one request or an explicit set of requests.
public final class AuthenticationContext: AuthenticationContextProtocol {

    /// The key being authorized.
    public let secret: AnySecret
    /// The system authentication session, never encoded or restored from disk.
    public let laContext: LAContext?

    private let ids: Set<UUID>
    @MainActor private var completed = Set<UUID>()
    @MainActor func finish(_ request: SignatureRequest) -> Bool {
        completed.insert(request.id)
        return ids.isSubset(of: completed)
    }

    init<SecretType: Secret>(secret: SecretType, requests: Set<SignatureRequest>, force: Bool = false) {
        self.secret = AnySecret(secret)
        ids = Set(requests.map(\.id))
        if secret.authenticationRequirement.required || force {
            let newContext = LAContext()
            newContext.localizedCancelTitle = String(localized: .authContextRequestDenyButton)
            let appName = requests.first!.provenance.origin.displayName
            if requests.count > 1 {
                newContext.localizedReason = String(localized: .authContextRequestMultiple(appName: appName, secretName: secret.name))
            } else {
                newContext.localizedReason = String(localized: .authContextRequestSignatureDescription(appName: appName, secretName: secret.name))
            }
            laContext = newContext
        } else {
            laContext = nil
        }
    }

    /// A boolean describing whether or not the context is still valid.
    public func valid(for request: SignatureRequest) -> Bool {
        ids.contains(request.id)
    }

    public func evaluate(requireBiometrics: Bool) async throws -> Bool {
        guard let laContext else { return false }
        let policy: LAPolicy = requireBiometrics ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        var error: NSError?
        guard unsafe laContext.canEvaluatePolicy(policy, error: &error) else {
            guard let error else { return false }
            if error.domain == LAErrorDomain && error.code == Int(kLAErrorAppCancel) {
                // Context was invalidated explicitly by the app, probably in response to batching.
                return false
            } else {
                throw error
            }
        }
        return try await laContext.evaluatePolicy(policy, localizedReason: laContext.localizedReason)
    }

    public func cancel() async {
        laContext?.invalidate()
    }

}

@MainActor public protocol AuthenticationHandlerProtocol: Observable {
    var batchableRequests: [[SignatureRequest]] { get }
    func setPendingRequestHandler(_ handler: @escaping () async throws -> Void)
    func authenticatedContext(for request: SignatureRequest, context: any AuthenticationContextProtocol) async throws -> (any AuthenticationContextProtocol)?
    func cancelPending()
    func requestAuthentication(for requests: Set<SignatureRequest>) async throws
}

@Observable @MainActor public class AuthenticationHandler: AuthenticationHandlerProtocol {

    public struct Grant: Identifiable {
        public let id: UUID
        public let rule: AuthorizationRule
        public var uses: Int
        // Keep an unused approval only while at least one delivery is pending.
        var pending: Set<UUID> = []
        public var lastUse: Date?
        var expiry: ContinuousClock.Instant
        let context: any AuthenticationContextProtocol
        public var remaining: Int { max(0, Int(ContinuousClock.now.duration(to: expiry).components.seconds)) }
    }

    public struct Event: Identifiable {
        public let id = UUID()
        public let date = Date()
        public let rule: AuthorizationRule
        public let result: String
    }

    public private(set) var rules: [AuthorizationRule] = []
    public private(set) var activity: [Event] = []
    public private(set) var grants: [AuthorizationScope: Grant] = [:]
    public private(set) var policyError: String?
    public var policyUnavailable: Bool { policyError != nil }

    private func failPolicy(_ error: any Error) {
        policyError = (error as? PolicyFailure ?? .invalid).localizedDescription
    }
    public private(set) var generation = UUID()
    public var challenge: (@MainActor (AnySecret, LAContext, String) async throws -> Bool?)?
    public var onSuccess: (@MainActor (AuthorizationRule, Bool) -> Void)?
    public var onInvalidate: (@MainActor (LAContext) -> Void)?
    public var sessionActive: @MainActor () -> Bool = { true }
    public var onLock: (@MainActor () -> Void)?
    public private(set) var confirmations = 0
    public private(set) var uses = 0
    public private(set) var reuses = 0
    private var policy: AuthorizationStore?
    private var policyData: Data?
    private let batchThreshold: @MainActor () -> Int?
    private var presentPendingAuth: (() async throws -> Void)?
    private var activeContext: (any AuthenticationContextProtocol)?
    private var activeTask: Task<Bool, any Error>?
    private var batchActive = false
    private var reviewing = false
    private var reviewTask: Task<Bool, any Error>?
    private var reviewContext: LAContext?
    private var changing: LAContext?
    private var waitingRequests: Set<SignatureRequest> = []
    private var approved: [UUID: AuthenticationContext] = [:]
    private struct Flight {
        let id: UUID
        let context: any AuthenticationContextProtocol
        let task: Task<Bool, any Error>
        var waiters: [UUID: CheckedContinuation<Void, any Error>] = [:]
    }
    private var flights: [AuthorizationScope: Flight] = [:]

    private var approvalTimeout = Duration.seconds(120)
    private var now: @MainActor () -> ContinuousClock.Instant = { .now }

    public convenience init(settingsStore: SettingsStore) {
        self.init(settingsStore: settingsStore, policyStorage: PolicyFiles())
    }

    init(settingsStore: SettingsStore, policyStorage: any PolicyStorage) {
        batchThreshold = {
            settingsStore.multipleRequestScreenEnabled ? max(2, settingsStore.multipleRequestScreenCountThreshold) : nil
        }
        let store = AuthorizationStore(storage: policyStorage)
        policy = store
        do { (policyData, rules) = try store.load() }
        catch { failPolicy(error) }
    }

    init(settingsStore _: SettingsStore, testing rules: [AuthorizationRule], testBatchThreshold: Int? = 2,
         approvalTimeout: Duration = .seconds(120), now: @escaping @MainActor () -> ContinuousClock.Instant = { .now }) {
        self.approvalTimeout = approvalTimeout
        self.now = now
        batchThreshold = { testBatchThreshold }
        self.rules = rules
    }

    public func setPendingRequestHandler(_ handler: @escaping () async throws -> Void) {
        presentPendingAuth = handler
    }

    public func retryPolicy() {
        guard let policy, policyUnavailable, changing == nil else { return }
        lock()
        do {
            (policyData, rules) = try policy.load()
            policyError = nil
        } catch { failPolicy(error) }
    }

    public func update(_ rule: AuthorizationRule?, remove: Bool = false) async throws {
        guard let policy, sessionActive(), changing == nil else { throw PolicyFailure.unavailable }
        if rule != nil { try checkPolicy() }
        let oldAnchor = try policy.storage.read()
        guard rule == nil || oldAnchor == policyData else { throw PolicyFailure.stale }
        lock()
        let before = generation
        var updated = rules
        let reason: String
        if let rule {
            guard !policyUnavailable, rule.valid else { throw PolicyFailure.invalid }
            updated.removeAll { $0.id == rule.id }
            if !remove { updated.append(rule) }
            let action: String
            if remove { action = String(localized: .policyRemove) }
            else if rule.denied { action = String(localized: .policyDeny) }
            else if rule.minutes == 0 { action = String(localized: .policyAsk) }
            else { action = String(localized: .policyAllow(minutes: rule.minutes)) }
            reason = "\(action) · \(rule.app) · \(rule.key) · \(rule.scope.operationTitle)"
        } else {
            guard policyUnavailable else { throw PolicyFailure.invalid }
            updated = []
            reason = String(localized: .policyResetReason)
        }
        let context = LAContext()
        changing = context
        defer {
            if changing === context {
                changing = nil
                context.invalidate()
            }
        }
        guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason),
              generation == before, sessionActive(), !Task.isCancelled else { throw PolicyFailure.stale }
        do {
            if rule != nil {
                guard try policy.load().0 == oldAnchor else { throw PolicyFailure.stale }
            }
            policyData = try policy.save(updated, replacing: oldAnchor, reset: rule == nil)
            rules = updated
            policyError = nil
        } catch {
            failPolicy(error)
            throw error
        }
    }

    private func invalidate(_ context: LAContext?) {
        guard let context else { return }
        context.invalidate()
        onInvalidate?(context)
    }

    func release(_ context: (any AuthenticationContextProtocol)?, for request: SignatureRequest) {
        let scope = AuthorizationScope(request)
        if let grant = grants[scope], grant.context.laContext === context?.laContext {
            abandonDelivery(request.id, scope: scope)
            return
        }
        guard let context = context as? AuthenticationContext, context.finish(request) else { return }
        invalidate(context.laContext)
    }

    public func revoke(_ scope: AuthorizationScope) {
        if let grant = grants.removeValue(forKey: scope) { invalidate(grant.context.laContext) }
        if let flight = flights.removeValue(forKey: scope) {
            flight.task.cancel()
            invalidate(flight.context.laContext)
            for waiter in flight.waiters.values { waiter.resume(throwing: CancellationError()) }
        }
    }

    public func expire() {
        for (scope, grant) in grants where grant.expiry <= now() { revoke(scope) }
    }

    public func lock() {
        generation = UUID()
        changing?.invalidate()
        changing = nil
        confirmations = 0
        uses = 0
        reuses = 0
        for scope in Set(grants.keys).union(flights.keys) { revoke(scope) }
        cancelPending()
        activity.removeAll()
        onLock?()
    }

    public func cancelPending() {
        activeTask?.cancel()
        invalidate(activeContext?.laContext)
        reviewTask?.cancel()
        invalidate(reviewContext)
        var invalidated = Set<ObjectIdentifier>()
        for context in approved.values where invalidated.insert(ObjectIdentifier(context)).inserted {
            invalidate(context.laContext)
        }
        approved.removeAll()
        waitingRequests.removeAll()
        batchActive = false
    }

    private func checkPolicy() throws {
        guard sessionActive() else {
            lock()
            throw PolicyFailure.locked
        }
        guard changing == nil else { throw PolicyFailure.unavailable }
        guard let policy else { return }
        guard !policyUnavailable else { throw PolicyFailure.unavailable }
        do {
            let (data, _) = try policy.load()
            guard data == policyData else { throw PolicyFailure.stale }
        } catch {
            failPolicy(error)
            lock()
            throw error
        }
    }

    private func rule(for request: SignatureRequest) -> AuthorizationRule {
        var candidate = AuthorizationRule(request)
        if let saved = rules.first(where: { $0.scope == candidate.scope }) {
            candidate.denied = saved.denied
            candidate.minutes = saved.minutes
            candidate.notices = saved.notices
        }
        return candidate
    }

    private func record(_ rule: AuthorizationRule, _ result: String) {
        activity.insert(Event(rule: rule, result: result), at: 0)
        if activity.count > 100 { activity.removeLast() }
    }

    private func evaluation(_ context: any AuthenticationContextProtocol, request: SignatureRequest,
                            rule: AuthorizationRule, deadline: ContinuousClock.Instant? = nil) -> Task<Bool, any Error> {
        let end = deadline ?? ContinuousClock.now.advanced(by: approvalTimeout)
        let operation = Task {
            let accepted = try await self.evaluate(context, request: request, rule: rule)
            try Task.checkCancellation()
            return accepted && .now < end
        }
        let timer = Task {
            do { try await Task.sleep(until: end, clock: .continuous) } catch { return }
            operation.cancel()
            self.invalidate(context.laContext)
        }
        return Task {
            defer { timer.cancel() }
            return try await withTaskCancellationHandler {
                try await operation.value
            } onCancel: {
                operation.cancel()
            }
        }
    }

    private func evaluate(_ context: any AuthenticationContextProtocol, request: SignatureRequest,
                          rule: AuthorizationRule) async throws -> Bool {
        try Task.checkCancellation()
        confirmations += 1
        if let la = context.laContext {
            let suffix: String
            if rule.minutes == 0 {
                suffix = String(localized: .policyOnce)
            } else {
                let expiry = Date.now.addingTimeInterval(Double(rule.minutes * 60)).formatted(date: .omitted, time: .shortened)
                suffix = String(localized: .policyExpiry(minutes: rule.minutes, time: expiry))
            }
            let scope = rule.scope
            let source = scope.restrictionReason.map { "\(rule.app) (\($0))" } ?? rule.app
            la.localizedReason = "\(source) · \(rule.key) …\(scope.fingerprint.suffix(10)) · \(scope.operationTitle) · \(suffix)"
            if let answer = try await challenge?(request.secret, la, la.localizedReason) { return answer }
        }
        return try await context.evaluate(requireBiometrics: request.secret.authenticationRequirement == .biometryCurrent)
    }

    public func authenticatedContext(for request: SignatureRequest, context: any AuthenticationContextProtocol) async throws -> (any AuthenticationContextProtocol)? {
        try checkPolicy()
        try Task.checkCancellation()
        expire()
        let rule = rule(for: request)
        let scope = rule.scope
        if rule.denied || (!scope.reusable && rules.contains(where: { $0.denied && $0.scope.keyID == scope.keyID })) {
            record(rule, String(localized: .activityDenied))
            throw PolicyFailure.denied
        }
        if !request.secret.authenticationRequirement.required && rule.minutes == 0 { return context }
        let start = generation
        do {
            if scope.reusable, rule.minutes > 0 {
                return try await sharedAuthentication(request, rule: rule, context: context)
            }
            return try await waitForAuthentication(for: request, context: context)
        } catch {
            if start == generation { record(rule, String(localized: .activityUnapproved)) }
            throw error
        }
    }

    private func sharedAuthentication(_ request: SignatureRequest, rule: AuthorizationRule,
                                      context: any AuthenticationContextProtocol) async throws -> any AuthenticationContextProtocol {
        let scope = rule.scope
        if let grant = grants[scope] {
            if grant.uses == 0 { grants[scope]?.pending.insert(request.id) }
            return grant.context
        }
        // A duplicate registration must never replace a suspended continuation.
        guard flights[scope]?.waiters[request.id] == nil else { throw PolicyFailure.invalid }
        let id = flights[scope]?.id ?? UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (waiter: CheckedContinuation<Void, any Error>) in
                if flights[scope] == nil {
                    let task = evaluation(context, request: request, rule: rule)
                    flights[scope] = Flight(id: id, context: context, task: task)
                    Task {
                        let result = await task.result
                        self.completeFlight(id, rule: rule, result: result)
                    }
                }
                flights[scope]?.waiters[request.id] = waiter
            }
        } onCancel: {
            Task { @MainActor in
                guard self.flights[scope]?.id == id,
                      let waiter = self.flights[scope]?.waiters.removeValue(forKey: request.id) else { return }
                waiter.resume(throwing: CancellationError())
                if self.flights[scope]?.waiters.isEmpty == true { self.revoke(scope) }
            }
        }
        // The socket may have closed while the approval was being handed off.
        guard let grant = grants[scope], grant.id == id else { throw CancellationError() }
        if Task.isCancelled {
            abandonDelivery(request.id, scope: scope)
            throw CancellationError()
        }
        return grant.context
    }

    private func completeFlight(_ id: UUID, rule: AuthorizationRule, result: Result<Bool, any Error>) {
        let scope = rule.scope
        guard flights[scope]?.id == id, let flight = flights.removeValue(forKey: scope) else { return }
        do {
            guard try result.get() else { throw CancellationError() }
            grants[scope] = Grant(id: id, rule: rule, uses: 0, pending: Set(flight.waiters.keys),
                                  expiry: now().advanced(by: .seconds(30)), context: flight.context)
            for waiter in flight.waiters.values { waiter.resume() }
        } catch {
            invalidate(flight.context.laContext)
            for waiter in flight.waiters.values { waiter.resume(throwing: error) }
        }
    }

    private func abandonDelivery(_ request: UUID, scope: AuthorizationScope) {
        guard grants[scope]?.uses == 0 else { return }
        grants[scope]?.pending.remove(request)
        if grants[scope]?.pending.isEmpty == true { revoke(scope) }
    }

    func context(for request: SignatureRequest) -> AuthenticationContext {
        AuthenticationContext(secret: request.secret, requests: [request], force: rule(for: request).minutes > 0)
    }

    func validate(_ request: SignatureRequest, context: (any AuthenticationContextProtocol)?, generation: UUID) throws {
        try Task.checkCancellation()
        try checkPolicy()
        guard generation == self.generation, let context else { throw CancellationError() }
        if context.valid(for: request), rule(for: request).minutes == 0 { return }
        let scope = AuthorizationScope(request)
        guard let grant = grants[scope], grant.expiry > now(),
              grant.context.laContext === context.laContext else { throw CancellationError() }
    }

    func signed(_ request: SignatureRequest) {
        let rule = rule(for: request)
        var reused = false
        if var grant = grants[rule.scope] {
            reused = grant.uses > 0
            if !reused {
                grant.pending.removeAll()
                grant.expiry = now().advanced(by: .seconds(60 * rule.minutes))
            }
            grant.uses += 1
            grant.lastUse = Date()
            grants[rule.scope] = grant
        }
        uses += 1
        if reused { reuses += 1 }
        let result: LocalizedStringResource = reused ? .activityReused : (rule.scope.reusable ? .activitySigned : .activitySingle)
        record(rule, String(localized: result))
        onSuccess?(rule, reused)
    }

    func signingFailed(_ request: SignatureRequest, context: (any AuthenticationContextProtocol)?) {
        let scope = AuthorizationScope(request)
        if let grant = grants[scope], grant.context.laContext === context?.laContext { revoke(scope) }
    }

    func waitForAuthentication(for request: SignatureRequest, context: any AuthenticationContextProtocol) async throws -> any AuthenticationContextProtocol {
        waitingRequests.insert(request)
        defer {
            waitingRequests.remove(request)
            if let abandoned = approved.removeValue(forKey: request.id) { release(abandoned, for: request) }
            if waitingRequests.isEmpty { batchActive = false }
        }
        let deadline = ContinuousClock.now.advanced(by: approvalTimeout)
        let threshold = batchThreshold()
        while waitingRequests.contains(request), ContinuousClock.now < deadline {
            try Task.checkCancellation()
            if let approval = approved.removeValue(forKey: request.id) { return approval }
            if !batchActive, let threshold, waitingRequests.count >= threshold,
               let presentPendingAuth {
                batchActive = true
                activeTask?.cancel()
                let previous = activeContext
                await previous?.cancel()
                do { try await presentPendingAuth() }
                catch {
                    cancelPending()
                    throw error
                }
            }
            if batchActive || activeTask != nil {
                try await Task.sleep(for: .milliseconds(40))
                continue
            }
            activeContext = context
            let task = evaluation(context, request: request, rule: rule(for: request), deadline: deadline)
            activeTask = task
            let success = await withTaskCancellationHandler {
                (try? await task.value) == true
            } onCancel: {
                task.cancel()
                Task { @MainActor in context.laContext?.invalidate() }
            }
            activeContext = nil
            activeTask = nil
            if task.isCancelled && batchActive { continue }
            guard success, !task.isCancelled, waitingRequests.contains(request) else { throw CancellationError() }
            return context
        }
        throw CancellationError()
    }

    public var batchableRequests: [[SignatureRequest]] {
        let pending = waitingRequests.filter { approved[$0.id] == nil }
        return Dictionary(grouping: pending) { request in
            let scope = AuthorizationScope(request)
            return Batch(scope: scope, unique: scope.reusable ? nil : request.id)
        }.values.map { $0.sorted() }
    }

    private struct Batch: Hashable {
        let scope: AuthorizationScope
        let unique: UUID?
    }

    public func requestAuthentication(for requests: Set<SignatureRequest>) async throws {
        try checkPolicy()
        guard !reviewing, batchActive, let first = requests.first,
              batchableRequests.contains(where: { requests.isSubset(of: $0) }) else { throw PolicyFailure.invalid }
        reviewing = true
        defer { reviewing = false }
        let context = AuthenticationContext(secret: first.secret, requests: requests)
        reviewContext = context.laContext
        let task = evaluation(context, request: first, rule: rule(for: first))
        reviewTask = task
        defer { reviewContext = nil; reviewTask = nil }
        let result = try? await task.value
        guard result == true, requests.isSubset(of: waitingRequests) else {
            invalidate(context.laContext)
            waitingRequests.subtract(requests)
            return
        }
        for request in requests { approved[request.id] = context }
    }
}
