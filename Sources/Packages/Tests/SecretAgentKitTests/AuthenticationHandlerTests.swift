import Testing
import Foundation
import LocalAuthentication
import SecretKit
@testable import SecretAgentKit
import SSHProtocolKit

public struct TestSecret: Secret {

    public let id = UUID()
    public let name = "Test"
    public let publicKey = Data()
    public var attributes: Attributes

}

@MainActor final class TestContext: @preconcurrency AuthenticationContextProtocol, Sendable {

    let id = UUID()
    private var testEvaluationResult: Bool

    private(set) var canceled: Bool
    private(set) var evaluationResult: Bool? = nil

    let approval: ApprovalMode
    let secret: AnySecret
    let laContext: LAContext? = nil

    enum ApprovalMode {
        case manual
        case duration(Duration)
    }

    init(authenticationRequirement: AuthenticationRequirement, testEvaluationResult: Bool, approval: ApprovalMode = .manual) {
        self.canceled = false
        self.testEvaluationResult = testEvaluationResult
        self.secret = AnySecret(TestSecret(attributes: .init(keyType: .ecdsa256, authentication: authenticationRequirement)))
        self.approval = approval
    }

    nonisolated func valid(for request: SecretKit.SignatureRequest) -> Bool {
        true
    }

    func evaluate(requireBiometrics: Bool) async throws -> Bool {
        if case let .duration(duration) = approval {
            try await Task.sleep(for: duration)
        } else {
            while true {
                try await Task.sleep(for: .milliseconds(10))
                guard !canceled else { return false }
            }
        }
        guard !canceled else { return false }
        evaluationResult = testEvaluationResult
        return testEvaluationResult
    }
    
    func cancel() async {
        assert(!canceled)
        assert(evaluationResult == nil)
        canceled = true
    }


}

@MainActor @Suite struct AuthenticationHandlerTests {

    let handler = AuthenticationHandler(settingsStore: .init(), testing: [])

    @Test func singleImmediatelyRequests() async throws {
        var calledPresentPending = false
        handler.setPendingRequestHandler {
            calledPresentPending = true
        }
        let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true, approval: .duration(.zero))
        _ = try await handler.authenticatedContext(for: .init(secret: .init(context.secret), provenance: .test, target: nil), context: context)
        #expect(context.evaluationResult == true)
        #expect(!calledPresentPending)
    }

    @Test func sequentialRequestsDoNotBlock() async throws {
        var calledPresentPending = false
        handler.setPendingRequestHandler {
            calledPresentPending = true
        }
        let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true, approval: .duration(.milliseconds(1)))
        _ = try await handler.authenticatedContext(for: .init(secret: .init(context.secret), provenance: .test, target: nil), context: context)
        #expect(context.evaluationResult == true)
        let second = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true, approval: .duration(.milliseconds(1)))
        _ = try await handler.authenticatedContext(for: .init(secret: .init(second.secret), provenance: .test, target: nil), context: second)
        #expect(context.evaluationResult == true)
        #expect(second.evaluationResult == true)
        #expect(!calledPresentPending)
    }

    @Test func secondRetractsAndPresentsBatch() async throws {
        var calledPresentPending = false
        handler.setPendingRequestHandler {
            calledPresentPending = true
        }
        let contextA = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true)
        let contextB = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true)
        Task {
            _ = try? await handler.authenticatedContext(for: .init(secret: .init(contextA.secret), provenance: .test, target: nil), context: contextA)
        }
        Task {
            _ = try? await handler.authenticatedContext(for: .init(secret: .init(contextB.secret), provenance: .test, target: nil), context: contextB)
        }
        #expect(contextA.evaluationResult == nil)
        #expect(contextB.evaluationResult == nil)
        await Task.yield()
        #expect(contextA.canceled)
        #expect(calledPresentPending)
    }

    @Test func authRequiredDoesNotBlockNoAuthRequired() async throws {
        var calledPresentPending = false
        handler.setPendingRequestHandler {
            calledPresentPending = true
        }
        let contextA = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true, approval: .manual)
        let contextB = TestContext(authenticationRequirement: .notRequiredWhileUnlocked, testEvaluationResult: true)
        let waiting = Task {
            _ = try? await handler.authenticatedContext(for: .init(secret: .init(contextA.secret), provenance: .test, target: nil), context: contextA)
        }
        defer { waiting.cancel() }
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while handler.batchableRequests.isEmpty && .now < deadline { await Task.yield() }
        try #require(handler.batchableRequests.count == 1)
        let result = try await handler.authenticatedContext(
            for: .init(secret: .init(contextB.secret), provenance: .test, target: nil), context: contextB)
        #expect(result as? TestContext === contextB)
        #expect(contextA.evaluationResult == nil)
        #expect(handler.batchableRequests.count == 1)
        #expect(!contextA.canceled)
        #expect(!contextB.canceled)
        #expect(!calledPresentPending)
    }

    @Test func batchDoesNotBlockNoAuthRequired() async throws {
        var calledPresentPending = false
        handler.setPendingRequestHandler {
            calledPresentPending = true
        }
        let contextA = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true)
        let contextB = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true)
        let contextC = TestContext(authenticationRequirement: .notRequiredWhileUnlocked, testEvaluationResult: true)
        Task {
            _ = try? await handler.authenticatedContext(for: .init(secret: .init(contextA.secret), provenance: .test, target: nil), context: contextA)
        }
        Task {
            _ = try? await handler.authenticatedContext(for: .init(secret: .init(contextB.secret), provenance: .test, target: nil), context: contextB)
        }
        #expect(contextA.evaluationResult == nil)
        #expect(contextB.evaluationResult == nil)
        await Task.yield()
        #expect(contextA.canceled)
        #expect(calledPresentPending)
        _ = try? await handler.authenticatedContext(for: .init(secret: .init(contextC.secret), provenance: .test, target: nil), context: contextA)
        #expect(contextA.evaluationResult == nil)
        #expect(contextB.evaluationResult == nil)
    }

    @Test func batchApprovalOnlyCoversSelectedRequests() async throws {
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [], approvalTimeout: .seconds(2))
        let secret = AnySecret(TestSecret(attributes: .init(keyType: .ecdsa384, authentication: .presenceRequired)))
        let first = SignatureRequest(secret: secret, provenance: .test, target: nil)
        let second = SignatureRequest(secret: secret, provenance: .test, target: nil)
        handler.challenge = { _, _, _ in true }
        handler.setPendingRequestHandler { }
        let tasks = [first, second].map { item in
            Task {
                let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true)
                return try? await handler.authenticatedContext(for: item, context: context)
            }
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(1))
        while handler.batchableRequests.count < 2 && .now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        // Unknown targets must never share a batch, even for the same key and app.
        await #expect(throws: PolicyFailure.self) { try await handler.requestAuthentication(for: [first, second]) }
        try await handler.requestAuthentication(for: [first])
        let approved = try #require(await tasks[0].value)
        #expect(approved.valid(for: first))
        #expect(!approved.valid(for: second))
        handler.release(approved, for: first)
        handler.cancelPending()
        #expect(await tasks[1].value == nil)
        #expect(handler.batchableRequests.isEmpty)
    }

}
