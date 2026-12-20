import Foundation
import Testing
import SecretKit
import CryptoKit
import CertificateKit
import SSHProtocolKit
@testable import SecretAgentKit

@MainActor @Suite struct ScopedAuthorizationTests {
    private let secret = AnySecret(TestSecret(attributes: .init(keyType: .ecdsa384, authentication: .presenceRequired)))

    private func request(pid: Int32 = 42, team: String = "test", user: String = "git", host: UInt8 = 1,
                         verified: Bool = true, trusted: Bool = true) -> SignatureRequest {
        var origin = SigningRequestProvenance(root: .init(pid: pid, processName: "ssh", appName: nil, iconURL: nil,
            path: "/usr/bin/ssh", validSignature: trusted, parentPID: 1, signingIdentity: "apple:ssh"))
        origin.chain.append(.init(pid: 1, processName: "TestApp", appName: "TestApp", iconURL: nil,
            path: "/Applications/TestApp", validSignature: true, parentPID: nil, signingIdentity: team + ":TestApp"))
        let target = SigningRequestTarget.connection(.init(username: user, hasSignature: true,
            publicKeyAlgorithm: "ecdsa-sha2-nistp384", publicKey: Data(), hostKey: Data([host]), host: nil, verified: verified))
        return SignatureRequest(secret: secret, provenance: origin, target: target)
    }

    private func timed(_ item: SignatureRequest) -> AuthorizationRule {
        var result = AuthorizationRule(item)
        result.minutes = 15
        result.notices = .first
        return result
    }

    @Test func policyIntegrityAndRollback() throws {
        let memory = PolicyMemory()
        let store = AuthorizationStore(storage: memory)
        #expect(throws: PolicyFailure.self) { try store.load() }
        let initial = try store.save(PolicySnapshot(), replacing: nil)
        let rule = ApplicationRule(application: try #require(SigningIdentity("team:TestApp")),
                                   scope: .all(.login), decision: .fifteenMinutes, notices: .first)
        let old = try JSONDecoder().decode(AuthorizationStore.Anchor.self, from: initial)
        let savedCipher = try memory.load(old.file)
        memory.failCommit = true
        #expect(throws: PolicyFailure.self) { try store.save(PolicySnapshot(rules: [rule]), replacing: initial) }
        #expect(try store.load().1.rules.isEmpty)
        memory.failCommit = false
        let updated = try store.save(PolicySnapshot(rules: [rule]), replacing: initial)
        #expect(try store.load().1.rules == [rule])
        #expect(memory.files[old.file] == nil)
        let current = try JSONDecoder().decode(AuthorizationStore.Anchor.self, from: updated)
        let cipher = try memory.load(current.file)
        #expect(cipher.range(of: Data(rule.application.identifier.utf8)) == nil)
        #expect(cipher.range(of: Data("login".utf8)) == nil)
        memory.files[current.file] = savedCipher
        #expect(throws: PolicyFailure.self) { try store.load() }
        memory.files[current.file] = cipher.dropLast()
        #expect(throws: PolicyFailure.self) { try store.load() }
        memory.files[current.file] = nil
        #expect(throws: PolicyFailure.self) { try store.load() }
        #expect(throws: PolicyFailure.self) { try store.save(PolicySnapshot(rules: [rule, rule]), replacing: updated) }
    }

    @Test func identityAndDestination() {
        let scope = AuthorizationScope(request())
        #expect(scope.reusable)
        #expect(scope == AuthorizationScope(request(pid: 812)))
        #expect(scope != AuthorizationScope(request(team: "different")))
        #expect(scope != AuthorizationScope(request(user: "root")))
        #expect(scope != AuthorizationScope(request(host: 2)))
        #expect(AuthorizationScope(request(verified: false)).restriction == .target(.unbound))
        #expect(AuthorizationScope(request(trusted: false)).restriction == .unverifiedCode)
    }

    @Test func unverifiedProcessIsDescribedWithoutItsDirectory() {
        let origin = request()
        func via(_ path: String) -> AuthorizationScope {
            var chain = origin.provenance
            chain.chain.insert(.init(pid: 2, processName: "Python", appName: nil, iconURL: nil,
                                     path: path, validSignature: false, parentPID: 1), at: 1)
            return AuthorizationScope(.init(secret: origin.secret, provenance: chain, target: origin.target))
        }
        let unverified = via("/private/folder/Python")
        #expect(!unverified.reusable)
        #expect(unverified.restrictionReason?.contains("Python") == true)
        #expect(unverified.restrictionReason?.contains("/private") == false)
        for path in ["", "/tmp/unsafe\nname", "/tmp/\u{202e}spoof", "/tmp/" + String(repeating: "a", count: 49)] {
            #expect(via(path).restrictionReason == AuthorizationScope.Restriction.unverifiedCode.reason)
        }
        #expect(AuthorizationScope(origin).restrictionReason == nil)
    }

    @Test(arguments: [false, true])
    func oneInteractionForTenRequests(concurrent: Bool) async throws {
        let rule = timed(request())
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [rule])
        let generation = handler.generation
        var notifications = 0
        handler.onSuccess = { _, reused in if !reused { notifications += 1 } }
        var tasks = [Task<Void, any Error>]()
        var firstExpiry: ContinuousClock.Instant?
        for i: Int32 in 1...10 {
            let item = request(pid: 100 + i)
            let task = Task { @MainActor in
                let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true,
                                          approval: .duration(.milliseconds(10)))
                let result = try await handler.authenticatedContext(for: item, context: context)
                try handler.validate(item, context: result, generation: generation)
                handler.signed(item)
                if firstExpiry == nil { firstExpiry = handler.grants[rule.scope]?.expiry }
            }
            if concurrent { tasks.append(task) } else { try await task.value }
        }
        for task in tasks { try await task.value }
        #expect(handler.grants[rule.scope]?.uses == 10)
        #expect(handler.confirmations == 1)
        #expect(handler.reuses == 9)
        #expect(notifications == 1)
        #expect(handler.grants[rule.scope]?.expiry == firstExpiry)
        let pending = request()
        let context = try await handler.authenticatedContext(for: pending,
            context: TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: false))
        handler.revoke(rule.scope)
        #expect(throws: CancellationError.self) { try handler.validate(pending, context: context, generation: generation) }
        handler.lock()
        #expect(handler.activity.isEmpty && handler.grants.isEmpty)
    }

    @Test func cancelledFlightAndDenial() async throws {
        var rule = timed(request())
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [rule])
        let work = (0..<10).map { _ in
            let item = request()
            return Task {
                let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: false,
                                          approval: .duration(.milliseconds(25)))
                return try? await handler.authenticatedContext(for: item, context: context)
            }
        }
        for task in work { #expect(await task.value == nil) }
        #expect(handler.confirmations == 1)
        #expect(handler.grants.isEmpty)
        rule.denied = true
        let deny = AuthenticationHandler(settingsStore: .init(), testing: [rule])
        for item in [request(), request(trusted: false), request(verified: false)] {
            let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true, approval: .duration(.zero))
            await #expect(throws: PolicyFailure.self) { try await deny.authenticatedContext(for: item, context: context) }
        }
        #expect(deny.confirmations == 0)
    }

    @Test func revokeOneScopeAndExpireAnother() async throws {
        let first = request()
        let second = request(team: "other")
        let a = timed(first), b = timed(second)
        var now = ContinuousClock.now
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [a,b], now: { now })
        for item in [first,second] {
            let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true,
                                      approval: .duration(.zero))
            _ = try await handler.authenticatedContext(for: item, context: context)
            handler.signed(item)
        }
        #expect(handler.grants.count == 2)
        handler.revoke(a.scope)
        #expect(handler.grants.count == 1)
        #expect(handler.grants[b.scope] != nil)
        now = now.advanced(by: .seconds(901))
        handler.expire()
        #expect(handler.grants.isEmpty)
    }

    @Test func inactiveSessionInvalidatesApprovalBeforeNextTimerTick() async throws {
        let item = request()
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [timed(item)])
        let before = handler.generation
        let challenge = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true,
                                    approval: .duration(.zero))
        let context = try await handler.authenticatedContext(for: item, context: challenge)
        handler.signed(item)
        #expect(handler.grants.count == 1)
        handler.sessionActive = { false }
        #expect(throws: PolicyFailure.self) { try handler.validate(item, context: context, generation: before) }
        #expect(handler.grants.isEmpty && handler.activity.isEmpty)
        handler.sessionActive = { true }
        #expect(throws: CancellationError.self) { try handler.validate(item, context: context, generation: before) }
    }

    @Test(arguments: [nil, 3] as [Int?])
    func twoRequestsStaySeparateWithoutBatching(threshold: Int?) async throws {
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [], testBatchThreshold: threshold,
                                            approvalTimeout: .seconds(2))
        handler.setPendingRequestHandler { Issue.record("Batch shown below threshold") }
        let tasks = [request(), request(pid: 43)].map { item in
            Task {
                let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true,
                                          approval: .duration(.milliseconds(20)))
                return try await handler.authenticatedContext(for: item, context: context) != nil
            }
        }
        for task in tasks { #expect(try await task.value) }
        #expect(handler.confirmations == 2)
        #expect(handler.batchableRequests.isEmpty)
    }

    @Test func timeoutEndsAllWaiters() async throws {
        let item = request()
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [timed(item)], approvalTimeout: .milliseconds(30))
        let tasks = (0..<5).map { i in
            let next = request(pid: Int32(i + 2))
            return Task {
                let context = TestContext(authenticationRequirement: .presenceRequired, testEvaluationResult: true,
                                          approval: .duration(.seconds(2)))
                return try? await handler.authenticatedContext(for: next, context: context)
            }
        }
        for task in tasks { #expect(await task.value == nil) }
        #expect(handler.confirmations == 1)
        #expect(handler.grants.isEmpty)
    }

    @Test func notificationModesAndScopes() {
        var queue = SigningNotices()
        var rule = timed(request())
        let other = request(team: "another")
        var summary = timed(other)
        summary.notices = .summary
        for i in 0..<10 {
            #expect(queue.record(rule, reused: i != 0) == (i == 0 ? .send : .none))
            #expect(queue.record(summary, reused: false) == (i == 0 ? .startTimer : .none))
        }
        #expect(queue.flush(summary.scope) == 10)
        #expect(queue.flush(summary.scope) == nil)
        rule.notices = .silent
        #expect(queue.record(rule, reused: true) == .none)
        #expect(queue.record(rule, reused: false) == .none)
        #expect(queue.flush(rule.scope) == nil)
        rule.notices = .every
        #expect(queue.record(rule, reused: true) == .send)
        rule.notices = .summary
        #expect(queue.record(rule, reused: false) == .startTimer)
        #expect(queue.record(summary, reused: false) == .startTimer)
        #expect(queue.flush(rule.scope) == 1)
        #expect(queue.flush(summary.scope) == 1)
    }

    @Test func frameBoundaries() throws {
        var stream = SSHFrames()
        let frame = Data([0,0,0,1,11])
        #expect(try stream.append(frame.prefix(2)).isEmpty)
        #expect(try stream.append(frame.suffix(3) + frame) == [frame, frame])
        #expect(throws: (any Error).self) { try stream.append(Data([0,4,0,1])) }
    }

    @Test(arguments: [256, 384])
    func verifyECDSAHostBinding(bits: Int) async throws {
        let session = Data(repeating: 23, count: 32)
        let curve = "nistp" + String(bits)
        let algorithm = "ecdsa-sha2-" + curve
        let point: Data
        let raw: Data
        if bits == 256 {
            let key = P256.Signing.PrivateKey()
            point = key.publicKey.x963Representation
            raw = try key.signature(for: session).rawRepresentation
        } else {
            let key = P384.Signing.PrivateKey()
            point = key.publicKey.x963Representation
            raw = try key.signature(for: session).rawRepresentation
        }
        let secret = TestSecret(attributes: .init(keyType: bits == 256 ? .ecdsa256 : .ecdsa384, authentication: .presenceRequired))
        let signature = OpenSSHSignatureWriter().data(secret: secret, signature: raw)
        let blob = algorithm.lengthAndData + curve.lengthAndData + point.lengthAndData
        let prefix = Data([27]) + "session-bind@openssh.com".lengthAndData + blob.lengthAndData
        func bind(_ id: Data, signature: Data) async throws -> UInt8? {
            let frame = prefix + id.lengthAndData + signature + Data([0])
            let parsed = try SSHAgentInputParser().parse(data: frame.lengthAndData)
            let agent = Agent(storeList: .init(), certificateStore: .init(), authenticationHandler: .init(settingsStore: .init(), testing: []))
            return await agent.handle(request: parsed, provenance: request().provenance, hosts: nil).last
        }
        #expect(try await bind(session, signature: signature) == 6)
        #expect(try await bind(Data([1]), signature: signature) == 5)
        let r = Data([0, 0]) + raw.prefix(bits / 8)
        let s = Data([0]) + raw.suffix(bits / 8)
        let bad = algorithm.lengthAndData + (r.lengthAndData + s.lengthAndData).lengthAndData
        #expect(try await bind(session, signature: bad.lengthAndData) == 5)
    }

    @Test func sessionBindIsPerConnection() async throws {
        let parser = SSHAgentInputParser()
        let key = Curve25519.Signing.PrivateKey()
        let blob = "ssh-ed25519".lengthAndData + key.publicKey.rawRepresentation.lengthAndData
        let session = Data(repeating: 17, count: 32)
        let signature = try "ssh-ed25519".lengthAndData + key.signature(for: session).lengthAndData
        var data = Data([27]) + "session-bind@openssh.com".lengthAndData + blob.lengthAndData
        data += session.lengthAndData + signature.lengthAndData
        func agent() -> Agent {
            Agent(storeList: .init(), certificateStore: CertificateStore(), authenticationHandler: .init(settingsStore: .init(), testing: []))
        }
        func input(_ id: Data) -> SSHAgent.Request.SignatureRequestContext {
            .init(keyBlob: blob, dataToSign: .init(raw: Data(), decoded: .sshConnection(.init(
                username: "git", hasSignature: true, publicKeyAlgorithm: "ssh-ed25519", publicKey: blob,
                hostKey: blob, sessionID: id))))
        }
        let bind = try parser.parse(data: (data + Data([0])).lengthAndData)
        let a = agent(), b = agent()
        let provenance = request().provenance
        let ok = await a.handle(request: bind, provenance: provenance, hosts: nil)
        #expect(ok.last == 6)
        guard case .connection(let verified) = try a.resolve(input(session), hosts: nil),
              case .connection(let plain) = try b.resolve(input(session), hosts: nil) else { Issue.record("target"); return }
        #expect(verified.verified && !plain.verified)
        #expect(throws: Agent.BindingFailure.self) { try a.resolve(input(Data([0])), hosts: nil) }
        #expect(await a.handle(request: bind, provenance: provenance, hosts: nil).last == 5)
        let forwarded = try parser.parse(data: (data + Data([1])).lengthAndData)
        #expect(await b.handle(request: forwarded, provenance: provenance, hosts: nil).last == 5)
        guard case .connection(let forwardTarget) = try b.resolve(input(session), hosts: nil) else {
            Issue.record("Missing forwarded target")
            return
        }
        #expect(forwardTarget.limitation == .forwarded)
        #expect(await b.handle(request: bind, provenance: provenance, hosts: nil).last == 5)
        data[data.count - 1] ^= 1
        let corrupt = try parser.parse(data: (data + Data([0])).lengthAndData)
        #expect(await agent().handle(request: corrupt, provenance: provenance, hosts: nil).last == 5)
    }
}
