import Foundation
import Testing
import SecretKit
@testable import SecretAgentKit

private struct PolicySecret: Secret, AuthorizationKeyProviding {
    let authorizationKeyID: AuthorizationKeyID
    var id: String { authorizationKeyID.storageKey }
    var name = "Work"
    var publicKey = Data(repeating: 1, count: 32)
    let attributes = Attributes(keyType: .ed25519, authentication: .notRequiredWhileUnlocked)
}

@Suite struct AuthorizationResolverTests {
    private let app = SigningIdentity("TEAM:app")!
    private let other = SigningIdentity("OTHER:app")!
    private let keyA = PolicySecret(authorizationKeyID: .vault("library.record"))
    private let keyB = PolicySecret(authorizationKeyID: .secureEnclave("account"))
    private let work = UUID()
    private let personal = UUID()

    private func login(user: String = "git", host: UInt8 = 1, verified: Bool = true) -> SigningRequestTarget {
        .connection(.init(username: user, hasSignature: true, publicKeyAlgorithm: "ssh-ed25519",
                          publicKey: Data(), hostKey: Data([host]), host: nil, verified: verified))
    }

    private func signature(_ namespace: String, verified: Bool = true, payload: UInt8 = 0) -> SigningRequestTarget {
        .signature(.init(namespace: namespace, hashAlgorithm: "sha512", hash: Data([payload]),
                         limitation: verified ? nil : .boundFileSignature))
    }

    private typealias Process = SigningRequestProvenance.Process

    private func process(_ pid: Int32, _ parent: Int32?, _ path: String, _ identity: String?,
                         app: Bool = false) -> Process {
        Process(pid: pid, processName: "tool", appName: app ? "Display name" : nil, iconURL: nil,
                path: path, validSignature: identity != nil, parentPID: parent,
                signingIdentity: identity, startTime: UInt64(pid))
    }

    private func request(_ target: SigningRequestTarget?, key: PolicySecret? = nil,
                         application: String? = "TEAM:app", via: String? = nil,
                         pid: Int32 = 100, peer: String? = nil) -> SignatureRequest {
        let signing = if case .signature = target { true } else { false }
        let tool = peer ?? (signing ? "/usr/bin/ssh-keygen" : "/usr/bin/ssh")
        var origin = SigningRequestProvenance(root: process(pid, via == nil ? 10 : 20, tool, "apple:tool"))
        if let via { origin.chain.append(process(20, 10, via, "TEAM:git")) }
        origin.chain.append(process(10, nil, "/Applications/App.app/Contents/MacOS/App", application, app: true))
        return SignatureRequest(secret: AnySecret(key ?? keyA), provenance: origin, target: target)
    }

    private func rule(_ scope: PolicyScope, _ decision: PolicyDecision, _ mode: NoticeMode = .summary,
                      for identity: SigningIdentity? = nil) -> ApplicationRule {
        ApplicationRule(application: identity ?? app, scope: scope, decision: decision, notices: mode)
    }

    @Test func fourLevelsAndDynamicMembership() throws {
        let item = PolicyRequest(request(login()))
        let key = try #require(item.key)
        let target = try #require(item.target)
        let precise = rule(.exact(key, target), .fifteenMinutes)
        let specific = rule(.key(key, .login), .deny)
        let group = rule(.group(work, .login), .fiveMinutes)
        let all = rule(.all(.login), .deny)
        let membership = [work: Set([key])]
        let policy = AuthorizationResolver(rules: [precise, specific, group, all], groups: membership)
        let result = policy.resolve(item)
        #expect(result.policy == .matched(.fifteenMinutes))
        #expect(result.sources == [precise])
        #expect(result.notices == .summary)
        let preview = policy.preview(application: app, key: key, target: target)
        #expect(preview.sources == result.sources)
        #expect(preview.policy == result.policy)
        #expect(preview.authenticationScope == nil)
        #expect(policy.resolve(PolicyRequest(request(login(user: "root")))).sources == [specific])
        #expect(policy.resolve(PolicyRequest(request(login(host: 2)))).policy == .matched(.deny))
        #expect(policy.resolve(PolicyRequest(request(login(), key: keyB))).sources == [all])
        #expect(policy.resolve(PolicyRequest(request(login(), application: "OTHER:app"))).policy == .unmatched)
        var inherited = AuthorizationResolver(rules: [all, group])
        #expect(inherited.resolve(item).policy == .matched(.deny))
        inherited.groups = membership
        #expect(inherited.resolve(item).policy == .matched(.fiveMinutes))
        inherited.groups.removeAll()
        #expect(inherited.resolve(item).policy == .matched(.deny))
    }

    @Test func strictestTieWinsRegardlessOfOrder() throws {
        let item = PolicyRequest(request(login()))
        let key = try #require(item.key)
        let membership = [work: Set([key]), personal: Set([key])]
        let left = rule(.group(work, .login), .fifteenMinutes, .silent)
        for decision in PolicyDecision.allCases {
            let right = rule(.group(personal, .login), decision, .every)
            for rules in [[left, right], [right, left]] {
                let result = AuthorizationResolver(rules: rules, groups: membership).resolve(item)
                let chosen: PolicyDecision = decision.rawValue <= 15 ? decision : .fifteenMinutes
                #expect(result.policy == .matched(chosen))
                let notice: NoticeMode? = decision == .deny ? nil : (decision.rawValue <= 15 ? .every : .silent)
                #expect(result.notices == notice)
                if decision == .fifteenMinutes { #expect(result.sources == [left, right]) }
            }
        }
        let modes: [NoticeMode] = [.silent, .summary, .first, .every]
        for (i, mode) in modes.enumerated() {
            let rules = modes.prefix(i + 1).map { rule(.key(key, .login), .ask, $0) }
            #expect(AuthorizationResolver(rules: rules).resolve(item).notices == mode)
        }
    }

    @Test func sharedRuleAndSeparateAuthentication() throws {
        let git = PolicyRequest(request(login(), via: "/usr/bin/git"))
        let same = PolicyRequest(request(login(), via: "/usr/bin/git", pid: 500))
        let otherPath = PolicyRequest(request(login(), via: "/opt/git"))
        let direct = PolicyRequest(request(login()))
        let policy = AuthorizationResolver(rules: [rule(.all(.login), .fifteenMinutes)])
        #expect(policy.resolve(git).sources == policy.resolve(otherPath).sources)
        let gitScope = try #require(git.authenticationScope)
        #expect(gitScope == same.authenticationScope)
        let separate = [git, otherPath, direct, PolicyRequest(request(login(host: 2))),
                        PolicyRequest(request(login(user: "root"))), PolicyRequest(request(login(), key: keyB)),
                        PolicyRequest(request(signature("git"))), PolicyRequest(request(signature("file")))]
        #expect(Set(separate.compactMap(\.authenticationScope)).count == separate.count)
    }

    @Test func signingScopesAndLoginAreIndependent() throws {
        let item = PolicyRequest(request(signature("git")))
        let key = try #require(item.key)
        let target = try #require(item.target)
        let levels = [rule(.exact(key, target), .ask), rule(.key(key, .signature), .thirtyMinutes),
                      rule(.group(work, .signature), .deny), rule(.all(.signature), .fiveMinutes)]
        for index in levels.indices {
            let policy = AuthorizationResolver(rules: Array(levels[index...]), groups: [work: [key]])
            #expect(policy.resolve(item).sources == [levels[index]])
            #expect(policy.resolve(PolicyRequest(request(login()))).policy == .unmatched)
        }
        let policy = AuthorizationResolver(rules: levels, groups: [work: [key]])
        #expect(policy.resolve(PolicyRequest(request(signature("file")))).sources == [levels[1]])
        #expect(item.authenticationScope == PolicyRequest(request(signature("git", payload: 9))).authenticationScope)
    }

    @Test func restrictedDenialMatrix() throws {
        let full = PolicyRequest(request(login()))
        let key = try #require(full.key)
        let exact = PolicyScope.exact(key, try #require(full.target))
        let unknownHost = PolicyRequest(request(login(verified: false)))
        let unknownApp = PolicyRequest(request(login(), application: nil))
        let neither = PolicyRequest(request(login(verified: false), application: nil))
        for scope in [exact, .key(key, .login), .group(work, .login), .all(.login)] {
            let policy = AuthorizationResolver(rules: [rule(scope, .deny)], groups: [work: [key]])
            let elsewhere = AuthorizationResolver(rules: [rule(scope, .deny, for: other)], groups: [work: [key]])
            #expect(policy.resolve(unknownHost).policy == .matched(.deny))
            #expect(elsewhere.resolve(unknownHost).policy == .singleRequest)
            for untrusted in [unknownApp, neither, PolicyRequest(request(login(), peer: "/tmp/ssh"))] {
                #expect(elsewhere.resolve(untrusted).policy == .matched(.deny))
                #expect(untrusted.authenticationScope == nil)
            }
        }
        let policy = AuthorizationResolver(rules: [rule(.all(.signature), .deny), rule(exact, .oneHour)])
        #expect(policy.resolve(PolicyRequest(request(nil))).policy == .matched(.deny))
        #expect(policy.resolve(PolicyRequest(request(signature("git", verified: false)))).policy == .matched(.deny))
        #expect(policy.resolve(unknownHost).policy == .singleRequest)
        #expect(policy.resolve(unknownHost).sources.isEmpty)
        #expect(policy.resolve(unknownHost).authenticationScope == nil)
    }

    @Test func retainedRestrictionsAndPolicyChanges() throws {
        let item = PolicyRequest(request(login()))
        let key = try #require(item.key)
        let old = RetainedRestriction(application: app, key: key, coverage: .remaining(.login, excluding: []),
                                      policy: .matched(.fiveMinutes))
        let group = PolicyScope.group(work, .login)
        let broader = AuthorizationResolver(rules: [rule(group, .thirtyMinutes)], groups: [work: [key]], retained: [old])
        let current = broader.resolve(item)
        #expect(current.policy == .matched(.fiveMinutes))
        let stricter = AuthorizationResolver(rules: [rule(group, .deny)], groups: [work: [key]], retained: [old])
        let change = current.policy.change(to: stricter.resolve(item).policy)
        #expect(change.tightens && !change.needsConfirmation)
        #expect(change.immediate == .matched(.deny))
        let target = try #require(item.target)
        let blocked = RetainedRestriction(application: app, key: key, coverage: .exact(target),
                                          policy: change.immediate)
        let retained = AuthorizationResolver(rules: [], retained: [blocked])
        #expect(retained.resolve(PolicyRequest(request(login(verified: false)))).policy == .matched(.deny))
        #expect(retained.resolve(PolicyRequest(request(login(), application: nil))).policy == .matched(.deny))
        #expect(retained.resolve(PolicyRequest(request(login(host: 2)))).policy == .unmatched)
        #expect(change.immediate.change(to: .unmatched).needsConfirmation)
        let mixed = ResolvedPolicy.unmatched.change(to: .matched(.fiveMinutes))
        #expect(mixed.tightens && mixed.needsConfirmation)
        #expect(mixed.immediate == .chooseUpTo(.fiveMinutes))
        #expect(ResolvedPolicy.matched(.ask).change(to: .unmatched).immediate == .chooseUpTo(.ask))
    }

    @Test func longDurationsPreserveShorterLimitsAndCalendarMonths() throws {
        #expect(ResolvedPolicy.unmatched.intersecting(.matched(.oneHour)) == .chooseUpTo(.oneHour))
        #expect(ResolvedPolicy.matched(.forever).intersecting(.matched(.oneWeek)) == .matched(.oneWeek))
        #expect(ResolvedPolicy.unmatched.intersecting(.matched(.forever)) == .unmatched)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(secondsFromGMT: 0))
        for (year, days) in [(2024, 29), (2025, 28)] {
            let start = try #require(calendar.date(from: DateComponents(year: year, month: 1, day: 31, hour: 12)))
            #expect(PolicyDecision.oneMonth.duration(from: start, calendar: calendar) == .seconds(days * 86_400))
        }
    }

    @Test func unchangedPolicyIgnoresSourceAndNotification() {
        let item = PolicyRequest(request(login()))
        let decision = ResolvedPolicy.matched(.fifteenMinutes)
        let before = AuthorizationResolver(rules: [rule(.all(.login), .fifteenMinutes)]).resolve(item)
        let after = AuthorizationResolver(rules: [rule(.all(.login), .fifteenMinutes, .every)]).resolve(item)
        #expect(before.policy == after.policy)
        #expect(before.policy == decision)
        let unrelated = AuthorizationResolver(rules: [rule(.all(.signature), .deny)]).resolve(item)
        #expect(unrelated.policy == .unmatched)
        #expect(unrelated.policy != decision)
    }

    @Test func providerIdentityAndFingerprintAreBothRequired() throws {
        let original = try #require(PolicyRequest(request(login())).key)
        #expect(original.id.storageKey == "vault:library.record")
        #expect(PolicyRequest(request(login(), key: keyB)).key?.id.storageKey == "se:account")
        var renamed = keyA
        renamed.name = "Changed"
        #expect(PolicyRequest(request(login(), key: renamed)).key == original)
        renamed.publicKey[0] = 2
        let policy = AuthorizationResolver(rules: [rule(.key(original, .login), .deny), rule(.all(.login), .oneHour)])
        #expect(policy.resolve(PolicyRequest(request(login(), key: renamed))).policy == .unavailable)
        let originalRequest = request(login())
        let unknown = SignatureRequest(secret: AnySecret(TestSecret(attributes: keyA.attributes)),
                                       provenance: originalRequest.provenance, target: login())
        #expect(policy.resolve(PolicyRequest(unknown)).policy == .unavailable)
    }

    @Test func mixedGroupIncludesVaultAndEnclave() throws {
        var enclave = keyB
        enclave.publicKey[0] = 2
        let vaultLogin = PolicyRequest(request(login()))
        let enclaveLogin = PolicyRequest(request(login(), key: enclave))
        let vaultKey = try #require(vaultLogin.key)
        let enclaveKey = try #require(enclaveLogin.key)
        let all = rule(.all(.login), .fifteenMinutes)
        let group = rule(.group(work, .login), .fiveMinutes)
        var resolver = AuthorizationResolver(rules: [all, group, rule(.all(.signature), .deny)],
                                             groups: [work: [vaultKey, enclaveKey]])
        let first = try #require(resolver.resolve(vaultLogin).authenticationScope)
        let second = try #require(resolver.resolve(enclaveLogin).authenticationScope)
        #expect(first != second)
        for item in [vaultLogin, enclaveLogin] {
            #expect(resolver.resolve(item).sources == [group])
        }
        for key in [keyA, enclave] {
            let signing = PolicyRequest(request(signature("git"), key: key))
            #expect(resolver.resolve(signing).policy == .matched(.deny))
        }
        resolver.groups[work]?.remove(enclaveKey)
        #expect(resolver.resolve(enclaveLogin).sources == [all])
        #expect(resolver.resolve(vaultLogin).sources == [group])
    }

    @Test func hostRequiresVerifiedNestedAncestry() throws {
        let host = "/Applications/App.app/Contents/MacOS/App"
        let plugin = "/Applications/App.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"
        let client = "/Applications/Client.app/Contents/MacOS/Client"
        let helperIdentity = SigningIdentity("TEAM:helper")
        let resolver = AuthorizationResolver(rules: [rule(.all(.login), .fifteenMinutes)])
        func resolve(_ path: String, parent: Int32? = 10, owner: String = "TEAM:helper",
                     verified: Bool = true, includeHost: Bool = true, named: Bool = true) -> PolicyResolution {
            var origin = SigningRequestProvenance(root: process(30, 20, "/usr/bin/ssh", "apple:ssh"))
            origin.chain.append(process(20, parent, path, owner, app: named))
            if includeHost { origin.chain.append(process(10, nil, host, "TEAM:app", app: true)) }
            let input = SignatureRequest(secret: AnySecret(keyA), provenance: origin, target: login())
            return resolver.resolve(PolicyRequest(input) { url in
                if url.path == host { return app }
                return verified ? helperIdentity : nil
            })
        }
        let nested = resolve(plugin)
        #expect(nested.policy == .matched(.fifteenMinutes))
        #expect(try #require(nested.authenticationScope).chain.count == 3)
        #expect(nested.authenticationScope != PolicyRequest(request(login())).authenticationScope)
        #expect(resolve(plugin, named: false).authenticationScope == nested.authenticationScope)
        for result in [resolve(plugin, includeHost: false), resolve(plugin, parent: 11),
                       resolve(plugin, verified: false, named: false),
                       resolve(client), resolve(plugin, verified: false), resolve(plugin, owner: "OTHER:helper")] {
            #expect(result.policy == .singleRequest)
            #expect(result.authenticationScope == nil)
        }
    }

    @Test func identityValidationAndMissingOrigin() {
        #expect(SigningIdentity(":app") == nil)
        #expect(SigningIdentity("TEAM:") == nil)
        #expect(SigningIdentity("app") == nil)
        #expect(SigningIdentity("apple:app") != app)
        #expect(SigningIdentity.application(at: URL(filePath: "/usr/bin/ssh")) == nil)
        let item = request(login())
        var origin = item.provenance
        origin.chain.removeLast()
        let anonymous = SignatureRequest(secret: item.secret, provenance: origin, target: login())
        #expect(PolicyRequest(anonymous).authenticationScope == nil)
        let terminal = URL(filePath: "/System/Applications/Utilities/Terminal.app")
        if FileManager.default.fileExists(atPath: terminal.path) {
            #expect(SigningIdentity.application(at: terminal) == SigningIdentity("apple:com.apple.Terminal"))
        }
    }

    @Test func inheritedExceptionsDoNotInvalidateGrants() throws {
        let item = PolicyRequest(request(login()))
        let key = try #require(item.key)
        let target = try #require(item.target)
        let exact = rule(.exact(key, target), .fiveMinutes)
        let deny = rule(.group(work, .login), .deny)
        let before = AuthorizationResolver(rules: [exact, deny])
        let after = AuthorizationResolver(rules: [exact, deny], groups: [work: [key]])
        let change = before.resolve(item).policy.change(to: after.resolve(item).policy)
        #expect(!change.tightens && !change.needsConfirmation)
        let unknown = PolicyRequest(request(login(verified: false)))
        #expect(after.resolve(unknown).policy == .matched(.deny))
        let pending = RetainedRestriction(application: app, key: key,
                                          coverage: .remaining(.login, excluding: [target]), policy: .matched(.deny))
        let removed = AuthorizationResolver(rules: [exact, deny], retained: [pending])
        #expect(removed.resolve(item).policy == .matched(.fiveMinutes))
        #expect(removed.resolve(PolicyRequest(request(login(host: 2)))).policy == .matched(.deny))
        #expect(removed.resolve(unknown).policy == .matched(.deny))
        let untrusted = PolicyRequest(request(login(), via: "/usr/bin/git", peer: "/opt/ssh"))
        #expect(after.resolve(untrusted).policy == .matched(.deny))
    }

    @Test func invalidProviderAccountsCannotFallThroughToAllKeys() {
        let policy = AuthorizationResolver(rules: [rule(.all(.login), .oneHour)])
        for id in [AuthorizationKeyID.vault("missingLibrary"), .vault("missingRecord."),
                   .secureEnclave(""), .vault("library.record.extra")] {
            let input = request(login(), key: PolicySecret(authorizationKeyID: id))
            #expect(policy.resolve(PolicyRequest(input)).policy == .unavailable)
        }
    }
}

extension AuthorizationResolverTests {
    @Test func presetRejectsUnsignedAndAdHocApplications() throws {
        var root = URL(filePath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let directory = root.appending(path: ".noindex/tmp/preset-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = directory.appending(path: "fixture.c")
        try Data("int main(void) { return 0; }".utf8).write(to: source)
        for adHoc in [false, true] {
            let bundle = directory.appending(path: adHoc ? "AdHoc.app" : "Unsigned.app")
            let contents = bundle.appending(path: "Contents")
            let executable = contents.appending(path: "MacOS/Fixture")
            try FileManager.default.createDirectory(at: executable.deletingLastPathComponent(), withIntermediateDirectories: true)
            let info = ["CFBundlePackageType": "APPL", "CFBundleIdentifier": "invalid.test.preset",
                        "CFBundleExecutable": "Fixture", "CFBundleVersion": "1"]
            try PropertyListEncoder().encode(info).write(to: contents.appending(path: "Info.plist"))
            let build = Foundation.Process()
            build.executableURL = URL(filePath: "/usr/bin/clang")
            build.environment = ["PATH": "/usr/bin:/bin", "TMPDIR": directory.path]
            build.arguments = [source.path, "-o", executable.path, adHoc ? "-Wl,-adhoc_codesign" : "-Wl,-no_adhoc_codesign"]
            try build.run()
            build.waitUntilExit()
            try #require(build.terminationStatus == 0)
            let expected: SigningIdentity.SelectionFailure = adHoc ? .adHoc : .unsigned
            #expect(throws: expected) { try SigningIdentity.validatedApplication(at: bundle) }
        }
    }

    @Test @MainActor func presetMustStillMatchSelectedApplication() async throws {
        let terminal = URL(filePath: "/System/Applications/Utilities/Terminal.app")
        let verified = try SigningIdentity.validatedApplication(at: terminal)
        let storage = PolicyMemory()
        _ = try AuthorizationStore(storage: storage).save(.init(), replacing: nil)
        let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: storage)
        var count = 0
        handler.managementAuthentication = { _ in count += 1; return true }
        let wrong = ApplicationRule(application: app, scope: .all(.signature), decision: .deny)
        await #expect(throws: PolicyFailure.self) {
            try await handler.editRule(wrong, in: handler.catalog, remove: false, selectedApp: terminal)
        }
        #expect(handler.catalog.rules.isEmpty && count == 0)
        let right = ApplicationRule(application: verified, scope: .all(.signature), decision: .ask)
        try await handler.editRule(right, in: handler.catalog, remove: false, selectedApp: terminal)
        #expect(handler.catalog.rules == [right] && handler.activeGrants.isEmpty && count == 1)
    }
}

extension AuthorizationResolverTests {
    @MainActor @Test func presetRejectsUnmatchableTargetsBeforeAuthentication() async throws {
        let key = try #require(PolicyRequest(request(login())).key)
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(.init(), replacing: nil)
        let h = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        var authentications = 0
        h.managementAuthentication = { _ in authentications += 1; return true }
        let targets: [PolicyTarget] = [
            .signature(namespace: "git "), .signature(namespace: String(repeating: "n", count: 129)),
            .login(user: "git\n", hostFingerprint: key.fingerprint),
            .login(user: String(repeating: "u", count: 257), hostFingerprint: key.fingerprint),
            .login(user: "git", hostFingerprint: "SHA256:" + String(repeating: "!", count: 43))
        ]
        for target in targets {
            let preset = rule(.exact(key, target), .deny)
            await #expect(throws: PolicyFailure.self) { try await h.editRule(preset, in: h.catalog, remove: false) }
        }
        #expect(authentications == 0 && h.catalog.rules.isEmpty)
        let valid: [PolicyTarget] = [
            .signature(namespace: String(repeating: "n", count: 128)),
            .login(user: String(repeating: "u", count: 256), hostFingerprint: key.fingerprint)
        ]
        for target in valid {
            try await h.editRule(rule(.exact(key, target), .deny), in: h.catalog, remove: false)
        }
        #expect(authentications == 2 && h.catalog.rules.count == 2)
    }
}
