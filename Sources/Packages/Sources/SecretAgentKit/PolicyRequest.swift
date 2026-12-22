import CryptoKit
import Foundation
import SecretKit
import Security
import SSHProtocolKit

/// The tracer supplies a validated Apple identity or a team + signing identifier.
public struct SigningIdentity: Hashable, Sendable, Codable {
    public let authority: String
    public let identifier: String

    init?(_ verified: String?) {
        guard let verified else { return nil }
        let fields = verified.split(separator: ":", omittingEmptySubsequences: false)
        guard fields.count == 2, !fields.contains(where: \.isEmpty) else { return nil }
        authority = String(fields[0])
        identifier = String(fields[1])
    }

    /// Use the same anchors as SigningRequestTracer for manually selected apps.
    /// Never infer the signing identity from the bundle name or Info.plist.
    public static func application(at url: URL) -> Self? {
        try? validatedApplication(at: url)
    }

    public enum SelectionFailure: LocalizedError {
        case invalid, unsigned, adHoc, identity
        public var errorDescription: String? {
            switch self {
            case .invalid: String(appLocalized: .manageInvalid)
            case .unsigned: String(appLocalized: .manageUnsigned)
            case .adHoc: String(appLocalized: .manageAdhoc)
            case .identity: String(appLocalized: .manageIdentity)
            }
        }
    }

    public static func validatedApplication(at url: URL) throws -> Self {
        let url = url.resolvingSymlinksInPath()
        guard url.pathExtension == "app", Bundle(url: url)?.executableURL != nil else { throw SelectionFailure.invalid }
        var code: SecStaticCode?
        guard unsafe SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess,
              let code else { throw SelectionFailure.invalid }
        func satisfies(_ anchor: String) -> Bool {
            var requirement: SecRequirement?
            guard unsafe SecRequirementCreateWithString(anchor as CFString, [], &requirement) == errSecSuccess,
                  let requirement else { return false }
            let nested = SecCSFlags(rawValue: kSecCSCheckNestedCode)
            return SecStaticCodeCheckValidity(code, [nested, .considerExpiration, .enforceRevocationChecks],
                                              requirement) == errSecSuccess
        }
        var details: CFDictionary?
        let status = unsafe SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation),
                                                         &details)
        if status == errSecCSUnsigned { throw SelectionFailure.unsigned }
        guard status == errSecSuccess, let values = details as? [String: Any] else { throw SelectionFailure.invalid }
        guard let flags = values[kSecCodeInfoFlags as String] as? NSNumber else { throw SelectionFailure.unsigned }
        if flags.uint32Value & 0x0002 != 0 { throw SelectionFailure.adHoc } // kSecCodeSignatureAdhoc
        guard satisfies("anchor apple generic") else { throw SelectionFailure.invalid }
        guard let identifier = values[kSecCodeInfoIdentifier as String] as? String else { throw SelectionFailure.identity }
        let authority: String
        if satisfies("anchor apple") { authority = "apple" }
        else {
            guard let team = values[kSecCodeInfoTeamIdentifier as String] as? String, team != "apple"
            else { throw SelectionFailure.identity }
            authority = team
        }
        guard let result = Self(authority + ":" + identifier) else { throw SelectionFailure.identity }
        return result
    }

    static func owner(of executable: URL) -> Self? {
        guard let app = executable.enclosingApplication,
              let main = Bundle(url: app)?.executableURL?.resolvingSymlinksInPath(),
              main.path == executable.path else { return nil }
        return application(at: app)
    }
}

struct SignedExecutable: Hashable, Sendable {
    let identity: SigningIdentity
    let path: String
}

/// Only this full value may key a reusable grant or an in-flight approval.
/// PIDs, timestamps and localized display names must not fragment grants.
struct ExactAuthenticationScope: Hashable, Sendable {
    let application: SigningIdentity
    let chain: [SignedExecutable]
    let key: PolicyKey
    let target: PolicyTarget
}

/// Keep origin and target verification independent. A target limitation must
/// never hide an untrusted process elsewhere in the chain.
struct PolicyRequest: Sendable {
    let key: PolicyKey?
    let operation: PolicyOperation?
    let target: PolicyTarget?
    let application: SigningIdentity?
    private let chain: [SignedExecutable]

    var authenticationScope: ExactAuthenticationScope? {
        guard let application, let key, let target else { return nil }
        return ExactAuthenticationScope(application: application, chain: chain, key: key, target: target)
    }

    init(_ request: SignatureRequest, verifyExecutable: (URL) -> SigningIdentity? = SigningIdentity.owner) {
        key = PolicyKey(secret: request.secret)

        switch request.target {
        case .connection(let login):
            operation = .login
            if login.verified, login.hasSignature, !login.hostKey.isEmpty, !login.username.isEmpty {
                let fingerprint = SHA256.hash(data: login.hostKey).formatted(.base64(stripPadding: true))
                target = .login(user: login.username, hostFingerprint: "SHA256:" + fingerprint)
            } else {
                target = nil
            }
        case .signature(let signature):
            operation = .signature
            target = signature.limitation == nil && !signature.namespace.isEmpty
                ? .signature(namespace: signature.namespace) : nil
        case nil:
            operation = nil
            target = nil
        }

        let processes = request.provenance.chain
        chain = processes.compactMap { process in
            guard process.validSignature, let identity = SigningIdentity(process.signingIdentity),
                  process.path.hasPrefix("/") else { return nil }
            return SignedExecutable(identity: identity, path: process.path)
        }
        if operation == .login, request.provenance.isLocalTerminal, let peer = chain.first {
            application = peer.identity
            return
        }
        guard chain.count == processes.count, let tool = chain.first, tool.identity.authority == "apple",
              let origin = chain.last, processes.last?.appName != nil,
              (tool.path == "/usr/bin/ssh" && operation != .signature)
                || (tool.path == "/usr/bin/ssh-keygen" && operation != .login),
              Self.validAncestry(processes),
              Self.validHost(processes, chain: chain, verifyExecutable: verifyExecutable) else {
            application = nil
            return
        }
        application = origin.identity
    }

    private typealias Process = SigningRequestProvenance.Process

    private static func validAncestry(_ processes: [Process]) -> Bool {
        guard processes.count >= 2, processes.count <= 24,
              Set(processes.map(\.pid)).count == processes.count else { return false }
        return zip(processes, processes.dropFirst()).allSatisfy { child, parent in
            guard child.parentPID == parent.pid, let childStart = child.startTime,
                  let parentStart = parent.startTime else { return false }
            return parentStart <= childStart
        }
    }

    /// A nested application cannot borrow an outer identity by team or path
    /// alone. Verify its actual host ancestor, both bundles and their executables.
    private static func validHost(_ processes: [Process], chain: [SignedExecutable],
                                  verifyExecutable: (URL) -> SigningIdentity?) -> Bool {
        guard let host = chain.last else { return false }
        let hostURL = URL(filePath: host.path).resolvingSymlinksInPath()
        guard processes.last?.isNestedApplication == false else { return false }
        // A headless helper may have no NSRunningApplication display name.
        let helpers = processes.indices.dropLast().filter {
            processes[$0].appName != nil || processes[$0].isNestedApplication
        }
        if helpers.isEmpty { return true }
        guard let hostBundle = hostURL.enclosingApplication,
              verifyExecutable(hostURL) == host.identity else { return false }
        let contents = hostBundle.appending(path: "Contents").pathComponents
        return helpers.allSatisfy { index in
            let helper = chain[index]
            let url = URL(filePath: helper.path).resolvingSymlinksInPath()
            guard let bundle = url.enclosingApplication,
                  bundle.pathComponents.starts(with: contents),
                  helper.identity.authority == host.identity.authority else { return false }
            return verifyExecutable(url) == helper.identity
        }
    }
}

extension SigningRequestProvenance {
    /// Only our own signed socket peer may issue direct terminal logins.
    /// SigningRequestTracer verifies the peer audit token and SocketController
    /// revalidates the live process chain before delivery.
    var isLocalTerminal: Bool {
        guard chain.count == 1, let peer = chain.first,
              peer.pid == getpid(), peer.startTime != nil, peer.validSignature,
              peer.appName != nil, !peer.isNestedApplication,
              Bundle.main.bundleURL.pathExtension == "app",
              let executable = Bundle.main.executableURL?.resolvingSymlinksInPath(),
              peer.path == executable.path,
              let identity = SigningIdentity(peer.signingIdentity),
              identity.identifier == Bundle.main.bundleIdentifier else { return false }
        return true
    }
}

extension SigningRequestProvenance.Process {
    var isNestedApplication: Bool {
        let url = URL(filePath: path).resolvingSymlinksInPath()
        return url.pathComponents.filter { $0.hasSuffix(".app") }.count > 1
    }
}

private extension URL {
    var enclosingApplication: URL? {
        var directory = deletingLastPathComponent()
        while directory.pathComponents.count > 1 {
            if directory.pathExtension == "app" { return directory }
            directory.deleteLastPathComponent()
        }
        return nil
    }
}
