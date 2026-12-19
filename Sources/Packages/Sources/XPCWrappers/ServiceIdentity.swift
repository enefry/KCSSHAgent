import Foundation
import Security

public enum ServiceIdentity {
    public static let prefix = Bundle.main.bundleIdentifier?.split(separator: ".").dropLast().joined(separator: ".") ?? ""

    enum Failure: Error { case unsigned }

    static func requirement(for identifier: String) throws -> String {
        var code: SecCode?
        var artifact: SecStaticCode?
        var details: CFDictionary?
        guard !prefix.isEmpty, identifier.hasPrefix(prefix + "."),
              identifier.allSatisfy({ $0.isLetter || $0.isNumber || ".-".contains($0) }),
              unsafe SecCodeCopySelf([], &code) == errSecSuccess, let code,
              unsafe SecCodeCopyStaticCode(code, [], &artifact) == errSecSuccess, let artifact,
              unsafe SecCodeCopySigningInformation(artifact, SecCSFlags(rawValue: kSecCSSigningInformation), &details) == errSecSuccess,
              let team = (details as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String,
              !team.isEmpty, team.allSatisfy({ $0.isLetter || $0.isNumber }) else { throw Failure.unsigned }
        return "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and identifier \"\(identifier)\""
    }

    static func callerRequirement() throws -> String {
        let host = try requirement(for: prefix + ".Host")
        let agent = try requirement(for: prefix + ".SecretAgent")
        return "(\(host)) or (\(agent))"
    }
}
