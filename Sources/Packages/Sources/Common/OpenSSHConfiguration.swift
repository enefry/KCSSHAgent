import Foundation

/// Generate local snippets only. ProxyCommand is text for OpenSSH, never run here.
public struct OpenSSHConfiguration: Sendable {
    let socket: String
    let publicKey: String

    public init?(socket: String, publicKey: String) {
        for path in [socket, publicKey] {
            guard path.hasPrefix("/"), !path.contains(where: { "\"\\%$\u{0}".contains($0) }),
                  path.rangeOfCharacter(from: .controlCharacters) == nil else { return nil }
        }
        self.socket = socket
        self.publicKey = publicKey
    }

    public static func validHost(_ host: String) -> Bool {
        (1...253).contains(host.utf8.count) && !host.hasPrefix("-") &&
            host.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) ||
                (97...122).contains($0) || [45, 46, 58, 95].contains($0) }
    }

    public func ssh(host: String) -> String? {
        guard Self.validHost(host) else { return nil }
        return "Host \(host)\n" + sshIdentity
    }

    /// Paste inside any matching Host block without changing its scope.
    public var sshIdentity: String {
        """
            IdentityAgent "\(socket)"
            IdentityFile "\(publicKey)"
            IdentitiesOnly yes
        """
    }

    private func quote(_ argument: String) -> String {
        "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public var agentEnvironment: String { "export SSH_AUTH_SOCK=\(quote(socket))" }

    public var git: String {
        """
        git config --local gpg.format ssh
        git config --local gpg.ssh.program /usr/bin/ssh-keygen
        git config --local user.signingkey \(quote(publicKey))
        git config --local commit.gpgsign true
        """
    }
}
