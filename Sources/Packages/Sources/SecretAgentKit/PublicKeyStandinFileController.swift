import Foundation
import SecretKit
import SSHProtocolKit
import CertificateKit
import Common

/// Publishes verified public material only. Directory cleanup is restricted to generated filenames.
public final class PublicKeyFileStoreController: Sendable {
    private let publicKeysURL: URL
    private let certificatesURL: URL
    private let keyWriter = OpenSSHPublicKeyWriter()

    public init(publicKeysURL: URL, certificatesURL: URL) {
        self.publicKeysURL = publicKeysURL
        self.certificatesURL = certificatesURL
    }

    public func generatePublicKeys(for secrets: [AnySecret], clear: Bool = false) throws {
        var files = [String: Data]()
        let grouped = Dictionary(grouping: secrets) { URL.publicKeyPath(for: $0, in: publicKeysURL) }
        for (path, matches) in grouped where matches.count == 1 {
            if let secret = matches.first { files[path] = Data((keyWriter.openSSHString(secret: secret) + "\n").utf8) }
        }
        try publish(files, directory: publicKeysURL, suffix: ".pub", clear: clear)
    }

    public func generateCertificates(for certificates: [Certificate], clear: Bool = false) throws {
        var files = [String: Data]()
        for certificate in certificates {
            files[URL.certificatePath(for: certificate.id, in: certificatesURL)] = certificate.rawData
        }
        try publish(files, directory: certificatesURL, suffix: "-cert.pub", clear: clear)
    }

    private func publish(_ files: [String: Data], directory: URL, suffix: String, clear: Bool) throws {
        let manager = FileManager.default
        try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let attributes = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard attributes.isDirectory == true, attributes.isSymbolicLink != true else { throw CocoaError(.fileWriteNoPermission) }
        for (path, data) in files {
            let file = URL(filePath: path)
            if manager.fileExists(atPath: path) {
                let info = try file.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey])
                guard info.isSymbolicLink != true, info.isRegularFile == true else { throw CocoaError(.fileWriteNoPermission) }
            }
            try data.write(to: file, options: .atomic)
        }
        guard clear else { return }
        let entries = try manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        // Directory enumeration may resolve a symlink in a parent of directory.
        // All generated files are immediate children, so compare their names.
        let published = Set(files.keys.map { URL(filePath: $0).lastPathComponent })
        for entry in entries where !published.contains(entry.lastPathComponent) {
            let name = entry.lastPathComponent
            guard name.hasSuffix(suffix), name.count == 32 + suffix.count,
                  name.prefix(32).allSatisfy(\.isHexDigit) else { continue }
            let flags = try entry.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            if flags.isRegularFile == true && flags.isSymbolicLink != true { try manager.removeItem(at: entry) }
        }
    }
}
