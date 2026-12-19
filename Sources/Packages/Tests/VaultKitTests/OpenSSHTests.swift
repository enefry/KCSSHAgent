import Testing
import Foundation
import CryptoKit
import SSHProtocolKit
@testable import VaultKit

/// Only the armored public signature is written to disk. All keys are generated for this test.
struct OpenSSHTests {
    @Test(arguments: VaultAlgorithm.allCases)
    func systemVerifier(algorithm: VaultAlgorithm) throws {
        let master = SymmetricKey(size: .bits256)
        let key = try SSHKeyRecord.create(vault: .random16(), master: master, name: "demo", note: "public",
                                          secretNote: "private", algorithm: algorithm)
        let message = Data("KCSSHAgent test".utf8)
        let magic = Data("SSHSIG".utf8)
        let payload = "git".lengthAndData + Data().framed + "sha512".lengthAndData
        let data = magic + payload + Data(SHA512.hash(data: message)).framed
        let raw = try key.sign(data, fieldKey: key.signingKey(master))
        let sig = OpenSSHSignatureWriter().data(secret: key.secret, signature: raw)
        let publicBlob = OpenSSHPublicKeyWriter().data(secret: key.secret)
        let blob = magic + Data.be(UInt32(1)) + publicBlob.framed + payload + sig
        let armor = "-----BEGIN SSH SIGNATURE-----\n" +
            blob.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed]) +
            "\n-----END SSH SIGNATURE-----\n"
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let directory = root.appending(path: ".noindex/tmp")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appending(path: "ssh-verify-\(UUID()).sig")
        try Data(armor.utf8).write(to: url, options: .withoutOverwriting)
        defer { try? FileManager.default.removeItem(at: url) }
        let verify = Process()
        verify.executableURL = URL(filePath: "/usr/bin/ssh-keygen")
        verify.arguments = ["-Y", "check-novalidate", "-n", "git", "-s", url.path]
        let input = Pipe()
        verify.standardInput = input
        let output = Pipe()
        verify.standardOutput = output
        verify.standardError = output
        try verify.run()
        try input.fileHandleForWriting.write(contentsOf: message)
        try input.fileHandleForWriting.close()
        verify.waitUntilExit()
        let result = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(verify.terminationStatus == 0)
        #expect(result.contains(key.secret.fingerprint))
    }
}
