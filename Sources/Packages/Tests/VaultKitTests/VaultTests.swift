import Foundation
import CryptoKit
import Testing
@testable import VaultKit

struct VaultTests {
    /// Independent reference generated with OpenSSL 4.1.0, using the v1 profile and literal UTF-8.
    @Test func passwordDerivationMatchesOpenSSL() throws {
        let salt = Data(0..<16)
        let expected = SymmetricKey(data: Data([
            0xed, 0x3d, 0xc7, 0xa3, 0x7c, 0x8d, 0x57, 0x98, 0x26, 0xd3, 0x3d, 0xe2, 0xe8, 0xff, 0x8f, 0xdc,
            0xe6, 0xe8, 0xaa, 0x3b, 0xb2, 0x5f, 0x6e, 0x14, 0x8e, 0x6a, 0xef, 0x7d, 0x3a, 0x5c, 0x9a, 0xfa
        ]))
        let derived = try VaultHeader.derive("演示密码 2026 test!", salt: salt)
        #expect(derived == expected)
        #expect(throws: VaultError.parameters) { try VaultHeader.derive("", salt: salt) }
        #expect(throws: VaultError.parameters) { try VaultHeader.derive("test", salt: Data()) }
        #expect(throws: VaultError.parameters) { try VaultHeader.derive(String(repeating: "字", count: 342), salt: salt) }
    }

    @Test func passwordEnvelope() throws {
        let master = SymmetricKey(size: .bits256)
        let header = try VaultHeader.create(master, password: "test passphrase 1")
        #expect(try header.unlock("test passphrase 1") == master)
        #expect(throws: VaultError.password) { try header.unlock("test passphrase 2") }
        let next = try VaultHeader.create(master, password: "test passphrase 2", old: header)
        #expect(try next.unlock("test passphrase 2") == master)
        #expect(next.envelope.previous == header.envelope.bytes.digest)
        #expect(next.envelope.vault == header.envelope.vault)
        var modified = header.envelope.bytes
        modified[header.envelope.header.count - 24] ^= 1
        #expect(throws: VaultError.unsupported) { try VaultHeader(modified) }
    }
}
