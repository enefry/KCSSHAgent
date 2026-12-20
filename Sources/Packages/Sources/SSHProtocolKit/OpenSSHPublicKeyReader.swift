import Foundation
import CertificateKit

extension OpenSSHReader {
    /// Keep the sign byte for DER and SSH serialization. Require a nonzero,
    /// positive, minimally encoded integer.
    func positiveMPInt(maxBytes: Int) throws -> Data {
        let bytes = try readNextChunk()
        guard let first = bytes.first, first < 128,
              first != 0 || (bytes.dropFirst().first ?? 0) >= 128,
              bytes.count <= maxBytes + (first == 0 ? 1 : 0)
        else { throw OpenSSHReaderError.incorrectFormat }
        return bytes
    }

    func rsaComponents() throws -> (e: Data, n: Data) {
        let e = try positiveMPInt(maxBytes: 8)
        let n = try positiveMPInt(maxBytes: 2048)
        let magnitude = n.drop(while: { $0 == 0 })
        guard e != Data([1]), e.last.map({ $0 & 1 == 1 }) == true,
              n.last.map({ $0 & 1 == 1 }) == true, let high = magnitude.first,
              magnitude.count * 8 - high.leadingZeroBitCount >= 1024
        else { throw OpenSSHReaderError.incorrectFormat }
        return (e, n)
    }

    func certificateKey(type: String) throws -> OpenSSHCertificate.PublicKey {
        switch type {
        case "ssh-ed25519":
            let key = try readNextChunk()
            guard key.count == 32 else { throw OpenSSHReaderError.incorrectFormat }
            return .init(keyType: type, curveName: "", data: key)
        case "ssh-rsa":
            let (e, n) = try rsaComponents()
            return .init(keyType: type, curveName: "", data: e.lengthAndData + n.lengthAndData)
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            let curve = try readNextChunkAsString()
            let point = try readNextChunk()
            guard type == "ecdsa-sha2-" + curve, !point.isEmpty else { throw OpenSSHReaderError.incorrectFormat }
            return .init(keyType: type, curveName: curve, data: point)
        default:
            throw OpenSSHReaderError.incorrectFormat
        }
    }
}
