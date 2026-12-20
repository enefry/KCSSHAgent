import Foundation
import Testing
@testable import SSHProtocolKit

@Suite struct OpenSSHReaderTests {

    @Test func rsaPublicKeyEncoding() throws {
        let e = Data([1, 0, 1])
        let n = Data([0]) + Data(repeating: 255, count: 128)
        func read(_ exponent: Data, _ modulus: Data) throws {
            let reader = OpenSSHReader(data: exponent.lengthAndData + modulus.lengthAndData)
            _ = try reader.rsaComponents()
        }
        try read(e, n)
        for invalid in [Data(), Data([0]), Data([1]), Data([2]), Data([0, 3]), Data([129])] {
            #expect(throws: OpenSSHReaderError.self) { try read(invalid, n) }
        }
        for invalid in [Data(n.dropFirst()), Data([0]) + n, Data(n.dropLast()),
                        Data([0]) + Data(repeating: 255, count: 2049)] {
            #expect(throws: OpenSSHReaderError.self) { try read(e, invalid) }
        }
    }

    @Test(arguments: [0, 31, 33])
    func malformedEd25519CertificateKey(length: Int) {
        let type = "ssh-ed25519-cert-v01@openssh.com"
        let blob = type.lengthAndData + Data().lengthAndData + Data(repeating: 1, count: length).lengthAndData
        #expect(SSHAgentInputParser().certificatePublicKeyBlob(from: blob) == nil)
    }

    @Test func signatureRequest() throws {
        let reader = OpenSSHReader(data: Constants.signatureRequest)
        let hash = try reader.readNextChunk()
        #expect(hash == Data(base64Encoded: "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBEqCbkJbOHy5S1wVCaJoKPmpS0egM4frMqllgnlRRQ/Uvnn6EVS8oV03cPA2Bz0EdESyRKA/sbmn0aBtgjIwGELxu45UXEW1TEz6TxyS0u3vuIqR3Wo1CrQWRDnkrG/pBQ=="))
        let dataToSign = try reader.readNextChunk()
        #expect(dataToSign == Data(base64Encoded: "AAAAICi5xf1ixOestUlxdjvt/BDcM+rzhwy7Vo8cW5YcxA8+MgAAAANnaXQAAAAOc3NoLWNvbm5lY3Rpb24AAAAJcHVibGlja2V5AQAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAAiAAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQRKgm5CWzh8uUtcFQmiaCj5qUtHoDOH6zKpZYJ5UUUP1L55+hFUvKFdN3DwNgc9BHREskSgP7G5p9GgbYIyMBhC8buOVFxFtUxM+k8cktLt77iKkd1qNQq0FkQ55Kxv6QU="))
        let empty = try reader.readNextChunk()
        #expect(empty.isEmpty)
    }

}

extension OpenSSHReaderTests {

    enum Constants {
        static let signatureRequest = Data(base64Encoded: "AAAAiAAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQRKgm5CWzh8uUtcFQmiaCj5qUtHoDOH6zKpZYJ5UUUP1L55+hFUvKFdN3DwNgc9BHREskSgP7G5p9GgbYIyMBhC8buOVFxFtUxM+k8cktLt77iKkd1qNQq0FkQ55Kxv6QUAAADvAAAAICi5xf1ixOestUlxdjvt/BDcM+rzhwy7Vo8cW5YcxA8+MgAAAANnaXQAAAAOc3NoLWNvbm5lY3Rpb24AAAAJcHVibGlja2V5AQAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAAiAAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQRKgm5CWzh8uUtcFQmiaCj5qUtHoDOH6zKpZYJ5UUUP1L55+hFUvKFdN3DwNgc9BHREskSgP7G5p9GgbYIyMBhC8buOVFxFtUxM+k8cktLt77iKkd1qNQq0FkQ55Kxv6QUAAAAA")!
    }

}
