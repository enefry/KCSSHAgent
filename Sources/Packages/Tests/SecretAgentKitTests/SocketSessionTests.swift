import Foundation
import CryptoKit
import Testing
import SSHProtocolKit
import SecretKit
@testable import CertificateKit
@testable import SecretAgentKit

@MainActor struct SocketSessionTests {
    private func pair() throws -> (SocketController.Session, Int32, FileHandle) {
        var fds: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        let server = FileHandle(fileDescriptor: fds[0], closeOnDealloc: true)
        let peer = FileHandle(fileDescriptor: fds[1], closeOnDealloc: true)
        var space: Int32 = 8192
        try #require(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &space, socklen_t(MemoryLayout<Int32>.size)) == 0)
        let session = try SocketController.Session(fileHandle: server)
        try #require(fcntl(fds[0], F_GETFL) & O_NONBLOCK != 0)
        return (session, fds[0], peer)
    }

    @Test(arguments: [true, false])
    func stalledReaderDoesNotBlockMainActor(immediate: Bool) async throws {
        let (session, fd, peer) = try pair()
        defer { session.close(); try? peer.close() }
        let bytes = Data(repeating: 1, count: 8192)
        while bytes.withUnsafeBytes({ Darwin.send(fd, $0.baseAddress, $0.count, 0) }) > 0 {}
        try #require(errno == EAGAIN)
        var closed = false
        session.onClose = { closed = true }
        let start = ContinuousClock.now
        if immediate {
            #expect(throws: SocketFailure.self) { try session.writeImmediately(Data(repeating: 1, count: 256)) }
            #expect(closed && start.duration(to: .now) < .milliseconds(50))
            return
        }
        // Run through the first suspension inline. Time the write itself,
        // excluding unrelated tests scheduled on the main actor.
        let writer: Task<Void, any Error>
        if #available(macOS 26, *) {
            writer = Task.immediate { try await session.write(bytes) }
            #expect(start.duration(to: .now) < .milliseconds(50))
        } else {
            writer = Task { try await session.write(bytes) }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(!closed)
        await #expect(throws: SocketFailure.self) { try await writer.value }
        #expect(closed && !session.connected())
        #expect(start.duration(to: .now) < .seconds(2))
    }

    @Test func identityListSpansSocketBuffers() async throws {
        let store = Stub.Store()
        store.secrets = (0..<160).map { _ in
            Stub.Secret(keySize: 384, publicKey: P384.Signing.PrivateKey().publicKey.x963Representation, privateKey: Data())
        }
        let stores = SecretStoreList()
        stores.add(store: store)
        let agent = Agent(storeList: stores, certificateStore: .init(testCertificates: []),
                          authenticationHandler: .init(settingsStore: .init(), testing: []))
        let (session, _, peer) = try pair()
        defer { session.close(); try? peer.close() }
        let read = Task.detached { try peer.readToEnd() }
        let sent = await agent.handle(request: .requestIdentities, session: session, hosts: nil)
        session.close()
        let result = try await read.value
        let data = try #require(result)
        try #require(data.count > 20_000 && sent == data)
        let frame = OpenSSHReader(data: data)
        #expect(try frame.readNextBytes(as: UInt32.self) == data.count - 4)
        #expect(try frame.readNextBytes(as: UInt8.self) == 12)
        #expect(try frame.readNextBytes(as: UInt32.self) == store.secrets.count)
        let writer = OpenSSHPublicKeyWriter()
        for key in store.secrets {
            #expect(try frame.readNextChunk() == writer.data(secret: key))
            #expect(try frame.readNextChunkAsString() == writer.comment(secret: key))
        }
    }

    @Test func largestFrameIsNotTruncated() async throws {
        let (session, _, peer) = try pair()
        defer { session.close(); try? peer.close() }
        let read = Task.detached { try peer.readToEnd() }
        let frame = Data([0, 4, 0, 0]) + Data(repeating: 12, count: 262_144)
        try await session.write(frame)
        session.close()
        #expect(try await read.value == frame)
    }
}
