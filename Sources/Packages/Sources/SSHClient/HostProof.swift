import Foundation
import CSSH2

/// The server's signature on the first exchange hash (the SSH session ID).
/// Only the Agent's parser decides whether this proof verifies.
struct HostProof: Sendable {
    let key: Data
    let signature: Data
}

#if os(macOS)
/// libssh2 exposes the negotiated key but discards the KEX reply signature.
/// Observe its original receiver only during the first, blocking handshake.
/// Each session (including every jump) has a separate capture on its own worker.
@safe final class HandshakeCapture {
    private typealias Receiver = @convention(c) (Int32, UnsafeMutableRawPointer?, Int, Int32,
                                                 UnsafeMutablePointer<UnsafeMutableRawPointer?>?) -> Int
    private var original: Receiver?
    private var prefix = Data()
    private static let limit = 256 * 1024

    @unsafe func handshake(_ session: OpaquePointer, fd: Int32) -> Int32 {
        let receive: Receiver = { socket, buffer, length, flags, context in
            guard let pointer = unsafe context?.pointee, let buffer = unsafe buffer else { return -Int(EIO) }
            let capture = unsafe Unmanaged<HandshakeCapture>.fromOpaque(pointer).takeUnretainedValue()
            guard let original = unsafe capture.original else { return -Int(EIO) }
            let count = unsafe original(socket, buffer, length, flags, context)
            let keep = min(count, HandshakeCapture.limit - capture.prefix.count)
            if keep > 0 {
                unsafe capture.prefix.append(buffer.assumingMemoryBound(to: UInt8.self), count: keep)
            }
            return count
        }
        let callback = unsafe unsafeBitCast(receive, to: (@convention(c) () -> Void).self)
        let context = unsafe libssh2_session_abstract(session)!
        let previous = unsafe context.pointee
        unsafe context.pointee = Unmanaged.passUnretained(self).toOpaque()
        let old = unsafe libssh2_session_callback_set2(session, LIBSSH2_CALLBACK_RECV, callback)
        defer {
            _ = unsafe libssh2_session_callback_set2(session, LIBSSH2_CALLBACK_RECV, old)
            unsafe context.pointee = previous
        }
        guard let old else { return -1 }
        unsafe original = unsafeBitCast(old, to: Receiver.self)
        return unsafe libssh2_session_handshake(session, fd)
    }

    func proof(for hostKey: Data) -> HostProof? {
        defer { prefix = Data() }
        return try? Self.decode(prefix, hostKey: hostKey)
    }

    static func decode(_ bytes: Data, hostKey: Data) throws -> HostProof? {
        var stream = SSHBlob(bytes)
        // Skip server greeting lines through the SSH version line.
        while true {
            guard let end = stream.data.firstIndex(of: 10) else { return nil }
            let version = stream.data.starts(with: "SSH-".utf8)
            stream.data = stream.data.dropFirst(end - stream.data.startIndex + 1)
            if version { break }
        }
        while !stream.data.isEmpty {
            let packet = try stream.field()
            guard let padding = packet.first, padding >= 4, packet.count >= Int(padding) + 2 else { return nil }
            var payload = SSHBlob(Data(packet.dropFirst().dropLast(Int(padding))))
            switch payload.data.removeFirst() {
            case 21: return nil // NEWKEYS: never inspect encrypted packets.
            case 31, 33: // DH/ECDH reply or DH group exchange reply
                // Message 31 can also be the DH group parameters.
                guard try payload.field() == hostKey else { continue }
                _ = try payload.field()
                let signature = try payload.field()
                guard payload.data.isEmpty, !signature.isEmpty else { return nil }
                return HostProof(key: hostKey, signature: signature)
            default: continue
            }
        }
        return nil
    }
}
#endif
