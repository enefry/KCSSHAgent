import Foundation
import SecretKit

/// A stream read may contain part of a frame or several frames.
struct SSHFrames {
    private var bytes = Data()

    mutating func append(_ input: Data) throws -> [Data] {
        bytes.append(input)
        var messages = [Data]()
        var offset = 0
        while bytes.count - offset >= 4 {
            let size = bytes[offset..<(offset + 4)].reduce(0) { ($0 << 8) | Int($1) }
            guard (1...262_144).contains(size), messages.count < 32 else { throw SocketFailure.invalid }
            guard bytes.count - offset >= size + 4 else { break }
            messages.append(Data(bytes[offset..<(offset + 4 + size)]))
            offset += 4 + size
        }
        if offset > 0 { bytes = Data(bytes.dropFirst(offset)) }
        return messages
    }
}

enum SocketFailure: Error { case invalid, closed }

@MainActor public final class SocketController {
    public let sessions: AsyncStream<Session>
    private let port: SocketPort
    private var listener: Task<Void, Never>?

    public init(path: String) throws {
        var addr = sockaddr_un()
        let length = path.utf8.count
        guard length < MemoryLayout.size(ofValue: addr.sun_path), !path.utf8.contains(0) else {
            throw SocketFailure.invalid
        }
        if let existing = try? FileManager.default.attributesOfItem(atPath: path) {
            guard existing[.type] as? FileAttributeType == .typeSocket,
                  (existing[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else { throw SocketFailure.invalid }
            try FileManager.default.removeItem(atPath: path)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { bytes in unsafe bytes.copyBytes(from: path.utf8) }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size - MemoryLayout.size(ofValue: addr.sun_path) + length)
        let data = unsafe Data(bytes: &addr, count: MemoryLayout<sockaddr_un>.size)
        guard let port = SocketPort(protocolFamily: AF_UNIX, socketType: SOCK_STREAM, protocol: 0, address: data)
        else { throw SocketFailure.invalid }
        self.port = port
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        let handle = FileHandle(fileDescriptor: port.socket, closeOnDealloc: false)
        let continuation: AsyncStream<Session>.Continuation
        (sessions, continuation) = AsyncStream.makeStream(bufferingPolicy: .bufferingOldest(32))
        listener = Task {
            defer { continuation.finish() }
            let events = NotificationCenter.default.notifications(named: .NSFileHandleConnectionAccepted, object: handle)
            handle.acceptConnectionInBackgroundAndNotify()
            for await notification in events {
                defer { handle.acceptConnectionInBackgroundAndNotify() }
                guard let file = notification.userInfo?[NSFileHandleNotificationFileHandleItem] as? FileHandle else { continue }
                var user: uid_t = 0
                var group: gid_t = 0
                var value: Int32 = 1
                guard unsafe getpeereid(file.fileDescriptor, &user, &group) == 0, user == geteuid(),
                      unsafe setsockopt(file.fileDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &value,
                                        socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                    try? file.close()
                    continue
                }
                let session = Session(fileHandle: file)
                if case .enqueued = continuation.yield(session) { continue }
                session.close()
            }
        }
    }

    deinit { listener?.cancel() }

    @MainActor public final class Session {
        public struct Frame: Sendable {
            public let data: Data
            public let received: ContinuousClock.Instant
        }
        public let frames: AsyncStream<Frame>
        public var messages: AsyncMapSequence<AsyncStream<Frame>, Data> { frames.map { $0.data } }
        public let provenance: SigningRequestProvenance
        public var onClose: (() -> Void)?
        private let fileHandle: FileHandle
        private let continuation: AsyncStream<Frame>.Continuation
        private var reader: Task<Void, Never>?
        private var closed = false

        init(fileHandle: FileHandle) {
            self.fileHandle = fileHandle
            provenance = SigningRequestTracer().provenance(from: fileHandle, includeHost: true)
            (frames, continuation) = AsyncStream.makeStream(bufferingPolicy: .bufferingOldest(32))
            reader = Task { [weak self] in
                let events = NotificationCenter.default.notifications(named: .NSFileHandleDataAvailable, object: fileHandle)
                fileHandle.waitForDataInBackgroundAndNotify()
                var buffer = SSHFrames()
                defer { self?.close() }
                for await _ in events {
                    guard let self, !self.closed else { return }
                    let data = fileHandle.availableData
                    guard !data.isEmpty, let frames = try? buffer.append(data) else { return }
                    let received = ContinuousClock.now
                    for frame in frames {
                        guard case .enqueued = self.continuation.yield(Frame(data: frame, received: received)) else { return }
                    }
                    fileHandle.waitForDataInBackgroundAndNotify()
                }
            }
        }

        public func connected() -> Bool {
            guard !closed else { return false }
            return provenance.chain == SigningRequestTracer().provenance(from: fileHandle, includeHost: true).chain
        }

        public func write(_ data: Data) throws {
            guard !closed else { throw SocketFailure.closed }
            // Do not block revocation or the main runloop on a slow client.
            let sent = unsafe data.withUnsafeBytes { buffer in
                unsafe Darwin.send(fileHandle.fileDescriptor, buffer.baseAddress, buffer.count, MSG_DONTWAIT)
            }
            guard sent == data.count else {
                close()
                throw SocketFailure.closed
            }
        }

        public func close() {
            guard !closed else { return }
            closed = true
            reader?.cancel()
            continuation.finish()
            try? fileHandle.close()
            onClose?()
            onClose = nil
        }
    }
}
