import CSSH2
import Foundation
import Synchronization

/// Only display the public identity actually offered on this hop. Never retain the credential.
struct SSHAuthenticationFailure: LocalizedError {
    enum Stage {
        case password, offer, signing, signed
    }
    let address: String
    let stage: Stage
    let key: String?
    let code: Int32?
    let detail: String?
    let cause: String?

    init(_ server: Server, stage: Stage, blob: Data? = nil, code: Int32? = nil,
         detail: String? = nil, cause: Error? = nil) {
        address = server.address
        self.stage = stage
        self.code = code
        self.detail = detail
        self.cause = cause?.localizedDescription
        key = blob.map { bytes in
            let id = fingerprint(bytes)
            let source = id == server.key ? "Default key" : "This device only"
            return tr(source) + " · " + id
        }
    }

    var errorDescription: String? {
        let reason: String
        switch stage {
        case .password:
            reason = tr("SSH password authentication failed.")
        case .offer where code == LIBSSH2_ERROR_AUTHENTICATION_FAILED:
            reason = tr("The server rejected this public key for this user. Check the username and selected key.")
        case .offer:
            reason = tr("Public key authentication failed before signing.")
        case .signing:
            reason = tr("Local signing failed.")
        case .signed:
            reason = tr("SSH authentication failed after signing.")
        }
        let status = code.map { "libssh2 (\($0))" + (detail.map { " · " + $0 } ?? "") }
        let approval = stage == .offer ? tr("No local signing approval was requested.") : nil
        return [reason, approval, cause, address, key, status].compactMap { $0 }.joined(separator: "\n")
    }
}

// One worker per session. Only that worker touches the libssh2 pointers. Input, size and
// cancellation are the only state shared with Ghostty and the application.
final class Transport: Sendable {
    struct Grid: Equatable, Sendable {
        var columns: Int32 = 80
        var rows: Int32 = 24
    }
    private struct State {
        var input = Data()
        var grid = Grid()
        var probe = false
        var acceptingInput = false
        var closed = false
        var sockets = Set<Int32>()
        var forwardingError: String?
        var waiters: [UUID: @Sendable () -> Void] = [:]
    }
    private static let initialized = libssh2_init(0)
    private let state = Mutex(State())
    private let worker = DispatchQueue(label: "KCSSH.SSH", qos: .userInitiated)
    private let route: SSHRoute
    private let output: @Sendable (Data) -> Void
    private let outputPaused: @Sendable () -> Bool
    private let authenticate: @Sendable (Server, Data) async throws -> Credential

    enum Credential: Sendable {
        case password(Data)
        case key(Data, @Sendable (Data, HostProof?) async throws -> Data)
    }

    init(route: SSHRoute, output: @escaping @Sendable (Data) -> Void,
         outputPaused: @escaping @Sendable () -> Bool = { false },
         authenticate: @escaping @Sendable (Server, Data) async throws -> Credential) {
        self.route = route
        self.output = output
        self.outputPaused = outputPaused
        self.authenticate = authenticate
    }

    var closed: Bool { state.withLock { $0.closed } }
    func stop() {
        let callbacks = state.withLock {
            $0.closed = true
            $0.input.removeAll()
            for fd in $0.sockets { shutdown(fd, SHUT_RDWR) }
            let pending = Array($0.waiters.values)
            $0.waiters.removeAll()
            return pending
        }
        for cancel in callbacks { cancel() }
    }

    func requestProbe() { state.withLock { $0.probe = true } }

    func send(_ bytes: Data) {
        state.withLock { if $0.acceptingInput && !$0.closed { $0.input.append(bytes) } }
    }

    func resize(columns: UInt16, rows: UInt16) {
        guard columns > 0, rows > 0 else { return }
        state.withLock { $0.grid = Grid(columns: Int32(columns), rows: Int32(rows)) }
    }

    func start(ready: @escaping @MainActor @Sendable () -> Void,
               ended: @escaping @MainActor @Sendable (String) -> Void) {
        worker.async { [self] in
            let message: String
            do {
                try run(ready)
                message = tr("Disconnected")
            } catch {
                message = error.localizedDescription
            }
            let failure = state.withLock { $0.forwardingError }
            stop()
            Task { @MainActor in ended(failure ?? message) }
        }
    }

    // libssh2 callbacks are synchronous. Never block the main actor or a cooperative executor.
    private func wait<T: Sendable>(_ work: @escaping @Sendable () async throws -> T) throws -> T {
        let slot = Mutex<Result<T, Error>?>(nil)
        let signal = DispatchSemaphore(value: 0)
        let id = UUID()
        // The semaphore cannot donate priority. Match both the session and jump workers
        // for credential lookup and the synchronous libssh2 signing callback.
        let task = Task.detached(priority: .userInitiated) {
            do {
                let value = try await work()
                slot.withLock { $0 = .success(value) }
            } catch { slot.withLock { $0 = .failure(error) } }
            signal.signal()
        }
        let alreadyClosed = state.withLock { state -> Bool in
            if state.closed { return true }
            state.waiters[id] = { task.cancel(); signal.signal() }
            return false
        }
        defer {
            _ = state.withLock { $0.waiters.removeValue(forKey: id) }
            task.cancel()
        }
        if alreadyClosed { throw CancellationError() }
        signal.wait()
        guard !closed, let result = slot.withLock({ $0 }) else { throw CancellationError() }
        return try result.get()
    }

    private func connectSocket(_ server: Server) throws -> Int32 {
        var hints = unsafe addrinfo()
        unsafe hints.ai_socktype = SOCK_STREAM
        unsafe hints.ai_family = AF_UNSPEC
        var list: UnsafeMutablePointer<addrinfo>?
        guard unsafe getaddrinfo(server.host, String(server.port), &hints, &list) == 0, let first = unsafe list
        else { throw ClientError.network }
        defer { unsafe freeaddrinfo(first) }
        while let entry = unsafe list, !closed {
            let address = unsafe entry.pointee
            unsafe list = address.ai_next
            let fd = unsafe socket(address.ai_family, address.ai_socktype, address.ai_protocol)
            guard fd >= 0 else { continue }
            var yes: Int32 = 1
            _ = unsafe setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, 4)
            _ = unsafe setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &yes, 4)
            var idle: Int32 = 30
            var interval: Int32 = 10
            var probes: Int32 = 3
            var retransmitDrop: Int32 = 15
            _ = unsafe setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &idle, 4)
            _ = unsafe setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, 4)
            _ = unsafe setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, 4)
            _ = unsafe setsockopt(fd, IPPROTO_TCP, TCP_RXT_CONNDROPTIME, &retransmitDrop, 4)
            let flags = fcntl(fd, F_GETFL)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            let rc = unsafe Darwin.connect(fd, address.ai_addr, address.ai_addrlen)
            if rc == 0 || errno == EINPROGRESS {
                var pollFD = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                for _ in 0..<100 {
                    if closed { break }
                    if unsafe poll(&pollFD, 1, 100) == 0 { continue }
                    var status: Int32 = 0
                    var size = socklen_t(MemoryLayout<Int32>.size)
                    if pollFD.revents & Int16(POLLOUT) != 0,
                       unsafe getsockopt(fd, SOL_SOCKET, SO_ERROR, &status, &size) == 0, status == 0 {
                        _ = fcntl(fd, F_SETFL, flags)
                        return fd
                    }
                    break
                }
            }
            Darwin.close(fd)
        }
        throw ClientError.network
    }

    private final class Signer {
        let sign: (Data) throws -> Data
        var failure: Error?
        var signed = false
        init(_ sign: @escaping (Data) throws -> Data) { self.sign = sign }
    }

    // libssh2 uses -19 both for an incomplete reply and a failed signed request.
    // Keep only known library diagnostics. Never relay free-form peer text.
    @unsafe private func authDetail(_ session: OpaquePointer, code: Int32) -> String? {
        switch code {
        case LIBSSH2_ERROR_SOCKET_TIMEOUT, LIBSSH2_ERROR_TIMEOUT: return "TIMEOUT"
        case LIBSSH2_ERROR_SOCKET_DISCONNECT: return "SOCKET_DISCONNECT"
        case LIBSSH2_ERROR_SOCKET_SEND: return "SOCKET_SEND"
        case LIBSSH2_ERROR_SOCKET_RECV: return "SOCKET_RECV"
        case LIBSSH2_ERROR_PASSWORD_EXPIRED: return "PASSWORD_EXPIRED"
        case LIBSSH2_ERROR_ALGO_UNSUPPORTED: return "ALGO_UNSUPPORTED"
        case LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED:
            var message: UnsafeMutablePointer<CChar>?
            guard unsafe libssh2_session_last_error(session, &message, nil, 0) == code,
                  let message = unsafe message else { return nil }
            switch unsafe String(cString: message) {
            case "Waiting for USERAUTH response", "Waiting for publickey USERAUTH response":
                return tr("No SSH authentication reply.")
            case "Invalid signature for supplied public key, or bad username/public key combination":
                return "SSH_MSG_USERAUTH_FAILURE"
            default: return nil
            }
        default: return nil
        }
    }

    @unsafe private func login(_ session: OpaquePointer, server: Server, with credential: Credential, proof: HostProof?) throws {
        let code: Int32
        switch credential {
        case .password(var data):
            defer { data.resetBytes(in: 0..<data.count) }
            guard !data.isEmpty, data.count < 65536 else {
                throw SSHAuthenticationFailure(server, stage: .password)
            }
            code = unsafe data.withUnsafeBytes { bytes in
                unsafe libssh2_userauth_password_ex(session, server.user, UInt32(server.user.utf8.count),
                    bytes.bindMemory(to: CChar.self).baseAddress, UInt32(bytes.count), nil)
            }
            guard code == 0 else {
                throw SSHAuthenticationFailure(server, stage: .password, code: code,
                                               detail: unsafe authDetail(session, code: code))
            }
        case .key(let blob, let sign):
            let signer = Signer { [self] message in try wait { try await sign(message, proof) } }
            var pointer: UnsafeMutableRawPointer? = unsafe Unmanaged.passUnretained(signer).toOpaque()
            defer { unsafe libssh2_session_set_timeout(session, 20000) }
            code = unsafe blob.withUnsafeBytes { bytes in
                unsafe libssh2_userauth_publickey(session, server.user, bytes.bindMemory(to: UInt8.self).baseAddress,
                    bytes.count, { session, signature, length, data, count, context in
                        guard let session = unsafe session, let context = unsafe context?.pointee,
                              let data = unsafe data, let signature = unsafe signature, let length = unsafe length else { return -1 }
                        let delegate = unsafe Unmanaged<Signer>.fromOpaque(context).takeUnretainedValue()
                        let started = ContinuousClock.now
                        do {
                            let value = try delegate.sign(unsafe Data(bytes: data, count: count))
                            guard !value.isEmpty, let buffer = unsafe malloc(value.count) else {
                                throw ClientError.invalidSignature
                            }
                            let elapsed = started.duration(to: .now).components
                            let waitedMs = max(0, Int(elapsed.seconds) * 1000 + Int(elapsed.attoseconds / 1_000_000_000_000_000) + 1000)
                            // Exclude local user approval / master-password time from libssh2's network API deadline.
                            unsafe libssh2_session_set_timeout(session, 20000 + waitedMs)
                            let bytes = unsafe buffer.assumingMemoryBound(to: UInt8.self)
                            unsafe value.copyBytes(to: bytes, count: value.count)
                            unsafe signature.pointee = bytes
                            unsafe length.pointee = value.count
                            delegate.signed = true
                            return 0
                        } catch {
                            delegate.failure = error
                            return -1
                        }
                    }, &pointer)
            }
            if let error = signer.failure {
                throw SSHAuthenticationFailure(server, stage: .signing, blob: blob, cause: error)
            }
            guard code == 0 else {
                throw SSHAuthenticationFailure(server, stage: signer.signed ? .signed : .offer, blob: blob,
                                               code: code, detail: unsafe authDetail(session, code: code))
            }
        }
    }

    private func track(_ fd: Int32) throws {
        let accepted = state.withLock { state in
            if state.closed { return false }
            state.sockets.insert(fd)
            return true
        }
        if !accepted { Darwin.close(fd); throw CancellationError() }
    }

    private func release(_ fd: Int32) {
        _ = state.withLock { $0.sockets.remove(fd) }
        Darwin.close(fd)
    }

    @unsafe private func withSession(_ server: Server, fd: Int32, body: (OpaquePointer) throws -> Void) throws {
        guard !closed, let session = unsafe libssh2_session_init_ex(nil, nil, nil, nil) else { throw ClientError.ssh }
        defer { unsafe libssh2_session_free(session) }
        unsafe libssh2_session_set_timeout(session, 20000)
        var count = 0
        #if os(macOS)
        let capture = HandshakeCapture()
        let status = unsafe capture.handshake(session, fd: fd)
        #else
        let status = unsafe libssh2_session_handshake(session, fd)
        #endif
        guard status == 0,
              let key = unsafe libssh2_session_hostkey(session, &count, nil), count > 0 else { throw ClientError.ssh }
        let hostKey = unsafe Data(bytes: key, count: count)
        let credential = try wait { [authenticate] in try await authenticate(server, hostKey) }
        #if os(macOS)
        let proof = capture.proof(for: hostKey)
        #else
        let proof: HostProof? = nil
        #endif
        try unsafe login(session, server: server, with: credential, proof: proof)
        guard !closed else { throw CancellationError() }
        try unsafe body(session)
    }

    // Each hop keeps exclusive ownership of its libssh2 session. The next SSH
    // handshake runs over a private socket pair, never a second network socket.
    private func forward(_ jump: Server, over fd: Int32, to next: Server) throws -> Int32 {
        var pair = [Int32](repeating: -1, count: 2)
        guard unsafe socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            release(fd)
            throw ClientError.forwarding
        }
        let client = pair[0], bridge = pair[1]
        for end in pair {
            var yes: Int32 = 1
            _ = unsafe setsockopt(end, SOL_SOCKET, SO_NOSIGPIPE, &yes, 4)
        }
        let ready = DispatchSemaphore(value: 0)
        let result = Mutex<Result<Void, Error>?>(nil)
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            defer { release(fd); Darwin.close(bridge) }
            do {
                try unsafe withSession(jump, fd: fd) { session in
                    guard let channel = unsafe libssh2_channel_direct_tcpip_ex(session, next.host, Int32(next.port),
                                                                                "127.0.0.1", 0) else {
                        throw ClientError.forwarding
                    }
                    defer {
                        unsafe libssh2_session_set_timeout(session, 1000)
                        unsafe libssh2_session_set_blocking(session, 1)
                        unsafe libssh2_channel_free(channel)
                    }
                    unsafe libssh2_session_set_blocking(session, 0)
                    guard fcntl(bridge, F_SETFL, O_NONBLOCK) == 0 else { throw ClientError.forwarding }
                    result.withLock { $0 = .success(()) }
                    ready.signal()
                    try unsafe relay(session, channel, network: fd, local: bridge)
                }
            } catch {
                let starting = result.withLock { value in
                    guard value == nil else { return false }
                    value = .failure(error)
                    return true
                }
                if starting { ready.signal() }
                else {
                    let failure = JumpFailure(name: jump.title, cause: error).localizedDescription
                    state.withLock { if !$0.closed { $0.forwardingError = failure } }
                    stop()
                }
            }
        }
        ready.wait()
        do {
            try result.withLock {
                guard let value = $0 else { throw ClientError.forwarding }
                try value.get()
            }
        } catch {
            Darwin.close(client)
            throw error
        }
        try track(client)
        return client
    }

    // Keep at most one chunk pending per direction. A short write must be
    // retried with the same bytes before the source buffer is reused.
    @unsafe private func relay(_ session: OpaquePointer, _ channel: OpaquePointer,
                               network: Int32, local: Int32) throws {
        var upstream = [CChar](repeating: 0, count: 32768)
        var downstream = upstream
        var up = 0, sent = 0, down = 0, delivered = 0
        while !closed {
            var progress = false
            if up == sent {
                let count = unsafe Darwin.read(local, &upstream, upstream.count)
                if count == 0 { return }
                if count < 0 && errno != EAGAIN && errno != EINTR { throw ClientError.forwarding }
                up = max(0, count)
                sent = 0
            }
            if up > sent {
                let count = upstream.withUnsafeBufferPointer {
                    unsafe libssh2_channel_write_ex(channel, 0, $0.baseAddress! + sent, up - sent)
                }
                if count > 0 { sent += count; progress = true }
                else if count < 0 && count != LIBSSH2_ERROR_EAGAIN { throw ClientError.forwarding }
            }
            if down == delivered {
                let count = unsafe libssh2_channel_read_ex(channel, 0, &downstream, downstream.count)
                if count < 0 && count != LIBSSH2_ERROR_EAGAIN { throw ClientError.forwarding }
                if count <= 0, unsafe libssh2_channel_eof(channel) != 0 { return }
                down = max(0, count)
                delivered = 0
            }
            if down > delivered {
                let count = downstream.withUnsafeBufferPointer {
                    unsafe Darwin.write(local, $0.baseAddress! + delivered, down - delivered)
                }
                if count > 0 { delivered += count; progress = true }
                else if count < 0 && errno != EAGAIN && errno != EINTR { throw ClientError.forwarding }
            }
            if progress { continue }
            let directions = unsafe libssh2_session_block_directions(session)
            let writing = directions & LIBSSH2_SESSION_BLOCK_OUTBOUND != 0
            var descriptors = [
                pollfd(fd: network, events: Int16((down == delivered ? POLLIN : 0) | (writing ? POLLOUT : 0)), revents: 0),
                pollfd(fd: local, events: Int16((up == sent ? POLLIN : 0) | (down > delivered ? POLLOUT : 0)), revents: 0)
            ]
            if unsafe poll(&descriptors, 2, 100) < 0 && errno != EINTR { throw ClientError.forwarding }
            if descriptors.contains(where: { $0.revents & Int16(POLLERR | POLLNVAL) != 0 }) {
                throw ClientError.forwarding
            }
            if descriptors[1].revents & Int16(POLLHUP) != 0 { return }
            if descriptors[0].revents & Int16(POLLHUP) != 0 && descriptors[0].revents & Int16(POLLIN) == 0 {
                throw ClientError.forwarding
            }
        }
    }

    private func run(_ ready: @escaping @MainActor @Sendable () -> Void) throws {
        let path = try (route.jumps + [route.target]).map { try $0.checked() }
        guard path[0].jumpID == nil, path[0].localProxyDigest == nil else { throw ClientError.proxyUnavailable }
        guard Self.initialized == 0, !closed else { throw ClientError.ssh }
        var fd: Int32
        do {
            fd = try connectSocket(path[0])
            try track(fd)
        } catch {
            if let jump = route.jumps.first { throw JumpFailure(name: jump.title, cause: error) }
            throw error
        }
        for (index, jump) in route.jumps.enumerated() {
            do { fd = try forward(jump, over: fd, to: path[index + 1]) }
            catch { throw JumpFailure(name: jump.title, cause: error) }
        }
        defer { release(fd) }
        try unsafe withSession(route.target, fd: fd) { session in
            try unsafe shell(session, fd: fd, ready: ready)
        }
    }

    @unsafe private func shell(_ session: OpaquePointer, fd: Int32,
                               ready: @escaping @MainActor @Sendable () -> Void) throws {
        guard !closed, let channel = unsafe libssh2_channel_open_ex(session, "session", 7, 2097152, 32768, nil, 0)
        else { throw ClientError.terminal }
        defer {
            unsafe libssh2_session_set_timeout(session, 1000)
            unsafe libssh2_session_set_blocking(session, 1)
            unsafe libssh2_channel_free(channel)
        }
        var size = state.withLock { $0.grid }
        guard unsafe libssh2_channel_request_pty_ex(channel, "xterm-256color", 14, nil, 0,
                size.columns, size.rows, 0, 0) == 0,
              unsafe libssh2_channel_process_startup(channel, "shell", 5, nil, 0) == 0 else { throw ClientError.terminal }
        unsafe libssh2_keepalive_config(session, 1, 15)
        unsafe libssh2_session_set_blocking(session, 0)
        state.withLock { $0.acceptingInput = true }
        Task { @MainActor in if !self.closed { ready() } }
        var buffer = [CChar](repeating: 0, count: 32768)
        var pending = Data()
        var offset = 0
        var nextKeepalive = ContinuousClock.now + .seconds(15)
        while !closed {
            let (next, probe) = state.withLock { ($0.grid, $0.probe) }
            if pending.count == offset && (probe || ContinuousClock.now >= nextKeepalive) {
                var seconds: Int32 = 0
                if probe { unsafe libssh2_keepalive_config(session, 1, 2) }
                let rc = unsafe libssh2_keepalive_send(session, &seconds)
                if probe { unsafe libssh2_keepalive_config(session, 1, 15) }
                if rc == 0 {
                    if probe { state.withLock { $0.probe = false } }
                    nextKeepalive = .now + .seconds(seconds > 0 ? Int(seconds) : 15)
                } else if rc != LIBSSH2_ERROR_EAGAIN {
                    if unsafe libssh2_channel_eof(channel) != 0 { return }
                    throw ClientError.network
                }
            }
            if next != size {
                let rc = unsafe libssh2_channel_request_pty_size_ex(channel, next.columns, next.rows, 0, 0)
                if rc == 0 { size = next }
                else if rc != LIBSSH2_ERROR_EAGAIN {
                    if unsafe libssh2_channel_eof(channel) != 0 { return }
                    throw ClientError.network
                }
            }
            if offset == pending.count {
                pending = state.withLock { state in
                    defer { state.input = Data() }
                    return state.input
                }
                offset = 0
            }
            var progressed = false
            if offset < pending.count {
                let sent = unsafe pending.withUnsafeBytes { ptr in
                    unsafe libssh2_channel_write_ex(channel, 0, ptr.bindMemory(to: CChar.self).baseAddress! + offset,
                                             ptr.count - offset)
                }
                if sent > 0 { offset += sent; progressed = true }
                else if sent < 0 && sent != LIBSSH2_ERROR_EAGAIN {
                    if unsafe libssh2_channel_eof(channel) != 0 { return }
                    throw ClientError.network
                }
            }
            // Pause the SSH reader before Ghostty drops detached output or
            // grows an unbounded queue. Closing the tab still stops this worker.
            if outputPaused() {
                if !progressed { Thread.sleep(forTimeInterval: 0.01) }
                continue
            }
            for stream: Int32 in [0, 1] {
                let received = unsafe libssh2_channel_read_ex(channel, stream, &buffer, buffer.count)
                if received > 0 {
                    output(unsafe Data(bytes: buffer, count: received))
                    progressed = true
                } else if received < 0 && received != LIBSSH2_ERROR_EAGAIN {
                    if unsafe libssh2_channel_eof(channel) != 0 { return }
                    throw ClientError.network
                }
            }
            if !progressed {
                if unsafe libssh2_channel_eof(channel) != 0 { return }
                let wantsWrite = offset < pending.count || next != size || probe
                let events = Int16(POLLIN) | (wantsWrite ? Int16(POLLOUT) : 0)
                var socket = pollfd(fd: fd, events: events, revents: 0)
                if unsafe poll(&socket, 1, 20) > 0 {
                    if socket.revents & Int16(POLLERR | POLLNVAL) != 0 {
                        if unsafe libssh2_channel_eof(channel) != 0 { return }
                        throw ClientError.network
                    }
                    if socket.revents & Int16(POLLIN) == 0 && socket.revents & Int16(POLLHUP) != 0 {
                        return
                    }
                }
            }
        }
    }
}
