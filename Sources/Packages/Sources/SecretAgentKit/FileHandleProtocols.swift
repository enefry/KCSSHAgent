import Foundation

extension FileHandle {
    var peerToken: Data? {
        var token = audit_token_t()
        var count = socklen_t(MemoryLayout<audit_token_t>.size)
        guard unsafe getsockopt(fileDescriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &count) == 0,
              count == MemoryLayout<audit_token_t>.size else { return nil }
        return withUnsafeBytes(of: token) { unsafe Data($0) }
    }

    public var pidOfConnectedProcess: Int32 {
        var pid: pid_t = -1
        var count = socklen_t(MemoryLayout<pid_t>.size)
        guard unsafe getsockopt(fileDescriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &count) == 0,
              count == MemoryLayout<pid_t>.size else { return -1 }
        return pid
    }
}
