import AppKit
import Security
import SecretKit

struct SigningRequestTracer {
    typealias Process = SigningRequestProvenance.Process

    // V1 sessions must continue to reproduce their original chain for socket
    // revalidation. The application policy can request the full host ancestry.
    func provenance(from handle: FileHandle, includeHost: Bool = false) -> SigningRequestProvenance {
        let token = handle.peerToken
        let first = process(handle.pidOfConnectedProcess, token: token, peer: true)
        var result = SigningRequestProvenance(root: first)
        while result.origin.appName == nil || (includeHost && result.origin.isNestedApplication),
              let parent = result.origin.parentPID, parent > 1,
              result.chain.count < 24, !result.chain.contains(where: { $0.pid == parent }) {
            let next = process(parent, token: nil, peer: false)
            guard let start = next.startTime, let child = result.origin.startTime, start <= child else { break }
            result.chain.append(next)
        }
        return result
    }

    private func process(_ pid: pid_t, token: Data?, peer: Bool) -> Process {
        let unknown = Process(pid: pid, processName: String(appLocalized: .processUnknown), appName: nil, iconURL: nil,
                              path: "", validSignature: false, parentPID: nil)
        guard pid > 1, let before = info(pid) else { return unknown }
        let app = NSRunningApplication(processIdentifier: pid)
        // A menu-bar app (or a signed test launched directly) may not yet be
        // registered with Launch Services. Keep our own socket's chain stable.
        let display: String?
        if peer, pid == getpid(), token != nil, Bundle.main.bundleURL.pathExtension == "app" {
            display = Bundle.main.bundleURL.deletingPathExtension().lastPathComponent
        } else {
            display = app?.bundleURL?.pathExtension == "app" ? app?.localizedName : nil
        }
        var bytes = [UInt8](repeating: 0, count: Int(MAXPATHLEN))
        let length = unsafe proc_pidpath(pid, &bytes, UInt32(MAXPATHLEN))
        guard length > 0 else { return unknown }
        let path = String(decoding: bytes.prefix(Int(length)).prefix(while: { $0 != 0 }), as: UTF8.self)
        let identity = peer && token == nil ? nil : signingIdentity(pid: pid, token: token)
        guard let after = info(pid), before.start == after.start, before.parent == after.parent else { return unknown }
        return Process(pid: pid, processName: URL(filePath: path).lastPathComponent,
                       appName: display, iconURL: nil, path: path, validSignature: identity != nil,
                       parentPID: after.parent, signingIdentity: identity, startTime: after.start)
    }

    private func info(_ pid: pid_t) -> (parent: Int32, start: UInt64)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard unsafe proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
              info.pbi_uid == getuid(), info.pbi_pid == UInt32(pid), info.pbi_ppid <= Int32.max else { return nil }
        return (Int32(info.pbi_ppid), info.pbi_start_tvsec &* 1_000_000 &+ info.pbi_start_tvusec)
    }

    private func signingIdentity(pid: pid_t, token: Data?) -> String? {
        var code: SecCode?
        var attrs = [CFString: Any]()
        if let token { attrs[kSecGuestAttributeAudit] = token } else { attrs[kSecGuestAttributePid] = pid }
        guard unsafe SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess,
              let code else { return nil }
        var staticCode: SecStaticCode?
        var details: CFDictionary?
        var requirement: SecRequirement?
        guard unsafe SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
              SecCodeCheckValidity(code, [.considerExpiration, .enforceRevocationChecks], requirement) == errSecSuccess,
              unsafe SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              unsafe SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &details) == errSecSuccess,
              let values = details as? [String: Any],
              let id = values[kSecCodeInfoIdentifier as String] as? String else { return nil }
        var apple: SecRequirement?
        if unsafe SecRequirementCreateWithString("anchor apple" as CFString, [], &apple) == errSecSuccess,
           SecCodeCheckValidity(code, [], apple) == errSecSuccess {
            return "apple:" + id
        }
        guard let team = values[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty else { return nil }
        return team + ":" + id
    }
}
