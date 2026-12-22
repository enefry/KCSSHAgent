#if os(macOS)
import Common
import SwiftUI

/// Raw OpenSSH text stays local. Proxy directives also govern the built-in terminal.
struct OpenSSHOptions: Codable, Equatable, Sendable {
    var alias = ""
    var proxyCommand = ""
    var proxyJump = ""
    var connectTimeout = ""
    var serverAliveInterval = ""
    var serverAliveCountMax = ""

    func encoded() throws -> Data? {
        self == OpenSSHOptions() ? nil : try JSONEncoder().encode(self)
    }

    static func token(_ value: String, allowing punctuation: String) -> Bool {
        !value.isEmpty && !value.hasPrefix("-") && value.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) ||
                punctuation.utf8.contains($0)
        }
    }

    static func validPort(_ value: String) -> Bool {
        value.utf8.allSatisfy { (48...57).contains($0) } && (UInt16(value) ?? 0) > 0
    }

    static func validJump(_ jump: Substring) -> Bool {
        let parts = jump.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count <= 2, let address = parts.last else { return false }
        if parts.count == 2, !token(String(parts[0]), allowing: "-._+") { return false }
        if address.first == "[", let end = address.firstIndex(of: "]") {
            let host = address[..<end].dropFirst()
            let suffix = address[end...].dropFirst()
            return host.contains(":") && OpenSSHConfiguration.validHost(String(host)) &&
                (suffix.isEmpty || (suffix.first == ":" && validPort(String(suffix.dropFirst()))))
        }
        let pair = address.split(separator: ":", omittingEmptySubsequences: false)
        return pair.count <= 2 && OpenSSHConfiguration.validHost(String(pair[0])) && (pair.count == 1 || validPort(String(pair[1])))
    }

    private var numericOptions: [(String, String)] {
        [("ConnectTimeout", connectTimeout), ("ServerAliveInterval", serverAliveInterval),
         ("ServerAliveCountMax", serverAliveCountMax)]
    }

    var invalidField: String? {
        if !alias.isEmpty && !OpenSSHConfiguration.validHost(alias) { return "Host" }
        if !proxyCommand.isEmpty && !proxyJump.isEmpty { return "ProxyCommand / ProxyJump" }
        if !proxyCommand.isEmpty {
            let forbidden = CharacterSet.controlCharacters.union(.newlines)
            if proxyCommand.rangeOfCharacter(from: forbidden) != nil ||
                proxyCommand.trimmingCharacters(in: .whitespaces).isEmpty { return "ProxyCommand" }
        }
        if !proxyJump.isEmpty, !proxyJump.split(separator: ",", omittingEmptySubsequences: false)
            .allSatisfy(Self.validJump) { return "ProxyJump" }
        for (name, value) in numericOptions where !value.isEmpty {
            if !value.utf8.allSatisfy({ (48...57).contains($0) }) || Int32(value) == nil { return name }
        }
        return nil
    }

    func configuration(for server: Server, localKey: String?, identities: [Identity],
                       socket: String, directory: URL) throws -> String {
        _ = try server.checked()
        guard invalidField == nil, OpenSSHConfiguration.validHost(server.host),
              Self.token(server.user, allowing: "-._+@") else { throw ClientError.invalid }
        var lines = ["Host \(alias.isEmpty ? server.host : alias)", "    HostName \(server.host)",
                     "    User \(server.user)", "    Port \(server.port)"]
        let options = [("ProxyCommand", proxyCommand), ("ProxyJump", proxyJump)] + numericOptions
        for (name, value) in options where !value.isEmpty {
            lines.append("    \(name) \(value)")
        }
        switch server.authentication {
        case .key:
            guard let id = server.chosenKey(local: localKey),
                  let identity = identities.first(where: { $0.id == id }),
                  let config = OpenSSHConfiguration(socket: socket, publicKey: URL.publicKeyPath(
                    forOpenSSHBlob: identity.blob, in: directory)) else { throw ClientError.unavailable }
            lines.append(config.sshIdentity)
        case .password:
            lines.append("    PubkeyAuthentication no")
        }
        return lines.joined(separator: "\n")
    }
}

struct OpenSSHEditor: View {
    @Environment(\.dismiss) private var dismiss
    let server: Server
    let keys: KeyProvider
    let store: ClientStore
    let servers: [Server]
    let saved: () -> Void
    @State private var jumpID: UUID?
    @State private var options = OpenSSHOptions()
    @State private var identities = [Identity]()
    @State private var localKey: String?
    @State private var loaded = false
    @State private var missingLocalProxy = false
    @State private var message: String?
    @State private var copied: String?

    private var incomplete: Bool { missingLocalProxy && jumpID == nil && !options.hasProxy }

    private var effective: OpenSSHOptions {
        var result = options
        if jumpID != nil {
            result.proxyCommand = ""
            result.proxyJump = ""
        }
        return result
    }

    private var preview: String? {
        guard loaded, !incomplete else { return nil }
        var export = effective
        if let jumpID {
            guard let jump = servers.first(where: { $0.id == jumpID }),
                  let route = try? store.route(to: jump),
                  !route.jumps.contains(where: { $0.id == server.id }) else { return nil }
            export.proxyJump = (route.jumps + [jump]).map(\.address).joined(separator: ",")
        }
        return try? export.configuration(for: server, localKey: localKey, identities: identities,
                                          socket: URL.socketPath, directory: .publicKeyDirectory)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent(server.title, value: server.address)
                    Text(tr("Proxy settings apply to the terminal. Other options are for ~/.ssh/config only."))
                        .foregroundStyle(.secondary).font(.callout)
                }
                Section {
                    field("Host", $options.alias, server.host)
                    JumpPicker(target: server.id, servers: servers, jumpID: $jumpID, custom: options.hasProxy || incomplete)
                    if jumpID == nil {
                        field("ProxyCommand", $options.proxyCommand, "ssh -W %h:%p jump")
                        field("ProxyJump", $options.proxyJump, "alice@jump.example.com:22")
                        if options.hasProxy, (try? options.jumpSpecs()) == nil {
                            Text(ClientError.proxyUnsupported.localizedDescription).foregroundStyle(.orange)
                        }
                    }
                    DisclosureGroup(tr("Timeout and keepalives")) {
                        field("ConnectTimeout", $options.connectTimeout, "10")
                        field("ServerAliveInterval", $options.serverAliveInterval, "60")
                        field("ServerAliveCountMax", $options.serverAliveCountMax, "3")
                    }
                }.disabled(!loaded)
                Section {
                    if incomplete {
                        Text(ClientError.proxyUnavailable.localizedDescription).foregroundStyle(.red)
                    } else if let field = effective.invalidField {
                        Text(field == "ProxyCommand / ProxyJump" ? tr("Use either ProxyCommand or ProxyJump.") :
                            tr("Invalid value for %@.").replacingOccurrences(of: "%@", with: field)).foregroundStyle(.orange)
                    } else if let preview {
                        Text(verbatim: preview).font(.callout.monospaced()).textSelection(.enabled)
                        Button(copied == preview ? tr("Copied") : tr("Copy configuration")) {
                            do {
                                try store.requireCurrent(server)
                                guard try store.local(server) == localKey else { throw ClientError.conflict }
                                NSPasteboard.general.clearContents()
                                if NSPasteboard.general.setString(preview, forType: .string) { copied = preview }
                            } catch { message = error.localizedDescription }
                        }
                    } else if loaded && message == nil {
                        Text(server.authentication == .key && !identities.contains(where: {
                            $0.id == server.chosenKey(local: localKey)
                        }) ? ClientError.unavailable.localizedDescription : ClientError.invalid.localizedDescription)
                            .foregroundStyle(.orange)
                    }
                    if let message { Text(message).foregroundStyle(.red) }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(tr("OpenSSH configuration"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(tr("Cancel")) { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(tr("Save")) {
                        do {
                            try store.saveOpenSSHOptions(effective, for: server, jumpID: jumpID)
                            saved()
                            dismiss()
                        } catch { message = error.localizedDescription }
                    }.disabled(!loaded || incomplete || effective.invalidField != nil)
                }
            }
            .task {
                do {
                    jumpID = server.jumpID
                    options = try store.openSSHOptions(for: server)
                    missingLocalProxy = server.localProxyDigest != nil && !options.hasProxy
                    localKey = try store.local(server)
                    loaded = true
                    if server.authentication == .key { identities = try await keys.list() }
                } catch { message = error.localizedDescription }
            }
        }
        .frame(width: 620, height: 610)
    }

    private func field(_ title: String, _ value: Binding<String>, _ example: String) -> some View {
        TextField(title, text: value, prompt: Text(verbatim: example))
            .autocorrectionDisabled()
            .writingToolsBehavior(.disabled)
            .textFieldStyle(.roundedBorder)
    }
}
#endif
