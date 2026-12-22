import SwiftUI
import VaultKit

public struct PasswordInputCheck: View {
    @Binding private var value: String
    @State private var showDetails = false

    public init(value: Binding<String>) { _value = value }

    enum Finding: String {
        case whitespace = "Contains whitespace or invisible characters."
        case unicode = "Contains non-ASCII characters, such as full-width symbols."
        case punctuation = "Contains ASCII punctuation."
        case alphanumeric = "Only English letters and digits."
    }

    nonisolated static func findings(_ value: String) -> [Finding] {
        let scalars = value.unicodeScalars
        var result: [Finding] = []
        if scalars.contains(where: { $0.properties.isWhitespace || $0.properties.isDefaultIgnorableCodePoint ||
                                      $0.properties.generalCategory == .control }) {
            result.append(.whitespace)
        }
        if scalars.contains(where: { !$0.isASCII }) { result.append(.unicode) }
        if scalars.contains(where: { (33...126).contains($0.value) && !CharacterSet.alphanumerics.contains($0) }) {
            result.append(.punctuation)
        }
        return result.isEmpty && !value.isEmpty ? [.alphanumeric] : result
    }

    public var body: some View {
        DisclosureGroup(tr("Check input characters"), isExpanded: $showDetails) {
            if showDetails {
                ForEach(Self.findings(value), id: \.self) { finding in
                    Text(tr(finding.rawValue)).font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        .disabled(value.isEmpty)
        .onChange(of: value.isEmpty) { _, empty in if empty { showDetails = false } }
        .privacySensitive()
    }
}

public struct MasterPasswordField: View {
    @Environment(\.scenePhase) private var phase
    @Environment(\.isEnabled) private var enabled
    @Binding private var value: String
    @State private var visible = false
    @FocusState private var focused: Bool
    private let title: String
    private let autofocus: Bool

    public init(_ title: String, text: Binding<String>, autofocus: Bool = false) {
        self.title = title
        self._value = text
        self.autofocus = autofocus
    }

    public var body: some View {
        HStack {
            Group {
                if visible && phase == .active && enabled {
                    TextField(title, text: $value)
                        .writingToolsBehavior(.disabled)
                } else {
                    SecureField(title, text: $value)
                }
            }
            .focused($focused)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            Button {
                visible.toggle()
                focused = true
            } label: {
                Image(systemName: visible ? "eye.slash" : "eye")
                    .frame(minWidth: 28, minHeight: 28).contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(tr(visible ? "Hide password" : "Show password"))
        }
        .privacySensitive()
        .onAppear { if autofocus { focused = true } }
        .onChange(of: phase) { _, next in if next != .active { visible = false } }
        .onChange(of: enabled) { _, active in if !active { visible = false } }
        .onChange(of: value.isEmpty) { _, empty in if empty { visible = false } }
        .onDisappear { visible = false }
    }
}

public struct VaultPasswordCheck: View {
    public static var title: String { tr("Verify master password") }
    private let vault: VaultStore
    private let close: () -> Void
    @State private var digest: Data?
    @State private var password = ""
    @State private var failure: String?
    @State private var verified = false
    @State private var task: Task<Void, Never>?

    public init(vault: VaultStore, close: @escaping () -> Void) {
        self.vault = vault
        self.close = close
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(Self.title, systemImage: "lock.shield").font(.headline)
            if let digest {
                Text(Self.versionLabel(digest)).font(.callout.monospacedDigit())
                if verified {
                    Label(tr("Master password verified."), systemImage: "checkmark.circle")
                        .foregroundStyle(.green)
                } else {
                    MasterPasswordField(tr("Vault password"), text: $password, autofocus: true)
                        .textFieldStyle(.roundedBorder)
                        .disabled(task != nil)
                    PasswordInputCheck(value: $password)
                }
            }
            if let failure { Text(failure).foregroundStyle(.red) }
            HStack {
                if task != nil { ProgressView().controlSize(.small) }
                Spacer()
                Button(tr("Close"), action: close).keyboardShortcut(.cancelAction)
                if let digest, !verified {
                    Button(Self.title) { verify(digest) }
                        .keyboardShortcut(.defaultAction)
                        .buttonStyle(.borderedProminent)
                        .disabled(password.isEmpty || task != nil)
                }
            }
        }
        .padding(24)
        .frame(maxWidth: 480)
        .privacySensitive()
        .task {
            do { digest = try await vault.passwordCheckDigest() }
            catch { failure = error.localizedDescription }
        }
        .onDisappear {
            task?.cancel()
            password = ""
        }
        #if os(iOS)
        .presentationDetents([.medium, .large])
        #endif
    }

    static func versionLabel(_ digest: Data) -> String {
        let code = digest.prefix(6).map { ($0 < 16 ? "0" : "") + String($0, radix: 16, uppercase: true) }.joined()
        return tr("Vault header version") + " · " + code
    }

    private func verify(_ digest: Data) {
        guard task == nil, !password.isEmpty else { return }
        failure = nil
        task = Task { [submitted = password] in
            defer { task = nil }
            do {
                try await vault.verifyPassword(submitted, expected: digest)
                verified = true
            } catch {
                if !Task.isCancelled { failure = error.localizedDescription }
            }
        }
        password = ""
    }
}
