#if !KCSSH_SYNC_CHECK_DEBUG
#error("SyncCheck is only available in the Debug configuration.")
#endif

import SwiftUI
import Foundation
import SecretKit
#if os(iOS)
import UIKit
#endif

private enum Command: String {
    case run = "--sync-run"
    case clean = "--sync-clean"
    case local = "--local-check"

    static var requested: (Command, UUID)? {
        let args = CommandLine.arguments
        guard args.count == 3, let action = Command(rawValue: args[1]),
              let id = UUID(uuidString: args[2]) else { return nil }
        return (action, id)
    }
}

private func describe(_ error: any Error) -> String {
    if let status = (error as? KeychainError)?.statusCode {
        return "\(error.localizedDescription) (OSStatus \(status))"
    }
    return error.localizedDescription
}

@main struct Launcher {
    @MainActor static func main() async {
        #if os(macOS)
        if let (command, id) = Command.requested {
            let round = SyncRound(id: id, timeout: command == .local ? .seconds(30) : .seconds(300)) {
                // stdout is block buffered when the device script pipes through tee.
                FileHandle.standardOutput.write(Data(($0 + "\n").utf8))
            }
            do {
                switch command {
                case .local:
                    try await round.localCheck()
                    print("PASS LOCAL ONLY · 单机自检通过，已清理两端测试数据")
                case .run:
                    try await round.startOnMac()
                    try round.clean(includeSynced: true)
                    print("PASS CROSS-DEVICE · 双向验证通过，已清理 Mac 测试数据")
                case .clean:
                    try round.clean(includeSynced: true)
                    print("PASS CLEAN · 已清理指定轮次")
                }
                exit(0)
            } catch {
                print("FAIL · " + describe(error))
                exit(1)
            }
        }
        #endif
        SyncCheckApp.main()
    }
}

private struct SyncCheckApp: App {
    var body: some Scene {
        WindowGroup {
            RoundView()
                #if os(macOS)
                .frame(minWidth: 420, idealWidth: 480, minHeight: 520, idealHeight: 620)
                #endif
        }
        #if os(macOS)
        .windowResizability(.contentSize)
        #endif
    }
}

private struct RoundView: View {
    @Environment(\.scenePhase) private var phase
    @State private var code = ""
    @State private var entries: [String] = []
    @State private var running = false
    @State private var result: Bool?
    @State private var started = false
    @State private var confirmCleanup = false
    @State private var task: Task<Void, Never>?
    #if os(iOS)
    @AppStorage("lastFinishedRound") private var lastFinishedRound = ""
    #endif

    private var id: UUID? {
        UUID(uuidString: code.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Label("KCSSH  ·  同步验证", systemImage: "icloud")
                    .font(.headline).foregroundStyle(.secondary)
                status
                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("测试轮次").font(.headline)
                        #if os(macOS)
                        Text(code.isEmpty ? "开始后生成编号" : code)
                            .font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        #else
                        TextField("粘贴 Mac 生成的编号", text: $code)
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                            .textFieldStyle(.roundedBorder).disabled(running)
                        #endif
                        HStack {
                            if running {
                                Button("停止验证", role: .destructive) { task?.cancel() }
                            } else {
                                #if os(macOS)
                                Button("新建并开始") { execute(.run, id: UUID()) }.buttonStyle(.borderedProminent)
                                #else
                                Button("加入验证") { if let id { execute(.run, id: id) } }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(id == nil || id?.uuidString == lastFinishedRound)
                                #endif
                                Button("清理本轮", role: .destructive) { confirmCleanup = true }.disabled(id == nil)
                            }
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(6)
                }
                if !entries.isEmpty {
                    Text("验证记录").font(.headline)
                    ForEach(entries.indices.reversed(), id: \.self) { index in
                        Text(entries[index]).font(.callout.monospacedDigit()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Divider()
                    }
                }
                Text("仅使用隔离的临时测试库。请让两端保持联网并在前台运行，使用同一 Apple 账户并开启 iCloud 钥匙串。")
                    .font(.footnote).foregroundStyle(.secondary)
            }.padding(22)
        }
        .confirmationDialog("清理当前轮次的验证数据？", isPresented: $confirmCleanup) {
            Button("清理本轮", role: .destructive) { if let id { execute(.clean, id: id) } }
        }
        .onAppear {
            guard !started else { return }
            started = true
            if let (command, id) = Command.requested { execute(command, id: id) }
        }
        #if os(iOS)
        .task(id: phase) {
            guard phase == .active else { return }
            // USB transports only the run ID. The vault and all replies must
            // arrive via the Keychain, even if CoreDevice cannot launch us.
            let request = URL.documentsDirectory.appending(path: "SyncCheck.request")
            while !Task.isCancelled {
                if !running, let bytes = try? Data(contentsOf: request), bytes.count < 100,
                   let line = String(data: bytes, encoding: .utf8) {
                    let parts = line.split(whereSeparator: \.isWhitespace)
                    if parts.count == 2, let action = Command(rawValue: String(parts[0])), action != .local,
                       let token = UUID(uuidString: String(parts[1])) {
                        do {
                            try FileManager.default.removeItem(at: request)
                            execute(action, id: token)
                        } catch { entries = [describe(error)] }
                    }
                }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
        #endif
        .onDisappear { task?.cancel() }
    }

    @ViewBuilder private var status: some View {
        if running {
            HStack {
                ProgressView().controlSize(.small)
                Text("验证中").font(.title.bold())
            }
        } else if let result {
            Label(result ? "本端已完成" : "验证未完成", systemImage: result ? "checkmark.circle.fill" : "exclamationmark.circle")
                .font(.title.bold()).foregroundStyle(result ? Color.green : .orange)
        } else {
            #if os(macOS)
            Text("从 Mac 发起验证").font(.title.bold())
            #else
            Text("在 iPhone 上确认同步").font(.title.bold())
            #endif
        }
    }

    #if os(iOS)
    private func postStatus(_ message: String, id: UUID) {
        let file = URL.documentsDirectory.appending(path: "SyncCheck.status")
        try? Data((id.uuidString + " " + message + "\n").utf8).write(to: file, options: .atomic)
    }
    #endif

    private func execute(_ command: Command, id: UUID) {
        guard !running else { return }
        #if os(iOS)
        // A duplicate request must not overwrite DONE and wait for a deleted vault.
        if command == .run && lastFinishedRound == id.uuidString { return }
        #endif
        running = true
        code = id.uuidString
        entries = []
        result = nil
        task = Task { @MainActor in
            #if os(iOS)
            let original = UIApplication.shared.isIdleTimerDisabled
            UIApplication.shared.isIdleTimerDisabled = true
            defer { UIApplication.shared.isIdleTimerDisabled = original }
            postStatus("START", id: id)
            #endif
            defer { running = false; task = nil }
            let round = SyncRound(id: id) { @MainActor message in
                #if os(iOS)
                postStatus("RUN " + message, id: id)
                #endif
                entries.append(Date.now.formatted(date: .omitted, time: .standard) + "  " + message)
            }
            do {
                #if os(macOS)
                if command == .run { try await round.startOnMac() }
                try round.clean(includeSynced: true)
                entries.append("本轮测试库已清理")
                #else
                guard command != .local else { throw SyncRound.Failure("单机自检仅在 Mac 运行") }
                if command == .run { try await round.joinOnPhone() }
                try round.clean(includeSynced: false)
                entries.append("本机测试记录已清理，请在 Mac 查看最终结果")
                lastFinishedRound = id.uuidString
                postStatus(command == .clean ? "CLEANED" : "DONE", id: id)
                #endif
                result = true
            } catch {
                #if os(iOS)
                postStatus((command == .clean ? "CLEAN_FAILED " : "FAIL ") + describe(error), id: id)
                #endif
                result = false
                entries.append(Task.isCancelled ? "已停止，请清理本轮数据" : describe(error))
            }
        }
    }
}
