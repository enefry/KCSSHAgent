import SwiftUI
import SecretAgentKit

struct ClientInstructions: View {
    let configuration: ClientConfiguration
    @State private var host = ""
    @State private var copied: String?

    var body: some View {
        Section("连接与签名") {
            DisclosureGroup("SSH 登录") {
                TextField("主机名或已有别名", text: $host, prompt: Text("server.example.com"))
                    .textFieldStyle(.roundedBorder)
                Text("将配置放入 ~/.ssh/config 对应主机段，置于通用规则之前。")
                    .font(.callout).foregroundStyle(.secondary)
                if let snippet = configuration.ssh(host: host) {
                    command(snippet, title: "复制 SSH 配置")
                } else if !host.isEmpty {
                    Text("请输入单个主机名、IP 地址或别名，不要包含通配符或用户名。").foregroundStyle(.orange)
                }
            }
            DisclosureGroup("Git 提交签名") {
                Text("先在当前终端设置 Agent。再进入目标仓库，执行本地配置命令。")
                    .font(.callout).foregroundStyle(.secondary)
                command(configuration.agentEnvironment, title: "复制终端环境变量")
                command(configuration.git, title: "复制仓库配置")
            }
        }
    }

    private func command(_ value: String, title: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(value).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            Button(copied == value ? "已复制" : title) {
                NSPasteboard.general.clearContents()
                if NSPasteboard.general.setString(value, forType: .string) { copied = value }
            }
        }
    }
}
