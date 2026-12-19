import SwiftUI

struct SetupView: View {

    @Environment(\.dismiss) private var dismiss
    @Environment(\.agentLaunchController) private var agentLaunchController
    @Binding var setupComplete: Bool

    @State var showingIntegrations = false
    @State var buttonWidth: CGFloat?

    @State var installed = false
    @AppStorage("explicitlyDisabled") private var explicitlyDisabled = false
    @State private var opening = false
    @State private var failure: String?
    @State var integrations = false

    var body: some View {
        VStack {
            VStack(alignment: .leading, spacing: 0) {
                StepView(
                    title: .setupAgentTitle,
                    description: .setupAgentDescription,
                    detail: .setupAgentActivityMonitorDescription,
                    systemImage: "lock.laptopcomputer",
                ) {
                    SetupButton(
                        .setupAgentInstallButton,
                        complete: installed,
                        width: buttonWidth
                    ) {
                        opening = true
                        Task {
                            defer { opening = false }
                            do {
                                try await agentLaunchController.install()
                                installed = agentLaunchController.running
                                explicitlyDisabled = false
                                failure = installed ? nil : "登录项尚未启动，请在系统设置中允许后台运行。"
                            } catch { failure = error.localizedDescription }
                        }
                    }.disabled(opening)
                }
                Divider()
                StepView(
                    title: "iCloud 钥匙串与本机授权",
                    description: "打开 Agent，先在「应用授权」中确认初始化，再新建或启用密钥。",
                    detail: "已有密钥库时请等待同步。默认使用 ECDSA-384，不会迁移旧密钥。",
                    systemImage: "lock.icloud"
                ) {
                    Button("打开密钥库") {
                        Task {
                            do { try await VaultLauncher.open(); failure = nil }
                            catch { failure = error.localizedDescription }
                        }
                    }
                }
                Divider()
                StepView(
                    title: .setupIntegrationsTitle,
                    description: .setupIntegrationsDescription,
                    systemImage: "firewall",
                ) {
                    SetupButton(
                        .setupIntegrationsButton,
                        complete: integrations,
                        width: buttonWidth
                    ) {
                        showingIntegrations = true
                    }
                }
            }
            .onPreferenceChange(SetupButton.WidthKey.self) { width in
                buttonWidth = width
            }
            .background(.white.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
            .frame(minWidth: 600, maxWidth: .infinity)
            if let failure { Text(failure).foregroundStyle(.red) }
            HStack {
                if !installed { Text("可稍后配置登录项。关闭此页不会自动安装。").foregroundStyle(.secondary) }
                Spacer()
                Button(.setupDoneButton) {
                    if !installed && !setupComplete { explicitlyDisabled = true }
                    setupComplete = true
                    dismiss()
                }
                .disabled(opening)
                .primaryButton()
            }
        }
        .interactiveDismissDisabled()
        .padding()
        .sheet(isPresented: $showingIntegrations, onDismiss: {
            integrations = true
        }, content: {
            IntegrationsView()
                .frame(minWidth: 500, minHeight: 400)
        })
        .frame(idealWidth: 600)
        .fixedSize(horizontal: false, vertical: true)
    }
}

struct SetupButton: View {

    struct WidthKey: @MainActor PreferenceKey {
        @MainActor static var defaultValue: CGFloat? = nil
        static func reduce(value: inout CGFloat?, nextValue: () -> CGFloat?) {
            if let next = nextValue(), next > (value ?? -1) {
                value = next
            }
        }

    }

    let label: LocalizedStringResource
    let complete: Bool
    let action: () -> Void
    let width: CGFloat?
    @State var currentWidth: CGFloat?

    init(_ label: LocalizedStringResource, complete: Bool, width: CGFloat? = nil, action: @escaping () -> Void) {
        self.label = label
        self.complete = complete
        self.action = action
        self.width = width
    }
    
    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if complete {
                    Text(.setupStepCompleteButton)
                    Image(systemName: "checkmark.circle.fill")
                } else {
                    Text(label)
                }
            }
            .frame(width: width)
            .padding(.vertical, 2)
            .onGeometryChange(for: CGFloat.self) { proxy in
                proxy.size.width
            } action: { newValue in
                currentWidth = newValue
            }
        }
        .preference(key: WidthKey.self, value: currentWidth)
        .primaryButton()
        .disabled(complete)
        .tint(complete ? .green : nil)
    }
        
}

struct StepView<Content: View>: View {
    
    let title: LocalizedStringResource
    let icon: Image
    let description: LocalizedStringResource
    let detail: LocalizedStringResource?
    let actions: Content
    
    init(
        title: LocalizedStringResource,
        description: LocalizedStringResource,
        detail: LocalizedStringResource? = nil,
        systemImage: String,
        actions: () -> Content
    ) {
        self.title = title
        self.icon = Image(systemName: systemImage)
        self.description = description
        self.detail = detail
        self.actions = actions()
    }
    
    var body: some View {
        HStack(spacing: 0) {
            icon
                .resizable()
                .aspectRatio(contentMode: .fit)
                .frame(width: 24)
            Spacer()
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .fixedSize(horizontal: false, vertical: true)
                    .bold()
                Text(description)
                    .fixedSize(horizontal: false, vertical: true)
                if let detail {
                    Text(detail)
                        .fixedSize(horizontal: false, vertical: true)
                        .font(.callout)
                        .italic()
                }
            }
            Spacer(minLength: 20)
            actions
        }
        .padding(20)
    }
    
}

#Preview {
    SetupView(setupComplete: .constant(false))
}
