import SwiftUI
import SecretKit
import SecretAgentKit
import Common
import CertificateKit

enum HardwareSelection: Hashable {
    case secret(UUID, AnyHashable), certificate(String)
}

enum HardwareEditor {
    case create(AnySecretStoreModifiable)
    case rename(AnySecretStoreModifiable, AnySecret)
    case certificate(Certificate)
}

struct HardwareEditorView: View {
    let editor: HardwareEditor
    let runtime: Runtime

    var body: some View {
        let navigation = runtime.navigation
        let ticket = navigation.editID
        let finish = { if navigation.editID == ticket { navigation.editor = nil } }
        VStack(alignment: .leading) {
            switch editor {
            case .create(let store):
                Text(.hardwareNew).font(.title2.bold()).padding(.horizontal, 24)
                CreateSecretView(store: store) { created in
                    if let created, navigation.editID == ticket {
                        navigation.hardwareSelection = .secret(store.id, created.id)
                    }
                    finish()
                }
            case .rename(let store, let secret):
                EditSecretView(store: store, secret: secret, dismiss: finish)
            case .certificate(let certificate):
                EditCertificateView(store: runtime.certificates, certificate: certificate, dismiss: finish)
            }
        }
    }
}

struct StoreListView: View {
    let runtime: Runtime
    private var navigation: WorkspaceNavigation { runtime.navigation }
    private var stores: [AnySecretStore] { runtime.hardwareStores }
    private var items: [HardwareSelection] {
        stores.flatMap { store in store.secrets.map { .secret(store.id, $0.id) } } +
            runtime.certificates.certificates.map { .certificate($0.id) }
    }

    var body: some View {
        @Bindable var navigation = navigation
        VStack(spacing: 0) {
            WorkspaceHeading(icon: "cpu", title: String(appLocalized: .workspaceHardware),
                             subtitle: String(appLocalized: .hardwareHelp))
                .padding(24)
            if items.isEmpty {
                ContentUnavailableView(String(appLocalized: .hardwareEmpty), systemImage: "cpu",
                    description: Text(.hardwareEmptyHelp))
                    .frame(maxHeight: .infinity)
            } else {
                Picker(.hardwarePicker, selection: $navigation.hardwareSelection) {
                    ForEach(stores) { store in
                        ForEach(store.secrets) { secret in
                            Text(store.name + " · " + secret.name)
                                .tag(Optional(HardwareSelection.secret(store.id, secret.id)))
                        }
                    }
                    ForEach(runtime.certificates.certificates) { certificate in
                        Text(.hardwareCertificate(name: certificate.name)).tag(Optional(HardwareSelection.certificate(certificate.id)))
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 12)
                detail.id(navigation.hardwareSelection)
            }
        }
        .onChange(of: items, initial: true) { _, values in
            guard let current = navigation.hardwareSelection, values.contains(current) else {
                navigation.hardwareSelection = values.first
                return
            }
        }
    }

    @ViewBuilder private var detail: some View {
        switch navigation.hardwareSelection {
        case .secret(let storeID, let secretID):
            if let store = stores.first(where: { $0.id == storeID }),
               let secret = store.secrets.first(where: { $0.id == secretID }) {
                if let editable = store as? AnySecretStoreModifiable {
                    SecretListItemView(store: editable, secret: secret, navigation: navigation)
                }
                if let reference = PolicyKey(secret: secret) {
                    HStack {
                        HardwareRequirementLabel(secret: secret)
                        Spacer()
                        Button(.manageDetail) { navigation.showAuthorizations(reference) }
                    }.padding(.horizontal, 24)
                }
                SecretDetailView(secret: secret, certificates: runtime.certificates.certificates(for: secret)) {
                    navigation.hardwareSelection = .certificate($0.id)
                }
            }
        case .certificate(let id):
            if let cert = runtime.certificates.certificates.first(where: { $0.id == id }) {
                CertificateListItemView(store: runtime.certificates, certificate: cert, navigation: navigation)
                CertificateDetailView(certificate: cert)
            }
        case nil: EmptyView()
        }
    }
}
