import SwiftUI
import SecretKit

struct SecretListItemView: View {
    let store: AnySecretStoreModifiable
    let secret: AnySecret
    let navigation: WorkspaceNavigation
    @State private var deleting = false

    var body: some View {
        HStack {
            if secret.authenticationRequirement.required {
                Label(String(appLocalized: .keyAuthRequired), systemImage: "lock").foregroundStyle(.secondary)
            }
            Spacer()
            Button(.secretListEditButton) { navigation.editor = .hardware(.rename(store, secret)) }
            Button(.secretListDeleteButton, role: .destructive) { deleting = true }
        }
        .padding(.horizontal, 24)
        .showingDeleteConfirmation(isPresented: $deleting, secret, store) { _ in }
    }
}
