import SwiftUI
import CertificateKit

struct CertificateListItemView: View {
    let store: CertificateStore
    let certificate: Certificate
    let navigation: WorkspaceNavigation
    @State private var deleting = false

    var body: some View {
        HStack {
            Spacer()
            Button(.secretListEditButton) { navigation.editor = .hardware(.certificate(certificate)) }
            Button(.secretListDeleteButton, role: .destructive) { deleting = true }
        }
        .padding(.horizontal, 24)
        .showingDeleteConfirmation(isPresented: $deleting, certificate, store) { _ in }
    }
}
