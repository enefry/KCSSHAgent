import SecretKit
import SwiftUI

public struct LanguagePicker: View {
    public init() {}

    public var body: some View {
        let language = AppLanguage.shared
        Picker(selection: Binding(get: { language.identifier }, set: { language.select($0) })) {
            Text(tr("Follow System")).tag(nil as String?)
            ForEach(AppLanguage.supported, id: \.self) { code in
                // Keep each language recognizable even after selecting an unfamiliar one.
                Text(verbatim: Locale(identifier: code).localizedString(forIdentifier: code) ?? code)
                    .tag(Optional(code))
            }
        } label: {
            Label(tr("Language"), systemImage: "globe")
        }
        #if os(iOS)
        .pickerStyle(.inline)
        #else
        .pickerStyle(.menu)
        #endif
    }
}
