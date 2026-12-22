import Foundation
import Observation

/// A device-local preference shared by the UI and background callers that format messages.
@Observable public final class AppLanguage: Sendable {
    public static let shared = AppLanguage(key: "KCSSH.interfaceLanguage")
    public static let supported = [
        "ca", "de", "el", "en", "es", "fi", "fr", "it", "ja", "ko",
        "pl", "pt-BR", "ru", "zh-Hans", "zh-Hant"
    ]

    private let key: String

    init(key: String) {
        self.key = key
    }

    public var identifier: String? {
        access(keyPath: \.identifier)
        guard let value = UserDefaults.standard.string(forKey: key),
              Self.supported.contains(value) else { return nil }
        return value
    }

    public var locale: Locale {
        identifier.map(Locale.init(identifier:)) ?? .autoupdatingCurrent
    }

    @MainActor public func select(_ value: String?) {
        guard value != identifier, value.map(Self.supported.contains) ?? true else { return }
        withMutation(keyPath: \.identifier) {
            UserDefaults.standard.set(value, forKey: key)
        }
    }

    func localized(_ resource: LocalizedStringResource) -> String {
        var resource = resource
        if let identifier { resource.locale = Locale(identifier: identifier) }
        return String(localized: resource)
    }
}

public extension String {
    /// SwiftUI's environment locale doesn't apply to strings resolved before rendering.
    init(appLocalized resource: LocalizedStringResource) {
        self = AppLanguage.shared.localized(resource)
    }
}
