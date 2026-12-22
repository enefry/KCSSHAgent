import Foundation
import Observation
import Testing
@testable import SecretKit

@MainActor
struct AppLanguageTests {
    @Test func switchingUpdatesResolvedStringsAndPersistsUntilReset() {
        let key = "test.language.\(UUID())"
        defer { UserDefaults.standard.removeObject(forKey: key) }
        let language = AppLanguage(key: key)
        let title = LocalizedStringResource.workspaceSettings
        #expect(language.identifier == nil)
        #expect(language.localized(title) == String(localized: title))

        language.select("zh-Hans")
        #expect(language.localized(title) == "本机设置")
        #expect(language.localized(.keychainStatus(code: -42)).contains("-42"))
        #expect(AppLanguage(key: key).identifier == "zh-Hans")

        language.select("ja")
        #expect(language.localized(title) == "ローカル設定")
        language.select("unsupported")
        #expect(language.identifier == "ja")

        language.select(nil)
        #expect(UserDefaults.standard.object(forKey: key) == nil)
        #expect(language.localized(title) == String(localized: title))
    }

    @Test func invalidStoredValueFollowsSystemAndChangesAreObservable() async {
        let key = "test.language.\(UUID())"
        defer { UserDefaults.standard.removeObject(forKey: key) }
        UserDefaults.standard.set("obsolete", forKey: key)
        let language = AppLanguage(key: key)
        #expect(language.identifier == nil)
        await confirmation { changed in
            withObservationTracking {
                _ = language.localized(.workspaceSettings)
            } onChange: {
                changed()
            }
            language.select("fr")
        }
        #expect(language.locale.identifier == "fr")
    }
}
