import SwiftUI

struct AboutView: View {
    var body: some View {
        AboutViewContent()
            .containerBackground(
                .thinMaterial, for: .window
            )
    }
}

struct AboutViewContent: View {

    @Environment(\.openURL) var openURL
    var body: some View {
        VStack(spacing: 10) {
            HStack {
                Image(nsImage: NSApplication.shared.applicationIconImage).resizable().frame(width: 110, height: 110)
                VStack(alignment: .leading) {
                    Text(verbatim: "KCSSH")
                        .font(.system(.largeTitle, weight: .bold))
                    Text("**\(Bundle.hostApp.versionNumber)** (\(Bundle.hostApp.buildNumber))")
                        .fixedSize(horizontal: true, vertical: false)
                    HStack {
                        Button(.aboutViewOnGithubButton) {
                            openURL(URL(string: "https://github.com/enefry/KCSSHAgent")!)
                        }
                            .normalButton()
                        if let log = Bundle.hostApp.buildLog {
                            Button(.aboutBuildLogButton) { openURL(log) }.normalButton()
                        }
                    }
                }
            }
            Text(.aboutThanks(contributorsLink: "https://github.com/maxgoedjen/secretive/graphs/contributors", sponsorsLink: "https://github.com/sponsors/maxgoedjen"))
                .font(.headline)
            Text(.aboutOpenSourceNotice)
                .font(.subheadline)
        }
        .padding(EdgeInsets(top: 10, leading: 30, bottom: 30, trailing: 30))
    }

}

extension Bundle {

    static var kcHostURL: URL? {
        let bundle = Bundle.main.bundleURL.standardizedFileURL
        let parent = bundle.deletingLastPathComponent()
        guard parent.pathComponents.suffix(3) == ["Contents", "Library", "LoginItems"] else { return nil }
        let host = parent.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        guard host.pathExtension == "app" else { return nil }
        return host
    }

    static var hostApp: Bundle { kcHostURL.flatMap(Bundle.init(url:)) ?? .main }

    var buildLog: URL? {
        guard let raw = infoDictionary?["GitHubBuildLog"] as? String,
              let url = URL(string: raw), url.scheme == "https", url.host == "github.com" else { return nil }
        return url
    }

    var versionNumber: String {
        infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0"
    }

    var buildNumber: String {
        infoDictionary?["CFBundleVersion"] as? String ?? "0.0"
    }

}

#Preview {
    AboutView()
        .frame(width: 500, height: 250)
}
