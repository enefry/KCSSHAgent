import SwiftUI
import SSHClient

@main
struct KCSSHiOSApp: App {
    var body: some Scene {
        WindowGroup { SSHWorkspace() }
    }
}
