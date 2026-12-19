import Foundation

struct ApplicationDirectoryController {
    var isInApplicationsDirectory: Bool {
        let bundlePath = Bundle.main.bundleURL.standardizedFileURL.pathComponents
        return FileManager.default.urls(for: .allApplicationsDirectory, in: .allDomainsMask).contains {
            bundlePath.starts(with: $0.standardizedFileURL.pathComponents)
        }
    }
}
