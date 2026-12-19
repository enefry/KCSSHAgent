import Foundation
import OSLog
import XPCWrappers
import Brief

final class SecretiveUpdater: NSObject, XPCProtocol {

    // The fork has no release feed. Never suggest an upstream binary as an update.
    func process(_: Data) async throws -> [Release] { [] }
}
