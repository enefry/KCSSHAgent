import Foundation
import Synchronization
import Testing
@testable import SSHClient

final class TestRecords: ClientRecords {
    typealias Snapshot = [ClientItem: [String: Data]]
    struct State: Sendable {
        var rows = Snapshot()
        var failure: Int?
        var writes = 0
        var passwordReads = 0
    }
    let state = Mutex(State())
    var snapshot: Snapshot { state.withLock { $0.rows.filter { !$0.value.isEmpty } } }

    func read(_ item: ClientItem, _ id: String) -> Data? {
        state.withLock {
            if item == .password { $0.passwordReads += 1 }
            return $0.rows[item]?[id]
        }
    }

    func put(_ item: ClientItem, _ id: String, _ data: Data?) throws {
        try state.withLock {
            $0.writes += 1
            if $0.failure == $0.writes { throw ClientError.storage }
            if item == .password, data != nil, $0.rows[item]?[id] != nil { throw ClientError.conflict }
            $0.rows[item, default: [:]][id] = data
        }
    }

    func serverIDs() -> [String] { Array(snapshot[.server, default: [:]].keys) }
    func hasPassword(_ server: Server) -> Bool { snapshot[.password]?[server.passwordID] != nil }

    // Deliver one iCloud namespace at a time, including deletions.
    func receive(_ item: ClientItem, from peer: TestRecords) {
        guard item.sync else { return }
        let rows = peer.snapshot[item]
        state.withLock { $0.rows[item] = rows }
    }
}

struct StoreTests {
    enum Operation: CaseIterable { case create, rename, move, forget, delete }

    @Test(arguments: Operation.allCases)
    func failedWritePreservesPreviousState(operation: Operation) throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        let original = Server(host: "one.invalid", user: "user", authentication: .password)
        if operation != .create {
            try store.save(original, original: nil, localKey: "local", password: "old", forget: false)
        }
        let baseline = records.snapshot
        func apply() throws {
            if operation == .delete { return try store.delete(original) }
            var server = original
            server.name = "Updated"
            if operation == .move { server.host = "two.invalid" }
            try store.save(server, original: operation == .create ? nil : original, localKey: "other",
                           password: operation == .forget ? nil : "new", forget: operation == .forget)
        }
        for step in 1...10 {
            records.state.withLock { $0.writes = 0; $0.failure = step }
            do {
                try apply()
                #expect(records.state.withLock { $0.passwordReads } == 0)
                #expect(records.snapshot[.password, default: [:]].count == (operation == .forget || operation == .delete ? 0 : 1))
                if operation == .delete {
                    #expect(records.snapshot.isEmpty)
                } else {
                    let current = try #require(store.servers().first)
                    #expect(current.name == "Updated")
                    #expect(try store.local(current) == "other")
                    #expect(records.snapshot[.overrideKey]?.count == 1)
                    if operation != .forget {
                        #expect(records.snapshot[.password]?[current.passwordID] == Data("new".utf8))
                    }
                }
                return
            } catch ClientError.storage {
                try #require(records.snapshot == baseline, "Partial change after failure at write \(step)")
            }
        }
        Issue.record("Could not retry after a failed write")
    }
}

extension StoreTests {
    @Test func passwordChangeInvalidatesStaleEditor() throws {
        let macRecords = TestRecords(), phoneRecords = TestRecords()
        let mac = ClientStore(records: macRecords), phone = ClientStore(records: phoneRecords)
        let server = Server(host: "example.invalid", user: "user", authentication: .password, key: "shared")
        try mac.save(server, original: nil, localKey: "mac", password: "first", forget: false)
        try mac.trust(server, key: Data([1]))
        for item: ClientItem in [.server, .password, .trust, .overrideKey] {
            phoneRecords.receive(item, from: macRecords)
        }
        let editing = try #require(phone.servers().first)
        #expect(try !phone.trusted(editing, key: Data([1])))
        #expect(try editing.chosenKey(local: phone.local(editing)) == "shared")
        try phone.save(editing, original: editing, localKey: "phone", password: nil, forget: false)
        try mac.save(server, original: server, localKey: "mac", password: "second", forget: false)
        phoneRecords.receive(.server, from: macRecords)
        let current = try #require(phone.servers().first)
        // Configuration arrived before the new password. Do not reuse the old one.
        #expect(try !phone.hasPassword(current))
        phoneRecords.receive(.password, from: macRecords)
        #expect(try phone.hasPassword(current))
        #expect(try phone.local(current) == "phone")
        #expect(try mac.local(current) == "mac")
        #expect(throws: ClientError.conflict) {
            try phone.save(editing, original: editing, localKey: "phone", password: nil, forget: true)
        }
        #expect(try phone.hasPassword(current))
        #expect(phoneRecords.state.withLock { $0.passwordReads } == 0)
    }

    @Test func passwordArrivesFirstAndRemovalDoesNotReviveIt() throws {
        let macRecords = TestRecords(), phoneRecords = TestRecords()
        let mac = ClientStore(records: macRecords), phone = ClientStore(records: phoneRecords)
        let server = Server(host: "example.invalid", user: "user", authentication: .password)
        try mac.save(server, original: nil, localKey: nil, password: "first", forget: false)
        phoneRecords.receive(.server, from: macRecords)
        phoneRecords.receive(.password, from: macRecords)
        let initial = try #require(phone.servers().first)
        try mac.save(server, original: server, localKey: nil, password: "second", forget: false)
        phoneRecords.receive(.password, from: macRecords)
        #expect(try !phone.hasPassword(initial))
        phoneRecords.receive(.server, from: macRecords)
        let updated = try #require(phone.servers().first)
        #expect(try phone.hasPassword(updated))
        try mac.save(updated, original: updated, localKey: nil, password: nil, forget: true)
        phoneRecords.receive(.server, from: macRecords)
        let cleared = try #require(phone.servers().first)
        #expect(try !phone.hasPassword(cleared))
        #expect(throws: ClientError.conflict) { try phone.delete(updated) }
        phoneRecords.receive(.password, from: macRecords)
        #expect(phoneRecords.snapshot[.password] == nil)
        #expect(phoneRecords.state.withLock { $0.passwordReads } == 0)
    }

    @Test func staleEditsAndMovedCredentials() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        let original = Server(host: "one.invalid", user: "user", authentication: .password)
        try store.save(original, original: nil, localKey: "local", password: "old", forget: false)
        var next = original
        next.user = "other"
        try store.save(next, original: original, localKey: nil, password: nil, forget: false)
        #expect(throws: ClientError.conflict) { try store.requireCurrent(original) }
        #expect(throws: ClientError.conflict) { try store.delete(original) }
        #expect(throws: ClientError.conflict) {
            try store.save(original, original: original, localKey: nil, password: nil, forget: true)
        }
        let moved = try #require(store.servers().first)
        #expect(!records.hasPassword(original))
        #expect(!records.hasPassword(moved))
        // Model an old per-device override that never left the other device.
        try records.put(.overrideKey, original.credentialID, Data("stale".utf8))
        var back = moved
        back.user = original.user
        try store.save(back, original: moved, localKey: nil, password: nil, forget: false)
        let current = try #require(store.servers().first)
        #expect(try store.local(current) == nil)
        #expect(current.credentialID != original.credentialID)
        #expect(records.state.withLock { $0.passwordReads } == 0)
    }

    @Test func oneUnreadableServerDoesNotHideOthers() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        let server = Server(host: "example.invalid", user: "user")
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        try records.put(.server, UUID().uuidString, Data("incompatible".utf8))
        #expect(try store.servers() == [server])
        #expect(records.serverIDs().count == 2)
    }
}

#if os(macOS)
extension StoreTests {
    @Test func openSSHOptionsBelongToTheServer() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        let a = Server(host: "example.invalid", port: 2222, user: "alice", key: "same")
        let b = Server(host: "example.invalid", port: 22, user: "bob", key: "same")
        for server in [a, b] {
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        }
        let first = OpenSSHOptions(alias: "work", proxyCommand: "proxy %h %p", connectTimeout: "10")
        let second = OpenSSHOptions(alias: "home", proxyJump: "jump", serverAliveInterval: "60")
        let savedA = try store.saveOpenSSHOptions(first, for: a, jumpID: nil)
        let savedB = try store.saveOpenSSHOptions(second, for: b, jumpID: nil)
        let reopened = ClientStore(records: records)
        #expect(try reopened.openSSHOptions(for: savedA) == first)
        #expect(try reopened.openSSHOptions(for: savedB) == second)
        #expect(!ClientItem.openSSH.sync)
        var edited = savedA
        edited.port = 2200
        try reopened.save(edited, original: savedA, localKey: nil, password: nil, forget: false)
        #expect(throws: ClientError.conflict) { try store.saveOpenSSHOptions(second, for: savedA, jumpID: nil) }
        let updated = try #require(reopened.servers().first { $0.id == a.id })
        #expect(try reopened.openSSHOptions(for: updated) == first)
        try reopened.delete(updated)
        #expect(records.snapshot[.openSSH]?[a.id.uuidString] == nil)
        #expect(try reopened.openSSHOptions(for: savedB) == second)
        try reopened.saveOpenSSHOptions(OpenSSHOptions(), for: savedB, jumpID: nil)
        #expect(records.snapshot[.openSSH] == nil)
        #expect(records.state.withLock { $0.passwordReads } == 0)
    }

    @Test func proxyCommandResolvesSavedServerOrFailsClosed() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        let target = Server(host: "internal.invalid", user: "alice")
        let jump = Server(name: "bwg-jp", host: "gateway.invalid", port: 8322, user: "bob")
        try store.save(target, original: nil, localKey: nil, password: nil, forget: false)
        let command = OpenSSHOptions(proxyCommand: "ssh -p 8322 bwg-jp -W %h:%p")
        let saved = try store.saveOpenSSHOptions(command, for: target, jumpID: nil)
        #expect(throws: JumpFailure.self) { try store.route(to: saved) }
        let other = TestRecords()
        other.receive(.server, from: records)
        #expect(throws: ClientError.proxyUnavailable) { try ClientStore(records: other).route(to: saved) }
        try store.save(jump, original: nil, localKey: nil, password: nil, forget: false)
        #expect(try store.route(to: saved).jumps == [jump])
        var duplicate = jump
        duplicate.id = UUID()
        try store.save(duplicate, original: nil, localKey: nil, password: nil, forget: false)
        #expect(throws: JumpFailure.self) { try store.route(to: saved) }
        try store.delete(duplicate)
        let bad = try store.saveOpenSSHOptions(.init(proxyCommand: "sh -c unexpected"), for: saved, jumpID: nil)
        #expect(throws: ClientError.proxyUnsupported) { try store.route(to: bad) }
        let alias = try store.saveOpenSSHOptions(.init(alias: "gateway"), for: jump, jumpID: nil)
        let viaAlias = try store.saveOpenSSHOptions(.init(proxyJump: "bob@gateway:8322"), for: bad, jumpID: nil)
        #expect(try store.route(to: viaAlias).jumps == [alias])
        var selected = viaAlias
        selected.jumpID = jump.id
        try store.save(selected, original: viaAlias, localKey: nil, password: nil, forget: false)
        let updated = try #require(store.servers().first(where: { $0.id == target.id }))
        #expect(try !store.openSSHOptions(for: updated).hasProxy)
        #expect(try store.route(to: updated).jumps == [jump])
        try store.delete(jump)
        #expect(throws: ClientError.jumpMissing) { try store.route(to: updated) }
    }

    @Test func savedJumpChainRejectsCyclesAndMissingRecords() throws {
        let store = ClientStore(records: TestRecords())
        var a = Server(host: "a.invalid", user: "a")
        let b = Server(host: "b.invalid", user: "b", jumpID: a.id)
        let c = Server(host: "c.invalid", user: "c", jumpID: b.id)
        for server in [a,b,c] {
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        }
        #expect(try store.route(to: c).jumps == [a,b])
        let original = a
        a.jumpID = c.id
        try store.save(a, original: original, localKey: nil, password: nil, forget: false)
        #expect(throws: ClientError.jumpLoop) { try store.route(to: c) }
        try store.delete(b)
        #expect(throws: ClientError.jumpMissing) { try store.route(to: c) }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil),
          arguments: ["picker", "command", "deny", "drop", "auth"])
    func jumpRouteNeverDialsTarget(_ mode: String) async throws {
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"]))
        let failures = ["deny": "DENIED", "drop": "DROPPED", "auth": "REJECTED"]
        peer.arguments = ["password", failures[mode] != nil ? "--\(mode)-jump" : "--jump"]
        let pipe = Pipe()
        peer.standardOutput = pipe
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let line = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try #require(line.count == 4)
        let jump = Server(name: "bwg-jp", host: "127.0.0.1", port: try #require(Int(line[0])), user: "fixture")
        var destination = Server(host: "127.0.0.1", port: try #require(Int(line[2])), user: "target",
                                 jumpID: mode == "picker" ? jump.id : nil)
        let store = ClientStore(records: TestRecords())
        for server in [jump, destination] {
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        }
        if mode != "picker" {
            destination = try store.saveOpenSSHOptions(.init(proxyCommand: "ssh -p \(jump.port) bwg-jp -W %h:%p"), for: destination, jumpID: nil)
        }
        let route = try store.route(to: destination)
        let output = Mutex(Data())
        let logins = Mutex([UUID]())
        let transport = Transport(route: route, output: { data in output.withLock { $0.append(data) } }) { server, host in
            logins.withLock { $0.append(server.id) }
            let first = server.id == jump.id
            guard fingerprint(host) == line[first ? 1 : 3] else { throw ClientError.hostChanged }
            if first && mode == "auth" { return .password(Data("rejected-test-only".utf8)) }
            return .password(Data((first ? "fixture-only" : "target-only").utf8))
        }
        defer { transport.stop() }
        let result = await withCheckedContinuation { continuation in
            transport.start {
                transport.resize(columns: 98, rows: 32)
                transport.send(Data("测试\r".utf8))
            } ended: { continuation.resume(returning: $0) }
        }
        let events = try pipe.fileHandleForReading.readToEnd() ?? Data()
        let report = String(decoding: events, as: UTF8.self)
        #expect(!report.contains("DIRECT"))
        if let expected = failures[mode] {
            #expect(report.contains(expected))
            #expect(result.contains("bwg-jp"))
            #expect(logins.withLock { $0 } == (mode == "drop" ? [] : [jump.id]))
        } else {
            #expect(logins.withLock { $0 } == [jump.id, destination.id])
            #expect(output.withLock { $0 } == Data("ready:测试\r".utf8), "Session ended: \(result)")
        }
    }

    @Test func openSSHRejectsInvalidOptions() throws {
        let invalid: [OpenSSHOptions] = [
            .init(alias: "*"), .init(alias: "a\nHost b"), .init(proxyCommand: "test\r\nUser another"),
            .init(proxyCommand: "x", proxyJump: "y"), .init(proxyJump: "alice@host:65536"),
            .init(proxyJump: "bad,,jump"), .init(proxyJump: "@"), .init(proxyJump: "x@"),
            .init(connectTimeout: "-1"), .init(serverAliveInterval: "1\nHost *"),
            .init(serverAliveCountMax: "999999999999999")
        ]
        for options in invalid { #expect(options.invalidField != nil) }
        #expect(OpenSSHOptions(proxyJump: "alice@[2001:db8::1]:2222,jump").invalidField == nil)
        let options = OpenSSHOptions()
        var server = Server(host: "one.invalid", user: "alice", authentication: .password)
        let output = try options.configuration(for: server, localKey: nil, identities: [],
                                               socket: "/test.sock", directory: URL(filePath: "/keys"))
        #expect(output.contains("PubkeyAuthentication no"))
        #expect(!output.contains("Identity"))
        server.user = "a b"
        #expect(throws: ClientError.invalid) {
            try options.configuration(for: server, localKey: nil, identities: [],
                                      socket: "/test.sock", directory: URL(filePath: "/keys"))
        }
    }

    @Test func openSSHExportMatchesSystemParser() throws {
        let key = Identity(name: "never exported", blob: Data([1, 2, 3]))
        let server = Server(host: "example.invalid", port: 2222, user: "alice", key: "unavailable")
        let options = OpenSSHOptions(alias: "work", proxyCommand: "proxy %h %p", connectTimeout: "10",
                                     serverAliveInterval: "60", serverAliveCountMax: "3")
        let dir = URL(filePath: "/keys")
        #expect(throws: ClientError.unavailable) {
            try options.configuration(for: server, localKey: nil, identities: [key], socket: "/test.sock", directory: dir)
        }
        let config = try options.configuration(for: server, localKey: key.id, identities: [key],
                                                socket: "/test.sock", directory: dir)
        #expect(!config.contains(key.name))
        let process = Process(), input = Pipe(), output = Pipe()
        process.executableURL = URL(filePath: "/usr/bin/ssh")
        process.arguments = ["-G", "-F", "/dev/stdin", "work"]
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        try input.fileHandleForWriting.write(contentsOf: Data((config + "\n").utf8))
        try input.fileHandleForWriting.close()
        let expanded = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
        for line in ["hostname example.invalid", "port 2222", "user alice", "proxycommand proxy %h %p",
                     "connecttimeout 10", "serveraliveinterval 60", "serveralivecountmax 3",
                     "identityagent /test.sock", "identityfile /keys/5289df737df57326fcdd22597afb1fac.pub",
                     "identitiesonly yes"] {
            #expect(expanded.split(separator: "\n").contains(Substring(line)))
        }
    }
}
#endif
