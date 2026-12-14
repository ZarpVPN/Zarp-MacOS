import Foundation
import XCTest
@testable import ZarpCore

final class ConnectionLibraryTests: XCTestCase {
    private var directory: URL!
    private let first = "trojan://fixture@first.example:443?security=tls#First"
    private let second = "trojan://fixture@second.example:443?security=tls#Second"

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("zarp-connection-\(UUID().uuidString)")
    }

    override func tearDownWithError() throws {
        if FileManager.default.fileExists(atPath: directory.path) { try FileManager.default.removeItem(at: directory) }
    }

    func testMigrationRetainsAutomaticManualListAcrossModeSwitch() async throws {
        let warp = try ConnectionSource(kind: .warp)
        let manual = try ConnectionSource(kind: .manual)
        let old = ConnectionSourceStore(url: directory.appendingPathComponent("connection-sources.json"))
        try old.save(ConnectionSourceLibrary(sources: [warp, manual], selectedSourceId: manual.id))
        let profiles = try [first, second].map { try ServerLinkImporter.parse($0) }
        let store = ServerProfileStore(url: directory.appendingPathComponent("server-profiles.json"))
        try store.save(ServerProfileLibrary(profiles: profiles))
        let library = ConnectionLibrary(directory: directory, transport: LibraryTransport(body: first))
        try await library.selectSource(id: warp.id)
        try await library.selectSource(id: manual.id)
        let migrated = try await library.snapshot()
        XCTAssertEqual(migrated.manual.profiles, profiles)
        XCTAssertEqual(migrated.manual.selection, .automatic)
        try await library.selectServer(id: profiles[1].id, sourceId: manual.id)
        let selected = try await library.snapshot()
        XCTAssertEqual(selected.manual.selection, .available(profiles[1]))
    }

    func testMissingLegacySelectionRequiresExplicitChoice() async throws {
        let missing = try ConnectionSource(kind: .subscription, subscriptionURL: "https://missing.example/list")
        let warp = try ConnectionSource(kind: .warp)
        let old = ConnectionSourceStore(url: directory.appendingPathComponent("connection-sources.json"))
        try old.save(ConnectionSourceLibrary(sources: [warp], selectedSourceId: missing.id))
        let library = ConnectionLibrary(directory: directory, transport: LibraryTransport(body: first))
        let before = try await library.snapshot()
        XCTAssertEqual(before.sources.selection, .unavailable(missing.id))
        try await library.selectSource(id: warp.id)
        let after = try await library.snapshot()
        XCTAssertEqual(after.sources.selection, .available(warp))
    }

    func testLegacyPickerRoundTripsManualPinsAndBothCachedSubscriptionsOffline() async throws {
        let warp = try ConnectionSource(kind: .warp), manual = try ConnectionSource(kind: .manual)
        let a = try ConnectionSource(kind: .subscription, label: "A", subscriptionURL: "https://a.example/list")
        let b = try ConnectionSource(kind: .subscription, label: "B", subscriptionURL: "https://b.example/list")
        let old = ConnectionSourceStore(url: directory.appendingPathComponent("connection-sources.json"))
        try old.save(ConnectionSourceLibrary(sources: [warp, manual, a, b], selectedSourceId: a.id))
        let profiles = try [first, second].map { try ServerLinkImporter.parse($0) }
        let store = ServerProfileStore(url: directory.appendingPathComponent("server-profiles.json"))
        try store.save(ServerProfileLibrary(profiles: profiles, selectedServerId: profiles[1].id))
        let transport = LibraryTransport(body: first)
        let library = ConnectionLibrary(directory: directory, transport: transport)
        for source in [a, b] {
            _ = try await library.configureServer(input: source.subscriptionURL!, existingSourceID: nil, activate: true)
        }
        await transport.fail()
        try await library.selectSource(id: manual.id)
        let restored = try await library.snapshot()
        XCTAssertEqual(restored.manual.selection, .available(profiles[1]))
        XCTAssertEqual(restored.legacySubscriptions, [a, b])
        try await library.selectServer(id: profiles[0].id, sourceId: manual.id)
        try await library.selectSource(id: a.id)
        let reopened = ConnectionLibrary(directory: directory, transport: transport)
        let current = try await reopened.snapshot()
        XCTAssertEqual(current.sources.selection, .available(a))
        XCTAssertEqual(current.legacySubscriptions, [b])
        XCTAssertTrue(current.hasLegacyManual)
        try await reopened.selectSource(id: b.id)
        try await reopened.selectSource(id: manual.id)
        let result = try await reopened.snapshot()
        XCTAssertEqual(result.manual.selection, .available(profiles[0]))
    }

    func testFreshInstallationAndSingleManualReplacement() async throws {
        let transport = LibraryTransport(body: first)
        let connection = ConnectionLibrary(directory: directory, transport: transport)
        let initial = try await connection.snapshot()
        XCTAssertEqual(initial.sources.sources.map(\.kind), [.warp])
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))

        let source = try await connection.configureServer(input: first, existingSourceID: nil, activate: true)
        do {
            _ = try await connection.configureServer(input: first + "\n" + second, existingSourceID: source.id)
            XCTFail("Accepted multiple manual servers")
        } catch { XCTAssertEqual(error as? ConnectionLibraryError, .source) }
        let unchanged = try await connection.snapshot()
        XCTAssertEqual(unchanged.manual.profiles.map(\.host), ["first.example"])

        _ = try await connection.configureServer(input: second, existingSourceID: source.id)
        let updated = try await connection.snapshot()
        XCTAssertEqual(updated.sources.sources.map(\.kind), [.warp, .manual])
        XCTAssertEqual(updated.sources.selectedSourceId, source.id)
        XCTAssertEqual(updated.manual.profiles.map(\.host), ["second.example"])
        let calls = await transport.calls
        XCTAssertEqual(calls, 0)
    }

    func testSubscriptionSelectionSurvivesWarpToggleAndRestart() async throws {
        let transport = LibraryTransport(body: first + "\n" + second)
        let connection = ConnectionLibrary(directory: directory, transport: transport)
        let source = try await connection.configureServer(input: "https://subscription.example/list", existingSourceID: nil, activate: true)
        let initial = try await connection.snapshot()
        let selected = try XCTUnwrap(initial.library(sourceId: source.id)?.profiles.last?.id)
        try await connection.selectServer(id: selected, sourceId: source.id)
        let warp = try ConnectionSource(kind: .warp)
        try await connection.selectSource(id: warp.id)

        let reopened = ConnectionLibrary(directory: directory, transport: transport)
        let off = try await reopened.snapshot()
        XCTAssertEqual(off.sources.selectedSourceId, warp.id)
        XCTAssertEqual(off.library(sourceId: source.id)?.selectedServerId, selected)
        try await reopened.selectSource(id: source.id)
        let restored = try await reopened.snapshot()
        XCTAssertEqual(restored.sources.selectedSourceId, source.id)
        XCTAssertEqual(restored.library(sourceId: source.id)?.selectedServerId, selected)
        let calls = await transport.calls
        XCTAssertEqual(calls, 1)
    }

    func testFailedDownloadLeavesPreviousConnectionAndCacheIntact() async throws {
        let transport = LibraryTransport(body: first)
        let connection = ConnectionLibrary(directory: directory, transport: transport)
        let source = try await connection.configureServer(input: "https://old.example/list", existingSourceID: nil, activate: true)
        let before = try await connection.snapshot()
        await transport.fail()
        do {
            _ = try await connection.configureServer(input: "https://new.example/list", existingSourceID: source.id, activate: true)
            XCTFail("Accepted a failed download")
        } catch { XCTAssertEqual(error as? SubscriptionError, .network) }
        let after = try await connection.snapshot()
        XCTAssertEqual(after.sources, before.sources)
        XCTAssertEqual(after.subscriptions[source.id], before.subscriptions[source.id])
    }

    func testMigrationRetainsSelectedLegacySubscriptionAndLeavesLegacyFileIntact() async throws {
        let warp = try ConnectionSource(kind: .warp)
        let old = try ConnectionSource(kind: .subscription, subscriptionURL: "https://old.example/list")
        let current = try ConnectionSource(kind: .subscription, subscriptionURL: "https://current.example/list")
        let oldURL = directory.appendingPathComponent("connection-sources.json")
        let legacy = ConnectionSourceStore(url: oldURL)
        try legacy.save(ConnectionSourceLibrary(sources: [warp, old, current], selectedSourceId: current.id))
        let transport = LibraryTransport(body: first)
        let connection = ConnectionLibrary(directory: directory, transport: transport)
        let migrated = try await connection.snapshot()
        XCTAssertEqual(migrated.sources.sources, [warp, current])
        XCTAssertEqual(migrated.legacySubscriptions, [old])
        XCTAssertEqual(migrated.sources.selectedSourceId, current.id)
        try await connection.selectSource(id: warp.id)
        XCTAssertEqual(try legacy.load().sources, [warp, old, current])
    }
}

private actor LibraryTransport: SubscriptionHTTPTransport {
    private let body: Data
    private var failed = false
    private(set) var calls = 0
    init(body: String) { self.body = Data(body.utf8) }
    func fail() { failed = true }
    func get(url: URL, userAgent: String, deadline: ContinuousClock.Instant) async throws -> SubscriptionHTTPResponse {
        calls += 1
        if failed { throw SubscriptionError.network }
        return SubscriptionHTTPResponse(status: 200, body: body)
    }
}
