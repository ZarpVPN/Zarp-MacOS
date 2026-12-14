import Foundation

public enum ConnectionLibraryError: String, Error, Sendable {
    case source, selection, emptyConfiguration, busy
}

/// Saved configuration only. This owner cannot open IPC, enroll WARP, or change a tunnel.
public struct ConnectionLibrarySnapshot: Sendable {
    public let sources: ConnectionSourceLibrary
    public let legacySubscriptions: [ConnectionSource]
    public let hasLegacyManual: Bool
    public let manual: ServerProfileLibrary
    public let subscriptions: [String: SubscriptionSnapshot]
    public let unreadableSourceIds: Set<String>

    public func library(sourceId: String) -> ServerProfileLibrary? {
        guard let source = sources.sources.first(where: { $0.id == sourceId }) else { return nil }
        switch source.kind {
        case .warp: return nil
        case .manual: return manual
        case .subscription: return subscriptions[sourceId]?.library
        }
    }
}

/// Stores one custom connection alongside the independent WARP selection.
public actor ConnectionLibrary {
    private struct SavedConnection: Codable {
        var source: ConnectionSource?
        var manualProfile: ServerProfile?
        var useServer = false
        var migratedManual: ServerProfileLibrary?
        var unavailableSourceId: String?
        var hasLegacyManual: Bool?
        var legacySubscriptions: [ConnectionSource]?
    }

    private let file: PrivateConnectionFile
    private let legacySources: ConnectionSourceStore
    private let legacyManual: ServerProfileStore
    private let cache: SubscriptionCache
    private let repository: SubscriptionRepository
    private var saving = false

    public init(directory: URL, transport: any SubscriptionHTTPTransport) {
        file = PrivateConnectionFile(url: directory.appendingPathComponent("connection.json"), maxBytes: ServerProfileLibrary.maxBytes + ConnectionSourceLibrary.maxBytes + ConnectionSource.maxBytes)
        legacySources = ConnectionSourceStore(url: directory.appendingPathComponent("connection-sources.json"))
        legacyManual = ServerProfileStore(url: directory.appendingPathComponent("server-profiles.json"))
        cache = SubscriptionCache(directory: directory.appendingPathComponent("subscriptions", isDirectory: true))
        repository = SubscriptionRepository(cache: cache, downloader: SubscriptionDownloader(transport: transport))
    }

    private func load() throws -> SavedConnection {
        if let data = try file.load() {
            try StrictContractJSON.validate(data)
            let state = try JSONDecoder().decode(SavedConnection.self, from: data)
            guard state.source?.kind != .warp, !state.useServer || state.source != nil else {
                throw ConnectionLibraryError.source
            }
            return state
        }
        let previous = try legacySources.load()
        let servers = previous.sources.filter { $0.kind != .warp }
        let active = servers.first { $0.id == previous.selectedSourceId }
        let retained = active ?? (servers.count == 1 ? servers.first : servers.first { $0.kind == .manual })
        var state = SavedConnection(source: retained, manualProfile: nil, useServer: active != nil)
        if case .unavailable(let id) = previous.selection { state.unavailableSourceId = id }
        state.hasLegacyManual = servers.contains { $0.kind == .manual }
        if retained?.kind == .manual { state.migratedManual = try legacyManual.load() }
        state.legacySubscriptions = servers.filter { $0.kind == .subscription }
        return state
    }

    private func save(_ state: SavedConnection) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try file.save(encoder.encode(state))
    }

    public func snapshot() throws -> ConnectionLibrarySnapshot {
        let state = try load()
        let warp = try ConnectionSource(kind: .warp)
        let sources = try ConnectionSourceLibrary(
            sources: [warp] + (state.source.map { [$0] } ?? []),
            selectedSourceId: state.unavailableSourceId ?? (state.useServer ? state.source?.id : warp.id)
        )
        let manual = try state.migratedManual ?? ServerProfileLibrary(profiles: state.manualProfile.map { [$0] } ?? [])
        var subscriptions: [String: SubscriptionSnapshot] = [:]
        var unreadable = Set<String>()
        if let source = state.source, source.kind == .subscription {
            do { subscriptions[source.id] = try cache.load(source: source) }
            catch { unreadable.insert(source.id) }
        }
        return ConnectionLibrarySnapshot(
            sources: sources,
            legacySubscriptions: (state.legacySubscriptions ?? []).filter { $0.id != state.source?.id },
            hasLegacyManual: state.hasLegacyManual == true && state.source?.kind != .manual,
            manual: manual, subscriptions: subscriptions, unreadableSourceIds: unreadable
        )
    }

    public func selectServer(id: String?, sourceId: String) throws {
        guard !saving else { throw ConnectionLibraryError.busy }
        var saved = try load()
        if saved.source?.kind == .manual, saved.source?.id == sourceId, var manual = saved.migratedManual {
            guard id == nil || manual.profiles.contains(where: { $0.id == id }) else { throw ConnectionLibraryError.selection }
            try manual.select(id: id)
            saved.migratedManual = manual
            try save(saved)
            return
        }
        let state = try snapshot()
        guard let source = state.sources.sources.first(where: { $0.id == sourceId && $0.kind == .subscription }),
              let profiles = state.library(sourceId: sourceId) else { throw ConnectionLibraryError.source }
        guard id == nil || profiles.profiles.contains(where: { $0.id == id }) else { throw ConnectionLibraryError.selection }
        try cache.select(serverId: id, source: source)
    }

    public func selectSource(id: String) throws {
        guard !saving else { throw ConnectionLibraryError.busy }
        var state = try load()
        let warp = try ConnectionSource(kind: .warp)
        let manual = try ConnectionSource(kind: .manual)
        if id == manual.id, state.hasLegacyManual == true, state.source?.kind != .manual {
            let profiles = try state.migratedManual ?? legacyManual.load()
            guard !profiles.profiles.isEmpty else { throw ConnectionLibraryError.emptyConfiguration }
            state.source = manual
            state.migratedManual = profiles
            state.manualProfile = nil
        } else if let saved = state.legacySubscriptions?.first(where: { $0.id == id && $0.kind == .subscription }) {
            guard try cache.load(source: saved)?.library.profiles.isEmpty == false else { throw ConnectionLibraryError.emptyConfiguration }
            state.source = saved
            state.manualProfile = nil
        } else if id != warp.id {
            guard id == state.source?.id else { throw ConnectionLibraryError.source }
            let current = try snapshot()
            guard current.library(sourceId: id)?.profiles.isEmpty == false else { throw ConnectionLibraryError.emptyConfiguration }
        }
        state.unavailableSourceId = nil
        state.useServer = id != warp.id
        try save(state)
    }

    /// The new connection replaces the previous one only after validation and download.
    public func configureServer(input: String, existingSourceID: String?, activate: Bool = false) async throws -> ConnectionSource {
        guard !saving else { throw ConnectionLibraryError.busy }
        saving = true
        defer { saving = false }

        var state = try load()
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let source: ConnectionSource
        var profile: ServerProfile?
        if text.isEmpty {
            let current = try snapshot()
            guard let existing = state.source, existing.id == existingSourceID,
                  current.library(sourceId: existing.id)?.profiles.isEmpty == false else {
                throw ConnectionLibraryError.emptyConfiguration
            }
            source = existing
            profile = state.manualProfile
        } else if text.contains(where: { $0.isNewline }) {
            throw ConnectionLibraryError.source
        } else if text.lowercased().hasPrefix("https://") {
            let candidate = try ConnectionSource(kind: .subscription, subscriptionURL: text)
            source = state.legacySubscriptions?.first { $0.id == candidate.id } ?? candidate
            _ = try await repository.refresh(source: source)
        } else {
            profile = try ServerLinkImporter.parse(text)
            source = try ConnectionSource(kind: .manual)
        }
        try Task.checkCancellation()
        if profile != nil { state.migratedManual = nil }
        state.source = source
        state.manualProfile = profile
        if activate { state.useServer = true; state.unavailableSourceId = nil }
        try save(state)
        return source
    }

    public func refreshIfNeeded(sourceId: String) async throws -> SubscriptionRefreshOutcome? {
        guard let source = try load().source, source.id == sourceId else { throw ConnectionLibraryError.source }
        guard source.kind == .subscription else { return nil }
        let result = try await repository.refreshIfNeeded(source: source)
        guard try load().source?.id == sourceId else { throw SubscriptionError.cancelled }
        return result
    }

    public func close() async { await repository.close() }
}
