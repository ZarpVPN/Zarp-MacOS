import Foundation
import SwiftUI
import ZarpCore

/// Drives only saved server configuration. It has no daemon or connection provider.
@MainActor
final class ServerLibraryViewModel: ObservableObject {
    @Published private(set) var snapshot: ConnectionLibrarySnapshot?
    @Published private(set) var problem: Msg?
    private let library: ConnectionLibrary

    init(library: ConnectionLibrary) { self.library = library }

    func load() async {
        do {
            snapshot = try await library.snapshot()
            problem = nil
        } catch { problem = Self.notice(error) }
    }

    func close() async { await library.close() }

    static func configurationNotice(_ error: Error) -> Msg { notice(error) }

    private static func notice(_ error: Error) -> Msg {
        if let error = error as? SubscriptionError {
            switch error {
            case .network: return Msg("sources.networkError")
            case .tls: return Msg("sources.tlsError")
            case .timeout: return Msg("sources.timeoutError")
            case .size: return Msg("sources.sizeError")
            case .source, .redirect: return Msg("sources.invalid", "sourceURL")
            case .busy: return Msg("sources.busyError")
            case .cancelled: return Msg("sources.cancelled")
            default: return Msg("sources.formatError")
            }
        }
        if let error = error as? SubscriptionHTTPError { return Msg("sources.httpError", String(error.status)) }
        if let error = error as? ConnectionContractError { return Msg("sources.invalid", error.field.rawValue) }
        // Filesystem errors may contain private paths. Never stringify them.
        return Msg("sources.storageError")
    }
}
