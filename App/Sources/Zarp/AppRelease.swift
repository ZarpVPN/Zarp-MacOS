import Foundation
import ZarpCore

extension AppRelease {
    static func check(installed: String) async -> Self? {
        guard let endpoint = endpoint(installed: installed) else { return nil }
        var request = URLRequest(url: endpoint, timeoutInterval: 8)
        request.setValue("Zarp-macOS", forHTTPHeaderField: "User-Agent")
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForResource = 8
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let limit = byteLimit
        guard let (bytes, response) = try? await session.bytes(for: request),
              response.url == endpoint,
              (response as? HTTPURLResponse)?.statusCode == 200,
              response.expectedContentLength <= Int64(limit) else { return nil }
        var data = Data()
        do {
            for try await byte in bytes {
                guard data.count < limit else { return nil }
                data.append(byte)
            }
        } catch { return nil }
        return decode(data, installed: installed)
    }
}
