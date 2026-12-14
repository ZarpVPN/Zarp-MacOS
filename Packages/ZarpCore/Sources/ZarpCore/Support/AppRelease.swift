import Foundation

public struct AppRelease: Sendable {
    private static let repository = "ZarpVPN/Zarp-MacOS"
    private static let stableTag = #/^v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))$/#
    private static let installedVersion = #/^v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))(-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/#

    public let version: String
    public let page: URL

    static func newerThan(_ installed: String, tag: String) -> Self? {
        guard let current = installed.wholeMatch(of: installedVersion), let latest = tag.wholeMatch(of: stableTag) else { return nil }
        let currentParts = parts(current.1), latestParts = parts(latest.1)
        guard currentParts.count == 3, latestParts.count == 3 else { return nil }
        guard currentParts.lexicographicallyPrecedes(latestParts) || (currentParts == latestParts && current.2 != nil),
              let page = URL(string: "https://github.com/\(repository)/releases/tag/\(tag)") else { return nil }
        return Self(version: String(latest.1), page: page)
    }

    private static func parts(_ value: Substring) -> [Int] {
        value.split(separator: ".").compactMap { Int32($0).map { Int($0) } }
    }

    public static let byteLimit = 1024 * 1024

    public static func endpoint(installed: String) -> URL? {
        guard installed.wholeMatch(of: installedVersion) != nil else { return nil }
        return URL(string: "https://api.github.com/repos/\(repository)/releases/latest")
    }

    public static func decode(_ data: Data, installed: String) -> Self? {
        guard data.count <= byteLimit else { return nil }
        guard let release = try? JSONDecoder().decode(Response.self, from: data), !release.draft, !release.prerelease else { return nil }
        return newerThan(installed, tag: release.tag_name)
    }

    private struct Response: Decodable {
        let tag_name: String
        let draft: Bool
        let prerelease: Bool
    }
}
