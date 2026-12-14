import Foundation
import Security

enum DaemonSignature {
    static func matches(bundle: URL) -> Bool {
        guard let app = team(bundle, identifier: "io.github.zarp.mac"),
              let daemon = team(bundle.appendingPathComponent("Contents/MacOS/zarpd"),
                                identifier: "io.github.zarp.mac.zarpd") else { return false }
        return app == daemon
    }

    private static func team(_ url: URL, identifier: String) -> String? {
        var code: SecStaticCode?
        var info: CFDictionary?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let fields = info as? [String: Any],
              fields[kSecCodeInfoIdentifier as String] as? String == identifier,
              let team = fields[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty else { return nil }
        return team
    }
}
