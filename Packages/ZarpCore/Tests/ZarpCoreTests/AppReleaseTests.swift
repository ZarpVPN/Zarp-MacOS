import XCTest
@testable import ZarpCore

final class AppReleaseTests: XCTestCase {
    func testNumericComparisonAndStablePromotion() {
        let release = AppRelease.newerThan("1.9.9", tag: "v1.10.0")
        XCTAssertEqual(release?.page.absoluteString, "https://github.com/ZarpVPN/Zarp-MacOS/releases/tag/v1.10.0")
        XCTAssertEqual(AppRelease.newerThan("1.0.0-rc.2", tag: "1.0.0")?.version, "1.0.0")
        XCTAssertNil(AppRelease.newerThan("1.0.0+build", tag: "1.0.0"))
        XCTAssertNil(AppRelease.endpoint(installed: "dev"))
        for tag in ["v0.9.0", "v2.0.0-beta", "02.0.0", "v2.0.0/path", "99999999999.0.0"] {
            XCTAssertNil(AppRelease.newerThan("1.0.0", tag: tag))
        }
    }

    func testOnlyBoundedPublishedReleasesAreOffered() {
        let json = #"{"tag_name":"v1.1.0","draft":false,"prerelease":false}"#
        XCTAssertEqual(AppRelease.decode(Data(json.utf8), installed: "1.0.0")?.version, "1.1.0")
        for field in ["draft", "prerelease"] {
            let other = json.replacingOccurrences(of: field + "\":false", with: field + "\":true")
            XCTAssertNil(AppRelease.decode(Data(other.utf8), installed: "1.0.0"))
        }
        XCTAssertNil(AppRelease.decode(Data(json.utf8) + Data(repeating: 32, count: AppRelease.byteLimit), installed: "1.0.0"))
    }
}
