import Foundation
import XCTest

@testable import VCVerifier

final class MsoMdocVerificationOptionsTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_000)

    func testDefaultsToRelaxedProfileLikeKotlin() {
        XCTAssertFalse(MsoMdocVerificationOptions().strictMdlProfile)
    }

    func testClockCanBePinned() {
        let pinned = now
        let options = MsoMdocVerificationOptions(strictMdlProfile: true, currentTime: { pinned })
        XCTAssertTrue(options.strictMdlProfile)
        XCTAssertEqual(options.currentTime(), now)
    }

    func testIsAfterNowAllowsThreeSecondsOfSkew() {
        XCTAssertFalse(MdocClock.isAfterNow(now.addingTimeInterval(3), now: now))
        XCTAssertTrue(MdocClock.isAfterNow(now.addingTimeInterval(3.001), now: now))
    }

    func testIsBeforeNowAllowsThreeSecondsOfSkew() {
        XCTAssertFalse(MdocClock.isBeforeNow(now.addingTimeInterval(-3), now: now))
        XCTAssertTrue(MdocClock.isBeforeNow(now.addingTimeInterval(-3.001), now: now))
    }
}
