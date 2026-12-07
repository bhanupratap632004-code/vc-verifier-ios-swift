import XCTest

@testable import VCVerifier

final class DateUtilsTests: XCTestCase {
    /// 2024-01-01T00:00:00Z
    private let newYear2024: TimeInterval = 1_704_067_200

    func testParseDateReadsUtcDateTime() {
        XCTAssertEqual(DateUtils.parseDate("2024-01-01T00:00:00Z")?.timeIntervalSince1970, newYear2024)
    }

    func testParseDateAppliesOffset() {
        XCTAssertEqual(DateUtils.parseDate("2024-01-01T05:30:00+05:30")?.timeIntervalSince1970, newYear2024)
        XCTAssertEqual(DateUtils.parseDate("2023-12-31T19:00:00-05:00")?.timeIntervalSince1970, newYear2024)
    }

    func testParseDateReadsDateTimeWithoutOffsetAsUtc() {
        XCTAssertEqual(DateUtils.parseDate("2024-01-01T00:00:00")?.timeIntervalSince1970, newYear2024)
    }

    func testParseDateAcceptsFractionalAndMissingSeconds() {
        XCTAssertEqual(DateUtils.parseDate("2024-01-01T00:00:00.5Z")?.timeIntervalSince1970, newYear2024 + 0.5)
        XCTAssertEqual(DateUtils.parseDate("2024-01-01T00:00Z")?.timeIntervalSince1970, newYear2024)
    }

    func testParseDateRejectsImpossibleDatesAndTimes() {
        let invalid = [
            "2024-02-30T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00+19:00",
        ]
        for dateString in invalid {
            XCTAssertNil(DateUtils.parseDate(dateString), dateString)
        }
    }

    func testParseDateRejectsOtherShapes() {
        let invalid = ["", "not a date", "2024-01-01", "2024-1-1T00:00:00Z", "2024-01-01 00:00:00Z"]
        for dateString in invalid {
            XCTAssertNil(DateUtils.parseDate(dateString), dateString)
        }
    }

    func testParseDateAcceptsLeapDay() {
        XCTAssertNotNil(DateUtils.parseDate("2024-02-29T00:00:00Z"))
    }

    func testIsIsoMsoDateTimeAcceptsOnlyWholeSecondsInUtc() {
        XCTAssertTrue(DateUtils.isIsoMsoDateTime("2024-01-01T00:00:00Z"))
        XCTAssertFalse(DateUtils.isIsoMsoDateTime("2024-01-01T00:00:00.000Z"))
        XCTAssertFalse(DateUtils.isIsoMsoDateTime("2024-01-01T05:30:00+05:30"))
        XCTAssertFalse(DateUtils.isIsoMsoDateTime("2024-01-01T00:00:00"))
        XCTAssertFalse(DateUtils.isIsoMsoDateTime("2024-02-30T00:00:00Z"))
    }

    func testParseFullDateOrNull() {
        XCTAssertEqual(DateUtils.parseFullDateOrNull("2024-02-29"), LocalDate(year: 2024, month: 2, day: 29))
        XCTAssertNil(DateUtils.parseFullDateOrNull("2023-02-29"))
        XCTAssertNil(DateUtils.parseFullDateOrNull("2024-13-45"))
        XCTAssertNil(DateUtils.parseFullDateOrNull("2024-1-1"))
        XCTAssertNil(DateUtils.parseFullDateOrNull("2024-01-01T00:00:00Z"))
    }

    func testParseFullDateOrTdateOrNullReadsTdateAsUtcDate() {
        XCTAssertEqual(
            DateUtils.parseFullDateOrTdateOrNull("2024-03-01T23:30:00Z"),
            LocalDate(year: 2024, month: 3, day: 1)
        )
        XCTAssertEqual(
            DateUtils.parseFullDateOrTdateOrNull("2024-03-01"),
            LocalDate(year: 2024, month: 3, day: 1)
        )
        XCTAssertNil(DateUtils.parseFullDateOrTdateOrNull("2024-03-01T23:30:00+05:30"))
    }

    func testLocalDateOrdering() {
        let earlier = LocalDate(year: 2024, month: 1, day: 31)
        let later = LocalDate(year: 2024, month: 2, day: 1)
        XCTAssertLessThan(earlier, later)
        XCTAssertGreaterThan(LocalDate(year: 2025, month: 1, day: 1), later)
    }
}
