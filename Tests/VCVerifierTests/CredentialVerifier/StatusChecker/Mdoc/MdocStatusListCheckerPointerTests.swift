import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `MdocStatusListCheckerPointerTest`.
final class MdocStatusListCheckerPointerTests: XCTestCase {
    private let checker = MdocStatusListChecker(networkManager: StubURLProtocol.networkManager())

    func testMissingStatusIsAbsent() {
        XCTAssertEqual(checker.parseStatusPointer([:]), .absent)
    }

    func testStatusWithoutStatusListIsAbsentAndIgnoresIdentifierList() {
        let mso: [CBOR: CBOR] = ["status": ["identifier_list": [:], "identifierList": "ignored"]]

        XCTAssertEqual(checker.parseStatusPointer(mso), .absent)
    }

    func testReadsUriAndIdxFromStatusList() {
        let result = checker.parseStatusPointer(msoWith(uri: "https://example.com/statuslists/1", idx: .unsignedInt(7)))

        XCTAssertEqual(result, .found(MsoStatusPointer(uri: "https://example.com/statuslists/1", idx: 7)))
    }

    func testStatusThatIsNotAMapIsMalformed() {
        assertMalformed(["status": "nope"])
    }

    func testStatusListThatIsNotAMapIsMalformed() {
        assertMalformed(["status": ["status_list": "nope"]])
    }

    func testMissingUriIsMalformed() {
        assertMalformed(["status": ["status_list": ["idx": .unsignedInt(0)]]])
    }

    func testMissingIdxIsMalformed() {
        assertMalformed(["status": ["status_list": ["uri": "https://example.com/statuslists/1"]]])
    }

    func testIdxThatIsNotAnUnsignedIntIsMalformed() {
        assertMalformed(msoWith(uri: "https://example.com/statuslists/1", idx: .negativeInt(0)))
    }

    func testUriThatIsNotTextIsMalformed() {
        assertMalformed(msoWith(uri: .unsignedInt(1), idx: .unsignedInt(0)))
    }

    // MARK: Beyond the Kotlin tests

    func testBlankUriIsMalformed() {
        assertMalformed(msoWith(uri: "  ", idx: .unsignedInt(0)))
    }

    func testIdxAboveInt64MaxIsMalformedLikeKotlinToLong() {
        assertMalformed(msoWith(uri: "https://example.com/statuslists/1", idx: .unsignedInt(UInt64(Int64.max) + 1)))
    }

    func testIdxOfInt64MaxIsFound() {
        let result = checker.parseStatusPointer(
            msoWith(uri: "https://example.com/l", idx: .unsignedInt(UInt64(Int64.max)))
        )

        XCTAssertEqual(result, .found(MsoStatusPointer(uri: "https://example.com/l", idx: .max)))
    }

    private func msoWith(uri: CBOR, idx: CBOR) -> [CBOR: CBOR] {
        ["status": ["status_list": ["uri": uri, "idx": idx]]]
    }

    private func assertMalformed(_ mso: [CBOR: CBOR], file: StaticString = #filePath, line: UInt = #line) {
        guard case .malformed(let errorCode, _) = checker.parseStatusPointer(mso) else {
            return XCTFail("Expected malformed", file: file, line: line)
        }
        XCTAssertEqual(errorCode, MdocStatusConstants.statusReferenceMalformed, file: file, line: line)
    }
}
