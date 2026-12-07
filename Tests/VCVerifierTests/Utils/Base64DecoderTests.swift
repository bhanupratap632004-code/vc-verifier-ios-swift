import Foundation
import XCTest

@testable import VCVerifier

final class Base64DecoderTests: XCTestCase {
    private let decoder = Base64Decoder()

    func testDecodeFromBase64UrlWithAndWithoutPadding() throws {
        XCTAssertEqual(try decoder.decodeFromBase64Url("aGVsbG8"), Data("hello".utf8))
        XCTAssertEqual(try decoder.decodeFromBase64Url("aGVsbG8="), Data("hello".utf8))
    }

    func testDecodeFromBase64UrlUsesUrlAlphabet() throws {
        XCTAssertEqual(try decoder.decodeFromBase64Url("-_8"), Data([0xFB, 0xFF]))
    }

    func testDecodeFromBase64UrlRejectsStandardAlphabetAndBadLength() {
        XCTAssertThrowsError(try decoder.decodeFromBase64Url("+/8="))
        XCTAssertThrowsError(try decoder.decodeFromBase64Url("a"))
        XCTAssertThrowsError(try decoder.decodeFromBase64Url("aGVs bG8"))
    }

    func testDecodeFromBase64UrlOfEmptyStringIsEmpty() throws {
        XCTAssertEqual(try decoder.decodeFromBase64Url(""), Data())
    }

    func testDecodeFromBase64UsesStandardAlphabet() throws {
        XCTAssertEqual(try decoder.decodeFromBase64("+/8="), Data([0xFB, 0xFF]))
        XCTAssertThrowsError(try decoder.decodeFromBase64("-_8"))
    }
}
