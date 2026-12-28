import SwiftCBOR
import XCTest

@testable import VCVerifier

final class StrictCborTests: XCTestCase {
    func testDecodesDefiniteLengthItems() throws {
        // {"a": [1, 2], "b": h'01'}
        let bytes: [UInt8] = [0xA2, 0x61, 0x61, 0x82, 0x01, 0x02, 0x61, 0x62, 0x41, 0x01]

        let decoded = try XCTUnwrap(try StrictCbor.decode(bytes))

        XCTAssertEqual(decoded, CBOR.map(["a": [1, 2], "b": .byteString([0x01])]))
    }

    func testDecodesIndefiniteLengthItems() throws {
        // {_ "a": [_ 1], "b": (_ h'01', h'02')}
        let bytes: [UInt8] = [
            0xBF, 0x61, 0x61, 0x9F, 0x01, 0xFF, 0x61, 0x62, 0x5F, 0x41, 0x01, 0x41, 0x02, 0xFF, 0xFF,
        ]

        let decoded = try XCTUnwrap(try StrictCbor.decode(bytes))

        XCTAssertEqual(decoded, CBOR.map(["a": [1], "b": .byteString([0x01, 0x02])]))
    }

    func testRejectsARepeatedMapKey() {
        let cases: [[UInt8]] = [
            [0xA2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02],  // {"a": 1, "a": 2}
            [0xA2, 0x01, 0x01, 0x18, 0x01, 0x02],  // {1: 1, 1: 2}, the second 1 in its longer encoding
            [0x81, 0xBF, 0x01, 0x01, 0x01, 0x02, 0xFF],  // [{_ 1: 1, 1: 2}]
            [0xD8, 0x18, 0xA2, 0x10, 0x01, 0x10, 0x02],  // a tagged map with key 16 twice
        ]
        for bytes in cases {
            XCTAssertThrowsError(try StrictCbor.decode(bytes), "\(bytes)") {
                XCTAssertEqual($0 as? StrictCbor.DecodingError, .duplicateMapKey, "\(bytes)")
            }
        }
    }

    func testAllowsTheSameKeyInDifferentMaps() throws {
        // [{1: 1}, {1: 2}]
        let decoded = try XCTUnwrap(try StrictCbor.decode([0x82, 0xA1, 0x01, 0x01, 0xA1, 0x01, 0x02]))

        XCTAssertEqual(decoded, CBOR.array([[1: 1], [1: 2]]))
    }

    func testLimitsTheNestingDepth() throws {
        let atLimit = [UInt8](repeating: 0x81, count: StrictCbor.maxDepth) + [0x00]
        let overLimit = [UInt8](repeating: 0x81, count: StrictCbor.maxDepth + 1) + [0x00]

        XCTAssertNotNil(try StrictCbor.decode(atLimit))
        XCTAssertThrowsError(try StrictCbor.decode(overLimit)) {
            XCTAssertEqual($0 as? StrictCbor.DecodingError, .tooDeep)
        }
        XCTAssertThrowsError(try StrictCbor.decode([UInt8](repeating: 0x81, count: 100_000) + [0x00]))
    }

    func testRejectsMalformedCbor() {
        let cases: [[UInt8]] = [
            [],
            [0xFF],  // a break outside an indefinite-length item
            [0x82, 0x01],  // an array missing its second item
            [0x1C],  // reserved additional information
            [0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],  // a byte string longer than the input
            [0xBF, 0x01, 0xFF],  // a map key without a value
        ]
        for bytes in cases {
            XCTAssertThrowsError(try StrictCbor.decode(bytes), "\(bytes)") {
                XCTAssertTrue($0 is StrictCbor.DecodingError, "\(bytes): \($0)")
            }
        }
    }
}
