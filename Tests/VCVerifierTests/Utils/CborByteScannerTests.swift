import SwiftCBOR
import XCTest

@testable import VCVerifier

final class CborByteScannerTests: XCTestCase {
    func testTakeItemBytesReturnsTheExactBytesOfANestedItem() throws {
        let item: CBOR = ["a": [1, 2, .byteString([9])], "b": .tagged(.encodedCBORDataItem, .byteString([0xA0]))]
        let encoded = item.encode()
        var scanner = CborByteScanner(encoded + [0x01])

        XCTAssertEqual(try scanner.takeItemBytes(), encoded)
        XCTAssertEqual(scanner.position, encoded.count)
        XCTAssertEqual(scanner.remaining, 1)
    }

    func testKeepsNonShortestEncodingsAsReceived() throws {
        // [5, 1] written with 1- and 2-byte arguments; a re-encoding would shorten them and change the digest.
        let bytes: [UInt8] = [0x82, 0x18, 0x05, 0x19, 0x00, 0x01]
        var scanner = CborByteScanner(bytes)

        XCTAssertEqual(try scanner.takeItemBytes(), bytes)
    }

    func testSkipsEverySimpleAndFloatWidth() throws {
        // [false, simple(32), float16, float32, float64]
        let bytes: [UInt8] =
            [0x85, 0xF4, 0xF8, 0x20, 0xF9, 0x3C, 0x00, 0xFA, 0x3F, 0x80, 0x00, 0x00]
            + [0xFB, 0x3F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        var scanner = CborByteScanner(bytes)

        try scanner.skipItem()

        XCTAssertEqual(scanner.remaining, 0)
    }

    func testReadsTextStringsAndContainerSizes() throws {
        let bytes = CBOR.map(["k": ["v"]]).encode()
        var scanner = CborByteScanner(bytes)

        XCTAssertEqual(try scanner.peekMajor(), 5)
        XCTAssertEqual(try scanner.readMapSize(), 1)
        XCTAssertEqual(try scanner.readTextString(), "k")
        XCTAssertEqual(try scanner.readArraySize(), 1)
        XCTAssertEqual(try scanner.readTextString(), "v")
    }

    func testRejectsTheWrongMajorType() {
        var scanner = CborByteScanner([0x01])
        XCTAssertThrowsError(try scanner.readMapSize()) { error in
            XCTAssertEqual(error as? CborByteScanner.ScanError, .invalid("Expected map"))
        }
    }

    func testRejectsIndefiniteLengthItems() {
        for bytes: [UInt8] in [[0x9F, 0xFF], [0xBF, 0xFF], [0x5F, 0xFF], [0x7F, 0xFF]] {
            var scanner = CborByteScanner(bytes)
            XCTAssertThrowsError(try scanner.skipItem(), "\(bytes)") { error in
                guard case .invalid = error as? CborByteScanner.ScanError else {
                    return XCTFail("\(bytes): \(error)")
                }
            }
        }
    }

    func testRejectsReservedAdditionalInfo() {
        for bytes: [UInt8] in [[0x1C], [0xFC]] {
            var scanner = CborByteScanner(bytes)
            XCTAssertThrowsError(try scanner.skipItem(), "\(bytes)") { error in
                guard case .invalid = error as? CborByteScanner.ScanError else {
                    return XCTFail("\(bytes): \(error)")
                }
            }
        }
    }

    func testRejectsALengthAboveInt32Max() {
        // bstr with an 8-byte length of 2^31.
        var scanner = CborByteScanner([0x5B, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00])
        XCTAssertThrowsError(try scanner.skipItem()) { error in
            XCTAssertEqual(error as? CborByteScanner.ScanError, .invalid("CBOR length out of range: 2147483648"))
        }
    }

    func testReportsUnexpectedEndForTruncatedInput() {
        for bytes: [UInt8] in [[], [0x82, 0x01], [0x43, 0x01], [0x19, 0x01], [0xD8]] {
            var scanner = CborByteScanner(bytes)
            XCTAssertThrowsError(try scanner.skipItem(), "\(bytes)") { error in
                XCTAssertEqual(error as? CborByteScanner.ScanError, .unexpectedEnd, "\(bytes)")
            }
        }
    }

    func testRejectsNestingDeeperThanTheLimit() {
        let tooDeep = [UInt8](repeating: 0x81, count: CborByteScanner.maxDepth + 1) + [0x00]
        var scanner = CborByteScanner(tooDeep)
        XCTAssertThrowsError(try scanner.skipItem()) { error in
            guard case .invalid = error as? CborByteScanner.ScanError else {
                return XCTFail("\(error)")
            }
        }

        var atLimit = CborByteScanner([UInt8](repeating: 0x81, count: CborByteScanner.maxDepth) + [0x00])
        XCTAssertNoThrow(try atLimit.skipItem())
    }
}
