import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `MdocStatusBitReaderTest`.
final class MdocStatusBitReaderTests: XCTestCase {
    private typealias Support = MdocStatusTestSupport

    private let reader = MdocStatusBitReader()

    func testBits1Value0IsValid() throws {
        XCTAssertEqual(try read(1, [0]), .valid)
    }

    func testBits1Value1IsInvalid() throws {
        XCTAssertEqual(try read(1, [1]), .invalid)
    }

    func testBits2Value0IsValid() throws {
        XCTAssertEqual(try read(2, [0]), .valid)
    }

    func testBits2Value1IsInvalid() throws {
        XCTAssertEqual(try read(2, [1]), .invalid)
    }

    func testBits2Value2IsSuspended() throws {
        XCTAssertEqual(try read(2, [2]), .suspended)
    }

    func testBits2Value3IsMalformedAndNotValid() {
        assertStatusError(MdocStatusConstants.statusListMalformed) { try self.read(2, [3]) }
    }

    func testBits4IsUnsupported() {
        assertStatusError(MdocStatusConstants.statusProfileUnsupported) { try self.read(4, [0]) }
    }

    func testBits1Index4WithinAByteIsInvalid() throws {
        // 0xF0 = 11110000b; LSB first, so idx 0-3 are 0 and idx 4-7 are 1. zlib.compress(b"\xf0", 9).
        let lst: [UInt8] = [0x78, 0xDA, 0xFB, 0x00, 0x00, 0x00, 0xF1, 0x00, 0xF1]
        XCTAssertEqual(try reader.readStatus(compressedLst: lst, bitSize: 1, idx: 4), .invalid)
        XCTAssertEqual(try reader.readStatus(compressedLst: lst, bitSize: 1, idx: 3), .valid)
    }

    func testBits1Index8AcrossAByteIsInvalid() throws {
        // Byte 0 all 0; byte 1 = 00000001b, so idx 8 is 1. zlib.compress(b"\x00\x01", 9).
        let lst: [UInt8] = [0x78, 0xDA, 0x63, 0x60, 0x04, 0x00, 0x00, 0x03, 0x00, 0x02]
        XCTAssertEqual(try reader.readStatus(compressedLst: lst, bitSize: 1, idx: 8), .invalid)
    }

    func testBits2Index2WithinAByteIsSuspended() throws {
        // 0x24 = 00100100b: idx 0 = 0, idx 1 = 1, idx 2 = 2, idx 3 = 0. zlib.compress(b"\x24", 9).
        let lst: [UInt8] = [0x78, 0xDA, 0x53, 0x01, 0x00, 0x00, 0x25, 0x00, 0x25]
        XCTAssertEqual(try reader.readStatus(compressedLst: lst, bitSize: 2, idx: 2), .suspended)
        XCTAssertEqual(try reader.readStatus(compressedLst: lst, bitSize: 2, idx: 1), .invalid)
        XCTAssertEqual(try reader.readStatus(compressedLst: lst, bitSize: 2, idx: 3), .valid)
    }

    func testBits2Index4AcrossAByteIsInvalid() throws {
        // Byte 0 all 0 (idx 0-3); byte 1 = 00000001b, so idx 4 is 1.
        let lst = Support.zlibStored([0x00, 0x01])
        XCTAssertEqual(try reader.readStatus(compressedLst: lst, bitSize: 2, idx: 4), .invalid)
    }

    func testIndexPastInflatedBitsIsOutOfBounds() {
        // zlib.compress(b"", 9)
        let emptyList: [UInt8] = [0x78, 0xDA, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]
        assertStatusError(MdocStatusConstants.statusListIndexOutOfBounds) {
            try self.reader.readStatus(compressedLst: emptyList, bitSize: 1, idx: 0)
        }
        assertStatusError(MdocStatusConstants.statusListIndexOutOfBounds) {
            try self.reader.readStatus(compressedLst: Support.zlibStored([0x00]), bitSize: 1, idx: 8)
        }
    }

    func testNegativeIndexIsOutOfBounds() {
        assertStatusError(MdocStatusConstants.statusListIndexOutOfBounds) {
            try self.reader.readStatus(compressedLst: Support.zlibStored([0x00]), bitSize: 1, idx: -1)
        }
    }

    func testIndexThatOverflowsIsOutOfBounds() {
        assertStatusError(MdocStatusConstants.statusListIndexOutOfBounds) {
            try self.reader.readStatus(compressedLst: Support.zlibStored([0x00]), bitSize: 2, idx: .max)
        }
    }

    func testGarbageLstFailsDecompression() {
        assertStatusError(MdocStatusConstants.statusListDecompressionFailed) {
            try self.reader.readStatus(compressedLst: [0x00, 0x01, 0x02], bitSize: 1, idx: 0)
        }
    }

    func testBadZlibHeadersAndDataFailDecompression() {
        let valid = Support.zlibStored([0x00])
        var badCheck = valid
        badCheck[1] ^= 0x01  // FCHECK no longer makes the header a multiple of 31
        var presetDictionary = valid
        presetDictionary[1] = 0x20  // FDICT set, and 0x7820 is still a multiple of 31
        var badBlockType = valid
        badBlockType[2] = 0x07  // BFINAL with the reserved block type 11
        let cases: [[UInt8]] = [[], [0x78], badCheck, presetDictionary, badBlockType, Array(valid.prefix(4))]
        for lst in cases {
            assertStatusError(MdocStatusConstants.statusListDecompressionFailed, "\(lst)") {
                try self.reader.readStatus(compressedLst: lst, bitSize: 1, idx: 0)
            }
        }
    }

    func testInflateReturnsOnlyMaxOutputBytesOfTheStream() throws {
        // zlib.compress(b"\xff" * 100, 9)
        let compressed: [UInt8] = [0x78, 0xDA, 0xFB, 0xFF, 0x9F, 0xF6, 0x00, 0x00, 0xA7, 0xC7, 0x63, 0x9D]

        let inflated = try reader.inflate(compressed, maxOutputBytes: 8)

        XCTAssertEqual(inflated, [UInt8](repeating: 0xFF, count: 8))
        XCTAssertEqual(try reader.inflate(compressed), [UInt8](repeating: 0xFF, count: 100))
    }

    func testInflateReadsAListLongerThanOneChunk() throws {
        let list = (0..<5_000).map { UInt8(truncatingIfNeeded: $0 &* 31) }

        XCTAssertEqual(try reader.inflate(Support.zlibStored(list)), list)
        XCTAssertEqual(try reader.inflate(Support.zlibStored(list), maxOutputBytes: 1_500), Array(list.prefix(1_500)))
    }

    func testListThatInflatesPastMaxInflatedBytesFailsDecompression() {
        // zlib.compress(bytes(64), 9)
        let compressed: [UInt8] = [0x78, 0xDA, 0x63, 0x60, 0xA0, 0x0C, 0x00, 0x00, 0x00, 0x40, 0x00, 0x01]
        let limitedReader = MdocStatusBitReader(maxInflatedBytes: 16)

        assertStatusError(MdocStatusConstants.statusListDecompressionFailed) {
            try limitedReader.readStatus(compressedLst: compressed, bitSize: 1, idx: 0)
        }
    }

    func testWrongOrMissingAdler32ChecksumFailsDecompression() {
        let valid = Support.zlibStored([0x00, 0x01])
        var wrongChecksum = valid
        wrongChecksum[wrongChecksum.count - 1] ^= 0x01
        let missingChecksum = Array(valid.dropLast(4))
        let trailingByte = valid + [0x00]
        for lst in [wrongChecksum, missingChecksum, trailingByte] {
            assertStatusError(MdocStatusConstants.statusListDecompressionFailed, "\(lst)") {
                try self.reader.readStatus(compressedLst: lst, bitSize: 1, idx: 0)
            }
        }
    }

    func testChecksumIsCheckedEvenWhenTheIndexIsInTheFirstByte() {
        // zlib.compress(b"\xff" * 100, 9), with the last checksum byte changed.
        var compressed: [UInt8] = [0x78, 0xDA, 0xFB, 0xFF, 0x9F, 0xF6, 0x00, 0x00, 0xA7, 0xC7, 0x63, 0x9D]
        compressed[compressed.count - 1] ^= 0x01

        assertStatusError(MdocStatusConstants.statusListDecompressionFailed) {
            try self.reader.inflate(compressed, maxOutputBytes: 1)
        }
    }

    func testIndexThatWouldRequireMoreThanMaxInflatedBytesIsOutOfBounds() {
        let limitedReader = MdocStatusBitReader(maxInflatedBytes: 8)

        assertStatusError(MdocStatusConstants.statusListIndexOutOfBounds) {
            try limitedReader.readStatus(
                compressedLst: Support.zlibStored([UInt8](repeating: 0, count: 8)),
                bitSize: 1,
                idx: 64
            )
        }
    }

    func testReadsEveryIndexOfAPackedList() throws {
        let values = [0, 1, 2, 0, 2, 1, 1, 0, 2]
        let lst = Support.zlibStored(Support.packBits(2, values))
        let expected: [MdocCredentialStatus] = values.map { [.valid, .invalid, .suspended][$0] }

        for (idx, status) in expected.enumerated() {
            XCTAssertEqual(
                try reader.readStatus(compressedLst: lst, bitSize: 2, idx: Int64(idx)),
                status,
                "idx \(idx)"
            )
        }
    }

    private func read(_ bits: Int, _ values: [Int]) throws -> MdocCredentialStatus {
        try reader.readStatus(compressedLst: Support.zlibStored(Support.packBits(bits, values)), bitSize: bits, idx: 0)
    }

    private func assertStatusError<T>(
        _ errorCode: String,
        _ message: String = "",
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> T
    ) {
        XCTAssertThrowsError(try body(), message, file: file, line: line) { error in
            XCTAssertEqual((error as? MdocStatusCheckException)?.errorCode, errorCode, message, file: file, line: line)
        }
    }
}
