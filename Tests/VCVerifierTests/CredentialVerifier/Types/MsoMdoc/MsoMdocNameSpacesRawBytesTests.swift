import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `MsoMdocNameSpacesRawBytesTest`.
final class MsoMdocNameSpacesRawBytesTests: XCTestCase {
    private typealias Support = MsoMdocTestSupport

    func testCapturesItemsForShapeA() throws {
        // Build item "a" once: the SwiftCBOR fork doesn't sort map keys, so encoding the item's map twice can give
        // different bytes.
        let itemA = taggedItem("a")
        let credential = issuerSigned([.utf8String(Support.mdlNamespace): [itemA, taggedItem("b")]])

        let raw = try MsoMdocNameSpacesRawBytes.extract(credential.encode())

        XCTAssertEqual(try identifiers(of: raw), ["a", "b"])
        XCTAssertEqual(raw[Support.mdlNamespace]?.first, itemA.encode())
    }

    func testCapturesItemsForShapeB() throws {
        let credential: CBOR = [
            "docType": .utf8String(Support.mdlDocType),
            "issuerSigned": issuerSigned(nameSpaces("a")),
        ]

        XCTAssertEqual(try identifiers(of: try MsoMdocNameSpacesRawBytes.extract(credential.encode())), ["a"])
    }

    func testCapturesDocumentZeroForShapeCWithTwoDocuments() throws {
        let credential: CBOR = ["documents": [document("first"), document("second", "third")]]

        XCTAssertEqual(try identifiers(of: try MsoMdocNameSpacesRawBytes.extract(credential.encode())), ["first"])
    }

    func testPrefersShapeCWhenInputMixesDocumentsAndTopLevelNameSpaces() throws {
        // Matches parse, which checks documents first.
        let credential: CBOR = [
            "nameSpaces": nameSpaces("latest"),
            "issuerAuth": [],
            "documents": [["issuerSigned": issuerSigned(nameSpaces("documents"))]],
        ]

        XCTAssertEqual(try identifiers(of: try MsoMdocNameSpacesRawBytes.extract(credential.encode())), ["documents"])
    }

    func testRejectsIndefiniteLengthArrays() {
        // { "nameSpaces": { ns: [_ item ] } }
        let bytes: [UInt8] =
            [0xA1] + CBOR.utf8String("nameSpaces").encode()
            + [0xA1] + CBOR.utf8String(Support.mdlNamespace).encode()
            + [0x9F] + taggedItem("a").encode() + [0xFF]

        XCTAssertThrowsError(try MsoMdocNameSpacesRawBytes.extract(bytes)) { error in
            guard case .invalid = error as? CborByteScanner.ScanError else {
                return XCTFail("\(error)")
            }
        }
    }

    func testParseMapsScannerFailureToInvalidIssuerSignedItem() throws {
        // The valid fixture with its nameSpaces array re-written with indefinite length: SwiftCBOR accepts it,
        // the raw-bytes scanner deliberately does not.
        let definite = try fixtureBytes("mdl-valid")
        let namespaceKey = CBOR.utf8String(Support.mdlNamespace).encode()
        // Last occurrence: the same text is also a valueDigests key inside the MSO. nameSpaces is the last entry of
        // this shape A credential, so the array runs to the end of the data.
        let arrayHeaderIndex = try XCTUnwrap(lastIndex(of: namespaceKey, in: definite)) + namespaceKey.count
        XCTAssertEqual(definite[arrayHeaderIndex], 0x8B)  // array(11)
        let indefinite =
            Array(definite[..<arrayHeaderIndex]) + [0x9F] + Array(definite[(arrayHeaderIndex + 1)...]) + [0xFF]

        XCTAssertNoThrow(try CBOR.decode(indefinite))
        XCTAssertThrowsError(try MsoMdocVerifiableCredential().parse(credential: Support.toBase64Url(indefinite))) {
            error in
            XCTAssertEqual(
                error as? ValidationException,
                ValidationException(
                    errorMessage: CredentialValidatorConstants.errorMessageInvalidNameSpacesEncoding,
                    errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
                )
            )
        }
    }

    func testRejectsEveryTruncationCleanly() {
        let bytes = issuerSigned(nameSpaces("a", "b")).encode()
        for length in 0..<bytes.count {
            XCTAssertThrowsError(try MsoMdocNameSpacesRawBytes.extract(Array(bytes[..<length])), "\(length)") {
                error in
                XCTAssertTrue(error is CborByteScanner.ScanError, "truncated at \(length): \(error)")
            }
        }
    }

    func testDoesNotPreAllocateFromAnUntrustedArrayLength() {
        // { "nameSpaces": { ns: array(2^31-1) } } with no items.
        let bytes: [UInt8] =
            [0xA1] + CBOR.utf8String("nameSpaces").encode()
            + [0xA1] + CBOR.utf8String(Support.mdlNamespace).encode()
            + [0x9A, 0x7F, 0xFF, 0xFF, 0xFF]

        XCTAssertThrowsError(try MsoMdocNameSpacesRawBytes.extract(bytes)) { error in
            XCTAssertEqual(error as? CborByteScanner.ScanError, .unexpectedEnd)
        }
    }

    func testSkipsNonTextKeysTheSameWayLookupsIgnoreThem() throws {
        let credential: CBOR = [
            "issuerAuth": [],
            "nameSpaces": [.utf8String(Support.mdlNamespace): [taggedItem("a")], 1: [taggedItem("x")]],
            7: "ignored",
        ]

        let raw = try MsoMdocNameSpacesRawBytes.extract(credential.encode())

        XCTAssertEqual(Set(raw.keys), [Support.mdlNamespace])
        XCTAssertEqual(try identifiers(of: raw), ["a"])
    }

    func testResolvesDuplicateNamespaceKeysLikeSwiftCbor() throws {
        // { "nameSpaces": { ns: [a], ns: [b, c] } } built by hand (the encoder cannot write duplicate keys).
        let namespaceKey = CBOR.utf8String(Support.mdlNamespace).encode()
        let bytes: [UInt8] =
            [0xA1] + CBOR.utf8String("nameSpaces").encode() + [0xA2]
            + namespaceKey + [0x81] + taggedItem("a").encode()
            + namespaceKey + [0x82] + taggedItem("b").encode() + taggedItem("c").encode()

        let decoded = try XCTUnwrap(try CBOR.decode(bytes))
        let decodedItems = decoded.getOrNull("nameSpaces")?.getOrNull(Support.mdlNamespace)?.arrayValue
        let raw = try MsoMdocNameSpacesRawBytes.extract(bytes)

        XCTAssertEqual(raw[Support.mdlNamespace]?.count, decodedItems?.count)
        XCTAssertEqual(try identifiers(of: raw), ["b", "c"])
    }

    // MARK: parse

    func testParseCapturesTheItemBytesOfTheValidFixture() throws {
        let parsed = try MsoMdocVerifiableCredential().parse(credential: try Support.fixture("mdl-valid"))
        let issuerSigned = parsed.credentialData.issuerSigned

        let captured = try XCTUnwrap(issuerSigned.encodedNameSpaceItems[Support.mdlNamespace])
        let decodedItems = try XCTUnwrap(issuerSigned.namespaces[.utf8String(Support.mdlNamespace)]?.arrayValue)
        XCTAssertEqual(captured.count, 11)
        // The fixture uses shortest encodings, so each item re-encodes to its received bytes.
        XCTAssertEqual(captured, decodedItems.map { $0.encode() })
    }

    func testParseSkipsTheCaptureWhenNotRequested() throws {
        let parsed = try MsoMdocVerifiableCredential()
            .parse(credential: try Support.fixture("mdl-valid"), captureRawNameSpaces: false)

        XCTAssertTrue(parsed.credentialData.issuerSigned.encodedNameSpaceItems.isEmpty)
    }

    func testParseCapturesEveryFixtureShape() throws {
        for name in ["mdl-valid", "mdl-shape-b", "mdl-shape-c", "mdl-expired", "mdl-missing-ds-eku"] {
            let parsed = try MsoMdocVerifiableCredential().parse(credential: try Support.fixture(name))
            let issuerSigned = parsed.credentialData.issuerSigned
            let decodedCount = issuerSigned.namespaces[.utf8String(Support.mdlNamespace)]?.arrayValue?.count
            XCTAssertNotNil(decodedCount, name)
            XCTAssertEqual(issuerSigned.encodedNameSpaceItems[Support.mdlNamespace]?.count, decodedCount, name)
        }
    }

    // MARK: Helpers

    private func taggedItem(_ identifier: String) -> CBOR {
        let inner: CBOR = ["digestID": 0, "elementIdentifier": .utf8String(identifier)]
        return .tagged(.encodedCBORDataItem, .byteString(inner.encode()))
    }

    private func nameSpaces(_ identifiers: String...) -> CBOR {
        [.utf8String(Support.mdlNamespace): .array(identifiers.map(taggedItem))]
    }

    private func issuerSigned(_ namespaces: CBOR) -> CBOR {
        ["issuerAuth": [], "nameSpaces": namespaces]
    }

    private func document(_ identifiers: String...) -> CBOR {
        let namespaces: CBOR = [.utf8String(Support.mdlNamespace): .array(identifiers.map(taggedItem))]
        return ["docType": .utf8String(Support.mdlDocType), "issuerSigned": issuerSigned(namespaces)]
    }

    private func identifiers(of raw: [String: [[UInt8]]]) throws -> [String] {
        try XCTUnwrap(raw[Support.mdlNamespace]).map { bytes in
            let tagged = try XCTUnwrap(try CBOR.decode(bytes))
            let inner = try XCTUnwrap(try CBOR.decode(try XCTUnwrap(tagged.encodedCborBytes)))
            return try XCTUnwrap(inner.getOrNull("elementIdentifier")?.stringValue)
        }
    }

    private func fixtureBytes(_ name: String) throws -> [UInt8] {
        [UInt8](try Base64Decoder().decodeFromBase64Url(try Support.fixture(name)))
    }

    private func lastIndex(of needle: [UInt8], in haystack: [UInt8]) -> Int? {
        guard needle.count <= haystack.count else {
            return nil
        }
        return stride(from: haystack.count - needle.count, through: 0, by: -1).first { start in
            haystack[start..<(start + needle.count)].elementsEqual(needle)
        }
    }
}
