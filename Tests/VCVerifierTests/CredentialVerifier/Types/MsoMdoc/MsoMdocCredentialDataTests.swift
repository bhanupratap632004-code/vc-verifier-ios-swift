import SwiftCBOR
import XCTest

@testable import VCVerifier

final class MsoMdocCredentialDataTests: XCTestCase {
    private typealias Support = MsoMdocTestSupport

    func testDecodesEveryItemOfTheValidFixture() throws {
        let parsed = try MsoMdocVerifiableCredential().parse(credential: try Support.fixture("mdl-valid"))

        let items = try decodeIssuerSignedItems(parsed.credentialData.issuerSigned.namespaces)

        XCTAssertEqual(items.count, 11)
        XCTAssertEqual(items.map(\.index), Array(0..<11))
        XCTAssertEqual(items.map(\.digestId), (0..<11).map { UInt64($0) })
        XCTAssertTrue(items.allSatisfy { $0.namespace == Support.mdlNamespace })
        XCTAssertEqual(
            items.map(\.elementIdentifier),
            [
                "family_name", "given_name", "birth_date", "issue_date", "expiry_date", "issuing_country",
                "issuing_authority", "document_number", "portrait", "driving_privileges", "un_distinguishing_sign",
            ]
        )
        XCTAssertTrue(items.allSatisfy { $0.random?.byteStringValue?.count == 16 })
        XCTAssertEqual(items.elementText("issuing_country", namespace: Support.mdlNamespace), "IN")
        XCTAssertEqual(items.elementText("family_name", namespace: Support.mdlNamespace), "Doe")
        XCTAssertNil(items.elementText("nationality", namespace: Support.mdlNamespace))
    }

    func testParseExtractsTheDocumentSignerCertificate() throws {
        for name in ["mdl-valid", "mdl-shape-b", "mdl-shape-c"] {
            let parsed = try MsoMdocVerifiableCredential().parse(credential: try Support.fixture(name))
            XCTAssertNotNil(parsed.credentialData.issuerCertificate, name)
        }
        let withoutCertificate = Support.buildLatestCredential(
            issuerAuth: Support.buildIssuerAuth(mso: Support.buildMso())
        )
        let parsed = try MsoMdocVerifiableCredential().parse(credential: withoutCertificate)
        XCTAssertNil(parsed.credentialData.issuerCertificate)
    }

    func testRejectsItemThatIsNotTag24() {
        let namespaces: [CBOR: CBOR] = [.utf8String(Support.mdlNamespace): .array([.byteString([0xA0])])]

        assertValidationException(
            message: CredentialValidatorConstants.errorMessageInvalidIssuerSignedItem,
            code: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
        ) {
            _ = try decodeIssuerSignedItems(namespaces)
        }
    }

    func testRejectsItemWhoseContentIsNotAMap() {
        let item: CBOR = .tagged(.encodedCBORDataItem, .byteString(CBOR.utf8String("text").encode()))
        let namespaces: [CBOR: CBOR] = [.utf8String(Support.mdlNamespace): .array([item])]

        assertValidationException(
            message: CredentialValidatorConstants.errorMessageInvalidIssuerSignedItemContent,
            code: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
        ) {
            _ = try decodeIssuerSignedItems(namespaces)
        }
    }

    func testRejectsItemWithoutTextElementIdentifier() {
        let namespaces: [CBOR: CBOR] = [.utf8String(Support.mdlNamespace): .array([Support.buildItem(identifier: 5)])]

        assertValidationException(
            message: CredentialValidatorConstants.errorMessageInvalidIssuerSignedItemContent,
            code: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
        ) {
            _ = try decodeIssuerSignedItems(namespaces)
        }
    }

    func testRejectsItemWithoutUnsignedDigestId() {
        let namespaces: [CBOR: CBOR] = [.utf8String(Support.mdlNamespace): .array([Support.buildItem(digestId: "0")])]

        assertValidationException(
            message: CredentialValidatorConstants.errorMessageMissingDigestId,
            code: CredentialValidatorConstants.errorCodeInvalidDigestId
        ) {
            _ = try decodeIssuerSignedItems(namespaces)
        }
    }

    func testRejectsNamespaceThatIsNotText() {
        let namespaces: [CBOR: CBOR] = [1: .array([Support.buildItem()])]

        assertValidationException(
            message: CredentialValidatorConstants.errorMessageInvalidValueDigests,
            code: CredentialValidatorConstants.errorCodeInvalidValueDigests
        ) {
            _ = try decodeIssuerSignedItems(namespaces)
        }
    }

    func testRejectsNamespaceThatIsNotAnArray() {
        let namespaces: [CBOR: CBOR] = [.utf8String(Support.mdlNamespace): Support.buildItem()]

        assertValidationException(
            message: CredentialValidatorConstants.errorMessageInvalidIssuerSignedItem,
            code: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
        ) {
            _ = try decodeIssuerSignedItems(namespaces)
        }
    }

    func testRequireSupportedDigestAlgorithm() throws {
        XCTAssertEqual(try requireSupportedDigestAlgorithm(["digestAlgorithm": "SHA-384"]), "SHA-384")
        for mso: [CBOR: CBOR] in [["digestAlgorithm": "MD5"], ["digestAlgorithm": 256], [:]] {
            assertValidationException(
                message: CredentialValidatorConstants.errorMessageInvalidDigestAlgorithm,
                code: CredentialValidatorConstants.errorCodeInvalidDigestAlgorithm
            ) {
                _ = try requireSupportedDigestAlgorithm(mso)
            }
        }
    }

    private func assertValidationException(
        message: String,
        code: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual(
                error as? ValidationException,
                ValidationException(errorMessage: message, errorCode: code),
                file: file,
                line: line
            )
        }
    }
}
