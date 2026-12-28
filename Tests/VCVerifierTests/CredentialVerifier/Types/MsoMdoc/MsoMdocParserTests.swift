import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the parse() cases of the Kotlin `MsoMdocVerifiableCredentialTest`.
final class MsoMdocParserTests: XCTestCase {
    private typealias Support = MsoMdocTestSupport

    private let credentialParser = MsoMdocParser()

    // MARK: Structural variants

    func testParsesLatestStructureAndMarksIsLatestTrue() throws {
        let issuerAuth = Support.buildIssuerAuth(mso: Support.buildMso())
        let credential = Support.buildLatestCredential(issuerAuth: issuerAuth)

        let parsed = try credentialParser.parse(credential: credential)

        XCTAssertTrue(parsed.isLatest)
        XCTAssertEqual(parsed.credentialData.docType?.stringValue, Support.mdlDocType)
        XCTAssertEqual(CBOR.array(parsed.credentialData.issuerSigned.issuerAuth), issuerAuth)
        XCTAssertFalse(parsed.credentialData.mso.isEmpty)
    }

    func testParsesLegacyIssuerSignedStructureAndMarksIsLatestFalse() throws {
        let issuerAuth = Support.buildIssuerAuth(mso: Support.buildMso())
        let credential = Support.buildLegacyIssuerSignedCredential(issuerAuth: issuerAuth)

        let parsed = try credentialParser.parse(credential: credential)

        XCTAssertFalse(parsed.isLatest)
        XCTAssertEqual(parsed.credentialData.docType?.stringValue, Support.mdlDocType)
    }

    func testParsesLegacyDocumentsStructureAndMarksIsLatestFalse() throws {
        let issuerAuth = Support.buildIssuerAuth(mso: Support.buildMso())
        let credential = Support.buildLegacyDocumentsCredential(issuerAuth: issuerAuth)

        let parsed = try credentialParser.parse(credential: credential)

        XCTAssertFalse(parsed.isLatest)
        XCTAssertEqual(parsed.credentialData.docType?.stringValue, Support.mdlDocType)
    }

    func testDocTypeIsNilWhenAbsentFromMso() throws {
        let issuerAuth = Support.buildIssuerAuth(mso: Support.buildMso(docType: nil))
        let credential = Support.buildLatestCredential(issuerAuth: issuerAuth)

        XCTAssertNil(try credentialParser.parse(credential: credential).credentialData.docType)
    }

    func testThrowsWhenNoKnownStructureIsPresent() {
        let credential = Support.toBase64Url(CBOR.map(["foo": "bar"]).encode())

        assertUnknownException(message: "Invalid issuerSigned structure in mDoc") {
            _ = try credentialParser.parse(credential: credential)
        }
    }

    func testThrowsWhenIssuerAuthIsNotAnArray() {
        let credential = Support.toBase64Url(
            CBOR.map(["issuerAuth": "not-an-array", "nameSpaces": .map([:])]).encode())

        assertUnknownException(message: "Invalid IssuerAuth structure in mDoc") {
            _ = try credentialParser.parse(credential: credential)
        }
    }

    // MARK: Decoding failures

    func testThrowsWhenCredentialIsNotBase64Url() {
        XCTAssertThrowsError(try credentialParser.parse(credential: "not-valid-base64url!!!")) { error in
            let message = (error as? UnknownException)?.message ?? ""
            XCTAssertTrue(message.hasPrefix("Error on decoding base64Url encoded data"), message)
        }
    }

    func testThrowsWhenDecodedBytesAreNotCbor() {
        let credential = Support.toBase64Url([0xBB])

        XCTAssertThrowsError(try credentialParser.parse(credential: credential)) { error in
            let message = (error as? UnknownException)?.message ?? ""
            XCTAssertTrue(message.hasPrefix("Error on decoding CBOR encoded data"), message)
        }
    }

    // MARK: MSO payload

    func testRejectsUntaggedMsoPayloadInEveryShape() {
        let issuerAuth = Support.buildIssuerAuth(mso: Support.buildMso(), tagPayload: false)
        let credentials = [
            Support.buildLatestCredential(issuerAuth: issuerAuth),
            Support.buildLegacyIssuerSignedCredential(issuerAuth: issuerAuth),
            Support.buildLegacyDocumentsCredential(issuerAuth: issuerAuth),
        ]
        for credential in credentials {
            XCTAssertThrowsError(try credentialParser.parse(credential: credential)) { error in
                XCTAssertEqual(
                    error as? ValidationException,
                    ValidationException(
                        errorMessage: CredentialValidatorConstants.errorMessageMsoNotTagged,
                        errorCode: CredentialValidatorConstants.errorCodeInvalidMso
                    )
                )
            }
        }
    }

    func testRejectsCorruptIssuerAuthPayload() {
        let credential = Support.buildLatestCredential(issuerAuth: Support.buildIssuerAuth(mso: nil))

        XCTAssertThrowsError(try credentialParser.parse(credential: credential)) { error in
            XCTAssertEqual(
                error as? ValidationException,
                ValidationException(
                    errorMessage: "Invalid issuerAuth payload",
                    errorCode: CredentialValidatorConstants.errorCodeInvalidMso
                )
            )
        }
    }

    // MARK: Static fixtures

    func testParsesEveryFixtureShape() throws {
        let expectations = [
            ("mdl-valid", true),
            ("mdl-expired", true),
            ("mdl-missing-ds-eku", true),
            ("mdl-shape-b", false),
            ("mdl-shape-c", false),
        ]
        for (name, isLatest) in expectations {
            let parsed = try credentialParser.parse(credential: try Support.fixture(name))
            XCTAssertEqual(parsed.isLatest, isLatest, name)
            XCTAssertEqual(parsed.credentialData.docType?.stringValue, Support.mdlDocType, name)
            XCTAssertEqual(parsed.credentialData.mso.getOrNull("version")?.stringValue, "1.0", name)
        }
    }

    // MARK: MsoMdocVerifiableCredential.validate()

    func testValidateReportsGenericErrorForUndecodableCredential() {
        let status = MsoMdocVerifiableCredential().validate(credential: "not-valid-base64url!!!")

        XCTAssertEqual(status.validationErrorCode, CredentialValidatorConstants.errorCodeGeneric)
        XCTAssertTrue(
            status.validationMessage.hasPrefix(
                "Exception during Validation: Error while doing validation of credential - "
                    + "Error on decoding base64Url encoded data"
            ),
            status.validationMessage
        )
    }

    func testValidateReportsValidationExceptionCode() {
        let issuerAuth = Support.buildIssuerAuth(mso: Support.buildMso(), tagPayload: false)
        let status = MsoMdocVerifiableCredential().validate(
            credential: Support.buildLatestCredential(issuerAuth: issuerAuth)
        )

        XCTAssertEqual(status.validationErrorCode, CredentialValidatorConstants.errorCodeInvalidMso)
        XCTAssertEqual(status.validationMessage, CredentialValidatorConstants.errorMessageMsoNotTagged)
    }

    // MARK: Factory

    func testFactoryReturnsMsoMdocCredentialForMsoMdocFormat() {
        let credential = CredentialVerifierFactory().get(credentialFormat: .msoMdoc)

        XCTAssertTrue(credential is MsoMdocVerifiableCredential)
    }

    // MARK: Helpers

    private func assertUnknownException(
        message: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual((error as? UnknownException)?.message, message, file: file, line: line)
        }
    }
}
