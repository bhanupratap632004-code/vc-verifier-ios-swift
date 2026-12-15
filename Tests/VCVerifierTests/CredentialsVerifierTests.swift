import Foundation
import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the mso_mdoc cases of the Kotlin `CredentialsVerifierTest`: validation, then verification, through the
/// public entry point.
final class CredentialsVerifierTests: XCTestCase {
    private typealias Support = MsoMdocTestSupport
    private typealias Signer = MsoMdocTestSigner

    private let day: TimeInterval = 86_400
    /// After the valid fixtures' validFrom (2026-11-16) and after the expired fixture's validUntil (2026-11-15).
    private let fixtureNow = Date(timeIntervalSince1970: 1_796_083_200)  // 2026-12-01T00:00:00Z
    private let now = Date(timeIntervalSince1970: 1_780_000_000)

    // MARK: Valid and expired

    func testVerifiesEveryValidFixtureShape() throws {
        for name in ["mdl-valid", "mdl-shape-b", "mdl-shape-c"] {
            XCTAssertEqual(
                verifier(at: fixtureNow).verify(credential: try Support.fixture(name), credentialFormat: .msoMdoc),
                VerificationResult(verificationStatus: true, verificationMessage: "", verificationErrorCode: ""),
                name
            )
        }
    }

    func testReportsAGenuineExpiredCredentialAsVerifiedWithTheExpiryCode() throws {
        let result = verifier(at: fixtureNow)
            .verify(credential: try Support.fixture("mdl-expired"), credentialFormat: .msoMdoc)

        XCTAssertEqual(
            result,
            VerificationResult(
                verificationStatus: true,
                verificationMessage: CredentialValidatorConstants.errorMessageVcExpired,
                verificationErrorCode: CredentialValidatorConstants.errorCodeVcExpired
            )
        )
    }

    // MARK: Validation failures

    func testReturnsTheValidationErrorWithoutVerifying() {
        let result = verifier(at: fixtureNow).verify(credential: "not-valid-base64url!!!", credentialFormat: .msoMdoc)

        XCTAssertFalse(result.verificationStatus)
        XCTAssertEqual(result.verificationErrorCode, CredentialValidatorConstants.errorCodeGeneric)
        XCTAssertTrue(result.verificationMessage.hasPrefix("Exception during Validation: "), result.verificationMessage)
    }

    func testReportsMissingMandatoryElementsOfTheKotlinMissingEkuFixtureInBothProfiles() throws {
        // The fixture discloses all of its 4 mDL digests, so the mandatory elements apply in either profile.
        for strict in [true, false] {
            let result = verifier(at: fixtureNow).verify(
                credential: try Support.fixture("mdl-missing-ds-eku"),
                credentialFormat: .msoMdoc,
                mdocStrictProfile: strict
            )
            XCTAssertEqual(
                result,
                VerificationResult(
                    verificationStatus: false,
                    verificationMessage: CredentialValidatorConstants.errorMessageMissingMdlMandatoryElement,
                    verificationErrorCode: CredentialValidatorConstants.errorCodeInvalidMdlElement
                ),
                "strict: \(strict)"
            )
        }
    }

    // MARK: Verification failures

    func testReportsATamperedCredentialAsLikelyTampered() throws {
        let result = verifier(at: fixtureNow)
            .verify(credential: try tamperedFixture("mdl-valid"), credentialFormat: .msoMdoc)

        XCTAssertEqual(result, likelyTampered)
    }

    func testReportsTamperingOverExpiry() throws {
        let result = verifier(at: fixtureNow)
            .verify(credential: try tamperedFixture("mdl-expired"), credentialFormat: .msoMdoc)

        XCTAssertEqual(result, likelyTampered)
    }

    func testReportsASignatureFailureOverExpiry() throws {
        for name in ["mdl-valid", "mdl-expired"] {
            let result = verifier(at: fixtureNow)
                .verify(credential: try badSignatureFixture(name), credentialFormat: .msoMdoc)

            XCTAssertEqual(
                result,
                VerificationResult(
                    verificationStatus: false,
                    verificationMessage: CredentialVerifierConstants.exceptionDuringVerification
                        + "Error while doing COSE signature verification with algorithm - EC",
                    verificationErrorCode: CredentialVerifierConstants.errorCodeVerificationFailed
                ),
                name
            )
        }
    }

    func testReportsAVerificationValidationExceptionWithItsOwnCode() throws {
        // Passes validation; the DS certificate (2024-01-01 to 2036-01-01) is not valid on 2036-06-02, and the MSO
        // validity check would report expiry, which verification overrides.
        let after2036 = Date(timeIntervalSince1970: 2_095_977_600)  // 2036-06-02
        let result = verifier(at: after2036)
            .verify(credential: try Support.fixture("mdl-valid"), credentialFormat: .msoMdoc)

        XCTAssertEqual(
            result,
            VerificationResult(
                verificationStatus: false,
                verificationMessage: CredentialValidatorConstants.errorMessageInvalidDsCertValidity,
                verificationErrorCode: CredentialValidatorConstants.errorCodeInvalidX5cCertValidity
            )
        )
    }

    // MARK: mdocStrictProfile

    func testRelaxedProfileSkipsOnlyTheDsCertificateKeyUsageAndEku() throws {
        // A selectively disclosed mDL (digest 1 is not disclosed), signed by a DS certificate without KeyUsage/EKU.
        let item = Signer.item(digestId: 0, identifier: "family_name", value: "Doe")
        let undisclosed = Signer.item(digestId: 1, identifier: "given_name", value: "Jane")
        let issuer = try Signer.makeIssuer(
            notValidBefore: now - 30 * day,
            notValidAfter: now + 365 * day,
            profile: .none
        )
        let mso = Signer.mso(
            signed: now - day,
            valueDigests: try Signer.valueDigests([Support.mdlNamespace: [item, undisclosed]]),
            validFrom: now - day,
            validUntil: now + 300 * day
        )
        let credential = Signer.credential(
            issuerAuth: try Signer.issuerAuth(mso: mso, issuer: issuer),
            namespaces: [.utf8String(Support.mdlNamespace): [item]]
        )

        XCTAssertEqual(
            verifier(at: now).verify(credential: credential, credentialFormat: .msoMdoc, mdocStrictProfile: false),
            VerificationResult(verificationStatus: true, verificationMessage: "", verificationErrorCode: "")
        )
        // Default (relaxed, as in Kotlin) and explicit relaxed pass; strict rejects the DS certificate.
        XCTAssertEqual(
            verifier(at: now).verify(credential: credential, credentialFormat: .msoMdoc),
            VerificationResult(verificationStatus: true, verificationMessage: "", verificationErrorCode: "")
        )
        XCTAssertEqual(
            verifier(at: now).verify(credential: credential, credentialFormat: .msoMdoc, mdocStrictProfile: true),
            VerificationResult(
                verificationStatus: false,
                verificationMessage: CredentialValidatorConstants.errorMessageInvalidDsCertKeyUsage,
                verificationErrorCode: CredentialValidatorConstants.errorCodeInvalidDsCertKeyUsage
            )
        )
    }

    func testPublicInitializerUsesTheSystemClock() throws {
        // The valid fixture's validFrom is 2026-11-16, so it verifies on any date until its DS certificate expires.
        let credential = try Support.fixture("mdl-valid")
        let result = CredentialsVerifier().verify(credential: credential, credentialFormat: .msoMdoc)

        XCTAssertTrue(result.verificationStatus, "\(result)")
    }

    // MARK: Helpers

    private var likelyTampered: VerificationResult {
        VerificationResult(
            verificationStatus: false,
            verificationMessage: CredentialValidatorConstants.errorMessageLikelyTampered,
            verificationErrorCode: CredentialValidatorConstants.errorCodeLikelyTampered
        )
    }

    private func verifier(at instant: Date) -> CredentialsVerifier {
        CredentialsVerifier(currentTime: { instant })
    }

    /// A shape A fixture with family_name changed to "Smith" after signing.
    private func tamperedFixture(_ name: String) throws -> String {
        try modifiedFixture(name) { credential in
            var namespaces = try XCTUnwrap(credential["nameSpaces"]?.mapValue)
            var items = try XCTUnwrap(namespaces[.utf8String(Support.mdlNamespace)]?.arrayValue)
            var content = try XCTUnwrap(try CBOR.decode(try XCTUnwrap(items[0].encodedCborBytes))?.mapValue)
            content["elementValue"] = "Smith"
            items[0] = .tagged(.encodedCBORDataItem, .byteString(CBOR.map(content).encode()))
            namespaces[.utf8String(Support.mdlNamespace)] = .array(items)
            credential["nameSpaces"] = .map(namespaces)
        }
    }

    /// A shape A fixture with one signature byte flipped.
    private func badSignatureFixture(_ name: String) throws -> String {
        try modifiedFixture(name) { credential in
            var issuerAuth = try XCTUnwrap(credential["issuerAuth"]?.arrayValue)
            var signature = try XCTUnwrap(issuerAuth[3].byteStringValue)
            signature[10] ^= 0x01
            issuerAuth[3] = .byteString(signature)
            credential["issuerAuth"] = .array(issuerAuth)
        }
    }

    private func modifiedFixture(_ name: String, _ change: (inout [CBOR: CBOR]) throws -> Void) throws -> String {
        let bytes = try Base64Decoder().decodeFromBase64Url(try Support.fixture(name))
        var credential = try XCTUnwrap(try CBOR.decode([UInt8](bytes))?.mapValue)
        try change(&credential)
        return Support.toBase64Url(CBOR.map(credential).encode())
    }
}
