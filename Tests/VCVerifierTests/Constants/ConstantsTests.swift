import XCTest

@testable import VCVerifier

/// Error codes and messages must match the Kotlin library exactly.
final class ConstantsTests: XCTestCase {
    func testCredentialFormatWireValues() {
        XCTAssertEqual(CredentialFormat.fromValue("mso_mdoc"), .msoMdoc)
        XCTAssertEqual(CredentialFormat.msoMdoc.rawValue, "mso_mdoc")
        XCTAssertNil(CredentialFormat.fromValue("unknown"))
    }

    func testValidatorCodesMatchKotlin() {
        XCTAssertEqual(CredentialValidatorConstants.errorCodeVcExpired, "ERR_VC_EXPIRED")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeGeneric, "ERR_GENERIC")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidMso, "ERR_INVALID_MSO")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidDateMso, "ERR_INVALID_DATE_MSO")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidMsoDateFormat, "ERR_INVALID_MSO_DATE_FORMAT")
        XCTAssertEqual(
            CredentialValidatorConstants.errorCodeCurrentDateBeforeValidFrom,
            "ERR_VALID_FROM_IS_FUTURE_DATE"
        )
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidMdlElement, "ERR_INVALID_MDL_ELEMENT")
    }

    func testVerificationCodesMatchKotlin() {
        XCTAssertEqual(CredentialValidatorConstants.errorCodeLikelyTampered, "ERR_LIKELY_TAMPERED")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeMissingAlg, "ERR_MISSING_ALG")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidAlg, "ERR_INVALID_ALG")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidX5cCertValidity, "ERR_INVALID_X5C_CERT_VALIDITY")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidDocType, "ERR_INVALID_DOC_TYPE")
        XCTAssertEqual(CredentialValidatorConstants.errorCodeInvalidDigestSalt, "ERR_INVALID_DIGEST_SALT")
        XCTAssertEqual(CredentialVerifierConstants.errorCodeVerificationFailed, "ERR_SIGNATURE_VERIFICATION_FAILED")
        XCTAssertEqual(CredentialVerifierConstants.exceptionDuringVerification, "Exception during Verification: ")
    }

    func testLikelyTamperedExceptionDefaultsMatchKotlin() {
        let exception = LikelyTamperedException()
        XCTAssertEqual(exception.errorCode, "ERR_LIKELY_TAMPERED")
        XCTAssertEqual(
            exception.errorMessage,
            "Credential data does not match the issuer-signed digests and is likely tampered"
        )
        XCTAssertEqual(errorMessage(of: exception), exception.errorMessage)
        XCTAssertEqual(errorMessage(of: SignatureVerificationException(message: "bad")), "bad")
    }

    func testValidatorMessagesMatchKotlin() {
        XCTAssertEqual(
            CredentialValidatorConstants.errorCurrentDateBeforeValidFrom,
            "Validation Error: The current date time is before the validFrom Date"
        )
        XCTAssertEqual(CredentialValidatorConstants.exceptionDuringValidation, "Exception during Validation: ")
    }
}
