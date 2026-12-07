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

    func testValidatorMessagesMatchKotlin() {
        XCTAssertEqual(
            CredentialValidatorConstants.errorCurrentDateBeforeValidFrom,
            "Validation Error: The current date time is before the validFrom Date"
        )
        XCTAssertEqual(CredentialValidatorConstants.exceptionDuringValidation, "Exception during Validation: ")
    }
}
