import XCTest

@testable import VCVerifier

final class MdocStatusResultsTests: XCTestCase {
    private let revocation = MdocStatusConstants.statusPurposeRevocation
    private let suspension = MdocStatusConstants.statusPurposeSuspension
    private let passing = CredentialStatusResult(isValid: true, error: nil)

    func testValidWithOneBitReportsRevocationOnly() {
        XCTAssertEqual(MdocStatusResults.statusResult(status: .valid, bits: 1), [revocation: passing])
    }

    func testValidWithTwoBitsReportsRevocationAndSuspension() {
        XCTAssertEqual(
            MdocStatusResults.statusResult(status: .valid, bits: 2),
            [revocation: passing, suspension: passing]
        )
    }

    func testInvalidFailsRevocationWithoutAnError() {
        for bits in [1, 2] {
            XCTAssertEqual(
                MdocStatusResults.statusResult(status: .invalid, bits: bits),
                [revocation: CredentialStatusResult(isValid: false, error: nil)]
            )
        }
    }

    func testSuspendedFailsSuspensionWithoutAnError() {
        XCTAssertEqual(
            MdocStatusResults.statusResult(status: .suspended, bits: 2),
            [suspension: CredentialStatusResult(isValid: false, error: nil)]
        )
    }

    func testFailureGivesTheSameErrorForBothPurposes() {
        let results = MdocStatusResults.failure(
            errorCode: MdocStatusConstants.statusListExpired,
            errorMessage: "Status list CWT has expired"
        )

        let expected = CredentialStatusResult(
            isValid: false,
            error: StatusCheckException(errorMessage: "Status list CWT has expired", errorCode: .statusListExpired)
        )
        XCTAssertEqual(results, [revocation: expected, suspension: expected])
    }

    func testFailureFallsBackToTheCodeAsMessageAndToUnknownError() {
        let missingMessage = MdocStatusResults.failure(
            errorCode: MdocStatusConstants.statusListMalformed,
            errorMessage: nil
        )
        XCTAssertEqual(
            missingMessage[revocation]?.error,
            StatusCheckException(errorMessage: "STATUS_LIST_MALFORMED", errorCode: .statusListMalformed)
        )

        let unknownCode = MdocStatusResults.failure(errorCode: "NOT_A_STATUS_CODE", errorMessage: "boom")
        XCTAssertEqual(unknownCode[revocation]?.error?.errorCode, .unknownError)
    }

    func testFilterKeepsRequestedPurposesCaseInsensitively() {
        let results = [revocation: passing, suspension: passing]

        XCTAssertEqual(
            MdocStatusResults.filterByRequestedPurposes(results, statusPurposes: ["REVOCATION"]),
            [revocation: passing]
        )
        XCTAssertEqual(MdocStatusResults.filterByRequestedPurposes(results, statusPurposes: ["other"]), [:])
    }

    func testFilterKeepsEverythingWhenNoPurposesAreRequested() {
        let results = [revocation: passing, suspension: passing]

        XCTAssertEqual(MdocStatusResults.filterByRequestedPurposes(results, statusPurposes: nil), results)
        XCTAssertEqual(MdocStatusResults.filterByRequestedPurposes(results, statusPurposes: []), results)
    }

    func testErrorCodesMatchTheKotlinNames() {
        let constants = [
            MdocStatusConstants.statusReferenceMalformed, MdocStatusConstants.statusListFetchFailed,
            MdocStatusConstants.statusListInvalidSignature, MdocStatusConstants.statusListUntrustedIssuer,
            MdocStatusConstants.statusListUriMismatch, MdocStatusConstants.statusListExpired,
            MdocStatusConstants.statusListNotActive, MdocStatusConstants.statusListMalformed,
            MdocStatusConstants.statusListDecompressionFailed, MdocStatusConstants.statusListIndexOutOfBounds,
            MdocStatusConstants.statusProfileUnsupported,
        ]
        for constant in constants {
            XCTAssertEqual(StatusCheckErrorCode(rawValue: constant)?.rawValue, constant)
        }
        XCTAssertEqual(StatusCheckErrorCode.allCases.count, constants.count + 1)  // + UNKNOWN_ERROR
    }
}
