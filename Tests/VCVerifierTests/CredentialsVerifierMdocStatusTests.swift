import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `CredentialsVerifierMdocStatusTest`: mDoc verification plus the IETF Token Status List check,
/// through the public entry point, with the status list served by `StubURLProtocol`.
final class CredentialsVerifierMdocStatusTests: XCTestCase {
    private typealias Support = MdocStatusTestSupport

    private let verifier = CredentialsVerifier(
        currentTime: { Date() },
        networkManager: StubURLProtocol.networkManager()
    )

    override func tearDown() {
        StubURLProtocol.reset()
        super.tearDown()
    }

    func testValidMdocPlusValidCwtReturnsCryptoOkAndValidStatus() async throws {
        let result = try await verifyWith(try validCwt())

        XCTAssertTrue(result.verificationResult.verificationStatus)
        Support.assertRevocationOnlyPassing(result.credentialStatus)
    }

    func testSameMdocPlusInvalidCwtReturnsCryptoOkAndRevocation() async throws {
        let result = try await verifyWith(try invalidCwt())

        XCTAssertTrue(result.verificationResult.verificationStatus)
        XCTAssertEqual(result.credentialStatus[Support.revocation], CredentialStatusResult(isValid: false, error: nil))
    }

    func testSameMdocPlusSuspendedCwtBits2ReturnsCryptoOkAndSuspension() async throws {
        let result = try await verifyWith(try suspendedCwt())

        XCTAssertTrue(result.verificationResult.verificationStatus)
        XCTAssertEqual(result.credentialStatus[Support.suspension], CredentialStatusResult(isValid: false, error: nil))
    }

    func testBits2Value0IsValid() async throws {
        let result = try await verifyWith(try Support.statusListCwt(bits: 2, values: [0]))

        Support.assertPassingStatus(result.credentialStatus)
    }

    func testBits2Value1IsInvalid() async throws {
        let result = try await verifyWith(try Support.statusListCwt(bits: 2, values: [1]))

        XCTAssertEqual(result.credentialStatus[Support.revocation]?.isValid, false)
    }

    func testBits2Value3IsAnErrorAndNotValid() async throws {
        let result = try await verifyWith(try Support.statusListCwt(bits: 2, values: [3]))

        XCTAssertTrue(result.verificationResult.verificationStatus)
        Support.assertStatusError(result, .statusListMalformed)
    }

    func testBits4IsStatusProfileUnsupported() async throws {
        let result = try await verifyWith(try Support.statusListCwt(bits: 4, values: [0]))

        Support.assertStatusError(result, .statusProfileUnsupported)
    }

    func testExpiredMdocPlusValidCwtStaysCryptographicallyValidAndStillChecksStatus() async throws {
        StubURLProtocol.serve(try validCwt(), at: Support.statusUri)

        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocExpired(),
            credentialFormat: .msoMdoc
        )

        XCTAssertTrue(result.verificationResult.verificationStatus)
        XCTAssertEqual(result.verificationResult.verificationErrorCode, CredentialValidatorConstants.errorCodeVcExpired)
        Support.assertRevocationOnlyPassing(result.credentialStatus)
        XCTAssertEqual(StubURLProtocol.requests.count, 1)
    }

    func testNoStatusListSkipsStatusCheckAndNeverFetchesStatusList() async throws {
        StubURLProtocol.serve(try validCwt(), at: Support.statusUri)

        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocNoStatus(),
            credentialFormat: .msoMdoc
        )

        XCTAssertTrue(result.verificationResult.verificationStatus)
        XCTAssertTrue(result.credentialStatus.isEmpty)
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testStatusListHttpFailureReturnsStatusListFetchFailed() async throws {
        StubURLProtocol.handler = { _ in .http(statusCode: 404, body: []) }

        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc
        )

        XCTAssertTrue(result.verificationResult.verificationStatus)
        Support.assertStatusError(result, .statusListFetchFailed)
        XCTAssertEqual(
            result.credentialStatus[Support.revocation]?.error?.errorMessage,
            "Failed to retrieve status list"
        )
    }

    func testBadSignatureReturnsMatchingErrorAndStatusIsNotValid() async throws {
        let result = try await verifyWith(try Support.statusListCwt(bits: 1, values: [0], corruptSignature: true))

        XCTAssertTrue(result.verificationResult.verificationStatus)
        Support.assertStatusError(result, .statusListInvalidSignature)
    }

    func testWrongSubReturnsMatchingErrorAndStatusIsNotValid() async throws {
        let result = try await verifyWith(
            try Support.statusListCwt(bits: 1, values: [0], uri: Support.wrongStatusUri)
        )

        Support.assertStatusError(result, .statusListUriMismatch)
    }

    func testExpiredCwtReturnsMatchingErrorAndStatusIsNotValid() async throws {
        let result = try await verifyWith(try Support.statusListCwt(bits: 1, values: [0], exp: Support.expiredExp))

        Support.assertStatusError(result, .statusListExpired)
    }

    func testIdxOutOfRangeReturnsMatchingErrorAndStatusIsNotValid() async throws {
        let result = try await verifyWith(try Support.emptyListCwt())

        Support.assertStatusError(result, .statusListIndexOutOfBounds)
    }

    func testMissingX5chainReturnsStatusListUntrustedIssuer() async throws {
        let result = try await verifyWith(try Support.statusListCwt(bits: 1, values: [0], includeX5chain: false))

        Support.assertStatusError(result, .statusListUntrustedIssuer)
    }

    func testCwtSignedByAnUnrelatedKeyIsUntrusted() async throws {
        let attacker = try Support.makeKeyMaterial(subject: "Attacker", issuedBy: nil)

        let result = try await verifyWith(try Support.statusListCwt(bits: 1, values: [0], keyMaterial: attacker))

        Support.assertStatusError(result, .statusListUntrustedIssuer)
    }

    func testMsoMdocCheckStatusReadsStatusListInsteadOfThrowing() async throws {
        StubURLProtocol.serve(try validCwt(), at: Support.statusUri)
        let credential = try Support.mdocWithStatus()

        let status = await MsoMdocVerifiableCredential(networkManager: StubURLProtocol.networkManager())
            .checkStatus(credential: credential, statusPurposes: nil)

        Support.assertRevocationOnlyPassing(status)
    }

    func testCheckStatusDoesNotFetchWhenIssuerAuthX5chainDoesNotMatchTheSignature() async throws {
        StubURLProtocol.serve(try validCwt(), at: Support.statusUri)
        let attacker = try Support.makeKeyMaterial(subject: "Attacker", issuedBy: nil)
        let tampered = try Support.mdocWithStatus(certificateDer: attacker.certificateDer)

        let status = await MsoMdocVerifiableCredential(networkManager: StubURLProtocol.networkManager())
            .checkStatus(credential: tampered, statusPurposes: nil)

        XCTAssertEqual(status[Support.revocation]?.error?.errorCode, .statusListUntrustedIssuer)
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testStatusPurposeListKeepsOnlyTheRequestedMdocPurposes() async throws {
        StubURLProtocol.serve(try Support.statusListCwt(bits: 2, values: [0]), at: Support.statusUri)

        let revocationOnly = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc,
            statusPurposeList: ["revocation"]
        )
        let suspensionOnly = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc,
            statusPurposeList: ["SUSPENSION"]
        )

        Support.assertRevocationOnlyPassing(revocationOnly.credentialStatus)
        XCTAssertEqual(Set(suspensionOnly.credentialStatus.keys), [Support.suspension])
        XCTAssertEqual(suspensionOnly.credentialStatus[Support.suspension]?.isValid, true)
    }

    func testOneBitListOmitsSuspensionEvenWhenSuspensionIsRequested() async throws {
        StubURLProtocol.serve(try validCwt(), at: Support.statusUri)

        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc,
            statusPurposeList: [Support.suspension]
        )

        XCTAssertTrue(result.credentialStatus.isEmpty)
    }

    func testRevokedMdocRequestedAsSuspensionHasNoSuspensionEntry() async throws {
        StubURLProtocol.serve(try invalidCwt(), at: Support.statusUri)

        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc,
            statusPurposeList: [Support.suspension]
        )

        XCTAssertTrue(result.credentialStatus.isEmpty)
    }

    func testStatusFailureIsReturnedOnlyForTheRequestedPurpose() async throws {
        StubURLProtocol.handler = { _ in .http(statusCode: 404, body: []) }

        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc,
            statusPurposeList: [Support.revocation]
        )

        XCTAssertEqual(Set(result.credentialStatus.keys), [Support.revocation])
        let status = try XCTUnwrap(result.credentialStatus[Support.revocation])
        XCTAssertFalse(status.isValid)
        XCTAssertEqual(status.error?.errorCode, .statusListFetchFailed)
    }

    func testExistingVerifyCredentialFormatPathIsUnchangedForGeneratedMdoc() throws {
        let verificationResult = verifier.verify(credential: try Support.mdocWithStatus(), credentialFormat: .msoMdoc)

        XCTAssertTrue(verificationResult.verificationStatus)
        XCTAssertEqual(verificationResult.verificationErrorCode, "")
    }

    // MARK: Beyond the Kotlin tests

    func testStatusIsNotCheckedWhenVerificationFails() async throws {
        StubURLProtocol.serve(try validCwt(), at: Support.statusUri)
        let attacker = try Support.makeKeyMaterial(subject: "Attacker", issuedBy: nil)

        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(certificateDer: attacker.certificateDer),
            credentialFormat: .msoMdoc
        )

        XCTAssertFalse(result.verificationResult.verificationStatus)
        XCTAssertTrue(result.credentialStatus.isEmpty)
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testGetCredentialStatusFetchesTheMsoUriWithTheStatusListAcceptHeader() async throws {
        StubURLProtocol.serve(try validCwt(), at: Support.statusUri)

        let status = try await verifier.getCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc
        )

        Support.assertRevocationOnlyPassing(status)
        let request = try XCTUnwrap(StubURLProtocol.requests.first)
        XCTAssertEqual(StubURLProtocol.requests.count, 1)
        XCTAssertEqual(request.url?.absoluteString, Support.statusUri)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), MdocStatusConstants.statusListTyp)
    }

    func testMalformedStatusPointerIsReportedWithoutFetching() async throws {
        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(uri: " "),
            credentialFormat: .msoMdoc
        )

        XCTAssertTrue(result.verificationResult.verificationStatus)
        Support.assertStatusError(result, .statusReferenceMalformed)
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testUndecodableCredentialIsReportedAsAMalformedStatusReference() async throws {
        let status = try await verifier.getCredentialStatus(credential: "not-an-mdoc", credentialFormat: .msoMdoc)

        XCTAssertEqual(status[Support.revocation]?.error?.errorCode, .statusReferenceMalformed)
        XCTAssertEqual(
            status[Support.revocation]?.error?.errorMessage.hasPrefix("Failed to read MSO status pointer: "),
            true
        )
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testStatusListIsCheckedWithTheVerifierClock() async throws {
        let notActiveUntil: UInt64 = 1_767_225_600  // 2026-01-01
        StubURLProtocol.serve(
            try Support.statusListCwt(bits: 1, values: [0], nbf: notActiveUntil),
            at: Support.statusUri
        )
        let verifierIn2025 = CredentialsVerifier(
            currentTime: { Date(timeIntervalSince1970: 1_750_000_000) },
            networkManager: StubURLProtocol.networkManager()
        )

        let result = try await verifierIn2025.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc
        )
        let status = try await verifierIn2025.getCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc
        )

        XCTAssertTrue(result.verificationResult.verificationStatus)
        Support.assertStatusError(result, .statusListNotActive)
        XCTAssertEqual(status[Support.revocation]?.error?.errorCode, .statusListNotActive)
    }

    func testFormatsWithoutStatusCheckingThrowUnsupportedOperation() async throws {
        struct NoStatusCredential: VerifiableCredential {
            func validate(credential: String) -> ValidationStatus {
                ValidationStatus(validationMessage: "", validationErrorCode: "")
            }

            func verify(credential: String) throws -> Bool {
                true
            }
        }

        do {
            _ = try await NoStatusCredential().checkStatus(credential: "", statusPurposes: nil)
            XCTFail("Expected UnsupportedOperationException")
        } catch {
            XCTAssertTrue(error is UnsupportedOperationException)
        }
    }

    // MARK: Helpers

    private func verifyWith(_ cwt: [UInt8]) async throws -> CredentialVerificationSummary {
        StubURLProtocol.serve(cwt, at: Support.statusUri)
        return try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.mdocWithStatus(),
            credentialFormat: .msoMdoc
        )
    }

    private func validCwt() throws -> [UInt8] {
        try Support.statusListCwt(bits: 1, values: [0])
    }

    private func invalidCwt() throws -> [UInt8] {
        try Support.statusListCwt(bits: 1, values: [1])
    }

    private func suspendedCwt() throws -> [UInt8] {
        try Support.statusListCwt(bits: 2, values: [2])
    }
}
