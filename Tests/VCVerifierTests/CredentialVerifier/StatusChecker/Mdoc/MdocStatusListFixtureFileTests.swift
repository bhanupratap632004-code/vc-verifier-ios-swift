import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `MdocStatusListFixtureFileTest`: the Kotlin `mdoc_with_status` fixture checked against each
/// Kotlin status list CWT fixture, through `verifyAndGetCredentialStatus`.
final class MdocStatusListFixtureFileTests: XCTestCase {
    private typealias Support = MdocStatusTestSupport

    private let verifier = CredentialsVerifier(
        currentTime: { Date() },
        networkManager: StubURLProtocol.networkManager()
    )

    override func tearDown() {
        StubURLProtocol.reset()
        super.tearDown()
    }

    func testResourceValidCwtMapsToRevocationOnly() async throws {
        let result = try await verifyWith("statuslist_valid")

        XCTAssertTrue(result.verificationResult.verificationStatus)
        Support.assertRevocationOnlyPassing(result.credentialStatus)
    }

    func testResourceInvalidCwtMapsToInvalid() async throws {
        let result = try await verifyWith("statuslist_invalid")

        XCTAssertEqual(result.credentialStatus[Support.revocation]?.isValid, false)
    }

    func testResourceSuspendedCwtMapsToSuspended() async throws {
        let result = try await verifyWith("statuslist_suspended")

        XCTAssertEqual(result.credentialStatus[Support.suspension]?.isValid, false)
    }

    func testResourceBits2ValidCwtMapsToRevocationAndSuspension() async throws {
        let result = try await verifyWith("statuslist_bits2_valid")

        Support.assertPassingStatus(result.credentialStatus)
    }

    func testResourceBits2InvalidCwtMapsToInvalid() async throws {
        let result = try await verifyWith("statuslist_bits2_invalid")

        XCTAssertEqual(result.credentialStatus[Support.revocation]?.isValid, false)
    }

    func testResourceUnusedBits2ValueIsAnError() async throws {
        let result = try await verifyWith("statuslist_bits2_unused")

        Support.assertStatusError(result, .statusListMalformed)
    }

    func testResourceBits4CwtIsUnsupported() async throws {
        let result = try await verifyWith("statuslist_bits4")

        Support.assertStatusError(result, .statusProfileUnsupported)
    }

    func testResourceExpiredCwtIsExpired() async throws {
        let result = try await verifyWith("statuslist_expired")

        Support.assertStatusError(result, .statusListExpired)
    }

    func testResourceBadSignatureCwtFailsSignature() async throws {
        let result = try await verifyWith("statuslist_badsig")

        Support.assertStatusError(result, .statusListInvalidSignature)
    }

    func testResourceWrongSubCwtMismatchesUri() async throws {
        let result = try await verifyWith("statuslist_wrong_sub")

        Support.assertStatusError(result, .statusListUriMismatch)
    }

    private func verifyWith(_ cwtName: String) async throws -> CredentialVerificationSummary {
        StubURLProtocol.serve(try Support.cwtFixture(cwtName), at: Support.statusUri)
        let result = try await verifier.verifyAndGetCredentialStatus(
            credential: try Support.fixtureMdocWithStatus(),
            credentialFormat: .msoMdoc
        )
        XCTAssertTrue(result.verificationResult.verificationStatus, result.verificationResult.verificationMessage)
        return result
    }
}
