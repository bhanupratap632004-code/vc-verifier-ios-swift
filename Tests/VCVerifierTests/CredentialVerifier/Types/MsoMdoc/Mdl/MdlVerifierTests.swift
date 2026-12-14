import Foundation
import SwiftCBOR
import X509
import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `MdlVerifierTest`. Runs through `MsoMdocVerifier`, so each credential is signed and digested
/// and only the mDL checks decide the result.
final class MdlVerifierTests: XCTestCase {
    private typealias Support = MsoMdocTestSupport
    private typealias Signer = MsoMdocTestSigner

    private let day: TimeInterval = 86_400
    private let now = Date(timeIntervalSince1970: 1_780_000_000)
    /// Inside the fixtures' DS certificates and after their `signed` dates.
    private let fixtureNow = Date(timeIntervalSince1970: 1_796_083_200)  // 2026-12-01T00:00:00Z

    private var invalidKeyUsage: ValidationException {
        ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertKeyUsage,
            errorCode: CredentialValidatorConstants.errorCodeInvalidDsCertKeyUsage
        )
    }

    private var invalidEku: ValidationException {
        ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertEku,
            errorCode: CredentialValidatorConstants.errorCodeInvalidDsCertEku
        )
    }

    private var invalidCountry: ValidationException {
        ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidIssuingCountry,
            errorCode: CredentialValidatorConstants.errorCodeInvalidIssuingCountry
        )
    }

    private var invalidJurisdiction: ValidationException {
        ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidIssuingJurisdiction,
            errorCode: CredentialValidatorConstants.errorCodeInvalidIssuingJurisdiction
        )
    }

    // MARK: DS certificate profile (strict mDL profile)

    func testAcceptsTheMdlDsCertificateProfile() throws {
        XCTAssertTrue(try verify(profile: Signer.DsProfile()))
    }

    func testRejectsAMissingNonCriticalOrWrongKeyUsageInStrictMode() throws {
        var missing = Signer.DsProfile()
        missing.keyUsage = nil
        var nonCritical = Signer.DsProfile()
        nonCritical.keyUsageCritical = false
        var noDigitalSignature = Signer.DsProfile()
        noDigitalSignature.keyUsage = KeyUsage(keyCertSign: true)

        for profile in [missing, nonCritical, noDigitalSignature] {
            assertThrows(invalidKeyUsage) { _ = try verify(profile: profile) }
        }
    }

    func testRejectsAMissingNonCriticalOrWrongEkuInStrictMode() throws {
        var missing = Signer.DsProfile()
        missing.extendedKeyUsages = nil
        var nonCritical = Signer.DsProfile()
        nonCritical.extendedKeyUsageCritical = false
        var otherUsage = Signer.DsProfile()
        otherUsage.extendedKeyUsages = [.serverAuth]

        for profile in [missing, nonCritical, otherUsage] {
            assertThrows(invalidEku) { _ = try verify(profile: profile) }
        }
    }

    func testAcceptsTheMdlEkuAmongOtherUsages() throws {
        var profile = Signer.DsProfile()
        profile.extendedKeyUsages = [.serverAuth, MdlVerifier.mdlDsUsage]

        XCTAssertTrue(try verify(profile: profile))
    }

    func testSkipsTheDsCertificateProfileInRelaxedMode() throws {
        XCTAssertTrue(try verify(profile: .none, strict: false))
    }

    func testMatchesTheMdlEkuConstant() {
        XCTAssertEqual(MdlVerifier.mdlDsUsage.description, MdlConstants.mdlDsEku)
    }

    func testRejectsTheKotlinMissingEkuFixtureOnlyInStrictMode() throws {
        let credential = try Support.fixture("mdl-missing-ds-eku")

        assertThrows(invalidEku) { _ = try verifier(at: fixtureNow).verify(credential: credential) }
        XCTAssertTrue(try verifier(at: fixtureNow, strict: false).verify(credential: credential))
    }

    // MARK: issuing_country

    func testAcceptsAnIssuingCountryMatchingTheDsCertificate() throws {
        XCTAssertTrue(try verify(elements: [("issuing_country", "IN")]))
    }

    func testRejectsAnIssuingCountryNotMatchingTheDsCertificate() throws {
        // A disclosed "" must still match.
        for country: CBOR in ["US", "in", ""] {
            assertThrows(invalidCountry) { _ = try verify(elements: [("issuing_country", country)]) }
        }
    }

    func testRejectsAnIssuingCountryWhenTheDsCertificateHasNoCountry() throws {
        assertThrows(invalidCountry) { _ = try verify(elements: [("issuing_country", "IN")], country: nil) }
    }

    func testSkipsTheCountryCheckWhenIssuingCountryIsNotDisclosed() throws {
        XCTAssertTrue(try verify(elements: [("family_name", "Doe")], country: "US"))
    }

    func testChecksIssuingCountryInRelaxedModeToo() throws {
        assertThrows(invalidCountry) { _ = try verify(elements: [("issuing_country", "US")], strict: false) }
    }

    // MARK: issuing_jurisdiction

    func testAcceptsAnIssuingJurisdictionMatchingTheDsCertificate() throws {
        XCTAssertTrue(try verify(elements: [("issuing_jurisdiction", "KA")]))
    }

    func testRejectsAnIssuingJurisdictionNotMatchingTheDsCertificate() throws {
        assertThrows(invalidJurisdiction) { _ = try verify(elements: [("issuing_jurisdiction", "MH")]) }
    }

    func testSkipsTheJurisdictionCheckWhenTheDsCertificateHasNoState() throws {
        XCTAssertTrue(try verify(elements: [("issuing_jurisdiction", "MH")], state: nil))
    }

    // MARK: docType selection

    func testRunsTheMdlChecksOnlyForTheMdlDocType() throws {
        let item = Signer.item(digestId: 0, identifier: "issuing_country", value: "US")
        let namespaces = [Support.mdlNamespace: [item]]
        let issuer = try Signer.makeIssuer(
            notValidBefore: now - 30 * day,
            notValidAfter: now + 365 * day,
            profile: .none
        )
        let mso = Signer.mso(
            signed: now - day,
            docType: "org.example.document",
            valueDigests: try Signer.valueDigests(namespaces)
        )
        let credential = Signer.credential(
            issuerAuth: try Signer.issuerAuth(mso: mso, issuer: issuer),
            namespaces: [.utf8String(Support.mdlNamespace): [item]]
        )

        XCTAssertTrue(try verifier(at: now).verify(credential: credential))
    }

    // MARK: Helpers

    private func verifier(at instant: Date, strict: Bool = true) -> MsoMdocVerifier {
        MsoMdocVerifier(options: MsoMdocVerificationOptions(strictMdlProfile: strict, currentTime: { instant }))
    }

    /// Verifies an mDL with `elements` in the mDL namespace, signed by a DS certificate with the given profile and
    /// subject C / ST.
    private func verify(
        elements: [(String, CBOR)] = [],
        profile: Signer.DsProfile = Signer.DsProfile(),
        country: String? = "IN",
        state: String? = "KA",
        strict: Bool = true
    ) throws -> Bool {
        let items = elements.enumerated().map { index, element in
            Signer.item(digestId: .unsignedInt(UInt64(index)), identifier: element.0, value: element.1)
        }
        let namespaces = [Support.mdlNamespace: items]
        let issuer = try Signer.makeIssuer(
            notValidBefore: now - 30 * day,
            notValidAfter: now + 365 * day,
            country: country,
            state: state,
            profile: profile
        )
        let mso = Signer.mso(signed: now - day, valueDigests: try Signer.valueDigests(namespaces))
        let credential = Signer.credential(
            issuerAuth: try Signer.issuerAuth(mso: mso, issuer: issuer),
            namespaces: [.utf8String(Support.mdlNamespace): .array(items)]
        )
        return try verifier(at: now, strict: strict).verify(credential: credential)
    }

    private func assertThrows<E: Error & Equatable>(
        _ expected: E,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual(error as? E, expected, "\(error)", file: file, line: line)
        }
    }
}
