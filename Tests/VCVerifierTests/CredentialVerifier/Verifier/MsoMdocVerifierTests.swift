import Foundation
import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the signature and DS certificate cases of the Kotlin `MsoMdocVerifierTest`.
final class MsoMdocVerifierTests: XCTestCase {
    private typealias Support = MsoMdocTestSupport
    private typealias Signer = MsoMdocTestSigner

    private let day: TimeInterval = 86_400
    /// Inside the fixtures' DS certificate (2024-01-01 to 2036-01-01) and after their `signed` dates.
    private let fixtureNow = Date(timeIntervalSince1970: 1_796_083_200)  // 2026-12-01T00:00:00Z
    /// "Now" for the generated credentials.
    private let now = Date(timeIntervalSince1970: 1_780_000_000)

    // MARK: Valid credentials

    func testVerifiesEveryFixtureShape() throws {
        for name in ["mdl-valid", "mdl-shape-b", "mdl-shape-c", "mdl-expired"] {
            XCTAssertTrue(try verifier(at: fixtureNow).verify(credential: try Support.fixture(name)), name)
        }
    }

    func testVerifiesAReEncodedFixture() throws {
        XCTAssertTrue(try verifier(at: fixtureNow).verify(credential: try fixtureWithIssuerAuth { _ in }))
    }

    func testVerifiesAGeneratedCredential() throws {
        let issuer = try defaultIssuer()

        XCTAssertTrue(try verifier(at: now).verify(credential: try credential(issuer: issuer)))
    }

    func testAcceptsX5chainAsAnArrayOfCertificates() throws {
        let issuer = try defaultIssuer()
        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: issuer,
            unprotectedHeader: [.unsignedInt(33): [.byteString(issuer.certificateDer), .byteString([0x30])]]
        )

        XCTAssertTrue(try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth)))
    }

    // MARK: COSE signature

    func testRejectsATamperedSignature() throws {
        let credential = try fixtureWithIssuerAuth { issuerAuth in
            guard case .byteString(var signature) = issuerAuth[3] else {
                return
            }
            signature[10] ^= 0x01
            issuerAuth[3] = .byteString(signature)
        }

        assertSignatureFails { _ = try verifier(at: fixtureNow).verify(credential: credential) }
    }

    func testRejectsAPayloadThatWasNotSigned() throws {
        let issuer = try defaultIssuer()
        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: issuer,
            signedPayloadMso: Signer.mso(signed: now - 2 * day)
        )

        assertSignatureFails {
            _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth))
        }
    }

    func testRejectsASignatureByAKeyOtherThanTheDsCertificate() throws {
        let issuer = try defaultIssuer()
        let otherIssuer = try defaultIssuer()
        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: otherIssuer,
            unprotectedHeader: [.unsignedInt(33): .byteString(issuer.certificateDer)]
        )

        assertSignatureFails {
            _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth))
        }
    }

    // MARK: Protected header

    func testRejectsAProtectedHeaderWithoutAlg() throws {
        let missingAlg = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMissingAlg,
            errorCode: CredentialValidatorConstants.errorCodeMissingAlg
        )
        // {} encoded, zero-length, and a header with only kid (4).
        for header: [UInt8] in [[0xA0], [], [0xA1, 0x04, 0x41, 0x01]] {
            try assertGeneratedCredentialThrows(missingAlg, protectedHeader: header)
        }
    }

    func testRejectsAnAlgOtherThanEs256() throws {
        let invalidAlg = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidMsoAlg,
            errorCode: CredentialValidatorConstants.errorCodeInvalidAlg
        )
        let headers: [CBOR] = [
            [.unsignedInt(1): .negativeInt(34)],  // ES384 (-35)
            [.unsignedInt(1): .negativeInt(7)],  // -8 (EdDSA)
            [.unsignedInt(1): .unsignedInt(7)],  // +7
            [.unsignedInt(1): .unsignedInt(UInt64.max - 6)],  // 2^64 - 7
            [.unsignedInt(1): "ES256"],
        ]
        for header in headers {
            try assertGeneratedCredentialThrows(invalidAlg, protectedHeader: header.encode())
        }
    }

    func testRejectsAMalformedProtectedHeader() throws {
        let malformed = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMalformedProtectedHeader,
            errorCode: CredentialValidatorConstants.errorCodeInvalidProtectedHeader
        )
        // Undecodable bytes, and a header that is not a map.
        for header: [UInt8] in [[0xBB], [0x81, 0x26]] {
            try assertGeneratedCredentialThrows(malformed, protectedHeader: header)
        }

        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: try defaultIssuer(),
            protectedHeaderItem: [.unsignedInt(1): .negativeInt(6)]
        )
        assertThrows(malformed) {
            _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth))
        }
    }

    // MARK: x5chain

    func testRejectsAMissingOrEmptyX5chain() throws {
        let emptyChain = SignatureVerificationException(
            message: "Error while doing COSE signature verification - certificate chain is empty"
        )
        let unprotectedHeaders: [CBOR] = [
            [:],
            [.unsignedInt(33): []],
            [.unsignedInt(33): "certificate"],
            [.unsignedInt(33): ["certificate"]],
            [.utf8String("33"): .byteString([0x30])],
        ]
        for unprotectedHeader in unprotectedHeaders {
            let issuerAuth = try Signer.issuerAuth(
                mso: Signer.mso(signed: now - day),
                issuer: try defaultIssuer(),
                unprotectedHeader: unprotectedHeader
            )
            assertThrows(emptyChain) {
                _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth))
            }
        }
    }

    func testReportsAnUnparsableCertificateAsUnknown() throws {
        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: try defaultIssuer(),
            unprotectedHeader: [.unsignedInt(33): .byteString([0x30, 0x03, 0x02, 0x01, 0x01])]
        )

        assertUnknown(prefix: "Error while doing verification of credential - ") {
            _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth))
        }
    }

    func testReportsAnUnprotectedHeaderThatIsNotAMapAsUnknown() throws {
        let credential = try fixtureWithIssuerAuth { issuerAuth in
            issuerAuth[1] = "header"
        }

        assertThrows(
            UnknownException(
                message: "Error while doing verification of credential - Invalid unprotected header in issuerAuth"
            )
        ) { _ = try verifier(at: fixtureNow).verify(credential: credential) }
    }

    // MARK: DS certificate validity

    func testRejectsADsCertificateOutsideItsValidity() throws {
        let invalidValidity = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertValidity,
            errorCode: CredentialValidatorConstants.errorCodeInvalidX5cCertValidity
        )
        let notYetValid = Date(timeIntervalSince1970: 1_703_980_800)  // 2023-12-31
        let expired = Date(timeIntervalSince1970: 2_082_844_800)  // 2036-01-02

        for instant in [notYetValid, expired] {
            assertThrows(invalidValidity) {
                _ = try verifier(at: instant).verify(credential: try Support.fixture("mdl-valid"))
            }
        }
    }

    func testAllowsThreeSecondsOfClockSkewOnTheDsCertificate() throws {
        let withinSkew = try Signer.makeIssuer(notValidBefore: now + 2, notValidAfter: now + 365 * day)
        let beyondSkew = try Signer.makeIssuer(notValidBefore: now + 4, notValidAfter: now + 365 * day)

        XCTAssertTrue(try verifier(at: now).verify(credential: try credential(issuer: withinSkew, signed: now + 2)))
        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertValidity,
                errorCode: CredentialValidatorConstants.errorCodeInvalidX5cCertValidity
            )
        ) { _ = try verifier(at: now).verify(credential: try credential(issuer: beyondSkew, signed: now + 4)) }
    }

    func testRejectsADsCertificateKeyThatIsNotP256() throws {
        let p384Issuer = try Signer.makeIssuer(
            notValidBefore: now - 30 * day,
            notValidAfter: now + 365 * day,
            useP384: true
        )

        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertKeyForAlg,
                errorCode: CredentialValidatorConstants.errorCodeInvalidAlg
            )
        ) { _ = try verifier(at: now).verify(credential: try credential(issuer: p384Issuer)) }
    }

    // MARK: signed vs DS certificate

    func testRejectsASignedDateOutsideTheDsCertificateValidity() throws {
        let issuer = try Signer.makeIssuer(notValidBefore: now - day, notValidAfter: now + day)
        let outside = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedOutsideDsCert,
            errorCode: CredentialValidatorConstants.errorCodeInvalidSignedOutsideDsCert
        )

        for signed in [now - 2 * day, now + 2 * day] {
            assertThrows(outside) {
                _ = try verifier(at: now).verify(credential: try credential(issuer: issuer, signed: signed))
            }
        }
        XCTAssertTrue(try verifier(at: now).verify(credential: try credential(issuer: issuer, signed: now - day)))
    }

    func testRejectsAMissingOrUnparsableSignedDate() throws {
        let issuer = try defaultIssuer()
        let missing = try Signer.issuerAuth(mso: Signer.mso(signed: nil), issuer: issuer)
        var unparsableMso = try XCTUnwrap(Signer.mso(signed: now).mapValue)
        unparsableMso["validityInfo"] = ["signed": .tagged(.standardDateTimeString, "not a date")]
        let unparsable = try Signer.issuerAuth(mso: .map(unparsableMso), issuer: issuer)

        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageMissingSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
            )
        ) { _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: missing)) }
        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
            )
        ) { _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: unparsable)) }
    }

    // MARK: Helpers

    private func verifier(at instant: Date) -> MsoMdocVerifier {
        MsoMdocVerifier(options: MsoMdocVerificationOptions(currentTime: { instant }))
    }

    private func defaultIssuer() throws -> Signer.Issuer {
        try Signer.makeIssuer(notValidBefore: now - 30 * day, notValidAfter: now + 365 * day)
    }

    private func credential(issuer: Signer.Issuer, signed: Date? = nil) throws -> String {
        let issuerAuth = try Signer.issuerAuth(mso: Signer.mso(signed: signed ?? now - day), issuer: issuer)
        return Signer.credential(issuerAuth: issuerAuth)
    }

    private func assertGeneratedCredentialThrows(
        _ expected: ValidationException,
        protectedHeader: [UInt8],
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: try defaultIssuer(),
            protectedHeader: protectedHeader
        )
        assertThrows(expected, file: file, line: line) {
            _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth))
        }
    }

    /// The valid shape A fixture, decoded, with its issuerAuth changed by `change`, and encoded again.
    private func fixtureWithIssuerAuth(_ change: (inout [CBOR]) -> Void) throws -> String {
        let bytes = try Base64Decoder().decodeFromBase64Url(try Support.fixture("mdl-valid"))
        var credential = try XCTUnwrap(try CBOR.decode([UInt8](bytes))?.mapValue)
        var issuerAuth = try XCTUnwrap(credential["issuerAuth"]?.arrayValue)
        change(&issuerAuth)
        credential["issuerAuth"] = .array(issuerAuth)
        return Support.toBase64Url(CBOR.map(credential).encode())
    }

    private func assertSignatureFails(file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> Void) {
        assertThrows(
            SignatureVerificationException(
                message: "Error while doing COSE signature verification with algorithm - EC"
            ),
            file: file,
            line: line,
            body
        )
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

    private func assertUnknown(
        prefix: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            let message = (error as? UnknownException)?.message ?? "\(error)"
            XCTAssertTrue(message.hasPrefix(prefix), message, file: file, line: line)
        }
    }
}
