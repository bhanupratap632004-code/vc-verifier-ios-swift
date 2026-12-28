import Foundation
import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the signature, DS certificate, digest and docType cases of the Kotlin `MsoMdocVerifierTest`.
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

    func testRejectsAnInvalidCritOrALabelInBothHeaders() throws {
        let issuer = try defaultIssuer()
        let x5chain = CBOR.byteString(issuer.certificateDer)
        let es256 = CBOR.negativeInt(6)
        let withX5chain: [CBOR: CBOR] = [33: x5chain]
        var cases: [([CBOR: CBOR], [CBOR: CBOR])] = []
        // crit names kid (4), which this verifier does not process.
        let critKid: [CBOR: CBOR] = [1: es256, 2: [4], 4: .byteString([0x01])]
        cases.append((critKid, withX5chain))
        // crit is empty.
        let emptyCrit: [CBOR: CBOR] = [1: es256, 2: []]
        cases.append((emptyCrit, withX5chain))
        // crit names x5chain, which is not in the protected header.
        let critX5chain: [CBOR: CBOR] = [1: es256, 2: [33]]
        cases.append((critX5chain, withX5chain))
        // crit is in the unprotected header.
        let unprotectedCrit: [CBOR: CBOR] = [33: x5chain, 2: [1]]
        cases.append(([1: es256], unprotectedCrit))
        // alg is in both headers.
        let unprotectedAlg: [CBOR: CBOR] = [33: x5chain, 1: es256]
        cases.append(([1: es256], unprotectedAlg))
        for (protectedHeader, unprotectedHeader) in cases {
            let issuerAuth = try Signer.issuerAuth(
                mso: Signer.mso(signed: now - day),
                issuer: issuer,
                protectedHeader: CBOR.map(protectedHeader).encode(),
                unprotectedHeader: .map(unprotectedHeader)
            )
            XCTAssertThrowsError(
                try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth)),
                "\(protectedHeader) \(unprotectedHeader)"
            ) { error in
                XCTAssertEqual(
                    (error as? ValidationException)?.errorCode,
                    CredentialValidatorConstants.errorCodeInvalidProtectedHeader
                )
            }
        }
    }

    func testAcceptsCritNamingAProcessedProtectedLabel() throws {
        let issuer = try defaultIssuer()
        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: issuer,
            protectedHeader: CBOR.map([1: .negativeInt(6), 2: [1]]).encode()
        )

        XCTAssertTrue(try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth)))
    }

    func testRejectsARepeatedLabelInTheProtectedHeader() throws {
        let malformed = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMalformedProtectedHeader,
            errorCode: CredentialValidatorConstants.errorCodeInvalidProtectedHeader
        )
        // {1: -7, 1: -7}
        try assertGeneratedCredentialThrows(malformed, protectedHeader: [0xA2, 0x01, 0x26, 0x01, 0x26])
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

    func testReportsAnUnparsableCertificateOrUnprotectedHeaderAsAnEmptyChain() throws {
        // As in Kotlin develop (#306): the DS certificate is read during parse, and anything unusable is "absent".
        let emptyChain = SignatureVerificationException(
            message: "Error while doing COSE signature verification - certificate chain is empty"
        )
        let unparsableCertificate = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: try defaultIssuer(),
            unprotectedHeader: [.unsignedInt(33): .byteString([0x30, 0x03, 0x02, 0x01, 0x01])]
        )
        let unprotectedHeaderNotAMap = try fixtureWithIssuerAuth { issuerAuth in
            issuerAuth[1] = "header"
        }

        assertThrows(emptyChain) {
            _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: unparsableCertificate))
        }
        assertThrows(emptyChain) { _ = try verifier(at: fixtureNow).verify(credential: unprotectedHeaderNotAMap) }
    }

    func testIgnoresACertificateOnlyInTheProtectedHeader() throws {
        let issuer = try defaultIssuer()
        let protectedHeader: CBOR = [
            .unsignedInt(1): .negativeInt(6),
            .unsignedInt(33): .byteString(issuer.certificateDer),
        ]
        let issuerAuth = try Signer.issuerAuth(
            mso: Signer.mso(signed: now - day),
            issuer: issuer,
            protectedHeader: protectedHeader.encode(),
            unprotectedHeader: [:]
        )

        assertThrows(
            SignatureVerificationException(
                message: "Error while doing COSE signature verification - certificate chain is empty"
            )
        ) { _ = try verifier(at: now).verify(credential: Signer.credential(issuerAuth: issuerAuth)) }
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

    // MARK: valueDigests

    func testVerifiesMatchingDigestsAcrossNamespaces() throws {
        let namespaces = [
            Support.mdlNamespace: [
                Signer.item(digestId: 0, identifier: "family_name", value: "Doe"),
                Signer.item(digestId: 1, identifier: "given_name", value: "Jane"),
            ],
            "org.example.1": [Signer.item(digestId: 0, identifier: "member", value: true)],
        ]

        XCTAssertTrue(try verifier(at: now).verify(credential: try signedCredential(namespaces)))
    }

    func testVerifiesEverySupportedDigestAlgorithm() throws {
        let namespaces = [Support.mdlNamespace: [Signer.item(digestId: 7, identifier: "family_name", value: "Doe")]]
        for algorithm in ["SHA-256", "SHA-384", "SHA-512"] {
            XCTAssertTrue(
                try verifier(at: now).verify(credential: try signedCredential(namespaces, digestAlgorithm: algorithm)),
                algorithm
            )
        }
    }

    func testRejectsATamperedElementValueInAFixture() throws {
        let credential = try modifiedFixture("mdl-valid") { credential in
            var namespaces = try XCTUnwrap(credential["nameSpaces"]?.mapValue)
            var items = try XCTUnwrap(namespaces[.utf8String(Support.mdlNamespace)]?.arrayValue)
            var content = try XCTUnwrap(try CBOR.decode(try XCTUnwrap(items[0].encodedCborBytes))?.mapValue)
            content["elementValue"] = "Smith"
            items[0] = .tagged(.encodedCBORDataItem, .byteString(CBOR.map(content).encode()))
            namespaces[.utf8String(Support.mdlNamespace)] = .array(items)
            credential["nameSpaces"] = .map(namespaces)
        }

        assertThrows(LikelyTamperedException()) { _ = try verifier(at: fixtureNow).verify(credential: credential) }
    }

    func testRejectsAnItemWithoutADigestInTheMso() throws {
        let signedItem = Signer.item(digestId: 0, identifier: "family_name", value: "Doe")
        let addedItem = Signer.item(digestId: 1, identifier: "given_name", value: "Jane")
        let digests = try Signer.valueDigests([Support.mdlNamespace: [signedItem]])

        assertThrows(LikelyTamperedException()) {
            _ = try verifier(at: now).verify(
                credential: try signedCredential(
                    [Support.mdlNamespace: [signedItem, addedItem]], valueDigests: digests)
            )
        }
    }

    func testRejectsANamespaceWithoutDigestsInTheMso() throws {
        let mdlItems = [Signer.item(digestId: 0, identifier: "family_name", value: "Doe")]
        let digests = try Signer.valueDigests([Support.mdlNamespace: mdlItems])
        let extraNamespaces: [[CBOR]] = [[Signer.item(digestId: 0, identifier: "member", value: true)], []]

        for extraItems in extraNamespaces {
            let namespaces = [Support.mdlNamespace: mdlItems, "org.example.1": extraItems]
            assertThrows(LikelyTamperedException()) {
                _ = try verifier(at: now).verify(credential: try signedCredential(namespaces, valueDigests: digests))
            }
        }
    }

    func testRejectsAnUnsupportedDigestAlgorithm() throws {
        let namespaces = [Support.mdlNamespace: [Signer.item(digestId: 0, identifier: "family_name", value: "Doe")]]
        let digests = try Signer.valueDigests(namespaces)

        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDigestAlgorithm,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDigestAlgorithm
            )
        ) {
            _ = try verifier(at: now).verify(
                credential: try signedCredential(namespaces, valueDigests: digests, digestAlgorithm: "MD5")
            )
        }
    }

    func testRejectsMalformedValueDigests() throws {
        let namespaces = [Support.mdlNamespace: [Signer.item(digestId: 0, identifier: "family_name", value: "Doe")]]
        let malformed: [CBOR] = ["digests", [.utf8String(Support.mdlNamespace): "digests"]]

        for valueDigests in malformed {
            assertThrows(
                ValidationException(
                    errorMessage: CredentialValidatorConstants.errorMessageInvalidValueDigestsStructure,
                    errorCode: CredentialValidatorConstants.errorCodeInvalidMso
                )
            ) {
                _ = try verifier(at: now)
                    .verify(credential: try signedCredential(namespaces, valueDigests: valueDigests))
            }
        }
    }

    func testRejectsAMissingOrShortSalt() throws {
        let salts: [CBOR?] = [nil, .byteString([UInt8](repeating: 1, count: 15)), .utf8String("sixteen chars!!!")]
        for salt in salts {
            let item = Signer.item(digestId: 0, identifier: "family_name", value: "Doe", random: salt)
            assertThrows(
                ValidationException(
                    errorMessage: CredentialValidatorConstants.errorMessageInvalidDigestSalt,
                    errorCode: CredentialValidatorConstants.errorCodeInvalidDigestSalt
                )
            ) { _ = try verifier(at: now).verify(credential: try signedCredential([Support.mdlNamespace: [item]])) }
        }
    }

    func testRejectsADigestIdOutOfRange() throws {
        let item = Signer.item(digestId: .unsignedInt(1 << 31), identifier: "family_name", value: "Doe")

        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageDigestIdOutOfRange,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDigestId
            )
        ) { _ = try verifier(at: now).verify(credential: try signedCredential([Support.mdlNamespace: [item]])) }
    }

    func testRejectsDuplicateDigestIdsInANamespace() throws {
        let items = [
            Signer.item(digestId: 0, identifier: "family_name", value: "Doe"),
            Signer.item(digestId: 0, identifier: "given_name", value: "Jane"),
        ]

        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDigestId,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDigestId
            )
        ) { _ = try verifier(at: now).verify(credential: try signedCredential([Support.mdlNamespace: items])) }
    }

    func testRejectsDuplicateElementIdentifiersInANamespace() throws {
        let items = [
            Signer.item(digestId: 0, identifier: "family_name", value: "Doe"),
            Signer.item(digestId: 1, identifier: "family_name", value: "Roe"),
        ]

        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageDuplicateElementIdentifier,
                errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
            )
        ) { _ = try verifier(at: now).verify(credential: try signedCredential([Support.mdlNamespace: items])) }
    }

    func testHashesItemsExactlyAsReceived() throws {
        // The issuer encodes the item's bstr length with 2 bytes instead of 1. The digest must be over those bytes;
        // a re-encoding would use the shortest form.
        let item = Signer.item(digestId: 0, identifier: "family_name", value: "Doe")
        let content = try XCTUnwrap(item.encodedCborBytes)
        XCTAssertLessThan(content.count, 256)
        let asSent: [UInt8] = [0xD8, 0x18, 0x59, 0x00, UInt8(content.count)] + content

        for (digestedBytes, verifies) in [(asSent, true), (item.encode(), false)] {
            let digest = MsoMdocVerifier.digest(digestedBytes, algorithm: "SHA-256")
            let digests: CBOR = [.utf8String(Support.mdlNamespace): [0: .byteString(digest)]]
            let issuerAuth = try Signer.issuerAuth(
                mso: Signer.mso(signed: now - day, valueDigests: digests),
                issuer: try defaultIssuer()
            )
            let shortest = CBOR.map([
                "issuerAuth": .array(issuerAuth),
                "nameSpaces": [.utf8String(Support.mdlNamespace): [item]],
            ]).encode()
            let credential = Support.toBase64Url(try replacing(item.encode(), with: asSent, in: shortest))

            if verifies {
                XCTAssertTrue(try verifier(at: now).verify(credential: credential))
            } else {
                assertThrows(LikelyTamperedException()) { _ = try verifier(at: now).verify(credential: credential) }
            }
        }
    }

    // MARK: docType

    func testRejectsADocTypeThatDoesNotMatchTheMso() throws {
        let mismatch = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageDocTypeMismatch,
            errorCode: CredentialValidatorConstants.errorCodeInvalidDocType
        )
        let shapeB = try modifiedFixture("mdl-shape-b") { credential in
            credential["docType"] = "org.iso.18013.5.1.mDL.other"
        }
        let shapeC = try modifiedFixture("mdl-shape-c") { credential in
            var documents = try XCTUnwrap(credential["documents"]?.arrayValue)
            var document = try XCTUnwrap(documents[0].mapValue)
            document["docType"] = "org.iso.18013.5.1.mDL.other"
            documents[0] = .map(document)
            credential["documents"] = .array(documents)
        }

        for credential in [shapeB, shapeC] {
            assertThrows(mismatch) { _ = try verifier(at: fixtureNow).verify(credential: credential) }
        }
    }

    func testRejectsALegacyCredentialWithoutDocType() throws {
        let credential = try modifiedFixture("mdl-shape-b") { credential in
            credential["docType"] = nil
        }

        assertThrows(
            ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageMissingDocType,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDocType
            )
        ) { _ = try verifier(at: fixtureNow).verify(credential: credential) }
    }

    func testDoesNotCheckAnOuterDocTypeForShapeA() throws {
        // Shape A has no outer docType; an unrelated top-level docType key is ignored.
        let credential = try modifiedFixture("mdl-valid") { credential in
            credential["docType"] = "something.else"
        }

        XCTAssertTrue(try verifier(at: fixtureNow).verify(credential: credential))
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

    private func signedCredential(
        _ namespaces: [String: [CBOR]],
        valueDigests: CBOR? = nil,
        digestAlgorithm: String = "SHA-256"
    ) throws -> String {
        let digests = try valueDigests ?? Signer.valueDigests(namespaces, algorithm: digestAlgorithm)
        let mso = Signer.mso(signed: now - day, valueDigests: digests, digestAlgorithm: digestAlgorithm)
        let issuerAuth = try Signer.issuerAuth(mso: mso, issuer: try defaultIssuer())
        var namespaceMap: [CBOR: CBOR] = [:]
        for (namespace, items) in namespaces {
            namespaceMap[.utf8String(namespace)] = .array(items)
        }
        return Signer.credential(issuerAuth: issuerAuth, namespaces: .map(namespaceMap))
    }

    /// A fixture, decoded, changed by `change`, and encoded again.
    private func modifiedFixture(_ name: String, _ change: (inout [CBOR: CBOR]) throws -> Void) throws -> String {
        let bytes = try Base64Decoder().decodeFromBase64Url(try Support.fixture(name))
        var credential = try XCTUnwrap(try CBOR.decode([UInt8](bytes))?.mapValue)
        try change(&credential)
        return Support.toBase64Url(CBOR.map(credential).encode())
    }

    /// `bytes` with the single occurrence of `old` replaced by `new`.
    private func replacing(_ old: [UInt8], with new: [UInt8], in bytes: [UInt8]) throws -> [UInt8] {
        let starts = (0...(bytes.count - old.count)).filter { bytes[$0..<($0 + old.count)].elementsEqual(old) }
        XCTAssertEqual(starts.count, 1)
        let start = try XCTUnwrap(starts.first)
        return Array(bytes[..<start]) + new + Array(bytes[(start + old.count)...])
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
}
