import Foundation
import SwiftCBOR
import X509
import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `MdocStatusListCwtValidatorTest`, plus the Kotlin status list fixture files.
final class MdocStatusListCwtValidatorTests: XCTestCase {
    private typealias Support = MdocStatusTestSupport

    private let validator = MdocStatusListCwtValidator()
    private let issuerCertificate = Support.issuer.certificate

    func testValidCwtReturnsBitsLstAndTtl() throws {
        let validated = try validate(try Support.statusListCwt(bits: 1, values: [0]))

        XCTAssertEqual(validated.bits, 1)
        XCTAssertEqual(validated.compressedLst, Support.zlibStored(Support.packBits(1, [0])))
        XCTAssertEqual(validated.ttlSeconds, Int64(Support.ttlSeconds))
    }

    func testTtlIsNotTreatedAsExpiry() throws {
        let validated = try validate(try Support.statusListCwt(bits: 1, values: [0], ttlSeconds: 1))

        XCTAssertEqual(validated.ttlSeconds, 1)
    }

    func testZeroTtlIsMalformed() {
        assertStatusError(MdocStatusConstants.statusListMalformed) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], ttlSeconds: 0))
        }
    }

    func testMissingTtlIsAllowed() throws {
        let validated = try validate(try Support.statusListCwt(bits: 1, values: [0], ttlSeconds: nil))

        XCTAssertNil(validated.ttlSeconds)
    }

    func testWrongTypIsMalformed() {
        assertStatusError(MdocStatusConstants.statusListMalformed) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], typ: "application/cwt"))
        }
    }

    func testMissingTypOrAlgIsMalformed() throws {
        let protectedHeaders: [[CBOR: CBOR]] = [
            [.unsignedInt(1): .negativeInt(6)],
            [.unsignedInt(16): .utf8String(MdocStatusConstants.statusListTyp)],
        ]
        for protectedHeader in protectedHeaders {
            let cwt = try withCoseSign1(try Support.statusListCwt(bits: 1, values: [0])) {
                $0[0] = .byteString(CBOR.map(protectedHeader).encode())
            }
            assertStatusError(MdocStatusConstants.statusListMalformed) { try self.validate(cwt) }
        }
    }

    func testDeeplyNestedCborIsMalformed() {
        let nested = [UInt8](repeating: 0x81, count: 50_000) + [0x00]

        assertStatusError(MdocStatusConstants.statusListMalformed) { try self.validate(nested) }
    }

    func testNotCborOrNotACoseSign1IsMalformed() throws {
        let valid = try Support.statusListCwt(bits: 1, values: [0])
        let untaggedArray = try withCoseSign1(valid) { _ in }.dropFirst()  // drops the 0xD2 tag 18 byte
        let threeItems = try withCoseSign1(valid) { $0.removeLast() }
        let textPayload = try withCoseSign1(valid) { $0[2] = "claims" }
        let textProtected = try withCoseSign1(valid) { $0[0] = "header" }
        let cases: [[UInt8]] = [[], [0xFF], Array(untaggedArray), threeItems, textPayload, textProtected]
        for cwt in cases {
            assertStatusError(MdocStatusConstants.statusListMalformed, "\(cwt.prefix(4))") { try self.validate(cwt) }
        }
    }

    func testInvalidCritOrALabelInBothHeadersIsMalformed() throws {
        let valid = try Support.statusListCwt(bits: 1, values: [0])
        let typ = CBOR.utf8String(MdocStatusConstants.statusListTyp)
        let critKid: [CBOR: CBOR] = [1: .negativeInt(6), 16: typ, 2: [4], 4: .byteString([0x01])]
        let typInBoth = try withCoseSign1(valid) {
            var unprotectedHeader = $0[1].mapValue ?? [:]
            unprotectedHeader[16] = typ
            $0[1] = .map(unprotectedHeader)
        }
        let unknownCritical = try withCoseSign1(valid) { $0[0] = .byteString(CBOR.map(critKid).encode()) }
        for cwt in [typInBoth, unknownCritical] {
            assertStatusError(MdocStatusConstants.statusListMalformed) { try self.validate(cwt) }
        }
    }

    func testRepeatedKeysAreMalformed() throws {
        let valid = try Support.statusListCwt(bits: 1, values: [0])
        // Protected header {1: -7, 1: -7}, and claims {2: "x", 2: "y"}.
        let repeatedHeaderLabel = try withCoseSign1(valid) { $0[0] = .byteString([0xA2, 0x01, 0x26, 0x01, 0x26]) }
        let repeatedClaim = try withCoseSign1(valid) {
            $0[2] = .byteString([0xA2, 0x02, 0x61, 0x78, 0x02, 0x61, 0x79])
        }
        for cwt in [repeatedHeaderLabel, repeatedClaim] {
            assertStatusError(MdocStatusConstants.statusListMalformed) { try self.validate(cwt) }
        }
    }

    func testUntaggedCwtIsMalformed() {
        assertStatusError(MdocStatusConstants.statusListMalformed) {
            try self.validate(try Support.signCwt(claims: [:], tag: 0))
        }
    }

    func testBadSignatureFails() {
        assertStatusError(MdocStatusConstants.statusListInvalidSignature) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], corruptSignature: true))
        }
    }

    func testWrongSubFails() {
        assertStatusError(MdocStatusConstants.statusListUriMismatch) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], uri: Support.wrongStatusUri))
        }
    }

    func testMissingOrNonTextSubIsMalformed() throws {
        let valid = try Support.statusListCwt(bits: 1, values: [0])
        let claimsChanges: [(inout [CBOR: CBOR]) -> Void] = [
            { $0[.unsignedInt(2)] = nil },
            { $0[.unsignedInt(2)] = .unsignedInt(1) },
            { $0[.unsignedInt(2)] = " " },
        ]
        for change in claimsChanges {
            assertStatusError(MdocStatusConstants.statusListMalformed) {
                try self.validate(try self.resignedWithClaims(valid, change))
            }
        }
    }

    func testMissingOrNonIntegerIatIsMalformed() throws {
        let valid = try Support.statusListCwt(bits: 1, values: [0])
        let claimsChanges: [(inout [CBOR: CBOR]) -> Void] = [
            { $0[.unsignedInt(6)] = nil },
            { $0[.unsignedInt(6)] = "1700000000" },
            { $0[.unsignedInt(6)] = .negativeInt(0) },
        ]
        for change in claimsChanges {
            assertStatusError(MdocStatusConstants.statusListMalformed) {
                try self.validate(try self.resignedWithClaims(valid, change))
            }
        }
    }

    func testMissingExpIsAllowed() throws {
        XCTAssertEqual(try validate(try Support.statusListCwt(bits: 1, values: [0], exp: nil)).bits, 1)
    }

    func testNbfInTheFutureIsNotActive() {
        let validatorAtNow = MdocStatusListCwtValidator(currentTime: { Date(timeIntervalSince1970: 1_700_000_000) })

        assertStatusError(MdocStatusConstants.statusListNotActive) {
            try validatorAtNow.validate(
                cwtBytes: try Support.statusListCwt(bits: 1, values: [0], nbf: 1_700_000_100, exp: 1_800_000_000),
                expectedUri: Support.statusUri,
                issuerCertificate: self.issuerCertificate
            )
        }
    }

    func testNbfEqualToNowIsValid() throws {
        let validatorAtNow = MdocStatusListCwtValidator(currentTime: { Date(timeIntervalSince1970: 1_700_000_100) })

        let validated = try validatorAtNow.validate(
            cwtBytes: try Support.statusListCwt(bits: 1, values: [0], nbf: 1_700_000_100, exp: 1_800_000_000),
            expectedUri: Support.statusUri,
            issuerCertificate: issuerCertificate
        )

        XCTAssertEqual(validated.bits, 1)
    }

    func testMissingNbfIsAllowed() throws {
        XCTAssertEqual(try validate(try Support.statusListCwt(bits: 1, values: [0], nbf: nil)).bits, 1)
    }

    func testExpEqualToNowIsExpired() {
        let now: Int64 = 1_700_000_100
        let validatorAtNow = MdocStatusListCwtValidator(currentTime: { Date(timeIntervalSince1970: TimeInterval(now)) })

        assertStatusError(MdocStatusConstants.statusListExpired) {
            try validatorAtNow.validate(
                cwtBytes: try Support.statusListCwt(bits: 1, values: [0], exp: UInt64(now)),
                expectedUri: Support.statusUri,
                issuerCertificate: self.issuerCertificate
            )
        }
    }

    func testExpiredCwtFails() {
        assertStatusError(MdocStatusConstants.statusListExpired) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], exp: Support.expiredExp))
        }
    }

    func testX5chainInTheProtectedHeaderIsAccepted() throws {
        let cwt = try Support.statusListCwt(bits: 1, values: [0], x5chainInProtectedHeader: true)

        XCTAssertEqual(try validate(cwt).bits, 1)
    }

    func testMissingX5chainIsUntrusted() {
        assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], includeX5chain: false))
        }
    }

    func testX5chainWithoutAUsableCertificateIsUntrusted() {
        assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], x5chain: [[0x30, 0x00]]))
        }
    }

    func testCwtSignedByADifferentKeyIsUntrustedEvenWhenTheSignatureVerifies() throws {
        let attacker = try Support.makeKeyMaterial(subject: "Attacker", issuedBy: nil)

        assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], keyMaterial: attacker))
        }
    }

    func testBitsThatWrapToASupportedIntAreUnsupported() {
        assertStatusError(MdocStatusConstants.statusProfileUnsupported) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], bitsClaim: (1 << 32) + 1))
        }
    }

    func testBits4IsUnsupported() {
        assertStatusError(MdocStatusConstants.statusProfileUnsupported) {
            try self.validate(try Support.statusListCwt(bits: 4, values: [0]))
        }
    }

    func testMissingStatusListPartsAreMalformed() throws {
        let valid = try Support.statusListCwt(bits: 1, values: [0])
        let lst = CBOR.byteString(Support.zlibStored([0x00]))
        let claimsChanges: [(inout [CBOR: CBOR]) -> Void] = [
            { $0[.unsignedInt(65_533)] = nil },
            { $0[.unsignedInt(65_533)] = [lst] },
            { $0[.unsignedInt(65_533)] = ["lst": lst] },
            { $0[.unsignedInt(65_533)] = ["bits": 1] },
            { $0[.unsignedInt(65_533)] = ["bits": "1", "lst": lst] },
            { $0[.unsignedInt(65_533)] = ["bits": 1, "lst": "not bytes"] },
        ]
        for change in claimsChanges {
            assertStatusError(MdocStatusConstants.statusListMalformed) {
                try self.validate(try self.resignedWithClaims(valid, change))
            }
        }
    }

    func testCwtSignerCertificateIssuedByTheMdocIssuerIsAuthorized() throws {
        let statusSigner = try Support.makeKeyMaterial(subject: "mDoc Status Signer", issuedBy: Support.issuer)

        XCTAssertEqual(try validate(try Support.statusListCwt(bits: 1, values: [0], keyMaterial: statusSigner)).bits, 1)
    }

    func testCwtSignerChainingThroughX5chainToTheMdocIssuerIsAuthorized() throws {
        let intermediate = try Support.makeKeyMaterial(
            subject: "Status CA",
            issuedBy: Support.issuer,
            extensions: try Support.caExtensions()
        )
        let statusSigner = try Support.makeKeyMaterial(subject: "mDoc Status Signer", issuedBy: intermediate)

        let cwt = try Support.statusListCwt(
            bits: 1,
            values: [0],
            x5chain: [statusSigner.certificateDer, intermediate.certificateDer],
            keyMaterial: statusSigner
        )

        XCTAssertEqual(try validate(cwt).bits, 1)
    }

    func testCwtSignerWithABrokenX5chainIsUntrusted() throws {
        let intermediate = try Support.makeKeyMaterial(subject: "Status CA", issuedBy: Support.issuer)
        let unrelated = try Support.makeKeyMaterial(subject: "Unrelated CA", issuedBy: nil)
        let statusSigner = try Support.makeKeyMaterial(subject: "mDoc Status Signer", issuedBy: unrelated)

        assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) {
            try self.validate(
                try Support.statusListCwt(
                    bits: 1,
                    values: [0],
                    x5chain: [statusSigner.certificateDer, intermediate.certificateDer],
                    keyMaterial: statusSigner
                )
            )
        }
    }

    func testExpiredOrNotYetValidSignerCertificateIsUntrusted() throws {
        let expired = try Support.makeKeyMaterial(
            subject: "Expired Status Signer",
            issuedBy: Support.issuer,
            notValidAfter: Date(timeIntervalSince1970: 1_577_836_800)  // 2020-01-01
        )
        let notYetValid = try Support.makeKeyMaterial(
            subject: "Future Status Signer",
            issuedBy: Support.issuer,
            notValidBefore: Date(timeIntervalSince1970: 3_786_912_000)  // 2090-01-01
        )
        for signer in [expired, notYetValid] {
            assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) {
                try self.validate(try Support.statusListCwt(bits: 1, values: [0], keyMaterial: signer))
            }
        }
    }

    func testSignerCertificateWithoutDigitalSignatureKeyUsageIsUntrusted() throws {
        var extensions = Certificate.Extensions()
        try extensions.append(Critical(KeyUsage(keyCertSign: true)).makeCertificateExtension())
        let signer = try Support.makeKeyMaterial(
            subject: "mDoc Status Signer",
            issuedBy: Support.issuer,
            extensions: extensions
        )

        assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], keyMaterial: signer))
        }
    }

    func testSignerCertificateWithAnUnknownCriticalExtensionIsUntrusted() throws {
        var extensions = Certificate.Extensions()
        try extensions.append(Certificate.Extension(oid: [1, 2, 3, 4, 5], critical: true, value: [0x05, 0x00]))
        let signer = try Support.makeKeyMaterial(
            subject: "mDoc Status Signer",
            issuedBy: Support.issuer,
            extensions: extensions
        )

        assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) {
            try self.validate(try Support.statusListCwt(bits: 1, values: [0], keyMaterial: signer))
        }
    }

    func testSignerCertificateWithCriticalDigitalSignatureKeyUsageIsAuthorized() throws {
        var extensions = Certificate.Extensions()
        try extensions.append(Critical(KeyUsage(digitalSignature: true)).makeCertificateExtension())
        let signer = try Support.makeKeyMaterial(
            subject: "mDoc Status Signer",
            issuedBy: Support.issuer,
            extensions: extensions
        )

        XCTAssertEqual(try validate(try Support.statusListCwt(bits: 1, values: [0], keyMaterial: signer)).bits, 1)
    }

    func testX5chainCertificateThatIsNotAValidCaIsUntrusted() throws {
        let notCa = try Support.makeKeyMaterial(subject: "Not a CA", issuedBy: Support.issuer)
        let expiredCa = try Support.makeKeyMaterial(
            subject: "Expired Status CA",
            issuedBy: Support.issuer,
            notValidAfter: Date(timeIntervalSince1970: 1_577_836_800),  // 2020-01-01
            extensions: try Support.caExtensions()
        )
        for intermediate in [notCa, expiredCa] {
            let statusSigner = try Support.makeKeyMaterial(subject: "mDoc Status Signer", issuedBy: intermediate)
            let cwt = try Support.statusListCwt(
                bits: 1,
                values: [0],
                x5chain: [statusSigner.certificateDer, intermediate.certificateDer],
                keyMaterial: statusSigner
            )
            let name = intermediate.certificate.subject.description
            assertStatusError(MdocStatusConstants.statusListUntrustedIssuer, name) { try self.validate(cwt) }
        }
    }

    // MARK: Kotlin fixture files

    func testKotlinFixtureCwtsValidateAndReadLikeKotlin() throws {
        let fixtureIssuer = try Support.fixtureIssuerCertificate()
        let reader = MdocStatusBitReader()
        let expectations: [(String, Int, MdocCredentialStatus?)] = [
            ("statuslist_valid", 1, .valid),
            ("statuslist_invalid", 1, .invalid),
            ("statuslist_suspended", 2, .suspended),
            ("statuslist_bits2_valid", 2, .valid),
            ("statuslist_bits2_invalid", 2, .invalid),
            ("statuslist_bits2_unused", 2, nil),
        ]
        for (name, bits, status) in expectations {
            let validated = try validator.validate(
                cwtBytes: try Support.cwtFixture(name),
                expectedUri: Support.statusUri,
                issuerCertificate: fixtureIssuer
            )
            XCTAssertEqual(validated.bits, bits, name)
            XCTAssertEqual(validated.ttlSeconds, 3_600, name)
            let read = { try reader.readStatus(compressedLst: validated.compressedLst, bitSize: bits, idx: 0) }
            if let status {
                XCTAssertEqual(try read(), status, name)
            } else {
                assertStatusError(MdocStatusConstants.statusListMalformed, name) { try read() }
            }
        }
    }

    func testKotlinFixtureCwtsFailWithTheKotlinErrorCodes() throws {
        let fixtureIssuer = try Support.fixtureIssuerCertificate()
        let expectations = [
            ("statuslist_bits4", MdocStatusConstants.statusProfileUnsupported),
            ("statuslist_expired", MdocStatusConstants.statusListExpired),
            ("statuslist_badsig", MdocStatusConstants.statusListInvalidSignature),
            ("statuslist_wrong_sub", MdocStatusConstants.statusListUriMismatch),
        ]
        for (name, errorCode) in expectations {
            let cwt = try Support.cwtFixture(name)
            assertStatusError(errorCode, name) {
                try self.validator.validate(
                    cwtBytes: cwt,
                    expectedUri: Support.statusUri,
                    issuerCertificate: fixtureIssuer
                )
            }
        }
    }

    func testKotlinFixtureCwtsAreUntrustedForAnotherIssuer() throws {
        let cwt = try Support.cwtFixture("statuslist_valid")

        assertStatusError(MdocStatusConstants.statusListUntrustedIssuer) { try self.validate(cwt) }
    }

    // MARK: Helpers

    private func validate(_ cwt: [UInt8]) throws -> ValidatedStatusListCwt {
        try validator.validate(cwtBytes: cwt, expectedUri: Support.statusUri, issuerCertificate: issuerCertificate)
    }

    /// Re-encodes `cwt` with its COSE_Sign1 array changed, keeping the tag 18. The signature is not redone.
    private func withCoseSign1(_ cwt: [UInt8], _ change: (inout [CBOR]) -> Void) throws -> [UInt8] {
        guard case .tagged(let tag, .array(var coseSign1)) = try XCTUnwrap(try CBOR.decode(cwt)) else {
            throw XCTSkip("Not a tagged COSE_Sign1")
        }
        change(&coseSign1)
        return CBOR.tagged(tag, .array(coseSign1)).encode()
    }

    /// The claims of `cwt` with `change` applied, signed again by the issuer, so only the claim check can fail.
    private func resignedWithClaims(_ cwt: [UInt8], _ change: (inout [CBOR: CBOR]) -> Void) throws -> [UInt8] {
        guard case .tagged(_, .array(let coseSign1)) = try XCTUnwrap(try CBOR.decode(cwt)),
            let payload = coseSign1[2].byteStringValue,
            var claims = try CBOR.decode(payload)?.mapValue
        else {
            throw XCTSkip("Not a tagged COSE_Sign1")
        }
        change(&claims)
        return try Support.signCwt(claims: .map(claims))
    }

    private func assertStatusError<T>(
        _ errorCode: String,
        _ message: String = "",
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> T
    ) {
        XCTAssertThrowsError(try body(), message, file: file, line: line) { error in
            XCTAssertEqual((error as? MdocStatusCheckException)?.errorCode, errorCode, message, file: file, line: line)
        }
    }
}
