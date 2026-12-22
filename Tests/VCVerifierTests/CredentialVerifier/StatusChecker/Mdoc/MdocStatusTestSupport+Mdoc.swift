import CryptoKit
import Foundation
import SwiftCBOR
import X509
import XCTest

@testable import VCVerifier

/// mDocs with a status list pointer, and the CWTs they are checked against. Mirrors the mDoc helpers of the Kotlin
/// `MdocStatusListFixtures`.
extension MdocStatusTestSupport {
    static let statusIdx: UInt64 = 0
    static let docType = "org.example.mdoc"

    /// A shape B mDoc whose MSO points to `uri` / `idx`, with issuerAuth signed by the `issuer` key. `certificate`
    /// goes in the x5chain, so a certificate of another key gives an issuerAuth that its x5chain does not verify.
    static func mdocWithStatus(
        uri: String = statusUri,
        idx: UInt64 = statusIdx,
        signed: Date = date("2024-01-01T00:00:00Z"),
        validFrom: Date = date("2024-01-01T00:00:00Z"),
        validUntil: Date = date("2099-01-01T00:00:00Z"),
        includeStatus: Bool = true,
        certificateDer: [UInt8] = issuer.certificateDer
    ) throws -> String {
        var mso: [CBOR: CBOR] = [
            "version": "1.0",
            "digestAlgorithm": "SHA-256",
            "valueDigests": [:],
            "deviceKeyInfo": [:],
            "docType": .utf8String(docType),
            "validityInfo": [
                "signed": MsoMdocTestSigner.tdate(signed),
                "validFrom": MsoMdocTestSigner.tdate(validFrom),
                "validUntil": MsoMdocTestSigner.tdate(validUntil),
            ],
        ]
        if includeStatus {
            let status: CBOR = ["status_list": ["uri": .utf8String(uri), "idx": .unsignedInt(idx)]]
            mso["status"] = status
        }
        let protectedHeader = MsoMdocTestSigner.es256ProtectedHeader
        let payload = CBOR.tagged(.encodedCBORDataItem, .byteString(CBOR.map(mso).encode())).encode()
        let toBeSigned = CoseSignatureVerifier.toBeSigned(protectedHeader: protectedHeader, payload: payload)
        let signature = [UInt8](try issuer.key.signature(for: Data(toBeSigned)).rawRepresentation)
        let issuerAuth: CBOR = [
            .byteString(protectedHeader),
            [.unsignedInt(33): .byteString(certificateDer)],
            .byteString(payload),
            .byteString(signature),
        ]
        let credential: CBOR = [
            "docType": .utf8String(docType),
            "issuerSigned": ["issuerAuth": issuerAuth, "nameSpaces": [:]],
        ]
        return MsoMdocTestSupport.toBase64Url(credential.encode())
    }

    static func mdocNoStatus() throws -> String {
        try mdocWithStatus(includeStatus: false)
    }

    /// An mDoc whose validity ended in 2021, so it verifies with `ERR_VC_EXPIRED`.
    static func mdocExpired() throws -> String {
        try mdocWithStatus(
            signed: date("2020-01-01T00:00:00Z"),
            validFrom: date("2020-01-01T00:00:00Z"),
            validUntil: date("2021-01-01T00:00:00Z")
        )
    }

    /// A status list CWT whose `lst` holds no statuses, so every index is out of bounds. Mirrors the Kotlin
    /// `emptyListCwt`.
    static func emptyListCwt(bits: Int = 1, uri: String = statusUri) throws -> [UInt8] {
        // java.util.zip.Deflater output for no input, as the Kotlin helper produces.
        let emptyLst: [UInt8] = [0x78, 0xDA, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]
        let claims: CBOR = [
            .unsignedInt(2): .utf8String(uri),
            .unsignedInt(6): .unsignedInt(validIat),
            .unsignedInt(4): .unsignedInt(validExp),
            .unsignedInt(65_534): .unsignedInt(ttlSeconds),
            .unsignedInt(65_533): ["bits": .unsignedInt(UInt64(bits)), "lst": .byteString(emptyLst)],
        ]
        return try signCwt(claims: claims)
    }

    /// The Kotlin `mdoc_with_status` fixture: points to `statusUri` index 0, signed by `fixtureIssuerCertificate`.
    static func fixtureMdocWithStatus() throws -> String {
        let url = try XCTUnwrap(
            Bundle.module.url(
                forResource: "mdoc_with_status",
                withExtension: "b64url",
                subdirectory: "Fixtures/MsoMdoc/Status"
            )
        )
        return try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func date(_ iso8601: String) -> Date {
        ISO8601DateFormatter().date(from: iso8601)!
    }

    // MARK: Assertions

    static let revocation = MdocStatusConstants.statusPurposeRevocation
    static let suspension = MdocStatusConstants.statusPurposeSuspension

    /// Revocation only, passing: what a valid 1-bit list reports.
    static func assertRevocationOnlyPassing(
        _ status: [String: CredentialStatusResult],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(Set(status.keys), [revocation], file: file, line: line)
        XCTAssertEqual(status[revocation], CredentialStatusResult(isValid: true, error: nil), file: file, line: line)
    }

    /// Both purposes, passing: what a valid 2-bit list reports.
    static func assertPassingStatus(
        _ status: [String: CredentialStatusResult],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(Set(status.keys), [revocation, suspension], file: file, line: line)
        for (purpose, result) in status {
            XCTAssertEqual(result, CredentialStatusResult(isValid: true, error: nil), purpose, file: file, line: line)
        }
    }

    /// The same error on both purposes, as when the status list cannot be read.
    static func assertStatusError(
        _ summary: CredentialVerificationSummary,
        _ errorCode: StatusCheckErrorCode,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        for purpose in [revocation, suspension] {
            let status = summary.credentialStatus[purpose]
            XCTAssertEqual(status?.isValid, false, purpose, file: file, line: line)
            XCTAssertEqual(status?.error?.errorCode, errorCode, purpose, file: file, line: line)
        }
    }
}
