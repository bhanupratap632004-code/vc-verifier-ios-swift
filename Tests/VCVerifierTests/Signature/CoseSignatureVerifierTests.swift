import CryptoKit
import Foundation
import SwiftCBOR
import X509
import XCTest

@testable import VCVerifier

final class CoseSignatureVerifierTests: XCTestCase {
    private let key = P256.Signing.PrivateKey()
    private let protectedHeader: [UInt8] = [0xA1, 0x01, 0x26]  // {1: -7}
    private let payload: [UInt8] = [0xD8, 0x18, 0x41, 0xA0]  // #6.24(h'A0')

    func testToBeSignedIsTheRfc9052SigStructure() {
        let expected: [UInt8] =
            [0x84, 0x6A] + Array("Signature1".utf8) + [0x43, 0xA1, 0x01, 0x26, 0x40, 0x44, 0xD8, 0x18, 0x41, 0xA0]

        XCTAssertEqual(CoseSignatureVerifier.toBeSigned(protectedHeader: protectedHeader, payload: payload), expected)
    }

    func testAcceptsAValidSignature() throws {
        XCTAssertNoThrow(
            try CoseSignatureVerifier().verify(coseSign1: try coseSign1(), publicKey: key.publicKey)
        )
    }

    func testRejectsASignatureByAnotherKey() throws {
        let otherKey = P256.Signing.PrivateKey()

        assertSignatureFails {
            try CoseSignatureVerifier().verify(coseSign1: try coseSign1(), publicKey: otherKey.publicKey)
        }
    }

    func testRejectsAChangedPayloadOrProtectedHeader() throws {
        var changedPayload = try coseSign1()
        changedPayload[2] = .byteString([0xD8, 0x18, 0x41, 0xA1])
        var changedHeader = try coseSign1()
        changedHeader[0] = .byteString([0xA1, 0x01, 0x38, 0x22])  // {1: -35}

        for changed in [changedPayload, changedHeader] {
            assertSignatureFails { try CoseSignatureVerifier().verify(coseSign1: changed, publicKey: key.publicKey) }
        }
    }

    func testRejectsASignatureThatIsNotRaw64Bytes() throws {
        let signed = try coseSign1()
        let raw = try XCTUnwrap(signed[3].byteStringValue)
        // The same r || s DER-encoded (as JCA would produce) is not a valid COSE signature.
        let der = [UInt8](try P256.Signing.ECDSASignature(rawRepresentation: raw).derRepresentation)
        for signature in [der, Array(raw.dropLast()), []] {
            var changed = signed
            changed[3] = .byteString(signature)
            assertSignatureFails { try CoseSignatureVerifier().verify(coseSign1: changed, publicKey: key.publicKey) }
        }
    }

    func testRejectsAMalformedCoseSign1() throws {
        let signed = try coseSign1()
        var textPayload = signed
        textPayload[2] = "payload"
        for malformed in [Array(signed.prefix(3)), textPayload] {
            assertSignatureFails { try CoseSignatureVerifier().verify(coseSign1: malformed, publicKey: key.publicKey) }
        }
    }

    // MARK: Certificate key, alg from the protected header (status list CWT)

    func testCertificateKeyVerifiesEs256Es384AndEs512() throws {
        let p256 = P256.Signing.PrivateKey()
        let p384 = P384.Signing.PrivateKey()
        let p521 = P521.Signing.PrivateKey()
        let es256: (Data) throws -> Data = { try p256.signature(for: $0).rawRepresentation }
        let es384: (Data) throws -> Data = { try p384.signature(for: $0).rawRepresentation }
        let es512: (Data) throws -> Data = { try p521.signature(for: $0).rawRepresentation }
        let cases: [([UInt8], Certificate.PublicKey, (Data) throws -> Data)] = [
            ([0xA1, 0x01, 0x26], Certificate.PublicKey(p256.publicKey), es256),  // {1: -7}
            ([0xA1, 0x01, 0x38, 0x22], Certificate.PublicKey(p384.publicKey), es384),  // {1: -35}
            ([0xA1, 0x01, 0x38, 0x23], Certificate.PublicKey(p521.publicKey), es512),  // {1: -36}
        ]
        for (header, publicKey, sign) in cases {
            let signed = try coseSign1(protectedHeader: header, sign: sign)
            XCTAssertNoThrow(try CoseSignatureVerifier().verify(coseSign1: signed, publicKey: publicKey), "\(header)")
        }
    }

    func testCertificateKeyRejectsASignatureThatIsNotTheFixedWidthForTheCurve() throws {
        let signed = try coseSign1(protectedHeader: protectedHeader) {
            try self.key.signature(for: $0).rawRepresentation
        }
        let raw = try XCTUnwrap(signed[3].byteStringValue)
        // Each half padded with a leading zero (66 bytes), and one byte short (63 bytes).
        var padded: [UInt8] = [0x00]
        padded += raw.prefix(32)
        padded.append(0x00)
        padded += raw.suffix(32)
        for signature in [padded, Array(raw.dropFirst())] {
            var changed = signed
            changed[3] = .byteString(signature)
            XCTAssertThrowsError(
                try CoseSignatureVerifier().verify(coseSign1: changed, publicKey: Certificate.PublicKey(key.publicKey)),
                "\(signature.count) bytes"
            ) {
                XCTAssertTrue($0 is SignatureVerificationException)
            }
        }
    }

    func testCertificateKeyRejectsAnotherKeyAnUnsupportedOrMissingAlgAndACorruptSignature() throws {
        let publicKey = Certificate.PublicKey(key.publicKey)
        let sign: (Data) throws -> Data = { try self.key.signature(for: $0).rawRepresentation }
        let otherKey = Certificate.PublicKey(P256.Signing.PrivateKey().publicKey)
        var corrupt = try coseSign1(protectedHeader: protectedHeader, sign: sign)
        corrupt[3] = .byteString([UInt8](repeating: 0x01, count: 64))
        let cases: [([CBOR], Certificate.PublicKey)] = [
            (try coseSign1(protectedHeader: protectedHeader, sign: sign), otherKey),
            (try coseSign1(protectedHeader: [0xA1, 0x01, 0x27], sign: sign), publicKey),  // {1: -8}, EdDSA
            (try coseSign1(protectedHeader: [0xA0], sign: sign), publicKey),  // {}
            (try coseSign1(protectedHeader: [], sign: sign), publicKey),
            (corrupt, publicKey),
        ]
        for (coseSign1, publicKey) in cases {
            XCTAssertThrowsError(try CoseSignatureVerifier().verify(coseSign1: coseSign1, publicKey: publicKey)) {
                XCTAssertTrue($0 is SignatureVerificationException)
            }
        }
    }

    // MARK: Helpers

    private func coseSign1(protectedHeader: [UInt8], sign: (Data) throws -> Data) throws -> [CBOR] {
        let toBeSigned = CoseSignatureVerifier.toBeSigned(protectedHeader: protectedHeader, payload: payload)
        let signature = try sign(Data(toBeSigned))
        return [.byteString(protectedHeader), .map([:]), .byteString(payload), .byteString([UInt8](signature))]
    }

    private func coseSign1() throws -> [CBOR] {
        let toBeSigned = CoseSignatureVerifier.toBeSigned(protectedHeader: protectedHeader, payload: payload)
        let signature = try key.signature(for: Data(toBeSigned)).rawRepresentation
        return [.byteString(protectedHeader), .map([:]), .byteString(payload), .byteString([UInt8](signature))]
    }

    private func assertSignatureFails(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual(
                error as? SignatureVerificationException,
                SignatureVerificationException(
                    message: "Error while doing COSE signature verification with algorithm - EC"
                ),
                file: file,
                line: line
            )
        }
    }
}
