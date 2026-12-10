import CryptoKit
import Foundation
import SwiftCBOR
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

    // MARK: Helpers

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
