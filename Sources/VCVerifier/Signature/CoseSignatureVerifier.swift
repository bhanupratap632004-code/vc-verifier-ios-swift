import CryptoKit
import Foundation
import SwiftCBOR

/// COSE_Sign1 signature check (RFC 9052 §4.4) for ES256. Mirrors the Kotlin `CoseSignatureVerifierImpl`.
///
/// The signature is over `Sig_structure = ["Signature1", protected, external_aad, payload]` with an empty
/// external_aad. The protected header and payload are used exactly as received (their bstr contents), so the
/// structure is rebuilt byte for byte as the issuer signed it.
struct CoseSignatureVerifier {
    /// Throws `SignatureVerificationException` unless `coseSign1` (`[protected, unprotected, payload, signature]`)
    /// carries a valid ES256 signature by `publicKey`.
    func verify(coseSign1: [CBOR], publicKey: P256.Signing.PublicKey) throws {
        guard coseSign1.count == 4,
            let protectedHeader = coseSign1[0].untagged.byteStringValue,
            let payload = coseSign1[2].untagged.byteStringValue,
            let signatureBytes = coseSign1[3].untagged.byteStringValue,
            // ES256 signatures are the raw 64-byte r || s (RFC 9053 §2.1), not DER.
            let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signatureBytes),
            publicKey.isValidSignature(
                signature,
                for: Data(Self.toBeSigned(protectedHeader: protectedHeader, payload: payload))
            )
        else {
            throw SignatureVerificationException(
                message: "Error while doing COSE signature verification with algorithm - EC"
            )
        }
    }

    /// The COSE_Sign1 `Sig_structure` bytes that the issuer signed.
    static func toBeSigned(protectedHeader: [UInt8], payload: [UInt8]) -> [UInt8] {
        CBOR.array([
            "Signature1",
            .byteString(protectedHeader),
            .byteString([]),
            .byteString(payload),
        ]).encode()
    }
}
