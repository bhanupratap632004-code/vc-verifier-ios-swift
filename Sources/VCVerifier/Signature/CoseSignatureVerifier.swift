import CryptoKit
import Foundation
import SwiftCBOR
import X509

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

    /// Throws `SignatureVerificationException` unless `coseSign1` carries a valid ECDSA signature by `publicKey`,
    /// with the algorithm taken from the protected header `alg`: ES256, ES384 or ES512.
    ///
    /// As identity-credential `Util.coseSign1CheckSignature` (used by the Kotlin status list check), any EC key curve
    /// is accepted for any of the three algorithms. The mdoc `issuerAuth` check stays ES256-only (see
    /// `MsoMdocVerifier`).
    func verify(coseSign1: [CBOR], publicKey: Certificate.PublicKey) throws {
        let failure = SignatureVerificationException(message: "Error while doing COSE signature verification")
        guard coseSign1.count >= 4,
            let protectedHeader = coseSign1[0].untagged.byteStringValue,
            let payload = coseSign1[2].untagged.byteStringValue,
            let signature = coseSign1[3].untagged.byteStringValue,
            let alg = (try? StrictCbor.decode(protectedHeader))?.mapValue?[.unsignedInt(1)]?.untagged
        else {
            throw failure
        }
        let toBeSigned = Data(Self.toBeSigned(protectedHeader: protectedHeader, payload: payload))
        let isValid: Bool
        switch alg {
        case .negativeInt(6):  // -7, ES256
            isValid = Self.isValidEcdsaSignature(signature, for: SHA256.hash(data: toBeSigned), publicKey: publicKey)
        case .negativeInt(34):  // -35, ES384
            isValid = Self.isValidEcdsaSignature(signature, for: SHA384.hash(data: toBeSigned), publicKey: publicKey)
        case .negativeInt(35):  // -36, ES512
            isValid = Self.isValidEcdsaSignature(signature, for: SHA512.hash(data: toBeSigned), publicKey: publicKey)
        default:
            throw SignatureVerificationException(message: "Unsupported COSE alg")
        }
        guard isValid else {
            throw failure
        }
    }

    /// The signature must be the fixed-width `r || s` of the key's curve (RFC 9053 §2.1): 64 bytes for P-256, 96
    /// for P-384 and 132 for P-521. Any other length is rejected, not padded or trimmed.
    private static func isValidEcdsaSignature<D: CryptoKit.Digest>(
        _ signature: [UInt8],
        for digest: D,
        publicKey: Certificate.PublicKey
    ) -> Bool {
        if let key = P256.Signing.PublicKey(publicKey) {
            guard signature.count == 64,
                let ecdsaSignature = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
            else {
                return false
            }
            return key.isValidSignature(ecdsaSignature, for: digest)
        }
        if let key = P384.Signing.PublicKey(publicKey) {
            guard signature.count == 96,
                let ecdsaSignature = try? P384.Signing.ECDSASignature(rawRepresentation: signature)
            else {
                return false
            }
            return key.isValidSignature(ecdsaSignature, for: digest)
        }
        if let key = P521.Signing.PublicKey(publicKey) {
            guard signature.count == 132,
                let ecdsaSignature = try? P521.Signing.ECDSASignature(rawRepresentation: signature)
            else {
                return false
            }
            return key.isValidSignature(ecdsaSignature, for: digest)
        }
        return false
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
