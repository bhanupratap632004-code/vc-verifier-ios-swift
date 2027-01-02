import CryptoKit
import Foundation
import SwiftCBOR
import X509

struct CoseSignatureVerifier {
    func verify(coseSign1: [CBOR], publicKey: P256.Signing.PublicKey) throws {
        guard coseSign1.count == 4,
            let protectedHeader = coseSign1[0].untagged.byteStringValue,
            let payload = coseSign1[2].untagged.byteStringValue,
            let signatureBytes = coseSign1[3].untagged.byteStringValue,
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

    static func toBeSigned(protectedHeader: [UInt8], payload: [UInt8]) -> [UInt8] {
        CBOR.array([
            "Signature1",
            .byteString(protectedHeader),
            .byteString([]),
            .byteString(payload),
        ]).encode()
    }
}
