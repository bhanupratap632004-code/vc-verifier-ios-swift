import CryptoKit
import Foundation
import SwiftCBOR
import X509

/// Verification of `mso_mdoc` credentials (ISO 18013-5 §9.3.1). Mirrors the Kotlin `MsoMdocVerifier`.
///
/// a) The DS certificate is authenticated.
/// b) The digital signature verifies with the public key in the DS certificate.
/// c) The calculated digests are the same as the digests in the MSO.
/// d) The docType in the MSO matches the docType of the "Documents" structure.
///
/// This commit covers a) and b): COSE alg, DS certificate and COSE signature. c), d) and the docType-specific
/// (mDL) checks are added in the next commits. As in Kotlin, the DS certificate chain is not yet checked against
/// a trusted IACA root.
struct MsoMdocVerifier {
    let options: MsoMdocVerificationOptions

    init(options: MsoMdocVerificationOptions = MsoMdocVerificationOptions()) {
        self.options = options
    }

    /// Returns true when the credential verifies, otherwise throws a `SignatureVerificationException`,
    /// `LikelyTamperedException` or `ValidationException`. Any other failure is reported as an `UnknownException`,
    /// as in Kotlin.
    func verify(credential: String) throws -> Bool {
        do {
            // The credential shape only decides where IssuerSigned is found; every check runs the same way for
            // shapes A, B and C.
            let credentialData = try MsoMdocVerifiableCredential(options: options).parse(credential: credential)
                .credentialData
            let issuerAuth = credentialData.issuerSigned.issuerAuth
            let mso = credentialData.mso

            try verifyProtectedHeaderAlg(issuerAuth)
            let dsCertificate = try verifyDsCertificate(issuerAuth)
            let dsPublicKey = try dsCertificateP256Key(dsCertificate)
            try verifySignedWithinDsCertificateValidity(mso, dsCertificate)
            try CoseSignatureVerifier().verify(coseSign1: issuerAuth, publicKey: dsPublicKey)
            return true
        } catch {
            if error is SignatureVerificationException || error is LikelyTamperedException
                || error is ValidationException
            {
                throw error
            }
            throw UnknownException(
                message: "Error while doing verification of credential - \(errorMessage(of: error))"
            )
        }
    }

    // MARK: COSE protected header

    /// The protected header must carry `alg`, and only ES256 is supported.
    private func verifyProtectedHeaderAlg(_ issuerAuth: [CBOR]) throws {
        let malformed = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMalformedProtectedHeader,
            errorCode: CredentialValidatorConstants.errorCodeInvalidProtectedHeader
        )
        let missingAlg = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMissingAlg,
            errorCode: CredentialValidatorConstants.errorCodeMissingAlg
        )
        guard let protectedHeaderBytes = issuerAuth.first?.untagged.byteStringValue else {
            throw malformed
        }
        // A zero-length protected header is an empty header map (RFC 9052), so alg is missing.
        guard !protectedHeaderBytes.isEmpty else {
            throw missingAlg
        }
        guard let protectedHeader = (try? CBOR.decode(protectedHeaderBytes))?.mapValue else {
            throw malformed
        }
        guard let alg = protectedHeader[.unsignedInt(MsoMdocConstants.coseAlgHeaderLabel)] else {
            throw missingAlg
        }
        // Compared as CBOR, so an unsigned value that wraps to -7 when narrowed (2^64 - 7) is not accepted.
        let es256 = CBOR.negativeInt(UInt64(-1 - MsoMdocConstants.coseAlgEs256))
        guard alg.untagged == es256 else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidMsoAlg,
                errorCode: CredentialValidatorConstants.errorCodeInvalidAlg
            )
        }
    }

    // MARK: DS certificate

    private func verifyDsCertificate(_ issuerAuth: [CBOR]) throws -> Certificate {
        guard let dsCertificate = try extractCertificate(issuerAuth) else {
            throw SignatureVerificationException(
                message: "Error while doing COSE signature verification - certificate chain is empty"
            )
        }
        try verifyDsCertificateValidity(dsCertificate)
        return dsCertificate
    }

    /// The first certificate of x5chain (COSE header 33), which is either one DER certificate (bstr) or an array of
    /// DER certificates. Nil when x5chain is absent, empty or of another type. Kotlin fails an empty array with an
    /// index error; here it is reported as an empty chain.
    private func extractCertificate(_ issuerAuth: [CBOR]) throws -> Certificate? {
        guard issuerAuth.count > 1, let unprotectedHeader = issuerAuth[1].untagged.mapValue else {
            throw UnknownException(message: "Invalid unprotected header in issuerAuth")
        }
        guard let x5chain = unprotectedHeader[.unsignedInt(MsoMdocConstants.x5chainHeaderLabel)] else {
            return nil
        }
        let certificateBytes: [UInt8]?
        switch x5chain.untagged {
        case .byteString(let bytes):
            certificateBytes = bytes
        case .array(let certificates):
            certificateBytes = certificates.first?.untagged.byteStringValue
        default:
            certificateBytes = nil
        }
        guard let certificateBytes else {
            return nil
        }
        return try Certificate(derEncoded: certificateBytes)
    }

    /// An expired or not-yet-valid DS certificate is a hard failure: the signature cannot be trusted once the key
    /// is outside its validity. Compared leniently with the shared mdoc clock-skew tolerance.
    private func verifyDsCertificateValidity(_ dsCertificate: Certificate) throws {
        let now = options.currentTime()
        if MdocClock.isAfterNow(dsCertificate.notValidBefore, now: now)
            || MdocClock.isBeforeNow(dsCertificate.notValidAfter, now: now)
        {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertValidity,
                errorCode: CredentialValidatorConstants.errorCodeInvalidX5cCertValidity
            )
        }
    }

    /// ES256 requires an EC P-256 DS key; any other key cannot produce a valid ES256 signature.
    private func dsCertificateP256Key(_ dsCertificate: Certificate) throws -> P256.Signing.PublicKey {
        guard let publicKey = P256.Signing.PublicKey(dsCertificate.publicKey) else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertKeyForAlg,
                errorCode: CredentialValidatorConstants.errorCodeInvalidAlg
            )
        }
        return publicKey
    }

    /// MSO `signed` must fall within the DS certificate validity. Both are issuer timestamps, so no clock-skew
    /// tolerance is applied.
    private func verifySignedWithinDsCertificateValidity(_ mso: [CBOR: CBOR], _ dsCertificate: Certificate) throws {
        guard let signed = mso.getOrNull(MsoMdocConstants.validityInfo)?.mapValue?.getOrNull(MsoMdocConstants.signed)
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageMissingSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
            )
        }
        let signedText = signed.untagged.stringValue ?? String(describing: signed)
        guard let signedDate = DateUtils.parseDate(signedText) else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
            )
        }
        if signedDate < dsCertificate.notValidBefore || signedDate > dsCertificate.notValidAfter {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedOutsideDsCert,
                errorCode: CredentialValidatorConstants.errorCodeInvalidSignedOutsideDsCert
            )
        }
    }
}
