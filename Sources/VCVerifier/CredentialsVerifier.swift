import Foundation

/// The library's entry point. Mirrors the Kotlin `CredentialsVerifier`.
///
/// ```swift
/// let result = CredentialsVerifier().verify(credential: mdoc, credentialFormat: .msoMdoc)
/// if result.verificationStatus { ... }
/// ```
///
/// `getCredentialStatus` and `verifyAndGetCredentialStatus` are added in the status phase, as in Kotlin.
public struct CredentialsVerifier: Sendable {
    private let credentialVerifierFactory = CredentialVerifierFactory()
    private let currentTime: @Sendable () -> Date

    public init() {
        self.init(currentTime: { Date() })
    }

    /// `currentTime` replaces the clock for the mso_mdoc time checks, so tests can pin it.
    init(currentTime: @escaping @Sendable () -> Date) {
        self.currentTime = currentTime
    }

    /// Validates, then verifies, a credential.
    ///
    /// An expired credential that otherwise verifies returns `verificationStatus` true with `ERR_VC_EXPIRED`, as in
    /// Kotlin. Any verification failure takes precedence over the expiry code.
    ///
    /// - Parameters:
    ///   - validateKeyBindingJwt: SD-JWT only; ignored for other formats.
    ///   - mdocStrictProfile: when `credentialFormat` is mso_mdoc, false relaxes only the mDL DS KeyUsage/EKU check
    ///     and the mDL element type checks; all other mDL checks always run. Temporary, for issuers whose mDLs
    ///     don't yet meet these requirements. Defaults to false, as in Kotlin.
    public func verify(
        credential: String,
        credentialFormat: CredentialFormat,
        validateKeyBindingJwt: Bool = false,
        mdocStrictProfile: Bool = false
    ) -> VerificationResult {
        let credentialVerifier = credentialVerifierFactory.get(
            credentialFormat: credentialFormat,
            mdocOptions: MsoMdocVerificationOptions(strictMdlProfile: mdocStrictProfile, currentTime: currentTime)
        )
        let validationStatus = credentialVerifier.validate(
            credential: credential,
            validateKeyBindingJwt: validateKeyBindingJwt
        )
        if !validationStatus.validationMessage.isEmpty
            && validationStatus.validationErrorCode != CredentialValidatorConstants.errorCodeVcExpired
        {
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: validationStatus.validationMessage,
                verificationErrorCode: validationStatus.validationErrorCode
            )
        }

        do {
            guard try credentialVerifier.verify(credential: credential) else {
                return VerificationResult(
                    verificationStatus: false,
                    verificationMessage: CredentialVerifierConstants.errorMessageVerificationFailed,
                    verificationErrorCode: CredentialVerifierConstants.errorCodeVerificationFailed
                )
            }
            return VerificationResult(
                verificationStatus: true,
                verificationMessage: validationStatus.validationMessage,
                verificationErrorCode: validationStatus.validationErrorCode
            )
        } catch let exception as ValidationException {
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: exception.errorMessage,
                verificationErrorCode: exception.errorCode
            )
        } catch let exception as LikelyTamperedException {
            // Must not fall into the generic catch, which would reuse the validation code (an expired and tampered
            // mDL would otherwise report ERR_VC_EXPIRED).
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: exception.errorMessage,
                verificationErrorCode: exception.errorCode
            )
        } catch {
            // mso_mdoc is the only format, and an expired mDL that fails verification must not report ERR_VC_EXPIRED,
            // so the code is always ERR_SIGNATURE_VERIFICATION_FAILED here.
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: CredentialVerifierConstants.exceptionDuringVerification + errorMessage(of: error),
                verificationErrorCode: CredentialVerifierConstants.errorCodeVerificationFailed
            )
        }
    }
}
