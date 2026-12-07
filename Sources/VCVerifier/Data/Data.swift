/// Result of `CredentialsVerifier.verify`. Mirrors the Kotlin `VerificationResult`.
///
/// `verificationStatus` is true with `ERR_VC_EXPIRED` when the credential is genuine but expired.
public struct VerificationResult: Sendable, Equatable {
    public let verificationStatus: Bool
    public let verificationMessage: String
    public let verificationErrorCode: String

    public init(verificationStatus: Bool, verificationMessage: String = "", verificationErrorCode: String) {
        self.verificationStatus = verificationStatus
        self.verificationMessage = verificationMessage
        self.verificationErrorCode = verificationErrorCode
    }
}

/// Result of `VerifiableCredential.validate`. Empty message and code mean validation passed.
/// Mirrors the Kotlin `ValidationStatus`.
struct ValidationStatus: Sendable, Equatable {
    let validationMessage: String
    let validationErrorCode: String
}
