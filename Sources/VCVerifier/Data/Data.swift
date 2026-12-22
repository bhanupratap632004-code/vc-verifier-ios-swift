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

/// Status of a credential for one status purpose (`revocation` or `suspension`). Mirrors the Kotlin
/// `CredentialStatusResult`.
///
/// `isValid` is false with a nil `error` when the status was read and the credential is revoked or suspended, and
/// false with an `error` when the status could not be determined.
public struct CredentialStatusResult: Sendable, Equatable {
    public let isValid: Bool
    public let error: StatusCheckException?

    public init(isValid: Bool, error: StatusCheckException?) {
        self.isValid = isValid
        self.error = error
    }
}

/// The verification result together with the credential status per purpose. Mirrors the Kotlin
/// `CredentialVerificationSummary`.
///
/// `credentialStatus` is empty when verification fails, since the status is only checked for a verified credential.
public struct CredentialVerificationSummary: Sendable, Equatable {
    public let verificationResult: VerificationResult
    public let credentialStatus: [String: CredentialStatusResult]

    public init(verificationResult: VerificationResult, credentialStatus: [String: CredentialStatusResult]) {
        self.verificationResult = verificationResult
        self.credentialStatus = credentialStatus
    }
}

/// The status value read from an `mso_mdoc` Token Status List. Mirrors the Kotlin `MdocCredentialStatus`.
enum MdocCredentialStatus: Sendable, Equatable {
    case valid
    case invalid
    case suspended
}
