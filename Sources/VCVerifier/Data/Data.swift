public struct VerificationResult: Sendable, Equatable {
    public let verificationStatus: Bool
    public let verificationMessage: String
    public let verificationErrorCode: String

    init(verificationStatus: Bool, verificationMessage: String = "", verificationErrorCode: String) {
        self.verificationStatus = verificationStatus
        self.verificationMessage = verificationMessage
        self.verificationErrorCode = verificationErrorCode
    }
}

struct ValidationStatus: Sendable, Equatable {
    let validationMessage: String
    let validationErrorCode: String
}

/// `isValid` is false with a nil `error` when revoked or suspended, and false with an `error` when undetermined.
public struct CredentialStatusResult: Sendable, Equatable {
    public let isValid: Bool
    public let error: StatusCheckException?
}

public struct CredentialVerificationSummary: Sendable, Equatable {
    public let verificationResult: VerificationResult
    public let credentialStatus: [String: CredentialStatusResult]
}

enum MdocCredentialStatus: Sendable, Equatable {
    case valid
    case invalid
    case suspended
}
