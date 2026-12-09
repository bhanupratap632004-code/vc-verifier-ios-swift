import Foundation

/// Received credential data does not match what the issuer signed (for example a digest mismatch), as opposed to a
/// structural or validation problem. Mirrors the Kotlin `LikelyTamperedException`.
struct LikelyTamperedException: Error, Sendable, Equatable, LocalizedError {
    let errorMessage: String
    let errorCode: String

    init(
        errorMessage: String = CredentialValidatorConstants.errorMessageLikelyTampered,
        errorCode: String = CredentialValidatorConstants.errorCodeLikelyTampered
    ) {
        self.errorMessage = errorMessage
        self.errorCode = errorCode
    }

    var errorDescription: String? { errorMessage }
}
