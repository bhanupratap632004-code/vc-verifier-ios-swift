import Foundation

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
