import Foundation

struct ValidationException: Error, Sendable, Equatable, LocalizedError {
    let errorMessage: String
    let errorCode: String

    var errorDescription: String? { errorMessage }
}
