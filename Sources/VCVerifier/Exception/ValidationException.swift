import Foundation

/// A validation or verification check failed with a known error code. Mirrors the Kotlin `ValidationException`.
struct ValidationException: Error, Sendable, Equatable, LocalizedError {
    let errorMessage: String
    let errorCode: String

    var errorDescription: String? { errorMessage }
}
