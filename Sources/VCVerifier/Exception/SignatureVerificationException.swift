import Foundation

/// The credential signature could not be verified. Mirrors the Kotlin `SignatureVerificationException`.
struct SignatureVerificationException: Error, Sendable, Equatable, LocalizedError {
    let message: String?

    var errorDescription: String? { message }
}
