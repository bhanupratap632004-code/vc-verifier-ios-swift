import Foundation

struct SignatureVerificationException: Error, Sendable, Equatable, LocalizedError {
    let message: String?

    var errorDescription: String? { message }
}
