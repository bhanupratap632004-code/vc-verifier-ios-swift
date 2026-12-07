import Foundation

/// An unexpected failure that has no specific error code. Mirrors the Kotlin `UnknownException`.
struct UnknownException: Error, Sendable, Equatable, LocalizedError {
    let message: String?

    var errorDescription: String? { message }
}
