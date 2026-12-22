import Foundation

/// The operation is not supported for this credential format. Mirrors Kotlin's `UnsupportedOperationException`.
struct UnsupportedOperationException: Error, Sendable, Equatable, LocalizedError {
    let message: String

    var errorDescription: String? { message }
}
