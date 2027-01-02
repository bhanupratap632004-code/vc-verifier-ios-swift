import Foundation

struct UnsupportedOperationException: Error, Sendable, Equatable, LocalizedError {
    let message: String

    var errorDescription: String? { message }
}
