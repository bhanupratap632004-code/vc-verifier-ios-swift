import Foundation

struct UnknownException: Error, Sendable, Equatable, LocalizedError {
    let message: String?

    var errorDescription: String? { message }
}
