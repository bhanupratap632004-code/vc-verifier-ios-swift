import Foundation

/// Failures of `NetworkManagerClient`. Mirrors the Kotlin `NetworkManagerClientExceptions`, with the same messages.
enum NetworkManagerClientExceptions: Error, Sendable, Equatable, LocalizedError {
    case networkRequestTimeout
    case networkRequestFailed(String)

    var message: String {
        switch self {
        case .networkRequestTimeout:
            return "Connection timeout"
        case .networkRequestFailed(let error):
            return "Network request failed with error response - \(error)"
        }
    }

    var errorDescription: String? { message }
}
