import Foundation

/// Internal failure of the `mso_mdoc` status check, carrying one of the `MdocStatusConstants` error codes.
/// Mirrors the Kotlin `MdocStatusCheckException`.
struct MdocStatusCheckException: Error, Sendable, Equatable, LocalizedError {
    let errorCode: String
    let message: String

    var errorDescription: String? { message }
}
