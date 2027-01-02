import Foundation

struct MdocStatusCheckException: Error, Sendable, Equatable, LocalizedError {
    let errorCode: String
    let message: String

    var errorDescription: String? { message }
}
