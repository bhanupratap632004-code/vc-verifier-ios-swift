import Foundation

/// A credential status could not be determined. Mirrors the Kotlin `StatusCheckException`.
public struct StatusCheckException: Error, Sendable, Equatable, LocalizedError {
    public let errorMessage: String
    public let errorCode: StatusCheckErrorCode

    public init(errorMessage: String, errorCode: StatusCheckErrorCode) {
        self.errorMessage = errorMessage
        self.errorCode = errorCode
    }

    public var errorDescription: String? { errorMessage }
}

/// Mirrors the Kotlin `StatusCheckErrorCode`. Raw values are the Kotlin enum names.
///
/// Only the codes used by the `mso_mdoc` status check are included for now.
public enum StatusCheckErrorCode: String, Sendable, CaseIterable {
    case unknownError = "UNKNOWN_ERROR"
    case statusReferenceMalformed = "STATUS_REFERENCE_MALFORMED"
    case statusListFetchFailed = "STATUS_LIST_FETCH_FAILED"
    case statusListInvalidSignature = "STATUS_LIST_INVALID_SIGNATURE"
    case statusListUntrustedIssuer = "STATUS_LIST_UNTRUSTED_ISSUER"
    case statusListUriMismatch = "STATUS_LIST_URI_MISMATCH"
    case statusListExpired = "STATUS_LIST_EXPIRED"
    case statusListNotActive = "STATUS_LIST_NOT_ACTIVE"
    case statusListMalformed = "STATUS_LIST_MALFORMED"
    case statusListDecompressionFailed = "STATUS_LIST_DECOMPRESSION_FAILED"
    case statusListIndexOutOfBounds = "STATUS_LIST_INDEX_OUT_OF_BOUNDS"
    case statusProfileUnsupported = "STATUS_PROFILE_UNSUPPORTED"
}
