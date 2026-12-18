/// Token Status List (draft-ietf-oauth-status-list) constants for `mso_mdoc`. Mirrors the Kotlin
/// `MdocStatusConstants`.
///
/// Error code values must stay identical to Kotlin so both libraries report the same codes.
enum MdocStatusConstants {
    // MARK: Error codes

    static let statusReferenceMalformed = "STATUS_REFERENCE_MALFORMED"
    static let statusListFetchFailed = "STATUS_LIST_FETCH_FAILED"
    static let statusListInvalidSignature = "STATUS_LIST_INVALID_SIGNATURE"
    static let statusListUntrustedIssuer = "STATUS_LIST_UNTRUSTED_ISSUER"
    static let statusListUriMismatch = "STATUS_LIST_URI_MISMATCH"
    static let statusListExpired = "STATUS_LIST_EXPIRED"
    static let statusListNotActive = "STATUS_LIST_NOT_ACTIVE"
    static let statusListMalformed = "STATUS_LIST_MALFORMED"
    static let statusListDecompressionFailed = "STATUS_LIST_DECOMPRESSION_FAILED"
    static let statusListIndexOutOfBounds = "STATUS_LIST_INDEX_OUT_OF_BOUNDS"
    static let statusProfileUnsupported = "STATUS_PROFILE_UNSUPPORTED"

    // MARK: COSE and CWT labels

    static let coseSign1Tag: UInt64 = 18
    static let coseHeaderAlg: UInt64 = 1
    static let coseHeaderTyp: UInt64 = 16
    static let coseHeaderX5chain: UInt64 = 33
    static let cwtClaimSub: UInt64 = 2
    static let cwtClaimExp: UInt64 = 4
    static let cwtClaimNbf: UInt64 = 5
    static let cwtClaimIat: UInt64 = 6
    static let cwtClaimStatusList: UInt64 = 65_533
    static let cwtClaimTtl: UInt64 = 65_534
    static let statusListTyp = "application/statuslist+cwt"
    static let statusListBitsKey = "bits"
    static let statusListLstKey = "lst"

    // MARK: MSO status reference

    static let msoStatusKey = "status"
    static let msoStatusListKey = "status_list"
    static let msoStatusUriKey = "uri"
    static let msoStatusIdxKey = "idx"

    // MARK: Status values

    static let ietfBits1 = 1
    static let ietfBits2 = 2
    static let statusValueValid = 0
    static let statusValueInvalid = 1
    static let statusValueSuspended = 2
    static let statusValueUnused = 3

    /// Shared 16 MB cap for a status list CWT body and for the decompressed `lst` (~67 million 2-bit statuses).
    static let maxStatusListBytes = 16 * 1024 * 1024

    // MARK: Status purposes

    static let statusPurposeRevocation = "revocation"
    static let statusPurposeSuspension = "suspension"
}
