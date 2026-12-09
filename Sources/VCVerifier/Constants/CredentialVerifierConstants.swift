/// Verification error codes and messages. Mirrors the Kotlin `CredentialVerifierConstants`.
///
/// Values must stay identical to Kotlin so both libraries report the same codes and messages.
/// Only the entries used by `mso_mdoc` verification are included for now.
enum CredentialVerifierConstants {
    static let exceptionDuringVerification = "Exception during Verification: "
    static let errorMessageVerificationFailed = "Verification Failed"
    static let errorCodeVerificationFailed = "ERR_SIGNATURE_VERIFICATION_FAILED"
}
