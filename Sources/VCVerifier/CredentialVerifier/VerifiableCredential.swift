/// One credential format's checks. Mirrors the Kotlin `VerifiableCredential` interface.
///
/// `checkStatus` is added in the status phase, as in Kotlin.
protocol VerifiableCredential: Sendable {
    /// Structural checks that run before the signature. An empty `ValidationStatus` means validation passed.
    func validate(credential: String) -> ValidationStatus

    /// Signature and integrity checks. Returns true when the credential verifies; throws when a check fails.
    func verify(credential: String) throws -> Bool
}

extension VerifiableCredential {
    /// `validateKeyBindingJwt` applies to SD-JWT only; other formats ignore it, as in Kotlin.
    func validate(credential: String, validateKeyBindingJwt: Bool) -> ValidationStatus {
        validate(credential: credential)
    }
}
