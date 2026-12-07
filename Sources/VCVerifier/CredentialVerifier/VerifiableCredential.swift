/// One credential format's checks. Mirrors the Kotlin `VerifiableCredential` interface.
///
/// Validation phase: only `validate` for now. `verify` and `checkStatus` are added in the verification and status
/// phases, as in Kotlin.
protocol VerifiableCredential: Sendable {
    /// Structural checks that run before the signature. An empty `ValidationStatus` means validation passed.
    func validate(credential: String) -> ValidationStatus
}

extension VerifiableCredential {
    /// `validateKeyBindingJwt` applies to SD-JWT only; other formats ignore it, as in Kotlin.
    func validate(credential: String, validateKeyBindingJwt: Bool) -> ValidationStatus {
        validate(credential: credential)
    }
}
