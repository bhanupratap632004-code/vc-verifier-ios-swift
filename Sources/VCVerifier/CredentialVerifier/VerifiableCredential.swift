/// One credential format's checks. Mirrors the Kotlin `VerifiableCredential` interface.
protocol VerifiableCredential: Sendable {
    /// Structural checks that run before the signature. An empty `ValidationStatus` means validation passed.
    func validate(credential: String) -> ValidationStatus

    /// Signature and integrity checks. Returns true when the credential verifies; throws when a check fails.
    func verify(credential: String) throws -> Bool

    /// The credential status per purpose (for example `revocation`), keeping only `statusPurposes` (all when nil or
    /// empty). An empty map means the credential has no status to check. Formats without status checking throw
    /// `UnsupportedOperationException`, as in Kotlin.
    func checkStatus(credential: String, statusPurposes: [String]?) async throws -> [String: CredentialStatusResult]
}

extension VerifiableCredential {
    /// `validateKeyBindingJwt` applies to SD-JWT only; other formats ignore it, as in Kotlin.
    func validate(credential: String, validateKeyBindingJwt: Bool) -> ValidationStatus {
        validate(credential: credential)
    }

    func checkStatus(credential: String, statusPurposes: [String]?) async throws -> [String: CredentialStatusResult] {
        throw UnsupportedOperationException(
            message: "Credential status checking not supported for this credential format"
        )
    }
}
