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

    /// The credential parsed once, so validation, verification and the status check share one parse.
    func prepare(credential: String) -> any PreparedCredential
}

extension VerifiableCredential {
    func checkStatus(credential: String, statusPurposes: [String]?) async throws -> [String: CredentialStatusResult] {
        throw UnsupportedOperationException(
            message: "Credential status checking not supported for this credential format"
        )
    }

    /// For a format without its own parsed form: every check reads the credential string again.
    func prepare(credential: String) -> any PreparedCredential {
        UnparsedCredential(verifiableCredential: self, credential: credential)
    }
}

/// A credential parsed once by its `VerifiableCredential`. The checks behave as the `VerifiableCredential` methods
/// of the same name.
protocol PreparedCredential {
    func validate() -> ValidationStatus

    func verify() throws -> Bool

    func checkStatus(statusPurposes: [String]?) async throws -> [String: CredentialStatusResult]
}

extension PreparedCredential {
    /// `validateKeyBindingJwt` applies to SD-JWT only; other formats ignore it, as in Kotlin.
    func validate(validateKeyBindingJwt: Bool) -> ValidationStatus {
        validate()
    }
}

private struct UnparsedCredential: PreparedCredential {
    let verifiableCredential: any VerifiableCredential
    let credential: String

    func validate() -> ValidationStatus {
        verifiableCredential.validate(credential: credential)
    }

    func verify() throws -> Bool {
        try verifiableCredential.verify(credential: credential)
    }

    func checkStatus(statusPurposes: [String]?) async throws -> [String: CredentialStatusResult] {
        try await verifiableCredential.checkStatus(credential: credential, statusPurposes: statusPurposes)
    }
}
