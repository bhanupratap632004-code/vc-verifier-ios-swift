protocol VerifiableCredential: Sendable {
    func validate(credential: String) -> ValidationStatus

    func verify(credential: String) throws -> Bool

    func checkStatus(credential: String, statusPurposes: [String]?) async throws -> [String: CredentialStatusResult]

    func prepare(credential: String) -> any PreparedCredential
}

extension VerifiableCredential {
    func checkStatus(credential: String, statusPurposes: [String]?) async throws -> [String: CredentialStatusResult] {
        throw UnsupportedOperationException(
            message: "Credential status checking not supported for this credential format"
        )
    }

    func prepare(credential: String) -> any PreparedCredential {
        UnparsedCredential(verifiableCredential: self, credential: credential)
    }
}

protocol PreparedCredential {
    func validate() -> ValidationStatus

    func verify() throws -> Bool

    func checkStatus(statusPurposes: [String]?) async throws -> [String: CredentialStatusResult]
}

extension PreparedCredential {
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
