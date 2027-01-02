protocol VerifiableCredential {
    func validate() -> ValidationStatus

    func verify() throws -> Bool

    func checkStatus(statusPurposes: [String]?) async throws -> [String: CredentialStatusResult]
}

extension VerifiableCredential {
    func checkStatus(statusPurposes: [String]?) async throws -> [String: CredentialStatusResult] {
        throw UnsupportedOperationException(
            message: "Credential status checking not supported for this credential format"
        )
    }
}
