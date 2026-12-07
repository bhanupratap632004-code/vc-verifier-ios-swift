/// Returns the `VerifiableCredential` implementation for a credential format. Mirrors the Kotlin
/// `CredentialVerifierFactory`.
struct CredentialVerifierFactory {
    func get(
        credentialFormat: CredentialFormat,
        mdocOptions: MsoMdocVerificationOptions = MsoMdocVerificationOptions()
    ) -> any VerifiableCredential {
        switch credentialFormat {
        case .msoMdoc:
            return MsoMdocVerifiableCredential(options: mdocOptions)
        }
    }
}
