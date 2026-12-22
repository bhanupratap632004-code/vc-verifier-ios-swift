/// Returns the `VerifiableCredential` implementation for a credential format. Mirrors the Kotlin
/// `CredentialVerifierFactory`.
struct CredentialVerifierFactory: Sendable {
    /// The client for the status check fetches. `NetworkManagerClient.shared` except in tests.
    let networkManager: NetworkManagerClient

    init(networkManager: NetworkManagerClient = .shared) {
        self.networkManager = networkManager
    }

    func get(
        credentialFormat: CredentialFormat,
        mdocOptions: MsoMdocVerificationOptions = MsoMdocVerificationOptions()
    ) -> any VerifiableCredential {
        switch credentialFormat {
        case .msoMdoc:
            return MsoMdocVerifiableCredential(options: mdocOptions, networkManager: networkManager)
        }
    }
}
