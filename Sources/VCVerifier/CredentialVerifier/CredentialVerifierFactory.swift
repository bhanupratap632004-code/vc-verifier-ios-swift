struct CredentialVerifierFactory: Sendable {
    let networkManager: NetworkManagerClient

    init(networkManager: NetworkManagerClient = .shared) {
        self.networkManager = networkManager
    }

    func create(
        credential: String,
        credentialFormat: CredentialFormat,
        mdocOptions: MsoMdocVerificationOptions = MsoMdocVerificationOptions()
    ) -> any VerifiableCredential {
        switch credentialFormat {
        case .msoMdoc:
            return MsoMdocVerifiableCredential(
                credential: credential,
                options: mdocOptions,
                networkManager: networkManager
            )
        }
    }
}
