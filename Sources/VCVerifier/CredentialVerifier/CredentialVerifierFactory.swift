struct CredentialVerifierFactory: Sendable {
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
