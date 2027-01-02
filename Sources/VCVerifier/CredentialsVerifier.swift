import Foundation

public struct CredentialsVerifier: Sendable {
    private let credentialVerifierFactory: CredentialVerifierFactory
    private let currentTime: @Sendable () -> Date

    public init() {
        self.init(currentTime: { Date() })
    }

    init(
        currentTime: @escaping @Sendable () -> Date,
        networkManager: NetworkManagerClient = .shared
    ) {
        self.currentTime = currentTime
        self.credentialVerifierFactory = CredentialVerifierFactory(networkManager: networkManager)
    }

    public func verify(
        credential: String,
        credentialFormat: CredentialFormat,
        mdocStrictProfile: Bool = false
    ) -> VerificationResult {
        verificationResult(
            of: verifiableCredential(credential, credentialFormat, mdocStrictProfile: mdocStrictProfile)
        )
    }

    public func getCredentialStatus(
        credential: String,
        credentialFormat: CredentialFormat,
        statusPurposeList: [String] = []
    ) async throws -> [String: CredentialStatusResult] {
        try await credentialStatus(
            of: verifiableCredential(credential, credentialFormat, mdocStrictProfile: false),
            statusPurposeList: statusPurposeList
        )
    }

    public func verifyAndGetCredentialStatus(
        credential: String,
        credentialFormat: CredentialFormat,
        statusPurposeList: [String] = [],
        mdocStrictProfile: Bool = false
    ) async throws -> CredentialVerificationSummary {
        let parsedCredential = verifiableCredential(
            credential,
            credentialFormat,
            mdocStrictProfile: mdocStrictProfile
        )
        let verificationResult = self.verificationResult(of: parsedCredential)
        guard verificationResult.verificationStatus else {
            return CredentialVerificationSummary(verificationResult: verificationResult, credentialStatus: [:])
        }
        let credentialStatus = try await self.credentialStatus(
            of: parsedCredential,
            statusPurposeList: statusPurposeList
        )
        return CredentialVerificationSummary(verificationResult: verificationResult, credentialStatus: credentialStatus)
    }

    // MARK: Helpers

    private func verifiableCredential(
        _ credential: String,
        _ credentialFormat: CredentialFormat,
        mdocStrictProfile: Bool
    ) -> any VerifiableCredential {
        credentialVerifierFactory.create(
            credential: credential,
            credentialFormat: credentialFormat,
            mdocOptions: MsoMdocVerificationOptions(strictMdlProfile: mdocStrictProfile, currentTime: currentTime)
        )
    }

    private func verificationResult(of credential: any VerifiableCredential) -> VerificationResult {
        let validationStatus = credential.validate()
        if !validationStatus.validationMessage.isEmpty
            && validationStatus.validationErrorCode != CredentialValidatorConstants.errorCodeVcExpired
        {
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: validationStatus.validationMessage,
                verificationErrorCode: validationStatus.validationErrorCode
            )
        }

        do {
            guard try credential.verify() else {
                return VerificationResult(
                    verificationStatus: false,
                    verificationMessage: CredentialVerifierConstants.errorMessageVerificationFailed,
                    verificationErrorCode: CredentialVerifierConstants.errorCodeVerificationFailed
                )
            }
            return VerificationResult(
                verificationStatus: true,
                verificationMessage: validationStatus.validationMessage,
                verificationErrorCode: validationStatus.validationErrorCode
            )
        } catch let exception as ValidationException {
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: exception.errorMessage,
                verificationErrorCode: exception.errorCode
            )
        } catch let exception as LikelyTamperedException {
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: exception.errorMessage,
                verificationErrorCode: exception.errorCode
            )
        } catch {
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: CredentialVerifierConstants.exceptionDuringVerification + errorMessage(of: error),
                verificationErrorCode: CredentialVerifierConstants.errorCodeVerificationFailed
            )
        }
    }

    private func credentialStatus(
        of credential: any VerifiableCredential,
        statusPurposeList: [String]
    ) async throws -> [String: CredentialStatusResult] {
        do {
            return try await credential.checkStatus(statusPurposes: statusPurposeList)
        } catch is UnsupportedOperationException {
            return [:]
        }
    }
}
