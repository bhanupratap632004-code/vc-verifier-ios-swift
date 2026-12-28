import Foundation

/// The library's entry point. Mirrors the Kotlin `CredentialsVerifier`.
///
/// ```swift
/// let result = CredentialsVerifier().verify(credential: mdoc, credentialFormat: .msoMdoc)
/// if result.verificationStatus { ... }
///
/// let summary = try await CredentialsVerifier().verifyAndGetCredentialStatus(
///     credential: mdoc,
///     credentialFormat: .msoMdoc
/// )
/// if summary.credentialStatus["revocation"]?.isValid == false { ... }
/// ```
public struct CredentialsVerifier: Sendable {
    private let credentialVerifierFactory: CredentialVerifierFactory
    private let currentTime: @Sendable () -> Date

    public init() {
        self.init(currentTime: { Date() })
    }

    /// `currentTime` replaces the clock for the mso_mdoc time checks, and `networkManager` the client for the
    /// status list fetch, so tests can pin both.
    init(
        currentTime: @escaping @Sendable () -> Date,
        networkManager: NetworkManagerClient = .shared
    ) {
        self.currentTime = currentTime
        self.credentialVerifierFactory = CredentialVerifierFactory(networkManager: networkManager)
    }

    /// Validates, then verifies, a credential.
    ///
    /// An expired credential that otherwise verifies returns `verificationStatus` true with `ERR_VC_EXPIRED`, as in
    /// Kotlin. Any verification failure takes precedence over the expiry code.
    ///
    /// - Parameters:
    ///   - validateKeyBindingJwt: SD-JWT only; ignored for other formats.
    ///   - mdocStrictProfile: when `credentialFormat` is mso_mdoc, false relaxes only the mDL DS KeyUsage/EKU check
    ///     and the mDL element type checks; all other mDL checks always run. Temporary, for issuers whose mDLs
    ///     don't yet meet these requirements. Defaults to false, as in Kotlin.
    public func verify(
        credential: String,
        credentialFormat: CredentialFormat,
        validateKeyBindingJwt: Bool = false,
        mdocStrictProfile: Bool = false
    ) -> VerificationResult {
        verificationResult(
            of: prepare(credential, credentialFormat, mdocStrictProfile: mdocStrictProfile),
            validateKeyBindingJwt: validateKeyBindingJwt
        )
    }

    private func verificationResult(
        of credential: any PreparedCredential,
        validateKeyBindingJwt: Bool
    ) -> VerificationResult {
        let validationStatus = credential.validate(validateKeyBindingJwt: validateKeyBindingJwt)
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
            // Must not fall into the generic catch, which would reuse the validation code (an expired and tampered
            // mDL would otherwise report ERR_VC_EXPIRED).
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: exception.errorMessage,
                verificationErrorCode: exception.errorCode
            )
        } catch {
            // mso_mdoc is the only format, and an expired mDL that fails verification must not report ERR_VC_EXPIRED,
            // so the code is always ERR_SIGNATURE_VERIFICATION_FAILED here.
            return VerificationResult(
                verificationStatus: false,
                verificationMessage: CredentialVerifierConstants.exceptionDuringVerification + errorMessage(of: error),
                verificationErrorCode: CredentialVerifierConstants.errorCodeVerificationFailed
            )
        }
    }

    /// The credential status per purpose (`revocation`, `suspension`), keeping only `statusPurposeList` (all when
    /// empty, compared case-insensitively).
    ///
    /// For mso_mdoc this reads the IETF Token Status List that the MSO `status.status_list` points to. An empty map
    /// means the credential has no status list. Failures are reported per purpose in `CredentialStatusResult.error`,
    /// not thrown. Formats without status checking return an empty map, as in Kotlin.
    public func getCredentialStatus(
        credential: String,
        credentialFormat: CredentialFormat,
        statusPurposeList: [String] = []
    ) async throws -> [String: CredentialStatusResult] {
        try await credentialStatus(
            of: prepare(credential, credentialFormat, mdocStrictProfile: false),
            statusPurposeList: statusPurposeList
        )
    }

    private func credentialStatus(
        of credential: any PreparedCredential,
        statusPurposeList: [String]
    ) async throws -> [String: CredentialStatusResult] {
        do {
            return try await credential.checkStatus(statusPurposes: statusPurposeList)
        } catch is UnsupportedOperationException {
            return [:]
        }
    }

    /// Runs `verify`, then `getCredentialStatus` when verification succeeds. The status is not checked for a
    /// credential that fails verification, so `credentialStatus` is empty then. An expired credential that otherwise
    /// verifies still gets its status checked, as in Kotlin.
    public func verifyAndGetCredentialStatus(
        credential: String,
        credentialFormat: CredentialFormat,
        statusPurposeList: [String] = [],
        validateKeyBindingJwt: Bool = false,
        mdocStrictProfile: Bool = false
    ) async throws -> CredentialVerificationSummary {
        let preparedCredential = prepare(credential, credentialFormat, mdocStrictProfile: mdocStrictProfile)
        let verificationResult = self.verificationResult(
            of: preparedCredential,
            validateKeyBindingJwt: validateKeyBindingJwt
        )
        guard verificationResult.verificationStatus else {
            return CredentialVerificationSummary(verificationResult: verificationResult, credentialStatus: [:])
        }
        let credentialStatus = try await self.credentialStatus(
            of: preparedCredential,
            statusPurposeList: statusPurposeList
        )
        return CredentialVerificationSummary(verificationResult: verificationResult, credentialStatus: credentialStatus)
    }

    /// The credential parsed once. Every check, the status check included, uses `currentTime`.
    private func prepare(
        _ credential: String,
        _ credentialFormat: CredentialFormat,
        mdocStrictProfile: Bool
    ) -> any PreparedCredential {
        let verifiableCredential = credentialVerifierFactory.get(
            credentialFormat: credentialFormat,
            mdocOptions: MsoMdocVerificationOptions(strictMdlProfile: mdocStrictProfile, currentTime: currentTime)
        )
        return verifiableCredential.prepare(credential: credential)
    }
}
