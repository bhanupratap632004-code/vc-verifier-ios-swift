import Foundation
import SwiftCBOR
import X509

/// `mso_mdoc` credentials (ISO 18013-5). Mirrors the Kotlin `MsoMdocVerifiableCredential`.
struct MsoMdocVerifiableCredential: VerifiableCredential {
    let options: MsoMdocVerificationOptions
    /// The client for the status list fetch. `NetworkManagerClient.shared` except in tests.
    let networkManager: NetworkManagerClient

    init(
        options: MsoMdocVerificationOptions = MsoMdocVerificationOptions(),
        networkManager: NetworkManagerClient = .shared
    ) {
        self.options = options
        self.networkManager = networkManager
    }

    func validate(credential: String) -> ValidationStatus {
        prepareMdoc(credential: credential).validate()
    }

    func verify(credential: String) throws -> Bool {
        try prepareMdoc(credential: credential).verify()
    }

    func checkStatus(credential: String, statusPurposes: [String]?) async -> [String: CredentialStatusResult] {
        await prepareMdoc(credential: credential).checkStatus(statusPurposes: statusPurposes)
    }

    func prepare(credential: String) -> any PreparedCredential {
        prepareMdoc(credential: credential)
    }

    private func prepareMdoc(credential: String) -> MsoMdocPreparedCredential {
        MsoMdocPreparedCredential(
            parseResult: Result { try MsoMdocParser().parse(credential: credential, captureRawNameSpaces: false) },
            options: options,
            networkManager: networkManager
        )
    }
}

/// An `mso_mdoc` credential parsed once. A parse failure is kept and reported by each check the way that check
/// reported it before, so the error codes do not depend on whether the credential was prepared.
struct MsoMdocPreparedCredential: PreparedCredential {
    let parseResult: Result<ParsedMsoMdoc, any Error>
    let options: MsoMdocVerificationOptions
    let networkManager: NetworkManagerClient

    func validate() -> ValidationStatus {
        do {
            _ = try MsoMdocValidator(options: options).validate(parseResult)
            return ValidationStatus(validationMessage: "", validationErrorCode: "")
        } catch let exception as ValidationException {
            return ValidationStatus(
                validationMessage: exception.errorMessage,
                validationErrorCode: exception.errorCode
            )
        } catch {
            return ValidationStatus(
                validationMessage: CredentialValidatorConstants.exceptionDuringValidation + errorMessage(of: error),
                validationErrorCode: CredentialValidatorConstants.errorCodeGeneric
            )
        }
    }

    func verify() throws -> Bool {
        try MsoMdocVerifier(options: options).verify(parseResult)
    }

    /// Reads the credential status from the IETF Token Status List that the MSO `status.status_list` points to.
    ///
    /// The status list is fetched only after the issuerAuth signature is checked against its x5chain certificate,
    /// since that certificate decides who may sign the status list. Every failure is reported as a status result,
    /// never thrown, as in Kotlin.
    func checkStatus(statusPurposes: [String]?) async -> [String: CredentialStatusResult] {
        do {
            let credentialData = try parseResult.get().credentialData
            let checker = MdocStatusListChecker(
                networkManager: networkManager,
                cwtValidator: MdocStatusListCwtValidator(currentTime: options.currentTime)
            )
            switch checker.parseStatusPointer(credentialData.mso) {
            case .absent:
                return [:]
            case .malformed(let errorCode, let errorMessage):
                return MdocStatusResults.filterByRequestedPurposes(
                    MdocStatusResults.failure(errorCode: errorCode, errorMessage: errorMessage),
                    statusPurposes: statusPurposes
                )
            case .found:
                guard issuerAuthSignatureBindsCertificate(credentialData) else {
                    return MdocStatusResults.filterByRequestedPurposes(
                        MdocStatusResults.failure(
                            errorCode: MdocStatusConstants.statusListUntrustedIssuer,
                            errorMessage: "mDoc issuerAuth signature is not verified; cannot authorize status signer"
                        ),
                        statusPurposes: statusPurposes
                    )
                }
                return await checker.getStatuses(
                    mso: credentialData.mso,
                    statusPurposes: statusPurposes,
                    issuerCertificate: credentialData.issuerCertificate
                )
            }
        } catch {
            return MdocStatusResults.filterByRequestedPurposes(
                MdocStatusResults.failure(
                    errorCode: MdocStatusConstants.statusReferenceMalformed,
                    errorMessage: "Failed to read MSO status pointer: \(errorMessage(of: error))"
                ),
                statusPurposes: statusPurposes
            )
        }
    }

    /// True when issuerAuth carries a valid signature by its own x5chain certificate.
    private func issuerAuthSignatureBindsCertificate(_ credentialData: MsoMdocCredentialData) -> Bool {
        guard let certificate = credentialData.issuerCertificate else {
            return false
        }
        do {
            try CoseSignatureVerifier().verify(
                coseSign1: credentialData.issuerSigned.issuerAuth,
                publicKey: certificate.publicKey
            )
            return true
        } catch {
            return false
        }
    }
}

/// The message of an error as Kotlin's `exception.message` would read it.
func errorMessage(of error: Error) -> String {
    switch error {
    case let exception as ValidationException:
        return exception.errorMessage
    case let exception as UnknownException:
        return exception.message ?? ""
    case let exception as LikelyTamperedException:
        return exception.errorMessage
    case let exception as SignatureVerificationException:
        return exception.message ?? ""
    default:
        return String(describing: error)
    }
}
