import Foundation
import SwiftCBOR
import X509

/// Keys and limits of the ISO 18013-5 mdoc structures. Mirrors the constants in the Kotlin
/// `MsoMdocVerifiableCredential.kt`.
enum MsoMdocConstants {
    static let documents = "documents"
    static let issuerSigned = "issuerSigned"
    static let issuerAuth = "issuerAuth"
    static let nameSpaces = "nameSpaces"
    static let docType = "docType"
    static let version = "version"
    static let digestAlgorithm = "digestAlgorithm"
    static let digestId = "digestID"
    static let random = "random"
    static let elementIdentifier = "elementIdentifier"
    static let elementValue = "elementValue"
    static let valueDigests = "valueDigests"
    static let deviceKeyInfo = "deviceKeyInfo"
    static let validityInfo = "validityInfo"
    static let signed = "signed"
    static let expectedUpdate = "expectedUpdate"

    /// COSE header label of `alg` (RFC 9052).
    static let coseAlgHeaderLabel: UInt64 = 1
    /// COSE header label of `x5chain` (RFC 9360).
    static let x5chainHeaderLabel: UInt64 = 33
    /// COSE algorithm identifier for ES256 (RFC 9053). ES256 only: ES384 / ES512 / EdDSA are not supported yet,
    /// as in Kotlin.
    static let coseAlgEs256: Int64 = -7

    /// ISO 18013-5: digestID values must be less than 2^31.
    static let digestIdMaxExclusive: UInt64 = 1 << 31
    static let minDigestSaltBytes = 16
    /// MSO version: major 1, any minor (for example "1.0", "1.1").
    static let msoVersionPattern = #"^1\.\d+$"#
    static let supportedDigestAlgorithms: Set<String> = ["SHA-256", "SHA-384", "SHA-512"]
}

/// Returns the MSO digestAlgorithm, or throws when it is missing or not SHA-256 / SHA-384 / SHA-512.
/// Shared by validation and verification, since verify can run without validate.
func requireSupportedDigestAlgorithm(_ mso: [CBOR: CBOR]) throws -> String {
    guard let digestAlgorithm = mso.getOrNull(MsoMdocConstants.digestAlgorithm)?.stringValue,
        MsoMdocConstants.supportedDigestAlgorithms.contains(digestAlgorithm)
    else {
        throw ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidDigestAlgorithm,
            errorCode: CredentialValidatorConstants.errorCodeInvalidDigestAlgorithm
        )
    }
    return digestAlgorithm
}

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
        do {
            _ = try MsoMdocValidator(options: options).validate(credential: credential)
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

    func verify(credential: String) throws -> Bool {
        try MsoMdocVerifier(options: options).verify(credential: credential)
    }

    /// Reads the credential status from the IETF Token Status List that the MSO `status.status_list` points to.
    ///
    /// The status list is fetched only after the issuerAuth signature is checked against its x5chain certificate,
    /// since that certificate decides who may sign the status list. Every failure is reported as a status result,
    /// never thrown, as in Kotlin.
    func checkStatus(credential: String, statusPurposes: [String]?) async -> [String: CredentialStatusResult] {
        do {
            let (_, credentialData, _) = try parse(credential: credential, captureRawNameSpaces: false)
            let checker = MdocStatusListChecker(networkManager: networkManager)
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

    /// Decodes the credential and finds its IssuerSigned part in any of the three shapes:
    ///
    /// - Shape A (OpenID4VCI 1.0, `isLatest` true): `{issuerAuth, nameSpaces}`
    /// - Shape B (legacy): `{docType, issuerSigned: {issuerAuth, nameSpaces}}`
    /// - Shape C (legacy): `{documents: [{docType, issuerSigned: {issuerAuth, nameSpaces}}]}`, first document only
    ///
    /// The MSO must be `#6.24(bstr .cbor MobileSecurityObject)` in every shape.
    ///
    /// `captureRawNameSpaces` (verification) also captures the as-received IssuerSignedItemBytes used for the
    /// digest checks. Validation does not need them, so it skips the extra byte scan.
    func parse(
        credential: String,
        captureRawNameSpaces: Bool = true
    ) throws -> (decodedCredential: [CBOR: CBOR], credentialData: MsoMdocCredentialData, isLatest: Bool) {
        let decodedData: Data
        do {
            decodedData = try Base64Decoder().decodeFromBase64Url(credential)
        } catch {
            throw UnknownException(message: "Error on decoding base64Url encoded data \(error)")
        }

        let decoded: CBOR?
        do {
            decoded = try CBOR.decode([UInt8](decodedData))
        } catch {
            throw UnknownException(message: "Error on decoding CBOR encoded data \(error)")
        }
        guard let decodedCredential = decoded?.mapValue else {
            throw UnknownException(message: "Invalid mDoc structure")
        }

        let (issuerAuth, namespaces, isLatest) = try getIssuerSignedData(decodedCredential)
        try validateMsoPayload(issuerAuth)
        let mso = try extractMso(issuerAuth)

        let encodedNameSpaceItems = try captureRawNameSpaces ? captureEncodedNameSpaceItems(decodedData) : [:]

        let credentialData = MsoMdocCredentialData(
            docType: mso.getOrNull(MsoMdocConstants.docType),
            issuerSigned: MsoMdocCredentialData.IssuerSigned(
                issuerAuth: issuerAuth,
                namespaces: namespaces,
                encodedNameSpaceItems: encodedNameSpaceItems
            ),
            mso: mso,
            issuerCertificate: extractDocumentSignerCertificate(issuerAuth)
        )
        return (decodedCredential, credentialData, isLatest)
    }

    private func captureEncodedNameSpaceItems(_ decodedData: Data) throws -> [String: [[UInt8]]] {
        do {
            return try MsoMdocNameSpacesRawBytes.extract([UInt8](decodedData))
        } catch {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidNameSpacesEncoding,
                errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
            )
        }
    }

    private func getIssuerAuth(_ issuerSigned: [CBOR: CBOR]) throws -> [CBOR] {
        guard let issuerAuth = issuerSigned.getOrNull(MsoMdocConstants.issuerAuth)?.arrayValue else {
            throw UnknownException(message: "Invalid IssuerAuth structure in mDoc")
        }
        return issuerAuth
    }

    private func getNamespaces(_ issuerSigned: [CBOR: CBOR]) throws -> [CBOR: CBOR] {
        guard let namespaces = issuerSigned.getOrNull(MsoMdocConstants.nameSpaces)?.mapValue else {
            throw UnknownException(message: "Invalid nameSpaces structure in mDoc")
        }
        return namespaces
    }

    private func getIssuerSignedData(
        _ decodedCredential: [CBOR: CBOR]
    ) throws -> (issuerAuth: [CBOR], namespaces: [CBOR: CBOR], isLatest: Bool) {
        if let documents = decodedCredential.getOrNull(MsoMdocConstants.documents) {
            guard let document = documents.arrayValue?.first?.mapValue,
                let issuerSigned = document.getOrNull(MsoMdocConstants.issuerSigned)?.mapValue
            else {
                throw UnknownException(message: "Invalid documents structure in mDoc")
            }
            return (try getIssuerAuth(issuerSigned), try getNamespaces(issuerSigned), false)
        }

        if let issuerSignedItem = decodedCredential.getOrNull(MsoMdocConstants.issuerSigned) {
            guard let issuerSigned = issuerSignedItem.mapValue else {
                throw UnknownException(message: "Invalid issuerSigned structure in mDoc")
            }
            return (try getIssuerAuth(issuerSigned), try getNamespaces(issuerSigned), false)
        }

        let hasIssuerAuth = decodedCredential.getOrNull(MsoMdocConstants.issuerAuth) != nil
        let hasNameSpaces = decodedCredential.getOrNull(MsoMdocConstants.nameSpaces) != nil
        if hasIssuerAuth && hasNameSpaces {
            return (try getIssuerAuth(decodedCredential), try getNamespaces(decodedCredential), true)
        }

        throw UnknownException(message: "Invalid issuerSigned structure in mDoc")
    }

    /// ISO 18013-5 §9.1.2.4: the payload is `#6.24(bstr .cbor MobileSecurityObject)` for every shape.
    private func validateMsoPayload(_ issuerAuth: [CBOR]) throws {
        let invalidPayload = ValidationException(
            errorMessage: "Invalid issuerAuth payload",
            errorCode: CredentialValidatorConstants.errorCodeInvalidMso
        )
        guard issuerAuth.count > 2, let payloadBytes = issuerAuth[2].byteStringValue else {
            throw invalidPayload
        }
        let payload: CBOR?
        do {
            payload = try CBOR.decode(payloadBytes)
        } catch {
            throw invalidPayload
        }
        guard let payload else {
            throw invalidPayload
        }
        guard payload.encodedCborBytes != nil else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageMsoNotTagged,
                errorCode: CredentialValidatorConstants.errorCodeInvalidMso
            )
        }
    }

    /// The MobileSecurityObject map inside the tag-24 payload. Call after `validateMsoPayload`.
    private func extractMso(_ issuerAuth: [CBOR]) throws -> [CBOR: CBOR] {
        guard issuerAuth.count > 2,
            let payloadBytes = issuerAuth[2].byteStringValue,
            let payload = try? CBOR.decode(payloadBytes),
            let msoBytes = payload.encodedCborBytes,
            let mso = try? CBOR.decode(msoBytes),
            let msoMap = mso.mapValue
        else {
            throw UnknownException(message: "Invalid Issuer Auth")
        }
        return msoMap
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
