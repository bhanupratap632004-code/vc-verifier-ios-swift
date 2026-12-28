import Foundation
import SwiftCBOR
import X509

/// An `mso_mdoc` credential decoded by `MsoMdocParser`.
struct ParsedMsoMdoc {
    let decodedCredential: [CBOR: CBOR]
    let credentialData: MsoMdocCredentialData
    /// True for shape A (OpenID4VCI 1.0), which has no outer docType.
    let isLatest: Bool
    /// The decoded base64url bytes, kept so the raw IssuerSignedItemBytes can be captured later.
    let credentialBytes: [UInt8]
}

/// Decodes `mso_mdoc` credentials. Used by the validator, the verifier and the status check, so none of them
/// depends on another to read a credential.
///
/// The IssuerSigned part is found in any of the three shapes:
///
/// - Shape A (OpenID4VCI 1.0, `isLatest` true): `{issuerAuth, nameSpaces}`
/// - Shape B (legacy): `{docType, issuerSigned: {issuerAuth, nameSpaces}}`
/// - Shape C (legacy): `{documents: [{docType, issuerSigned: {issuerAuth, nameSpaces}}]}`, with exactly one
///   document, since one verification result cannot speak for several
///
/// The MSO must be `#6.24(bstr .cbor MobileSecurityObject)` in every shape.
struct MsoMdocParser {
    /// `captureRawNameSpaces` also captures the as-received IssuerSignedItemBytes that the digests are checked
    /// against. Only verification needs them.
    func parse(credential: String, captureRawNameSpaces: Bool = true) throws -> ParsedMsoMdoc {
        let parsed = try parseStructure(credential)
        return captureRawNameSpaces ? try withEncodedNameSpaceItems(parsed) : parsed
    }

    /// `parsed` with the as-received IssuerSignedItemBytes captured.
    func withEncodedNameSpaceItems(_ parsed: ParsedMsoMdoc) throws -> ParsedMsoMdoc {
        let credentialData = parsed.credentialData
        return ParsedMsoMdoc(
            decodedCredential: parsed.decodedCredential,
            credentialData: MsoMdocCredentialData(
                docType: credentialData.docType,
                issuerSigned: MsoMdocCredentialData.IssuerSigned(
                    issuerAuth: credentialData.issuerSigned.issuerAuth,
                    namespaces: credentialData.issuerSigned.namespaces,
                    encodedNameSpaceItems: try captureEncodedNameSpaceItems(parsed.credentialBytes)
                ),
                mso: credentialData.mso,
                issuerCertificate: credentialData.issuerCertificate
            ),
            isLatest: parsed.isLatest,
            credentialBytes: parsed.credentialBytes
        )
    }

    private func parseStructure(_ credential: String) throws -> ParsedMsoMdoc {
        let decodedData: Data
        do {
            decodedData = try Base64Decoder().decodeFromBase64Url(credential)
        } catch {
            throw UnknownException(message: "Error on decoding base64Url encoded data \(error)")
        }
        let credentialBytes = [UInt8](decodedData)

        let decoded: CBOR?
        do {
            decoded = try StrictCbor.decode(credentialBytes)
        } catch {
            throw UnknownException(message: "Error on decoding CBOR encoded data \(error)")
        }
        guard let decodedCredential = decoded?.mapValue else {
            throw UnknownException(message: "Invalid mDoc structure")
        }

        let (issuerAuth, namespaces, isLatest) = try getIssuerSignedData(decodedCredential)
        try validateMsoPayload(issuerAuth)
        let mso = try extractMso(issuerAuth)

        let credentialData = MsoMdocCredentialData(
            docType: mso.getOrNull(MsoMdocConstants.docType),
            issuerSigned: MsoMdocCredentialData.IssuerSigned(
                issuerAuth: issuerAuth,
                namespaces: namespaces,
                encodedNameSpaceItems: [:]
            ),
            mso: mso,
            issuerCertificate: extractDocumentSignerCertificate(issuerAuth)
        )
        return ParsedMsoMdoc(
            decodedCredential: decodedCredential,
            credentialData: credentialData,
            isLatest: isLatest,
            credentialBytes: credentialBytes
        )
    }

    private func captureEncodedNameSpaceItems(_ credentialBytes: [UInt8]) throws -> [String: [[UInt8]]] {
        do {
            return try MsoMdocNameSpacesRawBytes.extract(credentialBytes)
        } catch {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidNameSpacesEncoding,
                errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
            )
        }
    }

    private func getIssuerAuth(_ issuerSigned: [CBOR: CBOR]) throws -> [CBOR] {
        // A COSE_Sign1 tag (18) around issuerAuth is accepted, as in Kotlin.
        guard let issuerAuth = issuerSigned.getOrNull(MsoMdocConstants.issuerAuth)?.untagged.arrayValue else {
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
            guard let documentList = documents.arrayValue,
                let document = documentList.first?.mapValue,
                let issuerSigned = document.getOrNull(MsoMdocConstants.issuerSigned)?.mapValue
            else {
                throw UnknownException(message: "Invalid documents structure in mDoc")
            }
            guard documentList.count == 1 else {
                throw UnknownException(message: "mDoc documents must contain exactly one document")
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
        guard issuerAuth.count > 2, let payloadBytes = issuerAuth[2].untagged.byteStringValue else {
            throw invalidPayload
        }
        let payload: CBOR?
        do {
            payload = try StrictCbor.decode(payloadBytes)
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
            let payloadBytes = issuerAuth[2].untagged.byteStringValue,
            let payload = try? StrictCbor.decode(payloadBytes),
            let msoBytes = payload.encodedCborBytes,
            let mso = try? StrictCbor.decode(msoBytes),
            let msoMap = mso.mapValue
        else {
            throw UnknownException(message: "Invalid Issuer Auth")
        }
        return msoMap
    }
}
