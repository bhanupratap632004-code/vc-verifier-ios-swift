import SwiftCBOR
import X509

/// One received IssuerSignedItem, decoded by `decodeIssuerSignedItems`. Mirrors the Kotlin
/// `DecodedIssuerSignedItem`.
///
/// `index` is the position in its namespace array; it lines up with the as-received bytes used for the digest.
/// `encoded` is the content of the tag-24 byte string as parsed (IssuerSignedItemBytes).
/// `random` is the salt, or nil when absent. Its length is checked by the verifier.
struct DecodedIssuerSignedItem {
    let namespace: String
    let digestId: UInt64
    let elementIdentifier: String
    let elementValue: CBOR
    let index: Int
    let random: CBOR?
    let encoded: [UInt8]
}

/// Decodes every IssuerSignedItem in `namespaces`. Used by both validation (docType field checks, before the
/// signature) and verification (digests), so items are read the same way in both.
///
/// Each item must be a tag-24 byte string holding a map with a text `elementIdentifier`, an `elementValue` and
/// an unsigned `digestID`. Range, salt and duplicate checks are left to the verifier.
///
/// Namespaces are read in sorted order: decoded CBOR maps don't keep the issuer's key order, and a fixed order
/// keeps the reported error stable when more than one namespace is malformed.
func decodeIssuerSignedItems(_ namespaces: [CBOR: CBOR]) throws -> [DecodedIssuerSignedItem] {
    var named: [(namespace: String, items: CBOR)] = []
    for (key, value) in namespaces {
        guard let namespace = key.stringValue else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidValueDigests,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValueDigests
            )
        }
        named.append((namespace, value))
    }
    var decoded: [DecodedIssuerSignedItem] = []
    for (namespace, items) in named.sorted(by: { $0.namespace < $1.namespace }) {
        guard let namespaceData = items.arrayValue else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidIssuerSignedItem,
                errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
            )
        }
        for (index, item) in namespaceData.enumerated() {
            decoded.append(try decodeIssuerSignedItem(namespace: namespace, index: index, item: item))
        }
    }
    return decoded
}

private func decodeIssuerSignedItem(namespace: String, index: Int, item: CBOR) throws -> DecodedIssuerSignedItem {
    guard let encoded = item.encodedCborBytes else {
        throw ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidIssuerSignedItem,
            errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
        )
    }
    let invalidContent = ValidationException(
        errorMessage: CredentialValidatorConstants.errorMessageInvalidIssuerSignedItemContent,
        errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
    )
    guard let decodedItem = try? StrictCbor.decode(encoded), let decodedMap = decodedItem.mapValue else {
        throw invalidContent
    }
    guard let elementIdentifier = decodedMap.getOrNull(MsoMdocConstants.elementIdentifier)?.stringValue,
        let elementValue = decodedMap.getOrNull(MsoMdocConstants.elementValue)
    else {
        throw invalidContent
    }
    guard let digestId = decodedMap.getOrNull(MsoMdocConstants.digestId)?.unsignedIntValue else {
        throw ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMissingDigestId,
            errorCode: CredentialValidatorConstants.errorCodeInvalidDigestId
        )
    }
    return DecodedIssuerSignedItem(
        namespace: namespace,
        digestId: digestId,
        elementIdentifier: elementIdentifier,
        elementValue: elementValue,
        index: index,
        random: decodedMap.getOrNull(MsoMdocConstants.random),
        encoded: encoded
    )
}

extension Array where Element == DecodedIssuerSignedItem {
    /// Value of `identifier` in `namespace` as text (a tstr's content, otherwise its description), or nil when the
    /// element is not disclosed. Mirrors the Kotlin `elementText`.
    func elementText(_ identifier: String, namespace: String) -> String? {
        let match = first { $0.namespace == namespace && $0.elementIdentifier == identifier }
        guard let value = match?.elementValue else {
            return nil
        }
        return value.stringValue ?? String(describing: value)
    }
}

/// The parsed parts of an mdoc that validation and verification read. Mirrors the Kotlin `MsoMdocCredentialData`.
/// The document signer certificate: the first certificate of x5chain (COSE header 33) in the unprotected header,
/// which is either one DER certificate (bstr) or an array of them. A certificate present only in the protected header
/// is ignored. Nil when x5chain is absent, empty, of another type, or not a parsable certificate. Mirrors the Kotlin
/// `extractDocumentSignerCertificate`.
func extractDocumentSignerCertificate(_ issuerAuth: [CBOR]) -> Certificate? {
    guard issuerAuth.count > 1,
        let x5chain = issuerAuth[1].untagged.mapValue?[.unsignedInt(MsoMdocConstants.x5chainHeaderLabel)]
    else {
        return nil
    }
    let certificateBytes: [UInt8]?
    switch x5chain.untagged {
    case .byteString(let bytes):
        certificateBytes = bytes
    case .array(let certificates):
        certificateBytes = certificates.first?.untagged.byteStringValue
    default:
        certificateBytes = nil
    }
    return certificateBytes.flatMap { try? Certificate(derEncoded: $0) }
}

struct MsoMdocCredentialData {
    let docType: CBOR?
    let issuerSigned: IssuerSigned
    let mso: [CBOR: CBOR]
    /// The document signer certificate from issuerAuth, see `extractDocumentSignerCertificate`.
    let issuerCertificate: Certificate?

    struct IssuerSigned {
        /// COSE_Sign1: `[protected, unprotected, payload, signature]`.
        let issuerAuth: [CBOR]
        let namespaces: [CBOR: CBOR]
        /// Exact on-the-wire bytes of each nameSpaces array element (full tag-24 IssuerSignedItemBytes), keyed by
        /// namespace and in the same order as the decoded `namespaces` arrays. Empty when not captured.
        let encodedNameSpaceItems: [String: [[UInt8]]]
    }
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
