import SwiftCBOR
import X509

struct DecodedIssuerSignedItem {
    let namespace: String
    let digestId: UInt64
    let elementIdentifier: String
    let elementValue: CBOR
    let index: Int
    let random: CBOR?
    let encoded: [UInt8]
}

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
    func elementText(_ identifier: String, namespace: String) -> String? {
        let match = first { $0.namespace == namespace && $0.elementIdentifier == identifier }
        guard let value = match?.elementValue else {
            return nil
        }
        return value.stringValue ?? String(describing: value)
    }
}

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
    let issuerCertificate: Certificate?

    struct IssuerSigned {
        let issuerAuth: [CBOR]
        let namespaces: [CBOR: CBOR]
        let encodedNameSpaceItems: [String: [[UInt8]]]
    }
}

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
