import CryptoKit
import Foundation
import SwiftCBOR
import X509

struct MsoMdocVerifier {
    let options: MsoMdocVerificationOptions

    init(options: MsoMdocVerificationOptions = MsoMdocVerificationOptions()) {
        self.options = options
    }

    static var processedHeaderLabels: Set<CBOR> {
        [.unsignedInt(MsoMdocConstants.coseAlgHeaderLabel), .unsignedInt(MsoMdocConstants.x5chainHeaderLabel)]
    }

    func verify(credential: String) throws -> Bool {
        try verify(Result { try MsoMdocParser().parse(credential: credential, captureRawNameSpaces: false) })
    }

    func verify(_ parseResult: Result<ParsedMsoMdoc, any Error>) throws -> Bool {
        do {
            let parsed = try MsoMdocParser().withEncodedNameSpaceItems(try parseResult.get())
            let credentialData = parsed.credentialData
            let issuerSigned = credentialData.issuerSigned
            let issuerAuth = issuerSigned.issuerAuth
            let mso = credentialData.mso

            try verifyCoseHeaders(issuerAuth)
            let dsCertificate = try verifyDsCertificate(credentialData.issuerCertificate)
            let dsPublicKey = try dsCertificateP256Key(dsCertificate)
            try verifySignedWithinDsCertificateValidity(mso, dsCertificate)
            try CoseSignatureVerifier().verify(coseSign1: issuerAuth, publicKey: dsPublicKey)
            let decodedItems = try verifyValueDigests(
                issuerSigned.namespaces,
                encodedNameSpaceItems: issuerSigned.encodedNameSpaceItems,
                mso: mso
            )
            try verifyDocType(parsed.decodedCredential, mso: mso, isLatest: parsed.isLatest)
            if let docTypeVerifier = MdocDocTypes.verifierFor(mso) {
                try docTypeVerifier.verify(
                    items: decodedItems,
                    mso: mso,
                    dsCertificate: dsCertificate,
                    options: options
                )
            }
            return true
        } catch {
            if error is SignatureVerificationException || error is LikelyTamperedException
                || error is ValidationException
            {
                throw error
            }
            throw UnknownException(
                message: "Error while doing verification of credential - \(errorMessage(of: error))"
            )
        }
    }

    private func verifyCoseHeaders(_ issuerAuth: [CBOR]) throws {
        let malformed = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMalformedProtectedHeader,
            errorCode: CredentialValidatorConstants.errorCodeInvalidProtectedHeader
        )
        let missingAlg = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageMissingAlg,
            errorCode: CredentialValidatorConstants.errorCodeMissingAlg
        )
        guard let protectedHeaderBytes = issuerAuth.first?.untagged.byteStringValue else {
            throw malformed
        }
        guard !protectedHeaderBytes.isEmpty else {
            throw missingAlg
        }
        guard let protectedHeader = (try? StrictCbor.decode(protectedHeaderBytes))?.mapValue else {
            throw malformed
        }
        do {
            try CoseHeaderValidator.validate(
                protectedHeader: protectedHeader,
                unprotectedHeader: (issuerAuth.count > 1 ? issuerAuth[1].untagged.mapValue : nil) ?? [:],
                processedLabels: Self.processedHeaderLabels
            )
        } catch let error as CoseHeaderValidator.InvalidHeader {
            throw ValidationException(
                errorMessage: "\(CredentialValidatorConstants.errorMessageInvalidCoseHeader): \(error.reason)",
                errorCode: CredentialValidatorConstants.errorCodeInvalidProtectedHeader
            )
        }
        guard let alg = protectedHeader[.unsignedInt(MsoMdocConstants.coseAlgHeaderLabel)] else {
            throw missingAlg
        }
        // Compared as CBOR, so an unsigned value that wraps to -7 when narrowed (2^64 - 7) is not accepted.
        let es256 = CBOR.negativeInt(UInt64(-1 - MsoMdocConstants.coseAlgEs256))
        guard alg.untagged == es256 else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidMsoAlg,
                errorCode: CredentialValidatorConstants.errorCodeInvalidAlg
            )
        }
    }

    private func verifyDsCertificate(_ issuerCertificate: Certificate?) throws -> Certificate {
        guard let dsCertificate = issuerCertificate else {
            throw SignatureVerificationException(
                message: "Error while doing COSE signature verification - certificate chain is empty"
            )
        }
        try verifyDsCertificateValidity(dsCertificate)
        return dsCertificate
    }

    private func verifyDsCertificateValidity(_ dsCertificate: Certificate) throws {
        let now = options.currentTime()
        if MdocClock.isAfterNow(dsCertificate.notValidBefore, now: now)
            || MdocClock.isBeforeNow(dsCertificate.notValidAfter, now: now)
        {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertValidity,
                errorCode: CredentialValidatorConstants.errorCodeInvalidX5cCertValidity
            )
        }
    }

    private func dsCertificateP256Key(_ dsCertificate: Certificate) throws -> P256.Signing.PublicKey {
        guard let publicKey = P256.Signing.PublicKey(dsCertificate.publicKey) else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertKeyForAlg,
                errorCode: CredentialValidatorConstants.errorCodeInvalidAlg
            )
        }
        return publicKey
    }

    private func verifySignedWithinDsCertificateValidity(_ mso: [CBOR: CBOR], _ dsCertificate: Certificate) throws {
        guard let signed = mso.getOrNull(MsoMdocConstants.validityInfo)?.mapValue?.getOrNull(MsoMdocConstants.signed)
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageMissingSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
            )
        }
        let signedText = signed.untagged.stringValue ?? String(describing: signed)
        guard let signedDate = DateUtils.parseDate(signedText) else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
            )
        }
        if signedDate < dsCertificate.notValidBefore || signedDate > dsCertificate.notValidAfter {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedOutsideDsCert,
                errorCode: CredentialValidatorConstants.errorCodeInvalidSignedOutsideDsCert
            )
        }
    }

    private func verifyValueDigests(
        _ issuerSignedNamespaces: [CBOR: CBOR],
        encodedNameSpaceItems: [String: [[UInt8]]],
        mso: [CBOR: CBOR]
    ) throws -> [DecodedIssuerSignedItem] {
        let digestAlgorithm = try requireSupportedDigestAlgorithm(mso)
        let invalidStructure = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidValueDigestsStructure,
            errorCode: CredentialValidatorConstants.errorCodeInvalidMso
        )
        guard let digestsByNamespace = mso.getOrNull(MsoMdocConstants.valueDigests)?.untagged.mapValue else {
            throw invalidStructure
        }
        let decodedItems = try decodeIssuerSignedItems(issuerSignedNamespaces)
        let itemsByNamespace = Dictionary(grouping: decodedItems, by: \.namespace)

        for namespace in issuerSignedNamespaces.keys.compactMap(\.stringValue).sorted() {
            let namespaceItems = itemsByNamespace[namespace] ?? []
            guard let encodedItems = encodedNameSpaceItems[namespace], encodedItems.count == namespaceItems.count
            else {
                throw ValidationException(
                    errorMessage: CredentialValidatorConstants.errorMessageInvalidValueDigests,
                    errorCode: CredentialValidatorConstants.errorCodeInvalidValueDigests
                )
            }
            guard let namespaceDigests = digestsByNamespace[.utf8String(namespace)] else {
                throw LikelyTamperedException()
            }
            guard let valueDigests = namespaceDigests.untagged.mapValue else {
                throw invalidStructure
            }

            var calculatedDigests: [(digestId: UInt64, digest: [UInt8])] = []
            var digestIds: Set<UInt64> = []
            var elementIdentifiers: Set<String> = []
            for item in namespaceItems {
                let issuerSignedItemBytes = encodedItems[item.index]
                try requireSameItemAsParsed(issuerSignedItemBytes, parsedContent: item.encoded)
                let digest = Self.digest(issuerSignedItemBytes, algorithm: digestAlgorithm)

                guard item.digestId < MsoMdocConstants.digestIdMaxExclusive else {
                    throw ValidationException(
                        errorMessage: CredentialValidatorConstants.errorMessageDigestIdOutOfRange,
                        errorCode: CredentialValidatorConstants.errorCodeInvalidDigestId
                    )
                }
                guard let salt = item.random?.untagged.byteStringValue,
                    salt.count >= MsoMdocConstants.minDigestSaltBytes
                else {
                    throw ValidationException(
                        errorMessage: CredentialValidatorConstants.errorMessageInvalidDigestSalt,
                        errorCode: CredentialValidatorConstants.errorCodeInvalidDigestSalt
                    )
                }
                // Element lookups (for example issuing_country) must not depend on which duplicate wins.
                guard elementIdentifiers.insert(item.elementIdentifier).inserted else {
                    throw ValidationException(
                        errorMessage: CredentialValidatorConstants.errorMessageDuplicateElementIdentifier,
                        errorCode: CredentialValidatorConstants.errorCodeInvalidIssuerSignedItem
                    )
                }
                guard digestIds.insert(item.digestId).inserted else {
                    throw ValidationException(
                        errorMessage: CredentialValidatorConstants.errorMessageInvalidDigestId,
                        errorCode: CredentialValidatorConstants.errorCodeInvalidDigestId
                    )
                }
                calculatedDigests.append((item.digestId, digest))
            }

            for (digestId, calculatedDigest) in calculatedDigests {
                guard let msoDigest = valueDigests[.unsignedInt(digestId)]?.untagged.byteStringValue,
                    msoDigest == calculatedDigest
                else {
                    throw LikelyTamperedException()
                }
            }
        }

        return decodedItems
    }

    /// Digests use the raw bytes but values come from SwiftCBOR, so check that both parsers saw the same item.
    private func requireSameItemAsParsed(_ rawItemBytes: [UInt8], parsedContent: [UInt8]) throws {
        guard let decodedRaw = try? StrictCbor.decode(rawItemBytes), decodedRaw.encodedCborBytes == parsedContent else {
            throw LikelyTamperedException()
        }
    }

    static func digest(_ bytes: [UInt8], algorithm: String) -> [UInt8] {
        switch algorithm {
        case "SHA-384":
            return Array(SHA384.hash(data: bytes))
        case "SHA-512":
            return Array(SHA512.hash(data: bytes))
        default:
            return Array(SHA256.hash(data: bytes))
        }
    }

    private func verifyDocType(_ decodedCredential: [CBOR: CBOR], mso: [CBOR: CBOR], isLatest: Bool) throws {
        guard !isLatest else {
            return
        }
        let documentDocType: CBOR?
        if let documents = decodedCredential.getOrNull(MsoMdocConstants.documents) {
            documentDocType = documents.arrayValue?.first?.mapValue?.getOrNull(MsoMdocConstants.docType)
        } else {
            documentDocType = decodedCredential.getOrNull(MsoMdocConstants.docType)
        }
        guard let documentDocType else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageMissingDocType,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDocType
            )
        }
        guard mso.getOrNull(MsoMdocConstants.docType) == documentDocType else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageDocTypeMismatch,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDocType
            )
        }
    }
}
