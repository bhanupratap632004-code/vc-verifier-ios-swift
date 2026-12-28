import CryptoKit
import Foundation
import SwiftCBOR
import X509

/// Verification of `mso_mdoc` credentials (ISO 18013-5 §9.3.1). Mirrors the Kotlin `MsoMdocVerifier`.
///
/// a) The DS certificate is authenticated.
/// b) The digital signature verifies with the public key in the DS certificate.
/// c) The calculated digests are the same as the digests in the MSO.
/// d) The docType in the MSO matches the docType of the "Documents" structure.
///
/// docType-specific checks (for example mDL) run last, after the signature and digests. As in Kotlin, the DS
/// certificate chain is not yet checked against a trusted IACA root.
struct MsoMdocVerifier {
    let options: MsoMdocVerificationOptions

    init(options: MsoMdocVerificationOptions = MsoMdocVerificationOptions()) {
        self.options = options
    }

    /// The issuerAuth header labels this verifier reads: alg (1) and x5chain (33).
    static var processedHeaderLabels: Set<CBOR> {
        [.unsignedInt(MsoMdocConstants.coseAlgHeaderLabel), .unsignedInt(MsoMdocConstants.x5chainHeaderLabel)]
    }

    /// Returns true when the credential verifies, otherwise throws a `SignatureVerificationException`,
    /// `LikelyTamperedException` or `ValidationException`. Any other failure is reported as an `UnknownException`,
    /// as in Kotlin.
    func verify(credential: String) throws -> Bool {
        try verify(Result { try MsoMdocParser().parse(credential: credential, captureRawNameSpaces: false) })
    }

    /// `verify(credential:)` for a credential already parsed. A parse failure is reported as it would be there.
    func verify(_ parseResult: Result<ParsedMsoMdoc, any Error>) throws -> Bool {
        do {
            // The credential shape only decides where IssuerSigned is found; every check runs the same way for
            // shapes A, B and C.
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
            // docType-specific checks (for example mDL), after the signature and digests.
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

    // MARK: COSE protected header

    /// The headers must pass `CoseHeaderValidator`, the protected header must carry `alg`, and only ES256 is
    /// supported.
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
        // A zero-length protected header is an empty header map (RFC 9052), so alg is missing.
        guard !protectedHeaderBytes.isEmpty else {
            throw missingAlg
        }
        guard let protectedHeader = (try? StrictCbor.decode(protectedHeaderBytes))?.mapValue else {
            throw malformed
        }
        do {
            // An unprotected header that is not a map is reported later, as a missing x5chain.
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

    // MARK: DS certificate

    private func verifyDsCertificate(_ issuerCertificate: Certificate?) throws -> Certificate {
        guard let dsCertificate = issuerCertificate else {
            throw SignatureVerificationException(
                message: "Error while doing COSE signature verification - certificate chain is empty"
            )
        }
        try verifyDsCertificateValidity(dsCertificate)
        return dsCertificate
    }

    /// An expired or not-yet-valid DS certificate is a hard failure: the signature cannot be trusted once the key
    /// is outside its validity. Compared leniently with the shared mdoc clock-skew tolerance.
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

    /// ES256 requires an EC P-256 DS key; any other key cannot produce a valid ES256 signature.
    private func dsCertificateP256Key(_ dsCertificate: Certificate) throws -> P256.Signing.PublicKey {
        guard let publicKey = P256.Signing.PublicKey(dsCertificate.publicKey) else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertKeyForAlg,
                errorCode: CredentialValidatorConstants.errorCodeInvalidAlg
            )
        }
        return publicKey
    }

    /// MSO `signed` must fall within the DS certificate validity. Both are issuer timestamps, so no clock-skew
    /// tolerance is applied.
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

    // MARK: valueDigests

    /// Digest check per received IssuerSignedItem (ISO 18013-5 §9.3.1 c). Returns the decoded items.
    ///
    /// Data that does not match what the issuer signed (namespace or digestID absent from the MSO, digest
    /// mismatch, parsers disagreeing on the item bytes) is a `LikelyTamperedException`; structural problems stay a
    /// `ValidationException`. Which namespace or digestID failed is not returned to the caller, as in Kotlin.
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
        // Also rejects non-text namespace keys.
        let decodedItems = try decodeIssuerSignedItems(issuerSignedNamespaces)
        let itemsByNamespace = Dictionary(grouping: decodedItems, by: \.namespace)

        // Every received namespace, including an empty one, must have digests in the MSO. Sorted, like
        // decodeIssuerSignedItems, so the reported error does not depend on dictionary order.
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
                // Hash IssuerSignedItemBytes exactly as received (full tag-24 wrapper bytes).
                let issuerSignedItemBytes = encodedItems[item.index]
                try requireSameItemAsParsed(issuerSignedItemBytes, parsedContent: item.encoded)
                let digest = Self.digest(issuerSignedItemBytes, algorithm: digestAlgorithm)

                // digestId is a UInt64, so only the upper bound is checked.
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

    /// The digest is computed over the bytes from `MsoMdocNameSpacesRawBytes`, while values come from SwiftCBOR,
    /// matched by position. Guard that both parsers saw the same item: the raw slice must decode to a tag-24 bstr
    /// whose content equals the parsed item's content.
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
        default:  // "SHA-256"; requireSupportedDigestAlgorithm allows nothing else.
            return Array(SHA256.hash(data: bytes))
        }
    }

    // MARK: docType

    /// The MSO docType must match the docType of the document (ISO 18013-5 §9.3.1 d). Shape A has no outer
    /// docType, so only the legacy shapes are checked, as in Kotlin.
    private func verifyDocType(_ decodedCredential: [CBOR: CBOR], mso: [CBOR: CBOR], isLatest: Bool) throws {
        guard !isLatest else {
            return
        }
        // Read from the same place IssuerSigned was taken (see MsoMdocParser): documents[0]
        // when "documents" is present, otherwise the top level.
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
