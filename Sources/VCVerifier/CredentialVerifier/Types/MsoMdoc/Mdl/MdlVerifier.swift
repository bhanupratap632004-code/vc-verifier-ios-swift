import SwiftCBOR
import X509

/// mDL checks that run during verification, after the COSE signature and the value digests. Mirrors the Kotlin
/// `MdlVerifier`.
///
/// - DS certificate KeyUsage digitalSignature and the mDL EKU, both critical (ISO 18013-5 Table B.3; strict mDL
///   profile only)
/// - issuing_country vs the DS certificate C, issuing_jurisdiction vs the DS certificate ST
///
/// Runs only for docType org.iso.18013.5.1.mDL (chosen by `MdocDocTypes`).
struct MdlVerifier: MdocDocTypeVerifier {
    /// ISO 18013-5 Table B.3: the mDL Document Signer extended key usage, `MdlConstants.mdlDsEku`.
    static let mdlDsUsage = ExtendedKeyUsage.Usage(oid: [1, 0, 18013, 5, 1, 2])

    func verify(
        items: [DecodedIssuerSignedItem],
        mso: [CBOR: CBOR],
        dsCertificate: Certificate,
        options: MsoMdocVerificationOptions
    ) throws {
        // As in Kotlin: always run this check (ISO 18013-5 Table B.3) once issuers' DS certificates include
        // KeyUsage/EKU.
        if options.strictMdlProfile {
            try verifyDsCertificateProfile(dsCertificate)
        }
        try verifyIssuingCountry(dsCertificate, items: items)
        try verifyIssuingJurisdiction(dsCertificate, items: items)
    }

    private func verifyDsCertificateProfile(_ dsCertificate: Certificate) throws {
        let extensions = dsCertificate.extensions

        // An unparsable extension is treated as missing.
        let keyUsage = try? extensions.keyUsage
        guard keyUsage?.digitalSignature == true,
            extensions[oid: .X509ExtensionID.keyUsage]?.critical == true
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertKeyUsage,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDsCertKeyUsage
            )
        }

        let extendedKeyUsage = try? extensions.extendedKeyUsage
        guard extendedKeyUsage?.contains(Self.mdlDsUsage) == true,
            extensions[oid: .X509ExtensionID.extendedKeyUsage]?.critical == true
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertEku,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDsCertEku
            )
        }
    }

    private func verifyIssuingCountry(_ dsCertificate: Certificate, items: [DecodedIssuerSignedItem]) throws {
        // Only an undisclosed element is skipped; a disclosed "" must still match the certificate.
        guard let issuingCountry = items.elementText(MdlConstants.issuingCountry, namespace: MdlConstants.mdlNamespace)
        else {
            return
        }
        let invalidCountry = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidIssuingCountry,
            errorCode: CredentialValidatorConstants.errorCodeInvalidIssuingCountry
        )
        guard let countryName = try subjectAttribute(dsCertificate, .countryName) else {
            throw invalidCountry
        }
        guard issuingCountry == countryName else {
            throw invalidCountry
        }
    }

    private func verifyIssuingJurisdiction(_ dsCertificate: Certificate, items: [DecodedIssuerSignedItem]) throws {
        guard let stateOrProvinceName = try subjectAttribute(dsCertificate, .stateOrProvinceName),
            let issuingJurisdiction = items.elementText(
                MdlConstants.issuingJurisdiction,
                namespace: MdlConstants.mdlNamespace
            )
        else {
            return
        }
        guard issuingJurisdiction == stateOrProvinceName else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidIssuingJurisdiction,
                errorCode: CredentialValidatorConstants.errorCodeInvalidIssuingJurisdiction
            )
        }
    }

    private enum SubjectAttribute {
        case countryName
        case stateOrProvinceName
    }

    /// The value of the first `attribute` in the certificate subject, or nil when it is absent. A value that is not
    /// a string (printable, UTF-8 or IA5) is a certificate error, not "absent".
    private func subjectAttribute(_ dsCertificate: Certificate, _ attribute: SubjectAttribute) throws -> String? {
        for rdn in dsCertificate.subject {
            for element in rdn where matches(element, attribute) {
                guard let value = String(element.value) else {
                    throw ValidationException(
                        errorMessage: CredentialValidatorConstants.errorMessageInvalidDsCertSubject,
                        errorCode: CredentialValidatorConstants.errorCodeInvalidDsCertSubject
                    )
                }
                return value
            }
        }
        return nil
    }

    private func matches(_ element: RelativeDistinguishedName.Attribute, _ attribute: SubjectAttribute) -> Bool {
        switch attribute {
        case .countryName:
            return element.type == .RDNAttributeType.countryName
        case .stateOrProvinceName:
            return element.type == .RDNAttributeType.stateOrProvinceName
        }
    }
}
