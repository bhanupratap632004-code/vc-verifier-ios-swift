import SwiftCBOR
import X509

struct MdlVerifier: MdocDocTypeVerifier {
    static let mdlDsUsage = ExtendedKeyUsage.Usage(oid: [1, 0, 18013, 5, 1, 2])

    func verify(
        items: [DecodedIssuerSignedItem],
        mso: [CBOR: CBOR],
        dsCertificate: Certificate,
        options: MsoMdocVerificationOptions
    ) throws {
        if options.strictMdlProfile {
            try verifyDsCertificateProfile(dsCertificate)
        }
        try verifyIssuingCountry(dsCertificate, items: items)
        try verifyIssuingJurisdiction(dsCertificate, items: items)
    }

    private func verifyDsCertificateProfile(_ dsCertificate: Certificate) throws {
        let extensions = dsCertificate.extensions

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
