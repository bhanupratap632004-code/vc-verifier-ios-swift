import Foundation
import SwiftCBOR

struct MsoMdocValidator {
    let options: MsoMdocVerificationOptions

    init(options: MsoMdocVerificationOptions = MsoMdocVerificationOptions()) {
        self.options = options
    }

    func validate(credential: String) throws -> Bool {
        try validate(Result { try MsoMdocParser().parse(credential: credential, captureRawNameSpaces: false) })
    }

    func validate(_ parseResult: Result<ParsedMsoMdoc, any Error>) throws -> Bool {
        do {
            let credentialData = try parseResult.get().credentialData
            let mso = credentialData.mso

            try validateMsoStructure(mso)
            let isExpired = try validateValidityInfo(mso)
            if let docTypeValidator = MdocDocTypes.validatorFor(mso) {
                try docTypeValidator.validate(
                    items: try decodeIssuerSignedItems(credentialData.issuerSigned.namespaces),
                    mso: mso,
                    options: options
                )
            }
            if isExpired {
                throw ValidationException(
                    errorMessage: CredentialValidatorConstants.errorMessageVcExpired,
                    errorCode: CredentialValidatorConstants.errorCodeVcExpired
                )
            }
            return true
        } catch let exception as ValidationException {
            throw exception
        } catch {
            throw UnknownException(message: "Error while doing validation of credential - \(errorMessage(of: error))")
        }
    }

    private func validateMsoStructure(_ mso: [CBOR: CBOR]) throws {
        let mandatoryFields = [
            MsoMdocConstants.version,
            MsoMdocConstants.digestAlgorithm,
            MsoMdocConstants.valueDigests,
            MsoMdocConstants.deviceKeyInfo,
            MsoMdocConstants.docType,
            MsoMdocConstants.validityInfo,
        ]
        for mandatoryField in mandatoryFields where mso.getOrNull(mandatoryField) == nil {
            throw ValidationException(
                errorMessage: "\(mandatoryField) is not available in MSO which is expected",
                errorCode: CredentialValidatorConstants.errorCodeInvalidMso
            )
        }

        guard mso.getOrNull(MsoMdocConstants.validityInfo)?.mapValue != nil else {
            throw ValidationException(
                errorMessage: "validityInfo is not available in MSO which is expected",
                errorCode: CredentialValidatorConstants.errorCodeInvalidMso
            )
        }

        guard let version = mso.getOrNull(MsoMdocConstants.version)?.stringValue,
            version.range(of: MsoMdocConstants.msoVersionPattern, options: .regularExpression) != nil
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidMsoVersion,
                errorCode: CredentialValidatorConstants.errorCodeInvalidMsoVersion
            )
        }

        _ = try requireSupportedDigestAlgorithm(mso)

        try validateValueDigestsLayout(mso.getOrNull(MsoMdocConstants.valueDigests))
    }

    private func validateValueDigestsLayout(_ valueDigests: CBOR?) throws {
        guard let namespaces = valueDigests?.mapValue,
            namespaces.allSatisfy({ namespace, digestIds in
                guard namespace.stringValue != nil, let digestIdMap = digestIds.mapValue else {
                    return false
                }
                return digestIdMap.allSatisfy { digestId, digest in
                    digestId.unsignedIntValue != nil && digest.untagged.byteStringValue != nil
                }
            })
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidValueDigestsStructure,
                errorCode: CredentialValidatorConstants.errorCodeInvalidMso
            )
        }
        let digestIdInRange = namespaces.values.allSatisfy { digestIds in
            (digestIds.mapValue ?? [:]).keys.allSatisfy {
                ($0.unsignedIntValue ?? .max) < MsoMdocConstants.digestIdMaxExclusive
            }
        }
        guard digestIdInRange else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidMsoDigestId,
                errorCode: CredentialValidatorConstants.errorCodeInvalidMso
            )
        }
    }

    private func validateValidityInfo(_ mso: [CBOR: CBOR]) throws -> Bool {
        let validityInfo = mso.getOrNull(MsoMdocConstants.validityInfo)?.mapValue ?? [:]
        guard let validFrom = validityInfo.getOrNull(CredentialValidatorConstants.validFrom),
            let validUntil = validityInfo.getOrNull(CredentialValidatorConstants.validUntil),
            let signed = validityInfo.getOrNull(MsoMdocConstants.signed)
        else {
            throw ValidationException(
                errorMessage: "Invalid validityInfo - mandatory validityInfo values are not present",
                errorCode: CredentialValidatorConstants.errorCodeInvalidDateMso
            )
        }
        let expectedUpdate = validityInfo.getOrNull(MsoMdocConstants.expectedUpdate)

        let validFromString = try requireValidDate(
            validFrom,
            fieldName: CredentialValidatorConstants.validFrom,
            errorMessage: CredentialValidatorConstants.errorMessageInvalidValidFromMso,
            errorCode: CredentialValidatorConstants.errorCodeInvalidValidFromMso
        )
        let validUntilString = try requireValidDate(
            validUntil,
            fieldName: CredentialValidatorConstants.validUntil,
            errorMessage: CredentialValidatorConstants.errorMessageInvalidValidUntilMso,
            errorCode: CredentialValidatorConstants.errorCodeInvalidValidUntilMso
        )
        let signedString = try requireValidDate(
            signed,
            fieldName: MsoMdocConstants.signed,
            errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedMso,
            errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
        )
        if let expectedUpdate {
            let expectedUpdateString = try requireValidDate(
                expectedUpdate,
                fieldName: MsoMdocConstants.expectedUpdate,
                errorMessage: CredentialValidatorConstants.errorMessageInvalidExpectedUpdateMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfo
            )
            try requireIsoMsoDateFormat(expectedUpdateString, fieldName: MsoMdocConstants.expectedUpdate)
        }

        try requireIsoMsoDateFormat(validFromString, fieldName: CredentialValidatorConstants.validFrom)
        try requireIsoMsoDateFormat(validUntilString, fieldName: CredentialValidatorConstants.validUntil)
        try requireIsoMsoDateFormat(signedString, fieldName: MsoMdocConstants.signed)

        guard let validFromDate = DateUtils.parseDate(validFromString),
            let validUntilDate = DateUtils.parseDate(validUntilString),
            let signedDate = DateUtils.parseDate(signedString)
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDateMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDateMso
            )
        }
        let now = options.currentTime()

        if MdocClock.isAfterNow(validFromDate, now: now) {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorCurrentDateBeforeValidFrom,
                errorCode: CredentialValidatorConstants.errorCodeCurrentDateBeforeValidFrom
            )
        }

        if MdocClock.isAfterNow(signedDate, now: now) {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso
            )
        }

        if validFromDate < signedDate {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageValidFromBeforeSignedMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidFromMso
            )
        }

        // Checked before soft expiry so an inverted window fails hard even when both dates are in the past.
        if validUntilDate <= validFromDate {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDateMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDateMso
            )
        }

        return MdocClock.isBeforeNow(validUntilDate, now: now)
    }

    private func requireIsoMsoDateFormat(_ dateString: String, fieldName: String) throws {
        guard DateUtils.isIsoMsoDateTime(dateString) else {
            throw ValidationException(
                errorMessage: "\(CredentialValidatorConstants.errorMessageInvalidMsoDateFormat) (\(fieldName))",
                errorCode: CredentialValidatorConstants.errorCodeInvalidMsoDateFormat
            )
        }
    }

    private func requireValidDate(
        _ date: CBOR,
        fieldName: String,
        errorMessage: String,
        errorCode: String
    ) throws -> String {
        guard case .tagged(let tag, let value) = date, tag == .standardDateTimeString else {
            throw ValidationException(
                errorMessage: "Invalid validityInfo - \(fieldName) is not in date format",
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidityInfo
            )
        }
        let dateString = value.stringValue ?? String(describing: value)
        guard DateUtils.parseDate(dateString) != nil else {
            throw ValidationException(errorMessage: errorMessage, errorCode: errorCode)
        }
        return dateString
    }
}
