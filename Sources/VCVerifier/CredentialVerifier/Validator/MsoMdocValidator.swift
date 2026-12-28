import Foundation
import SwiftCBOR

/// Validation of `mso_mdoc` credentials, run before the signature. Mirrors the Kotlin `MsoMdocValidator`.
///
/// Order, as in Kotlin: parse, MSO structure, validityInfo, docType-specific (mDL) checks, then the soft expiry
/// result last, so an expired credential still gets every other check.
struct MsoMdocValidator {
    let options: MsoMdocVerificationOptions

    init(options: MsoMdocVerificationOptions = MsoMdocVerificationOptions()) {
        self.options = options
    }

    /// Returns true when the credential passes, otherwise throws a `ValidationException` with the failing code.
    /// Any other failure is reported as an `UnknownException`, as in Kotlin.
    func validate(credential: String) throws -> Bool {
        try validate(Result { try MsoMdocParser().parse(credential: credential, captureRawNameSpaces: false) })
    }

    /// `validate(credential:)` for a credential already parsed. A parse failure is reported as it would be there.
    func validate(_ parseResult: Result<ParsedMsoMdoc, any Error>) throws -> Bool {
        do {
            // The credential shape (A/B/C) only decides where IssuerSigned is found;
            // every MSO check below applies to all shapes.
            let credentialData = try parseResult.get().credentialData
            let mso = credentialData.mso

            try validateMsoStructure(mso)
            let isExpired = try validateValidityInfo(mso)
            // docType-specific checks (for example mDL) run before the soft-expiry result, so an expired
            // credential still gets them.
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

    /// ISO 18013-5 ValueDigests = { + NameSpace (tstr) => DigestIDs }, DigestIDs = { + uint => bstr }.
    /// A malformed layout is an MSO problem, so it must not surface later as a digest mismatch.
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
        // Layout is valid here, so every key is a uint inside a map.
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

    /// Checks the validityInfo dates against each other and the current time. Returns true when the MSO has
    /// expired (validUntil in the past). Expiry is a soft failure, reported by the caller after the remaining
    /// checks; every other problem throws here.
    private func validateValidityInfo(_ mso: [CBOR: CBOR]) throws -> Bool {
        let validityInfo = mso.getOrNull(MsoMdocConstants.validityInfo)?.mapValue ?? [:]
        // signed, validFrom and validUntil are mandatory in every MSO, whatever the credential shape.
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

        // requireValidDate above guarantees these parse.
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

        // Ordering is checked before soft expiry so an inverted window fails hard (ERR_INVALID_DATE_MSO)
        // even when both dates are in the past.
        if validUntilDate <= validFromDate {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidDateMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidDateMso
            )
        }

        // Expired only once validUntil is more than the tolerance in the past.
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

    /// Requires `date` to be a tag-0 tdate that parses, and returns its text.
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
