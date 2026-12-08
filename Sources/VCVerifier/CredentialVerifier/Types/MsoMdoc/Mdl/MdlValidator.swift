import Foundation
import SwiftCBOR

/// mDL checks that run during validation, before the signature: ISO/IEC 18013-5 Table 5 / 7.2.4 / 7.2.5 checks
/// for the elements of namespace org.iso.18013.5.1, and issue_date vs validFrom. Mirrors the Kotlin
/// `MdlValidator`.
///
/// Runs only for docType org.iso.18013.5.1.mDL (chosen by `MdocDocTypes`).
///
/// The strict flag relaxes only the element type checks. driving_privileges structure, Latin-1 text, mandatory
/// elements, age consistency and issue_date always run; in relaxed mode a value of the wrong type is skipped by
/// them rather than reported, since reporting it is the type check's job.
///
/// Values are read without their CBOR tags (for example tag 1004 on full-dates), as Kotlin's cbor-java does.
struct MdlValidator: MdocDocTypeValidator {
    private static let maxLatin1Length = 150
    private static let ageOverPattern = #"^age_over_([0-9]{2})$"#
    private static let countryCodePattern = #"^[A-Z]{2}$"#
    private static let unDistinguishingSignPattern = #"^[A-Z]{1,3}$"#
    private static let biometricTemplatePrefix = "biometric_template_"

    static let mandatoryElements: Set<String> = [
        "family_name",
        "given_name",
        "birth_date",
        "issue_date",
        "expiry_date",
        "issuing_country",
        "issuing_authority",
        "document_number",
        "portrait",
        "driving_privileges",
        "un_distinguishing_sign",
    ]

    /// family_name_national_character / given_name_national_character are deliberately not here:
    /// Table 5 allows full UTF-8 for them (see `textElements`).
    private static let latin1TextElements: Set<String> = [
        "family_name",
        "given_name",
        "issuing_authority",
        "document_number",
        "administrative_number",
        "birth_place",
        "resident_address",
        "resident_city",
        "resident_state",
        "resident_postal_code",
    ]

    /// Any tstr.
    private static let textElements: Set<String> = [
        "issuing_jurisdiction",
        "family_name_national_character",
        "given_name_national_character",
    ]

    /// ISO 3166-1 alpha-2 codes.
    private static let countryCodeElements: Set<String> = ["issuing_country", "nationality", "resident_country"]

    private static let fullDateElements: Set<String> = ["birth_date"]

    /// Table 5 allows tdate or full-date for these.
    private static let fullDateOrTdateElements: Set<String> = ["issue_date", "expiry_date"]

    /// Plus every identifier starting with `biometricTemplatePrefix`.
    private static let byteStringElements: Set<String> = ["portrait", "signature_usual_mark"]

    private static let unsignedElements: Set<String> = [
        "age_in_years",
        "sex",
        "height",
        "weight",
        "age_birth_year",
    ]

    func validate(items: [DecodedIssuerSignedItem], mso: [CBOR: CBOR], options: MsoMdocVerificationOptions) throws {
        try validate(items: items, mso: mso, checkElementTypes: options.strictMdlProfile)
    }

    /// `items` are every received IssuerSignedItem; only those in the mDL namespace are checked.
    ///
    /// Mandatory presence is enforced only when every MSO digest for the mDL namespace was received (see
    /// `isMdlNamespaceFullyDisclosed`), so selective disclosure keeps working. The verifier cannot tell "hidden
    /// by the holder" from "never issued", so this is not full coverage of the mandatory-element rule.
    ///
    /// `checkElementTypes` enables the element type checks (strict mDL profile); every other check always runs.
    func validate(items: [DecodedIssuerSignedItem], mso: [CBOR: CBOR], checkElementTypes: Bool) throws {
        let mdlItems = items.filter { $0.namespace == MdlConstants.mdlNamespace }

        // mandatory elements
        if Self.isMdlNamespaceFullyDisclosed(mdlItems, mso: mso, emptyMeansFull: true) {
            let received = Set(mdlItems.map(\.elementIdentifier))
            if !Self.mandatoryElements.isSubset(of: received) {
                throw ValidationException(
                    errorMessage: CredentialValidatorConstants.errorMessageMissingMdlMandatoryElement,
                    errorCode: CredentialValidatorConstants.errorCodeInvalidMdlElement
                )
            }
        }

        let records = Self.records(of: mdlItems)
        for (identifier, value) in records {
            if identifier == "driving_privileges" {
                // driving_privileges structure
                try validateDrivingPrivileges(value)
            } else if Self.latin1TextElements.contains(identifier) {
                // Latin-1 text; a non-text value is a type error, reported only when types are checked.
                if checkElementTypes || value.untagged.stringValue != nil {
                    try requireLatin1Text(identifier, value)
                }
            } else if checkElementTypes {
                // element types
                try validateElementType(identifier, value)
            }
        }

        // age consistency
        try validateAgeConsistency(records, mso: mso)
        try validateIssueDate(mso: mso, items: mdlItems)
    }

    /// True when every digestID in the MSO for the mDL namespace appears among the received mDL items. Only the
    /// mDL namespace is compared; other namespaces do not affect the result. Empty MSO digests are treated as
    /// not-full so mandatory checks are not vacuously applied, except that `emptyMeansFull` lets an empty
    /// disclosure against an MSO with no mDL digests fail.
    static func isMdlNamespaceFullyDisclosed(
        _ items: [DecodedIssuerSignedItem],
        mso: [CBOR: CBOR],
        emptyMeansFull: Bool = false
    ) -> Bool {
        let msoDigestIds = collectMsoMdlDigestIds(mso)
        let receivedDigestIds = Set(items.filter { $0.namespace == MdlConstants.mdlNamespace }.map(\.digestId))
        if msoDigestIds.isEmpty {
            return emptyMeansFull && receivedDigestIds.isEmpty
        }
        return msoDigestIds.isSubset(of: receivedDigestIds)
    }

    private static func collectMsoMdlDigestIds(_ mso: [CBOR: CBOR]) -> Set<UInt64> {
        guard let byNamespace = mso.getOrNull(MsoMdocConstants.valueDigests)?.mapValue,
            let mdlDigests = byNamespace[.utf8String(MdlConstants.mdlNamespace)]?.mapValue
        else {
            return []
        }
        return Set(mdlDigests.keys.compactMap(\.unsignedIntValue))
    }

    /// The mDL elements by identifier, in the order first received. A repeated identifier keeps its last value,
    /// as Kotlin's `associate` does.
    private static func records(of items: [DecodedIssuerSignedItem]) -> [(identifier: String, value: CBOR)] {
        var order: [String] = []
        var values: [String: CBOR] = [:]
        for item in items {
            if values[item.elementIdentifier] == nil {
                order.append(item.elementIdentifier)
            }
            values[item.elementIdentifier] = item.elementValue
        }
        return order.compactMap { identifier in values[identifier].map { (identifier, $0) } }
    }

    // MARK: issue_date

    /// issue_date must not be after the MSO validFrom (UTC date). ISO 18013-5 Table 5 allows issue_date as
    /// full-date or tdate; a tdate is compared by its UTC date. The CBOR tag (1004 / 0) is not checked here.
    private func validateIssueDate(mso: [CBOR: CBOR], items: [DecodedIssuerSignedItem]) throws {
        guard let issueDateItem = items.first(where: { $0.elementIdentifier == MdlConstants.issueDate })?.elementValue,
            // A non-text value is a type error, reported by the element type check in strict mode.
            let issueDate = issueDateItem.untagged.stringValue
        else {
            return
        }
        // Also rejects impossible calendar dates (for example 2024-13-45).
        guard let issueLocalDate = DateUtils.parseFullDateOrTdateOrNull(issueDate) else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidIssueDateFormat,
                errorCode: CredentialValidatorConstants.errorCodeInvalidIssueDate
            )
        }
        let validityInfo = mso.getOrNull(MsoMdocConstants.validityInfo)?.mapValue
        guard let validFromUtcDate = Self.utcDate(of: validityInfo?.getOrNull(CredentialValidatorConstants.validFrom))
        else {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidValidFromMso,
                errorCode: CredentialValidatorConstants.errorCodeInvalidValidFromMso
            )
        }
        if issueLocalDate > validFromUtcDate {
            throw ValidationException(
                errorMessage: CredentialValidatorConstants.errorMessageInvalidIssueDate,
                errorCode: CredentialValidatorConstants.errorCodeInvalidIssueDate
            )
        }
    }

    // MARK: Element types

    /// Types of every element except driving_privileges and the Latin-1 text fields (checked above).
    private func validateElementType(_ identifier: String, _ value: CBOR) throws {
        if Self.textElements.contains(identifier) {
            _ = try requireText(identifier, value)
        } else if Self.countryCodeElements.contains(identifier) {
            try requireMatching(identifier, value, pattern: Self.countryCodePattern)
        } else if identifier == "un_distinguishing_sign" {
            try requireMatching(identifier, value, pattern: Self.unDistinguishingSignPattern)
        } else if Self.fullDateElements.contains(identifier) {
            if Self.parseFullDate(value) == nil {
                throw invalidType(identifier)
            }
        } else if Self.fullDateOrTdateElements.contains(identifier) {
            guard let text = value.untagged.stringValue, DateUtils.parseFullDateOrTdateOrNull(text) != nil else {
                throw invalidType(identifier)
            }
        } else if Self.byteStringElements.contains(identifier) || identifier.hasPrefix(Self.biometricTemplatePrefix) {
            if value.untagged.byteStringValue == nil {
                throw invalidType(identifier)
            }
        } else if Self.unsignedElements.contains(identifier) {
            if value.untagged.unsignedIntValue == nil {
                throw invalidType(identifier)
            }
        } else if Self.matches(identifier, Self.ageOverPattern) {
            if Self.booleanValue(value) == nil {
                throw invalidType(identifier)
            }
        }
        // Unknown/domestic identifiers: type not enforced here.
    }

    // MARK: driving_privileges

    /// ISO 18013-5 7.2.4 DrivingPrivileges. Zero entries is allowed.
    private func validateDrivingPrivileges(_ value: CBOR) throws {
        guard let entries = value.untagged.arrayValue else {
            throw invalidDrivingPrivileges()
        }
        for entryItem in entries {
            guard let entry = entryItem.untagged.mapValue else {
                throw invalidDrivingPrivileges()
            }
            guard let category = entry.getOrNull("vehicle_category_code")?.untagged.stringValue, !category.isEmpty
            else {
                throw invalidDrivingPrivileges()
            }
            for dateKey in ["issue_date", "expiry_date"] {
                if let date = entry.getOrNull(dateKey), Self.parseFullDate(date) == nil {
                    throw invalidDrivingPrivileges()
                }
            }
            guard let codesItem = entry.getOrNull("codes") else {
                continue
            }
            guard let codes = codesItem.untagged.arrayValue, !codes.isEmpty else {
                throw invalidDrivingPrivileges()
            }
            for codeItem in codes {
                guard let code = codeItem.untagged.mapValue, code.getOrNull("code")?.untagged.stringValue != nil else {
                    throw invalidDrivingPrivileges()
                }
                for key in ["sign", "value"] {
                    if let item = code.getOrNull(key), item.untagged.stringValue == nil {
                        throw invalidDrivingPrivileges()
                    }
                }
            }
        }
    }

    /// The returned message stays generic; Kotlin logs the detail.
    private func invalidDrivingPrivileges() -> ValidationException {
        ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidDrivingPrivileges,
            errorCode: CredentialValidatorConstants.errorCodeInvalidMdlElement
        )
    }

    // MARK: Age consistency

    /// The issuer may compute ages at `signed` or at `validFrom` (which can be later), so a claim is accepted if
    /// it holds at either end of that window:
    /// - age_over_NN = true needs age at validFrom >= NN
    /// - age_over_NN = false needs age at signed < NN
    /// - age_in_years must lie between the age at signed and the age at validFrom
    /// When `signed` is absent or equals `validFrom`, this is the plain check at validFrom.
    private func validateAgeConsistency(_ records: [(identifier: String, value: CBOR)], mso: [CBOR: CBOR]) throws {
        let value = { (identifier: String) in records.first { $0.identifier == identifier }?.value }
        guard let birthDate = value("birth_date").flatMap(Self.parseFullDate),
            let validityInfo = mso.getOrNull(MsoMdocConstants.validityInfo)?.mapValue,
            let validFrom = Self.utcDate(of: validityInfo.getOrNull(CredentialValidatorConstants.validFrom))
        else {
            return
        }
        let signed = Self.utcDate(of: validityInfo.getOrNull(MsoMdocConstants.signed)) ?? validFrom
        let earliest = min(signed, validFrom)
        let latest = max(signed, validFrom)

        let invalidAge = ValidationException(
            errorMessage: CredentialValidatorConstants.errorMessageInvalidMdlAge,
            errorCode: CredentialValidatorConstants.errorCodeInvalidMdlElement
        )
        if birthDate > latest {
            throw invalidAge
        }
        let minAge = Self.age(of: birthDate, at: earliest)
        let maxAge = Self.age(of: birthDate, at: latest)

        // A wrong type is the type check's error (strict only). Compared without narrowing, so large values
        // cannot wrap.
        if let declared = value("age_in_years")?.untagged.unsignedIntValue {
            let isInRange = Int(exactly: declared).map { $0 >= minAge && $0 <= maxAge } ?? false
            if !isInRange {
                throw invalidAge
            }
        }

        for (identifier, item) in records {
            guard let threshold = Self.ageOverThreshold(identifier),
                // not a boolean: a type error, reported only in strict mode
                let isOver = Self.booleanValue(item)
            else {
                continue
            }
            let isConsistent = isOver ? maxAge >= threshold : minAge < threshold
            if !isConsistent {
                throw invalidAge
            }
        }
    }

    /// Whole years from `birthDate` to `date`, or -1 when `date` is before `birthDate`. Kotlin uses
    /// `Period.between(...).years`.
    private static func age(of birthDate: LocalDate, at date: LocalDate) -> Int {
        if birthDate > date {
            return -1
        }
        let hadBirthdayThisYear = (date.month, date.day) >= (birthDate.month, birthDate.day)
        return date.year - birthDate.year - (hadBirthdayThisYear ? 0 : 1)
    }

    /// NN of an `age_over_NN` identifier, or nil for any other identifier.
    private static func ageOverThreshold(_ identifier: String) -> Int? {
        guard matches(identifier, ageOverPattern) else {
            return nil
        }
        return Int(identifier.suffix(2))
    }

    // MARK: Value helpers

    /// Printable Latin-1 only (0x20–0x7E, 0xA0–0xFF), at most 150 characters. Counted in UTF-16 code units, as
    /// Kotlin's String is.
    private func requireLatin1Text(_ identifier: String, _ value: CBOR) throws {
        let text = try requireText(identifier, value)
        let units = Array(text.utf16)
        let isPrintableLatin1 = units.allSatisfy { (0x20...0x7E).contains($0) || (0xA0...0xFF).contains($0) }
        if units.count > Self.maxLatin1Length || !isPrintableLatin1 {
            throw ValidationException(
                errorMessage: "\(CredentialValidatorConstants.errorMessageInvalidMdlElementText) (\(identifier))",
                errorCode: CredentialValidatorConstants.errorCodeInvalidMdlElement
            )
        }
    }

    private func requireText(_ identifier: String, _ value: CBOR) throws -> String {
        guard let text = value.untagged.stringValue else {
            throw invalidType(identifier)
        }
        return text
    }

    private func requireMatching(_ identifier: String, _ value: CBOR, pattern: String) throws {
        let text = try requireText(identifier, value)
        if !Self.matches(text, pattern) {
            throw invalidType(identifier)
        }
    }

    private func invalidType(_ identifier: String) -> ValidationException {
        ValidationException(
            errorMessage: "\(CredentialValidatorConstants.errorMessageInvalidMdlElementType) (\(identifier))",
            errorCode: CredentialValidatorConstants.errorCodeInvalidMdlElement
        )
    }

    /// Nil for anything that is not a text full-date.
    private static func parseFullDate(_ value: CBOR) -> LocalDate? {
        value.untagged.stringValue.flatMap(DateUtils.parseFullDateOrNull)
    }

    /// The UTC date of a text date-time (tagged or not), or nil.
    private static func utcDate(of item: CBOR?) -> LocalDate? {
        guard let text = item?.untagged.stringValue, let date = DateUtils.parseDate(text) else {
            return nil
        }
        return DateUtils.utcDate(of: date)
    }

    private static func booleanValue(_ value: CBOR) -> Bool? {
        guard case .boolean(let boolean) = value.untagged else {
            return nil
        }
        return boolean
    }

    private static func matches(_ string: String, _ pattern: String) -> Bool {
        string.range(of: pattern, options: .regularExpression) != nil
    }
}
