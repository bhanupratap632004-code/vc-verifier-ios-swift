import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `MdlValidatorTest`.
final class MdlValidatorTests: XCTestCase {
    private let defaultValidFrom = "2030-01-01T00:00:00Z"
    private let fullDateTag = CBOR.Tag(rawValue: 1004)

    // MARK: Element types

    func testRejectsAnMdlElementOfTheWrongType() {
        for (identifier, value) in wrongTypes {
            assertInvalid("\(identifier) = \(value)") { try validateStrict([(identifier, value)]) }
        }
    }

    func testAcceptsAnMdlElementOfTheRightType() {
        for (identifier, value) in correctTypes {
            XCTAssertNoThrow(try validateStrict([(identifier, value)]), "\(identifier) = \(value)")
        }
    }

    func testDoesNotCheckElementTypesWhenCheckElementTypesIsFalse() {
        // issue_date is left out: a text issue_date that is not a date is still reported by the always-on
        // issue_date check (see the issue_date tests).
        var seen: Set<String> = []
        let elements = wrongTypes.filter { identifier, _ in
            identifier != "issue_date" && seen.insert(identifier).inserted
        }

        XCTAssertNoThrow(try MdlValidator().validate(items: items(elements), mso: [:], checkElementTypes: false))
    }

    func testIgnoresElementsOfOtherNamespaces() {
        let item = DecodedIssuerSignedItem(
            namespace: "org.example",
            digestId: 0,
            elementIdentifier: "portrait",
            elementValue: "text",
            index: 0,
            random: nil,
            encoded: []
        )

        XCTAssertNoThrow(try MdlValidator().validate(items: [item], mso: msoWithDigests(0), checkElementTypes: true))
    }

    // MARK: Relaxed mode (mdocStrictProfile = false): only element types are skipped

    func testStillChecksDrivingPrivilegesStructureWhenRelaxed() {
        assertInvalid { try validateRelaxed([("driving_privileges", [["vehicleCategoryCode": "A"]])]) }
    }

    func testStillChecksLatin1TextWhenRelaxed() {
        assertInvalid { try validateRelaxed([("family_name", "日本")]) }
        assertInvalid { try validateRelaxed([("family_name", .utf8String(String(repeating: "a", count: 151)))]) }
    }

    func testStillChecksAgeConsistencyWhenRelaxed() {
        assertInvalid {
            try validateRelaxed(
                [("birth_date", "2010-01-01"), ("age_over_18", true)],
                mso: msoWithValidity(validFrom: "2024-01-01T00:00:00Z")
            )
        }
    }

    func testSkipsWrongTypedValuesInTheAlwaysOnChecksWhenRelaxed() {
        XCTAssertNoThrow(
            try validateRelaxed(
                [
                    ("family_name", .byteString([1])),
                    ("birth_date", "2010-01-01"),
                    ("age_over_18", "true"),
                    ("age_in_years", "30"),
                    ("portrait", "base64-portrait"),
                ],
                mso: msoWithValidity(validFrom: "2024-01-01T00:00:00Z")
            )
        )
    }

    // MARK: driving_privileges structure

    func testRejectsInvalidDrivingPrivileges() {
        let cases: [(String, CBOR)] = [
            ("camelCase vehicleCategoryCode", [["vehicleCategoryCode": "A"]]),
            ("a map instead of an array", privilege()),
            ("an entry that is not a map", ["A"]),
            ("empty vehicle_category_code", [["vehicle_category_code": ""]]),
            ("numeric vehicle_category_code", [["vehicle_category_code": 1]]),
            ("impossible issue_date", [privilege(["issue_date": "2023-13-01"])]),
            ("tdate issue_date", [privilege(["issue_date": "2023-01-01T00:00:00Z"])]),
            ("tdate expiry_date", [privilege(["expiry_date": "2030-01-01T00:00:00Z"])]),
            ("empty codes", [privilege(["codes": []])]),
            ("codes as a map", [privilege(["codes": ["code": "S01"]])]),
            ("code entry without code", [privilege(["codes": [["sign": "="]]])]),
            ("numeric sign", [privilege(["codes": [["code": "S01", "sign": 1]]])]),
            ("numeric value", [privilege(["codes": [["code": "S01", "value": 5]]])]),
        ]
        for (name, value) in cases {
            let exception = assertInvalid(name) { try validateStrict([("driving_privileges", value)]) }
            XCTAssertEqual(
                exception?.errorMessage,
                CredentialValidatorConstants.errorMessageInvalidDrivingPrivileges,
                name
            )
        }
    }

    func testAcceptsAFullValidDrivingPrivilegesEntry() {
        let entry = privilege([
            "issue_date": "2020-01-01",
            "expiry_date": "2030-01-01",
            "codes": [["code": "S01", "sign": "<=", "value": "3500"]],
        ])

        XCTAssertNoThrow(try validateStrict([("driving_privileges", [entry])]))
    }

    func testAcceptsTaggedFullDatesInDrivingPrivileges() {
        let entry = privilege(["issue_date": .tagged(fullDateTag, "2020-01-01")])

        XCTAssertNoThrow(try validateStrict([("driving_privileges", [entry])]))
    }

    func testAcceptsAnEmptyDrivingPrivilegesArray() {
        XCTAssertNoThrow(try validateStrict([("driving_privileges", [])]))
    }

    // MARK: Latin-1 text

    func testAcceptsPrintableLatin1Text() {
        for text in ["Müller", "José", "O'Brien-Smith", "ÿ"] {
            XCTAssertNoThrow(try validateStrict([("family_name", .utf8String(text))]), text)
        }
    }

    func testAcceptsTextOfExactly150Characters() {
        XCTAssertNoThrow(try validateStrict([("family_name", .utf8String(String(repeating: "a", count: 150)))]))
    }

    func testRejectsNonLatin1OrControlCharactersInFamilyName() {
        for text in ["日本", "Doe\n", "Do\u{0000}e", "Do\u{007F}e", "Do\u{0085}e"] {
            assertInvalid(text.debugDescription) { try validateStrict([("family_name", .utf8String(text))]) }
        }
    }

    func testRejectsTextOf151Characters() {
        assertInvalid { try validateStrict([("family_name", .utf8String(String(repeating: "a", count: 151)))]) }
    }

    func testAppliesTheLatin1RuleToOtherListedFields() {
        assertInvalid { try validateStrict([("resident_address", "1 Main St\u{0000}")]) }
        assertInvalid { try validateStrict([("resident_address", .utf8String(String(repeating: "x", count: 151)))]) }
    }

    func testRejectsControlCharactersInBothModes() {
        let multiLineAddress: (String, CBOR) = ("resident_address", "1 Main St\nSpringfield")

        assertInvalid { try validateRelaxed([multiLineAddress]) }
        assertInvalid { try validateStrict([multiLineAddress]) }
    }

    func testRejectsNonLatin1AndOverlongTextInBothModes() {
        let elements: [(String, CBOR)] = [
            ("family_name", "日本"),
            ("family_name", .utf8String(String(repeating: "a", count: 151))),
        ]
        for element in elements {
            assertInvalid { try validateStrict([element]) }
            assertInvalid { try validateRelaxed([element]) }
        }
    }

    func testAcceptsFullDatesTagged1004AndUntaggedInStrictMode() {
        let builders: [(String) -> CBOR] = [{ .tagged(self.fullDateTag, .utf8String($0)) }, { .utf8String($0) }]
        for fullDate in builders {
            XCTAssertNoThrow(
                try validateStrict([
                    ("birth_date", fullDate("1990-01-01")),
                    ("issue_date", fullDate("2030-01-01")),
                    ("expiry_date", fullDate("2035-01-01")),
                ])
            )
        }
    }

    func testAllowsFullUtf8InNationalCharacterNames() {
        XCTAssertNoThrow(try validateStrict([("family_name_national_character", "山田")]))
    }

    // MARK: Mandatory elements

    func testRejectsMissingMandatoryElementsForAFullyDisclosedMdlNamespace() {
        let exception = assertInvalid {
            try MdlValidator().validate(
                items: items([("family_name", "Doe")]),
                mso: msoWithDigests(0),
                checkElementTypes: false
            )
        }

        // The missing identifiers are logged in Kotlin, not returned.
        XCTAssertEqual(exception?.errorMessage, CredentialValidatorConstants.errorMessageMissingMdlMandatoryElement)
    }

    func testSkipsMandatoryElementsUnderSelectiveDisclosure() {
        // The MSO still has digest 1 undisclosed, so the mDL namespace is not fully disclosed.
        XCTAssertNoThrow(
            try MdlValidator().validate(
                items: items([("family_name", "Doe")]),
                mso: msoWithDigests(0, 1),
                checkElementTypes: false
            )
        )
    }

    func testAllowsAnEmptyDisclosureWhenTheMsoHasUndisclosedMdlDigests() {
        XCTAssertNoThrow(try MdlValidator().validate(items: [], mso: msoWithDigests(0), checkElementTypes: false))
    }

    func testRejectsAnEmptyDisclosureWhenTheMsoHasNoMdlDigests() {
        assertInvalid { try MdlValidator().validate(items: [], mso: [:], checkElementTypes: false) }
    }

    func testAllowsAllMandatoryElementsForAFullyDisclosedMdlNamespace() {
        let requiredElements: [(String, CBOR)] = [
            ("family_name", "Doe"),
            ("given_name", "Jane"),
            ("birth_date", "1990-01-01"),
            ("issue_date", "2024-01-01"),
            ("expiry_date", "2030-01-01"),
            ("issuing_country", "IN"),
            ("issuing_authority", "Authority"),
            ("document_number", "123456"),
            ("portrait", .byteString([1])),
            ("driving_privileges", [privilege()]),
            ("un_distinguishing_sign", "IND"),
        ]

        XCTAssertNoThrow(
            try MdlValidator().validate(
                items: items(requiredElements),
                mso: msoWithDigests(Array(0..<UInt64(requiredElements.count))),
                checkElementTypes: true
            )
        )
    }

    // MARK: Age consistency

    func testRejectsAgeOverInconsistentWithBirthDate() {
        let exception = assertInvalid {
            try validateStrict(
                [("birth_date", "2010-01-01"), ("age_over_18", true)],
                mso: msoWithValidity(validFrom: "2024-01-01T00:00:00Z")
            )
        }

        XCTAssertEqual(exception?.errorMessage, CredentialValidatorConstants.errorMessageInvalidMdlAge)
    }

    func testAcceptsConsistentAgeOver18TrueAndAgeOver65False() {
        XCTAssertNoThrow(
            try validateStrict(
                [("birth_date", "2000-01-01"), ("age_over_18", true), ("age_over_65", false)],
                mso: msoWithValidity(validFrom: "2024-01-01T00:00:00Z")
            )
        )
    }

    func testAcceptsAMatchingAgeInYears() {
        XCTAssertNoThrow(try validateAgeInYears(24))
    }

    func testRejectsAnAgeInYearsOutsideTheWindow() {
        for age: UInt64 in [22, 23, 25, 26] {
            assertInvalid("\(age)") { try validateAgeInYears(age) }
        }
    }

    func testDoesNotWrapAnAgeInYearsAboveInt32Max() {
        // 2^32 + 24 would wrap to 24 if narrowed to 32 bits.
        assertInvalid { try validateAgeInYears((1 << 32) + 24) }
    }

    func testAcceptsAgeClaimsComputedAtSignedOrAtValidFromWhenTheBirthdayFallsBetween() {
        // Turns 18 on 2024-01-10: 17 at signed, 18 at validFrom.
        let claims: [(String, CBOR)] = [
            ("age_over_18", true),
            ("age_over_18", false),
            ("age_in_years", 17),
            ("age_in_years", 18),
        ]
        for claim in claims {
            XCTAssertNoThrow(
                try validateStrict(
                    [("birth_date", "2006-01-10"), claim],
                    mso: msoWithValidity(validFrom: "2024-01-15T00:00:00Z", signed: "2024-01-05T00:00:00Z")
                ),
                "\(claim)"
            )
        }
    }

    func testStillRejectsAnAgeClaimOutsideTheWindowAroundABirthday() {
        assertInvalid {
            try validateStrict(
                [("birth_date", "2006-01-10"), ("age_in_years", 19)],
                mso: msoWithValidity(validFrom: "2024-01-15T00:00:00Z", signed: "2024-01-05T00:00:00Z")
            )
        }
    }

    func testRejectsABirthDateAfterValidFrom() {
        assertInvalid {
            try validateStrict([("birth_date", "2025-01-01")], mso: msoWithValidity(validFrom: "2024-01-01T00:00:00Z"))
        }
    }

    func testDoesNotCheckAgeOverWithoutBirthDate() {
        XCTAssertNoThrow(
            try validateStrict(
                [("age_over_18", false), ("age_over_99", true)],
                mso: msoWithValidity(validFrom: "2024-01-01T00:00:00Z")
            )
        )
    }

    // MARK: issue_date vs validFrom

    func testPassesWhenIssueDateIsTheSameDayAsValidFrom() {
        XCTAssertNoThrow(try validateIssueDate("2025-06-01", validFrom: "2025-06-01T10:00:00Z"))
    }

    func testPassesWhenIssueDateIsTheDayBeforeValidFrom() {
        XCTAssertNoThrow(try validateIssueDate("2025-05-31", validFrom: "2025-06-01T00:00:00Z"))
    }

    func testFailsWhenIssueDateIsAfterValidFrom() {
        // ISO 18013-5 7.2.1: no slack for an issuer's local date.
        let exception = assertIssueDateInvalid {
            try validateIssueDate("2026-06-15", validFrom: "2026-06-14T20:30:00Z")
        }

        XCTAssertEqual(exception?.errorMessage, CredentialValidatorConstants.errorMessageInvalidIssueDate)
    }

    func testSkipsTheIssueDateCheckWhenIssueDateIsNotDisclosed() {
        XCTAssertNoThrow(
            try validateRelaxed([("family_name", "Doe")], mso: msoWithValidity(validFrom: "2025-06-01T00:00:00Z"))
        )
    }

    func testAcceptsATdateIssueDateByItsUtcDate() {
        XCTAssertNoThrow(try validateIssueDate("2025-06-01T23:00:00Z", validFrom: "2025-06-01T00:00:00Z"))
    }

    func testFailsATdateIssueDateAfterValidFrom() {
        assertIssueDateInvalid { try validateIssueDate("2026-06-15T01:00:00Z", validFrom: "2026-06-14T20:30:00Z") }
    }

    func testFailsAnIssueDateThatIsNotAValidFullDateOrTdate() {
        for issueDate in ["2024-13-45", "2024-02-30", "2025-06-01T25:00:00Z", "01/06/2025"] {
            // Relaxed mode, so the issue_date check reports it rather than the element type check.
            let exception = assertIssueDateInvalid(issueDate) {
                try validateIssueDate(issueDate, validFrom: "2025-06-01T00:00:00Z")
            }
            XCTAssertEqual(
                exception?.errorMessage,
                CredentialValidatorConstants.errorMessageInvalidIssueDateFormat,
                issueDate
            )
        }
    }

    // MARK: Cases

    private var wrongTypes: [(String, CBOR)] {
        [
            ("portrait", "base64-portrait"),  // Certify issues portrait as text
            ("birth_date", "15/06/1990"),
            ("birth_date", "2024-02-30"),
            ("birth_date", "1990-06-15T00:00:00Z"),
            ("issue_date", "2024-02-30"),
            ("issue_date", 20_240_101),
            ("expiry_date", "2030-01-01T00:00:00.000Z"),
            ("issuing_country", 356),
            ("issuing_country", "India"),
            ("issuing_country", "in"),
            ("nationality", "IND"),
            ("un_distinguishing_sign", "INDIA"),
            ("un_distinguishing_sign", ""),
            ("issuing_jurisdiction", 1),
            ("height", .negativeInt(0)),
            ("age_in_years", "30"),
            ("age_over_18", "true"),
            ("biometric_template_face", "template"),
            ("signature_usual_mark", "mark"),
            ("family_name", .byteString([1])),
        ]
    }

    private var correctTypes: [(String, CBOR)] {
        [
            ("portrait", .byteString([1, 2, 3])),
            ("birth_date", "1990-06-15"),
            ("issue_date", "2024-01-01"),
            ("issue_date", "2024-01-01T00:00:00Z"),
            ("expiry_date", "2030-01-01T00:00:00Z"),
            ("issuing_country", "IN"),
            ("resident_country", "DE"),
            ("un_distinguishing_sign", "IND"),
            ("un_distinguishing_sign", "D"),
            ("issuing_jurisdiction", "IN-KA"),
            ("height", 180),
            ("age_over_18", true),
            ("biometric_template_face", .byteString([1])),
            ("family_name", "Doe"),
            ("some_domestic_element", 1),
        ]
    }

    // MARK: Helpers

    private func validateAgeInYears(_ age: UInt64) throws {
        try validateStrict(
            [("birth_date", "2000-01-01"), ("age_in_years", .unsignedInt(age))],
            mso: msoWithValidity(validFrom: "2024-01-01T00:00:00Z")
        )
    }

    private func validateStrict(_ elements: [(String, CBOR)], mso: [CBOR: CBOR]? = nil) throws {
        try MdlValidator().validate(items: items(elements), mso: mso ?? defaultMso, checkElementTypes: true)
    }

    private func validateRelaxed(_ elements: [(String, CBOR)], mso: [CBOR: CBOR]? = nil) throws {
        try MdlValidator().validate(items: items(elements), mso: mso ?? defaultMso, checkElementTypes: false)
    }

    private func validateIssueDate(_ issueDate: String, validFrom: String) throws {
        try validateRelaxed([("issue_date", .utf8String(issueDate))], mso: msoWithValidity(validFrom: validFrom))
    }

    private func items(_ elements: [(String, CBOR)]) -> [DecodedIssuerSignedItem] {
        elements.enumerated().map { index, element in
            DecodedIssuerSignedItem(
                namespace: MdlConstants.mdlNamespace,
                digestId: UInt64(index),
                elementIdentifier: element.0,
                elementValue: element.1,
                index: index,
                random: nil,
                encoded: []
            )
        }
    }

    private var defaultMso: [CBOR: CBOR] {
        msoWithValidity(validFrom: defaultValidFrom)
    }

    private func msoWithValidity(validFrom: String, signed: String? = nil) -> [CBOR: CBOR] {
        let validityInfo: CBOR = [
            "signed": .tagged(.standardDateTimeString, .utf8String(signed ?? validFrom)),
            "validFrom": .tagged(.standardDateTimeString, .utf8String(validFrom)),
        ]
        return ["validityInfo": validityInfo]
    }

    private func msoWithDigests(_ digestIds: UInt64...) -> [CBOR: CBOR] {
        msoWithDigests(digestIds)
    }

    private func msoWithDigests(_ digestIds: [UInt64]) -> [CBOR: CBOR] {
        var digestMap: [CBOR: CBOR] = [:]
        for digestId in digestIds {
            digestMap[.unsignedInt(digestId)] = .byteString([UInt8](repeating: 0, count: 32))
        }
        var mso = msoWithValidity(validFrom: defaultValidFrom)
        mso["valueDigests"] = [.utf8String(MdlConstants.mdlNamespace): .map(digestMap)]
        return mso
    }

    private func privilege(_ extra: [CBOR: CBOR] = [:]) -> CBOR {
        var entry: [CBOR: CBOR] = ["vehicle_category_code": "A"]
        entry.merge(extra) { _, new in new }
        return .map(entry)
    }

    @discardableResult
    private func assertInvalid(
        _ message: String = "",
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) -> ValidationException? {
        assertValidationException(
            code: CredentialValidatorConstants.errorCodeInvalidMdlElement,
            message,
            file: file,
            line: line,
            body
        )
    }

    @discardableResult
    private func assertIssueDateInvalid(
        _ message: String = "",
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) -> ValidationException? {
        assertValidationException(
            code: CredentialValidatorConstants.errorCodeInvalidIssueDate,
            message,
            file: file,
            line: line,
            body
        )
    }

    private func assertValidationException(
        code: String,
        _ message: String,
        file: StaticString,
        line: UInt,
        _ body: () throws -> Void
    ) -> ValidationException? {
        var thrown: ValidationException?
        XCTAssertThrowsError(try body(), message, file: file, line: line) { error in
            thrown = error as? ValidationException
            XCTAssertEqual(thrown?.errorCode, code, message, file: file, line: line)
        }
        return thrown
    }
}
