import Foundation
import SwiftCBOR
import XCTest

@testable import VCVerifier

/// Mirrors the generic MSO cases of the Kotlin `MsoMdocValidatorTest`. The mDL field cases are added with
/// `MdlValidator`.
final class MsoMdocValidatorTests: XCTestCase {
    private typealias Support = MsoMdocTestSupport

    private enum Shape: CaseIterable {
        case latest
        case legacyIssuerSigned
        case legacyDocuments
    }

    /// A docType with no docType-specific checks, so these tests exercise only the generic MSO checks.
    private let genericDocType = "org.example.generic.1"

    /// Default validity window: 2024-10-23T07:01:17Z .. 2026-10-23T07:01:17Z, signed at validFrom.
    private let defaultValidFrom = "2024-10-23T07:01:17Z"
    private let defaultValidUntil = "2026-10-23T07:01:17Z"
    private let beforeWindow = "2024-01-01T00:00:00Z"
    private let inWindow = "2025-06-01T00:00:00Z"
    private let afterWindow = "2027-01-01T00:00:00Z"
    /// Inside the static mdl-* fixtures' window (2026-11-16 .. 2031-11-17); mdl-expired ended 2026-11-15.
    private let staticSampleNow = "2027-06-01T00:00:00Z"

    // MARK: Static fixtures

    func testValidatesTheValidFixtureInEveryShape() throws {
        for name in ["mdl-valid", "mdl-shape-b", "mdl-shape-c"] {
            XCTAssertTrue(try validator(at: staticSampleNow).validate(credential: try Support.fixture(name)), name)
        }
    }

    func testReportsExpiryForTheExpiredFixture() throws {
        let credential = try Support.fixture("mdl-expired")

        assertValidationException(
            code: CredentialValidatorConstants.errorCodeVcExpired,
            message: CredentialValidatorConstants.errorMessageVcExpired
        ) {
            _ = try validator(at: staticSampleNow).validate(credential: credential)
        }
    }

    func testThrowsUnknownExceptionWhenCredentialIsNotBase64Url() {
        XCTAssertThrowsError(try MsoMdocValidator().validate(credential: "not-valid-base64url!!!")) { error in
            let message = (error as? UnknownException)?.message ?? ""
            XCTAssertTrue(
                message.hasPrefix(
                    "Error while doing validation of credential - Error on decoding base64Url encoded data"
                ),
                message
            )
        }
    }

    // MARK: Validity window

    func testValidityWindow() throws {
        let credential = build(buildMso(), shape: .legacyIssuerSigned)

        XCTAssertTrue(try validator(at: inWindow).validate(credential: credential))
        assertValidationException(code: CredentialValidatorConstants.errorCodeCurrentDateBeforeValidFrom) {
            _ = try validator(at: beforeWindow).validate(credential: credential)
        }
        assertValidationException(code: CredentialValidatorConstants.errorCodeVcExpired) {
            _ = try validator(at: afterWindow).validate(credential: credential)
        }
    }

    func testRejectsFutureValidFromInLatestStructure() {
        let mso = buildMso(
            validFrom: taggedDate("2026-10-23T07:01:17Z"),
            validUntil: taggedDate("2028-10-23T07:01:17Z")
        )

        assertValidationException(
            code: CredentialValidatorConstants.errorCodeCurrentDateBeforeValidFrom,
            message: CredentialValidatorConstants.errorCurrentDateBeforeValidFrom
        ) {
            _ = try validator(at: inWindow).validate(credential: build(mso))
        }
    }

    func testRejectsValidUntilBeforeValidFrom() {
        let mso = buildMso(
            validFrom: taggedDate("2026-10-23T07:01:17Z"),
            validUntil: taggedDate("2024-10-23T07:01:17Z"),
            signed: taggedDate("2026-10-23T07:01:17Z")
        )

        assertValidationException(
            code: CredentialValidatorConstants.errorCodeInvalidDateMso,
            message: CredentialValidatorConstants.errorMessageInvalidDateMso
        ) {
            _ = try validator(at: afterWindow).validate(credential: build(mso))
        }
    }

    func testInvertedWindowInThePastFailsHardNotAsExpiry() {
        let mso = buildMso(
            validFrom: taggedDate("2024-10-23T07:01:17Z"),
            validUntil: taggedDate("2023-10-23T07:01:17Z"),
            signed: taggedDate("2024-10-23T07:01:17Z")
        )

        assertValidationException(code: CredentialValidatorConstants.errorCodeInvalidDateMso) {
            _ = try validator(at: afterWindow).validate(credential: build(mso))
        }
    }

    func testRejectsValidFromBeforeSignedInEveryShape() {
        let mso = buildMso(signed: taggedDate("2025-10-23T07:01:17Z"))
        for shape in Shape.allCases {
            assertValidationException(
                code: CredentialValidatorConstants.errorCodeInvalidValidFromMso,
                message: CredentialValidatorConstants.errorMessageValidFromBeforeSignedMso
            ) {
                _ = try validator(at: "2026-01-01T00:00:00Z").validate(credential: build(mso, shape: shape))
            }
        }
    }

    func testAcceptsValidFromEqualToSignedInEveryShape() throws {
        for shape in Shape.allCases {
            XCTAssertTrue(try validator(at: inWindow).validate(credential: build(buildMso(), shape: shape)))
        }
    }

    // MARK: validityInfo values

    func testRequiresSignedValidFromAndValidUntil() {
        for field in ["signed", "validFrom", "validUntil"] {
            for shape in [Shape.latest, .legacyIssuerSigned] {
                assertValidationException(
                    code: CredentialValidatorConstants.errorCodeInvalidDateMso,
                    message: "Invalid validityInfo - mandatory validityInfo values are not present"
                ) {
                    _ = try validator(at: inWindow).validate(credential: build(buildMso(omit: [field]), shape: shape))
                }
            }
        }
    }

    func testRejectsUntaggedValidityInfoDates() {
        let untagged: CBOR = "2024-10-23T07:01:17Z"
        let cases: [(field: String, mso: [CBOR: CBOR])] = [
            ("validFrom", buildMso(validFrom: untagged)),
            ("validUntil", buildMso(validUntil: "2026-10-23T07:01:17Z")),
            ("signed", buildMso(signed: untagged)),
            ("expectedUpdate", buildMso(expectedUpdate: "2025-10-23T07:01:17Z")),
        ]
        for (field, mso) in cases {
            assertValidationException(
                code: CredentialValidatorConstants.errorCodeInvalidValidityInfo,
                message: "Invalid validityInfo - \(field) is not in date format"
            ) {
                _ = try validator(at: inWindow).validate(credential: build(mso))
            }
        }
    }

    func testRejectsUntaggedValidFromInEveryShape() {
        let mso = buildMso(validFrom: "2024-10-23T07:01:17Z")
        for shape in Shape.allCases {
            assertValidationException(
                code: CredentialValidatorConstants.errorCodeInvalidValidityInfo,
                message: "Invalid validityInfo - validFrom is not in date format"
            ) {
                _ = try validator(at: inWindow).validate(credential: build(mso, shape: shape))
            }
        }
    }

    func testRejectsTaggedDatesThatDoNotParse() {
        let cases: [(mso: [CBOR: CBOR], code: String, message: String)] = [
            (
                buildMso(validFrom: taggedDate("invalid-valid-from")),
                CredentialValidatorConstants.errorCodeInvalidValidFromMso,
                CredentialValidatorConstants.errorMessageInvalidValidFromMso
            ),
            (
                buildMso(validUntil: taggedDate("invalid-valid-until")),
                CredentialValidatorConstants.errorCodeInvalidValidUntilMso,
                CredentialValidatorConstants.errorMessageInvalidValidUntilMso
            ),
            (
                buildMso(signed: taggedDate("invalid-signed")),
                CredentialValidatorConstants.errorCodeInvalidValidityInfoMso,
                CredentialValidatorConstants.errorMessageInvalidSignedMso
            ),
            (
                buildMso(expectedUpdate: taggedDate("not-a-real-date")),
                CredentialValidatorConstants.errorCodeInvalidValidityInfo,
                CredentialValidatorConstants.errorMessageInvalidExpectedUpdateMso
            ),
        ]
        for (mso, code, message) in cases {
            assertValidationException(code: code, message: message) {
                _ = try validator(at: inWindow).validate(credential: build(mso))
            }
        }
    }

    func testRejectsValidityInfoDatesNotInMsoFormat() throws {
        let fields: [(field: String, base: String, shiftedTo0530: String)] = [
            ("signed", "2024-10-23T07:01:17", "2024-10-23T12:31:17+05:30"),
            ("validFrom", "2024-10-23T07:01:17", "2024-10-23T12:31:17+05:30"),
            ("validUntil", "2026-10-23T07:01:17", "2026-10-23T12:31:17+05:30"),
            ("expectedUpdate", "2025-10-23T07:01:17", "2025-10-23T12:31:17+05:30"),
        ]
        for (field, base, shifted) in fields {
            for value in ["\(base).0Z", "\(base)+00:00", shifted, base, "2024-02-30T00:00:00Z"] {
                XCTAssertThrowsError(
                    try validator(at: inWindow).validate(credential: build(msoWithDate(field, value))),
                    "\(field) = \(value)"
                ) { error in
                    XCTAssertFalse((error as? ValidationException)?.errorCode.isEmpty ?? true, "\(field) = \(value)")
                }
            }
            XCTAssertTrue(try validator(at: inWindow).validate(credential: build(msoWithDate(field, "\(base)Z"))))
        }
    }

    func testRejectsFractionalSeconds() {
        let mso = buildMso(validFrom: taggedDate("2024-10-23T07:01:17.500Z"))

        XCTAssertThrowsError(try validator(at: inWindow).validate(credential: build(mso))) { error in
            let exception = error as? ValidationException
            XCTAssertEqual(exception?.errorCode, CredentialValidatorConstants.errorCodeInvalidMsoDateFormat)
            XCTAssertTrue(
                exception?.errorMessage.hasPrefix(CredentialValidatorConstants.errorMessageInvalidMsoDateFormat)
                    ?? false
            )
        }
    }

    // MARK: MSO structure

    func testRequiresEveryMandatoryMsoField() {
        for field in ["version", "digestAlgorithm", "valueDigests", "deviceKeyInfo", "docType", "validityInfo"] {
            var mso = buildMso()
            mso.removeValue(forKey: .utf8String(field))

            assertValidationException(
                code: CredentialValidatorConstants.errorCodeInvalidMso,
                message: "\(field) is not available in MSO which is expected"
            ) {
                _ = try MsoMdocValidator().validate(credential: build(mso))
            }
        }
    }

    func testRejectsValidityInfoThatIsNotAMap() {
        var mso = buildMso()
        mso["validityInfo"] = "not-a-map"

        assertValidationException(
            code: CredentialValidatorConstants.errorCodeInvalidMso,
            message: "validityInfo is not available in MSO which is expected"
        ) {
            _ = try MsoMdocValidator().validate(credential: build(mso))
        }
    }

    func testAcceptsMsoVersionWithMajorOne() throws {
        for version in ["1.0", "1.1"] {
            var mso = buildMso()
            mso["version"] = .utf8String(version)
            XCTAssertTrue(try validator(at: inWindow).validate(credential: build(mso)), version)
        }
    }

    func testRejectsMsoVersionThatIsNotMajorOneDotMinor() {
        let versions: [CBOR] = ["2.0", "0.9", "1", "01.0", "1.abc", "1.0.0", 1]
        for version in versions {
            var mso = buildMso()
            mso["version"] = version
            assertValidationException(
                code: CredentialValidatorConstants.errorCodeInvalidMsoVersion,
                message: CredentialValidatorConstants.errorMessageInvalidMsoVersion
            ) {
                _ = try validator(at: inWindow).validate(credential: build(mso))
            }
        }
    }

    func testAcceptsSupportedDigestAlgorithms() throws {
        for digestAlgorithm in ["SHA-256", "SHA-384", "SHA-512"] {
            var mso = buildMso()
            mso["digestAlgorithm"] = .utf8String(digestAlgorithm)
            XCTAssertTrue(try validator(at: inWindow).validate(credential: build(mso)), digestAlgorithm)
        }
    }

    func testRejectsUnsupportedDigestAlgorithms() {
        for digestAlgorithm in ["MD5", "SHA-1", "SHA-224", "sha-256"] {
            var mso = buildMso()
            mso["digestAlgorithm"] = .utf8String(digestAlgorithm)
            assertValidationException(
                code: CredentialValidatorConstants.errorCodeInvalidDigestAlgorithm,
                message: CredentialValidatorConstants.errorMessageInvalidDigestAlgorithm
            ) {
                _ = try validator(at: inWindow).validate(credential: build(mso))
            }
        }
    }

    // MARK: Clock tolerance boundaries

    func testPassesWhenValidFromAndSignedAreJustInsideTheFutureTolerance() throws {
        let now = try date(defaultValidFrom).addingTimeInterval(-mdocClockSkewTolerance)

        XCTAssertTrue(try validator(at: now).validate(credential: build(buildMso())))
    }

    func testFailsSignedInFutureJustOutsideTheTolerance() throws {
        let mso = buildMso(validFrom: taggedDate("2025-01-01T00:00:00Z"), signed: taggedDate("2025-01-01T00:00:01Z"))
        let now = try date("2025-01-01T00:00:01Z").addingTimeInterval(-mdocClockSkewTolerance - 0.001)

        assertValidationException(code: CredentialValidatorConstants.errorCodeInvalidValidityInfoMso) {
            _ = try validator(at: now).validate(credential: build(mso))
        }
    }

    func testValidFromFutureToleranceBoundary() throws {
        let mso = buildMso(validFrom: taggedDate("2025-01-01T00:00:00Z"))
        let validFrom = try date("2025-01-01T00:00:00Z")

        XCTAssertTrue(
            try validator(at: validFrom.addingTimeInterval(-mdocClockSkewTolerance)).validate(credential: build(mso))
        )
        assertValidationException(code: CredentialValidatorConstants.errorCodeCurrentDateBeforeValidFrom) {
            _ = try validator(at: validFrom.addingTimeInterval(-mdocClockSkewTolerance - 0.001))
                .validate(credential: build(mso))
        }
    }

    func testExpiryToleranceBoundary() throws {
        let credential = build(buildMso())
        let validUntil = try date(defaultValidUntil)

        XCTAssertTrue(try validator(at: validUntil).validate(credential: credential))
        XCTAssertTrue(
            try validator(at: validUntil.addingTimeInterval(mdocClockSkewTolerance)).validate(credential: credential)
        )
        assertValidationException(code: CredentialValidatorConstants.errorCodeVcExpired) {
            _ = try validator(at: validUntil.addingTimeInterval(mdocClockSkewTolerance + 0.001))
                .validate(credential: credential)
        }
    }

    // MARK: valueDigests layout

    func testAcceptsNamespaceToMapOfUintToBstr() throws {
        let valueDigests: CBOR = [.utf8String(Support.mdlNamespace): [0: .byteString(zeros)]]

        XCTAssertTrue(try validator(at: inWindow).validate(credential: build(msoWithValueDigests(valueDigests))))
    }

    func testAcceptsDigestIdJustBelowTwoToThe31() throws {
        let digestId = CBOR.unsignedInt(MsoMdocConstants.digestIdMaxExclusive - 1)
        let valueDigests: CBOR = [.utf8String(Support.mdlNamespace): [digestId: .byteString(zeros)]]

        XCTAssertTrue(try validator(at: inWindow).validate(credential: build(msoWithValueDigests(valueDigests))))
    }

    func testRejectsDigestIdOfTwoToThe31() {
        let digestId = CBOR.unsignedInt(MsoMdocConstants.digestIdMaxExclusive)
        let valueDigests: CBOR = [.utf8String(Support.mdlNamespace): [digestId: .byteString(zeros)]]

        assertValidationException(
            code: CredentialValidatorConstants.errorCodeInvalidMso,
            message: CredentialValidatorConstants.errorMessageInvalidMsoDigestId
        ) {
            _ = try validator(at: inWindow).validate(credential: build(msoWithValueDigests(valueDigests)))
        }
    }

    func testRejectsInvalidValueDigestsLayouts() {
        let layouts: [CBOR] = [
            ["nameSpaces": [.utf8String(Support.mdlNamespace): [0: .byteString(zeros)]]],
            "not-a-map",
            [1: [:]],
            [.utf8String(Support.mdlNamespace): ["0": .byteString(zeros)]],
            [.utf8String(Support.mdlNamespace): [0: "digest"]],
        ]
        for valueDigests in layouts {
            assertValidationException(
                code: CredentialValidatorConstants.errorCodeInvalidMso,
                message: CredentialValidatorConstants.errorMessageInvalidValueDigestsStructure
            ) {
                _ = try validator(at: inWindow).validate(credential: build(msoWithValueDigests(valueDigests)))
            }
        }
    }

    // MARK: docType checks

    func testRunsTheMdlFieldChecksOnlyForTheMdlDocType() throws {
        // The same MSO with no disclosed elements: an mDL needs its mandatory elements, other docTypes do not.
        XCTAssertTrue(try validator(at: inWindow).validate(credential: build(buildMso())))
        assertValidationException(code: CredentialValidatorConstants.errorCodeInvalidMdlElement) {
            _ = try validator(at: inWindow).validate(credential: build(buildMso(docType: MdlConstants.mdlDocType)))
        }
    }

    func testRunsTheMdlFieldChecksBeforeReportingExpiry() {
        assertValidationException(code: CredentialValidatorConstants.errorCodeInvalidMdlElement) {
            _ = try validator(at: afterWindow).validate(credential: build(buildMso(docType: MdlConstants.mdlDocType)))
        }
    }

    func testValidatesTheValidFixtureInBothProfiles() throws {
        let now = try date(staticSampleNow)
        for strict in [true, false] {
            let options = MsoMdocVerificationOptions(strictMdlProfile: strict, currentTime: { now })
            XCTAssertTrue(
                try MsoMdocValidator(options: options).validate(credential: try Support.fixture("mdl-valid")),
                "strict: \(strict)"
            )
        }
    }

    func testChecksMdlElementTypesOnlyInStrictProfile() throws {
        // portrait must be a bstr; Inji Certify issues it as text, which only the strict profile rejects.
        let now = try date(staticSampleNow)
        let credential = try fixtureWithPortraitAsText()

        XCTAssertTrue(try validator(at: now).validate(credential: credential))
        assertValidationException(code: CredentialValidatorConstants.errorCodeInvalidMdlElement) {
            _ = try MsoMdocValidator(options: MsoMdocVerificationOptions(strictMdlProfile: true, currentTime: { now }))
                .validate(credential: credential)
        }
    }

    // MARK: Helpers

    private var zeros: [UInt8] { [UInt8](repeating: 0, count: 32) }

    private func taggedDate(_ value: String) -> CBOR {
        .tagged(.standardDateTimeString, .utf8String(value))
    }

    /// A minimal MSO that passes the generic checks. Nil dates take the default window; `omit` leaves out
    /// validityInfo fields.
    private func buildMso(
        validFrom: CBOR? = nil,
        validUntil: CBOR? = nil,
        signed: CBOR? = nil,
        expectedUpdate: CBOR? = nil,
        omit: Set<String> = [],
        docType: String? = nil
    ) -> [CBOR: CBOR] {
        var validityInfo: [CBOR: CBOR] = [
            "validFrom": validFrom ?? taggedDate(defaultValidFrom),
            "validUntil": validUntil ?? taggedDate(defaultValidUntil),
            "signed": signed ?? taggedDate(defaultValidFrom),
        ]
        if let expectedUpdate {
            validityInfo["expectedUpdate"] = expectedUpdate
        }
        for field in omit {
            validityInfo.removeValue(forKey: .utf8String(field))
        }
        return [
            "version": "1.0",
            "digestAlgorithm": "SHA-256",
            "valueDigests": [:],
            "deviceKeyInfo": [:],
            "docType": .utf8String(docType ?? genericDocType),
            "validityInfo": .map(validityInfo),
        ]
    }

    private func msoWithDate(_ field: String, _ value: String) -> [CBOR: CBOR] {
        switch field {
        case "signed":
            return buildMso(signed: taggedDate(value))
        case "validFrom":
            return buildMso(validFrom: taggedDate(value))
        case "validUntil":
            return buildMso(validUntil: taggedDate(value))
        default:
            return buildMso(expectedUpdate: taggedDate(value))
        }
    }

    private func msoWithValueDigests(_ valueDigests: CBOR) -> [CBOR: CBOR] {
        var mso = buildMso()
        mso["valueDigests"] = valueDigests
        return mso
    }

    private func build(_ mso: [CBOR: CBOR], shape: Shape = .latest) -> String {
        let issuerAuth = Support.buildIssuerAuth(mso: .map(mso))
        switch shape {
        case .latest:
            return Support.buildLatestCredential(issuerAuth: issuerAuth)
        case .legacyIssuerSigned:
            return Support.buildLegacyIssuerSignedCredential(issuerAuth: issuerAuth)
        case .legacyDocuments:
            return Support.buildLegacyDocumentsCredential(issuerAuth: issuerAuth)
        }
    }

    private func date(_ value: String) throws -> Date {
        try XCTUnwrap(DateUtils.parseDate(value), value)
    }

    /// The valid shape A fixture with its portrait element re-encoded as text (digests are not checked here).
    private func fixtureWithPortraitAsText() throws -> String {
        let bytes = try Base64Decoder().decodeFromBase64Url(try Support.fixture("mdl-valid"))
        var credential = try XCTUnwrap(try CBOR.decode([UInt8](bytes))?.mapValue)
        var namespaces = try XCTUnwrap(credential["nameSpaces"]?.mapValue)
        var items = try XCTUnwrap(namespaces[.utf8String(Support.mdlNamespace)]?.arrayValue)
        for (index, item) in items.enumerated() {
            var content = try XCTUnwrap(try CBOR.decode(try XCTUnwrap(item.encodedCborBytes))?.mapValue)
            if content["elementIdentifier"] == "portrait" {
                content["elementValue"] = "base64-portrait"
                items[index] = .tagged(.encodedCBORDataItem, .byteString(CBOR.map(content).encode()))
            }
        }
        namespaces[.utf8String(Support.mdlNamespace)] = .array(items)
        credential["nameSpaces"] = .map(namespaces)
        return Support.toBase64Url(CBOR.map(credential).encode())
    }

    private func validator(at now: Date) -> MsoMdocValidator {
        MsoMdocValidator(options: MsoMdocVerificationOptions(currentTime: { now }))
    }

    private func validator(at now: String) throws -> MsoMdocValidator {
        validator(at: try date(now))
    }

    private func assertValidationException(
        code: String,
        message: String? = nil,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            guard let exception = error as? ValidationException else {
                XCTFail("Expected ValidationException, got \(error)", file: file, line: line)
                return
            }
            XCTAssertEqual(exception.errorCode, code, file: file, line: line)
            if let message {
                XCTAssertEqual(exception.errorMessage, message, file: file, line: line)
            }
        }
    }
}
