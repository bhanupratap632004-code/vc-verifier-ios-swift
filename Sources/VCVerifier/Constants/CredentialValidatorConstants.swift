/// Validation error codes, messages and field names. Mirrors the Kotlin `CredentialValidatorConstants`.
///
/// Values must stay identical to Kotlin so both libraries report the same codes and messages.
/// Only the entries used by `mso_mdoc` validation and verification are included for now.
enum CredentialValidatorConstants {
    private static let validationError = "Validation Error: "

    static let errorCodeInvalid = "ERR_INVALID_"
    static let errorCodeMissing = "ERR_MISSING_"
    static let errorCodeGeneric = "ERR_GENERIC"
    static let exceptionDuringValidation = "Exception during Validation: "

    // MARK: Field names

    static let validFrom = "validFrom"
    static let validUntil = "validUntil"

    // MARK: Expiry and validity window

    static let errorCodeVcExpired = "ERR_VC_EXPIRED"
    static let errorMessageVcExpired = "VC is expired"
    static let errorCodeCurrentDateBeforeValidFrom = "ERR_VALID_FROM_IS_FUTURE_DATE"
    static let errorCurrentDateBeforeValidFrom = "\(validationError)The current date time is before the validFrom Date"

    // MARK: MSO

    static let errorCodeInvalidMso = "\(errorCodeInvalid)MSO"
    static let errorMessageMsoNotTagged = "MSO payload must be tag-24 encoded MobileSecurityObjectBytes"
    static let errorCodeInvalidMsoVersion = "\(errorCodeInvalid)MSO_VERSION"
    static let errorMessageInvalidMsoVersion = "MSO version major number must be 1"
    static let errorCodeInvalidDigestAlgorithm = "\(errorCodeInvalid)DIGEST_ALGORITHM"
    static let errorMessageInvalidDigestAlgorithm = "digestAlgorithm must be SHA-256, SHA-384 or SHA-512"
    static let errorMessageInvalidValueDigestsStructure =
        "valueDigests must map each namespace to a map of digestID (uint) to digest (bstr)"
    static let errorMessageInvalidMsoDigestId = "valueDigests digestID keys must be less than 2^31"

    // MARK: MSO validityInfo

    static let errorCodeInvalidDateMso = "\(errorCodeInvalid)DATE_MSO"
    static let errorMessageInvalidDateMso = "invalid validUntil / validFrom in the MSO of the credential"
    static let errorCodeInvalidValidFromMso = "\(errorCodeInvalid)VALID_FROM_MSO"
    static let errorMessageInvalidValidFromMso = "invalid validFrom in the MSO of the credential"
    static let errorCodeInvalidValidUntilMso = "\(errorCodeInvalid)VALID_UNTIL_MSO"
    static let errorMessageInvalidValidUntilMso = "validUntil in the MSO is not a valid date"
    static let errorCodeInvalidValidityInfo = "\(errorCodeInvalid)VALIDITY_INFO"
    static let errorCodeInvalidValidityInfoMso = "\(errorCodeInvalid)VALIDITY_INFO_MSO"
    static let errorMessageInvalidSignedMso = "invalid validityInfo->signed in the MSO of the credential"
    static let errorMessageInvalidExpectedUpdateMso =
        "invalid validityInfo->expectedUpdate in the MSO of the credential"
    static let errorMessageValidFromBeforeSignedMso = "validFrom must not be earlier than signed"
    static let errorCodeInvalidMsoDateFormat = "\(errorCodeInvalid)MSO_DATE_FORMAT"
    static let errorMessageInvalidMsoDateFormat = "validityInfo dates must have no fractional seconds and end in Z"

    // MARK: IssuerSignedItem / nameSpaces

    static let errorCodeInvalidIssuerSignedItem = "\(errorCodeInvalid)ISSUER_SIGNED_ITEM"
    static let errorMessageInvalidIssuerSignedItem = "Each nameSpaces record must be a tag-24 byte string"
    static let errorMessageInvalidIssuerSignedItemContent =
        "IssuerSignedItem must be a map with a text elementIdentifier and an elementValue"
    static let errorCodeInvalidDigestId = "\(errorCodeInvalid)DIGEST_ID"
    static let errorMessageMissingDigestId = "digestID is missing or not an unsigned integer"
    static let errorCodeInvalidValueDigests = "\(errorCodeInvalid)VALUE_DIGESTS"
    static let errorMessageInvalidValueDigests =
        "valueDigests verification failed - mismatch or missing digest for a received record"
    static let errorMessageInvalidDigestId = "Duplicate digestID found in a namespace"
    static let errorMessageDigestIdOutOfRange = "digestID must be an unsigned integer less than 2^31"
    static let errorCodeInvalidDigestSalt = "\(errorCodeInvalid)DIGEST_SALT"
    static let errorMessageInvalidDigestSalt =
        "IssuerSignedItem random (salt) must be a byte string of at least 16 bytes"
    static let errorMessageDuplicateElementIdentifier = "Duplicate elementIdentifier found in a namespace"
    static let errorMessageInvalidNameSpacesEncoding = "Failed to capture as-received IssuerSignedItemBytes"
    static let errorCodeLikelyTampered = "ERR_LIKELY_TAMPERED"
    static let errorMessageLikelyTampered =
        "Credential data does not match the issuer-signed digests and is likely tampered"

    // MARK: COSE and DS certificate

    static let errorCodeMissingAlg = "\(errorCodeMissing)ALG"
    static let errorMessageMissingAlg = "alg is missing from the COSE protected header"
    static let errorCodeInvalidProtectedHeader = "\(errorCodeInvalid)PROTECTED_HEADER"
    static let errorMessageMalformedProtectedHeader = "COSE protected header is malformed"
    static let errorMessageInvalidCoseHeader = "COSE header is invalid"
    static let errorCodeInvalidAlg = "\(errorCodeInvalid)ALG"
    static let errorMessageInvalidMsoAlg = "alg must be ES256 (-7)"
    static let errorMessageInvalidDsCertKeyForAlg = "DS certificate key must be an EC P-256 key for ES256"
    static let errorCodeInvalidX5cCertValidity = "\(errorCodeInvalid)X5C_CERT_VALIDITY"
    static let errorMessageInvalidDsCertValidity = "DS certificate is outside its validity period"
    static let errorCodeInvalidSignedOutsideDsCert = "\(errorCodeInvalid)SIGNED_OUTSIDE_DS_CERT"
    static let errorMessageInvalidSignedOutsideDsCert = "MSO signed date is outside the DS certificate validity period"
    static let errorMessageMissingSignedMso = "validityInfo->signed is missing in the MSO of the credential"
    static let errorCodeInvalidDsCertEku = "\(errorCodeInvalid)DS_CERT_EKU"
    static let errorMessageInvalidDsCertEku = "DS certificate is missing the required mDL extended key usage"
    static let errorCodeInvalidDsCertKeyUsage = "\(errorCodeInvalid)DS_CERT_KEY_USAGE"
    static let errorMessageInvalidDsCertKeyUsage = "DS certificate key usage must include digitalSignature"
    static let errorCodeInvalidDsCertSubject = "\(errorCodeInvalid)DS_CERT_SUBJECT"
    static let errorMessageInvalidDsCertSubject = "DS certificate subject could not be parsed"

    // MARK: docType

    static let errorCodeInvalidDocType = "\(errorCodeInvalid)DOC_TYPE"
    static let errorMessageMissingDocType = "docType is missing from the credential"
    static let errorMessageDocTypeMismatch = "docType does not match the docType in the MSO"

    // MARK: mDL elements

    static let errorCodeInvalidMdlElement = "\(errorCodeInvalid)MDL_ELEMENT"
    static let errorMessageInvalidMdlElementType = "mDL data element has an invalid type"
    static let errorMessageInvalidMdlElementText =
        "mDL text element must be printable Latin-1 and at most 150 characters"
    static let errorMessageInvalidDrivingPrivileges = "driving_privileges structure is invalid"
    static let errorMessageMissingMdlMandatoryElement = "Mandatory mDL data element is missing"
    static let errorMessageInvalidMdlAge = "age_over_NN / age_in_years is inconsistent with birth_date"
    static let errorCodeInvalidIssueDate = "\(errorCodeInvalid)ISSUE_DATE"
    static let errorMessageInvalidIssueDate = "issue_date must not be after validFrom"
    static let errorMessageInvalidIssueDateFormat =
        "issue_date must be a valid full-date (YYYY-MM-DD) or tdate (YYYY-MM-DDThh:mm:ssZ)"
    static let errorCodeInvalidIssuingCountry = "\(errorCodeInvalid)ISSUING_COUNTRY"
    static let errorMessageInvalidIssuingCountry = "issuing_country does not match the DS certificate countryName"
    static let errorCodeInvalidIssuingJurisdiction = "\(errorCodeInvalid)ISSUING_JURISDICTION"
    static let errorMessageInvalidIssuingJurisdiction =
        "issuing_jurisdiction does not match the DS certificate stateOrProvinceName"
}
