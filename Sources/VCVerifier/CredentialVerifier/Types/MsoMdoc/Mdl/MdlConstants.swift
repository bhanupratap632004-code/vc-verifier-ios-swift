/// ISO 18013-5 mDL constants. Mirrors the Kotlin `MdlConstants.kt`.
enum MdlConstants {
    /// ISO 18013-5 mDL docType.
    static let mdlDocType = "org.iso.18013.5.1.mDL"
    /// ISO 18013-5 mDL namespace.
    static let mdlNamespace = "org.iso.18013.5.1"
    /// ISO 18013-5 Table B.3: extended key usage of an mDL Document Signer certificate.
    static let mdlDsEku = "1.0.18013.5.1.2"

    static let issuingCountry = "issuing_country"
    static let issuingJurisdiction = "issuing_jurisdiction"
    static let issueDate = "issue_date"
}
