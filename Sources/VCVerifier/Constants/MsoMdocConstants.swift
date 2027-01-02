enum MsoMdocConstants {
    static let documents = "documents"
    static let issuerSigned = "issuerSigned"
    static let issuerAuth = "issuerAuth"
    static let nameSpaces = "nameSpaces"
    static let docType = "docType"
    static let version = "version"
    static let digestAlgorithm = "digestAlgorithm"
    static let digestId = "digestID"
    static let random = "random"
    static let elementIdentifier = "elementIdentifier"
    static let elementValue = "elementValue"
    static let valueDigests = "valueDigests"
    static let deviceKeyInfo = "deviceKeyInfo"
    static let validityInfo = "validityInfo"
    static let signed = "signed"
    static let expectedUpdate = "expectedUpdate"

    static let coseAlgHeaderLabel: UInt64 = 1
    static let x5chainHeaderLabel: UInt64 = 33
    static let coseAlgEs256: Int64 = -7

    /// ISO 18013-5: digestID values must be less than 2^31.
    static let digestIdMaxExclusive: UInt64 = 1 << 31
    static let minDigestSaltBytes = 16
    static let msoVersionPattern = #"^1\.\d+$"#
    static let supportedDigestAlgorithms: Set<String> = ["SHA-256", "SHA-384", "SHA-512"]
}
