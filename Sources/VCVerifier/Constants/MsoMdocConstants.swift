/// Keys and limits of the ISO 18013-5 mdoc structures. Mirrors the constants in the Kotlin
/// `MsoMdocVerifiableCredential.kt`.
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

    /// COSE header label of `alg` (RFC 9052).
    static let coseAlgHeaderLabel: UInt64 = 1
    /// COSE header label of `x5chain` (RFC 9360).
    static let x5chainHeaderLabel: UInt64 = 33
    /// COSE algorithm identifier for ES256 (RFC 9053). ES256 only: ES384 / ES512 / EdDSA are not supported yet,
    /// as in Kotlin.
    static let coseAlgEs256: Int64 = -7

    /// ISO 18013-5: digestID values must be less than 2^31.
    static let digestIdMaxExclusive: UInt64 = 1 << 31
    static let minDigestSaltBytes = 16
    /// MSO version: major 1, any minor (for example "1.0", "1.1").
    static let msoVersionPattern = #"^1\.\d+$"#
    static let supportedDigestAlgorithms: Set<String> = ["SHA-256", "SHA-384", "SHA-512"]
}
