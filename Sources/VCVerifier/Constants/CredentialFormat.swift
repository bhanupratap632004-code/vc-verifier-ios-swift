/// Credential formats supported by the verifier. Mirrors the Kotlin `CredentialFormat`.
///
/// Only `mso_mdoc` is supported for now; other formats are added as they are implemented.
public enum CredentialFormat: String, Sendable, CaseIterable {
    case msoMdoc = "mso_mdoc"

    /// Returns the format for its wire value (for example `"mso_mdoc"`), or nil when it is not supported.
    public static func fromValue(_ value: String) -> CredentialFormat? {
        CredentialFormat(rawValue: value)
    }
}
