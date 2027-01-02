public enum CredentialFormat: String, Sendable, CaseIterable {
    case msoMdoc = "mso_mdoc"

    static func fromValue(_ value: String) -> CredentialFormat? {
        CredentialFormat(rawValue: value)
    }
}
