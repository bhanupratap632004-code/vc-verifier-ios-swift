/// Turns an `mso_mdoc` status value or error into per-purpose results. Mirrors the Kotlin `MdocStatusResults`.
enum MdocStatusResults {
    /// A 1-bit list can only say whether the credential is revoked, so it reports `revocation` only. A 2-bit list
    /// also carries suspension, so a valid status reports both purposes.
    static func statusResult(status: MdocCredentialStatus, bits: Int) -> [String: CredentialStatusResult] {
        switch status {
        case .valid:
            if bits == MdocStatusConstants.ietfBits1 {
                return [MdocStatusConstants.statusPurposeRevocation: CredentialStatusResult(isValid: true, error: nil)]
            }
            return [
                MdocStatusConstants.statusPurposeRevocation: CredentialStatusResult(isValid: true, error: nil),
                MdocStatusConstants.statusPurposeSuspension: CredentialStatusResult(isValid: true, error: nil),
            ]
        case .invalid:
            return [MdocStatusConstants.statusPurposeRevocation: CredentialStatusResult(isValid: false, error: nil)]
        case .suspended:
            return [MdocStatusConstants.statusPurposeSuspension: CredentialStatusResult(isValid: false, error: nil)]
        }
    }

    /// Keeps only the requested purposes, compared case-insensitively. Nil or empty keeps everything.
    static func filterByRequestedPurposes(
        _ results: [String: CredentialStatusResult],
        statusPurposes: [String]?
    ) -> [String: CredentialStatusResult] {
        guard let statusPurposes, !statusPurposes.isEmpty else {
            return results
        }
        let requestedPurposes = Set(statusPurposes.map { $0.lowercased() })
        return results.filter { requestedPurposes.contains($0.key.lowercased()) }
    }

    /// The same failed result for both purposes, since the status could not be read at all.
    static func failure(errorCode: String, errorMessage: String?) -> [String: CredentialStatusResult] {
        let result = CredentialStatusResult(
            isValid: false,
            error: StatusCheckException(
                errorMessage: errorMessage ?? errorCode,
                errorCode: StatusCheckErrorCode(rawValue: errorCode) ?? .unknownError
            )
        )
        return [
            MdocStatusConstants.statusPurposeRevocation: result,
            MdocStatusConstants.statusPurposeSuspension: result,
        ]
    }
}
