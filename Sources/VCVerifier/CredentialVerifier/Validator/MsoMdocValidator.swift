/// Validation of `mso_mdoc` credentials, run before the signature. Mirrors the Kotlin `MsoMdocValidator`.
///
/// Parsing is in place. The MSO structure, validityInfo and docType (mDL) checks are added next, in the same
/// order as Kotlin: structure, validity dates, docType checks, then the soft expiry result.
struct MsoMdocValidator {
    let options: MsoMdocVerificationOptions

    init(options: MsoMdocVerificationOptions = MsoMdocVerificationOptions()) {
        self.options = options
    }

    /// Returns true when the credential passes, otherwise throws a `ValidationException` with the failing code.
    /// Any other failure is reported as an `UnknownException`, as in Kotlin.
    func validate(credential: String) throws -> Bool {
        do {
            // The credential shape (A/B/C) only decides where IssuerSigned is found;
            // every MSO check applies to all shapes.
            _ = try MsoMdocVerifiableCredential(options: options).parse(credential: credential)
            return true
        } catch let exception as ValidationException {
            throw exception
        } catch {
            throw UnknownException(message: "Error while doing validation of credential - \(errorMessage(of: error))")
        }
    }
}
