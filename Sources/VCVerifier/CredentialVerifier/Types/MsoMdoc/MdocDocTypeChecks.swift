import SwiftCBOR

/// Checks for one mdoc docType that run during validation, before the signature is checked.
/// Generic mdoc checks stay in `MsoMdocValidator`. Mirrors the Kotlin `MdocDocTypeValidator`.
protocol MdocDocTypeValidator: Sendable {
    func validate(items: [DecodedIssuerSignedItem], mso: [CBOR: CBOR], options: MsoMdocVerificationOptions) throws
}

/// Picks the docType checks by the MSO `docType`. To support another docType, add its validator here.
/// A docType with no entry gets only the generic mdoc checks. Mirrors the Kotlin `MdocDocTypes`.
///
/// The verifier registry is added with the verification phase.
enum MdocDocTypes {
    private static let validators: [String: any MdocDocTypeValidator] = [
        MdlConstants.mdlDocType: MdlValidator()
    ]

    static func validatorFor(_ mso: [CBOR: CBOR]) -> (any MdocDocTypeValidator)? {
        docTypeOf(mso).flatMap { validators[$0] }
    }

    private static func docTypeOf(_ mso: [CBOR: CBOR]) -> String? {
        mso.getOrNull(MsoMdocConstants.docType)?.untagged.stringValue
    }
}
