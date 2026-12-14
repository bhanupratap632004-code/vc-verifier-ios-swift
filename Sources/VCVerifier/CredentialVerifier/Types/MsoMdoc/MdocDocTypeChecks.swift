import SwiftCBOR
import X509

/// Checks for one mdoc docType that run during validation, before the signature is checked.
/// Generic mdoc checks stay in `MsoMdocValidator`. Mirrors the Kotlin `MdocDocTypeValidator`.
protocol MdocDocTypeValidator: Sendable {
    func validate(items: [DecodedIssuerSignedItem], mso: [CBOR: CBOR], options: MsoMdocVerificationOptions) throws
}

/// Checks for one mdoc docType that run during verification, after the COSE signature and the value digests.
/// Generic mdoc checks stay in `MsoMdocVerifier`. Mirrors the Kotlin `MdocDocTypeVerifier`.
protocol MdocDocTypeVerifier: Sendable {
    func verify(
        items: [DecodedIssuerSignedItem],
        mso: [CBOR: CBOR],
        dsCertificate: Certificate,
        options: MsoMdocVerificationOptions
    ) throws
}

/// Picks the docType checks by the MSO `docType`. To support another docType, add its validator and verifier here.
/// A docType with no entry gets only the generic mdoc checks. Mirrors the Kotlin `MdocDocTypes`.
enum MdocDocTypes {
    private static let validators: [String: any MdocDocTypeValidator] = [
        MdlConstants.mdlDocType: MdlValidator()
    ]

    private static let verifiers: [String: any MdocDocTypeVerifier] = [
        MdlConstants.mdlDocType: MdlVerifier()
    ]

    static func validatorFor(_ mso: [CBOR: CBOR]) -> (any MdocDocTypeValidator)? {
        docTypeOf(mso).flatMap { validators[$0] }
    }

    static func verifierFor(_ mso: [CBOR: CBOR]) -> (any MdocDocTypeVerifier)? {
        docTypeOf(mso).flatMap { verifiers[$0] }
    }

    private static func docTypeOf(_ mso: [CBOR: CBOR]) -> String? {
        mso.getOrNull(MsoMdocConstants.docType)?.untagged.stringValue
    }
}
