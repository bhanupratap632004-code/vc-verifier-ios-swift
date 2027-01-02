import SwiftCBOR
import X509

protocol MdocDocTypeValidator: Sendable {
    func validate(items: [DecodedIssuerSignedItem], mso: [CBOR: CBOR], options: MsoMdocVerificationOptions) throws
}

protocol MdocDocTypeVerifier: Sendable {
    func verify(
        items: [DecodedIssuerSignedItem],
        mso: [CBOR: CBOR],
        dsCertificate: Certificate,
        options: MsoMdocVerificationOptions
    ) throws
}

/// To support another docType, add its validator and verifier here.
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
