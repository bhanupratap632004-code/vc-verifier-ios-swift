import Foundation
import SwiftCBOR
import XCTest

@testable import VCVerifier

enum MsoMdocTestSupport {
    static let mdlDocType = "org.iso.18013.5.1.mDL"
    static let mdlNamespace = "org.iso.18013.5.1"

    static func fixture(_ name: String) throws -> String {
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: name, withExtension: "b64url", subdirectory: "Fixtures/MsoMdoc"),
            "Missing fixture \(name).b64url"
        )
        return try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func toBase64Url(_ bytes: [UInt8]) -> String {
        Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func buildMso(docType: String? = MsoMdocTestSupport.mdlDocType) -> CBOR {
        var map: [CBOR: CBOR] = ["version": "1.0"]
        if let docType {
            map["docType"] = .utf8String(docType)
        }
        return .map(map)
    }

    static func buildIssuerAuth(mso: CBOR?, tagPayload: Bool = true) -> CBOR {
        let payloadBytes: [UInt8]
        if let mso {
            let msoBytes = mso.encode()
            let untagged: CBOR = .byteString(msoBytes)
            let payload: CBOR = tagPayload ? .tagged(.encodedCBORDataItem, untagged) : untagged
            payloadBytes = payload.encode()
        } else {
            // 0xBB is a map whose 8-byte length is missing, so it fails to decode.
            payloadBytes = [0xBB]
        }
        return .array([.byteString([]), .map([:]), .byteString(payloadBytes), .byteString([0, 0, 0, 0])])
    }

    static func buildLatestCredential(issuerAuth: CBOR, namespaces: CBOR = .map([:])) -> String {
        let credential: CBOR = .map(["issuerAuth": issuerAuth, "nameSpaces": namespaces])
        return toBase64Url(credential.encode())
    }

    static func buildLegacyIssuerSignedCredential(issuerAuth: CBOR, namespaces: CBOR = .map([:])) -> String {
        let issuerSigned: CBOR = .map(["issuerAuth": issuerAuth, "nameSpaces": namespaces])
        let credential: CBOR = .map(["docType": .utf8String(mdlDocType), "issuerSigned": issuerSigned])
        return toBase64Url(credential.encode())
    }

    static func buildLegacyDocumentsCredential(issuerAuth: CBOR, namespaces: CBOR = .map([:])) -> String {
        let issuerSigned: CBOR = .map(["issuerAuth": issuerAuth, "nameSpaces": namespaces])
        let document: CBOR = .map(["docType": .utf8String(mdlDocType), "issuerSigned": issuerSigned])
        let credential: CBOR = .map(["documents": .array([document])])
        return toBase64Url(credential.encode())
    }

    static func buildItem(digestId: CBOR = 0, identifier: CBOR = "family_name", value: CBOR = "Doe") -> CBOR {
        let item: CBOR = .map([
            "digestID": digestId,
            "random": .byteString([UInt8](repeating: 7, count: 16)),
            "elementIdentifier": identifier,
            "elementValue": value,
        ])
        return .tagged(.encodedCBORDataItem, .byteString(item.encode()))
    }
}

extension MsoMdocValidator {
    func validate(credential: String) throws -> Bool {
        try validate(Result { try MsoMdocParser().parse(credential: credential, captureRawNameSpaces: false) })
    }
}

extension MsoMdocVerifier {
    func verify(credential: String) throws -> Bool {
        try verify(Result { try MsoMdocParser().parse(credential: credential, captureRawNameSpaces: false) })
    }
}
