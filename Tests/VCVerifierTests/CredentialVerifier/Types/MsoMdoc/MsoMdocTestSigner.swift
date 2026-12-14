import CryptoKit
import Foundation
import Security
import SwiftCBOR
import X509
import XCTest

@testable import VCVerifier

/// Issues signed test mdocs with a DS key and certificate generated in the test, so every verification error case
/// gets its own credential. Mirrors the Kotlin `MdlEdgeCaseTestDataGenerator`.
enum MsoMdocTestSigner {
    enum SigningKey {
        case p256(P256.Signing.PrivateKey)
        case p384(P384.Signing.PrivateKey)

        func sign(_ bytes: [UInt8]) throws -> [UInt8] {
            switch self {
            case .p256(let key):
                return [UInt8](try key.signature(for: Data(bytes)).rawRepresentation)
            case .p384(let key):
                return [UInt8](try key.signature(for: Data(bytes)).rawRepresentation)
            }
        }
    }

    /// A DS key with its self-signed certificate.
    struct Issuer {
        let key: SigningKey
        let certificateDer: [UInt8]
    }

    /// The DS certificate extensions. The default is the ISO 18013-5 Table B.3 mDL Document Signer profile:
    /// critical KeyUsage digitalSignature and critical EKU 1.0.18013.5.1.2.
    struct DsProfile {
        var keyUsage: KeyUsage? = KeyUsage(digitalSignature: true)
        var keyUsageCritical = true
        var extendedKeyUsages: [ExtendedKeyUsage.Usage]? = [MdlVerifier.mdlDsUsage]
        var extendedKeyUsageCritical = true

        static var none: DsProfile {
            DsProfile(keyUsage: nil, extendedKeyUsages: nil)
        }

        func extensions() throws -> Certificate.Extensions {
            var extensions = Certificate.Extensions()
            if let keyUsage {
                try extensions.append(
                    keyUsageCritical
                        ? Critical(keyUsage).makeCertificateExtension()
                        : keyUsage.makeCertificateExtension()
                )
            }
            if let extendedKeyUsages {
                let extendedKeyUsage = try ExtendedKeyUsage(extendedKeyUsages)
                try extensions.append(
                    extendedKeyUsageCritical
                        ? Critical(extendedKeyUsage).makeCertificateExtension()
                        : extendedKeyUsage.makeCertificateExtension()
                )
            }
            return extensions
        }
    }

    static func makeIssuer(
        notValidBefore: Date,
        notValidAfter: Date,
        useP384: Bool = false,
        country: String? = "IN",
        state: String? = "KA",
        profile: DsProfile = DsProfile()
    ) throws -> Issuer {
        var subject = DistinguishedName()
        if let country {
            subject.append(
                RelativeDistinguishedName(try .init(type: .RDNAttributeType.countryName, printableString: country))
            )
        }
        if let state {
            subject.append(
                RelativeDistinguishedName(.init(type: .RDNAttributeType.stateOrProvinceName, utf8String: state))
            )
        }
        subject.append(
            RelativeDistinguishedName(.init(type: .RDNAttributeType.commonName, utf8String: "vc-verifier-ios TEST DS"))
        )
        let key: SigningKey
        let publicKey: Certificate.PublicKey
        let privateKey: Certificate.PrivateKey
        let signatureAlgorithm: Certificate.SignatureAlgorithm
        if useP384 {
            let p384 = P384.Signing.PrivateKey()
            key = .p384(p384)
            publicKey = Certificate.PublicKey(p384.publicKey)
            privateKey = Certificate.PrivateKey(p384)
            signatureAlgorithm = .ecdsaWithSHA384
        } else {
            let p256 = P256.Signing.PrivateKey()
            key = .p256(p256)
            publicKey = Certificate.PublicKey(p256.publicKey)
            privateKey = Certificate.PrivateKey(p256)
            signatureAlgorithm = .ecdsaWithSHA256
        }
        let certificate = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(),
            publicKey: publicKey,
            notValidBefore: notValidBefore,
            notValidAfter: notValidAfter,
            issuer: subject,
            subject: subject,
            signatureAlgorithm: signatureAlgorithm,
            extensions: try profile.extensions(),
            issuerPrivateKey: privateKey
        )
        let secCertificate = try SecCertificate.makeWithCertificate(certificate)
        return Issuer(key: key, certificateDer: [UInt8](SecCertificateCopyData(secCertificate) as Data))
    }

    /// `{1: -7}`, the ES256 protected header.
    static let es256ProtectedHeader: [UInt8] = CBOR.map([.unsignedInt(1): .negativeInt(6)]).encode()

    /// A minimal MSO with a tag-0 `signed` date. Validation is not run by the verifier, so other fields are only
    /// as complete as the verifier checks need.
    static func mso(
        signed: Date?,
        docType: String = MsoMdocTestSupport.mdlDocType,
        valueDigests: CBOR = [:],
        digestAlgorithm: String = "SHA-256",
        validFrom: Date? = nil,
        validUntil: Date? = nil
    ) -> CBOR {
        var validityInfo: [CBOR: CBOR] = [:]
        if let signed {
            validityInfo["signed"] = tdate(signed)
        }
        if let validFrom {
            validityInfo["validFrom"] = tdate(validFrom)
        }
        if let validUntil {
            validityInfo["validUntil"] = tdate(validUntil)
        }
        return [
            "version": "1.0",
            "digestAlgorithm": .utf8String(digestAlgorithm),
            "docType": .utf8String(docType),
            "valueDigests": valueDigests,
            "deviceKeyInfo": [:],
            "validityInfo": .map(validityInfo),
        ]
    }

    /// A 16-byte salt, the minimum ISO 18013-5 allows. Computed, because `CBOR` is not `Sendable`.
    static var defaultSalt: CBOR {
        .byteString([UInt8](repeating: 0x5A, count: 16))
    }

    /// IssuerSignedItemBytes: `#6.24(bstr .cbor {digestID, random, elementIdentifier, elementValue})`.
    static func item(digestId: CBOR, identifier: String, value: CBOR, random: CBOR? = defaultSalt) -> CBOR {
        var map: [CBOR: CBOR] = [
            "digestID": digestId,
            "elementIdentifier": .utf8String(identifier),
            "elementValue": value,
        ]
        if let random {
            map["random"] = random
        }
        return .tagged(.encodedCBORDataItem, .byteString(CBOR.map(map).encode()))
    }

    /// `{namespace: {digestID: digest}}` over the encoded items, keyed by each item's own digestID.
    static func valueDigests(_ namespaces: [String: [CBOR]], algorithm: String = "SHA-256") throws -> CBOR {
        var result: [CBOR: CBOR] = [:]
        for (namespace, items) in namespaces {
            var digests: [CBOR: CBOR] = [:]
            for item in items {
                let content = try XCTUnwrap(item.encodedCborBytes)
                let digestId = try XCTUnwrap(try CBOR.decode(content)?.getOrNull("digestID"))
                digests[digestId] = .byteString(MsoMdocVerifier.digest(item.encode(), algorithm: algorithm))
            }
            result[.utf8String(namespace)] = .map(digests)
        }
        return .map(result)
    }

    /// `#6.0(tdate)` for `date`, whole seconds, in UTC.
    static func tdate(_ date: Date) -> CBOR {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return .tagged(.standardDateTimeString, .utf8String(formatter.string(from: date)))
    }

    /// The COSE_Sign1 `issuerAuth` over `mso`. The overrides replace a part after signing (except
    /// `protectedHeader`, which is signed as given), to build broken credentials.
    static func issuerAuth(
        mso: CBOR,
        issuer: Issuer,
        protectedHeader: [UInt8] = es256ProtectedHeader,
        protectedHeaderItem: CBOR? = nil,
        unprotectedHeader: CBOR? = nil,
        signedPayloadMso: CBOR? = nil
    ) throws -> [CBOR] {
        let payload = CBOR.tagged(.encodedCBORDataItem, .byteString(mso.encode())).encode()
        let signedPayload =
            signedPayloadMso.map { CBOR.tagged(.encodedCBORDataItem, .byteString($0.encode())).encode() } ?? payload
        let signature = try issuer.key.sign(
            CoseSignatureVerifier.toBeSigned(protectedHeader: protectedHeader, payload: signedPayload)
        )
        return [
            protectedHeaderItem ?? .byteString(protectedHeader),
            unprotectedHeader ?? [.unsignedInt(33): .byteString(issuer.certificateDer)],
            .byteString(payload),
            .byteString(signature),
        ]
    }

    /// A shape A credential `{issuerAuth, nameSpaces}`, base64url-encoded.
    static func credential(issuerAuth: [CBOR], namespaces: CBOR = .map([:])) -> String {
        MsoMdocTestSupport.toBase64Url(CBOR.map(["issuerAuth": .array(issuerAuth), "nameSpaces": namespaces]).encode())
    }
}
