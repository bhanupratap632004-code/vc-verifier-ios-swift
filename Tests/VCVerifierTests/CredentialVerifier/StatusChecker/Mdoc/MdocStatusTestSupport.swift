import CryptoKit
import Foundation
import Security
import SwiftCBOR
import X509
import XCTest

@testable import VCVerifier

/// Builders shared by the mdoc status tests. Mirrors the helpers in the Kotlin `MdocStatusListFixtures`.
enum MdocStatusTestSupport {
    /// Packs `values` of `bitSize` bits each, LSB first, as a Token Status List does.
    static func packBits(_ bitSize: Int, _ values: [Int]) -> [UInt8] {
        guard !values.isEmpty else {
            return []
        }
        var bytes = [UInt8](repeating: 0, count: (values.count * bitSize + 7) / 8)
        for (index, value) in values.enumerated() {
            for i in 0..<bitSize where (value >> i) & 1 == 1 {
                let absoluteBit = index * bitSize + i
                bytes[absoluteBit / 8] |= UInt8(1 << (absoluteBit % 8))
            }
        }
        return bytes
    }

    /// A valid zlib stream (RFC 1950) holding `data` in uncompressed DEFLATE stored blocks.
    ///
    /// The Kotlin fixtures use `java.util.zip.Deflater`; stored blocks keep these test inputs exact without a
    /// compressor, and the compressed paths are covered by real zlib output in the tests and CWT fixtures.
    static func zlibStored(_ data: [UInt8]) -> [UInt8] {
        var stream: [UInt8] = [0x78, 0x01]
        var offset = 0
        repeat {
            let count = min(65_535, data.count - offset)
            let isFinal = offset + count == data.count
            let length = UInt16(count)
            stream.append(isFinal ? 0x01 : 0x00)
            stream += [UInt8(length & 0xFF), UInt8(length >> 8), UInt8(~length & 0xFF), UInt8(~length >> 8)]
            stream += data[offset..<(offset + count)]
            offset += count
        } while offset < data.count
        let checksum = adler32(data)
        stream += [UInt8(checksum >> 24), UInt8((checksum >> 16) & 0xFF), UInt8((checksum >> 8) & 0xFF)]
        stream.append(UInt8(checksum & 0xFF))
        return stream
    }

    // MARK: Status list CWT

    static let statusUri = "https://example.com/statuslists/1"
    static let wrongStatusUri = "https://example.com/statuslists/other"
    static let ttlSeconds: UInt64 = 3_600
    static let validIat: UInt64 = 1_700_000_000
    static let validExp: UInt64 = 4_102_444_800
    static let expiredExp: UInt64 = 1_600_000_000

    /// A P-256 signing key with its certificate. Immutable test data, shared across tests.
    struct KeyMaterial: @unchecked Sendable {
        let key: P256.Signing.PrivateKey
        let certificate: Certificate
        let certificateDer: [UInt8]
    }

    /// The mDoc issuer: a self-signed certificate, like the Kotlin `keyMaterial`.
    static let issuer: KeyMaterial = try! makeKeyMaterial(subject: "mDoc Status List Test", issuedBy: nil)

    static func makeKeyMaterial(
        subject: String,
        issuedBy issuer: KeyMaterial?,
        notValidBefore: Date = Date(timeIntervalSince1970: 1_546_300_800),  // 2019-01-01
        notValidAfter: Date = Date(timeIntervalSince1970: 4_070_908_800),  // 2099-01-01
        extensions: Certificate.Extensions = Certificate.Extensions()
    ) throws -> KeyMaterial {
        let key = P256.Signing.PrivateKey()
        let subjectName = DistinguishedName([
            RelativeDistinguishedName(.init(type: .RDNAttributeType.commonName, utf8String: subject))
        ])
        let certificate = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(),
            publicKey: Certificate.PublicKey(key.publicKey),
            notValidBefore: notValidBefore,
            notValidAfter: notValidAfter,
            issuer: issuer?.certificate.subject ?? subjectName,
            subject: subjectName,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: extensions,
            issuerPrivateKey: Certificate.PrivateKey(issuer?.key ?? key)
        )
        let secCertificate = try SecCertificate.makeWithCertificate(certificate)
        return KeyMaterial(
            key: key,
            certificate: certificate,
            certificateDer: [UInt8](SecCertificateCopyData(secCertificate) as Data)
        )
    }

    /// A CA certificate's extensions: critical basicConstraints CA, and KeyUsage keyCertSign.
    static func caExtensions() throws -> Certificate.Extensions {
        var extensions = Certificate.Extensions()
        let basicConstraints = Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
        try extensions.append(basicConstraints.makeCertificateExtension())
        try extensions.append(Critical(KeyUsage(keyCertSign: true)).makeCertificateExtension())
        return extensions
    }

    /// A signed status list CWT holding `values` from index 0. Mirrors the Kotlin `statusListCwt`.
    static func statusListCwt(
        bits: Int,
        values: [Int],
        uri: String = statusUri,
        nbf: UInt64? = nil,
        exp: UInt64? = validExp,
        includeX5chain: Bool = true,
        x5chainInProtectedHeader: Bool = false,
        x5chain: [[UInt8]]? = nil,
        corruptSignature: Bool = false,
        keyMaterial: KeyMaterial = issuer,
        ttlSeconds: UInt64? = MdocStatusTestSupport.ttlSeconds,
        typ: String = MdocStatusConstants.statusListTyp,
        bitsClaim: UInt64? = nil
    ) throws -> [UInt8] {
        let statusList: CBOR = [
            "bits": .unsignedInt(bitsClaim ?? UInt64(bits)),
            "lst": .byteString(zlibStored(packBits(bits, values))),
        ]
        var claims: [CBOR: CBOR] = [
            .unsignedInt(2): .utf8String(uri),
            .unsignedInt(6): .unsignedInt(validIat),
            .unsignedInt(65_533): statusList,
        ]
        if let nbf {
            claims[.unsignedInt(5)] = .unsignedInt(nbf)
        }
        if let exp {
            claims[.unsignedInt(4)] = .unsignedInt(exp)
        }
        if let ttlSeconds {
            claims[.unsignedInt(65_534)] = .unsignedInt(ttlSeconds)
        }
        return try signCwt(
            claims: .map(claims),
            keyMaterial: keyMaterial,
            includeX5chain: includeX5chain,
            x5chainInProtectedHeader: x5chainInProtectedHeader,
            x5chain: x5chain,
            corruptSignature: corruptSignature,
            typ: typ
        )
    }

    /// Signs `claims` as a tagged COSE_Sign1 with ES256. `x5chain` nil puts the signer certificate alone as a bstr.
    /// Mirrors the Kotlin `signCwt`.
    static func signCwt(
        claims: CBOR,
        keyMaterial: KeyMaterial = issuer,
        includeX5chain: Bool = true,
        x5chainInProtectedHeader: Bool = false,
        x5chain: [[UInt8]]? = nil,
        corruptSignature: Bool = false,
        typ: String = MdocStatusConstants.statusListTyp,
        tag: UInt64 = 18
    ) throws -> [UInt8] {
        let x5chainItem =
            x5chain.map { CBOR.array($0.map { CBOR.byteString($0) }) } ?? .byteString(keyMaterial.certificateDer)
        var protectedHeader: [CBOR: CBOR] = [.unsignedInt(1): .negativeInt(6), .unsignedInt(16): .utf8String(typ)]
        var unprotectedHeader: [CBOR: CBOR] = [:]
        if includeX5chain {
            if x5chainInProtectedHeader {
                protectedHeader[.unsignedInt(33)] = x5chainItem
            } else {
                unprotectedHeader[.unsignedInt(33)] = x5chainItem
            }
        }
        let protectedBytes = CBOR.map(protectedHeader).encode()
        let payload = claims.encode()
        let toBeSigned = CoseSignatureVerifier.toBeSigned(protectedHeader: protectedBytes, payload: payload)
        var signature = [UInt8](try keyMaterial.key.signature(for: Data(toBeSigned)).rawRepresentation)
        if corruptSignature {
            signature[0] ^= 0xFF
        }
        let coseSign1: CBOR = [
            .byteString(protectedBytes), .map(unprotectedHeader), .byteString(payload), .byteString(signature),
        ]
        return CBOR.tagged(CBOR.Tag(rawValue: tag), coseSign1).encode()
    }

    // MARK: Kotlin fixtures

    /// A status list CWT from `Fixtures/MsoMdoc/Status`, copied from the Kotlin `src/test/resources/mso_mdoc/status`.
    static func cwtFixture(_ name: String) throws -> [UInt8] {
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: name, withExtension: "cwt", subdirectory: "Fixtures/MsoMdoc/Status"),
            "Missing fixture \(name).cwt"
        )
        return [UInt8](try Data(contentsOf: url))
    }

    /// The document signer certificate of the Kotlin `mdoc_with_status` fixture, which signs the fixture CWTs.
    static func fixtureIssuerCertificate() throws -> Certificate {
        let url = try XCTUnwrap(
            Bundle.module.url(
                forResource: "mdoc_with_status",
                withExtension: "b64url",
                subdirectory: "Fixtures/MsoMdoc/Status"
            )
        )
        let credential = try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let decoded = try XCTUnwrap(try CBOR.decode([UInt8](try Base64Decoder().decodeFromBase64Url(credential))))
        let issuerAuth = try XCTUnwrap(decoded.getOrNull("issuerSigned")?.getOrNull("issuerAuth")?.untagged.arrayValue)
        return try XCTUnwrap(extractDocumentSignerCertificate(issuerAuth))
    }

    private static func adler32(_ data: [UInt8]) -> UInt32 {
        var a: UInt32 = 1
        var b: UInt32 = 0
        for byte in data {
            a = (a + UInt32(byte)) % 65_521
            b = (b + a) % 65_521
        }
        return b << 16 | a
    }
}
