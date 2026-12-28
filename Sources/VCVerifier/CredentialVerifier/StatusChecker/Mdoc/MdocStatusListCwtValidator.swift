import Foundation
import SwiftCBOR
import X509

/// The parts of a validated status list CWT that the status read needs.
struct ValidatedStatusListCwt: Sendable, Equatable {
    let bits: Int
    let compressedLst: [UInt8]
    let ttlSeconds: Int64?
}

/// Validates a Token Status List CWT (tagged COSE_Sign1). Mirrors the Kotlin `MdocStatusListCwtValidator`.
///
/// Certificates in the CWT `x5chain` are untrusted input (RFC 9360). The signer is authorized only against the
/// verified mDoc issuer certificate, and the signer and any x5chain certificate in between are checked for validity,
/// KeyUsage, basicConstraints and critical extensions. Then the COSE signature is checked with that key.
///
/// Claims are checked in the Kotlin order, so a CWT with several problems reports the same error code on both
/// platforms. Integer claims are read as Kotlin's `BigInteger.toLong()` does (values above `Int64.max` wrap).
struct MdocStatusListCwtValidator: Sendable {
    private let signatureVerifier: CoseSignatureVerifier
    private let currentTime: @Sendable () -> Date

    /// `currentTime` is the clock of the credential checks (`MsoMdocVerificationOptions.currentTime`), so the
    /// credential and its status list are checked at the same instant.
    init(
        signatureVerifier: CoseSignatureVerifier = CoseSignatureVerifier(),
        currentTime: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.signatureVerifier = signatureVerifier
        self.currentTime = currentTime
    }

    func validate(
        cwtBytes: [UInt8],
        expectedUri: String,
        issuerCertificate: Certificate
    ) throws -> ValidatedStatusListCwt {
        let coseSign1 = try decodeCoseSign1(cwtBytes)
        let protectedHeader = try decodeProtectedHeader(coseSign1)
        try requireValidHeaders(protectedHeader, unprotectedHeader: coseSign1[1])
        try requireTyp(protectedHeader)
        try requireAlg(protectedHeader)
        let claims = try decodeClaims(coseSign1)
        let sub = try requireTextClaim(claims, MdocStatusConstants.cwtClaimSub, "sub")
        guard sub == expectedUri else {
            throw MdocStatusCheckException(
                errorCode: MdocStatusConstants.statusListUriMismatch,
                message: "Status list CWT sub '\(sub)' does not match MSO uri '\(expectedUri)'"
            )
        }
        _ = try requireUnsignedClaim(claims, MdocStatusConstants.cwtClaimIat, "iat")
        let now = Int64(currentTime().timeIntervalSince1970)
        if let nbfItem = claims.getByUnsignedKey(MdocStatusConstants.cwtClaimNbf) {
            let nbf = try readUnsigned(nbfItem, "nbf")
            if now < nbf {
                throw MdocStatusCheckException(
                    errorCode: MdocStatusConstants.statusListNotActive,
                    message: "Status list CWT is not yet active"
                )
            }
        }
        if let expItem = claims.getByUnsignedKey(MdocStatusConstants.cwtClaimExp) {
            let exp = try readUnsigned(expItem, "exp")
            if now >= exp {
                throw MdocStatusCheckException(
                    errorCode: MdocStatusConstants.statusListExpired,
                    message: "Status list CWT has expired"
                )
            }
        }
        var ttlSeconds: Int64?
        if let ttlItem = claims.getByUnsignedKey(MdocStatusConstants.cwtClaimTtl) {
            let ttl = try readUnsigned(ttlItem, "ttl")
            guard ttl > 0 else {
                throw Self.malformed("Status list CWT ttl must be a positive integer")
            }
            ttlSeconds = ttl
        }
        guard let statusListItem = claims.getByUnsignedKey(MdocStatusConstants.cwtClaimStatusList) else {
            throw Self.malformed("Status list CWT is missing claim 65533")
        }
        guard let statusList = statusListItem.untagged.mapValue else {
            throw Self.malformed("Status list CWT claim 65533 is not a map")
        }
        guard let bitsItem = statusList.getOrNull(MdocStatusConstants.statusListBitsKey) else {
            throw Self.malformed("Status list is missing bits")
        }
        guard let lstItem = statusList.getOrNull(MdocStatusConstants.statusListLstKey) else {
            throw Self.malformed("Status list is missing lst")
        }
        let bits = try requireSupportedBits(try readUnsigned(bitsItem, "bits"))
        guard let compressedLst = lstItem.untagged.byteStringValue else {
            throw Self.malformed("Status list lst must be a byte string")
        }
        let certificateChain = extractCertificateChain(
            protectedHeader: protectedHeader,
            unprotectedHeader: coseSign1[1]
        )
        guard let certificate = certificateChain.first else {
            throw MdocStatusCheckException(
                errorCode: MdocStatusConstants.statusListUntrustedIssuer,
                message: "Status list CWT x5chain (33) is missing or unusable"
            )
        }
        try requireAuthorizedSigner(certificate, certificateChain, issuerCertificate)
        try verifySignature(coseSign1, certificate)
        return ValidatedStatusListCwt(bits: bits, compressedLst: compressedLst, ttlSeconds: ttlSeconds)
    }

    // MARK: COSE_Sign1 structure

    /// cbor-java keeps a tag beside the item it is on, and Kotlin checks the tag on the array itself, so the
    /// innermost tag must be 18.
    private func decodeCoseSign1(_ cwtBytes: [UInt8]) throws -> [CBOR] {
        var item = try decodeCborItem(cwtBytes, "Status list CWT is not valid CBOR")
        var innermostTag: CBOR.Tag?
        while case .tagged(let tag, let inner) = item {
            innermostTag = tag
            item = inner
        }
        guard innermostTag?.rawValue == MdocStatusConstants.coseSign1Tag else {
            throw Self.malformed("Status list CWT is not a COSE_Sign1 tag 18")
        }
        guard let coseSign1 = item.arrayValue, coseSign1.count == 4 else {
            throw Self.malformed("Status list CWT is not a COSE_Sign1 array of 4 items")
        }
        return coseSign1
    }

    private func decodeProtectedHeader(_ coseSign1: [CBOR]) throws -> [CBOR: CBOR] {
        guard let protectedBytes = coseSign1[0].untagged.byteStringValue else {
            throw Self.malformed("COSE_Sign1 protected header must be a bstr")
        }
        let header = try decodeCborItem(protectedBytes, "COSE_Sign1 protected header is not valid CBOR")
        guard let headerMap = header.untagged.mapValue else {
            throw Self.malformed("COSE_Sign1 protected header must be a map")
        }
        return headerMap
    }

    private func requireValidHeaders(_ protectedHeader: [CBOR: CBOR], unprotectedHeader: CBOR) throws {
        do {
            try CoseHeaderValidator.validate(
                protectedHeader: protectedHeader,
                unprotectedHeader: unprotectedHeader.untagged.mapValue ?? [:],
                processedLabels: [
                    .unsignedInt(MdocStatusConstants.coseHeaderAlg),
                    .unsignedInt(MdocStatusConstants.coseHeaderTyp),
                    .unsignedInt(MdocStatusConstants.coseHeaderX5chain),
                ]
            )
        } catch let error as CoseHeaderValidator.InvalidHeader {
            throw Self.malformed("Status list CWT \(error.reason)")
        }
    }

    private func requireTyp(_ protectedHeader: [CBOR: CBOR]) throws {
        guard let typ = protectedHeader.getByUnsignedKey(MdocStatusConstants.coseHeaderTyp) else {
            throw Self.malformed("Status list CWT is missing typ (16)")
        }
        guard typ.untagged.stringValue == MdocStatusConstants.statusListTyp else {
            throw Self.malformed("Status list CWT typ must be \(MdocStatusConstants.statusListTyp)")
        }
    }

    private func requireAlg(_ protectedHeader: [CBOR: CBOR]) throws {
        guard protectedHeader.getByUnsignedKey(MdocStatusConstants.coseHeaderAlg) != nil else {
            throw Self.malformed("Status list CWT is missing alg (1)")
        }
    }

    private func decodeClaims(_ coseSign1: [CBOR]) throws -> [CBOR: CBOR] {
        guard let payload = coseSign1[2].untagged.byteStringValue else {
            throw Self.malformed("COSE_Sign1 payload must be a bstr")
        }
        let claims = try decodeCborItem(payload, "Status list CWT claims are not valid CBOR")
        guard let claimsMap = claims.untagged.mapValue else {
            throw Self.malformed("Status list CWT claims must be a map")
        }
        return claimsMap
    }

    // MARK: Claims

    private func requireTextClaim(_ claims: [CBOR: CBOR], _ key: UInt64, _ name: String) throws -> String {
        guard let item = claims.getByUnsignedKey(key) else {
            throw Self.malformed("Status list CWT is missing \(name) (\(key))")
        }
        guard let text = item.untagged.stringValue,
            !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            throw Self.malformed("Status list CWT \(name) must be a text string")
        }
        return text
    }

    private func requireUnsignedClaim(_ claims: [CBOR: CBOR], _ key: UInt64, _ name: String) throws -> Int64 {
        guard let item = claims.getByUnsignedKey(key) else {
            throw Self.malformed("Status list CWT is missing \(name) (\(key))")
        }
        return try readUnsigned(item, name)
    }

    private func readUnsigned(_ item: CBOR, _ name: String) throws -> Int64 {
        guard case .unsignedInt(let value) = item.untagged else {
            throw Self.malformed("Status list CWT \(name) must be an unsigned integer")
        }
        return Int64(truncatingIfNeeded: value)
    }

    private func requireSupportedBits(_ bits: Int64) throws -> Int {
        guard bits == Int64(MdocStatusConstants.ietfBits1) || bits == Int64(MdocStatusConstants.ietfBits2) else {
            throw MdocStatusCheckException(
                errorCode: MdocStatusConstants.statusProfileUnsupported,
                message: "Status list bits=\(bits) is not supported; IETF profile allows 1 or 2"
            )
        }
        return Int(bits)
    }

    // MARK: Signer

    /// The protected header `x5chain` wins when it has a usable certificate; otherwise the unprotected one is used.
    private func extractCertificateChain(protectedHeader: [CBOR: CBOR], unprotectedHeader: CBOR) -> [Certificate] {
        let fromProtected = certificates(protectedHeader.getByUnsignedKey(MdocStatusConstants.coseHeaderX5chain))
        if !fromProtected.isEmpty {
            return fromProtected
        }
        guard let unprotected = unprotectedHeader.untagged.mapValue else {
            return []
        }
        return certificates(unprotected.getByUnsignedKey(MdocStatusConstants.coseHeaderX5chain))
    }

    /// A single bstr or an array of bstr. Entries that are not certificates are skipped.
    private func certificates(_ x5chain: CBOR?) -> [Certificate] {
        guard let x5chain else {
            return []
        }
        let items: [CBOR]
        switch x5chain.untagged {
        case .byteString:
            items = [x5chain]
        case .array(let array):
            items = array
        default:
            return []
        }
        return items.compactMap { item in
            item.untagged.byteStringValue.flatMap { try? Certificate(derEncoded: $0) }
        }
    }

    private func requireAuthorizedSigner(
        _ cwtSigner: Certificate,
        _ cwtChain: [Certificate],
        _ issuerCertificate: Certificate
    ) throws {
        try requireValidSignerCertificate(cwtSigner)
        guard let intermediates = issuerBoundPath(cwtSigner, cwtChain, issuerCertificate) else {
            throw Self.untrusted("Status list CWT signer is not bound to the mDoc issuer")
        }
        for intermediate in intermediates {
            try requireValidIntermediateCertificate(intermediate)
        }
    }

    /// The x5chain certificates that link the signer to the issuer, or nil when the signer is not bound to it.
    ///
    /// The signer is bound when it is the issuer key, is signed by the issuer, or chains through `x5chain` to a
    /// certificate that is. The returned certificates are the ones in between, which must be CA certificates.
    private func issuerBoundPath(
        _ cwtSigner: Certificate,
        _ cwtChain: [Certificate],
        _ issuerCertificate: Certificate
    ) -> [Certificate]? {
        if isSameSigner(cwtSigner, issuerCertificate) || isSigned(cwtSigner, by: issuerCertificate) {
            return []
        }
        var current = cwtSigner
        var path: [Certificate] = []
        for chainCertificate in cwtChain.dropFirst() {
            guard isSigned(current, by: chainCertificate) else {
                return nil
            }
            if isSameSigner(chainCertificate, issuerCertificate) {
                return path
            }
            path.append(chainCertificate)
            if isSigned(chainCertificate, by: issuerCertificate) {
                return path
            }
            current = chainCertificate
        }
        return nil
    }

    /// The signer must be within its validity, allowed to sign (KeyUsage digitalSignature when KeyUsage is present),
    /// and carry no critical extension this verifier does not process.
    ///
    /// A status signing EKU is not required yet: the issuer trust model for status signers is still being decided,
    /// and requiring it now would reject status lists signed with the document signer key.
    private func requireValidSignerCertificate(_ certificate: Certificate) throws {
        try requireWithinValidity(certificate, "Status list signer certificate")
        try requireOnlyProcessedCriticalExtensions(certificate, "Status list signer certificate")
        if certificate.extensions[oid: .X509ExtensionID.keyUsage] != nil {
            guard (try? certificate.extensions.keyUsage)?.digitalSignature == true else {
                throw Self.untrusted("Status list signer certificate KeyUsage does not allow digitalSignature")
            }
        }
    }

    /// A certificate between the signer and the issuer must be within its validity, a CA (basicConstraints), allowed
    /// to sign certificates (KeyUsage keyCertSign when KeyUsage is present), and carry no unprocessed critical
    /// extension.
    private func requireValidIntermediateCertificate(_ certificate: Certificate) throws {
        try requireWithinValidity(certificate, "Status list x5chain certificate")
        try requireOnlyProcessedCriticalExtensions(certificate, "Status list x5chain certificate")
        guard case .some(.isCertificateAuthority(_)) = try? certificate.extensions.basicConstraints else {
            throw Self.untrusted("Status list x5chain certificate is not a CA certificate")
        }
        if certificate.extensions[oid: .X509ExtensionID.keyUsage] != nil {
            guard (try? certificate.extensions.keyUsage)?.keyCertSign == true else {
                throw Self.untrusted("Status list x5chain certificate KeyUsage does not allow keyCertSign")
            }
        }
    }

    /// Compared with the same clock-skew tolerance as the DS certificate.
    private func requireWithinValidity(_ certificate: Certificate, _ name: String) throws {
        let now = currentTime()
        if MdocClock.isAfterNow(certificate.notValidBefore, now: now)
            || MdocClock.isBeforeNow(certificate.notValidAfter, now: now)
        {
            throw Self.untrusted("\(name) is expired or not yet valid")
        }
    }

    /// RFC 5280 §4.2: a certificate with a critical extension that is not processed must be rejected.
    private func requireOnlyProcessedCriticalExtensions(_ certificate: Certificate, _ name: String) throws {
        for certificateExtension in certificate.extensions where certificateExtension.critical {
            let oid = certificateExtension.oid
            if oid == .X509ExtensionID.basicConstraints || oid == .X509ExtensionID.keyUsage {
                continue
            }
            if oid == .X509ExtensionID.extendedKeyUsage || oid == .X509ExtensionID.subjectAlternativeName {
                continue
            }
            if oid == .X509ExtensionID.subjectKeyIdentifier || oid == .X509ExtensionID.authorityKeyIdentifier {
                continue
            }
            throw Self.untrusted("\(name) has an unsupported critical extension \(oid)")
        }
    }

    private func isSameSigner(_ statusListCertificate: Certificate, _ issuerCertificate: Certificate) -> Bool {
        statusListCertificate == issuerCertificate || statusListCertificate.publicKey == issuerCertificate.publicKey
    }

    private func isSigned(_ signedCertificate: Certificate, by signingCertificate: Certificate) -> Bool {
        signingCertificate.publicKey.isValidSignature(signedCertificate.signature, for: signedCertificate)
    }

    private func verifySignature(_ coseSign1: [CBOR], _ certificate: Certificate) throws {
        do {
            try signatureVerifier.verify(coseSign1: coseSign1, publicKey: certificate.publicKey)
        } catch {
            throw MdocStatusCheckException(
                errorCode: MdocStatusConstants.statusListInvalidSignature,
                message: "Status list CWT COSE_Sign1 signature verification failed"
            )
        }
    }

    // MARK: CBOR

    /// Deep nesting and duplicate map keys fail as malformed (see `StrictCbor`). Kotlin reports deep nesting as
    /// malformed from a `StackOverflowError`.
    private func decodeCborItem(_ bytes: [UInt8], _ malformedMessage: String) throws -> CBOR {
        let item: CBOR?
        do {
            item = try StrictCbor.decode(bytes)
        } catch {
            throw Self.malformed("\(malformedMessage): \(error)")
        }
        guard let item else {
            throw Self.malformed(malformedMessage)
        }
        return item
    }

    private static func malformed(_ message: String) -> MdocStatusCheckException {
        MdocStatusCheckException(errorCode: MdocStatusConstants.statusListMalformed, message: message)
    }

    private static func untrusted(_ message: String) -> MdocStatusCheckException {
        MdocStatusCheckException(errorCode: MdocStatusConstants.statusListUntrustedIssuer, message: message)
    }
}
