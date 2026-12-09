/// Extracts the exact on-the-wire CBOR bytes of each `nameSpaces` array element (`IssuerSignedItemBytes`,
/// including the tag-24 wrapper) from an mdoc credential. Mirrors the Kotlin `MsoMdocNameSpacesRawBytes`.
///
/// Digests are computed over these bytes, so they must be the issuer's bytes, not a re-encoding of the decoded
/// item. Detection order matches `MsoMdocVerifiableCredential.parse`: documents (C), then issuerSigned (B), then
/// top-level nameSpaces (A). Non-text keys are skipped, and a repeated key keeps its last value, as SwiftCBOR's
/// decoder does.
enum MsoMdocNameSpacesRawBytes {
    static func extract(_ credentialCbor: [UInt8]) throws -> [String: [[UInt8]]] {
        var scanner = CborByteScanner(credentialCbor)
        let mapSize = try scanner.readMapSize()
        var documentsRaw: [String: [[UInt8]]]?
        var issuerSignedRaw: [String: [[UInt8]]]?
        var latestRaw: [String: [[UInt8]]]?

        for _ in 0..<mapSize {
            guard let key = try readTextKey(&scanner) else {
                continue
            }
            switch key {
            case MsoMdocConstants.documents:
                documentsRaw = try readDocumentsNameSpaces(&scanner)
            case MsoMdocConstants.issuerSigned:
                issuerSignedRaw = try readIssuerSignedNameSpaces(&scanner)
            case MsoMdocConstants.nameSpaces:
                latestRaw = try readNameSpacesMap(&scanner)
            default:
                try scanner.skipItem()
            }
        }

        return documentsRaw ?? issuerSignedRaw ?? latestRaw ?? [:]
    }

    /// Reads a text key. A non-text key is skipped together with its value, and nil is returned.
    private static func readTextKey(_ scanner: inout CborByteScanner) throws -> String? {
        guard try scanner.peekMajor() == 3 else {
            try scanner.skipItem()  // key
            try scanner.skipItem()  // value
            return nil
        }
        return try scanner.readTextString()
    }

    /// Shape C: only documents[0] is used by `parse`, so only that document's nameSpaces are captured.
    private static func readDocumentsNameSpaces(_ scanner: inout CborByteScanner) throws -> [String: [[UInt8]]] {
        let arraySize = try scanner.readArraySize()
        guard arraySize > 0 else {
            return [:]
        }
        let first = try readIssuerSignedFromDocumentMap(&scanner)
        for _ in 1..<arraySize {
            try scanner.skipItem()
        }
        return first
    }

    private static func readIssuerSignedFromDocumentMap(
        _ scanner: inout CborByteScanner
    ) throws -> [String: [[UInt8]]] {
        let mapSize = try scanner.readMapSize()
        var result: [String: [[UInt8]]] = [:]
        for _ in 0..<mapSize {
            guard let key = try readTextKey(&scanner) else {
                continue
            }
            if key == MsoMdocConstants.issuerSigned {
                result = try readIssuerSignedNameSpaces(&scanner)
            } else {
                try scanner.skipItem()
            }
        }
        return result
    }

    private static func readIssuerSignedNameSpaces(_ scanner: inout CborByteScanner) throws -> [String: [[UInt8]]] {
        let mapSize = try scanner.readMapSize()
        var result: [String: [[UInt8]]] = [:]
        for _ in 0..<mapSize {
            guard let key = try readTextKey(&scanner) else {
                continue
            }
            if key == MsoMdocConstants.nameSpaces {
                result = try readNameSpacesMap(&scanner)
            } else {
                try scanner.skipItem()
            }
        }
        return result
    }

    private static func readNameSpacesMap(_ scanner: inout CborByteScanner) throws -> [String: [[UInt8]]] {
        let mapSize = try scanner.readMapSize()
        var result: [String: [[UInt8]]] = [:]
        for _ in 0..<mapSize {
            guard let namespace = try readTextKey(&scanner) else {
                continue
            }
            let arraySize = try scanner.readArraySize()
            // Never size from untrusted input alone: each item takes at least one byte.
            var items: [[UInt8]] = []
            items.reserveCapacity(min(arraySize, scanner.remaining))
            for _ in 0..<arraySize {
                items.append(try scanner.takeItemBytes())
            }
            result[namespace] = items
        }
        return result
    }
}
