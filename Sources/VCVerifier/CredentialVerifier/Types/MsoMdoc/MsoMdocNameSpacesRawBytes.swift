/// Digests are computed over these bytes, so they must be the issuer's bytes, not a re-encoding.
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

    private static func readTextKey(_ scanner: inout CborByteScanner) throws -> String? {
        guard try scanner.peekMajor() == 3 else {
            try scanner.skipItem()
            try scanner.skipItem()
            return nil
        }
        return try scanner.readTextString()
    }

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
