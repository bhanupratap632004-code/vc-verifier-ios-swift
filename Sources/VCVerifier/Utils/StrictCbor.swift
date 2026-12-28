import SwiftCBOR

/// Decodes untrusted CBOR with a nesting limit and without duplicate map keys.
///
/// SwiftCBOR has no depth limit by default and keeps the last value of a repeated map key, which would hide a
/// malformed COSE header (RFC 9052 §3) or MSO. So the bytes are walked first: deeper than `maxDepth`, a repeated key
/// in any map, or a malformed item is rejected before SwiftCBOR decodes them. Keys are compared as decoded values, so
/// `1` and its longer encoding `0x18 0x01` are the same key.
enum StrictCbor {
    static let maxDepth = CborByteScanner.maxDepth

    enum DecodingError: Error, Equatable {
        case malformed(String)
        case tooDeep
        case duplicateMapKey
    }

    static func decode(_ bytes: [UInt8]) throws -> CBOR? {
        var walker = StrictCborWalker(bytes)
        try walker.walkItem(depth: 0)
        return try CBOR.decode(bytes, options: CBOROptions(maximumDepth: maxDepth))
    }
}

/// Walks one CBOR item, definite or indefinite length, without building it.
private struct StrictCborWalker {
    private let data: [UInt8]
    private var position = 0

    init(_ data: [UInt8]) {
        self.data = data
    }

    /// Returns false when the item is a break (0xFF), which only ends an indefinite-length item.
    @discardableResult
    mutating func walkItem(depth: Int, allowBreak: Bool = false) throws -> Bool {
        guard depth <= StrictCbor.maxDepth else {
            throw StrictCbor.DecodingError.tooDeep
        }
        let initial = try readByte()
        if initial == 0xFF {
            guard allowBreak else {
                throw StrictCbor.DecodingError.malformed("Unexpected break")
            }
            return false
        }
        let major = initial >> 5
        let additional = initial & 0x1F
        switch major {
        case 0, 1:
            _ = try readArgument(additional)
        case 2, 3:
            if additional == 31 {
                while try walkItem(depth: depth + 1, allowBreak: true) {}
            } else {
                try skip(try readArgument(additional))
            }
        case 4:
            if additional == 31 {
                while try walkItem(depth: depth + 1, allowBreak: true) {}
            } else {
                let count = try readArgument(additional)
                var index: UInt64 = 0
                while index < count {
                    try walkItem(depth: depth + 1)
                    index += 1
                }
            }
        case 5:
            var keys: Set<CBOR> = []
            if additional == 31 {
                while try walkMapEntry(depth: depth + 1, keys: &keys, allowBreak: true) {}
            } else {
                let count = try readArgument(additional)
                var index: UInt64 = 0
                while index < count {
                    try walkMapEntry(depth: depth + 1, keys: &keys, allowBreak: false)
                    index += 1
                }
            }
        case 6:
            _ = try readArgument(additional)
            try walkItem(depth: depth + 1)
        default:
            switch additional {
            case 0...23:
                break
            case 24:
                try skip(1)
            case 25:
                try skip(2)
            case 26:
                try skip(4)
            case 27:
                try skip(8)
            default:
                throw StrictCbor.DecodingError.malformed("Unsupported simple value \(additional)")
            }
        }
        return true
    }

    @discardableResult
    private mutating func walkMapEntry(depth: Int, keys: inout Set<CBOR>, allowBreak: Bool) throws -> Bool {
        let keyStart = position
        guard try walkItem(depth: depth, allowBreak: allowBreak) else {
            return false
        }
        let keyBytes = Array(data[keyStart..<position])
        guard let key = try CBOR.decode(keyBytes, options: CBOROptions(maximumDepth: StrictCbor.maxDepth)) else {
            throw StrictCbor.DecodingError.malformed("Map key is not decodable")
        }
        guard keys.insert(key).inserted else {
            throw StrictCbor.DecodingError.duplicateMapKey
        }
        try walkItem(depth: depth)
        return true
    }

    private mutating func readByte() throws -> UInt8 {
        guard position < data.count else {
            throw StrictCbor.DecodingError.malformed("Unexpected end of CBOR data")
        }
        let byte = data[position]
        position += 1
        return byte
    }

    private mutating func readArgument(_ additional: UInt8) throws -> UInt64 {
        switch additional {
        case 0...23:
            return UInt64(additional)
        case 24:
            return try readFixed(1)
        case 25:
            return try readFixed(2)
        case 26:
            return try readFixed(4)
        case 27:
            return try readFixed(8)
        default:
            throw StrictCbor.DecodingError.malformed("Unsupported additional information \(additional)")
        }
    }

    private mutating func readFixed(_ size: Int) throws -> UInt64 {
        var value: UInt64 = 0
        for _ in 0..<size {
            value = (value << 8) | UInt64(try readByte())
        }
        return value
    }

    private mutating func skip(_ count: UInt64) throws {
        guard count <= UInt64(data.count - position) else {
            throw StrictCbor.DecodingError.malformed("Unexpected end of CBOR data")
        }
        position += Int(count)
    }
}
