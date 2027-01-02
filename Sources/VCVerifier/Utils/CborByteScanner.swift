/// Indefinite-length items are rejected on purpose, since digests need the exact bytes as received.
/// Nesting is limited because Swift cannot recover from a stack overflow.
struct CborByteScanner {
    enum ScanError: Error, Equatable {
        case unexpectedEnd
        case invalid(String)
    }

    static let maxDepth = 128

    private let data: [UInt8]
    private(set) var position = 0

    init(_ data: [UInt8]) {
        self.data = data
    }

    var remaining: Int {
        data.count - position
    }

    mutating func takeItemBytes() throws -> [UInt8] {
        let start = position
        try skipItem()
        return Array(data[start..<position])
    }

    mutating func skipItem() throws {
        try skipItem(depth: 0)
    }

    mutating func readTextString() throws -> String {
        let initial = try readInitial()
        let major = initial >> 5
        guard major == 3 else {
            throw ScanError.invalid("Expected text string, major=\(major)")
        }
        let length = try readLength(initial & 0x1f)
        let start = position
        try skip(length)
        return String(decoding: data[start..<position], as: UTF8.self)
    }

    func peekMajor() throws -> UInt8 {
        guard position < data.count else {
            throw ScanError.unexpectedEnd
        }
        return data[position] >> 5
    }

    mutating func readMapSize() throws -> Int {
        let initial = try readInitial()
        guard initial >> 5 == 5 else {
            throw ScanError.invalid("Expected map")
        }
        return try readLength(initial & 0x1f)
    }

    mutating func readArraySize() throws -> Int {
        let initial = try readInitial()
        guard initial >> 5 == 4 else {
            throw ScanError.invalid("Expected array")
        }
        return try readLength(initial & 0x1f)
    }

    private mutating func skipItem(depth: Int) throws {
        guard depth <= Self.maxDepth else {
            throw ScanError.invalid("CBOR nesting deeper than \(Self.maxDepth)")
        }
        let initial = try readInitial()
        let major = initial >> 5
        let additional = initial & 0x1f
        switch major {
        case 0, 1:  // unsigned / negative int
            try skipArgument(additional)
        case 2, 3:  // bstr / tstr
            try skip(try readLength(additional))
        case 4:  // array
            let length = try readLength(additional)
            for _ in 0..<length {
                try skipItem(depth: depth + 1)
            }
        case 5:  // map
            let length = try readLength(additional)
            for _ in 0..<length {
                try skipItem(depth: depth + 1)
                try skipItem(depth: depth + 1)
            }
        case 6:  // tag: argument, then one content item
            try skipArgument(additional)
            try skipItem(depth: depth + 1)
        default:  // 7: simple / float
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
                throw ScanError.invalid("Unsupported CBOR simple/float additional: \(additional)")
            }
        }
    }

    private mutating func readInitial() throws -> UInt8 {
        guard position < data.count else {
            throw ScanError.unexpectedEnd
        }
        let value = data[position]
        position += 1
        return value
    }

    private mutating func skipArgument(_ additional: UInt8) throws {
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
        case 31:
            throw ScanError.invalid("Indefinite-length CBOR is not supported for raw capture")
        default:
            throw ScanError.invalid("Unsupported CBOR additional info: \(additional)")
        }
    }

    private mutating func readLength(_ additional: UInt8) throws -> Int {
        let length: UInt64
        switch additional {
        case 0...23:
            length = UInt64(additional)
        case 24:
            length = try readFixed(1)
        case 25:
            length = try readFixed(2)
        case 26:
            length = try readFixed(4)
        case 27:
            length = try readFixed(8)
        case 31:
            throw ScanError.invalid("Indefinite-length CBOR is not supported for raw capture")
        default:
            throw ScanError.invalid("Unsupported CBOR additional info: \(additional)")
        }
        guard length <= UInt64(Int32.max) else {
            throw ScanError.invalid("CBOR length out of range: \(length)")
        }
        return Int(length)
    }

    private mutating func readFixed(_ size: Int) throws -> UInt64 {
        guard size <= remaining else {
            throw ScanError.unexpectedEnd
        }
        var value: UInt64 = 0
        for byte in data[position..<(position + size)] {
            value = (value << 8) | UInt64(byte)
        }
        position += size
        return value
    }

    private mutating func skip(_ size: Int) throws {
        guard size <= remaining else {
            throw ScanError.unexpectedEnd
        }
        position += size
    }
}
