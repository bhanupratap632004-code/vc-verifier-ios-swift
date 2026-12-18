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
