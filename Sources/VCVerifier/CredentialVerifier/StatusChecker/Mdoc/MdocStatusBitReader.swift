import Compression
import Foundation

/// Inflates a Token Status List `lst` (ZLIB + DEFLATE) and reads `bitSize` bits at `idx`, LSB first. Mirrors the
/// Kotlin `MdocStatusBitReader`.
///
/// Decompression is bounded: only the bytes needed for `idx` are kept, and never more than `maxInflatedBytes`, so
/// a small zlib bomb cannot expand to an unbounded allocation.
struct MdocStatusBitReader: Sendable {
    private let maxInflatedBytes: Int

    init(maxInflatedBytes: Int = MdocStatusConstants.maxStatusListBytes) {
        self.maxInflatedBytes = maxInflatedBytes
    }

    func readStatus(compressedLst: [UInt8], bitSize: Int, idx: Int64) throws -> MdocCredentialStatus {
        guard bitSize == MdocStatusConstants.ietfBits1 || bitSize == MdocStatusConstants.ietfBits2 else {
            throw MdocStatusCheckException(
                errorCode: MdocStatusConstants.statusProfileUnsupported,
                message: "Status list bits=\(bitSize) is not supported; IETF profile allows 1 or 2"
            )
        }
        guard idx >= 0 else {
            throw Self.indexOutOfBounds(idx)
        }
        let neededBytes = try bytesRequiredForIndex(bitSize: bitSize, idx: idx)
        let inflated = try inflate(compressedLst, maxOutputBytes: neededBytes)
        let value = try readBits(inflated, bitSize: bitSize, idx: idx)
        return try mapValue(bitSize: bitSize, value: value)
    }

    /// Inflates at most `maxOutputBytes` bytes of a zlib stream (RFC 1950).
    ///
    /// The Adler-32 trailer is not checked: the `lst` bytes are already covered by the status list CWT signature,
    /// and Kotlin only reaches the trailer when the whole list happens to be inflated.
    func inflate(_ compressedLst: [UInt8], maxOutputBytes: Int? = nil) throws -> [UInt8] {
        let maxOutputBytes = maxOutputBytes ?? maxInflatedBytes
        guard maxOutputBytes > 0 else {
            throw Self.decompressionFailed("maxOutputBytes must be positive")
        }
        // zlib header: CM 8 (deflate), CINFO <= 7, FCHECK, and no preset dictionary.
        guard compressedLst.count >= 2 else {
            throw Self.decompressionFailed("missing zlib header")
        }
        let cmf = compressedLst[0]
        let flg = compressedLst[1]
        guard cmf & 0x0F == 8, cmf >> 4 <= 7, (UInt16(cmf) << 8 | UInt16(flg)) % 31 == 0, flg & 0x20 == 0 else {
            throw Self.decompressionFailed("invalid zlib header")
        }

        // Compression's COMPRESSION_ZLIB decodes raw DEFLATE (RFC 1951), so the 2-byte zlib header is skipped.
        let stream = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        defer { stream.deallocate() }
        guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK
        else {
            throw Self.decompressionFailed("could not start the decoder")
        }
        defer { compression_stream_destroy(stream) }

        let chunkSize = 1024
        let chunk = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
        defer { chunk.deallocate() }

        return try compressedLst.withUnsafeBufferPointer { input -> [UInt8] in
            guard let inputStart = input.baseAddress else {
                throw Self.decompressionFailed("missing zlib header")
            }
            stream.pointee.src_ptr = inputStart + 2
            stream.pointee.src_size = input.count - 2

            var output: [UInt8] = []
            var finished = false
            while !finished && output.count < maxOutputBytes {
                stream.pointee.dst_ptr = chunk
                stream.pointee.dst_size = chunkSize
                let remainingInput = stream.pointee.src_size
                let status = compression_stream_process(stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = chunkSize - stream.pointee.dst_size
                switch status {
                case COMPRESSION_STATUS_END:
                    finished = true
                case COMPRESSION_STATUS_OK:
                    // No output and no input consumed means the stream is truncated.
                    if produced == 0 && stream.pointee.src_size == remainingInput {
                        throw Self.decompressionFailed("truncated zlib stream")
                    }
                default:
                    throw Self.decompressionFailed("invalid deflate data")
                }
                let kept = min(produced, maxOutputBytes - output.count)
                output.append(contentsOf: UnsafeBufferPointer(start: chunk, count: kept))
            }
            return output
        }
    }

    func readBits(_ inflated: [UInt8], bitSize: Int, idx: Int64) throws -> Int {
        let bitIndex = idx &* Int64(bitSize)
        let lastBitIndex = bitIndex &+ Int64(bitSize) &- 1
        guard lastBitIndex >= 0, lastBitIndex / 8 < Int64(inflated.count) else {
            throw Self.indexOutOfBounds(idx)
        }
        var value = 0
        for i in 0..<bitSize {
            let absoluteBit = bitIndex + Int64(i)
            let byteIndex = Int(absoluteBit / 8)
            let bitOffset = Int(absoluteBit % 8)
            let bit = (Int(inflated[byteIndex]) >> bitOffset) & 1
            value |= bit << i
        }
        return value
    }

    private func bytesRequiredForIndex(bitSize: Int, idx: Int64) throws -> Int {
        let (product, productOverflow) = idx.multipliedReportingOverflow(by: Int64(bitSize))
        let (lastBitIndex, sumOverflow) = product.addingReportingOverflow(Int64(bitSize - 1))
        guard !productOverflow, !sumOverflow else {
            throw Self.indexOutOfBounds(idx)
        }
        let neededBytes = lastBitIndex / 8 + 1
        guard neededBytes <= Int64(maxInflatedBytes) else {
            throw Self.indexOutOfBounds(idx)
        }
        return Int(neededBytes)
    }

    private func mapValue(bitSize: Int, value: Int) throws -> MdocCredentialStatus {
        if bitSize == MdocStatusConstants.ietfBits2 && value == MdocStatusConstants.statusValueUnused {
            throw MdocStatusCheckException(
                errorCode: MdocStatusConstants.statusListMalformed,
                message: "Unused status list value 3 is not a valid IETF status"
            )
        }
        switch value {
        case MdocStatusConstants.statusValueValid:
            return .valid
        case MdocStatusConstants.statusValueInvalid:
            return .invalid
        case MdocStatusConstants.statusValueSuspended:
            if bitSize == MdocStatusConstants.ietfBits1 {
                throw MdocStatusCheckException(
                    errorCode: MdocStatusConstants.statusListMalformed,
                    message: "Status value \(value) is not valid for bits=1"
                )
            }
            return .suspended
        default:
            throw MdocStatusCheckException(
                errorCode: MdocStatusConstants.statusListMalformed,
                message: "Unsupported status list value \(value) for bits=\(bitSize)"
            )
        }
    }

    private static func indexOutOfBounds(_ idx: Int64) -> MdocStatusCheckException {
        MdocStatusCheckException(
            errorCode: MdocStatusConstants.statusListIndexOutOfBounds,
            message: "Status list index \(idx) is out of bounds"
        )
    }

    private static func decompressionFailed(_ reason: String) -> MdocStatusCheckException {
        MdocStatusCheckException(
            errorCode: MdocStatusConstants.statusListDecompressionFailed,
            message: "ZLIB inflate of status list lst failed: \(reason)"
        )
    }
}
