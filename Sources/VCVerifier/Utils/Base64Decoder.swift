import Foundation

/// Base64 decoding. Mirrors the Kotlin `Base64Decoder`.
struct Base64Decoder {
    enum DecodingError: Error, Equatable {
        case invalidBase64Url
        case invalidBase64
    }

    /// Decodes base64url (RFC 4648 §5). Padding is optional, like Java's `Base64.getUrlDecoder()`.
    /// Characters outside the base64url alphabet (including `+` and `/`) are rejected.
    func decodeFromBase64Url(_ content: String) throws -> Data {
        guard content.range(of: "^[A-Za-z0-9_-]*={0,2}$", options: .regularExpression) != nil else {
            throw DecodingError.invalidBase64Url
        }
        let base64 = content.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: Self.padded(base64)) else {
            throw DecodingError.invalidBase64Url
        }
        return data
    }

    /// Decodes standard base64 (RFC 4648 §4). Padding is optional.
    func decodeFromBase64(_ content: String) throws -> Data {
        guard content.range(of: "^[A-Za-z0-9+/]*={0,2}$", options: .regularExpression) != nil,
            let data = Data(base64Encoded: Self.padded(content))
        else {
            throw DecodingError.invalidBase64
        }
        return data
    }

    private static func padded(_ base64: String) -> String {
        let unpadded = base64.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        let remainder = unpadded.count % 4
        return remainder == 0 ? unpadded : unpadded + String(repeating: "=", count: 4 - remainder)
    }
}
