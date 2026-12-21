import SwiftCBOR

/// Accessors for reading decoded CBOR. Mirrors the Kotlin `CborDataItemUtils`.
extension CBOR {
    /// The value for a text key when this is a map, or nil when it is not a map or the key is absent.
    func getOrNull(_ name: String) -> CBOR? {
        guard case .map(let map) = self else {
            return nil
        }
        return map[.utf8String(name)]
    }

    var mapValue: [CBOR: CBOR]? {
        guard case .map(let map) = self else {
            return nil
        }
        return map
    }

    var arrayValue: [CBOR]? {
        guard case .array(let array) = self else {
            return nil
        }
        return array
    }

    var stringValue: String? {
        guard case .utf8String(let string) = self else {
            return nil
        }
        return string
    }

    var byteStringValue: [UInt8]? {
        guard case .byteString(let bytes) = self else {
            return nil
        }
        return bytes
    }

    var unsignedIntValue: UInt64? {
        guard case .unsignedInt(let value) = self else {
            return nil
        }
        return value
    }

    /// This item without any tags around it. cbor-java (Kotlin) keeps a tag beside the item's type, so a tagged
    /// byte string is still a byte string there; this gives the same view.
    var untagged: CBOR {
        var item = self
        while case .tagged(_, let inner) = item {
            item = inner
        }
        return item
    }

    /// The content bytes of `#6.24(bstr)` (encoded CBOR data item), or nil for anything else.
    var encodedCborBytes: [UInt8]? {
        guard case .tagged(let tag, .byteString(let bytes)) = self, tag == .encodedCBORDataItem else {
            return nil
        }
        return bytes
    }
}

extension Dictionary where Key == CBOR, Value == CBOR {
    /// The value for a text key, or nil when it is absent.
    func getOrNull(_ name: String) -> CBOR? {
        self[.utf8String(name)]
    }

    /// The value for an unsigned integer key, also when the key carries a tag (cbor-java keeps a tag beside the
    /// item, so a tagged key is still an `UnsignedInteger` there). Mirrors the Kotlin `Map.getByUnsignedKey`.
    func getByUnsignedKey(_ key: UInt64) -> CBOR? {
        if let value = self[.unsignedInt(key)] {
            return value
        }
        return first { $0.key.untagged == .unsignedInt(key) }?.value
    }
}
