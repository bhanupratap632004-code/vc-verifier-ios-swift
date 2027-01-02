import SwiftCBOR

extension CBOR {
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

    var untagged: CBOR {
        var item = self
        while case .tagged(_, let inner) = item {
            item = inner
        }
        return item
    }

    var encodedCborBytes: [UInt8]? {
        guard case .tagged(let tag, .byteString(let bytes)) = self, tag == .encodedCBORDataItem else {
            return nil
        }
        return bytes
    }
}

extension Dictionary where Key == CBOR, Value == CBOR {
    func getOrNull(_ name: String) -> CBOR? {
        self[.utf8String(name)]
    }

    func getByUnsignedKey(_ key: UInt64) -> CBOR? {
        if let value = self[.unsignedInt(key)] {
            return value
        }
        return first { $0.key.untagged == .unsignedInt(key) }?.value
    }
}
