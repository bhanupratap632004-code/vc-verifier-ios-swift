import SwiftCBOR

/// Header checks shared by issuerAuth and the status list CWT (RFC 9052 §3).
///
/// - A label may not be in both the protected and the unprotected header.
/// - `crit` must be in the protected header, be a non-empty array of labels, and name only labels that the caller
///   processes and that are in the protected header. An unknown critical label is never ignored.
///
/// A label repeated inside one header is rejected when that header is decoded (`StrictCbor`).
enum CoseHeaderValidator {
    static let critLabel: UInt64 = 2

    struct InvalidHeader: Error, Equatable {
        let reason: String
    }

    static func validate(
        protectedHeader: [CBOR: CBOR],
        unprotectedHeader: [CBOR: CBOR],
        processedLabels: Set<CBOR>
    ) throws {
        let protectedLabels = Set(protectedHeader.keys.map(\.untagged))
        let unprotectedLabels = Set(unprotectedHeader.keys.map(\.untagged))
        if let label = protectedLabels.intersection(unprotectedLabels).first {
            throw InvalidHeader(reason: "header label \(label) is in both the protected and unprotected header")
        }
        let crit = CBOR.unsignedInt(critLabel)
        guard !unprotectedLabels.contains(crit) else {
            throw InvalidHeader(reason: "crit must be in the protected header")
        }
        guard let critItem = protectedHeader.getByUnsignedKey(critLabel) else {
            return
        }
        guard let criticalLabels = critItem.untagged.arrayValue, !criticalLabels.isEmpty else {
            throw InvalidHeader(reason: "crit must be a non-empty array")
        }
        for criticalLabel in criticalLabels.map(\.untagged) {
            switch criticalLabel {
            case .unsignedInt, .negativeInt, .utf8String:
                break
            default:
                throw InvalidHeader(reason: "crit labels must be integers or text strings")
            }
            guard processedLabels.contains(criticalLabel) else {
                throw InvalidHeader(reason: "critical header label \(criticalLabel) is not supported")
            }
            guard protectedLabels.contains(criticalLabel) else {
                throw InvalidHeader(reason: "critical header label \(criticalLabel) is not in the protected header")
            }
        }
    }
}
