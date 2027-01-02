import Foundation
import SwiftCBOR
import X509

enum MsoStatusListParseResult: Sendable, Equatable {
    case absent
    case found(MsoStatusPointer)
    case malformed(errorCode: String, errorMessage: String)
}

struct MdocStatusListChecker: Sendable {
    private let networkManager: NetworkManagerClient
    private let cwtValidator: MdocStatusListCwtValidator
    private let bitReader: MdocStatusBitReader

    init(
        networkManager: NetworkManagerClient = .shared,
        cwtValidator: MdocStatusListCwtValidator = MdocStatusListCwtValidator(),
        bitReader: MdocStatusBitReader = MdocStatusBitReader()
    ) {
        self.networkManager = networkManager
        self.cwtValidator = cwtValidator
        self.bitReader = bitReader
    }

    func getStatuses(
        mso: [CBOR: CBOR],
        statusPurposes: [String]? = nil,
        issuerCertificate: Certificate? = nil
    ) async -> [String: CredentialStatusResult] {
        let results = await readStatuses(mso: mso, issuerCertificate: issuerCertificate)
        return MdocStatusResults.filterByRequestedPurposes(results, statusPurposes: statusPurposes)
    }

    private func readStatuses(
        mso: [CBOR: CBOR],
        issuerCertificate: Certificate?
    ) async -> [String: CredentialStatusResult] {
        let pointer: MsoStatusPointer
        switch parseStatusPointer(mso) {
        case .absent:
            return [:]
        case .malformed(let errorCode, let errorMessage):
            return MdocStatusResults.failure(errorCode: errorCode, errorMessage: errorMessage)
        case .found(let found):
            pointer = found
        }
        guard let dsCertificate = issuerCertificate else {
            return MdocStatusResults.failure(
                errorCode: MdocStatusConstants.statusListUntrustedIssuer,
                errorMessage: "mDoc issuerAuth x5chain is missing; cannot authorize status signer"
            )
        }
        let cwtBytes: [UInt8]
        do {
            cwtBytes = try await networkManager.sendHTTPRequestForBytes(
                url: pointer.uri,
                method: .get,
                headers: ["Accept": MdocStatusConstants.statusListTyp]
            )
        } catch {
            return MdocStatusResults.failure(
                errorCode: MdocStatusConstants.statusListFetchFailed,
                errorMessage: "Failed to retrieve status list"
            )
        }
        do {
            let validated = try cwtValidator.validate(
                cwtBytes: cwtBytes,
                expectedUri: pointer.uri,
                issuerCertificate: dsCertificate
            )
            let status = try bitReader.readStatus(
                compressedLst: validated.compressedLst,
                bitSize: validated.bits,
                idx: pointer.idx
            )
            return MdocStatusResults.statusResult(status: status, bits: validated.bits)
        } catch let exception as MdocStatusCheckException {
            return MdocStatusResults.failure(errorCode: exception.errorCode, errorMessage: exception.message)
        } catch {
            return MdocStatusResults.failure(
                errorCode: MdocStatusConstants.statusListMalformed,
                errorMessage: errorMessage(of: error)
            )
        }
    }

    func parseStatusPointer(_ mso: [CBOR: CBOR]) -> MsoStatusListParseResult {
        guard let statusItem = mso.getOrNull(MdocStatusConstants.msoStatusKey) else {
            return .absent
        }
        guard let status = statusItem.untagged.mapValue else {
            return Self.malformed("MSO status is present but is not a map")
        }
        guard let statusListItem = status.getOrNull(MdocStatusConstants.msoStatusListKey) else {
            return .absent
        }
        guard let statusList = statusListItem.untagged.mapValue else {
            return Self.malformed("MSO status.status_list is present but is not a map")
        }
        guard let uriItem = statusList.getOrNull(MdocStatusConstants.msoStatusUriKey),
            let idxItem = statusList.getOrNull(MdocStatusConstants.msoStatusIdxKey)
        else {
            return Self.malformed("MSO status.status_list is missing uri or idx")
        }
        guard case .utf8String(let uri) = uriItem.untagged, !uri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            return Self.malformed("MSO status.status_list.uri must be a non-empty text string")
        }
        guard case .unsignedInt(let rawIdx) = idxItem.untagged else {
            return Self.malformed("MSO status.status_list.idx must be an unsigned integer")
        }
        let idx = Int64(truncatingIfNeeded: rawIdx)
        guard idx >= 0 else {
            return Self.malformed("MSO status.status_list.idx must be a non-negative unsigned integer")
        }
        return .found(MsoStatusPointer(uri: uri, idx: idx))
    }

    private static func malformed(_ message: String) -> MsoStatusListParseResult {
        .malformed(errorCode: MdocStatusConstants.statusReferenceMalformed, errorMessage: message)
    }
}
