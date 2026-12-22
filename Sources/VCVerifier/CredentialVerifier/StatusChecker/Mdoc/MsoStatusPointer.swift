/// The MSO `status.status_list` reference: the status list URI and this credential's index in it. Mirrors the
/// Kotlin `MsoStatusPointer`.
struct MsoStatusPointer: Sendable, Equatable {
    let uri: String
    let idx: Int64
}
