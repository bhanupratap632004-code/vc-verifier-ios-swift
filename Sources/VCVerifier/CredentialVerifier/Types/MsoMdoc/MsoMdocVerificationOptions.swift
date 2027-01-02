import Foundation

struct MsoMdocVerificationOptions: Sendable {
    let strictMdlProfile: Bool
    let currentTime: @Sendable () -> Date

    init(strictMdlProfile: Bool = false, currentTime: @escaping @Sendable () -> Date = { Date() }) {
        self.strictMdlProfile = strictMdlProfile
        self.currentTime = currentTime
    }
}

let mdocClockSkewTolerance: TimeInterval = 3

enum MdocClock {
    static func isAfterNow(_ instant: Date, now: Date) -> Bool {
        now.addingTimeInterval(mdocClockSkewTolerance) < instant
    }

    static func isBeforeNow(_ instant: Date, now: Date) -> Bool {
        now.addingTimeInterval(-mdocClockSkewTolerance) > instant
    }
}
