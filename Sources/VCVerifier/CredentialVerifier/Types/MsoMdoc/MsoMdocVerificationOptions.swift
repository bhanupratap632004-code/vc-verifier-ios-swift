import Foundation

/// Options for `mso_mdoc` / mDL verification. Mirrors the Kotlin `MsoMdocVerificationOptions`.
///
/// `strictMdlProfile` (default false, as in Kotlin): false relaxes only the mDL DS KeyUsage/EKU check and the mDL
/// element type checks; all other mDL checks always run. Temporary, for issuers whose mDLs don't yet meet these
/// requirements.
///
/// `currentTime` supplies "now" for every mdoc time check (DS certificate validity, validFrom / signed not in the
/// future, validUntil expiry). Injectable so tests can pin the clock.
struct MsoMdocVerificationOptions: Sendable {
    let strictMdlProfile: Bool
    let currentTime: @Sendable () -> Date

    init(strictMdlProfile: Bool = false, currentTime: @escaping @Sendable () -> Date = { Date() }) {
        self.strictMdlProfile = strictMdlProfile
        self.currentTime = currentTime
    }
}

/// Clock-skew tolerance applied leniently to every mdoc comparison against "now". Kotlin: 3000 ms.
let mdocClockSkewTolerance: TimeInterval = 3

/// Comparisons against "now" with the clock-skew tolerance. Mirrors the Kotlin `MdocClock`.
enum MdocClock {
    /// True when `instant` is in the future beyond the tolerance (now + tolerance < instant).
    static func isAfterNow(_ instant: Date, now: Date) -> Bool {
        now.addingTimeInterval(mdocClockSkewTolerance) < instant
    }

    /// True when `instant` is in the past beyond the tolerance (now - tolerance > instant).
    static func isBeforeNow(_ instant: Date, now: Date) -> Bool {
        now.addingTimeInterval(-mdocClockSkewTolerance) > instant
    }
}
