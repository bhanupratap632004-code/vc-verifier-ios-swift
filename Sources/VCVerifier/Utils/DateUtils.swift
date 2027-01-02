import Foundation

struct LocalDate: Comparable, Hashable, Sendable {
    let year: Int
    let month: Int
    let day: Int

    static func < (lhs: LocalDate, rhs: LocalDate) -> Bool {
        (lhs.year, lhs.month, lhs.day) < (rhs.year, rhs.month, rhs.day)
    }
}

enum DateUtils {
    private static let dateTimePattern =
        #"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2})?$"#
    private static let msoDateTimePattern = #"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"#
    private static let fullDatePattern = #"^\d{4}-\d{2}-\d{2}$"#

    static func parseDate(_ dateString: String) -> Date? {
        guard let groups = captureGroups(dateTimePattern, in: dateString),
            let year = Int(groups[0] ?? ""),
            let month = Int(groups[1] ?? ""),
            let day = Int(groups[2] ?? ""),
            let hour = Int(groups[3] ?? ""),
            let minute = Int(groups[4] ?? "")
        else {
            return nil
        }
        let second = Int(groups[5] ?? "0") ?? 0
        guard hour < 24, minute < 60, second < 60,
            let timeZone = parseOffset(groups[7])
        else {
            return nil
        }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let components = DateComponents(
            calendar: calendar,
            timeZone: timeZone,
            year: year,
            month: month,
            day: day,
            hour: hour,
            minute: minute,
            second: second
        )
        guard components.isValidDate, let date = components.date else {
            return nil
        }
        let fraction = groups[6].flatMap { Double("0\($0)") } ?? 0
        return date.addingTimeInterval(fraction)
    }

    static func isValidDate(_ dateString: String) -> Bool {
        parseDate(dateString) != nil
    }

    static func isIsoMsoDateTime(_ dateString: String) -> Bool {
        matches(msoDateTimePattern, dateString) && parseDate(dateString) != nil
    }

    static func isIsoFullDate(_ dateString: String) -> Bool {
        matches(fullDatePattern, dateString)
    }

    static func parseFullDateOrNull(_ dateString: String) -> LocalDate? {
        guard isIsoFullDate(dateString) else {
            return nil
        }
        let parts = dateString.split(separator: "-").compactMap { Int($0) }
        guard parts.count == 3 else {
            return nil
        }
        let components = DateComponents(
            calendar: Calendar(identifier: .gregorian),
            year: parts[0],
            month: parts[1],
            day: parts[2]
        )
        guard components.isValidDate else {
            return nil
        }
        return LocalDate(year: parts[0], month: parts[1], day: parts[2])
    }

    static func parseFullDateOrTdateOrNull(_ dateString: String) -> LocalDate? {
        if let fullDate = parseFullDateOrNull(dateString) {
            return fullDate
        }
        guard isIsoMsoDateTime(dateString), let date = parseDate(dateString) else {
            return nil
        }
        return utcDate(of: date)
    }

    static func utcDate(of date: Date) -> LocalDate {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .current
        let components = calendar.dateComponents([.year, .month, .day], from: date)
        return LocalDate(year: components.year ?? 0, month: components.month ?? 0, day: components.day ?? 0)
    }

    private static func parseOffset(_ offset: String?) -> TimeZone? {
        guard let offset, offset != "Z" else {
            return TimeZone(secondsFromGMT: 0)
        }
        let sign = offset.hasPrefix("-") ? -1 : 1
        let parts = offset.dropFirst().split(separator: ":").compactMap { Int($0) }
        guard parts.count == 2, parts[0] <= 18, parts[1] < 60 else {
            return nil
        }
        return TimeZone(secondsFromGMT: sign * (parts[0] * 60 * 60 + parts[1] * 60))
    }

    private static func matches(_ pattern: String, _ string: String) -> Bool {
        string.range(of: pattern, options: .regularExpression) != nil
    }

    private static func captureGroups(_ pattern: String, in string: String) -> [String?]? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else {
            return nil
        }
        let range = NSRange(string.startIndex..., in: string)
        guard let match = regex.firstMatch(in: string, range: range) else {
            return nil
        }
        return (1..<match.numberOfRanges).map { index in
            Range(match.range(at: index), in: string).map { String(string[$0]) }
        }
    }
}
