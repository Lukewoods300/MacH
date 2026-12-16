import Foundation

public struct JSONReporter {
    public init() {}

    public func encode(report: InspectionReport) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(report)
    }

    public func renderString(report: InspectionReport) throws -> String {
        let data = try encode(report: report)
        return String(data: data, encoding: .utf8) ?? "{}"
    }
}
