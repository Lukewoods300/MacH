import Foundation

public struct DiagnosticsModule: InspectionModule {
    public let id: ModuleID = .diagnostics
    public init() {}

    public static let windowDays = 30

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let fm = FileManager.default
        let cutoff = Date().addingTimeInterval(-Double(Self.windowDays) * 86_400)
        let directories = ["\(context.homeDirectory)/Library/Logs/DiagnosticReports", "/Library/Logs/DiagnosticReports"]

        struct Group {
            var count = 0
            var latest = Date.distantPast
            var latestPath = ""
        }
        var groups: [String: Group] = [:]

        for directory in directories where fm.fileExists(atPath: directory) {
            guard let items = try? fm.contentsOfDirectory(atPath: directory) else {
                warnings.append("\(directory): unavailable: permission denied")
                continue
            }
            for item in items where !item.hasPrefix(".") {
                let path = "\(directory)/\(item)"
                let ext = (item as NSString).pathExtension.lowercased()
                guard ["ips", "crash", "panic", "spin", "hang", "diag", "shutdownstall"].contains(ext),
                      let modified = (try? fm.attributesOfItem(atPath: path))?[.modificationDate] as? Date,
                      modified >= cutoff else { continue }
                let process = Parsers.diagnosticProcessName(item)
                var kind = ["ips": "crash or diagnostic", "spin": "spin", "hang": "hang", "diag": "resource limit",
                            "crash": "crash", "panic": "kernel panic", "shutdownstall": "shutdown stall"][ext] ?? ext
                if item.lowercased().hasPrefix("panic") || item.lowercased().hasPrefix("kernel") { kind = "kernel panic" }
                if item.hasPrefix("JetsamEvent") { kind = "memory kill (Jetsam)" }
                let key = "\(process)\u{1}\(kind)"
                var group = groups[key] ?? Group()
                group.count += 1
                if modified > group.latest {
                    group.latest = modified
                    group.latestPath = path
                }
                groups[key] = group
            }
        }

        let rows = groups.map { key, group -> [String] in
            let parts = key.components(separatedBy: "\u{1}")
            return [parts[0], parts[1], String(group.count), Timestamps.string(from: group.latest), signature(of: group.latestPath)]
        }.sorted { a, b in
            (Int(a[2]) ?? 0, a[3]) > (Int(b[2]) ?? 0, b[3])
        }

        report.sections.append(DataSection(
            key: "diagnostics.reports", module: id, title: "Crash, hang and panic reports, last \(Self.windowDays) days",
            columns: ["Process", "Kind", "Count", "Most recent", "Latest failure signature"],
            rows: Array(rows.prefix(25)), sources: directories,
            notes: rows.count > 25 ? ["\(rows.count) distinct groups; the 25 most frequent are shown."] : []))

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    /// The exception or panic line from the newest report, never the stack or register dump.
    private func signature(of path: String) -> String {
        guard let handle = FileHandle(forReadingAtPath: path) else { return "unavailable: not readable" }
        defer { try? handle.close() }
        let text = String(decoding: handle.readData(ofLength: 256 * 1024), as: UTF8.self)
        var parts: [String] = []
        for pattern in ["\"type\"\\s*:\\s*\"EXC_[A-Z_]+\"", "\"signal\"\\s*:\\s*\"SIG[A-Z]+\"", "\"indicator\"\\s*:\\s*\"[^\"]{1,80}\"",
                        "Exception Type:[^\\n]{1,80}", "panic\\(cpu [^\\n\\\\\"]{1,160}"] {
            if let range = text.range(of: pattern, options: .regularExpression) {
                let match = String(text[range]).replacingOccurrences(of: "\"", with: "")
                parts.append(match.split(whereSeparator: { $0 == " " || $0 == "\t" }).joined(separator: " "))
            }
        }
        return parts.isEmpty ? "-" : parts.joined(separator: "; ")
    }
}
