import Foundation

/// Result of one read-only command: output, or a reason it could not be obtained.
struct ProbeResult {
    let output: String?
    let reason: String?
    let command: String
    let exitCode: Int32
}

/// Thin wrapper over the runner that turns every failure into an "unavailable: <reason>" string.
struct Probe {
    let context: InspectionContext

    func run(
        _ path: String,
        _ arguments: [String],
        timeout: TimeInterval? = nil,
        acceptNonZero: Bool = false
    ) -> ProbeResult {
        let command = ([path] + arguments).joined(separator: " ")
        func fail(_ reason: String, _ code: Int32 = -1) -> ProbeResult {
            ProbeResult(output: nil, reason: reason, command: command, exitCode: code)
        }

        guard context.runner.executableExists(path) else {
            return fail("\(path) is not present on this system")
        }
        var limit = timeout ?? context.config.commandTimeoutSeconds
        if let deadline = context.deadline {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0.5 { return fail("collector time budget exhausted") }
            limit = min(limit, remaining)
        }
        do {
            let out = try context.runner.run(executablePath: path, arguments: arguments, timeoutSeconds: limit)
            if out.timedOut { return fail("timed out after \(Int(limit.rounded())) s") }
            let combined = [out.stdout, out.stderr]
                .filter { !$0.isEmpty }
                .joined(separator: "\n")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if out.exitCode != 0 && !acceptNonZero {
                let first = combined.split(separator: "\n").first.map(String.init) ?? "no output"
                return fail("exit \(out.exitCode): \(first)", out.exitCode)
            }
            return ProbeResult(output: combined, reason: nil, command: command, exitCode: out.exitCode)
        } catch {
            return fail(error.localizedDescription)
        }
    }

    /// `system_profiler -json` for one or more data types.
    func systemProfiler(_ dataTypes: [String], timeout: TimeInterval = 25) -> (root: [String: Any], reason: String?, command: String) {
        let arguments = ["-json"] + dataTypes
        let command = "/usr/sbin/system_profiler " + arguments.joined(separator: " ")
        let result = run("/usr/sbin/system_profiler", arguments, timeout: timeout)
        guard let output = result.output else { return ([:], result.reason, command) }
        // stderr may trail the JSON; parse only the outermost object.
        guard let start = output.firstIndex(of: "{"), let end = output.lastIndex(of: "}"),
              let data = String(output[start...end]).data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return ([:], "output was not valid JSON", command)
        }
        return (root, nil, command)
    }
}

enum Format {
    /// Decimal units, matching what Finder shows.
    static func bytes(_ bytes: Int64) -> String {
        let gb = Double(bytes) / 1_000_000_000
        if gb >= 1 { return String(format: "%.1f GB", gb) }
        return String(format: "%.0f MB", Double(bytes) / 1_000_000)
    }

    static func gibibytes(_ bytes: Int64) -> String {
        String(format: "%.0f GiB", Double(bytes) / 1_073_741_824)
    }

    static func yesNo(_ value: Bool) -> String { value ? "yes" : "no" }

    static func sortRows(_ rows: [[String]]) -> [[String]] {
        rows.sorted { a, b in
            a.joined(separator: "\u{1}").lowercased() < b.joined(separator: "\u{1}").lowercased()
        }
    }
}

enum PlistFile {
    static func dictionary(at path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }
}
