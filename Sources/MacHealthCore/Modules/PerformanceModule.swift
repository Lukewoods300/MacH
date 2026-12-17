import Foundation

public struct PerformanceModule: InspectionModule {
    public let id: ModuleID = .performance
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let probe = Probe(context: context)

        var vitals: [[String]] = []
        var sources: [String] = []
        func vital(_ label: String, _ path: String, _ args: [String], _ transform: (String) -> String) {
            let result = probe.run(path, args)
            sources.append(result.command)
            if let output = result.output {
                vitals.append([label, transform(output)])
            } else {
                vitals.append([label, "unavailable: \(result.reason ?? "no output")"])
                warnings.append("\(label) unavailable: \(result.reason ?? "no output")")
            }
        }

        vital("Memory pressure level", "/usr/sbin/sysctl", ["-n", "kern.memorystatus_vm_pressure_level"]) {
            ["1": "normal", "2": "warning", "4": "critical"][$0] ?? $0
        }
        vital("Swap usage", "/usr/sbin/sysctl", ["-n", "vm.swapusage"]) { $0 }
        vital("Load average (1, 5, 15 min)", "/usr/sbin/sysctl", ["-n", "vm.loadavg"]) {
            $0.trimmingCharacters(in: CharacterSet(charactersIn: "{} "))
        }
        vital("Memory pages", "/usr/bin/vm_stat", []) { output in
            let wanted = ["Pages free", "Pages wired down", "Pages occupied by compressor", "Swapouts", "page size"]
            return output.split(separator: "\n")
                .filter { line in wanted.contains { line.contains($0) } }
                .map { $0.split(whereSeparator: { $0 == " " }).joined(separator: " ").trimmingCharacters(in: CharacterSet(charactersIn: ".")) }
                .joined(separator: "; ")
        }
        vital("Thermal and performance warnings", "/usr/bin/pmset", ["-g", "therm"]) { output in
            output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.joined(separator: "; ")
        }
        vital("Sleep assertions", "/usr/bin/pmset", ["-g", "assertions"]) { output in
            output.split(separator: "\n")
                .map { $0.split(separator: " ").map(String.init) }
                .filter { $0.count == 2 && $0[1] == "1" }
                .map { $0[0] }
                .joined(separator: ", ")
        }
        report.sections.append(DataSection(key: "performance.vitals", module: id, title: "Memory, load and thermal state",
                                           columns: ["Metric", "Value"], rows: vitals, sources: sources, volatile: true))

        let ps = probe.run("/bin/ps", ["-axo", "pid=,pcpu=,pmem=,rss=,comm="])
        let processes = Parsers.processes(ps.output ?? "")
        func rows(_ list: [Parsers.ProcessRow]) -> [[String]] {
            list.prefix(10).map {
                [$0.name, $0.pid, String(format: "%.1f", $0.cpu), Format.bytes($0.residentKB * 1024)]
            }
        }
        let columns = ["Process", "PID", "CPU (%)", "Resident memory"]
        report.sections.append(DataSection(
            key: "performance.topCPU", module: id, title: "Top processes by CPU", columns: columns,
            rows: rows(processes.sorted { $0.cpu > $1.cpu }), sources: [ps.command], volatile: true,
            unavailableReason: ps.reason, notes: ["\(processes.count) processes running. CPU is per core, so values can exceed 100."]))
        report.sections.append(DataSection(
            key: "performance.topMemory", module: id, title: "Top processes by memory", columns: columns,
            rows: rows(processes.sorted { $0.residentKB > $1.residentKB }), sources: [ps.command], volatile: true,
            unavailableReason: ps.reason))

        let settings = probe.run("/usr/bin/pmset", ["-g", "custom"])
        var powerRows: [[String]] = []
        var source = "All"
        for line in (settings.output ?? "").split(separator: "\n").map(String.init) {
            if line.hasSuffix(":") {
                source = String(line.dropLast())
                continue
            }
            let words = line.split(separator: " ").map(String.init)
            if words.count >= 2 { powerRows.append([source, words[0], words.dropFirst().joined(separator: " ")]) }
        }
        report.sections.append(DataSection(key: "performance.powerSettings", module: id, title: "Power settings",
                                           columns: ["Power source", "Setting", "Value"], rows: powerRows,
                                           sources: [settings.command], unavailableReason: settings.reason))

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }
}
