import Foundation

public struct HardwareOSModule: InspectionModule {
    public let id: ModuleID = .hardware
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let probe = Probe(context: context)

        var info = MachineInfo()
        info.username = context.username
        info.homeDirectory = context.homeDirectory
        info.computerName = Host.current().localizedName ?? "Unavailable"

        func read(_ path: String, _ args: [String]) -> String? {
            let result = probe.run(path, args)
            if let reason = result.reason { warnings.append("\(result.command): unavailable: \(reason)") }
            return result.output
        }

        if let output = read("/usr/bin/sw_vers", []) {
            for line in output.split(separator: "\n") {
                let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                if parts.count == 2 {
                    if parts[0] == "ProductVersion" { info.macOSVersion = parts[1] }
                    if parts[0] == "BuildVersion" { info.macOSBuild = parts[1] }
                }
            }
            report.rawEvidence["sw_vers"] = output
        }
        if let output = read("/usr/bin/uname", ["-m"]), !output.isEmpty { info.architecture = output }
        if let output = read("/usr/bin/uname", ["-r"]), !output.isEmpty { info.darwinKernel = output }
        if let output = read("/usr/sbin/sysctl", ["-n", "hw.model"]), !output.isEmpty { info.modelIdentifier = output }
        if let output = read("/usr/sbin/sysctl", ["-n", "machdep.cpu.brand_string"]), !output.isEmpty { info.chipOrProcessor = output }
        if let output = read("/usr/sbin/sysctl", ["-n", "hw.ncpu"]), !output.isEmpty { info.cpuCoreCount = "\(output) logical cores" }
        if let output = read("/usr/sbin/sysctl", ["-n", "hw.memsize"]), let bytes = Int64(output) {
            info.physicalMemory = Format.gibibytes(bytes)
        }
        if let output = read("/usr/bin/uptime", []) { info.uptime = output }

        let hardware = probe.systemProfiler(["SPHardwareDataType"])
        if let entry = (hardware.root["SPHardwareDataType"] as? [[String: Any]])?.first {
            info.modelName = entry["machine_name"] as? String
            // Identifiers are registered for scrubbing and never written into the report body.
            for (key, kind) in [("serial_number", "SERIAL"), ("platform_UUID", "UUID"), ("provisioning_UDID", "UUID")] {
                if let value = entry[key] as? String {
                    report.sensitiveValues.append(SensitiveValue(kind: kind, value: value))
                }
            }
            var rows: [[String]] = []
            for (key, label) in [("number_processors", "CPU cores (total:performance:efficiency)"),
                                 ("boot_rom_version", "Firmware version"),
                                 ("os_loader_version", "OS loader version"),
                                 ("activation_lock_status", "Activation Lock")] {
                if let value = entry[key] as? String {
                    rows.append([label, value.replacingOccurrences(of: "proc ", with: "")])
                }
            }
            report.sections.append(DataSection(key: "hardware.details", module: id, title: "Hardware details",
                                               columns: ["Property", "Value"], rows: rows, sources: [hardware.command]))
        } else {
            warnings.append("\(hardware.command): unavailable: \(hardware.reason ?? "no hardware record")")
        }

        // The sealed system volume reports almost nothing used; the Data volume is the one that fills.
        let dataVolume = URL(fileURLWithPath: "/System/Volumes/Data")
        if let values = try? dataVolume.resourceValues(forKeys: [.volumeTotalCapacityKey, .volumeAvailableCapacityKey]),
           let total = values.volumeTotalCapacity, let free = values.volumeAvailableCapacity {
            info.bootVolume = "\(Format.bytes(Int64(free))) free of \(Format.bytes(Int64(total))) (Data volume)"
            info.diskUsageSummary = [info.bootVolume]
        }

        // osquery is optional; its absence is normal and not a warning.
        if let osquery = try? context.runner.runOsquery(queryID: .osqueryVersion, timeoutSeconds: context.config.commandTimeoutSeconds),
           osquery.exitCode == 0, !osquery.stdout.isEmpty {
            info.osqueryAvailable = true
            info.osqueryVersion = osquery.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        report.machineInfo = info
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }
}
