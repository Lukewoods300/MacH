import Foundation

public struct HardwareOSModule: InspectionModule {
    public let id: ModuleID = .hardware
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        var errors: [String] = []

        var info = MachineInfo()
        info.username = context.username
        info.homeDirectory = context.homeDirectory
        info.computerName = Host.current().localizedName ?? "Unavailable"

        // sw_vers
        if let res = safeExec(context, "/usr/bin/sw_vers", [], &warnings, &errors) {
            for line in res.stdout.split(separator: "\n") {
                let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                if parts.count == 2 {
                    if parts[0] == "ProductVersion" { info.macOSVersion = parts[1] }
                    if parts[0] == "BuildVersion" { info.macOSBuild = parts[1] }
                }
            }
            report.rawEvidence["sw_vers"] = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        // uname
        if let res = safeExec(context, "/usr/bin/uname", ["-m"], &warnings, &errors) {
            info.architecture = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let res = safeExec(context, "/usr/bin/uname", ["-r"], &warnings, &errors) {
            info.darwinKernel = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        // sysctl
        if let res = safeExec(context, "/usr/sbin/sysctl", ["-n", "hw.model"], &warnings, &errors) {
            let val = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if !val.isEmpty { info.modelIdentifier = val }
        }
        if let res = safeExec(context, "/usr/sbin/sysctl", ["-n", "machdep.cpu.brand_string"], &warnings, &errors) {
            let val = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if !val.isEmpty { info.chipOrProcessor = val }
        }
        if let res = safeExec(context, "/usr/sbin/sysctl", ["-n", "hw.ncpu"], &warnings, &errors) {
            let val = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if !val.isEmpty { info.cpuCoreCount = "\(val) logical cores" }
        }
        if let res = safeExec(context, "/usr/sbin/sysctl", ["-n", "hw.memsize"], &warnings, &errors),
           let bytes = Int64(res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)) {
            let gb = Double(bytes) / (1024.0 * 1024.0 * 1024.0)
            info.physicalMemory = String(format: "%.0f GB", gb)
        }

        // uptime
        if let res = safeExec(context, "/usr/bin/uptime", [], &warnings, &errors) {
            info.uptime = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        // df -h
        if let res = safeExec(context, "/bin/df", ["-h", "/"], &warnings, &errors) {
            let lines = res.stdout.split(separator: "\n").map(String.init)
            info.diskUsageSummary = lines
            if lines.count >= 2 {
                info.bootVolume = lines[1]
            }
        }

        // osquery availability check
        do {
            let osq = try context.runner.runOsquery(queryID: .osqueryVersion, timeoutSeconds: context.config.commandTimeoutSeconds)
            if osq.exitCode == 0, !osq.stdout.isEmpty {
                info.osqueryAvailable = true
                info.osqueryVersion = osq.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        } catch {
            info.osqueryAvailable = false
            warnings.append("osqueryi not available or failed; native fallbacks will be used.")
        }

        report.machineInfo = info
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        let status: ModuleStatus = errors.isEmpty ? (warnings.isEmpty ? .completed : .partial) : .partial
        return ModuleExecutionResult(module: id, status: status, durationMs: durationMs, warnings: warnings, errors: errors)
    }

    private func safeExec(_ context: InspectionContext, _ path: String, _ args: [String], _ warnings: inout [String], _ errors: inout [String]) -> CommandOutput? {
        do {
            let out = try context.runner.run(executablePath: path, arguments: args, timeoutSeconds: context.config.commandTimeoutSeconds)
            if out.timedOut {
                warnings.append("Timed out: \(path) \(args.joined(separator: " "))")
            }
            return out
        } catch {
            errors.append("\(path): \(error.localizedDescription)")
            return nil
        }
    }
}
