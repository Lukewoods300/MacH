import Foundation

public struct SecurityPostureModule: InspectionModule {
    public let id: ModuleID = .security
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        var errors: [String] = []
        var posture = SecurityPosture()

        // SIP
        if let out = tryRun(context, "/usr/bin/csrutil", ["status"], &warnings, &errors) {
            posture.sipStatus = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if posture.sipStatus.isEmpty { posture.sipStatus = out.stderr.trimmingCharacters(in: .whitespacesAndNewlines) }
            if posture.sipStatus.lowercased().contains("disabled") {
                report.findings.append(Finding(
                    id: "SEC-SIP-001",
                    module: id,
                    title: "System Integrity Protection (SIP) is disabled",
                    description: "SIP is reported as disabled. Disabled SIP reduces OS-level protection of system files, though it may be intentional on developer workstations.",
                    supportingEvidence: posture.sipStatus,
                    sourceCommandOrQuery: "/usr/bin/csrutil status",
                    relevantPathOrApp: "/System",
                    confidence: .confirmed,
                    recommendedInvestigation: "Confirm whether SIP was intentionally disabled for kernel/research work."
                ))
            }
        }

        // Gatekeeper
        if let out = tryRun(context, "/usr/sbin/spctl", ["--status"], &warnings, &errors) {
            let combined = (out.stdout + "\n" + out.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
            posture.gatekeeperStatus = combined.isEmpty ? "Unavailable" : combined
            if combined.lowercased().contains("assessments disabled") {
                report.findings.append(Finding(
                    id: "SEC-GK-001",
                    module: id,
                    title: "Gatekeeper assessments are disabled",
                    description: "Gatekeeper is currently disabled. This allows unverified binaries to launch without Gatekeeper prompts, but is not by itself evidence of compromise.",
                    supportingEvidence: combined,
                    sourceCommandOrQuery: "/usr/sbin/spctl --status",
                    relevantPathOrApp: "Gatekeeper",
                    confidence: .confirmed,
                    recommendedInvestigation: "Verify if Gatekeeper was disabled intentionally."
                ))
            }
        }

        // FileVault
        if let out = tryRun(context, "/usr/bin/fdesetup", ["status"], &warnings, &errors) {
            let combined = (out.stdout + "\n" + out.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
            posture.fileVaultStatus = combined.isEmpty ? "Unavailable" : combined
        }

        // Firewall
        if let out = tryRun(context, "/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"], &warnings, &errors) {
            let combined = (out.stdout + "\n" + out.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
            posture.firewallStatus = combined.isEmpty ? "Unavailable" : combined
        }

        // Software Update History (read-only)
        if let out = tryRun(context, "/usr/sbin/softwareupdate", ["--history"], &warnings, &errors) {
            let lines = out.stdout.split(separator: "\n").map(String.init).prefix(15)
            posture.softwareUpdateHistory = Array(lines)
        }

        // Detect common security software indicators in /Applications (read-only metadata)
        let knownSecurityNames = ["CrowdStrike", "Falcon", "SentinelOne", "Little Snitch", "LuLu", "BlockBlock", "KnockKnock", "Malwarebytes", "Objective-See", "Jamf", "Kandji", "Defender"]
        let appDirs = ["/Applications", "\(context.homeDirectory)/Applications"]
        for dir in appDirs {
            if let items = try? FileManager.default.contentsOfDirectory(atPath: dir) {
                for item in items where item.hasSuffix(".app") {
                    for marker in knownSecurityNames where item.localizedCaseInsensitiveContains(marker) {
                        posture.securitySoftwareIndicators.append("\(dir)/\(item)")
                    }
                }
            }
        }

        posture.notes.append("Configuration status indicates OS policy state, not complete security effectiveness.")
        report.securityPosture = posture

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        let status: ModuleStatus = errors.isEmpty ? (warnings.isEmpty ? .completed : .partial) : .partial
        return ModuleExecutionResult(module: id, status: status, durationMs: durationMs, warnings: warnings, errors: errors)
    }

    private func tryRun(_ context: InspectionContext, _ path: String, _ args: [String], _ warnings: inout [String], _ errors: inout [String]) -> CommandOutput? {
        do {
            let out = try context.runner.run(executablePath: path, arguments: args, timeoutSeconds: context.config.commandTimeoutSeconds)
            if out.timedOut { warnings.append("Timed out: \(path)") }
            return out
        } catch {
            errors.append("\(path): \(error.localizedDescription)")
            return nil
        }
    }
}
