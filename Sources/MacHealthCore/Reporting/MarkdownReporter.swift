import Foundation

public struct MarkdownReporter {
    public init() {}

    public func render(report: InspectionReport) -> String {
        var lines: [String] = []
        lines.append("# macOS System Health Report")
        lines.append("")
        lines.append("- **Generated At:** `\(report.generatedAt)`")
        lines.append("- **Report Mode:** `\(report.mode)`")
        lines.append("- **Tool Version:** `\(report.toolVersion)`")
        lines.append("- **Notice:** This report reflects point-in-time, unprivileged, read-only inspection. It does **not** certify that the machine is malware-free or completely secure.")
        lines.append("")

        // 1. Executive Summary
        lines.append("## 1. Executive Summary")
        let completed = report.moduleResults.filter { $0.status == .completed }.count
        let partial = report.moduleResults.filter { $0.status == .partial }.count
        let skipped = report.moduleResults.filter { $0.status == .skipped }.count
        let failed = report.moduleResults.filter { $0.status == .failed }.count
        lines.append("- **Module Status:** \(completed) completed, \(partial) partial, \(skipped) skipped, \(failed) failed")
        lines.append("- **Discovered Applications:** \(report.applications.count)")
        lines.append("- **Persistence Entries:** \(report.persistenceEntries.count)")
        lines.append("- **Listening Sockets (unprivileged):** \(report.networkListeners.count)")
        lines.append("- **Findings Recorded:** \(report.findings.count)")
        lines.append("")
        lines.append("| Module | Status | Duration (ms) | Notes |")
        lines.append("| :--- | :--- | ---: | :--- |")
        for res in report.moduleResults {
            let note = (res.errors + res.warnings).first ?? "OK"
            lines.append("| \(res.module.displayName) | `\(res.status.rawValue)` | \(res.durationMs) | \(note) |")
        }
        lines.append("")

        // 2. Hardware and Operating System
        lines.append("## 2. Hardware and Operating System")
        let m = report.machineInfo
        lines.append("- **Mac Model:** \(m.modelIdentifier)")
        lines.append("- **Processor:** \(m.chipOrProcessor)")
        lines.append("- **Architecture:** \(m.architecture) (\(m.cpuCoreCount))")
        lines.append("- **Physical Memory:** \(m.physicalMemory)")
        lines.append("- **macOS Version:** \(m.macOSVersion) (Build \(m.macOSBuild))")
        lines.append("- **Darwin Kernel:** \(m.darwinKernel)")
        lines.append("- **Uptime:** \(m.uptime)")
        lines.append("- **Boot Volume:** `\(m.bootVolume)`")
        lines.append("- **osquery Available:** \(m.osqueryAvailable ? "Yes" : "No (native fallback used)")")
        lines.append("")

        // 3. Security Posture
        lines.append("## 3. Security Posture")
        let sec = report.securityPosture
        lines.append("- **System Integrity Protection (SIP):** `\(sec.sipStatus)`")
        lines.append("- **Gatekeeper:** `\(sec.gatekeeperStatus)`")
        lines.append("- **FileVault:** `\(sec.fileVaultStatus)`")
        lines.append("- **macOS Firewall:** `\(sec.firewallStatus)`")
        if !sec.securitySoftwareIndicators.isEmpty {
            lines.append("- **Security Software Indicators:** \(sec.securitySoftwareIndicators.joined(separator: ", "))")
        }
        if !sec.softwareUpdateHistory.isEmpty {
            lines.append("- **Recent Software Update History (sample):**")
            for entry in sec.softwareUpdateHistory.prefix(5) {
                lines.append("  - `\(entry)`")
            }
        }
        lines.append("")

        // 4. Installed Applications
        lines.append("## 4. Installed Applications")
        if report.applications.isEmpty {
            lines.append("_No applications recorded._")
        } else {
            lines.append("| Name | Bundle ID | Version | Scope | Path |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for app in report.applications {
                let dupTag = app.isDuplicateName ? " (dup)" : ""
                lines.append("| \(app.name)\(dupTag) | `\(app.bundleIdentifier)` | `\(app.version)` | \(app.scope) | `\(app.path)` |")
            }
        }
        lines.append("")

        // 5. Code Signing and Notarization
        lines.append("## 5. Code Signing and Notarization")
        if report.signatures.isEmpty {
            lines.append("_No non-Apple application signatures inspected._")
        } else {
            lines.append("| Application | Status | Team ID | Authority | Notarization |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for sig in report.signatures {
                lines.append("| \(sig.appName) | `\(sig.verificationStatus)` | `\(sig.teamIdentifier)` | \(sig.signingAuthority) | \(sig.notarizationStatus) |")
            }
        }
        lines.append("")

        // 6. Persistence and Startup Items
        lines.append("## 6. Persistence and Startup Items")
        if report.persistenceEntries.isEmpty {
            lines.append("_No persistence entries recorded._")
        } else {
            lines.append("| Label | Scope | Kind | RunAtLoad | Signing | Path |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for p in report.persistenceEntries {
                lines.append("| `\(p.label)` | \(p.scope) | \(p.kind) | `\(p.runAtLoad)` | \(p.signingIdentity) | `\(p.path)` |")
            }
        }
        lines.append("")

        // 7. Listening Ports and Network Exposure
        lines.append("## 7. Listening Ports and Network Exposure")
        if report.networkListeners.isEmpty {
            lines.append("_No listening sockets visible under current user privileges._")
        } else {
            lines.append("| Protocol | Address | Port | Process | PID |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for n in report.networkListeners {
                lines.append("| \(n.proto) | `\(n.address)` | `\(n.port)` | \(n.processName) | `\(n.pid)` |")
            }
        }
        lines.append("")

        // 8. Development Environment
        lines.append("## 8. Development Environment")
        if report.devTools.isEmpty {
            lines.append("_No development tools detected._")
        } else {
            for tool in report.devTools {
                lines.append("- **\(tool.name):** `\(tool.version)` (`\(tool.path)`)")
                for detail in tool.details {
                    lines.append("  - \(detail)")
                }
            }
        }
        lines.append("")

        // 9. Browser Extensions
        lines.append("## 9. Browser Extensions")
        if report.browserExtensions.isEmpty {
            lines.append("_No accessible browser extensions found._")
        } else {
            lines.append("| Browser | Profile | Name | Extension ID | Version |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for ext in report.browserExtensions {
                lines.append("| \(ext.browser) | \(ext.profile) | \(ext.name) | `\(ext.extensionId)` | `\(ext.version)` |")
            }
        }
        lines.append("")

        // 10. Disk Usage and Potential Leftovers
        lines.append("## 10. Disk Usage and Potential Leftovers")
        let fi = report.fileInventory
        if !fi.largestDirectories.isEmpty {
            lines.append("### Scoped Directory Sizes")
            for dir in fi.largestDirectories {
                lines.append("- `\(dir.path)` — \(formatBytes(dir.sizeBytes))")
            }
        }
        if !fi.largeFiles.isEmpty {
            lines.append("### Large Files")
            for f in fi.largeFiles {
                lines.append("- `\(f.path)` — \(formatBytes(f.sizeBytes))")
            }
        }
        if !fi.potentialLeftovers.isEmpty {
            lines.append("### Potential Application Leftovers (Heuristic)")
            for item in fi.potentialLeftovers {
                lines.append("- `\(item)`")
            }
        }
        lines.append("")

        // 11. Targeted File Hashes
        lines.append("## 11. Targeted File Hashes")
        let th = report.targetedHashes
        lines.append("- **Target Directory:** `\(th.targetDirectory.isEmpty ? "Not configured" : th.targetDirectory)`")
        if th.entries.isEmpty {
            lines.append("_No files hashed._")
        } else {
            lines.append("| Filename | Size (bytes) | Modified | SHA-256 |")
            lines.append("| :--- | ---: | :--- | :--- |")
            for entry in th.entries {
                lines.append("| \(entry.filename) | \(entry.sizeBytes) | `\(entry.modifiedAt)` | `\(entry.sha256)` |")
            }
        }
        lines.append("")

        // 12. Findings and Recommendations
        lines.append("## 12. Findings and Recommendations")
        if report.findings.isEmpty {
            lines.append("_No notable findings flagged._")
        } else {
            for f in report.findings {
                lines.append("### [\(f.confidence.rawValue)] \(f.id): \(f.title)")
                lines.append("- **Description:** \(f.description)")
                lines.append("- **Supporting Evidence:** `\(f.supportingEvidence)`")
                lines.append("- **Source:** `\(f.sourceCommandOrQuery)`")
                lines.append("- **Path / App:** `\(f.relevantPathOrApp)`")
                if let rec = f.recommendedInvestigation {
                    lines.append("- **Recommended Investigation:** \(rec)")
                }
                lines.append("")
            }
        }

        // 13. Inspection Limitations
        lines.append("## 13. Inspection Limitations")
        let allIssues = report.moduleResults.flatMap { res in
            (res.warnings + res.errors).map { "[\(res.module.rawValue)] \($0)" }
        }
        if allIssues.isEmpty {
            lines.append("- All selected modules completed without warnings.")
        } else {
            for issue in allIssues {
                lines.append("- \(issue)")
            }
        }
        lines.append("")

        // 14. Raw Evidence Appendix
        lines.append("## 14. Raw Evidence Appendix")
        if report.rawEvidence.isEmpty {
            lines.append("_No raw evidence blocks attached._")
        } else {
            for (key, val) in report.rawEvidence.sorted(by: { $0.key < $1.key }) {
                lines.append("### \(key)")
                lines.append("```text")
                lines.append(val)
                lines.append("```")
            }
        }

        return lines.joined(separator: "\n")
    }

    private func formatBytes(_ bytes: Int64) -> String {
        let mb = Double(bytes) / (1024.0 * 1024.0)
        if mb >= 1024.0 {
            return String(format: "%.2f GB", mb / 1024.0)
        }
        return String(format: "%.1f MB", mb)
    }
}
