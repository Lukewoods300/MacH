import Foundation

/// Turns collected inventory into ranked findings. Pure function of the report, so it is testable
/// without a Mac and every finding can be traced back to a collected value.
public struct FindingsAnalyzer {
    /// Newest release per macOS major version known when this build was written. mac-health never
    /// contacts Apple, so this goes stale; the finding text states the date.
    static let baselineDate = "2026-12"
    static let latestKnown: [Int: String] = [13: "13.7.8"]

    public init() {}

    public func analyze(_ report: InspectionReport) -> [Finding] {
        var findings: [Finding] = []
        findings += security(report)
        findings += operatingSystem(report)
        findings += signing(report)
        findings += persistence(report)
        findings += network(report)
        findings += storage(report)
        findings += performance(report)
        findings += diagnostics(report)
        findings += backupAndUpdates(report)
        findings += inventory(report)
        return findings.sorted { ($0.severity.rank, $0.id) < ($1.severity.rank, $1.id) }
    }

    public static func verdict(for report: InspectionReport) -> String {
        let severities = Set(report.findings.map(\.severity))
        let headline: String
        if severities.contains(.critical) {
            headline = "CRITICAL PROBLEMS"
        } else if severities.contains(.high) {
            headline = "ACTION NEEDED"
        } else if severities.contains(.medium) {
            headline = "REVIEW RECOMMENDED"
        } else {
            headline = "NO SIGNIFICANT PROBLEMS IN THE COLLECTED DATA"
        }
        let gaps = report.moduleResults.filter { $0.status == .failed || $0.status == .partial }.count
        return gaps == 0 ? headline : "\(headline) (\(gaps) collector(s) incomplete)"
    }

    private func finding(
        _ id: String, _ severity: Severity, _ module: ModuleID, _ title: String, means: String,
        evidence: String, source: String, subject: String, next: String? = nil,
        confidence: Confidence = .confirmed
    ) -> Finding {
        Finding(id: id, module: module, title: title, description: means, supportingEvidence: evidence,
                sourceCommandOrQuery: source, relevantPathOrApp: subject, confidence: confidence,
                recommendedInvestigation: next, severity: severity)
    }

    /// Long evidence lists are counted and truncated.
    private func list(_ items: [String], limit: Int = 8) -> String {
        let shown = items.prefix(limit).joined(separator: "; ")
        return items.count > limit ? "\(shown); and \(items.count - limit) more" : shown
    }

    private func security(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        let posture = report.securityPosture
        if posture.sipStatus.lowercased().contains("status: disabled") {
            out.append(finding("SEC-SIP-001", .high, .security, "System Integrity Protection (SIP) is disabled",
                               means: "Processes with root can modify protected system files.", evidence: posture.sipStatus,
                               source: "/usr/bin/csrutil status", subject: "SIP",
                               next: "Re-enable from Recovery unless it was disabled on purpose."))
        }
        if posture.gatekeeperStatus.lowercased().contains("assessments disabled") {
            out.append(finding("SEC-GK-001", .high, .security, "Gatekeeper assessments are disabled",
                               means: "Unverified applications launch without a Gatekeeper check.", evidence: posture.gatekeeperStatus,
                               source: "/usr/sbin/spctl --status", subject: "Gatekeeper", next: "Run `sudo spctl --master-enable`."))
        }
        if posture.fileVaultStatus.contains("FileVault is Off") {
            out.append(finding("SEC-FV-001", .high, .security, "FileVault disk encryption is off",
                               means: "Anyone with physical access can read the data volume.", evidence: posture.fileVaultStatus,
                               source: "/usr/bin/fdesetup status", subject: "FileVault",
                               next: "Enable in System Settings > Privacy & Security."))
        }
        if posture.firewallStatus.lowercased().contains("firewall is disabled") {
            out.append(finding("SEC-FW-001", .medium, .security, "Application firewall is disabled",
                               means: "Any process listening on a network interface accepts inbound connections from the local network.",
                               evidence: posture.firewallStatus, source: "socketfilterfw --getglobalstate", subject: "Firewall",
                               next: "Enable in System Settings > Network > Firewall."))
        }
        let sensitive = ["SystemPolicyAllFiles", "Accessibility", "ScreenCapture", "ListenEvent", "PostEvent"]
        let grants = (report.section("security.privacyGrants")?.records ?? [])
            .filter { sensitive.contains($0["Service"] ?? "") && $0["Decision"] == "allowed" }
            .map { "\($0["Client"] ?? "?") (\($0["Service"] ?? "?"))" }
        // The user and system databases can both hold the same grant.
        let unique = Array(Set(grants)).sorted()
        if !unique.isEmpty {
            out.append(finding("SEC-TCC-001", .info, .security, "Apps holding high-impact privacy permissions",
                               means: "These can read all files, control the computer, or record input or screen.",
                               evidence: list(unique, limit: 15), source: "TCC.db", subject: "Privacy grants"))
        }
        return out
    }

    private func operatingSystem(_ report: InspectionReport) -> [Finding] {
        let version = report.machineInfo.macOSVersion
        guard let major = Parsers.versionComponents(version).first, let latest = Self.latestKnown[major],
              Parsers.isVersion(version, olderThan: latest) else { return [] }
        return [finding("OS-001", .high, .hardware, "macOS \(version) is behind the last known \(major).x release, \(latest)",
                        means: "Security fixes shipped between \(version) and \(latest) are missing. As of \(Self.baselineDate), no \(major).x release newer than \(latest) was known, which suggests this major version no longer receives fixes.",
                        evidence: "installed \(version) (\(report.machineInfo.macOSBuild)); built-in baseline \(latest)",
                        source: "/usr/bin/sw_vers and mac-health's built-in baseline", subject: "macOS",
                        next: "Install \(latest), or plan an upgrade to a supported major version.")]
    }

    private func signing(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        let failed = report.signatures.filter { $0.verificationStatus == "Failed" }
        if !failed.isEmpty {
            out.append(finding("SIG-001", .high, .signing, "\(failed.count) application(s) fail code signature verification",
                               means: "Files inside the bundle differ from what the developer signed. Self-updating apps and games can cause this, and so can tampering or damage.",
                               evidence: list(failed.map { "\($0.appName): \($0.errorDetail?.split(separator: "\n").first.map(String.init) ?? "verify failed")" }),
                               source: "/usr/bin/codesign --verify", subject: list(failed.map(\.path)),
                               next: "Reinstall from the vendor if the change is unexpected."))
        }
        let unsigned = report.signatures.filter { $0.verificationStatus == "Unsigned" }
        if !unsigned.isEmpty {
            out.append(finding("SIG-002", .medium, .signing, "\(unsigned.count) unsigned application(s)",
                               means: "Their origin and integrity cannot be checked.", evidence: list(unsigned.map(\.appName)),
                               source: "/usr/bin/codesign -dv", subject: list(unsigned.map(\.path))))
        }
        let rejected = report.signatures.filter {
            $0.verificationStatus != "Failed" && $0.verificationStatus != "Unsigned"
                && !$0.notarizationStatus.contains("Accepted") && !$0.notarizationStatus.hasPrefix("unavailable")
        }
        if !rejected.isEmpty {
            out.append(finding("SIG-003", .low, .signing, "\(rejected.count) application(s) not accepted by Gatekeeper assessment",
                               means: "Typical for locally built or ad-hoc signed tools and some uninstallers; unexpected entries deserve a look.",
                               evidence: list(rejected.map { "\($0.appName) [\($0.verificationStatus)]: \($0.notarizationStatus)" }),
                               source: "/usr/sbin/spctl -a -t exec -vv", subject: list(rejected.map(\.path))))
        }
        return out
    }

    private func persistence(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        let entries = report.persistenceEntries
        let missing = entries.filter { $0.signingIdentity == "Program missing" }
        if !missing.isEmpty {
            out.append(finding("PER-001", .medium, .persistence, "\(missing.count) startup item(s) point to a program that no longer exists",
                               means: "Leftovers from removed software; launchd may retry them and log errors.",
                               evidence: list(missing.map { "\($0.label) -> \($0.program)" }),
                               source: "launchd plists", subject: list(missing.map(\.path)),
                               next: "Remove the plist after confirming the software is gone."))
        }
        let unsigned = entries.filter { $0.signingIdentity == "Unsigned" || $0.signingIdentity == "Ad-hoc" }
        if !unsigned.isEmpty {
            out.append(finding("PER-002", .medium, .persistence, "\(unsigned.count) startup item(s) run unsigned or ad-hoc signed code",
                               means: "Code that starts automatically and has no verifiable developer.",
                               evidence: list(unsigned.map { "\($0.label): \($0.program) [\($0.signingIdentity)]" }),
                               source: "/usr/bin/codesign -dvv", subject: list(unsigned.map(\.path)),
                               next: "Confirm each one is something you installed."))
        }
        let failing = entries.filter { ($0.state ?? "").contains("last exit") }
        if !failing.isEmpty {
            out.append(finding("PER-003", .low, .persistence, "\(failing.count) launch job(s) last exited with an error",
                               means: "A background job may be crashing or misconfigured. Negative values are signals.",
                               evidence: list(failing.map { "\($0.label): \($0.state ?? "")" }),
                               source: "/bin/launchctl list", subject: list(failing.map(\.path))))
        }
        return out
    }

    private func network(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        let exposed = report.networkListeners.filter { $0.proto == "TCP" && NetworkExposure.isReachable($0.address) }
        let remoteAccess = ["22": "SSH (Remote Login)", "445": "SMB File Sharing", "3283": "Apple Remote Desktop", "5900": "Screen Sharing"]
        let services = Set(exposed.map(\.port).filter { remoteAccess[$0] != nil })
        if !services.isEmpty {
            let names = services.sorted().map { "\(remoteAccess[$0] ?? "?") (TCP \($0))" }
            out.append(finding("NET-001", .medium, .network, "Remote access services are listening",
                               means: "Other hosts on the network can attempt to sign in.", evidence: list(names),
                               source: "lsof and netstat", subject: list(names),
                               next: "Turn off unused services in System Settings > General > Sharing."))
        }
        let others = exposed.filter { remoteAccess[$0.port] == nil }
        if !others.isEmpty {
            let firewallOff = report.securityPosture.firewallStatus.lowercased().contains("firewall is disabled")
            let described = Array(Set(others.map { "\($0.processName) on TCP \($0.stablePort)" })).sorted()
            let airPlay = others.contains { $0.processName.hasPrefix("ControlCe") && ($0.port == "5000" || $0.port == "7000") }
            out.append(finding("NET-002", firewallOff ? .low : .info, .network, "\(described.count) other service(s) reachable from the network",
                               means: (airPlay ? "Ports 5000 and 7000 owned by ControlCenter are the AirPlay Receiver. " : "")
                                   + (firewallOff ? "The firewall is off, so nothing filters these." : "The firewall is on."),
                               evidence: list(described, limit: 12), source: "lsof and netstat", subject: "listening sockets"))
        }
        return out
    }

    private func storage(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        for drive in report.section("storage.drives")?.records ?? [] {
            let smart = drive["SMART status"] ?? ""
            if !smart.isEmpty && smart != "Verified" && smart != "Not Supported" {
                out.append(finding("STO-001", .critical, .storage, "Drive SMART status is \(smart)",
                                   means: "The drive reports a hardware problem and may lose data.",
                                   evidence: "\(drive["Model"] ?? "drive"): \(smart)", source: "system_profiler",
                                   subject: drive["Model"] ?? "drive", next: "Back up now and have the drive serviced."))
            }
        }
        for volume in report.section("storage.volumes")?.records ?? [] {
            guard volume["Internal"] == "yes" || volume["Mount point"] == "/System/Volumes/Data",
                  let free = Int(volume["Free (%)"] ?? ""), free < 15 else { continue }
            let severity: Severity = free < 5 ? .critical : (free < 10 ? .high : .medium)
            let mount = volume["Mount point"] ?? "?"
            out.append(finding("STO-002-\(mount)", severity, .storage, "Low free space: \(free)% on \(mount)",
                               means: "macOS needs free space for swap, updates and caches.",
                               evidence: "\(volume["Free"] ?? "?") free of \(volume["Size"] ?? "?")",
                               source: "URL volume resource values", subject: mount, next: "See the disk usage section."))
        }
        for property in report.section("storage.battery")?.records ?? [] where property["Property"] == "Condition" {
            let value = property["Value"] ?? ""
            if value != "Good" && value != "Normal" && !value.isEmpty {
                out.append(finding("STO-003", .medium, .storage, "Battery condition: \(value)",
                                   means: "macOS considers the battery degraded.", evidence: value,
                                   source: "system_profiler SPPowerDataType", subject: "Battery"))
            }
        }
        return out
    }

    private func performance(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        for row in report.section("performance.vitals")?.records ?? [] {
            let metric = row["Metric"] ?? ""
            let value = row["Value"] ?? ""
            if metric == "Memory pressure level" && (value == "warning" || value == "critical") {
                out.append(finding("PRF-001", value == "critical" ? .high : .medium, .performance, "Memory pressure is \(value)",
                                   means: "The system is short of RAM right now.", evidence: value,
                                   source: "sysctl kern.memorystatus_vm_pressure_level", subject: "Memory",
                                   next: "See top processes by memory."))
            }
            if metric == "Swap usage", let used = swapUsedMB(value), used > 4096 {
                out.append(finding("PRF-002", .low, .performance, "Heavy swap use",
                                   means: "Memory demand has exceeded RAM at some point since boot.", evidence: value,
                                   source: "sysctl vm.swapusage", subject: "Swap"))
            }
            if metric.hasPrefix("Thermal"), let range = value.range(of: "CPU_Speed_Limit\\s*=\\s*\\d+", options: .regularExpression),
               let limit = Int(value[range].filter(\.isNumber)), limit < 100 {
                out.append(finding("PRF-003", .medium, .performance, "CPU is being thermally throttled to \(limit)%",
                                   means: "Performance is reduced to shed heat.", evidence: value,
                                   source: "pmset -g therm", subject: "CPU"))
            }
        }
        return out
    }

    private func swapUsedMB(_ text: String) -> Double? {
        guard let range = text.range(of: "used\\s*=\\s*[0-9.]+M", options: .regularExpression) else { return nil }
        return Double(text[range].filter { $0.isNumber || $0 == "." })
    }

    private func diagnostics(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        let rows = report.section("diagnostics.reports")?.records ?? []
        let panics = rows.filter { $0["Kind"] == "kernel panic" }
        if !panics.isEmpty {
            let total = panics.compactMap { Int($0["Count"] ?? "") }.reduce(0, +)
            out.append(finding("LOG-001", .high, .diagnostics, "\(total) kernel panic report(s) in the last 30 days",
                               means: "The whole system crashed. Causes include faulty hardware, drivers and kernel extensions.",
                               evidence: list(panics.map { "\($0["Most recent"] ?? "?"): \($0["Latest failure signature"] ?? "-")" }),
                               source: "DiagnosticReports", subject: "kernel",
                               next: "Check third-party kernel extensions and attached peripherals."))
        }
        let repeated = rows.filter { $0["Kind"] != "kernel panic" && (Int($0["Count"] ?? "") ?? 0) >= 3 }
        if !repeated.isEmpty {
            out.append(finding("LOG-002", .medium, .diagnostics, "\(repeated.count) process(es) with repeated failure reports",
                               means: "Three or more reports of the same kind within 30 days.",
                               evidence: list(repeated.map { "\($0["Process"] ?? "?"): \($0["Count"] ?? "?") x \($0["Kind"] ?? "?"), \($0["Latest failure signature"] ?? "-")" }),
                               source: "DiagnosticReports", subject: list(repeated.map { $0["Process"] ?? "?" })))
        }
        return out
    }

    private func backupAndUpdates(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        for row in report.section("backup.timeMachine")?.records ?? [] {
            if row["Property"] == "Destinations" && row["Value"] == "none configured" {
                out.append(finding("BAK-001", .medium, .backup, "Time Machine has no backup destination",
                                   means: "No Time Machine backup exists. Other backup software is not detected.",
                                   evidence: "No destinations configured", source: "tmutil destinationinfo", subject: "Time Machine",
                                   next: "Confirm some other backup covers this machine."))
            }
        }
        for row in report.section("updates.settings")?.records ?? [] {
            let setting = row["Setting"] ?? ""
            let value = row["Value"] ?? ""
            if setting == "Updates pending at last check" && value != "none" {
                out.append(finding("UPD-001", .medium, .backup, "Software updates are waiting to be installed",
                                   means: "Based on the last cached check.", evidence: value,
                                   source: "com.apple.SoftwareUpdate.plist", subject: "Software Update"))
            }
            let watched = ["Check for updates automatically": "UPD-002",
                           "Install security responses automatically": "UPD-003",
                           "Install XProtect and config data automatically": "UPD-004"]
            if value == "no", let id = watched[setting] {
                out.append(finding(id, .medium, .backup, "Automatic setting is off: \(setting)",
                                   means: "Security content can fall behind without notice.", evidence: "\(setting) = no",
                                   source: "com.apple.SoftwareUpdate.plist", subject: "Software Update"))
            }
        }
        return out
    }

    private func inventory(_ report: InspectionReport) -> [Finding] {
        var out: [Finding] = []
        let rosetta = report.applications.filter { ($0.architecture ?? "").contains("Rosetta") }
        if !rosetta.isEmpty {
            out.append(finding("APP-001", .info, .applications, "\(rosetta.count) Intel-only application(s)",
                               means: "These run through Rosetta 2 translation on Apple silicon.",
                               evidence: list(rosetta.map(\.name), limit: 15), source: "Mach-O headers", subject: "applications"))
        }
        let duplicates = Array(Set(report.applications.filter(\.isDuplicateName).map(\.name))).sorted()
        if !duplicates.isEmpty {
            out.append(finding("APP-DUP-001", .info, .applications, "Multiple copies of application names detected",
                               means: "Duplicate installs may be intentional.", evidence: list(duplicates),
                               source: "Info.plist scan", subject: list(duplicates)))
        }
        let broad = Array(Set(report.browserExtensions.filter { ($0.permissions ?? "").hasPrefix("ALL SITES") }.map(\.name))).sorted()
        if !broad.isEmpty {
            out.append(finding("EXT-001", .info, .browserExtensions, "\(broad.count) browser extension(s) can read every site",
                               means: "They can see and change page content, including signed-in sessions.",
                               evidence: list(broad, limit: 15), source: "extension manifests", subject: "browser extensions"))
        }
        let broken = report.moduleResults.filter { $0.status == .failed }
        if !broken.isEmpty {
            out.append(finding("RUN-001", .low, .hardware, "\(broken.count) collector(s) failed",
                               means: "Their sections are missing, so absence of a problem there means nothing.",
                               evidence: list(broken.map { "\($0.module.rawValue): \($0.errors.first ?? "failed")" }),
                               source: "mac-health", subject: "coverage"))
        }
        return out
    }
}

public enum NetworkExposure {
    /// True when the bound address accepts connections from other hosts.
    public static func isReachable(_ address: String) -> Bool {
        let bare = address.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return !(bare.hasPrefix("127.") || bare == "::1" || bare == "localhost" || bare.hasPrefix("fe80::1%lo"))
    }
}
