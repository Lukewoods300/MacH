import Foundation

public struct SecurityPostureModule: InspectionModule {
    public let id: ModuleID = .security
    public init() {}

    private static let knownSecurityNames = [
        "CrowdStrike", "Falcon", "SentinelOne", "Little Snitch", "LuLu", "BlockBlock", "KnockKnock",
        "Malwarebytes", "Objective-See", "Jamf", "Kandji", "Defender"
    ]

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let probe = Probe(context: context)
        var posture = SecurityPosture()
        var rows: [[String]] = []
        var sources: [String] = []

        /// Records one setting, keeping the failure reason as the value when it cannot be read.
        func setting(_ name: String, _ path: String, _ args: [String]) -> String {
            let result = probe.run(path, args, acceptNonZero: true)
            sources.append(result.command)
            let value: String
            if let output = result.output, !output.isEmpty {
                value = output.replacingOccurrences(of: "\n", with: "; ")
            } else {
                value = "unavailable: \(result.reason ?? "no output")"
                warnings.append("\(name) unavailable: \(result.reason ?? "no output")")
            }
            rows.append([name, value])
            return value
        }

        posture.sipStatus = setting("System Integrity Protection", "/usr/bin/csrutil", ["status"])
        _ = setting("Authenticated root volume", "/usr/bin/csrutil", ["authenticated-root", "status"])
        posture.gatekeeperStatus = setting("Gatekeeper", "/usr/sbin/spctl", ["--status"])
        posture.fileVaultStatus = setting("FileVault", "/usr/bin/fdesetup", ["status"])
        let firewall = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        posture.firewallStatus = setting("Application firewall", firewall, ["--getglobalstate"])
        _ = setting("Firewall stealth mode", firewall, ["--getstealthmode"])
        _ = setting("Firewall block-all", firewall, ["--getblockall"])
        _ = setting("MDM enrollment", "/usr/bin/profiles", ["status", "-type", "enrollment"])

        let coreServices = "/Library/Apple/System/Library/CoreServices"
        for (name, bundle) in [("XProtect definitions", "XProtect.bundle"), ("XProtect Remediator", "XProtect.app"), ("Malware Removal Tool", "MRT.app")] {
            let path = "\(coreServices)/\(bundle)/Contents/Info.plist"
            let version = PlistFile.dictionary(at: path)?["CFBundleShortVersionString"] as? String
            rows.append([name, version.map { "version \($0)" } ?? "unavailable: \(bundle) not readable"])
            sources.append(path)
        }

        let groups = probe.run("/usr/bin/id", ["-Gn"])
        if let output = groups.output {
            let isAdmin = output.split(separator: " ").contains("admin")
            rows.append(["Current account is an administrator", Format.yesNo(isAdmin)])
            sources.append(groups.command)
        }

        let fm = FileManager.default
        for dir in ["/Applications", "\(context.homeDirectory)/Applications"] {
            for item in ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted() where item.hasSuffix(".app") {
                if Self.knownSecurityNames.contains(where: { item.localizedCaseInsensitiveContains($0) }) {
                    posture.securitySoftwareIndicators.append("\(dir)/\(item)")
                }
            }
        }

        posture.notes.append("Configuration status indicates OS policy state, not complete security effectiveness.")
        report.securityPosture = posture
        report.sections.append(DataSection(key: "security.settings", module: id, title: "Security settings",
                                           columns: ["Setting", "State"], rows: rows, sources: sources))
        report.sections.append(systemExtensions(probe))
        report.sections.append(kernelExtensions(probe))
        report.sections.append(privacyGrants(context, probe))

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    private func systemExtensions(_ probe: Probe) -> DataSection {
        let result = probe.run("/usr/bin/systemextensionsctl", ["list"])
        var rows: [[String]] = []
        for line in (result.output ?? "").split(separator: "\n") {
            let columns = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            // enabled, active, teamID, bundleID (version), name, [state]
            guard columns.count >= 6, columns[0] != "enabled" else { continue }
            rows.append([columns[4], columns[3], columns[2], columns[5]])
        }
        return DataSection(key: "security.systemExtensions", module: id, title: "System extensions",
                           columns: ["Name", "Bundle ID (version)", "Team ID", "State"], rows: Format.sortRows(rows),
                           sources: [result.command], unavailableReason: result.reason)
    }

    private func kernelExtensions(_ probe: Probe) -> DataSection {
        let result = probe.run("/usr/bin/kmutil", ["showloaded", "--list-only"], timeout: 15)
        var rows: [[String]] = []
        for line in (result.output ?? "").split(separator: "\n") {
            let columns = line.split(separator: " ").map(String.init)
            // Index Refs Address Size Wired Name (Version) ...
            guard columns.count >= 7, let name = columns.first(where: { $0.contains(".") && !$0.hasPrefix("0x") }),
                  !name.hasPrefix("com.apple."), let index = columns.firstIndex(of: name), index + 1 < columns.count else { continue }
            rows.append([name, columns[index + 1].trimmingCharacters(in: CharacterSet(charactersIn: "()"))])
        }
        return DataSection(key: "security.kexts", module: id, title: "Loaded third-party kernel extensions",
                           columns: ["Bundle ID", "Version"], rows: Format.sortRows(rows),
                           sources: [result.command], unavailableReason: result.reason,
                           notes: ["Apple kernel extensions are omitted."])
    }

    private func privacyGrants(_ context: InspectionContext, _ probe: Probe) -> DataSection {
        let query = "SELECT service, client, auth_value FROM access ORDER BY service, client;"
        var rows: [[String]] = []
        var sources: [String] = []
        var failures: [String] = []
        for (scope, path) in [
            ("user", "\(context.homeDirectory)/Library/Application Support/com.apple.TCC/TCC.db"),
            ("system", "/Library/Application Support/com.apple.TCC/TCC.db")
        ] {
            let result = probe.run("/usr/bin/sqlite3", ["-readonly", path, query])
            sources.append("sqlite3 -readonly <\(scope) TCC.db>")
            guard let output = result.output else {
                failures.append("\(scope) database: \(result.reason ?? "unreadable")")
                continue
            }
            for line in output.split(separator: "\n") {
                let columns = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
                guard columns.count == 3 else { continue }
                let decision = ["0": "denied", "2": "allowed", "3": "limited"][columns[2]] ?? "value \(columns[2])"
                rows.append([columns[0].replacingOccurrences(of: "kTCCService", with: ""), columns[1], decision, scope])
            }
        }
        let reason = rows.isEmpty && !failures.isEmpty
            ? "reading TCC grants requires Full Disk Access for the app running mac-health (\(failures.joined(separator: "; ")))"
            : nil
        return DataSection(key: "security.privacyGrants", module: id, title: "Privacy (TCC) grants",
                           columns: ["Service", "Client", "Decision", "Database"], rows: Format.sortRows(rows),
                           sources: sources, unavailableReason: reason,
                           notes: reason == nil ? failures : [])
    }
}
