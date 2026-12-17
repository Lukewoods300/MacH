import Foundation

public struct BackupModule: InspectionModule {
    public let id: ModuleID = .backup
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let probe = Probe(context: context)

        report.sections.append(timeMachine(probe, warnings: &warnings))
        report.sections.append(updateSettings())

        let history = probe.run("/usr/sbin/softwareupdate", ["--history"], timeout: 15)
        let updates = Parsers.updateHistory(history.output ?? "")
        report.securityPosture.softwareUpdateHistory = updates.prefix(15).map {
            [$0.name, $0.version, $0.date].joined(separator: "  ")
        }
        report.sections.append(DataSection(
            key: "updates.history", module: id, title: "Software Update history, newest first",
            columns: ["Name", "Version", "Installed"],
            rows: updates.prefix(12).map { [$0.name, $0.version, $0.date] },
            sources: [history.command], unavailableReason: history.reason,
            notes: updates.count > 12 ? ["\(updates.count) entries in total; newest 12 shown."] : []))
        report.sections.append(installHistory())

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    private func timeMachine(_ probe: Probe, warnings: inout [String]) -> DataSection {
        var rows: [[String]] = []
        let destinations = probe.run("/usr/bin/tmutil", ["destinationinfo"], acceptNonZero: true)
        if let output = destinations.output {
            if output.contains("No destinations configured") {
                rows.append(["Destinations", "none configured"])
            } else {
                let kinds = output.split(separator: "\n")
                    .filter { $0.hasPrefix("Kind") }
                    .map { $0.components(separatedBy: ":").last?.trimmingCharacters(in: .whitespaces) ?? "?" }
                rows.append(["Destinations", kinds.isEmpty ? output : "\(kinds.count) (\(kinds.joined(separator: ", ")))"])
            }
        } else {
            rows.append(["Destinations", "unavailable: \(destinations.reason ?? "no output")"])
            warnings.append("Time Machine destinations unavailable: \(destinations.reason ?? "no output")")
        }

        let latest = probe.run("/usr/bin/tmutil", ["latestbackup"])
        let latestName = latest.output?.split(separator: "/").last.map(String.init)
        rows.append(["Latest completed backup",
                     latestName ?? "unavailable: \(latest.reason ?? "none reported") (may need Full Disk Access)"])

        let snapshots = probe.run("/usr/bin/tmutil", ["listlocalsnapshots", "/"])
        if let output = snapshots.output {
            let names = output.split(separator: "\n").filter { $0.hasPrefix("com.apple.") }.map(String.init).sorted()
            rows.append(["Local APFS snapshots", names.isEmpty ? "0" : "\(names.count); oldest \(names[0]); newest \(names[names.count - 1])"])
        } else {
            rows.append(["Local APFS snapshots", "unavailable: \(snapshots.reason ?? "no output")"])
        }
        return DataSection(key: "backup.timeMachine", module: id, title: "Time Machine",
                           columns: ["Property", "Value"], rows: rows,
                           sources: [destinations.command, latest.command, snapshots.command],
                           notes: ["Destination names are withheld. Other backup software is not detected."])
    }

    private func updateSettings() -> DataSection {
        let path = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
        guard let plist = PlistFile.dictionary(at: path) else {
            return DataSection(key: "updates.settings", module: id, title: "Software Update settings",
                               columns: ["Setting", "Value"], sources: [path], unavailableReason: "preference file not readable")
        }
        var rows: [[String]] = []
        for (key, label) in [("AutomaticCheckEnabled", "Check for updates automatically"),
                             ("AutomaticDownload", "Download updates automatically"),
                             ("AutomaticallyInstallMacOSUpdates", "Install macOS updates automatically"),
                             ("CriticalUpdateInstall", "Install security responses automatically"),
                             ("ConfigDataInstall", "Install XProtect and config data automatically")] {
            rows.append([label, (plist[key] as? Bool).map(Format.yesNo) ?? "not set (system default)"])
        }
        if let date = plist["LastSuccessfulDate"] as? Date {
            rows.append(["Last successful update check", Timestamps.string(from: date)])
        }
        let pending = (plist["RecommendedUpdates"] as? [[String: Any]]) ?? []
        let names = pending.compactMap { entry -> String? in
            guard let name = entry["Display Name"] as? String else { return nil }
            let version = (entry["Display Version"] as? String) ?? ""
            return version.isEmpty || name.contains(version) ? name : "\(name) \(version)"
        }.sorted()
        rows.append(["Updates pending at last check", names.isEmpty ? "none" : names.joined(separator: "; ")])
        return DataSection(key: "updates.settings", module: id, title: "Software Update settings",
                           columns: ["Setting", "Value"], rows: rows, sources: [path],
                           notes: ["Cached result of the last check; mac-health does not contact Apple."])
    }

    private func installHistory() -> DataSection {
        let path = "/Library/Receipts/InstallHistory.plist"
        var rows: [[String]] = []
        var reason: String? = nil
        if let data = FileManager.default.contents(atPath: path),
           let list = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [[String: Any]] {
            let sorted = list.sorted {
                (($0["date"] as? Date) ?? .distantPast) > (($1["date"] as? Date) ?? .distantPast)
            }
            rows = sorted.prefix(15).map { entry in
                [(entry["displayName"] as? String) ?? "-",
                 (entry["displayVersion"] as? String) ?? "",
                 (entry["date"] as? Date).map { Timestamps.string(from: $0) } ?? "-",
                 (entry["processName"] as? String) ?? "-"]
            }
        } else {
            reason = "install history not readable"
        }
        return DataSection(key: "updates.installHistory", module: id, title: "Most recent installations",
                           columns: ["Name", "Version", "Installed", "Installed by"], rows: rows,
                           sources: [path], unavailableReason: reason)
    }
}
