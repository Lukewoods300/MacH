import Foundation

public struct PersistenceModule: InspectionModule {
    public let id: ModuleID = .persistence
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let errors: [String] = []
        var entries: [PersistenceEntry] = []

        let fm = FileManager.default
        let locations: [(path: String, scope: String, kind: String)] = [
            ("\(context.homeDirectory)/Library/LaunchAgents", "User", "LaunchAgent"),
            ("/Library/LaunchAgents", "System", "LaunchAgent"),
            ("/Library/LaunchDaemons", "System", "LaunchDaemon"),
            ("/Library/PrivilegedHelperTools", "System", "PrivilegedHelper")
        ]

        for loc in locations {
            guard fm.fileExists(atPath: loc.path) else { continue }
            guard let items = try? fm.contentsOfDirectory(atPath: loc.path) else {
                warnings.append("Permission denied or unable to list: \(loc.path)")
                continue
            }

            for item in items {
                let fullPath = "\(loc.path)/\(item)"
                if loc.kind == "PrivilegedHelper" {
                    let signId = lookupCodesignAuthority(context: context, path: fullPath)
                    entries.append(PersistenceEntry(
                        label: item,
                        scope: loc.scope,
                        kind: loc.kind,
                        program: fullPath,
                        programArguments: [],
                        runAtLoad: "System-managed",
                        path: fullPath,
                        signingIdentity: signId
                    ))
                    continue
                }

                guard item.hasSuffix(".plist") else { continue }
                if let data = fm.contents(atPath: fullPath),
                   let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
                    let label = (plist["Label"] as? String) ?? item
                    let program = (plist["Program"] as? String) ?? ""
                    let args = (plist["ProgramArguments"] as? [String]) ?? []
                    let execPath = !program.isEmpty ? program : (args.first ?? "Unknown")
                    let runAtLoad = (plist["RunAtLoad"] as? Bool).map { $0 ? "true" : "false" } ?? "unspecified"
                    let signId = execPath != "Unknown" && fm.fileExists(atPath: execPath)
                        ? lookupCodesignAuthority(context: context, path: execPath)
                        : "Unavailable"

                    entries.append(PersistenceEntry(
                        label: label,
                        scope: loc.scope,
                        kind: loc.kind,
                        program: execPath,
                        programArguments: Array(args.prefix(8)),
                        runAtLoad: runAtLoad,
                        path: fullPath,
                        signingIdentity: signId
                    ))
                } else {
                    warnings.append("Unable to parse plist (may require elevated permissions): \(fullPath)")
                }
            }
        }

        // Supplement with osquery startup_items when available
        if report.machineInfo.osqueryAvailable || context.runner.executableExists("/usr/local/bin/osqueryi") {
            do {
                let out = try context.runner.runOsquery(queryID: .startupItems, timeoutSeconds: context.config.commandTimeoutSeconds)
                if out.exitCode == 0, let data = out.stdout.data(using: .utf8),
                   let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
                    for row in rows {
                        let name = (row["name"] as? String) ?? "Unknown"
                        let path = (row["path"] as? String) ?? ""
                        let type = (row["type"] as? String) ?? "LoginItem"
                        let scope = path.hasPrefix(context.homeDirectory) ? "User" : "System"
                        // Avoid duplicating plist entries already scanned
                        if !entries.contains(where: { $0.path == path }) {
                            entries.append(PersistenceEntry(
                                label: name,
                                scope: scope,
                                kind: type,
                                program: path,
                                programArguments: [],
                                runAtLoad: "true",
                                path: path,
                                signingIdentity: "Unavailable"
                            ))
                        }
                    }
                }
            } catch {
                warnings.append("osquery startup_items query unavailable.")
            }
        }

        report.persistenceEntries = entries.sorted { $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending }
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: errors.isEmpty ? (warnings.isEmpty ? .completed : .partial) : .partial, durationMs: durationMs, warnings: warnings, errors: errors)
    }

    private func lookupCodesignAuthority(context: InspectionContext, path: String) -> String {
        guard let out = try? context.runner.run(executablePath: "/usr/bin/codesign", arguments: ["-dv", path], timeoutSeconds: 2.0) else {
            return "Unavailable"
        }
        let combined = out.stderr + "\n" + out.stdout
        for line in combined.split(separator: "\n") {
            if line.hasPrefix("Authority=") {
                return String(line.dropFirst("Authority=".count))
            }
        }
        return combined.contains("Signature=adhoc") ? "Ad-hoc" : "Unsigned/Unavailable"
    }
}
