import Foundation

public struct PersistenceModule: InspectionModule {
    public let id: ModuleID = .persistence
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        var entries: [PersistenceEntry] = []
        let probe = Probe(context: context)
        let fm = FileManager.default

        let loaded = probe.run("/bin/launchctl", ["list"])
        let jobs = Parsers.launchctlList(loaded.output ?? "")
        var disabled = Set<String>()
        for domain in ["gui/\(getuid())", "system"] {
            disabled.formUnion(Parsers.disabledLabels(probe.run("/bin/launchctl", ["print-disabled", domain]).output ?? ""))
        }

        let locations: [(path: String, scope: String, kind: String)] = [
            ("\(context.homeDirectory)/Library/LaunchAgents", "User", "LaunchAgent"),
            ("/Library/LaunchAgents", "System", "LaunchAgent"),
            ("/Library/LaunchDaemons", "System", "LaunchDaemon"),
            ("/Library/PrivilegedHelperTools", "System", "PrivilegedHelper")
        ]

        for location in locations {
            guard fm.fileExists(atPath: location.path) else { continue }
            guard let items = try? fm.contentsOfDirectory(atPath: location.path) else {
                warnings.append("Permission denied or unable to list: \(location.path)")
                continue
            }
            for item in items.sorted() where !item.hasPrefix(".") {
                let fullPath = "\(location.path)/\(item)"
                if location.kind == "PrivilegedHelper" {
                    entries.append(PersistenceEntry(
                        label: item, scope: location.scope, kind: location.kind, program: fullPath, programArguments: [],
                        runAtLoad: "System-managed", path: fullPath, signingIdentity: signer(probe, fullPath),
                        state: nil, trigger: "On demand"
                    ))
                    continue
                }
                guard item.hasSuffix(".plist") else { continue }
                guard let plist = PlistFile.dictionary(at: fullPath) else {
                    warnings.append("Unable to read or parse plist: \(fullPath)")
                    continue
                }
                let label = (plist["Label"] as? String) ?? String(item.dropLast(".plist".count))
                let program = (plist["Program"] as? String) ?? ""
                let arguments = (plist["ProgramArguments"] as? [String]) ?? []
                let executable = !program.isEmpty ? program : (arguments.first ?? "")

                let identity: String
                if executable.isEmpty {
                    identity = "No program declared"
                } else if !executable.hasPrefix("/") {
                    identity = "Relative program path"
                } else if !fm.fileExists(atPath: executable) {
                    identity = "Program missing"
                } else {
                    identity = signer(probe, executable)
                }

                var states: [String] = []
                if disabled.contains(label) { states.append("disabled") }
                if let job = jobs[label] {
                    states.append(job.pid == "-" ? "loaded" : "running")
                    if job.status != "0" && job.status != "-" { states.append("last exit \(job.status)") }
                } else if location.kind == "LaunchAgent" && loaded.output != nil {
                    states.append("not loaded")
                }

                var triggers: [String] = []
                if (plist["RunAtLoad"] as? Bool) == true { triggers.append("at load") }
                if let keepAlive = plist["KeepAlive"], (keepAlive as? Bool) != false { triggers.append("keep alive") }
                if let interval = plist["StartInterval"] as? Int { triggers.append("every \(interval) s") }
                if plist["StartCalendarInterval"] != nil { triggers.append("calendar") }
                if plist["WatchPaths"] != nil || plist["QueueDirectories"] != nil { triggers.append("path watch") }
                if plist["MachServices"] != nil || plist["Sockets"] != nil { triggers.append("on demand") }

                entries.append(PersistenceEntry(
                    label: label, scope: location.scope, kind: location.kind, program: executable,
                    programArguments: Array(arguments.prefix(8)),
                    runAtLoad: (plist["RunAtLoad"] as? Bool).map { $0 ? "true" : "false" } ?? "unspecified",
                    path: fullPath, signingIdentity: identity,
                    state: states.isEmpty ? "unknown (system domain)" : states.joined(separator: ", "),
                    trigger: triggers.joined(separator: ", ")
                ))
            }
        }

        if let out = try? context.runner.runOsquery(queryID: .startupItems, timeoutSeconds: context.config.commandTimeoutSeconds),
           out.exitCode == 0, let data = out.stdout.data(using: .utf8),
           let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            for row in rows {
                let path = (row["path"] as? String) ?? ""
                guard !entries.contains(where: { $0.path == path || $0.program == path }) else { continue }
                entries.append(PersistenceEntry(
                    label: (row["name"] as? String) ?? "Unknown",
                    scope: path.hasPrefix(context.homeDirectory) ? "User" : "System",
                    kind: (row["type"] as? String) ?? "LoginItem",
                    program: path, programArguments: [], runAtLoad: "true", path: path, signingIdentity: "Unavailable"
                ))
            }
        }

        report.persistenceEntries = entries.sorted { ($0.label.lowercased(), $0.path) < ($1.label.lowercased(), $1.path) }
        report.sections.append(loginItems())
        report.sections.append(cronJobs(probe))
        report.sections.append(shellProfiles(context))

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    private func signer(_ probe: Probe, _ path: String) -> String {
        // Authority lines only appear at verbosity 2 and above.
        let result = probe.run("/usr/bin/codesign", ["-dvv", path], timeout: 5, acceptNonZero: true)
        guard let output = result.output else { return "unavailable: \(result.reason ?? "no output")" }
        for line in output.split(separator: "\n") where line.hasPrefix("Authority=") {
            return String(line.dropFirst("Authority=".count))
        }
        if output.contains("Signature=adhoc") { return "Ad-hoc" }
        if output.contains("not signed") { return "Unsigned" }
        return "unavailable: codesign gave no authority"
    }

    private func loginItems() -> DataSection {
        DataSection(key: "persistence.loginItems", module: id, title: "Login items and background items",
                    columns: ["Name", "State"], sources: ["not collected"],
                    unavailableReason: "listing them needs `sfltool dumpbtm` (administrator prompt) or Apple Events automation; check System Settings > General > Login Items")
    }

    private func cronJobs(_ probe: Probe) -> DataSection {
        let result = probe.run("/usr/bin/crontab", ["-l"], acceptNonZero: true)
        var rows: [[String]] = []
        var reason = result.reason
        if let output = result.output {
            if output.contains("no crontab") {
                rows = []
            } else if result.exitCode != 0 {
                reason = output
            } else {
                rows = output.split(separator: "\n")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty && !$0.hasPrefix("#") }
                    .map { [$0] }
            }
        }
        return DataSection(key: "persistence.cron", module: id, title: "User crontab",
                           columns: ["Entry"], rows: rows, sources: [result.command], unavailableReason: reason)
    }

    /// Summarizes what shell startup files change without copying their contents,
    /// which often hold tokens. Only PATH assignments and sourced files are quoted.
    private func shellProfiles(_ context: InspectionContext) -> DataSection {
        var rows: [[String]] = []
        let files = [".zshenv", ".zprofile", ".zshrc", ".zlogin", ".bash_profile", ".bashrc", ".profile"]
            .map { "\(context.homeDirectory)/\($0)" } + ["/etc/zshrc", "/etc/zprofile"]
        for path in files {
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            var pathLines: [String] = [], exports: [String] = [], sourced: [String] = []
            var aliases = 0, lines = 0
            for raw in text.split(separator: "\n") {
                let line = raw.trimmingCharacters(in: .whitespaces)
                if line.isEmpty || line.hasPrefix("#") { continue }
                lines += 1
                if line.range(of: "^(export\\s+)?(PATH|path)\\+?=", options: .regularExpression) != nil {
                    pathLines.append(line)
                } else if line.hasPrefix("export ") {
                    let name = line.dropFirst("export ".count).prefix { $0 != "=" && $0 != " " }
                    exports.append(String(name))
                } else if line.hasPrefix("source ") || line.hasPrefix(". ") || line.hasPrefix("eval ") {
                    sourced.append(line)
                } else if line.hasPrefix("alias ") {
                    aliases += 1
                }
            }
            rows.append([path, String(lines), pathLines.joined(separator: " ; "),
                         exports.sorted().joined(separator: ", "), sourced.joined(separator: " ; "), String(aliases)])
        }
        return DataSection(key: "persistence.shellProfiles", module: id, title: "Shell startup files",
                           columns: ["File", "Active lines", "PATH changes", "Exported names (values withheld)", "Sources and evals", "Aliases"],
                           rows: rows, sources: ["direct file read"])
    }
}
