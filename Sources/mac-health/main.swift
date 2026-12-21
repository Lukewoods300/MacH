import Foundation
import MacHealthCore

struct CLI {
    static func run() {
        let args = Array(CommandLine.arguments.dropFirst())
        let noColor = args.contains("--no-color")
        let theme = DorfTheme(noColorFlag: noColor)

        guard let command = args.first(where: { !$0.hasPrefix("-") }) else {
            printHelp(theme: theme)
            return
        }

        switch command {
        case "scan":
            runScan(args: args, theme: theme)
        case "compare":
            runCompare(args: args, theme: theme)
        case "report":
            runReport(args: args, theme: theme)
        case "help":
            printHelp(theme: theme)
        default:
            print(theme.signalCrimson("Unknown command: \(command)"))
            printHelp(theme: theme)
            exit(1)
        }
    }

    private static func runScan(args: [String], theme: DorfTheme) {
        print(theme.banner())
        let storage = StorageManager()
        let config = storage.loadConfig()
        let selectedModules = parseModules(args: args, defaultModules: config.enabledModules)
        // Reports are redacted unless raw output is explicitly requested.
        let aiReady = !args.contains("--private")
        let includeUserFolders = args.contains("--include-user-folders")
        let preview = args.contains("--preview")
        let overwrite = args.contains("--overwrite")
        let customOutput = valueAfter("--output", in: args)

        print(theme.sectionHeader("Telemetry Scan Execution"))
        print(theme.titaniumGray("Modules queued: ") + theme.phosphorWhite(selectedModules.map(\.rawValue).joined(separator: ", ")))
        print("")

        let engine = InspectionEngine()
        let start = Date()
        let rawReport = engine.runScan(selectedModules: selectedModules, context: InspectionContext(config: config, includeUserFolders: includeUserFolders)) { progress in
            if let res = progress.lastResult {
                let bar = theme.progressBar(completed: progress.completedCount, total: progress.totalCount)
                let badge = theme.statusBadge(res.status)
                let name = theme.phosphorWhite(res.module.displayName.padding(toLength: 26, withPad: " ", startingAt: 0))
                let ms = theme.titaniumGray("\(res.durationMs)ms")
                print("\(bar) \(badge) \(name) \(ms)")
                for w in res.warnings {
                    print("   \(theme.emberAmber("⚠")) \(theme.titaniumGray(w))")
                }
                for e in res.errors {
                    print("   \(theme.signalCrimson("✖")) \(theme.signalCrimson(e))")
                }
            }
        }

        let totalMs = Int(Date().timeIntervalSince(start) * 1000)
        let redactor = RedactionEngine()
        let finalReport = aiReady ? redactor.makeAIReadyReport(from: rawReport) : rawReport

        let md = MarkdownReporter().render(report: finalReport)
        let jsonStr = (try? JSONReporter().renderString(report: finalReport)) ?? "{}"

        print(theme.sectionHeader("Scan Summary"))
        print(theme.titaniumGray("Total Duration: ") + theme.emberAmber("\(totalMs) ms"))
        print(theme.titaniumGray("Applications:   ") + theme.phosphorWhite("\(finalReport.applications.count)"))
        print(theme.titaniumGray("Persistence:    ") + theme.phosphorWhite("\(finalReport.persistenceEntries.count)"))
        print(theme.titaniumGray("Findings:       ") + theme.safetyOrange("\(finalReport.findings.count)"))
        print(theme.titaniumGray("Verdict:        ") + theme.safetyOrange(FindingsAnalyzer.verdict(for: finalReport)))
        print(theme.titaniumGray("Report mode:    ") + theme.phosphorWhite(finalReport.mode))

        if preview {
            let aiReport = redactor.makeAIReadyReport(from: rawReport)
            let aiMd = MarkdownReporter().render(report: aiReport)
            print(theme.sectionHeader("AI-Ready Report Preview (First 40 Lines)"))
            for line in aiMd.split(separator: "\n", omittingEmptySubsequences: false).prefix(40) {
                print(theme.phosphorWhite(String(line)))
            }
        }

        do {
            try storage.ensureDirectories()
            let stamp = timestampString()
            let modeTag = aiReady ? "ai-ready" : "private"

            let mdURL: URL
            let jsonURL: URL
            let explicit: Bool

            if let custom = customOutput {
                let baseURL = URL(fileURLWithPath: custom)
                mdURL = baseURL.pathExtension == "md" ? baseURL : baseURL.appendingPathExtension("md")
                jsonURL = mdURL.deletingPathExtension().appendingPathExtension("json")
                explicit = true
            } else {
                mdURL = storage.reportsDirectory.appendingPathComponent("mac-health-\(modeTag)-\(stamp).md")
                jsonURL = storage.reportsDirectory.appendingPathComponent("mac-health-\(modeTag)-\(stamp).json")
                explicit = false
            }

            try storage.writeSafe(data: Data(md.utf8), to: mdURL, allowExplicitOverwrite: overwrite, explicitlySelected: explicit)
            try storage.writeSafe(data: Data(jsonStr.utf8), to: jsonURL, allowExplicitOverwrite: overwrite, explicitlySelected: explicit)

            let snapURL = try SnapshotManager(storage: storage).saveSnapshot(rawReport)

            print(theme.sectionHeader("Artifacts Written"))
            print(theme.safetyOrange("▸ Markdown: ") + theme.phosphorWhite(mdURL.path))
            print(theme.safetyOrange("▸ JSON:     ") + theme.phosphorWhite(jsonURL.path))
            print(theme.safetyOrange("▸ Snapshot: ") + theme.phosphorWhite(snapURL.path))
        } catch {
            print(theme.signalCrimson("Failed writing output: \(error.localizedDescription)"))
            exit(2)
        }
    }

    private static func runCompare(args: [String], theme: DorfTheme) {
        print(theme.banner())
        let manager = SnapshotManager()
        let snapshots = manager.listSnapshots()
        guard snapshots.count >= 2 else {
            print(theme.emberAmber("At least 2 snapshots are required to compare. Run `mac-health scan` twice to build history."))
            return
        }
        let baselineURL = snapshots[snapshots.count - 2]
        let currentURL = snapshots[snapshots.count - 1]
        do {
            let base = try manager.loadSnapshot(at: baselineURL)
            let curr = try manager.loadSnapshot(at: currentURL)
            let redactor = args.contains("--private") ? nil : RedactionEngine()
            let diff = manager.compare(baseline: base, current: curr, redactedBy: redactor)

            print(theme.sectionHeader("Snapshot Comparison"))
            print(theme.titaniumGray("Baseline: ") + theme.phosphorWhite(baselineURL.lastPathComponent))
            print(theme.titaniumGray("Current:  ") + theme.phosphorWhite(currentURL.lastPathComponent))
            print("")
            print(theme.safetyOrange("▸ Added Apps:       ") + theme.phosphorWhite("\(diff.addedApplications.count)"))
            for app in diff.addedApplications { print("   + \(app.name) (\(app.path))") }
            print(theme.safetyOrange("▸ Removed Apps:     ") + theme.phosphorWhite("\(diff.removedApplications.count)"))
            for app in diff.removedApplications { print("   - \(app.name) (\(app.path))") }
            print(theme.safetyOrange("▸ Version Changes:  ") + theme.phosphorWhite("\(diff.versionChangedApplications.count)"))
            for vc in diff.versionChangedApplications { print("   ~ \(vc)") }
            print(theme.safetyOrange("▸ Added Persist:    ") + theme.phosphorWhite("\(diff.addedPersistence.count)"))
            print(theme.safetyOrange("▸ Removed Persist:  ") + theme.phosphorWhite("\(diff.removedPersistence.count)"))
            print(theme.safetyOrange("▸ Security Changes: ") + theme.phosphorWhite("\(diff.securityChanges.count)"))
            print(theme.safetyOrange("▸ Other Changes:    ") + theme.phosphorWhite("\(diff.sectionChanges.count)"))
            for change in diff.sectionChanges { print("   \(change)") }
            for note in diff.moduleAvailabilityNotes {
                print(theme.emberAmber("⚠ \(note)"))
            }
        } catch {
            print(theme.signalCrimson("Comparison error: \(error.localizedDescription)"))
            exit(2)
        }
    }

    private static func runReport(args: [String], theme: DorfTheme) {
        print(theme.banner())
        let manager = SnapshotManager()
        let snapshots = manager.listSnapshots()
        guard let latest = snapshots.last else {
            print(theme.emberAmber("No snapshots found. Run `mac-health scan` first."))
            return
        }
        do {
            let report = try manager.loadSnapshot(at: latest)
            let aiReady = !args.contains("--private")
            let outputReport = aiReady ? RedactionEngine().makeAIReadyReport(from: report) : report
            print(MarkdownReporter().render(report: outputReport))
        } catch {
            print(theme.signalCrimson("Failed to render report: \(error.localizedDescription)"))
            exit(2)
        }
    }

    private static func printHelp(theme: DorfTheme) {
        print(theme.banner())
        print(theme.sectionHeader("Commands"))
        print("  \(theme.safetyOrange("mac-health scan"))                       Run all safe inspection modules")
        print("  \(theme.safetyOrange("mac-health scan --module <id>"))         Run specific module(s) (repeatable)")
        print("  \(theme.safetyOrange("mac-health scan --preview"))             Generate redacted report + terminal preview")
        print("  \(theme.safetyOrange("mac-health scan --private"))             Write an UNREDACTED report for your own use")
        print("  \(theme.safetyOrange("mac-health scan --output <path>"))       Write Markdown & JSON to explicit path")
        print("  \(theme.safetyOrange("mac-health compare [--private]"))        Compare latest two historical snapshots")
        print("  \(theme.safetyOrange("mac-health report [--private]"))         Print Markdown report from latest snapshot")
        print("  \(theme.safetyOrange("mac-health help"))                       Show this help")
        print("")
        print(theme.titaniumGray("Available modules: ") + theme.emberAmber(ModuleID.allCases.map(\.rawValue).joined(separator: ", ")))
        print(theme.titaniumGray("Flags: --no-color, --overwrite, --private, --ai-ready (default), --preview, --include-user-folders"))
    }

    private static func parseModules(args: [String], defaultModules: [ModuleID]) -> [ModuleID] {
        var selected: [ModuleID] = []
        var i = 0
        while i < args.count {
            if args[i] == "--module", i + 1 < args.count {
                if let m = ModuleID(rawValue: args[i + 1]) {
                    selected.append(m)
                }
                i += 2
            } else {
                i += 1
            }
        }
        return selected.isEmpty ? defaultModules : selected
    }

    private static func valueAfter(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }

    private static func timestampString() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd-HHmmss"
        return f.string(from: Date())
    }
}

CLI.run()
