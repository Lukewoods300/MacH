import Foundation

public struct ApplicationInventoryModule: InspectionModule {
    public let id: ModuleID = .applications
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let fm = FileManager.default
        let roots = ["/Applications", "\(context.homeDirectory)/Applications"]

        var paths = Set<String>()
        for root in roots where fm.fileExists(atPath: root) {
            collectBundles(in: root, depth: 0, into: &paths, warnings: &warnings)
        }

        // osquery can add bundles the walk missed (for example behind a symlinked folder).
        if let out = try? context.runner.runOsquery(queryID: .apps, timeoutSeconds: context.config.commandTimeoutSeconds),
           out.exitCode == 0, let data = out.stdout.data(using: .utf8),
           let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            for row in rows {
                let path = (row["path"] as? String) ?? ""
                if isTopLevelAppPath(path, roots: roots) { paths.insert(path) }
            }
        }

        let apps: [AppEntry] = paths.map { path in
            let info = PlistFile.dictionary(at: "\(path)/Contents/Info.plist") ?? [:]
            let fileName = URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            let name = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? fileName
            let short = (info["CFBundleShortVersionString"] as? String) ?? ""
            let build = (info["CFBundleVersion"] as? String) ?? ""
            let version = !short.isEmpty ? short : (!build.isEmpty ? build : "Unknown")
            let executable = (info["CFBundleExecutable"] as? String).map { "\(path)/Contents/MacOS/\($0)" }
            return AppEntry(
                name: name,
                bundleIdentifier: (info["CFBundleIdentifier"] as? String) ?? "Unknown",
                version: version,
                path: path,
                scope: path.hasPrefix(context.homeDirectory + "/") ? "User" : "System / Shared",
                source: "filesystem",
                architecture: executable.flatMap(architecture(of:)),
                origin: fm.fileExists(atPath: "\(path)/Contents/_MASReceipt/receipt") ? "App Store" : "Direct"
            )
        }

        var nameCounts: [String: Int] = [:]
        for app in apps { nameCounts[app.name.lowercased(), default: 0] += 1 }

        report.applications = apps.map { app in
            AppEntry(
                name: app.name, bundleIdentifier: app.bundleIdentifier, version: app.version, path: app.path,
                scope: app.scope, isDuplicateName: (nameCounts[app.name.lowercased()] ?? 0) > 1,
                source: app.source, architecture: app.architecture, origin: app.origin
            )
        }.sorted { ($0.name.lowercased(), $0.path) < ($1.name.lowercased(), $1.path) }

        report.sections.append(audioPlugins(context))
        report.sections.append(packageReceipts(context))
        report.sections.append(localBinaries())

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    /// Finds bundles in subfolders (vendor folders, Utilities) without descending into a bundle.
    private func collectBundles(in directory: String, depth: Int, into paths: inout Set<String>, warnings: inout [String]) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: directory) else {
            warnings.append("Unable to list directory: \(directory)")
            return
        }
        for entry in entries where !entry.hasPrefix(".") {
            let path = "\(directory)/\(entry)"
            if entry.hasSuffix(".app") {
                paths.insert(path)
            } else if depth < 2 {
                var isDirectory: ObjCBool = false
                if fm.fileExists(atPath: path, isDirectory: &isDirectory), isDirectory.boolValue {
                    collectBundles(in: path, depth: depth + 1, into: &paths, warnings: &warnings)
                }
            }
        }
    }

    private func isTopLevelAppPath(_ path: String, roots: [String]) -> Bool {
        let appCount = path.split(separator: "/").filter { $0.hasSuffix(".app") }.count
        return appCount == 1 && path.hasSuffix(".app") && roots.contains { path.hasPrefix($0 + "/") }
    }

    private func architecture(of executable: String) -> String? {
        guard let handle = FileHandle(forReadingAtPath: executable) else { return nil }
        defer { try? handle.close() }
        return Parsers.machOArchitecture([UInt8](handle.readData(ofLength: 512)))
    }

    private func audioPlugins(_ context: InspectionContext) -> DataSection {
        var rows: [[String]] = []
        var sources: [String] = []
        let fm = FileManager.default
        for base in ["/Library/Audio/Plug-Ins", "\(context.homeDirectory)/Library/Audio/Plug-Ins"] {
            sources.append(base)
            for format in ["Components", "HAL", "VST", "VST3"] {
                let items = ((try? fm.contentsOfDirectory(atPath: "\(base)/\(format)")) ?? [])
                    .filter { !$0.hasPrefix(".") }
                    .map { ($0 as NSString).deletingPathExtension }
                    .sorted()
                if !items.isEmpty {
                    let scope = base.hasPrefix(context.homeDirectory + "/") ? "User" : "System"
                    rows.append([format, scope, String(items.count), items.joined(separator: ", ")])
                }
            }
        }
        return DataSection(key: "software.audioPlugins", module: id, title: "Audio plug-ins and drivers",
                           columns: ["Format", "Scope", "Count", "Names"], rows: rows, sources: sources)
    }

    private func packageReceipts(_ context: InspectionContext) -> DataSection {
        let result = Probe(context: context).run("/usr/sbin/pkgutil", ["--pkgs"])
        let ids = (result.output ?? "").split(separator: "\n").map(String.init)
            .filter { !$0.hasPrefix("com.apple.") }
            .sorted()
        let rows = ids.isEmpty ? [] : [[String(ids.count), ids.joined(separator: ", ")]]
        return DataSection(key: "software.packageReceipts", module: id, title: "Third-party installer receipts",
                           columns: ["Count", "Package IDs"], rows: rows,
                           sources: [result.command], unavailableReason: result.reason,
                           notes: ["A receipt can outlive the software it installed. Apple receipts are omitted."])
    }

    private func localBinaries() -> DataSection {
        var rows: [[String]] = []
        let fm = FileManager.default
        for dir in ["/usr/local/bin", "/usr/local/sbin"] {
            let items = ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).filter { !$0.hasPrefix(".") }.sorted()
            if items.isEmpty { continue }
            let shown = items.prefix(100).joined(separator: ", ")
            rows.append([dir, String(items.count), items.count > 100 ? shown + ", …" : shown])
        }
        return DataSection(key: "software.localBinaries", module: id, title: "Manually installed command-line tools",
                           columns: ["Directory", "Count", "Names"], rows: rows,
                           sources: ["directory listing of /usr/local/bin and /usr/local/sbin"])
    }
}
