import Foundation

public struct ApplicationInventoryModule: InspectionModule {
    public let id: ModuleID = .applications
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let errors: [String] = []
        var rawApps: [AppEntry] = []

        // 1. Try osquery apps table first if available
        var usedOsquery = false
        if report.machineInfo.osqueryAvailable || context.runner.executableExists("/usr/local/bin/osqueryi") || context.runner.executableExists("/opt/homebrew/bin/osqueryi") {
            do {
                let out = try context.runner.runOsquery(queryID: .apps, timeoutSeconds: context.config.commandTimeoutSeconds)
                if out.exitCode == 0, let data = out.stdout.data(using: .utf8),
                   let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
                    usedOsquery = true
                    for row in rows {
                        let path = (row["path"] as? String) ?? ""
                        guard isTopLevelAppPath(path, homeDir: context.homeDirectory) else { continue }
                        let name = (row["name"] as? String) ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
                        let bundleId = (row["bundle_identifier"] as? String) ?? "Unknown"
                        let version = (row["bundle_short_version"] as? String) ?? "Unknown"
                        let scope = path.hasPrefix(context.homeDirectory) ? "User" : "System / Shared"
                        rawApps.append(AppEntry(name: name, bundleIdentifier: bundleId, version: version, path: path, scope: scope, source: "osquery"))
                    }
                }
            } catch {
                warnings.append("osquery apps query unavailable; falling back to native bundle scan.")
            }
        }

        // 2. Native filesystem scan of /Applications and ~/Applications (deduplicated, no nested helpers)
        if !usedOsquery || rawApps.isEmpty {
            let searchDirs = ["/Applications", "\(context.homeDirectory)/Applications"]
            let fm = FileManager.default
            for dir in searchDirs {
                guard fm.fileExists(atPath: dir) else { continue }
                guard let entries = try? fm.contentsOfDirectory(atPath: dir) else {
                    warnings.append("Unable to list directory: \(dir)")
                    continue
                }
                for item in entries where item.hasSuffix(".app") {
                    let fullPath = "\(dir)/\(item)"
                    let plistPath = "\(fullPath)/Contents/Info.plist"
                    var bundleId = "Unknown"
                    var version = "Unknown"
                    var displayName = item.replacingOccurrences(of: ".app", with: "")

                    if let plistData = fm.contents(atPath: plistPath),
                       let dict = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any] {
                        bundleId = (dict["CFBundleIdentifier"] as? String) ?? bundleId
                        version = (dict["CFBundleShortVersionString"] as? String) ?? (dict["CFBundleVersion"] as? String) ?? version
                        displayName = (dict["CFBundleDisplayName"] as? String) ?? (dict["CFBundleName"] as? String) ?? displayName
                    }
                    let scope = fullPath.hasPrefix(context.homeDirectory) ? "User" : "System / Shared"
                    rawApps.append(AppEntry(name: displayName, bundleIdentifier: bundleId, version: version, path: fullPath, scope: scope, source: "filesystem"))
                }
            }
        }

        // Deduplicate by path and flag duplicate bundle identifiers / names
        var seenPaths = Set<String>()
        var deduped: [AppEntry] = []
        for app in rawApps where !seenPaths.contains(app.path) {
            seenPaths.insert(app.path)
            deduped.append(app)
        }

        var nameCounts: [String: Int] = [:]
        for app in deduped {
            nameCounts[app.name.lowercased(), default: 0] += 1
        }

        report.applications = deduped.map { app in
            let isDup = (nameCounts[app.name.lowercased()] ?? 0) > 1
            return AppEntry(
                name: app.name,
                bundleIdentifier: app.bundleIdentifier,
                version: app.version,
                path: app.path,
                scope: app.scope,
                isDuplicateName: isDup,
                source: app.source
            )
        }.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        let dupApps = report.applications.filter { $0.isDuplicateName }
        if !dupApps.isEmpty {
            let names = Set(dupApps.map { $0.name }).sorted().joined(separator: ", ")
            report.findings.append(Finding(
                id: "APP-DUP-001",
                module: id,
                title: "Multiple copies of application names detected",
                description: "Multiple application bundles share the same name across inspected paths. Duplicate paths may be intentional (e.g., per-user vs shared installs).",
                supportingEvidence: "Apps with multiple entries: \(names)",
                sourceCommandOrQuery: usedOsquery ? "osquery apps table" : "Bundle Info.plist scan",
                relevantPathOrApp: names,
                confidence: .confirmed,
                recommendedInvestigation: "Review whether multiple copies are intentional."
            ))
        }

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: errors.isEmpty ? (warnings.isEmpty ? .completed : .partial) : .partial, durationMs: durationMs, warnings: warnings, errors: errors)
    }

    private func isTopLevelAppPath(_ path: String, homeDir: String) -> Bool {
        // Exclude nested .app bundles inside Frameworks, Helpers, PlugIns, etc.
        let components = path.split(separator: "/")
        let appCount = components.filter { $0.hasSuffix(".app") }.count
        guard appCount == 1 else { return false }
        return path.hasPrefix("/Applications/") || path.hasPrefix("\(homeDir)/Applications/")
    }
}
