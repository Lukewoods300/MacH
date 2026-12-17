import Foundation

public struct FileInventoryModule: InspectionModule {
    public let id: ModuleID = .files
    public init() {}

    public static let secondsPerDirectory: TimeInterval = 8

    struct Usage {
        var bytes: Int64 = 0
        var children: [String: Int64] = [:]
        var large: [DirectorySizeEntry] = []
        var archives: [String] = []
        var timedOut = false
        var unreadable = 0
    }

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        var result = FileInventoryResult()
        let fm = FileManager.default
        let home = context.homeDirectory

        var scoped: [(path: String, category: String)] = [
            ("\(home)/Library/Application Support", "Application Support"),
            ("\(home)/Library/Caches", "Caches"),
            ("\(home)/Library/Containers", "Containers"),
            ("\(home)/Library/Group Containers", "Group Containers"),
            ("\(home)/Library/Developer", "Developer data"),
            ("\(home)/Library/Logs", "Logs"),
            ("\(home)/Library/Preferences", "Preferences"),
            ("\(home)/Library/Saved Application State", "Saved Application State"),
            ("\(home)/.Trash", "Trash"),
            ("\(home)/.cache", "Hidden cache"),
            ("\(home)/Downloads", "Downloads"),
            ("/Applications", "Applications"),
            ("/Library/Application Support", "Shared Application Support"),
            ("/opt/homebrew", "Homebrew")
        ]
        if context.includeUserFolders {
            scoped += ["Desktop", "Documents", "Movies", "Music", "Pictures"].map { ("\(home)/\($0)", $0) }
        }

        let threshold = Int64(context.config.largeFileThresholdMB) * 1_000_000
        var sizes: [DirectorySizeEntry] = []
        var large: [DirectorySizeEntry] = []
        var archives: [String] = []
        var folderRows: [(bytes: Int64, row: [String])] = []
        var incomplete: [String] = []

        for scope in scoped where fm.fileExists(atPath: scope.path) {
            if (try? fm.contentsOfDirectory(atPath: scope.path)) == nil {
                warnings.append("\(scope.path): unavailable: permission denied")
                continue
            }
            var limit = Date().addingTimeInterval(Self.secondsPerDirectory)
            if let deadline = context.deadline { limit = min(limit, deadline) }
            let usage = measure(scope.path, until: limit, largeThreshold: threshold)
            let partial = usage.timedOut || usage.unreadable > 0
            if partial {
                let why = usage.timedOut ? "time budget reached" : "\(usage.unreadable) unreadable folder(s)"
                incomplete.append("\(scope.category): \(why)")
            }
            sizes.append(DirectorySizeEntry(path: scope.path, sizeBytes: usage.bytes, category: scope.category, isLowerBound: partial))
            large += usage.large
            archives += usage.archives
            for (name, bytes) in usage.children where bytes >= 500_000_000 {
                folderRows.append((bytes, ["\(scope.path)/\(name)", (usage.timedOut ? "≥ " : "") + Format.bytes(bytes)]))
            }
        }

        result.hiddenHomeDirectories = ((try? fm.contentsOfDirectory(atPath: home)) ?? []).filter { $0.hasPrefix(".") }.sorted()
        result.installerReceipts = ((try? fm.contentsOfDirectory(atPath: "/Library/Receipts")) ?? []).sorted()
        result.potentialLeftovers = leftovers(context, applications: report.applications)
        result.largestDirectories = sizes.sorted { ($0.sizeBytes, $1.path) > ($1.sizeBytes, $0.path) }
        result.largeFiles = Array(large.sorted { ($0.sizeBytes, $1.path) > ($1.sizeBytes, $0.path) }.prefix(25))
        result.notableArchivesAndJars = Array(archives.sorted().prefix(40))
        result.notes.append("Potential leftovers are heuristic matches only and may belong to CLI tools, frameworks, or shared services.")
        report.fileInventory = result

        report.sections.append(DataSection(
            key: "files.largeFolders", module: id, title: "Folders over 500 MB inside the scanned locations",
            columns: ["Folder", "Size"],
            rows: folderRows.sorted { $0.bytes > $1.bytes }.prefix(25).map(\.row),
            sources: ["allocated size from FileManager enumeration"],
            notes: incomplete.isEmpty ? [] : ["Sizes are lower bounds for: \(incomplete.joined(separator: "; "))."]
        ))

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty && incomplete.isEmpty ? .completed : .partial,
                                     durationMs: durationMs,
                                     warnings: warnings + (incomplete.isEmpty ? [] : ["\(incomplete.count) location size(s) are lower bounds."]))
    }

    /// Sums allocated bytes with no depth or file-count cap, stopping only at the deadline.
    /// Symbolic links are not followed.
    private func measure(_ root: String, until deadline: Date, largeThreshold: Int64) -> Usage {
        var usage = Usage()
        let keys: Set<URLResourceKey> = [.isRegularFileKey, .totalFileAllocatedSizeKey]
        let rootURL = URL(fileURLWithPath: root)
        var unreadable = 0
        guard let enumerator = FileManager.default.enumerator(
            at: rootURL, includingPropertiesForKeys: Array(keys), options: [],
            errorHandler: { _, _ in unreadable += 1; return true }
        ) else {
            usage.unreadable = 1
            return usage
        }
        var visited = 0
        var topChild = ""
        while let url = enumerator.nextObject() as? URL {
            visited += 1
            if visited % 256 == 0 && Date() > deadline {
                usage.timedOut = true
                break
            }
            if enumerator.level == 1 { topChild = url.lastPathComponent }
            guard let values = try? url.resourceValues(forKeys: keys), values.isRegularFile == true else { continue }
            let size = Int64(values.totalFileAllocatedSize ?? 0)
            usage.bytes += size
            if enumerator.level > 1 { usage.children[topChild, default: 0] += size }
            if size >= largeThreshold {
                usage.large.append(DirectorySizeEntry(path: url.path, sizeBytes: size, category: "Large File"))
            }
            if ["jar", "zip", "dmg", "pkg", "tar", "gz"].contains(url.pathExtension.lowercased()) && usage.archives.count < 200 {
                usage.archives.append(url.path)
            }
        }
        usage.unreadable = unreadable
        return usage
    }

    private func leftovers(_ context: InspectionContext, applications: [AppEntry]) -> [String] {
        guard !applications.isEmpty else { return [] }
        let supportDir = "\(context.homeDirectory)/Library/Application Support"
        let systemFolders: Set<String> = [
            "apple", "crashreporter", "addressbook", "dock", "icloud", "knowledge", "mobilesync", "machealthinspector",
            "animoji", "callhistorydb", "callhistorytransactions", "clouddocs", "diskimages", "facetime",
            "fileprovider", "icdd", "syncservices", "differentialprivacy"
        ]
        var known: [String] = []
        for app in applications {
            known.append(app.name.lowercased())
            known.append(URL(fileURLWithPath: app.path).deletingPathExtension().lastPathComponent.lowercased())
            known.append(app.bundleIdentifier.lowercased())
            let parts = app.bundleIdentifier.lowercased().split(separator: ".")
            if parts.count >= 2 { known.append(String(parts[1])) }
        }
        let matchable = known.filter { $0.count >= 3 && $0 != "unknown" && $0 != "apple" }
        let items = ((try? FileManager.default.contentsOfDirectory(atPath: supportDir)) ?? []).sorted()
        return items.filter { item in
            let lower = item.lowercased()
            if item.hasPrefix(".") || lower.hasPrefix("com.apple.") || systemFolders.contains(lower) { return false }
            return !matchable.contains { lower.contains($0) || $0.contains(lower) }
        }.prefix(40).map { "\(supportDir)/\($0)" }
    }
}
