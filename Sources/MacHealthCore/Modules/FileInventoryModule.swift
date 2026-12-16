import Foundation

public struct FileInventoryModule: InspectionModule {
    public let id: ModuleID = .files
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let errors: [String] = []
        var result = FileInventoryResult()
        let fm = FileManager.default

        let scopedDirs: [(path: String, category: String)] = [
            ("\(context.homeDirectory)/Library/Application Support", "Application Support"),
            ("\(context.homeDirectory)/Library/Caches", "Caches"),
            ("\(context.homeDirectory)/Library/Preferences", "Preferences"),
            ("\(context.homeDirectory)/Library/Containers", "Containers"),
            ("\(context.homeDirectory)/Library/Group Containers", "Group Containers"),
            ("\(context.homeDirectory)/Library/Saved Application State", "Saved Application State"),
            ("\(context.homeDirectory)/Library/Logs", "Logs"),
            ("\(context.homeDirectory)/Downloads", "Downloads")
        ]

        var dirSizes: [DirectorySizeEntry] = []
        var largeFiles: [DirectorySizeEntry] = []
        var archivesAndJars: [String] = []
        let thresholdBytes = Int64(context.config.largeFileThresholdMB) * 1024 * 1024

        for scope in scopedDirs {
            guard fm.fileExists(atPath: scope.path) else { continue }
            var totalBytes: Int64 = 0
            var visitedCount = 0

            let (bytes, files, archives, truncated) = scanBounded(
                root: URL(fileURLWithPath: scope.path),
                maxDepth: context.config.maxTraversalDepth,
                maxFiles: context.config.maxFilesPerDirectory,
                largeThreshold: thresholdBytes,
                visited: &visitedCount
            )
            totalBytes = bytes
            largeFiles.append(contentsOf: files)
            archivesAndJars.append(contentsOf: archives)
            if truncated {
                warnings.append("Bounded traversal limit reached in \(scope.path) (maxDepth=\(context.config.maxTraversalDepth), maxFiles=\(context.config.maxFilesPerDirectory)).")
            }
            dirSizes.append(DirectorySizeEntry(path: scope.path, sizeBytes: totalBytes, category: scope.category))
        }

        // Hidden ~/.* directories
        if let homeItems = try? fm.contentsOfDirectory(atPath: context.homeDirectory) {
            result.hiddenHomeDirectories = homeItems
                .filter { $0.hasPrefix(".") && $0 != "." && $0 != ".." }
                .sorted()
        }

        // Installer receipts (read-only metadata)
        let receiptsDir = "/Library/Receipts"
        if let receipts = try? fm.contentsOfDirectory(atPath: receiptsDir) {
            result.installerReceipts = Array(receipts.prefix(50))
        }

        // Heuristic potential leftovers in ~/Library/Application Support not matching installed app names
        let installedAppNames = Set(report.applications.map { $0.name.lowercased() })
        let supportDir = "\(context.homeDirectory)/Library/Application Support"
        if let supportItems = try? fm.contentsOfDirectory(atPath: supportDir) {
            let systemSkip: Set<String> = ["Apple", "CrashReporter", "AddressBook", "Dock", "iCloud", "Knowledge", "MobileSync", "MacHealthInspector"]
            for item in supportItems where !item.hasPrefix(".") && !systemSkip.contains(item) {
                let lower = item.lowercased()
                let matchesInstalled = installedAppNames.contains(where: { lower.contains($0) || $0.contains(lower) })
                if !matchesInstalled {
                    result.potentialLeftovers.append("\(supportDir)/\(item)")
                }
            }
            result.potentialLeftovers = Array(result.potentialLeftovers.prefix(40))
        }

        result.largestDirectories = dirSizes.sorted { $0.sizeBytes > $1.sizeBytes }
        result.largeFiles = Array(largeFiles.sorted { $0.sizeBytes > $1.sizeBytes }.prefix(30))
        result.notableArchivesAndJars = Array(archivesAndJars.prefix(40))
        result.notes.append("Potential leftovers are heuristic matches only and may belong to CLI tools, frameworks, or shared services.")

        report.fileInventory = result
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings, errors: errors)
    }

    private func scanBounded(
        root: URL,
        maxDepth: Int,
        maxFiles: Int,
        largeThreshold: Int64,
        visited: inout Int
    ) -> (totalBytes: Int64, largeFiles: [DirectorySizeEntry], archives: [String], truncated: Bool) {
        let fm = FileManager.default
        let resolvedRoot = root.resolvingSymlinksInPath().path
        var total: Int64 = 0
        var large: [DirectorySizeEntry] = []
        var archives: [String] = []
        var truncated = false

        var stack: [(url: URL, depth: Int)] = [(root, 0)]
        let keys: [URLResourceKey] = [.isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey]

        while let current = stack.popLast() {
            if visited >= maxFiles {
                truncated = true
                break
            }
            guard let children = try? fm.contentsOfDirectory(at: current.url, includingPropertiesForKeys: keys, options: []) else {
                continue
            }
            for child in children {
                if visited >= maxFiles {
                    truncated = true
                    break
                }
                visited += 1
                guard let rv = try? child.resourceValues(forKeys: Set(keys)) else { continue }
                // Never follow symbolic links outside permitted root
                if rv.isSymbolicLink == true {
                    let target = child.resolvingSymlinksInPath().path
                    if !target.hasPrefix(resolvedRoot + "/") { continue }
                }
                if rv.isDirectory == true {
                    if current.depth + 1 <= maxDepth {
                        stack.append((child, current.depth + 1))
                    }
                } else {
                    let size = Int64(rv.fileSize ?? 0)
                    total += size
                    if size >= largeThreshold {
                        large.append(DirectorySizeEntry(path: child.path, sizeBytes: size, category: "Large File"))
                    }
                    let ext = child.pathExtension.lowercased()
                    if ["jar", "zip", "dmg", "pkg", "tar", "gz"].contains(ext) {
                        archives.append(child.path)
                    }
                }
            }
        }
        return (total, large, archives, truncated)
    }
}
