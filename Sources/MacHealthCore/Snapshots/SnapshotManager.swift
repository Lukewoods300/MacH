import Foundation

public final class SnapshotManager: Sendable {
    private let storage: StorageManager

    public init(storage: StorageManager = StorageManager()) {
        self.storage = storage
    }

    @discardableResult
    public func saveSnapshot(_ report: InspectionReport, name: String? = nil) throws -> URL {
        try storage.ensureDirectories()
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        let stamp = formatter.string(from: Date())
        let filename = name ?? "snapshot-\(stamp).json"
        let url = storage.snapshotsDirectory.appendingPathComponent(filename)
        let data = try JSONReporter().encode(report: report)
        try storage.writeSafe(data: data, to: url, allowExplicitOverwrite: false, explicitlySelected: false)
        return url
    }

    public func listSnapshots() -> [URL] {
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: storage.snapshotsDirectory,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        return items
            .filter { $0.pathExtension == "json" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    public func loadSnapshot(at url: URL) throws -> InspectionReport {
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(InspectionReport.self, from: data)
    }

    /// Compares two snapshots, redacting both first when a redactor is given.
    /// Placeholders are stable, so an unchanged value does not show up as a change.
    public func compare(baseline: InspectionReport, current: InspectionReport, redactedBy redactor: RedactionEngine?) -> SnapshotDiff {
        guard let redactor = redactor else { return compare(baseline: baseline, current: current) }
        return compare(baseline: redactor.makeAIReadyReport(from: baseline),
                       current: redactor.makeAIReadyReport(from: current))
    }

    public func compare(baseline: InspectionReport, current: InspectionReport) -> SnapshotDiff {
        let baseAppMap = Dictionary(baseline.applications.map { ($0.path, $0) }, uniquingKeysWith: { first, _ in first })
        let currAppMap = Dictionary(current.applications.map { ($0.path, $0) }, uniquingKeysWith: { first, _ in first })

        let addedApps = current.applications.filter { baseAppMap[$0.path] == nil }
        let removedApps = baseline.applications.filter { currAppMap[$0.path] == nil }
        var versionChanged: [String] = []
        for (path, currApp) in currAppMap {
            if let oldApp = baseAppMap[path], oldApp.version != currApp.version {
                versionChanged.append("\(currApp.name): \(oldApp.version) -> \(currApp.version)")
            }
        }

        let basePersist = Set(baseline.persistenceEntries.map { $0.id })
        let currPersist = Set(current.persistenceEntries.map { $0.id })
        let addedPersist = current.persistenceEntries.filter { !basePersist.contains($0.id) }
        let removedPersist = baseline.persistenceEntries.filter { !currPersist.contains($0.id) }

        let baseListeners = Set(baseline.networkListeners.map { $0.id })
        let addedListeners = current.networkListeners.filter { !baseListeners.contains($0.id) }

        let baseExt = Set(baseline.browserExtensions.map { $0.id })
        let addedExt = current.browserExtensions.filter { !baseExt.contains($0.id) }

        var secChanges: [String] = []
        if baseline.securityPosture.sipStatus != current.securityPosture.sipStatus {
            secChanges.append("SIP changed: \(baseline.securityPosture.sipStatus) -> \(current.securityPosture.sipStatus)")
        }
        if baseline.securityPosture.gatekeeperStatus != current.securityPosture.gatekeeperStatus {
            secChanges.append("Gatekeeper changed: \(baseline.securityPosture.gatekeeperStatus) -> \(current.securityPosture.gatekeeperStatus)")
        }
        if baseline.securityPosture.fileVaultStatus != current.securityPosture.fileVaultStatus {
            secChanges.append("FileVault changed: \(baseline.securityPosture.fileVaultStatus) -> \(current.securityPosture.fileVaultStatus)")
        }
        if baseline.securityPosture.firewallStatus != current.securityPosture.firewallStatus {
            secChanges.append("Firewall changed: \(baseline.securityPosture.firewallStatus) -> \(current.securityPosture.firewallStatus)")
        }

        let baseHashes = Set(baseline.targetedHashes.entries.map { "\($0.relativePath):\($0.sha256)" })
        let currHashes = Set(current.targetedHashes.entries.map { "\($0.relativePath):\($0.sha256)" })
        let addedHashes = current.targetedHashes.entries.filter { !baseHashes.contains("\($0.relativePath):\($0.sha256)") }
        let removedHashes = baseline.targetedHashes.entries.filter { !currHashes.contains("\($0.relativePath):\($0.sha256)") }

        var availabilityNotes: [String] = []
        for mod in ModuleID.allCases {
            let bStatus = baseline.moduleResults.first(where: { $0.module == mod })?.status
            let cStatus = current.moduleResults.first(where: { $0.module == mod })?.status
            if bStatus != cStatus {
                availabilityNotes.append("Module '\(mod.rawValue)' status differed: baseline=\(bStatus?.rawValue ?? "none"), current=\(cStatus?.rawValue ?? "none")")
            }
        }

        var sectionChanges: [String] = []
        let currListeners = Set(current.networkListeners.map { $0.id })
        for listener in baseline.networkListeners where !currListeners.contains(listener.id) {
            sectionChanges.append("- listener \(listener.id)")
        }
        let currExt = Set(current.browserExtensions.map { $0.id })
        for item in baseline.browserExtensions where !currExt.contains(item.id) {
            sectionChanges.append("- extension \(item.name) (\(item.browser))")
        }
        // Row-level diff of every stable inventory table present in both runs.
        for section in current.sections where !section.volatile && section.unavailableReason == nil {
            guard let old = baseline.section(section.key), old.unavailableReason == nil else { continue }
            let before = Set(old.rows.map { $0.joined(separator: " | ") })
            let after = Set(section.rows.map { $0.joined(separator: " | ") })
            for row in before.subtracting(after).sorted() { sectionChanges.append("- [\(section.key)] \(row)") }
            for row in after.subtracting(before).sorted() { sectionChanges.append("+ [\(section.key)] \(row)") }
        }

        return SnapshotDiff(
            baselineTimestamp: baseline.generatedAt,
            currentTimestamp: current.generatedAt,
            addedApplications: addedApps,
            removedApplications: removedApps,
            versionChangedApplications: versionChanged.sorted(),
            addedPersistence: addedPersist,
            removedPersistence: removedPersist,
            addedListeners: addedListeners,
            addedExtensions: addedExt,
            securityChanges: secChanges,
            addedHashedFiles: addedHashes,
            removedHashedFiles: removedHashes,
            moduleAvailabilityNotes: availabilityNotes,
            sectionChanges: sectionChanges
        )
    }
}
