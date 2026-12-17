import Foundation

public struct StorageHealthModule: InspectionModule {
    public let id: ModuleID = .storage
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let probe = Probe(context: context)

        report.sections.append(volumes())

        let drives = probe.systemProfiler(["SPNVMeDataType", "SPSerialATADataType"])
        var driveRows: [[String]] = []
        for type in ["SPNVMeDataType", "SPSerialATADataType"] {
            walk(drives.root[type]) { item in
                guard let smart = item["smart_status"] as? String else { return }
                driveRows.append([
                    (item["device_model"] as? String) ?? (item["_name"] as? String) ?? "drive",
                    (item["size"] as? String) ?? "-",
                    smart,
                    (item["spnvme_trim_support"] as? String) ?? (item["spsata_trim_support"] as? String) ?? "-"
                ])
            }
        }
        report.sections.append(DataSection(key: "storage.drives", module: id, title: "Physical drives and SMART status",
                                           columns: ["Model", "Capacity", "SMART status", "TRIM"], rows: Format.sortRows(driveRows),
                                           sources: [drives.command], unavailableReason: drives.reason,
                                           notes: ["macOS exposes only the pass/fail SMART verdict without extra tools; wear level is not reported."]))
        if let reason = drives.reason { warnings.append("Drive health unavailable: \(reason)") }

        let power = probe.systemProfiler(["SPPowerDataType"])
        var battery: [[String]] = []
        for item in (power.root["SPPowerDataType"] as? [[String: Any]]) ?? [] {
            guard let health = item["sppower_battery_health_info"] as? [String: Any] else { continue }
            for (key, label) in [("sppower_battery_health", "Condition"), ("sppower_battery_cycle_count", "Cycle count"),
                                 ("sppower_battery_health_maximum_capacity", "Maximum capacity")] {
                if let value = health[key] { battery.append([label, "\(value)"]) }
            }
        }
        report.sections.append(DataSection(key: "storage.battery", module: id, title: "Battery health",
                                           columns: ["Property", "Value"], rows: battery, sources: [power.command],
                                           unavailableReason: power.reason,
                                           notes: battery.isEmpty && power.reason == nil ? ["No battery reported (desktop Mac)."] : []))
        if let reason = power.reason { warnings.append("Battery information unavailable: \(reason)") }

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    private func volumes() -> DataSection {
        let keys: Set<URLResourceKey> = [.volumeNameKey, .volumeTotalCapacityKey, .volumeAvailableCapacityKey,
                                         .volumeIsInternalKey, .volumeLocalizedFormatDescriptionKey, .volumeIsLocalKey]
        var urls = [URL(fileURLWithPath: "/System/Volumes/Data")]
        urls += (FileManager.default.mountedVolumeURLs(includingResourceValuesForKeys: Array(keys), options: [.skipHiddenVolumes]) ?? [])
            .filter { $0.path != "/" }
        var rows: [[String]] = []
        for url in urls {
            guard let values = try? url.resourceValues(forKeys: keys),
                  let total = values.volumeTotalCapacity, total > 0 else { continue }
            let free = values.volumeAvailableCapacity ?? 0
            rows.append([
                url.path,
                values.volumeName ?? "-",
                values.volumeLocalizedFormatDescription ?? "-",
                Format.bytes(Int64(total)),
                Format.bytes(Int64(free)),
                String(format: "%.0f", Double(free) / Double(total) * 100),
                Format.yesNo(values.volumeIsInternal ?? false)
            ])
        }
        return DataSection(key: "storage.volumes", module: id, title: "Volumes",
                           columns: ["Mount point", "Name", "Format", "Size", "Free", "Free (%)", "Internal"],
                           rows: rows, sources: ["URL volume resource values"],
                           notes: ["/System/Volumes/Data holds user data; the sealed system volume at / is omitted."])
    }

    private func walk(_ value: Any?, _ visit: ([String: Any]) -> Void) {
        if let list = value as? [Any] {
            for element in list { walk(element, visit) }
        } else if let item = value as? [String: Any] {
            visit(item)
            walk(item["_items"], visit)
        }
    }
}
