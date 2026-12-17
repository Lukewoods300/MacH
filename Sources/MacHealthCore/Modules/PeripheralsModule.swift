import Foundation

public struct PeripheralsModule: InspectionModule {
    public let id: ModuleID = .peripherals
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let types = ["SPDisplaysDataType", "SPUSBDataType", "SPThunderboltDataType", "SPBluetoothDataType", "SPAudioDataType"]
        let result = Probe(context: context).systemProfiler(types, timeout: 40)
        if let reason = result.reason { warnings.append("Peripheral inventory unavailable: \(reason)") }
        let root = result.root
        var rows: [[String]] = []

        func items(_ value: Any?) -> [[String: Any]] { (value as? [[String: Any]]) ?? [] }

        for gpu in items(root["SPDisplaysDataType"]) {
            let cores = (gpu["sppci_cores"] as? String).map { "\($0) GPU cores" } ?? ""
            rows.append(["GPU", (gpu["sppci_model"] as? String) ?? (gpu["_name"] as? String) ?? "GPU", cores])
            for display in items(gpu["spdisplays_ndrvs"]) {
                let detail = (display["_spdisplays_resolution"] as? String) ?? (display["_spdisplays_pixels"] as? String) ?? ""
                rows.append(["Display", (display["_name"] as? String) ?? "display", detail])
            }
        }
        // Serial numbers and device addresses are never read into the table.
        func tree(_ node: [String: Any], kind: String) {
            for child in items(node["_items"]) {
                let name = (child["device_name_key"] as? String) ?? (child["_name"] as? String) ?? "device"
                let vendor = (child["vendor_name_key"] as? String) ?? (child["manufacturer"] as? String) ?? ""
                rows.append([kind, name, vendor])
                tree(child, kind: kind)
            }
        }
        items(root["SPUSBDataType"]).forEach { tree($0, kind: "USB") }
        items(root["SPThunderboltDataType"]).forEach { tree($0, kind: "Thunderbolt") }
        for controller in items(root["SPBluetoothDataType"]) {
            for entry in items(controller["device_connected"]) {
                for (name, value) in entry {
                    let detail = (value as? [String: Any])?["device_minorType"] as? String ?? ""
                    rows.append(["Bluetooth (connected)", name, detail])
                }
            }
        }
        for group in items(root["SPAudioDataType"]) {
            for device in items(group["_items"]) {
                var detail: [String] = []
                if device["coreaudio_default_audio_output_device"] != nil { detail.append("default output") }
                if device["coreaudio_default_audio_input_device"] != nil { detail.append("default input") }
                if let rate = device["coreaudio_device_srate"] { detail.append("\(rate) Hz") }
                rows.append(["Audio", (device["_name"] as? String) ?? "audio device", detail.joined(separator: ", ")])
            }
        }

        report.sections.append(DataSection(key: "peripherals.devices", module: id, title: "Displays and attached devices",
                                           columns: ["Type", "Name", "Detail"], rows: Format.sortRows(rows),
                                           sources: [result.command], unavailableReason: result.reason))
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }
}
