import Foundation

public struct BrowserExtensionsModule: InspectionModule {
    public let id: ModuleID = .browserExtensions
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let errors: [String] = []
        var extensions: [BrowserExtension] = []
        let fm = FileManager.default

        // Chromium-based browsers: read ONLY manifest.json inside Extensions/ (never cookies, history, passwords)
        let chromiumRoots: [(browser: String, base: String)] = [
            ("Google Chrome", "\(context.homeDirectory)/Library/Application Support/Google/Chrome"),
            ("Brave", "\(context.homeDirectory)/Library/Application Support/BraveSoftware/Brave-Browser")
        ]

        for root in chromiumRoots {
            guard fm.fileExists(atPath: root.base) else { continue }
            guard let items = try? fm.contentsOfDirectory(atPath: root.base) else {
                warnings.append("Unable to list \(root.browser) directory.")
                continue
            }
            let profiles = items.filter { $0 == "Default" || $0.hasPrefix("Profile ") }
            for profile in profiles {
                let extDir = "\(root.base)/\(profile)/Extensions"
                guard let extIds = try? fm.contentsOfDirectory(atPath: extDir) else { continue }
                for extId in extIds where !extId.hasPrefix(".") {
                    let extPath = "\(extDir)/\(extId)"
                    guard let versions = try? fm.contentsOfDirectory(atPath: extPath) else { continue }
                    for ver in versions where !ver.hasPrefix(".") {
                        let manifestPath = "\(extPath)/\(ver)/manifest.json"
                        guard let data = fm.contents(atPath: manifestPath),
                              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
                        let rawName = (json["name"] as? String) ?? extId
                        let name = rawName.hasPrefix("__MSG_") ? "\(extId) (localized)" : rawName
                        let version = (json["version"] as? String) ?? ver
                        extensions.append(BrowserExtension(
                            browser: root.browser,
                            profile: profile,
                            name: name,
                            extensionId: extId,
                            version: version,
                            path: "\(extPath)/\(ver)"
                        ))
                    }
                }
            }
        }

        // Safari: check /Applications/Safari.app or user Containers metadata (respecting TCC without FDA)
        let safariExtDir = "\(context.homeDirectory)/Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions"
        if fm.fileExists(atPath: safariExtDir) {
            if let items = try? fm.contentsOfDirectory(atPath: safariExtDir) {
                for item in items where !item.hasPrefix(".") {
                    extensions.append(BrowserExtension(
                        browser: "Safari",
                        profile: "Default",
                        name: item,
                        extensionId: item,
                        version: "Unknown",
                        path: "\(safariExtDir)/\(item)"
                    ))
                }
            } else {
                warnings.append("Safari extension container is TCC-restricted without Full Disk Access; skipped safely.")
            }
        }

        report.browserExtensions = extensions.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings, errors: errors)
    }
}
