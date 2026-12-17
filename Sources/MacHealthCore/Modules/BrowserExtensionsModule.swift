import Foundation

public struct BrowserExtensionsModule: InspectionModule {
    public let id: ModuleID = .browserExtensions
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        var extensions: [BrowserExtension] = []
        let fm = FileManager.default
        let support = "\(context.homeDirectory)/Library/Application Support"

        // Only extension manifests are read, never cookies, history or saved passwords.
        let chromiumRoots: [(browser: String, base: String)] = [
            ("Google Chrome", "\(support)/Google/Chrome"),
            ("Brave", "\(support)/BraveSoftware/Brave-Browser"),
            ("Microsoft Edge", "\(support)/Microsoft Edge"),
            ("Arc", "\(support)/Arc/User Data"),
            ("Chromium", "\(support)/Chromium"),
            ("Vivaldi", "\(support)/Vivaldi")
        ]

        for root in chromiumRoots where fm.fileExists(atPath: root.base) {
            guard let items = try? fm.contentsOfDirectory(atPath: root.base) else {
                warnings.append("Unable to list \(root.browser) directory.")
                continue
            }
            for profile in items.filter({ $0 == "Default" || $0.hasPrefix("Profile ") }).sorted() {
                let extensionRoot = "\(root.base)/\(profile)/Extensions"
                for extensionId in ((try? fm.contentsOfDirectory(atPath: extensionRoot)) ?? []).sorted() where !extensionId.hasPrefix(".") {
                    let base = "\(extensionRoot)/\(extensionId)"
                    // Old version folders linger after updates; report only the newest.
                    let versions = ((try? fm.contentsOfDirectory(atPath: base)) ?? [])
                        .filter { !$0.hasPrefix(".") }
                        .sorted { $0.compare($1, options: .numeric) == .orderedDescending }
                    guard let folder = versions.first,
                          let manifest = json("\(base)/\(folder)/manifest.json") else { continue }
                    extensions.append(BrowserExtension(
                        browser: root.browser,
                        profile: profile,
                        name: displayName(manifest, directory: "\(base)/\(folder)", fallback: extensionId),
                        extensionId: extensionId,
                        version: (manifest["version"] as? String) ?? folder,
                        path: "\(base)/\(folder)",
                        permissions: summarize(
                            (manifest["permissions"] as? [Any] ?? []) + (manifest["host_permissions"] as? [Any] ?? [])
                        )
                    ))
                }
            }
        }

        extensions += firefox(support)
        extensions += safari(context, warnings: &warnings)

        report.browserExtensions = extensions.sorted {
            ($0.name.lowercased(), $0.browser, $0.profile) < ($1.name.lowercased(), $1.browser, $1.profile)
        }
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    private func json(_ path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    /// Resolves "__MSG_key__" names from the extension's default locale.
    private func displayName(_ manifest: [String: Any], directory: String, fallback: String) -> String {
        let raw = (manifest["name"] as? String) ?? fallback
        guard raw.hasPrefix("__MSG_"), raw.hasSuffix("__") else { return raw }
        let key = String(raw.dropFirst(6).dropLast(2)).lowercased()
        let locales = [manifest["default_locale"] as? String, "en", "en_US"].compactMap { $0 }
        for locale in locales {
            guard let messages = json("\(directory)/_locales/\(locale)/messages.json") else { continue }
            if let entry = messages.first(where: { $0.key.lowercased() == key })?.value as? [String: Any],
               let message = entry["message"] as? String {
                return message
            }
        }
        return "\(fallback) (localized name unavailable)"
    }

    /// Flags all-site access and lists the rest compactly.
    private func summarize(_ permissions: [Any]) -> String {
        let names = permissions.compactMap { $0 as? String }
        let everySite = names.contains { $0 == "<all_urls>" || $0.hasPrefix("*://*/") || $0 == "http://*/*" || $0 == "https://*/*" }
        let apis = names.filter { !$0.contains("://") && $0 != "<all_urls>" }.sorted()
        let hosts = names.filter { $0.contains("://") }.count
        var parts: [String] = []
        if everySite {
            parts.append("ALL SITES")
        } else if hosts > 0 {
            parts.append("\(hosts) site pattern(s)")
        }
        parts += apis
        return parts.isEmpty ? "none declared" : parts.joined(separator: ", ")
    }

    private func firefox(_ support: String) -> [BrowserExtension] {
        var found: [BrowserExtension] = []
        let base = "\(support)/Firefox/Profiles"
        for (index, profile) in ((try? FileManager.default.contentsOfDirectory(atPath: base)) ?? []).sorted().enumerated() {
            guard let addons = json("\(base)/\(profile)/extensions.json")?["addons"] as? [[String: Any]] else { continue }
            for addon in addons where (addon["type"] as? String) == "extension" && (addon["location"] as? String) == "app-profile" {
                let locale = addon["defaultLocale"] as? [String: Any]
                let permissions = addon["userPermissions"] as? [String: Any]
                let active = (addon["active"] as? Bool) == false ? " (disabled)" : ""
                found.append(BrowserExtension(
                    browser: "Firefox",
                    profile: "Profile \(index + 1)",
                    name: ((locale?["name"] as? String) ?? "Unknown") + active,
                    extensionId: (addon["id"] as? String) ?? "unknown",
                    version: (addon["version"] as? String) ?? "Unknown",
                    path: "\(base)/\(profile)",
                    permissions: summarize((permissions?["permissions"] as? [Any] ?? []) + (permissions?["origins"] as? [Any] ?? []))
                ))
            }
        }
        return found
    }

    /// PlugInKit lists Safari extensions without needing Full Disk Access.
    private func safari(_ context: InspectionContext, warnings: inout [String]) -> [BrowserExtension] {
        let probe = Probe(context: context)
        var found: [BrowserExtension] = []
        for point in ["com.apple.Safari.extension", "com.apple.Safari.web-extension", "com.apple.Safari.content-blocker"] {
            let result = probe.run("/usr/bin/pluginkit", ["-mAv", "-p", point])
            guard let output = result.output else {
                warnings.append("Safari extensions unavailable: \(result.reason ?? "no output")")
                break
            }
            for line in output.split(separator: "\n") {
                let trimmed = line.trimmingCharacters(in: CharacterSet(charactersIn: " +-!?="))
                guard let head = trimmed.split(separator: "\t").first, let open = head.firstIndex(of: "("),
                      head.hasSuffix(")") else { continue }
                let bundle = String(head[..<open])
                let version = String(head[head.index(after: open)..<head.index(before: head.endIndex)])
                found.append(BrowserExtension(
                    browser: "Safari", profile: "Default", name: bundle, extensionId: bundle,
                    version: version, path: point, permissions: "not exposed by PlugInKit"
                ))
            }
        }
        return found
    }
}
