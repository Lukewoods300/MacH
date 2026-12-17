import Foundation

public struct DevEnvironmentModule: InspectionModule {
    public let id: ModuleID = .devEnv
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        var tools: [DevToolEntry] = []
        let probe = Probe(context: context)
        let fm = FileManager.default

        // /usr/bin/git, python3, swift and clang are stubs that open an installer dialog
        // when no developer tools are present, so check for tools before touching them.
        let selected = probe.run("/usr/bin/xcode-select", ["-p"])
        let developerDirectory = selected.output.flatMap { fm.fileExists(atPath: $0) ? $0 : nil }

        var toolchain: [[String]] = []
        toolchain.append(["Active developer directory", developerDirectory ?? "none"])
        for (label, package) in [("Command Line Tools", "com.apple.pkg.CLTools_Executables"), ("Xcode (package receipt)", "com.apple.pkg.Xcode")] {
            let info = probe.run("/usr/sbin/pkgutil", ["--pkg-info=\(package)"])
            let version = info.output?.split(separator: "\n").first { $0.hasPrefix("version:") }
            if let version = version {
                toolchain.append([label, String(version.dropFirst("version:".count)).trimmingCharacters(in: .whitespaces)])
            }
        }
        if let xcode = PlistFile.dictionary(at: "/Applications/Xcode.app/Contents/Info.plist")?["CFBundleShortVersionString"] as? String {
            toolchain.append(["Xcode.app", xcode])
        }

        let needsDeveloperTools: Set<String> = ["/usr/bin/git", "/usr/bin/python3", "/usr/bin/swift", "/usr/bin/clang"]
        let checks: [(name: String, paths: [String], args: [String])] = [
            ("Homebrew", ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"], ["--version"]),
            ("Git", ["/opt/homebrew/bin/git", "/usr/bin/git"], ["--version"]),
            ("Swift", ["/usr/bin/swift"], ["--version"]),
            ("Clang", ["/usr/bin/clang"], ["--version"]),
            ("Python 3", ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"], ["--version"]),
            ("Node.js", ["/opt/homebrew/bin/node", "/usr/local/bin/node"], ["--version"]),
            ("Go", ["/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/local/bin/go"], ["version"]),
            ("GitHub CLI", ["/opt/homebrew/bin/gh", "/usr/local/bin/gh"], ["--version"]),
            ("Java", ["/usr/libexec/java_home"], ["-V"]),
            ("Docker", ["/opt/homebrew/bin/docker", "/usr/local/bin/docker"], ["--version"]),
            ("kubectl", ["/opt/homebrew/bin/kubectl", "/usr/local/bin/kubectl"], ["version", "--client"]),
            ("Terraform", ["/opt/homebrew/bin/terraform", "/usr/local/bin/terraform"], ["version"])
        ]

        var missing: [String] = []
        for check in checks {
            guard let path = check.paths.first(where: {
                context.runner.executableExists($0) && (developerDirectory != nil || !needsDeveloperTools.contains($0))
            }) else {
                missing.append(check.name)
                continue
            }
            let result = probe.run(path, check.args, timeout: 8)
            guard let output = result.output else {
                // java_home exits non-zero when no JDK exists; that is absence, not a failure.
                if check.name == "Java" && result.exitCode > 0 {
                    missing.append(check.name)
                } else {
                    warnings.append("\(check.name) unavailable: \(result.reason ?? "no output")")
                }
                continue
            }
            let lines = output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            var version = lines.first ?? "unknown"
            if check.name == "Java" { version = lines.dropFirst().first ?? version }
            if check.name == "Swift" { version = lines.first { $0.contains("Swift version") } ?? version }
            tools.append(DevToolEntry(name: check.name, version: version, path: path))

            if check.name == "Homebrew" {
                report.sections.append(homebrew(probe, brew: path))
            }
        }
        report.devTools = tools

        report.sections.append(DataSection(key: "dev.toolchain", module: id, title: "Apple developer toolchain",
                                           columns: ["Component", "Version or path"], rows: toolchain,
                                           sources: [selected.command, "/usr/sbin/pkgutil --pkg-info=<package>"],
                                           notes: missing.isEmpty ? [] : ["Not found in the usual locations: \(missing.joined(separator: ", "))."]))
        report.sections.append(versionManagers(context))
        report.sections.append(searchPath())

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    /// One row per kind keeps a long package list to a few lines.
    private func homebrew(_ probe: Probe, brew: String) -> DataSection {
        var rows: [[String]] = []
        var failures: [String] = []
        for (kind, flag) in [("Formula", "--formula"), ("Cask", "--cask")] {
            let result = probe.run(brew, ["list", flag, "--versions"], timeout: 20)
            guard let output = result.output else {
                failures.append("\(kind) list unavailable: \(result.reason ?? "no output")")
                continue
            }
            let packages = output.split(separator: "\n").map(String.init).sorted()
            rows.append([kind, String(packages.count), packages.joined(separator: ", ")])
        }
        return DataSection(key: "dev.homebrew", module: id, title: "Homebrew packages",
                           columns: ["Kind", "Count", "Name and version"], rows: rows,
                           sources: ["\(brew) list --formula|--cask --versions"], notes: failures)
    }

    private func versionManagers(_ context: InspectionContext) -> DataSection {
        var rows: [[String]] = []
        let fm = FileManager.default
        for (tool, directory) in [("nvm (Node.js)", ".nvm/versions/node"), ("pyenv (Python)", ".pyenv/versions"),
                                  ("rbenv (Ruby)", ".rbenv/versions"), ("rustup (Rust)", ".rustup/toolchains"),
                                  ("sdkman (Java)", ".sdkman/candidates/java")] {
            let path = "\(context.homeDirectory)/\(directory)"
            let versions = ((try? fm.contentsOfDirectory(atPath: path)) ?? []).filter { !$0.hasPrefix(".") }.sorted()
            if !versions.isEmpty { rows.append([tool, versions.joined(separator: ", ")]) }
        }
        return DataSection(key: "dev.versionManagers", module: id, title: "Runtimes from version managers",
                           columns: ["Manager", "Installed versions"], rows: rows, sources: ["directory listing under ~"])
    }

    private func searchPath() -> DataSection {
        var rows: [[String]] = []
        func add(_ source: String, _ entries: [String]) {
            for entry in entries where !entry.isEmpty { rows.append([entry, source]) }
        }
        let fm = FileManager.default
        add("/etc/paths", ((try? String(contentsOfFile: "/etc/paths", encoding: .utf8)) ?? "").components(separatedBy: "\n"))
        for file in ((try? fm.contentsOfDirectory(atPath: "/etc/paths.d")) ?? []).sorted() {
            let text = (try? String(contentsOfFile: "/etc/paths.d/\(file)", encoding: .utf8)) ?? ""
            add("/etc/paths.d/\(file)", text.components(separatedBy: "\n"))
        }
        // The launching process's PATH shows what a terminal session actually resolves.
        add("PATH of the mac-health process", (ProcessInfo.processInfo.environment["PATH"] ?? "").components(separatedBy: ":"))
        return DataSection(key: "dev.path", module: id, title: "Executable search path (in order)",
                           columns: ["Entry", "Source"], rows: rows, sources: ["/etc/paths", "/etc/paths.d", "process environment"],
                           notes: ["Order within each source is the search order. Shell profile edits are listed under shell startup files."])
    }
}
