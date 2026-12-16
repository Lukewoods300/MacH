import Foundation

public struct DevEnvironmentModule: InspectionModule {
    public let id: ModuleID = .devEnv
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let errors: [String] = []
        var tools: [DevToolEntry] = []

        let checks: [(name: String, paths: [String], args: [String])] = [
            ("Homebrew", ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"], ["--version"]),
            ("Git", ["/usr/bin/git"], ["--version"]),
            ("Python 3", ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"], ["--version"]),
            ("Node.js", ["/opt/homebrew/bin/node", "/usr/local/bin/node"], ["--version"]),
            ("Java", ["/usr/bin/java"], ["-version"]),
            ("Docker", ["/opt/homebrew/bin/docker", "/usr/local/bin/docker"], ["--version"]),
            ("kubectl", ["/opt/homebrew/bin/kubectl", "/usr/local/bin/kubectl"], ["version", "--client", "--short"]),
            ("Terraform", ["/opt/homebrew/bin/terraform", "/usr/local/bin/terraform"], ["version"])
        ]

        for check in checks {
            guard let foundPath = check.paths.first(where: { context.runner.executableExists($0) }) else {
                continue
            }
            if let out = try? context.runner.run(executablePath: foundPath, arguments: check.args, timeoutSeconds: 4.0) {
                let raw = (out.stdout + "\n" + out.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
                let firstLine = raw.split(separator: "\n").first.map(String.init) ?? "Installed"
                var details: [String] = []

                // Read-only Homebrew package & cask listing (never brew update)
                if check.name == "Homebrew" {
                    if let pkgs = try? context.runner.run(executablePath: foundPath, arguments: ["list", "--formula"], timeoutSeconds: 6.0), pkgs.exitCode == 0 {
                        let list = pkgs.stdout.split(separator: "\n").map(String.init)
                        details.append("Formulae (\(list.count)): \(list.prefix(30).joined(separator: ", "))")
                    }
                    if let casks = try? context.runner.run(executablePath: foundPath, arguments: ["list", "--cask"], timeoutSeconds: 6.0), casks.exitCode == 0 {
                        let list = casks.stdout.split(separator: "\n").map(String.init)
                        details.append("Casks (\(list.count)): \(list.prefix(30).joined(separator: ", "))")
                    }
                }
                tools.append(DevToolEntry(name: check.name, version: firstLine, path: foundPath, details: details))
            } else {
                warnings.append("Timed out or failed querying \(check.name) at \(foundPath)")
            }
        }

        report.devTools = tools
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings, errors: errors)
    }
}
