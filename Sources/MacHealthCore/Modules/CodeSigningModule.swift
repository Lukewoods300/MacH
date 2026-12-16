import Foundation

public struct CodeSigningModule: InspectionModule {
    public let id: ModuleID = .signing
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let errors: [String] = []
        var results: [SignatureInfo] = []

        // Inspect non-Apple applications (or all discovered user/third-party apps, capped at 100 for bounded runtime)
        let targetApps = report.applications
            .filter { !$0.bundleIdentifier.hasPrefix("com.apple.") }
            .prefix(100)

        if targetApps.isEmpty {
            warnings.append("No non-Apple applications found in inventory to inspect.")
        }

        for app in targetApps {
            var verificationStatus = "Unavailable"
            var signingId = "Unknown"
            var teamId = "Unknown"
            var authority = "Unknown"
            var notarization = "Unavailable"
            var errDetail: String? = nil

            do {
                let cs = try context.runner.run(
                    executablePath: "/usr/bin/codesign",
                    arguments: ["-dv", "--verbose=4", app.path],
                    timeoutSeconds: min(context.config.commandTimeoutSeconds, 4.0)
                )
                let combined = cs.stderr + "\n" + cs.stdout
                if combined.contains("code object is not signed at all") {
                    verificationStatus = "Unsigned"
                } else if cs.exitCode == 0 {
                    for line in combined.split(separator: "\n").map(String.init) {
                        if line.hasPrefix("Identifier=") {
                            signingId = String(line.dropFirst("Identifier=".count))
                        } else if line.hasPrefix("TeamIdentifier=") {
                            teamId = String(line.dropFirst("TeamIdentifier=".count))
                        } else if line.hasPrefix("Authority=") && authority == "Unknown" {
                            authority = String(line.dropFirst("Authority=".count))
                        } else if line.contains("Signature=adhoc") {
                            verificationStatus = "Ad-hoc"
                        }
                    }
                    if verificationStatus == "Unavailable" {
                        verificationStatus = "Valid"
                    }
                } else {
                    verificationStatus = "Failed"
                    errDetail = combined.trimmingCharacters(in: .whitespacesAndNewlines)
                }

                // spctl notarization / assessment check
                let sp = try context.runner.run(
                    executablePath: "/usr/sbin/spctl",
                    arguments: ["-a", "-t", "exec", "-vv", app.path],
                    timeoutSeconds: min(context.config.commandTimeoutSeconds, 4.0)
                )
                let spOut = (sp.stderr + "\n" + sp.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
                if sp.exitCode == 0 {
                    notarization = spOut.contains("Notarized") ? "Notarized / Accepted" : "Accepted"
                } else if !spOut.isEmpty {
                    notarization = spOut.split(separator: "\n").first.map(String.init) ?? "Rejected"
                }
            } catch {
                verificationStatus = "Unavailable"
                errDetail = error.localizedDescription
                warnings.append("Signing check unavailable for \(app.name): \(error.localizedDescription)")
            }

            results.append(SignatureInfo(
                appName: app.name,
                path: app.path,
                verificationStatus: verificationStatus,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                signingAuthority: authority,
                notarizationStatus: notarization,
                errorDetail: errDetail
            ))

            if verificationStatus == "Failed" {
                report.findings.append(Finding(
                    id: "SIG-FAIL-\(results.count)",
                    module: id,
                    title: "Code signature verification failed for \(app.name)",
                    description: "codesign returned a non-zero exit code during signature inspection. Failed verification warrants investigation, not automatic condemnation.",
                    supportingEvidence: errDetail ?? "codesign exit non-zero",
                    sourceCommandOrQuery: "/usr/bin/codesign -dv --verbose=4",
                    relevantPathOrApp: app.path,
                    confidence: .confirmed,
                    recommendedInvestigation: "Inspect application integrity or reinstall from the official vendor."
                ))
            }
        }

        report.signatures = results
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: errors.isEmpty ? (warnings.isEmpty ? .completed : .partial) : .partial, durationMs: durationMs, warnings: warnings, errors: errors)
    }
}
