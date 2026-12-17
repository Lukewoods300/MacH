import Foundation

public struct CodeSigningModule: InspectionModule {
    public let id: ModuleID = .signing
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []

        let targetApps = Array(report.applications
            .filter { !$0.bundleIdentifier.hasPrefix("com.apple.") }
            .prefix(150))

        if targetApps.isEmpty {
            warnings.append("No non-Apple applications found in inventory to inspect.")
        }

        // Verification hashes whole bundles, so large apps are checked in parallel.
        let collected = Collected(count: targetApps.count)
        DispatchQueue.concurrentPerform(iterations: targetApps.count) { index in
            collected.set(index, inspect(targetApps[index], context: context))
        }
        report.signatures = collected.values

        let unchecked = report.signatures.filter {
            $0.verificationStatus == "Unavailable" || $0.verificationStatus == "Signed (not verified)"
                || $0.notarizationStatus.hasPrefix("unavailable")
        }
        if !unchecked.isEmpty {
            warnings.append("\(unchecked.count) application(s) could not be fully checked; see the signature column for the reason.")
        }
        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    private func inspect(_ app: AppEntry, context: InspectionContext) -> SignatureInfo {
        let probe = Probe(context: context)
        var status = "Unavailable"
        var signingId = "Unknown"
        var teamId = "Unknown"
        var authority = "Unknown"
        var detail: String? = nil

        // `codesign -d` only prints what the signature claims; `--verify` checks the sealed contents.
        let display = probe.run("/usr/bin/codesign", ["-dv", "--verbose=4", app.path], timeout: 10, acceptNonZero: true)
        let text = display.output ?? ""
        var adhoc = false
        for line in text.split(separator: "\n").map(String.init) {
            if line.hasPrefix("Identifier=") {
                signingId = String(line.dropFirst("Identifier=".count))
            } else if line.hasPrefix("TeamIdentifier=") {
                teamId = String(line.dropFirst("TeamIdentifier=".count))
            } else if line.hasPrefix("Authority=") && authority == "Unknown" {
                authority = String(line.dropFirst("Authority=".count))
            } else if line.contains("Signature=adhoc") {
                adhoc = true
            }
        }

        if text.contains("code object is not signed at all") {
            status = "Unsigned"
        } else if display.output == nil || display.exitCode != 0 {
            detail = display.reason ?? text
        } else {
            // No --strict: it rejects harmless Finder attributes that browsers commonly carry.
            let verify = probe.run("/usr/bin/codesign", ["--verify", app.path], timeout: 30, acceptNonZero: true)
            if verify.output == nil {
                status = "Signed (not verified)"
                detail = verify.reason
            } else if verify.exitCode == 0 {
                status = adhoc ? "Ad-hoc" : "Valid"
            } else if adhoc && (verify.output ?? "").contains("code has no resources") {
                // A linker-signed executable in an unsealed bundle: a build shortcut, not a modification.
                status = "Ad-hoc"
                detail = "bundle resources are not sealed (linker signature only)"
            } else {
                status = "Failed"
                detail = verify.output
            }
        }

        let assessment = probe.run("/usr/sbin/spctl", ["-a", "-t", "exec", "-vv", app.path], timeout: 30, acceptNonZero: true)
        let notarization: String
        if let output = assessment.output {
            if assessment.exitCode == 0 {
                notarization = output.contains("Notarized") ? "Notarized / Accepted" : "Accepted"
            } else {
                // Drop the leading "<path>: " so the verdict is not buried behind a long path.
                let first = output.split(separator: "\n").first.map(String.init) ?? "rejected"
                notarization = first.replacingOccurrences(of: "\(app.path): ", with: "")
            }
        } else {
            notarization = "unavailable: \(assessment.reason ?? "no output")"
        }

        return SignatureInfo(
            appName: app.name, path: app.path, verificationStatus: status, signingIdentifier: signingId,
            teamIdentifier: teamId, signingAuthority: authority, notarizationStatus: notarization, errorDetail: detail
        )
    }

    private final class Collected: @unchecked Sendable {
        private let lock = NSLock()
        private var slots: [SignatureInfo?]

        init(count: Int) {
            slots = Array(repeating: nil, count: count)
        }

        func set(_ index: Int, _ value: SignatureInfo) {
            lock.lock()
            slots[index] = value
            lock.unlock()
        }

        var values: [SignatureInfo] {
            lock.lock()
            defer { lock.unlock() }
            return slots.compactMap { $0 }
        }
    }
}
