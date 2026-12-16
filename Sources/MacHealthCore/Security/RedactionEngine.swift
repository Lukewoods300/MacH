import Foundation

public struct RedactionContext: Sendable {
    public let username: String
    public let homeDirectory: String
    public let computerName: String

    public init(
        username: String = NSUserName(),
        homeDirectory: String = NSHomeDirectory(),
        computerName: String = Host.current().localizedName ?? ""
    ) {
        self.username = username
        self.homeDirectory = homeDirectory
        self.computerName = computerName
    }
}

/// Centralized privacy and credential redaction engine for AI-ready reports.
public final class RedactionEngine: Sendable {
    private let context: RedactionContext

    public init(context: RedactionContext = RedactionContext()) {
        self.context = context
    }

    public func redactString(_ input: String) -> String {
        var output = input

        // 1. Structured replacements (exact context values first)
        if !context.homeDirectory.isEmpty {
            output = output.replacingOccurrences(of: context.homeDirectory, with: "~")
        }
        if !context.computerName.isEmpty && context.computerName.count >= 3 {
            output = output.replacingOccurrences(of: context.computerName, with: "<REDACTED_HOST>")
        }
        if !context.username.isEmpty && context.username.count >= 2 {
            // Replace /Users/<username> even if homeDirectory differed
            output = output.replacingOccurrences(of: "/Users/\(context.username)", with: "/Users/<USER>")
            // Word-boundary replacement for standalone username
            let escapedUser = NSRegularExpression.escapedPattern(for: context.username)
            output = replacingRegex(in: output, pattern: "\\b\(escapedUser)\\b", with: "<USER>")
        }

        // 2. Private key blocks
        output = replacingRegex(
            in: output,
            pattern: "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            with: "<REDACTED_PRIVATE_KEY>"
        )

        // 3. Hardware Serial Numbers & UUIDs
        output = replacingRegex(
            in: output,
            pattern: "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b",
            with: "<REDACTED_UUID>"
        )
        output = replacingRegex(
            in: output,
            pattern: "(?i)(Serial Number(?: \\(system\\))?|IOPlatformSerialNumber)\\s*[:=]\\s*[A-Z0-9]{8,14}",
            with: "$1: <REDACTED_SERIAL>"
        )

        // 4. MAC addresses
        output = replacingRegex(
            in: output,
            pattern: "\\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\\b",
            with: "<REDACTED_MAC>"
        )

        // 5. IPv4 addresses (keep 127.0.0.1 / 0.0.0.0 / * as structural listener markers if desired, or redact non-loopback)
        output = replacingRegex(
            in: output,
            pattern: "\\b(?!127\\.0\\.0\\.1\\b)(?!0\\.0\\.0\\.0\\b)(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b",
            with: "<REDACTED_IPv4>"
        )

        // 6. IPv6 addresses (standard & compressed forms with at least two colons and hex)
        output = replacingRegex(
            in: output,
            pattern: "(?i)\\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\\b",
            with: "<REDACTED_IPv6>"
        )

        // 7. Email addresses
        output = replacingRegex(
            in: output,
            pattern: "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b",
            with: "<REDACTED_EMAIL>"
        )

        // 8. API keys, tokens, and password-like assignments
        let secretPatterns: [(String, String)] = [
            ("(?i)\\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|password|passwd|pwd|bearer)\\s*[:=]\\s*['\"]?[A-Za-z0-9_\\-./+=]{8,}['\"]?", "$1=<REDACTED_SECRET>"),
            ("\\bsk-[A-Za-z0-9]{20,}\\b", "<REDACTED_API_KEY>"),
            ("\\bghp_[A-Za-z0-9]{20,}\\b", "<REDACTED_GITHUB_TOKEN>"),
            ("\\bAIza[0-9A-Za-z\\-_]{30,}\\b", "<REDACTED_GOOGLE_API_KEY>"),
            ("\\bAKIA[0-9A-Z]{16}\\b", "<REDACTED_AWS_KEY>")
        ]
        for (pattern, template) in secretPatterns {
            output = replacingRegex(in: output, pattern: pattern, with: template)
        }

        return output
    }

    /// Produces a deep-redacted AI-ready copy of an `InspectionReport`.
    public func makeAIReadyReport(from report: InspectionReport) -> InspectionReport {
        var r = report
        r.mode = "ai-ready"

        r.machineInfo.computerName = "<REDACTED_HOST>"
        r.machineInfo.username = "<USER>"
        r.machineInfo.homeDirectory = "~"
        r.machineInfo.diskUsageSummary = r.machineInfo.diskUsageSummary.map(redactString)

        r.securityPosture.softwareUpdateHistory = r.securityPosture.softwareUpdateHistory.map(redactString)
        r.securityPosture.securitySoftwareIndicators = r.securityPosture.securitySoftwareIndicators.map(redactString)
        r.securityPosture.notes = r.securityPosture.notes.map(redactString)

        r.applications = r.applications.map {
            AppEntry(
                name: redactString($0.name),
                bundleIdentifier: $0.bundleIdentifier,
                version: $0.version,
                path: redactString($0.path),
                scope: $0.scope,
                isDuplicateName: $0.isDuplicateName,
                source: $0.source
            )
        }

        r.signatures = r.signatures.map {
            SignatureInfo(
                appName: redactString($0.appName),
                path: redactString($0.path),
                verificationStatus: $0.verificationStatus,
                signingIdentifier: $0.signingIdentifier,
                teamIdentifier: $0.teamIdentifier,
                signingAuthority: redactString($0.signingAuthority),
                notarizationStatus: $0.notarizationStatus,
                errorDetail: $0.errorDetail.map(redactString)
            )
        }

        r.persistenceEntries = r.persistenceEntries.map {
            PersistenceEntry(
                label: redactString($0.label),
                scope: $0.scope,
                kind: $0.kind,
                program: redactString($0.program),
                programArguments: $0.programArguments.map(redactString),
                runAtLoad: $0.runAtLoad,
                path: redactString($0.path),
                signingIdentity: redactString($0.signingIdentity)
            )
        }

        r.networkListeners = r.networkListeners.map {
            NetworkListener(
                proto: $0.proto,
                address: redactString($0.address),
                port: $0.port,
                processName: redactString($0.processName),
                pid: $0.pid,
                executablePath: redactString($0.executablePath)
            )
        }

        r.devTools = r.devTools.map {
            DevToolEntry(
                name: $0.name,
                version: redactString($0.version),
                path: redactString($0.path),
                details: $0.details.map(redactString)
            )
        }

        r.browserExtensions = r.browserExtensions.map {
            BrowserExtension(
                browser: $0.browser,
                profile: redactString($0.profile),
                name: redactString($0.name),
                extensionId: $0.extensionId,
                version: $0.version,
                path: redactString($0.path)
            )
        }

        r.fileInventory.largestDirectories = r.fileInventory.largestDirectories.map {
            DirectorySizeEntry(path: redactString($0.path), sizeBytes: $0.sizeBytes, category: $0.category)
        }
        r.fileInventory.largeFiles = r.fileInventory.largeFiles.map {
            DirectorySizeEntry(path: redactString($0.path), sizeBytes: $0.sizeBytes, category: $0.category)
        }
        r.fileInventory.potentialLeftovers = r.fileInventory.potentialLeftovers.map(redactString)
        r.fileInventory.installerReceipts = r.fileInventory.installerReceipts.map(redactString)
        r.fileInventory.notableArchivesAndJars = r.fileInventory.notableArchivesAndJars.map(redactString)
        r.fileInventory.hiddenHomeDirectories = r.fileInventory.hiddenHomeDirectories.map(redactString)
        r.fileInventory.notes = r.fileInventory.notes.map(redactString)

        r.targetedHashes.targetDirectory = redactString(r.targetedHashes.targetDirectory)
        r.targetedHashes.entries = r.targetedHashes.entries.map {
            FileHashEntry(
                filename: redactString($0.filename),
                relativePath: redactString($0.relativePath),
                sizeBytes: $0.sizeBytes,
                modifiedAt: $0.modifiedAt,
                sha256: $0.sha256
            )
        }

        r.findings = r.findings.map {
            Finding(
                id: $0.id,
                module: $0.module,
                title: redactString($0.title),
                description: redactString($0.description),
                supportingEvidence: redactString($0.supportingEvidence),
                sourceCommandOrQuery: redactString($0.sourceCommandOrQuery),
                relevantPathOrApp: redactString($0.relevantPathOrApp),
                confidence: $0.confidence,
                recommendedInvestigation: $0.recommendedInvestigation.map(redactString)
            )
        }

        var redactedEvidence: [String: String] = [:]
        for (k, v) in r.rawEvidence {
            redactedEvidence[k] = redactString(v)
        }
        r.rawEvidence = redactedEvidence

        return r
    }

    private func replacingRegex(in text: String, pattern: String, with template: String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
            return text
        }
        let range = NSRange(text.startIndex..., in: text)
        return regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: template)
    }
}
