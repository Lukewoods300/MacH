import Foundation
import CryptoKit

public struct RedactionContext: Sendable {
    public let username: String
    public let homeDirectory: String
    public let computerName: String
    public let fullName: String
    public let hostNames: [String]
    public let secrets: [SensitiveValue]
    /// Keys the placeholder suffixes. See `StorageManager.redactionSalt()`.
    public let salt: Data

    public init(
        username: String = NSUserName(),
        homeDirectory: String = NSHomeDirectory(),
        computerName: String = Host.current().localizedName ?? "",
        fullName: String = NSFullUserName(),
        hostNames: [String] = RedactionContext.systemHostNames(),
        secrets: [SensitiveValue] = [],
        salt: Data = StorageManager().redactionSalt()
    ) {
        self.username = username
        self.homeDirectory = homeDirectory
        self.computerName = computerName
        self.fullName = fullName
        self.hostNames = hostNames
        self.secrets = secrets
        self.salt = salt
    }

    public static func systemHostNames() -> [String] {
        var buffer = [CChar](repeating: 0, count: 256)
        guard gethostname(&buffer, buffer.count) == 0 else { return [] }
        let name = String(cString: buffer)
        let short = name.split(separator: ".").first.map(String.init) ?? name
        return [name, short].filter { !$0.isEmpty && $0.lowercased() != "localhost" }
    }
}

/// Centralized privacy and credential redaction engine for AI-ready reports.
///
/// Placeholders are stable: the same value always yields the same token, so an LLM can still
/// see that two rows refer to the same address, and two reports can be diffed.
public final class RedactionEngine: Sendable {
    private let context: RedactionContext
    private let localNames: LocalNames

    /// Names found in report sections that can identify an employer, a network or a person.
    private struct LocalNames: Sendable {
        var domains: [String] = []
        var volumes: [String] = []
    }

    private static let genericVolumes: Set<String> = [
        "", "-", "data", "macintosh hd", "macintosh hd - data", "recovery"
    ]

    /// Account names that are also ordinary words or paths; only their `/Users/` form is replaced.
    private static let commonWords: Set<String> = [
        "admin", "administrator", "user", "users", "dev", "developer", "test", "root", "mac",
        "apple", "guest", "home", "system", "local", "shared", "library"
    ]

    /// Public DNS resolvers name a provider, not the machine or its network.
    private static let publicResolvers: Set<String> = [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220"
    ]

    /// Encoded report keys whose values are identifiers or enums produced by this tool.
    private static let passthroughKeys: Set<String> = [
        "module", "status", "confidence", "severity", "mode", "key", "id", "columns",
        "reportVersion", "toolVersion", "generatedAt", "collectedAt", "sha256"
    ]

    /// Version strings look like IPv4 addresses ("151.1.93.136"), so addresses are not matched there.
    private static let versionKeys: Set<String> = ["version", "macOSVersion", "macOSBuild", "darwinKernel"]

    public init(context: RedactionContext = RedactionContext()) {
        self.context = context
        self.localNames = LocalNames()
    }

    private init(context: RedactionContext, localNames: LocalNames) {
        self.context = context
        self.localNames = localNames
    }

    public func redactString(_ input: String) -> String {
        redactString(input, addresses: true)
    }

    private func redactString(_ input: String, addresses: Bool) -> String {
        var output = input

        // 1. Private key blocks and credentials, before anything rewrites parts of them.
        output = replacing(output, "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", "<SECRET:private-key>")
        let secretPatterns: [(String, String)] = [
            ("\\bsk-(?:ant-|proj-)?[A-Za-z0-9_\\-]{20,}", "<SECRET:api-key>"),
            ("\\bgh[pousr]_[A-Za-z0-9]{20,}", "<SECRET:github-token>"),
            ("\\bgithub_pat_[A-Za-z0-9_]{20,}", "<SECRET:github-token>"),
            ("\\bglpat-[A-Za-z0-9_\\-]{16,}", "<SECRET:gitlab-token>"),
            ("\\bnpm_[A-Za-z0-9]{30,}", "<SECRET:npm-token>"),
            ("\\bxox[abprs]-[A-Za-z0-9\\-]{10,}", "<SECRET:slack-token>"),
            ("\\bAIza[0-9A-Za-z\\-_]{30,}", "<SECRET:google-api-key>"),
            ("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b", "<SECRET:aws-key>"),
            ("\\beyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}", "<SECRET:jwt>"),
            ("(?i)\\b(bearer)\\s+[A-Za-z0-9._~+/=\\-]{8,}", "$1 <SECRET>"),
            ("(?i)\\b([a-z][a-z0-9+.\\-]*://)[^/\\s:@]+:[^/\\s@]+@", "$1<SECRET>@"),
            ("(?i)(--?(?:token|password|passwd|secret|api-?key|auth|access-?key)(?:=|\\s+))(?!<)[^\\s|]{4,}", "$1<SECRET>"),
            ("(?i)\\b([A-Za-z0-9_]*(?:api[_-]?key|access[_-]?key|token|secret|password|passwd|pwd)[A-Za-z0-9_]*)\\s*[:=]\\s*(?!<)[\"']?[^\\s\"'|`,;<]{6,}[\"']?", "$1=<SECRET>")
        ]
        for (pattern, template) in secretPatterns {
            output = replacing(output, pattern, template)
        }

        // 2. Home directories.
        if context.homeDirectory.count > 1 {
            let home = NSRegularExpression.escapedPattern(for: context.homeDirectory)
            output = replacing(output, home + "(?![A-Za-z0-9._\\-])", "~")
        }
        output = replacingMatches(output, "/Users/(?!Shared\\b)([^/\\s\"'`|<>:,()]+)") { match in
            let name = String(match.dropFirst("/Users/".count))
            if name.caseInsensitiveCompare(self.context.username) == .orderedSame { return "/Users/<USER>" }
            return "/Users/<OTHER-USER:\(self.token(name))>"
        }

        // 3. Exact machine values: host names, serial numbers, hardware UUIDs, network names.
        var exact: [(value: String, placeholder: String)] = []
        for host in [context.computerName] + context.hostNames {
            exact.append((host, "<HOST>"))
        }
        for secret in context.secrets {
            exact.append((secret.value, secret.kind == "SSID" ? "<SSID:\(token(secret.value))>" : "<\(secret.kind)>"))
        }
        for item in exact.sorted(by: { $0.value.count > $1.value.count }) where item.value.count >= 3 {
            let straight = item.value.replacingOccurrences(of: "\u{2019}", with: "'")
            for variant in [item.value, straight, straight.replacingOccurrences(of: "'", with: "\u{2019}")] {
                output = output.replacingOccurrences(of: variant, with: item.placeholder, options: .caseInsensitive)
            }
        }

        // 4. Email addresses, before the account name can split them.
        output = replacingMatches(output, "\\b[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}\\b") {
            "<EMAIL:\(self.token($0.lowercased()))>"
        }

        // Internal domains and their subdomains. After emails, so an address stays one token.
        for domain in localNames.domains.sorted(by: { $0.count > $1.count }) {
            let pattern = "(?i)(?<![A-Za-z0-9_.\\-])(?:[A-Za-z0-9_\\-]+\\.)*"
                + NSRegularExpression.escapedPattern(for: domain)
                + "(?![A-Za-z0-9_\\-]|\\.[A-Za-z0-9])"
            output = replacingMatches(output, pattern) { self.placeholder("HOSTNAME", $0) }
        }

        // Volume names inside paths. Known names first, because they may be followed by prose.
        for volume in localNames.volumes.sorted(by: { $0.count > $1.count }) {
            output = output.replacingOccurrences(
                of: "/Volumes/" + volume, with: "/Volumes/" + placeholder("VOLUME", volume), options: .caseInsensitive)
        }
        // The lookbehind leaves system paths such as /System/Volumes/Data alone.
        output = replacingMatches(output, "(?<![A-Za-z0-9_\\-])/Volumes/(?!Macintosh HD(?![^/]))[^/<\\n\"`|:,;]+") {
            "/Volumes/" + self.placeholder("VOLUME", String($0.dropFirst("/Volumes/".count)))
        }

        // 5. Person names.
        output = redactNames(output)
        output = replacing(
            output,
            "(?<![A-Za-z])[A-Z][a-z]+['\u{2019}]s(?= (?:iPhone|iPad|AirPods|Mac|MacBook|Apple|Watch|HomePod|Magic|Keyboard|Mouse|Trackpad))",
            "<PERSON>'s"
        )

        // 6. Hardware identifiers.
        output = replacingMatches(output, "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b") {
            "<UUID:\(self.token($0.lowercased()))>"
        }
        output = replacing(output, "(?i)(Serial Number(?: \\(system\\))?|IOPlatformSerialNumber|serial_number)([\"']?\\s*[:=]\\s*[\"']?)[A-Z0-9]{8,14}", "$1$2<SERIAL>")

        guard addresses else { return output }

        // 7. MAC, IPv4 and IPv6 addresses.
        output = replacingMatches(output, "(?<![0-9A-Fa-f:\\-])(?:[0-9A-Fa-f]{1,2}[:\\-]){5}[0-9A-Fa-f]{1,2}(?![0-9A-Fa-f:\\-])") {
            "<MAC:\(self.token($0.lowercased()))>"
        }
        output = replacingMatches(output, "(?<![0-9A-Za-z.])(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?![0-9]|\\.[0-9])") {
            self.redactIPv4($0)
        }
        // Candidates are validated with inet_pton so clock times such as 14:05:33 survive.
        output = replacingMatches(output, "(?<![0-9A-Za-z_.:])(?=[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:)[0-9A-Fa-f:]+(?:(?<=:)(?:\\d{1,3}\\.){3}\\d{1,3})?(?:%[A-Za-z0-9]+)?(?![A-Za-z_])") {
            self.redactIPv6($0)
        }
        return output
    }

    private func redactNames(_ input: String) -> String {
        var output = input
        let parts = context.fullName.split(separator: " ").map(String.init)
        func usable(_ name: String) -> Bool {
            name.count >= 3 && !Self.commonWords.contains(name.lowercased())
        }
        func whole(_ name: String) -> String {
            "(?i)(?<![A-Za-z0-9])" + NSRegularExpression.escapedPattern(for: name) + "(?![A-Za-z0-9])"
        }

        if parts.count >= 2 {
            output = replacing(output, whole(context.fullName), "<USER-NAME>")
            // "jsmith", "john.smith" and friends, even inside longer handles.
            for separator in ["", ".", "-", "_"] {
                let joined = parts.joined(separator: separator)
                output = output.replacingOccurrences(of: joined, with: "<USER-NAME>", options: .caseInsensitive)
            }
        }
        if usable(context.username) {
            output = replacing(output, whole(context.username), "<USER>")
        }
        for part in parts where usable(part) && part.caseInsensitiveCompare(context.username) != .orderedSame {
            output = replacing(output, whole(part), "<USER-NAME>")
        }
        return output
    }

    private func redactIPv4(_ address: String) -> String {
        let octets = address.split(separator: ".").compactMap { Int($0) }
        guard octets.count == 4 else { return address }
        // Loopback, unspecified, netmasks, multicast and public resolvers identify nothing personal.
        if octets[0] == 127 || address == "0.0.0.0" || octets[0] >= 224 || Self.publicResolvers.contains(address) {
            return address
        }
        let scope: String
        switch (octets[0], octets[1]) {
        case (10, _), (192, 168), (172, 16...31), (100, 64...127): scope = "private"
        case (169, 254): scope = "linklocal"
        default: scope = "public"
        }
        return "<IPv4-\(scope):\(token(address))>"
    }

    private func redactIPv6(_ candidate: String) -> String {
        var text = candidate
        var trailing = ""
        if text.hasSuffix(":") && !text.hasSuffix("::") {
            text.removeLast()
            trailing = ":"
        }
        let pieces = text.split(separator: "%", maxSplits: 1).map(String.init)
        guard let bare = pieces.first else { return candidate }
        var storage = in6_addr()
        guard inet_pton(AF_INET6, bare, &storage) == 1 else { return candidate }
        let lower = bare.lowercased()
        if lower == "::1" || lower == "::" || lower.hasPrefix("ff") { return candidate }
        let scope: String
        if lower.hasPrefix("fe8") || lower.hasPrefix("fe9") || lower.hasPrefix("fea") || lower.hasPrefix("feb") {
            scope = "linklocal"
        } else if lower.hasPrefix("fc") || lower.hasPrefix("fd") {
            scope = "private"
        } else {
            scope = "global"
        }
        let zone = pieces.count > 1 ? "%" + pieces[1] : ""
        return "<IPv6-\(scope):\(token(lower))>\(zone)" + trailing
    }

    private func placeholder(_ kind: String, _ value: String) -> String {
        "<\(kind):\(token(value.lowercased()))>"
    }

    /// Replaces names that no text pattern can recognise, using the column they were collected into.
    private func tokenizeNames(in sections: [DataSection]) -> (sections: [DataSection], names: LocalNames) {
        var names = LocalNames()

        func hostname(_ value: String) -> String {
            let lower = value.lowercased()
            // Loopback, mDNS and reverse-lookup zones are the same on every Mac.
            if value.hasPrefix("<") || lower.hasPrefix("localhost") || lower == "broadcasthost"
                || lower == "local" || lower.hasSuffix(".arpa") {
                return value
            }
            // A single label such as "db" is only replaced where it was listed.
            if lower.contains(".") { names.domains.append(lower) }
            return placeholder("HOSTNAME", value)
        }

        // Bluetooth names also appear as audio device names, so collect them before rewriting.
        var bluetooth = Set<String>()
        for section in sections where section.key == "peripherals.devices" {
            for row in section.rows where row.count > 1 && row[0].hasPrefix("Bluetooth") {
                bluetooth.insert(row[1])
            }
        }

        let result = sections.map { section -> DataSection in
            var copy = section
            switch section.key {
            case "network.hosts":
                copy.rows = section.rows.map { row in
                    guard let entry = row.first else { return row }
                    // Trailing comments are free text and are dropped.
                    let fields = (entry.components(separatedBy: "#").first ?? "")
                        .split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                    guard let address = fields.first else { return [""] }
                    return [([address] + fields.dropFirst().map(hostname)).joined(separator: " ")]
                }
            case "network.dns":
                copy.rows = section.rows.map { row in
                    guard row.count > 1, row[0] == "Search and resolver domains" else { return row }
                    return [row[0], row[1].components(separatedBy: ", ").map(hostname).joined(separator: ", ")]
                }
            case "storage.volumes":
                guard let column = section.columns.firstIndex(of: "Name") else { break }
                copy.rows = section.rows.map { row in
                    guard column < row.count, !row[column].hasPrefix("<"),
                          !Self.genericVolumes.contains(row[column].lowercased()) else { return row }
                    var changed = row
                    names.volumes.append(row[column])
                    changed[column] = placeholder("VOLUME", row[column])
                    return changed
                }
            case "peripherals.devices":
                copy.rows = section.rows.map { row in
                    guard row.count > 1, row[0].hasPrefix("Bluetooth") || (row[0] == "Audio" && bluetooth.contains(row[1])),
                          !row[1].hasPrefix("<") else { return row }
                    var changed = row
                    changed[1] = placeholder("DEVICE", row[1])
                    return changed
                }
            default:
                break
            }
            return copy
        }
        return (result, names)
    }

    private func token(_ value: String) -> String {
        var data = context.salt
        data.append(Data(value.utf8))
        return SHA256.hash(data: data).prefix(3).map { String(format: "%02x", $0) }.joined()
    }

    /// Produces a deep-redacted AI-ready copy of an `InspectionReport`.
    ///
    /// Every string in the encoded report is scrubbed, so a new field cannot be forgotten.
    public func makeAIReadyReport(from report: InspectionReport) -> InspectionReport {
        let tokenized = tokenizeNames(in: report.sections)
        let engine = RedactionEngine(context: RedactionContext(
            username: context.username,
            homeDirectory: context.homeDirectory,
            computerName: context.computerName,
            fullName: context.fullName,
            hostNames: context.hostNames,
            secrets: context.secrets + report.sensitiveValues,
            salt: context.salt
        ), localNames: tokenized.names)

        var input = report
        input.sections = tokenized.sections
        // Finding IDs skip the string walk, and some embed a mount point.
        input.findings = report.findings.map { finding in
            Finding(
                id: engine.redactString(finding.id),
                module: finding.module,
                title: finding.title,
                description: finding.description,
                supportingEvidence: finding.supportingEvidence,
                sourceCommandOrQuery: finding.sourceCommandOrQuery,
                relevantPathOrApp: finding.relevantPathOrApp,
                confidence: finding.confidence,
                recommendedInvestigation: finding.recommendedInvestigation,
                severity: finding.severity
            )
        }
        input.mode = "ai-ready"
        input.sensitiveValues = []
        input.machineInfo.computerName = "<HOST>"
        input.machineInfo.username = "<USER>"
        input.machineInfo.homeDirectory = "~"

        do {
            let encoded = try JSONEncoder().encode(input)
            let object = try JSONSerialization.jsonObject(with: encoded)
            let scrubbed = engine.walk(object, key: "")
            let data = try JSONSerialization.data(withJSONObject: scrubbed)
            return try JSONDecoder().decode(InspectionReport.self, from: data)
        } catch {
            // Fail closed: never hand back unredacted content.
            var empty = InspectionReport(generatedAt: report.generatedAt, mode: "ai-ready")
            empty.findings = [Finding(
                id: "REDACT-FAIL",
                module: .security,
                title: "Redaction failed; report content withheld",
                description: "The redaction pass could not complete, so no collected data is included.",
                supportingEvidence: "Internal encoding error",
                sourceCommandOrQuery: "RedactionEngine",
                relevantPathOrApp: "-",
                confidence: .confirmed,
                severity: .high
            )]
            return empty
        }
    }

    private func walk(_ value: Any, key: String) -> Any {
        if let text = value as? String {
            return redactString(text, addresses: !Self.versionKeys.contains(key))
        }
        if let array = value as? [Any] {
            if key == "programArguments", let arguments = array as? [String] {
                return redactArguments(arguments)
            }
            return array.map { walk($0, key: key) }
        }
        guard let dictionary = value as? [String: Any] else { return value }

        var result: [String: Any] = [:]
        let columns = dictionary["columns"] as? [String]
        for (name, child) in dictionary {
            if name == "rows", let columns = columns, let rows = child as? [[String]] {
                result[name] = rows.map { row in
                    row.enumerated().map { index, cell -> String in
                        let column = index < columns.count ? columns[index].lowercased() : ""
                        let isVersion = column.contains("version") || column.contains("build")
                        return redactString(cell, addresses: !isVersion)
                    }
                }
            } else if Self.passthroughKeys.contains(name) {
                result[name] = child
            } else {
                result[name] = walk(child, key: name)
            }
        }
        return result
    }

    /// A secret can sit in the element after its flag, where no single-string pattern sees it.
    private func redactArguments(_ arguments: [String]) -> [String] {
        var hideNext = false
        return arguments.map { argument in
            if hideNext {
                hideNext = false
                return "<SECRET>"
            }
            hideNext = argument.range(
                of: "(?i)^--?(token|password|passwd|secret|api-?key|auth|access-?key)$",
                options: .regularExpression
            ) != nil
            return redactString(argument)
        }
    }

    private func replacing(_ text: String, _ pattern: String, _ template: String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
            return text
        }
        let range = NSRange(text.startIndex..., in: text)
        return regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: template)
    }

    private func replacingMatches(_ text: String, _ pattern: String, _ transform: (String) -> String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
            return text
        }
        let matches = regex.matches(in: text, options: [], range: NSRange(text.startIndex..., in: text))
        guard !matches.isEmpty else { return text }
        var result = text
        // Replace from the end so earlier ranges stay valid.
        for match in matches.reversed() {
            guard let range = Range(match.range, in: result) else { continue }
            result.replaceSubrange(range, with: transform(String(result[range])))
        }
        return result
    }
}
