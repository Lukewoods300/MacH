import Foundation
import MacHealthCore

/// Entirely synthetic machine used by the golden test and the documented example.
enum Fixture {
    static let time = "2026-01-15T09:30:00-08:00"

    static let context = RedactionContext(
        username: "jdoe",
        homeDirectory: "/Users/jdoe",
        computerName: "Jane\u{2019}s Mac Studio",
        fullName: "Jane Doe",
        hostNames: ["Janes-Mac-Studio.local", "Janes-Mac-Studio"],
        salt: Data("fixture-salt-not-secret-0000".utf8)
    )

    static func section(_ key: String, _ module: ModuleID, _ title: String, _ columns: [String], _ rows: [[String]],
                        source: String, volatile: Bool = false, unavailable: String? = nil) -> DataSection {
        DataSection(key: key, module: module, title: title, columns: columns, rows: rows, sources: [source],
                    collectedAt: time, volatile: volatile, unavailableReason: unavailable)
    }

    static func report() -> InspectionReport {
        var r = InspectionReport(generatedAt: time)
        r.sensitiveValues = [
            SensitiveValue(kind: "SERIAL", value: "C02FAKE12345"),
            SensitiveValue(kind: "SSID", value: "DoeFamilyWiFi")
        ]

        var m = MachineInfo()
        m.modelName = "Mac Studio"
        m.modelIdentifier = "Mac14,14"
        m.chipOrProcessor = "Apple M2 Ultra"
        m.architecture = "arm64"
        m.cpuCoreCount = "24 logical cores"
        m.physicalMemory = "128 GiB"
        m.macOSVersion = "13.5"
        m.macOSBuild = "22G74"
        m.darwinKernel = "22.6.0"
        m.uptime = "09:30  up 3:36, 1 user, load averages: 2.36 2.14 1.88"
        m.bootVolume = "81.2 GB free of 2.0 TB (Data volume)"
        m.username = "jdoe"
        m.homeDirectory = "/Users/jdoe"
        m.computerName = "Jane\u{2019}s Mac Studio"
        r.machineInfo = m

        r.securityPosture.sipStatus = "System Integrity Protection status: enabled."
        r.securityPosture.gatekeeperStatus = "assessments enabled"
        r.securityPosture.fileVaultStatus = "FileVault is On."
        r.securityPosture.firewallStatus = "Firewall is disabled. (State = 0)"

        r.applications = [
            AppEntry(name: "Example Browser", bundleIdentifier: "com.example.browser", version: "151.1.93.136",
                     path: "/Applications/Example Browser.app", scope: "System / Shared", source: "filesystem",
                     architecture: "universal", origin: "Direct"),
            AppEntry(name: "Example Game", bundleIdentifier: "com.example.game", version: "1.0",
                     path: "/Applications/Games/Example Game.app", scope: "System / Shared", source: "filesystem",
                     architecture: "x86_64 (needs Rosetta)", origin: "Direct"),
            AppEntry(name: "Local Tool", bundleIdentifier: "com.jdoe.localtool", version: "0.1",
                     path: "/Users/jdoe/Applications/Local Tool.app", scope: "User", source: "filesystem",
                     architecture: "arm64", origin: "Direct")
        ]
        r.signatures = [
            SignatureInfo(appName: "Example Browser", path: "/Applications/Example Browser.app", verificationStatus: "Valid",
                          signingIdentifier: "com.example.browser", teamIdentifier: "AAAAAAAAAA",
                          signingAuthority: "Developer ID Application: Example Inc (AAAAAAAAAA)", notarizationStatus: "Notarized / Accepted"),
            SignatureInfo(appName: "Example Game", path: "/Applications/Games/Example Game.app", verificationStatus: "Failed",
                          signingIdentifier: "com.example.game", teamIdentifier: "BBBBBBBBBB",
                          signingAuthority: "Developer ID Application: Example Games (BBBBBBBBBB)",
                          notarizationStatus: "invalid resource directory (directory or signature have been modified)",
                          errorDetail: "a sealed resource is missing or invalid"),
            SignatureInfo(appName: "Local Tool", path: "/Users/jdoe/Applications/Local Tool.app", verificationStatus: "Ad-hoc",
                          signingIdentifier: "com.jdoe.localtool", teamIdentifier: "not set", signingAuthority: "Unknown",
                          notarizationStatus: "rejected")
        ]
        r.persistenceEntries = [
            PersistenceEntry(label: "com.example.updater", scope: "User", kind: "LaunchAgent",
                             program: "/Users/jdoe/Library/Example/updater",
                             programArguments: ["/Users/jdoe/Library/Example/updater", "--token", "hunter2hunter2"],
                             runAtLoad: "true", path: "/Users/jdoe/Library/LaunchAgents/com.example.updater.plist",
                             signingIdentity: "Program missing", state: "loaded, last exit 78", trigger: "at load")
        ]
        r.networkListeners = [
            NetworkListener(proto: "TCP", address: "*", port: "5000", processName: "ControlCenter", pid: "621", executablePath: "Unavailable"),
            NetworkListener(proto: "TCP", address: "127.0.0.1", port: "49188", processName: "language_server", pid: "615", executablePath: "Unavailable"),
            NetworkListener(proto: "TCP", address: "*", port: "22", processName: "(owner not visible: root or another user)", pid: "-", executablePath: "Unavailable")
        ]
        r.devTools = [DevToolEntry(name: "Git", version: "git version 2.39.3 (Apple Git-145)", path: "/usr/bin/git")]
        r.browserExtensions = [
            BrowserExtension(browser: "Brave", profile: "Default", name: "Example Reader", extensionId: "abcdefghijklmnopabcdefghijklmnop",
                             version: "1.0.0.6", path: "/Users/jdoe/x", permissions: "ALL SITES, storage"),
            BrowserExtension(browser: "Google Chrome", profile: "Default", name: "Example Reader", extensionId: "abcdefghijklmnopabcdefghijklmnop",
                             version: "1.0.0.6", path: "/Users/jdoe/y", permissions: "ALL SITES, storage")
        ]
        r.fileInventory.largestDirectories = [
            DirectorySizeEntry(path: "/Users/jdoe/Library/Caches", sizeBytes: 48_200_000_000, category: "Caches", isLowerBound: true),
            DirectorySizeEntry(path: "/Users/jdoe/Downloads", sizeBytes: 3_100_000_000, category: "Downloads", isLowerBound: false)
        ]
        r.fileInventory.potentialLeftovers = ["/Users/jdoe/Library/Application Support/OldThing"]

        r.sections = [
            section("security.settings", .security, "Security settings", ["Setting", "State"], [
                ["System Integrity Protection", "System Integrity Protection status: enabled."],
                ["Application firewall", "Firewall is disabled. (State = 0)"],
                ["XProtect definitions", "version 5300"]
            ], source: "/usr/bin/csrutil status"),
            section("security.privacyGrants", .security, "Privacy (TCC) grants", ["Service", "Client", "Decision", "Database"], [],
                    source: "sqlite3 -readonly <user TCC.db>", unavailable: "reading TCC grants requires Full Disk Access"),
            section("storage.volumes", .storage, "Volumes", ["Mount point", "Name", "Format", "Size", "Free", "Free (%)", "Internal"], [
                ["/System/Volumes/Data", "Data", "APFS", "2.0 TB", "81.2 GB", "4", "yes"]
            ], source: "URL volume resource values"),
            section("backup.timeMachine", .backup, "Time Machine", ["Property", "Value"], [["Destinations", "none configured"]],
                    source: "/usr/bin/tmutil destinationinfo"),
            section("updates.history", .backup, "Software Update history, newest first", ["Name", "Version", "Installed"], [
                ["Command Line Tools for Xcode", "14.3", "01/10/2026, 14:05:33"]
            ], source: "/usr/sbin/softwareupdate --history"),
            section("diagnostics.reports", .diagnostics, "Crash, hang and panic reports, last 30 days",
                    ["Process", "Kind", "Count", "Most recent", "Latest failure signature"],
                    [["Example Game", "crash or diagnostic", "4", "2026-01-14T22:10:00-08:00", "type:EXC_BAD_ACCESS"]],
                    source: "/Library/Logs/DiagnosticReports"),
            section("network.interfaces", .network, "Network interfaces", ["Interface", "Status", "MTU", "Addresses"], [
                ["en0", "active", "1500", "fe80::1c2b:3dff:fe4e:5f60%en0 192.168.1.42 2606:4700::6812:2628"]
            ], source: "/sbin/ifconfig -a"),
            section("network.dns", .network, "DNS", ["Property", "Value"], [["Name servers", "192.168.1.1, 1.1.1.1"]],
                    source: "/usr/sbin/scutil --dns"),
            section("persistence.shellProfiles", .persistence, "Shell startup files", ["File", "PATH changes"], [
                ["/Users/jdoe/.zshrc", "export PATH=/Users/jdoe/bin:$PATH"]
            ], source: "direct file read"),
            section("performance.vitals", .performance, "Memory, load and thermal state", ["Metric", "Value"], [
                ["Memory pressure level", "normal"], ["Swap usage", "total = 2048.00M  used = 512.00M  free = 1536.00M"]
            ], source: "/usr/sbin/sysctl", volatile: true)
        ]

        r.moduleResults = [
            ModuleExecutionResult(module: .security, status: .completed, durationMs: 90, startedAt: time),
            ModuleExecutionResult(module: .files, status: .partial, durationMs: 9000,
                                  warnings: ["Bounded scan of /Users/jdoe/Library/Caches"], startedAt: time)
        ]
        r.rawEvidence = ["note": "serial C02FAKE12345 on DoeFamilyWiFi, contact jane.doe@example.com"]
        r.findings = FindingsAnalyzer().analyze(r)
        return r
    }
}
