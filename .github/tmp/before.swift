import Foundation

// Compiled against main's Models, MarkdownReporter and RedactionEngine to produce a true "before".
let time = "2026-01-15T17:30:00Z"
var r = InspectionReport(generatedAt: time)

var m = MachineInfo()
m.modelIdentifier = "Mac14,14"
m.chipOrProcessor = "Apple M2 Ultra"
m.architecture = "arm64"
m.cpuCoreCount = "24 logical cores"
m.physicalMemory = "128 GB"
m.macOSVersion = "13.5"
m.macOSBuild = "22G74"
m.darwinKernel = "22.6.0"
m.uptime = "09:30  up 3:36, 1 user, load averages: 2.36 2.14 1.88"
m.bootVolume = "/dev/disk3s1s1  1.8Ti  8.9Gi  1.7Ti     1%  356048 4294310798    0%   /"
m.username = "jdoe"
m.homeDirectory = "/Users/jdoe"
r.machineInfo = m
r.rawEvidence = ["sw_vers": "ProductName:\t\tmacOS\nProductVersion:\t\t13.5\nBuildVersion:\t\t22G74"]

r.securityPosture.sipStatus = "System Integrity Protection status: enabled."
r.securityPosture.gatekeeperStatus = "assessments enabled"
r.securityPosture.fileVaultStatus = "FileVault is On."
r.securityPosture.firewallStatus = "Firewall is disabled. (State = 0)"
r.securityPosture.softwareUpdateHistory = [
    "Display Name                                       Version    Date",
    "------------                                       -------    ----",
    "Command Line Tools for Xcode                       14.3       01/10/2026, 14:05:33"
]
r.applications = [
    AppEntry(name: "Example Browser.app", bundleIdentifier: "com.example.browser", version: "151.1.93.136",
             path: "/Applications/Example Browser.app", scope: "System / Shared", source: "osquery"),
    AppEntry(name: "Example Game.app", bundleIdentifier: "com.example.game", version: "1.0",
             path: "/Applications/Games/Example Game.app", scope: "System / Shared", source: "osquery")
]
r.signatures = [
    SignatureInfo(appName: "Example Game.app", path: "/Applications/Games/Example Game.app", verificationStatus: "Valid",
                  signingIdentifier: "com.example.game", teamIdentifier: "BBBBBBBBBB",
                  signingAuthority: "Developer ID Application: Example Games (BBBBBBBBBB)",
                  notarizationStatus: "/Applications/Games/Example Game.app: invalid resource directory (directory or signature have been modified)")
]
r.persistenceEntries = [
    PersistenceEntry(label: "com.example.updater", scope: "User", kind: "LaunchAgent",
                     program: "/Users/jdoe/Library/Example/updater", programArguments: [], runAtLoad: "true",
                     path: "/Users/jdoe/Library/LaunchAgents/com.example.updater.plist", signingIdentity: "Unavailable")
]
r.networkListeners = [
    NetworkListener(proto: "UDP", address: "*", port: "*", processName: "loginwind", pid: "366", executablePath: "-"),
    NetworkListener(proto: "TCP", address: "*", port: "5000", processName: "ControlCe", pid: "621", executablePath: "-"),
    NetworkListener(proto: "UDP", address: "[2606:4700:10::1c2b]:64996->[2606:4700::6812:2628]", port: "443",
                    processName: "Brave\\x20", pid: "762", executablePath: "-")
]
r.moduleResults = [
    ModuleExecutionResult(module: .security, status: .completed, durationMs: 90),
    ModuleExecutionResult(module: .files, status: .partial, durationMs: 518,
                          warnings: ["Bounded traversal limit reached in /Users/jdoe/Library/Caches (maxDepth=3, maxFiles=2000)."])
]
r.fileInventory.largestDirectories = [
    DirectorySizeEntry(path: "/Users/jdoe/Library/Caches", sizeBytes: 860_000_000, category: "Caches")
]

let redactor = RedactionEngine(context: RedactionContext(username: "jdoe", homeDirectory: "/Users/jdoe", computerName: "Janes-Mac-Studio"))
print(MarkdownReporter().render(report: redactor.makeAIReadyReport(from: r)))
