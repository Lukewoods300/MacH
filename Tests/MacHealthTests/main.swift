import Foundation
import MacHealthCore

struct MockRunner: CommandExecuting, @unchecked Sendable {
    var osqueryPresent: Bool = false
    var osqueryErrorMode: Bool = false
    var mockOutputs: [String: CommandOutput] = [:]

    func executableExists(_ path: String) -> Bool {
        if path.contains("osqueryi") { return osqueryPresent }
        return SafeRunner.allowlistedExecutables.contains(path)
    }

    func run(executablePath: String, arguments: [String], timeoutSeconds: TimeInterval) throws -> CommandOutput {
        try SafeRunner().validate(executablePath: executablePath, arguments: arguments)
        if let out = mockOutputs[executablePath] {
            return out
        }
        return CommandOutput(executable: executablePath, arguments: arguments, exitCode: 0, stdout: "", stderr: "")
    }

    func runOsquery(queryID: SafeRunner.ReviewedOsqueryQuery, timeoutSeconds: TimeInterval) throws -> CommandOutput {
        if !osqueryPresent {
            throw SafeRunnerError.executableNotFound("/usr/local/bin/osqueryi")
        }
        if osqueryErrorMode {
            return CommandOutput(executable: "/usr/local/bin/osqueryi", arguments: [], exitCode: 1, stdout: "", stderr: "Error: no such table")
        }
        return CommandOutput(executable: "/usr/local/bin/osqueryi", arguments: [], exitCode: 0, stdout: "[]", stderr: "")
    }
}

func assertTrue(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

/// A collector that never returns in time, for the watchdog check.
struct StuckModule: InspectionModule {
    let id: ModuleID = .network
    func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        Thread.sleep(forTimeInterval: 30)
        return ModuleExecutionResult(module: id, status: .completed, durationMs: 0)
    }
}

print("▸ Running MacHealthCore automated validation suite (22 checks)...")

// 1. All commands execute without sudo
assertTrue(!SafeRunner.allowlistedExecutables.contains("/usr/bin/sudo"), "sudo must never be allowlisted")
do {
    try SafeRunner().validate(executablePath: "/usr/bin/sudo", arguments: ["-l"])
    assertTrue(false, "sudo validation should throw")
} catch {
    // expected
}
print("  [1/22] PASS: No sudo permitted")

// 2. No destructive filesystem operations & overwrite protection
let tempBase = FileManager.default.temporaryDirectory.appendingPathComponent("MacHealthTest-\(UUID().uuidString)")
let storage = StorageManager(baseDirectory: tempBase)
try! storage.ensureDirectories()
let testFile = storage.reportsDirectory.appendingPathComponent("test.md")
try! storage.writeSafe(data: Data("v1".utf8), to: testFile, allowExplicitOverwrite: false)
do {
    try storage.writeSafe(data: Data("v2".utf8), to: testFile, allowExplicitOverwrite: false)
    assertTrue(false, "Overwrite without approval should throw")
} catch StorageError.fileAlreadyExists {
    // expected
}
print("  [2/22] PASS: Overwrite protection enforced")

// 3. No arbitrary shell command execution
for forbidden in ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/osascript"] {
    do {
        try SafeRunner().validate(executablePath: forbidden, arguments: ["-c", "echo pwn"])
        assertTrue(false, "\(forbidden) should be rejected")
    } catch {
        // expected
    }
}
print("  [3/22] PASS: Arbitrary shell execution blocked")

// 4. No network APIs in SafeRunner allowlist
assertTrue(!SafeRunner.allowlistedExecutables.contains("/usr/bin/curl"), "curl must not be allowlisted")
assertTrue(!SafeRunner.allowlistedExecutables.contains("/usr/bin/nc"), "nc must not be allowlisted")
print("  [4/22] PASS: Network utilities excluded")

// 5. Report writes restricted to permitted destinations
do {
    try storage.writeSafe(data: Data("x".utf8), to: URL(fileURLWithPath: "/tmp/outside.md"), allowExplicitOverwrite: true, explicitlySelected: false)
    assertTrue(false, "Unapproved outside write should throw")
} catch StorageError.destinationOutsidePermittedScope {
    // expected
}
do {
    try storage.writeSafe(data: Data("x".utf8), to: URL(fileURLWithPath: "/Library/outside.md"), allowExplicitOverwrite: true, explicitlySelected: true)
    assertTrue(false, "System directory write should throw even if explicitlySelected")
} catch StorageError.destinationOutsidePermittedScope {
    // expected
}
print("  [5/22] PASS: Write scope strictly bounded")

// 6. Redaction handles sensitive values
let ctx = RedactionContext(username: "alice", homeDirectory: "/Users/alice", computerName: "Alice-MacStudio",
                           fullName: "Alice Liddell", hostNames: [], salt: Data("test-salt-0000000000".utf8))
let redactor = RedactionEngine(context: ctx)
let sensitive = """
User: alice at /Users/alice/Documents on Alice-MacStudio
Email: alice@example.com
IPv4: 192.168.1.42 and loopback 127.0.0.1
IPv6: 2001:0db8:85a3:0000:0000:8a2e:0370:7334
MAC: AA:BB:CC:DD:EE:FF
UUID: 550E8400-E29B-41D4-A716-446655440000
Token: ghp_1234567890abcdef1234567890abcdef
API_KEY=sk-1234567890abcdef1234567890abcdef
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA
-----END RSA PRIVATE KEY-----
"""
let redacted = redactor.redactString(sensitive)
assertTrue(!redacted.contains("alice"), "Username/email should be redacted")
assertTrue(!redacted.contains("Alice-MacStudio"), "Computer name should be redacted")
assertTrue(!redacted.contains("192.168.1.42"), "Non-loopback IPv4 should be redacted")
assertTrue(redacted.contains("127.0.0.1"), "Loopback 127.0.0.1 should be preserved")
assertTrue(!redacted.contains("AA:BB:CC:DD:EE:FF"), "MAC should be redacted")
assertTrue(!redacted.contains("550E8400-E29B-41D4-A716-446655440000"), "UUID should be redacted")
assertTrue(!redacted.contains("ghp_1234567890"), "GitHub token should be redacted")
assertTrue(!redacted.contains("MIIEpAIBAAKCAQEA"), "Private key should be redacted")
print("  [6/22] PASS: Redaction engine verified")

// 7. JSON remains valid when modules fail
var failReport = InspectionReport()
failReport.moduleResults.append(ModuleExecutionResult(module: .network, status: .failed, durationMs: 5, errors: ["Simulated failure"]))
let jsonData = try! JSONReporter().encode(report: failReport)
let decoded = try! JSONDecoder().decode(InspectionReport.self, from: jsonData)
assertTrue(decoded.moduleResults.first?.status == .failed, "JSON must remain valid and preserve failed status")
print("  [7/22] PASS: JSON valid on module failure")

// 8. Missing osquery does not crash
let noOsqRunner = MockRunner(osqueryPresent: false)
let noOsqCtx = InspectionContext(runner: noOsqRunner)
var r8 = InspectionReport()
let hwRes8 = HardwareOSModule().run(context: noOsqCtx, report: &r8)
assertTrue(r8.machineInfo.osqueryAvailable == false, "osqueryAvailable should be false")
assertTrue(hwRes8.status != .failed, "Hardware module should not fail when osquery is missing")
print("  [8/22] PASS: Missing osquery handled gracefully")

// 9. Unsupported osquery tables do not crash
let badOsqRunner = MockRunner(osqueryPresent: true, osqueryErrorMode: true)
let badOsqCtx = InspectionContext(runner: badOsqRunner)
var r9 = InspectionReport()
_ = ApplicationInventoryModule().run(context: badOsqCtx, report: &r9)
_ = PersistenceModule().run(context: badOsqCtx, report: &r9)
print("  [9/22] PASS: Unsupported osquery tables handled gracefully")

// 10. File traversal respects scope and depth limits (TargetedHashingModule)
let modDir = tempBase.appendingPathComponent("mods")
let deepDir = modDir.appendingPathComponent("a/b")
try! FileManager.default.createDirectory(at: deepDir, withIntermediateDirectories: true)
try! Data("jar1".utf8).write(to: modDir.appendingPathComponent("example-mod.jar"))
var hashCfg = AppConfig()
hashCfg.minecraftModsPath = modDir.path
var r10 = InspectionReport()
let hashRes = TargetedHashingModule().run(context: InspectionContext(config: hashCfg), report: &r10)
assertTrue(hashRes.status == .completed || hashRes.status == .partial, "Targeted hashing should complete")
assertTrue(r10.targetedHashes.entries.count == 1, "Should hash example-mod.jar")
assertTrue(r10.targetedHashes.entries.first?.sha256.count == 64, "SHA-256 hex length should be 64")
print("  [10/22] PASS: Bounded file traversal & SHA-256 verified")

// 11. Historical comparisons identify additions and removals
var baseSnap = InspectionReport(generatedAt: "2026-01-01T00:00:00Z")
baseSnap.applications = [AppEntry(name: "OldApp", bundleIdentifier: "com.old", version: "1.0", path: "/Applications/OldApp.app", scope: "System", source: "filesystem")]
var currSnap = InspectionReport(generatedAt: "2026-01-02T00:00:00Z")
currSnap.applications = [AppEntry(name: "NewApp", bundleIdentifier: "com.new", version: "2.0", path: "/Applications/NewApp.app", scope: "System", source: "filesystem")]
let diff = SnapshotManager(storage: storage).compare(baseline: baseSnap, current: currSnap)
assertTrue(diff.addedApplications.count == 1 && diff.addedApplications.first?.name == "NewApp", "Added app detected")
assertTrue(diff.removedApplications.count == 1 && diff.removedApplications.first?.name == "OldApp", "Removed app detected")
print("  [11/22] PASS: Snapshot comparison verified")

// 12. Reports distinguish confirmed evidence from inferences & never claim malware-free
var r12 = InspectionReport()
r12.findings.append(Finding(id: "T-1", module: .security, title: "Confirmed item", description: "Desc", supportingEvidence: "Ev", sourceCommandOrQuery: "cmd", relevantPathOrApp: "/app", confidence: .confirmed))
r12.findings.append(Finding(id: "T-2", module: .files, title: "Inferred item", description: "Desc", supportingEvidence: "Ev", sourceCommandOrQuery: "scan", relevantPathOrApp: "/tmp", confidence: .inferred))
let md12 = MarkdownReporter().render(report: r12)
assertTrue(md12.contains("[CONFIRMED]"), "Markdown must include CONFIRMED tag")
assertTrue(md12.contains("[INFERRED]"), "Markdown must include INFERRED tag")
assertTrue(md12.contains("does **not** certify that the machine is malware-free"), "Markdown must include safety disclaimer")
print("  [12/22] PASS: Confidence classification & disclaimer verified")

// 13. Leaks seen in a real 1.0.0 report: warnings skipped, IPv6 tails left behind, clock times eaten
let engine13 = RedactionEngine(context: Fixture.context)
let redacted13 = engine13.makeAIReadyReport(from: Fixture.report())
let json13 = String(decoding: try! JSONReporter().encode(report: redacted13), as: UTF8.self)
    .replacingOccurrences(of: "\\/", with: "/")
let md13 = MarkdownReporter().render(report: redacted13)
for forbidden in ["jdoe", "Jane", "C02FAKE12345", "DoeFamilyWiFi", "jane.doe@example.com", "hunter2hunter2",
                  "192.168.1.42", "192.168.1.1,", "6812:2628", "fe4e:5f60", "Janes-Mac-Studio"] {
    assertTrue(!json13.contains(forbidden), "JSON leaks \(forbidden)")
    assertTrue(!md13.contains(forbidden), "Markdown leaks \(forbidden)")
}
assertTrue(redacted13.moduleResults[1].warnings[0].contains("~/Library/Caches"), "Module warnings must be redacted")
print("  [13/22] PASS: Whole-report redaction has no field-level gaps")

// 14. Redaction keeps what is diagnostic
for kept in ["01/10/2026, 14:05:33", "151.1.93.136", "1.0.0.6", "1.1.1.1", "127.0.0.1", "IPv4-private",
             "IPv6-linklocal", "IPv6-global", "%en0", "AAAAAAAAAA"] {
    assertTrue(md13.contains(kept), "Markdown should keep \(kept)")
}
let first = engine13.redactString("10.0.0.5")
assertTrue(first == engine13.redactString("10.0.0.5"), "Same value must give the same placeholder")
assertTrue(first != engine13.redactString("10.0.0.6"), "Different values must give different placeholders")
assertTrue(engine13.redactString("std::vector at 09:05:07") == "std::vector at 09:05:07", "No false IPv6 matches")
assertTrue(engine13.redactString("/Users/bob/x").contains("<OTHER-USER:"), "Other accounts are redacted")
assertTrue(!engine13.redactString("Bob\u{2019}s iPhone").contains("Bob"), "Possessive device names are redacted")
print("  [14/22] PASS: Stable placeholders, versions and times preserved")

// 15. Dual-use tools are pinned to their read-only forms
let policy = SafeRunner()
let mutating: [(String, [String])] = [
    ("/bin/launchctl", ["unload", "x"]), ("/usr/bin/tmutil", ["startbackup"]), ("/usr/bin/pmset", ["-a", "sleep", "0"]),
    ("/usr/bin/crontab", ["-r"]), ("/usr/sbin/sysctl", ["-w", "a=1"]), ("/opt/homebrew/bin/brew", ["update"]),
    ("/usr/sbin/softwareupdate", ["--install", "--all"]), ("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--setglobalstate", "off"]),
    ("/usr/sbin/spctl", ["--master-disable"]), ("/usr/bin/fdesetup", ["disable"])
]
for (path, arguments) in mutating {
    do {
        try policy.validate(executablePath: path, arguments: arguments)
        assertTrue(false, "\(path) \(arguments) should be rejected")
    } catch {
        // expected
    }
}
print("  [15/22] PASS: Mutating invocations rejected")

// 16. Timeouts and oversized output never hang
let timed = SafeRunner(additionalAllowlistForTesting: ["/bin/sleep", "/usr/bin/yes"])
let began = Date()
let slept = try! timed.run(executablePath: "/bin/sleep", arguments: ["20"], timeoutSeconds: 0.5)
assertTrue(slept.timedOut, "sleep should time out")
let flood = try! timed.run(executablePath: "/usr/bin/yes", arguments: [], timeoutSeconds: 1.0)
assertTrue(flood.timedOut && flood.truncated, "yes should be capped and timed out")
assertTrue(flood.stdout.utf8.count <= SafeRunner.maxOutputBytes, "Output cap holds")
assertTrue(Date().timeIntervalSince(began) < 10, "Timed-out commands must return promptly")
print("  [16/22] PASS: Command timeouts and output cap")

// 17. A stuck collector is abandoned and reported
let stuck = InspectionEngine(modules: [StuckModule()], budgetOverride: 1).runScan(selectedModules: [.network])
let stuckResult = stuck.moduleResults.first { $0.module == .network }
assertTrue(stuckResult?.status == .failed, "Stuck collector should be marked failed")
assertTrue(stuckResult?.errors.first?.hasPrefix("unavailable:") == true, "Reason should be stated")
print("  [17/22] PASS: Collector watchdog")

// 18. Parsers
let sockets = Parsers.lsofFields("p42\ncBrave Browser Helper\nf7\nPTCP\nn*:8080\nTST=LISTEN\nf8\nPUDP\nn10.0.0.2:5000->10.0.0.3:443\n")
assertTrue(sockets.count == 2 && sockets[0].command == "Brave Browser Helper" && sockets[0].state == "LISTEN" && sockets[1].isConnected, "lsof fields")
let listening = Parsers.netstatListeners("tcp4       0      0  *.22                   *.*                    LISTEN\ntcp6       0      0  ::1.631                *.*                    LISTEN\n")
assertTrue(listening.map(\.port) == ["22", "631"], "netstat listeners")
let procs = Parsers.processes("  123  4.5  0.1  2048 /Applications/My App.app/Contents/MacOS/My App\n")
assertTrue(procs.first?.name == "My App" && procs.first?.residentKB == 2048, "ps rows")
let jobs = Parsers.launchctlList("PID\tStatus\tLabel\n-\t78\tcom.example.job\n")
assertTrue(jobs["com.example.job"]?.status == "78", "launchctl list")
assertTrue(Parsers.disabledLabels("\t\t\"com.example.off\" => disabled\n\t\t\"com.example.on\" => enabled\n") == ["com.example.off"], "print-disabled")
let history = Parsers.updateHistory("""
Display Name                                       Version    Date
------------                                       -------    ----
Command Line Tools for Xcode                       14.2       09/01/2026, 10:00:00
Command Line Tools for Xcode                       14.3       12/15/2026, 11:00:00
""")
assertTrue(history.count == 2 && history[0].version == "14.3", "History is newest first")
assertTrue(Parsers.diagnosticProcessName("Some-App-2026-01-02-101010.ips") == "Some-App", "report name")
assertTrue(Parsers.isVersion("13.5", olderThan: "13.7.8") && !Parsers.isVersion("14.0", olderThan: "13.7.8"), "version compare")
assertTrue(Parsers.machOArchitecture([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01]) == "arm64", "thin arm64")
print("  [18/22] PASS: Parsers")

// 19. Findings are ranked, and 1.0.0 snapshots still load
let analyzed = Fixture.report()
let ids = analyzed.findings.map(\.id)
for expected in ["SIG-001", "OS-001", "STO-002-/System/Volumes/Data", "SEC-FW-001", "NET-001", "BAK-001", "PER-001", "PER-003", "LOG-002"] {
    assertTrue(ids.contains(expected), "Missing finding \(expected)")
}
assertTrue(analyzed.findings.map(\.severity.rank) == analyzed.findings.map(\.severity.rank).sorted(), "Findings ordered by severity")
assertTrue(FindingsAnalyzer.verdict(for: analyzed).hasPrefix("CRITICAL"), "4% free is critical")
let legacy = """
{"generatedAt":"2026-01-01T00:00:00Z","mode":"private","applications":[],"findings":[],"moduleResults":[],
 "toolVersion":"1.0.0","reportVersion":"1.0.0"}
"""
let old = try! JSONDecoder().decode(InspectionReport.self, from: Data(legacy.utf8))
assertTrue(old.sections.isEmpty, "Legacy snapshot decodes")
print("  [19/22] PASS: Ranked findings and legacy snapshots")

// 20. Volatile data is isolated, and the documented example matches the renderer
var later = Fixture.report()
later.machineInfo.uptime = "different"
later.networkListeners = later.networkListeners.map {
    NetworkListener(proto: $0.proto, address: $0.address, port: $0.port == "49188" ? "50999" : $0.port,
                    processName: $0.processName, pid: $0.pid == "-" ? "-" : "9\($0.pid)", executablePath: $0.executablePath)
}
later.sections = later.sections.map { section in
    var copy = section
    if copy.volatile { copy.rows = [["Memory pressure level", "normal"]] }
    return copy
}
later.moduleResults = [
    ModuleExecutionResult(module: .security, status: .completed, durationMs: 1, startedAt: "2026-02-01T00:00:00-08:00"),
    ModuleExecutionResult(module: .files, status: .partial, durationMs: 2,
                          warnings: ["Bounded scan of /Users/jdoe/Library/Caches"], startedAt: "2026-02-01T00:00:00-08:00")
]
func stablePart(_ text: String) -> String {
    text.components(separatedBy: MarkdownReporter.volatileHeading)[0]
}
let laterMd = MarkdownReporter().render(report: engine13.makeAIReadyReport(from: later))
assertTrue(stablePart(md13) == stablePart(laterMd), "Volatile changes must not alter the stable part")

let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let example = repoRoot.appendingPathComponent("docs/examples/report-after.md")
if let destination = ProcessInfo.processInfo.environment["MACH_WRITE_EXAMPLE"] {
    try! Data(md13.utf8).write(to: URL(fileURLWithPath: destination))
}
if let expected = try? String(contentsOf: example, encoding: .utf8) {
    assertTrue(expected == md13, "docs/examples/report-after.md is stale; regenerate with MACH_WRITE_EXAMPLE")
}
print("  [20/22] PASS: Diffable output and documented example")

// 21. Internal hostnames, volume names and Bluetooth names are withheld, in reports and in diffs
var named = InspectionReport(generatedAt: Fixture.time)
named.sections = [
    Fixture.section("network.hosts", .network, "Custom /etc/hosts entries", ["Entry"],
                    [["10.1.2.3 intranet.acmecorp.example gitbox # payroll box"], ["127.0.0.1 localhost.localdomain"]],
                    source: "/etc/hosts"),
    Fixture.section("network.dns", .network, "DNS", ["Property", "Value"],
                    [["Search and resolver domains", "acmecorp.example, local, 254.169.in-addr.arpa"]],
                    source: "/usr/sbin/scutil --dns"),
    Fixture.section("storage.volumes", .storage, "Volumes",
                    ["Mount point", "Name", "Format", "Size", "Free", "Free (%)", "Internal"],
                    [["/System/Volumes/Data", "Data", "APFS", "2.0 TB", "900 GB", "45", "yes"],
                     ["/Volumes/Acme Payroll", "Acme Payroll", "APFS", "1.0 TB", "40 GB", "4", "yes"]],
                    source: "URL volume resource values"),
    Fixture.section("peripherals.devices", .peripherals, "Displays and attached devices", ["Type", "Name", "Detail"],
                    [["Audio", "Grandpa Speaker", "default output"], ["Bluetooth (connected)", "Grandpa Speaker", "Speaker"],
                     ["USB", "Portable SSD", "Example Vendor"]],
                    source: "system_profiler")
]
named.rawEvidence = ["note": "see wiki.acmecorp.example and /Volumes/Acme Payroll/q4.xlsx"]
named.findings = FindingsAnalyzer().analyze(named)
let engine21 = RedactionEngine(context: Fixture.context)
let redacted21 = engine21.makeAIReadyReport(from: named)
let output21 = String(decoding: try! JSONReporter().encode(report: redacted21), as: UTF8.self)
    .replacingOccurrences(of: "\\/", with: "/") + MarkdownReporter().render(report: redacted21)
for forbidden in ["acmecorp", "gitbox", "payroll", "Acme Payroll", "Grandpa"] {
    assertTrue(output21.range(of: forbidden, options: .caseInsensitive) == nil, "Report leaks \(forbidden)")
}
for kept in ["<HOSTNAME:", "<VOLUME:", "<DEVICE:", "STO-002-/Volumes/<VOLUME:", "localhost.localdomain",
             "254.169.in-addr.arpa", "Portable SSD", "/System/Volumes/Data"] {
    assertTrue(output21.contains(kept), "Report should contain \(kept)")
}
print("  [21/22] PASS: Network, volume and device names withheld")

var renamed = named
renamed.sections[0].rows.append(["10.1.2.4 vault.acmecorp.example"])
let manager22 = SnapshotManager(storage: storage)
let diff22 = manager22.compare(baseline: named, current: renamed, redactedBy: engine21)
assertTrue(diff22.sectionChanges.count == 1, "Only the added row should differ: \(diff22.sectionChanges)")
assertTrue(!diff22.sectionChanges.joined().contains("acmecorp"), "Redacted diff leaks a hostname")
assertTrue(!diff22.sectionChanges.joined().contains("10.1.2.4"), "Redacted diff leaks an address")
assertTrue(manager22.compare(baseline: named, current: renamed, redactedBy: nil).sectionChanges.joined().contains("vault.acmecorp.example"),
           "A private diff keeps real values")
print("  [22/22] PASS: Snapshot comparison is redacted")

// The version is stated once in VERSION and must match what reports claim.
let declared = try! String(contentsOf: repoRoot.appendingPathComponent("VERSION"), encoding: .utf8)
    .trimmingCharacters(in: .whitespacesAndNewlines)
assertTrue(InspectionReport().toolVersion == declared, "toolVersion does not match the VERSION file")

try? FileManager.default.removeItem(at: tempBase)
print("✔ ALL 22 VALIDATION CHECKS PASSED")
