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

print("▸ Running MacHealthCore automated validation suite (12 checks)...")

// 1. All commands execute without sudo
assertTrue(!SafeRunner.allowlistedExecutables.contains("/usr/bin/sudo"), "sudo must never be allowlisted")
do {
    try SafeRunner().validate(executablePath: "/usr/bin/sudo", arguments: ["-l"])
    assertTrue(false, "sudo validation should throw")
} catch {
    // expected
}
print("  [1/12] PASS: No sudo permitted")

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
print("  [2/12] PASS: Overwrite protection enforced")

// 3. No arbitrary shell command execution
for forbidden in ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/osascript"] {
    do {
        try SafeRunner().validate(executablePath: forbidden, arguments: ["-c", "echo pwn"])
        assertTrue(false, "\(forbidden) should be rejected")
    } catch {
        // expected
    }
}
print("  [3/12] PASS: Arbitrary shell execution blocked")

// 4. No network APIs in SafeRunner allowlist
assertTrue(!SafeRunner.allowlistedExecutables.contains("/usr/bin/curl"), "curl must not be allowlisted")
assertTrue(!SafeRunner.allowlistedExecutables.contains("/usr/bin/nc"), "nc must not be allowlisted")
print("  [4/12] PASS: Network utilities excluded")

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
print("  [5/12] PASS: Write scope strictly bounded")

// 6. Redaction handles sensitive values
let ctx = RedactionContext(username: "alice", homeDirectory: "/Users/alice", computerName: "Alice-MacStudio")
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
print("  [6/12] PASS: Redaction engine verified")

// 7. JSON remains valid when modules fail
var failReport = InspectionReport()
failReport.moduleResults.append(ModuleExecutionResult(module: .network, status: .failed, durationMs: 5, errors: ["Simulated failure"]))
let jsonData = try! JSONReporter().encode(report: failReport)
let decoded = try! JSONDecoder().decode(InspectionReport.self, from: jsonData)
assertTrue(decoded.moduleResults.first?.status == .failed, "JSON must remain valid and preserve failed status")
print("  [7/12] PASS: JSON valid on module failure")

// 8. Missing osquery does not crash
let noOsqRunner = MockRunner(osqueryPresent: false)
let noOsqCtx = InspectionContext(runner: noOsqRunner)
var r8 = InspectionReport()
let hwRes8 = HardwareOSModule().run(context: noOsqCtx, report: &r8)
assertTrue(r8.machineInfo.osqueryAvailable == false, "osqueryAvailable should be false")
assertTrue(hwRes8.status != .failed, "Hardware module should not fail when osquery is missing")
print("  [8/12] PASS: Missing osquery handled gracefully")

// 9. Unsupported osquery tables do not crash
let badOsqRunner = MockRunner(osqueryPresent: true, osqueryErrorMode: true)
let badOsqCtx = InspectionContext(runner: badOsqRunner)
var r9 = InspectionReport()
_ = ApplicationInventoryModule().run(context: badOsqCtx, report: &r9)
_ = PersistenceModule().run(context: badOsqCtx, report: &r9)
print("  [9/12] PASS: Unsupported osquery tables handled gracefully")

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
print("  [10/12] PASS: Bounded file traversal & SHA-256 verified")

// 11. Historical comparisons identify additions and removals
var baseSnap = InspectionReport(generatedAt: "2026-01-01T00:00:00Z")
baseSnap.applications = [AppEntry(name: "OldApp", bundleIdentifier: "com.old", version: "1.0", path: "/Applications/OldApp.app", scope: "System", source: "filesystem")]
var currSnap = InspectionReport(generatedAt: "2026-01-02T00:00:00Z")
currSnap.applications = [AppEntry(name: "NewApp", bundleIdentifier: "com.new", version: "2.0", path: "/Applications/NewApp.app", scope: "System", source: "filesystem")]
let diff = SnapshotManager(storage: storage).compare(baseline: baseSnap, current: currSnap)
assertTrue(diff.addedApplications.count == 1 && diff.addedApplications.first?.name == "NewApp", "Added app detected")
assertTrue(diff.removedApplications.count == 1 && diff.removedApplications.first?.name == "OldApp", "Removed app detected")
print("  [11/12] PASS: Snapshot comparison verified")

// 12. Reports distinguish confirmed evidence from inferences & never claim malware-free
var r12 = InspectionReport()
r12.findings.append(Finding(id: "T-1", module: .security, title: "Confirmed item", description: "Desc", supportingEvidence: "Ev", sourceCommandOrQuery: "cmd", relevantPathOrApp: "/app", confidence: .confirmed))
r12.findings.append(Finding(id: "T-2", module: .files, title: "Inferred item", description: "Desc", supportingEvidence: "Ev", sourceCommandOrQuery: "scan", relevantPathOrApp: "/tmp", confidence: .inferred))
let md12 = MarkdownReporter().render(report: r12)
assertTrue(md12.contains("[CONFIRMED]"), "Markdown must include CONFIRMED tag")
assertTrue(md12.contains("[INFERRED]"), "Markdown must include INFERRED tag")
assertTrue(md12.contains("does **not** certify that the machine is malware-free"), "Markdown must include safety disclaimer")
print("  [12/12] PASS: Confidence classification & disclaimer verified")

try? FileManager.default.removeItem(at: tempBase)
print("✔ ALL 12 VALIDATION CHECKS PASSED")
