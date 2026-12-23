import SwiftUI
import AppKit
import MacHealthCore

// Renders every screen with SYNTHETIC data. Temporary CI tool, never merged.
@MainActor
func synthetic() -> InspectionReport {
    var r = InspectionReport(generatedAt: "2026-01-15T09:30:00-08:00")
    r.machineInfo.modelIdentifier = "Mac99,9"
    r.machineInfo.chipOrProcessor = "Apple Silicon (synthetic)"
    r.machineInfo.macOSVersion = "13.5"
    r.machineInfo.macOSBuild = "22G74"
    r.machineInfo.physicalMemory = "32 GB"
    for (i, m) in ModuleID.allCases.enumerated() {
        let s: ModuleStatus = i == 5 ? .partial : (i == 9 ? .skipped : (i == 12 ? .failed : .completed))
        r.moduleResults.append(ModuleExecutionResult(module: m, status: s, durationMs: (i * 737) % 4200 + 12,
            warnings: i == 5 ? ["Synthetic: only current-user sockets are visible."] : []))
    }
    r.securityPosture.sipStatus = "System Integrity Protection status: enabled."
    r.securityPosture.gatekeeperStatus = "assessments enabled"
    r.securityPosture.fileVaultStatus = "FileVault is On."
    r.securityPosture.firewallStatus = "Firewall is disabled. (State = 0)"
    r.securityPosture.securitySoftwareIndicators = ["Example Endpoint Agent (synthetic)"]
    for i in 1...24 {
        r.applications.append(AppEntry(name: "Example App \(i)", bundleIdentifier: "com.example.app\(i)",
            version: "\(i % 7).\(i % 10).0", path: "/Applications/Example App \(i).app", scope: "System / Shared",
            source: "filesystem", architecture: i % 3 == 0 ? "universal" : "arm64"))
    }
    for i in 1...6 {
        r.persistenceEntries.append(PersistenceEntry(label: "com.example.agent\(i)", scope: i % 2 == 0 ? "System" : "User",
            kind: i % 2 == 0 ? "LaunchDaemon" : "LaunchAgent", program: "/usr/local/bin/example", programArguments: [],
            runAtLoad: "true", path: "/Library/LaunchAgents/com.example.agent\(i).plist", signingIdentity: "Ad-hoc",
            state: "loaded", trigger: "RunAtLoad"))
    }
    for (i, p) in ["22", "5000", "7000", "49200"].enumerated() {
        r.networkListeners.append(NetworkListener(proto: "TCP", address: i == 0 ? "127.0.0.1" : "*", port: p,
            processName: "exampled\(i)", pid: "\(400 + i)", executablePath: "/usr/local/bin/exampled\(i)"))
    }
    let sev: [Severity] = [.high, .medium, .low, .info]
    for (i, s) in sev.enumerated() {
        r.findings.append(Finding(id: "F-SYN-00\(i + 1)", module: .security, title: "Synthetic finding \(i + 1)",
            description: "Placeholder description used only to check layout and wrapping behavior across the card width.",
            supportingEvidence: "State = 0", sourceCommandOrQuery: "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
            relevantPathOrApp: "System Settings", confidence: .confirmed,
            recommendedInvestigation: "Confirm the setting is intentional.", severity: s))
    }
    return r
}

@MainActor
func shoot(_ name: String, _ vm: InspectorViewModel, width: CGFloat, height: CGFloat, scrollTo: CGFloat = 0) {
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: width, height: height),
                          styleMask: [.borderless], backing: .buffered, defer: false)
    window.appearance = NSAppearance(named: .aqua)
    let host = NSHostingView(rootView: DorfShell(vm: vm).frame(width: width, height: height))
    window.contentView = host
    window.orderFrontRegardless()
    RunLoop.current.run(until: Date().addingTimeInterval(1.5))
    if scrollTo > 0 {
        func find(_ v: NSView) -> NSScrollView? {
            if let s = v as? NSScrollView { return s }
            for c in v.subviews { if let s = find(c) { return s } }
            return nil
        }
        if let s = find(host), let doc = s.documentView {
            let y = doc.isFlipped ? scrollTo : max(0, doc.bounds.height - s.contentView.bounds.height - scrollTo)
            s.contentView.scroll(to: NSPoint(x: 0, y: y))
            s.reflectScrolledClipView(s.contentView)
            RunLoop.current.run(until: Date().addingTimeInterval(1.0))
        }
    }
    guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("no rep") }
    host.cacheDisplay(in: host.bounds, to: rep)
    let data = rep.representation(using: .png, properties: [:])!
    try! data.write(to: URL(fileURLWithPath: "\(CommandLine.arguments[1])/\(name).png"))
    window.orderOut(nil)
    print("shot \(name)")
}

@MainActor func render() {
    _ = NSApplication.shared
    let empty = InspectorViewModel()
    shoot("00-empty", empty, width: 1280, height: 820)

    let vm = InspectorViewModel()
    vm.report = synthetic()
    vm.progressValue = 1
    vm.currentModuleLabel = "COMPLETE"
    vm.statusMessage = "Scan complete: 24 apps, 4 findings."
    vm.aiReadyMarkdown = MarkdownReporter().render(report: RedactionEngine().makeAIReadyReport(from: synthetic()))
    for (i, tab) in ViewerTab.allCases.enumerated() {
        vm.selectedTab = tab
        shoot("\(i + 1)0-\(tab.screenNumber)-top", vm, width: 1280, height: 820)
        shoot("\(i + 1)1-\(tab.screenNumber)-scrolled", vm, width: 1280, height: 820, scrollTo: 300)
    }
    vm.selectedTab = .apps
    shoot("80-min-window", vm, width: 1060, height: 700, scrollTo: 280)
    vm.selectedTab = .overview
    vm.isScanning = true
    vm.progressValue = 0.4
    vm.currentModuleLabel = "PERSISTENCE & STARTUP"
    vm.statusMessage = "Running unprivileged local inspection..."
    shoot("90-scanning", vm, width: 1280, height: 820)
}
render()
