import SwiftUI
import AppKit
import MacHealthCore

enum ViewerTab: String, CaseIterable, Identifiable {
    case overview = "TELEMETRY"
    case security = "POSTURE"
    case apps = "APPLICATIONS"
    case persistence = "PERSISTENCE"
    case network = "NETWORK"
    case findings = "FINDINGS"
    case aiReport = "AI-READY REPORT"

    var id: String { rawValue }
}

@MainActor
final class InspectorViewModel: ObservableObject {
    @Published var report: InspectionReport?
    @Published var aiReadyMarkdown: String = ""
    @Published var isScanning: Bool = false
    @Published var progressValue: Double = 0.0
    @Published var currentModuleLabel: String = "IDLE"
    @Published var selectedTab: ViewerTab = .overview
    @Published var statusMessage: String = "Ready for local-only read-only inspection."

    func startScan() {
        guard !isScanning else { return }
        isScanning = true
        progressValue = 0.0
        currentModuleLabel = "INITIALIZING..."
        statusMessage = "Running unprivileged local inspection..."

        Task.detached(priority: .userInitiated) {
            let engine = InspectionEngine()
            let result = engine.runScan(selectedModules: ModuleID.defaultModules) { prog in
                Task { @MainActor in
                    self.currentModuleLabel = prog.currentModule.displayName.uppercased()
                    if prog.totalCount > 0 {
                        self.progressValue = Double(prog.completedCount) / Double(prog.totalCount)
                    }
                }
            }
            let aiReport = RedactionEngine().makeAIReadyReport(from: result)
            let aiMd = MarkdownReporter().render(report: aiReport)

            await MainActor.run {
                self.report = result
                self.aiReadyMarkdown = aiMd
                self.isScanning = false
                self.progressValue = 1.0
                self.currentModuleLabel = "COMPLETE"
                self.statusMessage = "Scan complete: \(result.applications.count) apps, \(result.findings.count) findings."
            }
        }
    }

    func copyAIReport() {
        guard !aiReadyMarkdown.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(aiReadyMarkdown, forType: .string)
        statusMessage = "AI-ready redacted Markdown copied to clipboard."
    }
}

struct ContentView: View {
    @StateObject private var vm = InspectorViewModel()

    var body: some View {
        HStack(spacing: 0) {
            // DORFic Sidebar
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("MAC HEALTH")
                        .font(.system(size: 16, weight: .black, design: .monospaced))
                        .foregroundColor(DorfColors.safetyOrange)
                    Text("DORFIC // TELEMETRY")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundColor(DorfColors.titaniumGray)
                }
                .padding(.bottom, 8)

                Button(action: { vm.startScan() }) {
                    HStack {
                        Image(systemName: vm.isScanning ? "waveform.path.ecg" : "play.fill")
                        Text(vm.isScanning ? "SCANNING..." : "RUN INSPECTION")
                            .font(.system(size: 12, weight: .bold, design: .monospaced))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .background(vm.isScanning ? DorfColors.graphiteBezel : DorfColors.safetyOrange)
                    .foregroundColor(vm.isScanning ? DorfColors.emberAmber : DorfColors.obsidianBase)
                    .cornerRadius(4)
                }
                .buttonStyle(.plain)
                .disabled(vm.isScanning)

                if vm.isScanning || vm.progressValue > 0 {
                    VStack(alignment: .leading, spacing: 4) {
                        ProgressView(value: vm.progressValue)
                            .tint(DorfColors.safetyOrange)
                        Text(vm.currentModuleLabel)
                            .font(.system(size: 9, weight: .medium, design: .monospaced))
                            .foregroundColor(DorfColors.emberAmber)
                    }
                    .padding(.vertical, 4)
                }

                Divider().background(DorfColors.steelHairline)

                ForEach(ViewerTab.allCases) { tab in
                    Button(action: { vm.selectedTab = tab }) {
                        HStack {
                            Rectangle()
                                .fill(vm.selectedTab == tab ? DorfColors.safetyOrange : Color.clear)
                                .frame(width: 3, height: 16)
                            Text(tab.rawValue)
                                .font(.system(size: 11, weight: vm.selectedTab == tab ? .bold : .medium, design: .monospaced))
                                .foregroundColor(vm.selectedTab == tab ? DorfColors.phosphorWhite : DorfColors.titaniumGray)
                            Spacer()
                        }
                        .padding(.vertical, 5)
                        .background(vm.selectedTab == tab ? DorfColors.graphiteBezel : Color.clear)
                        .cornerRadius(4)
                    }
                    .buttonStyle(.plain)
                }

                Spacer()

                VStack(alignment: .leading, spacing: 4) {
                    DorfStatusPill(text: "LOCAL ONLY", color: DorfColors.safetyOrange)
                    Text("READ-ONLY · NO SUDO · NO NET")
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundColor(DorfColors.titaniumGray)
                }
            }
            .padding(14)
            .frame(width: 210)
            .background(DorfColors.carbonPanel)
            .overlay(
                Rectangle()
                    .fill(DorfColors.steelHairline)
                    .frame(width: 1),
                alignment: .trailing
            )

            // Main Viewport
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text(vm.selectedTab.rawValue)
                        .font(.system(size: 18, weight: .bold, design: .monospaced))
                        .foregroundColor(DorfColors.phosphorWhite)
                    Spacer()
                    Text(vm.statusMessage)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(DorfColors.titaniumGray)
                }

                ScrollView {
                    if let report = vm.report {
                        detailView(for: report)
                    } else {
                        VStack(spacing: 12) {
                            Text("NO TELEMETRY LOADED")
                                .font(.system(size: 14, weight: .bold, design: .monospaced))
                                .foregroundColor(DorfColors.safetyOrange)
                            Text("Click RUN INSPECTION to execute all local, unprivileged inspection modules.")
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundColor(DorfColors.titaniumGray)
                        }
                        .frame(maxWidth: .infinity, minHeight: 260)
                        .dorfPanel(accent: true)
                    }
                }
            }
            .padding(18)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(DorfColors.obsidianBase)
        }
        .preferredColorScheme(.dark)
    }

    @ViewBuilder
    private func detailView(for report: InspectionReport) -> some View {
        switch vm.selectedTab {
        case .overview:
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    metricCard("MODEL", report.machineInfo.modelIdentifier)
                    metricCard("OS", "\(report.machineInfo.macOSVersion) (\(report.machineInfo.macOSBuild))")
                    metricCard("MEMORY", report.machineInfo.physicalMemory)
                    metricCard("APPS", "\(report.applications.count)")
                }
                VStack(alignment: .leading, spacing: 8) {
                    Text("MODULE MATRIX")
                        .font(.system(size: 12, weight: .bold, design: .monospaced))
                        .foregroundColor(DorfColors.safetyOrange)
                    ForEach(report.moduleResults, id: \.module.rawValue) { res in
                        HStack {
                            Text(res.module.displayName)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundColor(DorfColors.phosphorWhite)
                            Spacer()
                            Text("\(res.durationMs) ms")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(DorfColors.titaniumGray)
                            DorfStatusPill(
                                text: res.status.rawValue,
                                color: res.status == .completed ? DorfColors.safetyOrange : (res.status == .failed ? DorfColors.signalCrimson : DorfColors.emberAmber)
                            )
                        }
                        Divider().background(DorfColors.steelHairline)
                    }
                }
                .dorfPanel()
            }

        case .security:
            VStack(alignment: .leading, spacing: 10) {
                postureRow("SIP", report.securityPosture.sipStatus)
                postureRow("GATEKEEPER", report.securityPosture.gatekeeperStatus)
                postureRow("FILEVAULT", report.securityPosture.fileVaultStatus)
                postureRow("FIREWALL", report.securityPosture.firewallStatus)
            }
            .dorfPanel(accent: true)

        case .apps:
            VStack(alignment: .leading, spacing: 8) {
                ForEach(report.applications) { app in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(app.name)
                                .font(.system(size: 12, weight: .bold, design: .monospaced))
                                .foregroundColor(DorfColors.phosphorWhite)
                            Text("\(app.bundleIdentifier) · \(app.path)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(DorfColors.titaniumGray)
                        }
                        Spacer()
                        DorfStatusPill(text: app.version, color: DorfColors.emberAmber)
                    }
                    Divider().background(DorfColors.steelHairline)
                }
            }
            .dorfPanel()

        case .persistence:
            VStack(alignment: .leading, spacing: 8) {
                ForEach(report.persistenceEntries) { item in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.label)
                                .font(.system(size: 12, weight: .bold, design: .monospaced))
                                .foregroundColor(DorfColors.phosphorWhite)
                            Text("\(item.kind) · \(item.path)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(DorfColors.titaniumGray)
                        }
                        Spacer()
                        DorfStatusPill(text: item.scope.uppercased(), color: DorfColors.safetyOrange)
                    }
                    Divider().background(DorfColors.steelHairline)
                }
            }
            .dorfPanel()

        case .network:
            VStack(alignment: .leading, spacing: 8) {
                if report.networkListeners.isEmpty {
                    Text("No unprivileged listening sockets visible.")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(DorfColors.titaniumGray)
                } else {
                    ForEach(report.networkListeners) { n in
                        HStack {
                            Text("\(n.proto) \(n.address):\(n.port)")
                                .font(.system(size: 12, weight: .bold, design: .monospaced))
                                .foregroundColor(DorfColors.phosphorWhite)
                            Spacer()
                            Text("\(n.processName) (PID \(n.pid))")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(DorfColors.emberAmber)
                        }
                        Divider().background(DorfColors.steelHairline)
                    }
                }
            }
            .dorfPanel()

        case .findings:
            VStack(alignment: .leading, spacing: 10) {
                if report.findings.isEmpty {
                    Text("No findings flagged.")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(DorfColors.titaniumGray)
                        .dorfPanel()
                } else {
                    ForEach(report.findings) { f in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("\(f.id): \(f.title)")
                                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                                    .foregroundColor(DorfColors.phosphorWhite)
                                Spacer()
                                DorfStatusPill(text: f.severity.rawValue, color: f.severity.rank <= 1 ? DorfColors.signalCrimson : DorfColors.emberAmber)
                                DorfStatusPill(text: f.confidence.rawValue, color: DorfColors.safetyOrange)
                            }
                            Text(f.description)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(DorfColors.titaniumGray)
                        }
                        .dorfPanel(accent: true)
                    }
                }
            }

        case .aiReport:
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("PRIVACY-REDACTED AI-READY PREVIEW")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundColor(DorfColors.emberAmber)
                    Spacer()
                    Button("COPY TO CLIPBOARD") { vm.copyAIReport() }
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(DorfColors.safetyOrange)
                        .foregroundColor(DorfColors.obsidianBase)
                        .cornerRadius(4)
                        .buttonStyle(.plain)
                }
                Text(vm.aiReadyMarkdown)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(DorfColors.phosphorWhite)
                    .textSelection(.enabled)
            }
            .dorfPanel()
        }
    }

    private func metricCard(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundColor(DorfColors.titaniumGray)
            Text(value)
                .font(.system(size: 13, weight: .bold, design: .monospaced))
                .foregroundColor(DorfColors.safetyOrange)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .dorfPanel()
    }

    private func postureRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(DorfColors.safetyOrange)
                .frame(width: 110, alignment: .leading)
            Text(value)
                .font(.system(size: 12, design: .monospaced))
                .foregroundColor(DorfColors.phosphorWhite)
            Spacer()
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        if let icon = Bundle.main.image(forResource: "AppIcon") {
            NSApp.applicationIconImage = icon
        }
        let contentView = ContentView()
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1080, height: 720),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Mac Health Inspector // DORFic Telemetry"
        window.appearance = NSAppearance(named: .darkAqua)
        window.center()
        window.contentView = NSHostingView(rootView: contentView)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
