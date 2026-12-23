import SwiftUI
import AppKit
import MacHealthCore

enum ViewerTab: String, CaseIterable, Identifiable {
    case overview = "Telemetry"
    case security = "Posture"
    case apps = "Applications"
    case persistence = "Persistence"
    case network = "Network"
    case findings = "Findings"
    case aiReport = "AI-Ready Report"

    var id: String { rawValue }

    var screenNumber: String {
        let index = ViewerTab.allCases.firstIndex(of: self) ?? 0
        return String(format: "%02d", index + 1)
    }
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

    /// Row count shown on a rail tab, nil where a count has no meaning or nothing is loaded.
    func count(for tab: ViewerTab) -> Int? {
        guard let report = report else { return nil }
        switch tab {
        case .overview: return report.moduleResults.count
        case .apps: return report.applications.count
        case .persistence: return report.persistenceEntries.count
        case .network: return report.networkListeners.count
        case .findings: return report.findings.count
        case .security, .aiReport: return nil
        }
    }
}
