import SwiftUI
import AppKit
import MacHealthCore

// MARK: - Data grid

struct DorfColumn {
    let title: String
    /// nil means the column takes the remaining width.
    var width: CGFloat? = nil
    var trailing: Bool = false
}

extension View {
    func cell(_ column: DorfColumn) -> some View {
        frame(maxWidth: column.width == nil ? .infinity : nil, alignment: column.trailing ? .trailing : .leading)
            .frame(width: column.width, alignment: column.trailing ? .trailing : .leading)
            .padding(.horizontal, 8)
    }
}

struct DorfTable<Item, Cells: View>: View {
    let columns: [DorfColumn]
    let items: [Item]
    @ViewBuilder let cells: (Item) -> Cells

    var body: some View {
        LazyVStack(spacing: 0, pinnedViews: [.sectionHeaders]) {
            Section(header: header) {
                ForEach(Array(items.enumerated()), id: \.offset) { pair in
                    DorfRow {
                        cells(pair.element)
                    }
                }
            }
        }
    }

    private var header: some View {
        HStack(spacing: 0) {
            ForEach(Array(columns.enumerated()), id: \.offset) { pair in
                Text(pair.element.title)
                    .dorfCaps(10, spacing: 1.2)
                    .foregroundColor(Dorf.shell)
                    .lineLimit(1)
                    .cell(pair.element)
            }
        }
        .padding(.vertical, 9)
        .background(CornerShape(topRight: 12, bottomRight: 0, bottomLeft: 0).fill(Dorf.carbon))
    }
}

private struct DorfRow<Content: View>: View {
    @ViewBuilder let content: () -> Content
    @State private var hovering = false

    var body: some View {
        HStack(spacing: 0) {
            content()
        }
        .padding(.vertical, 8)
        .background(hovering ? Dorf.rowHover : Color.white)
        .overlay(alignment: .bottom) { Rectangle().fill(Dorf.carbon).frame(height: 2) }
        .overlay(alignment: .leading) { Rectangle().fill(Dorf.carbon).frame(width: 2) }
        .overlay(alignment: .trailing) { Rectangle().fill(Dorf.carbon).frame(width: 2) }
        .onHover { hovering = $0 }
    }
}

/// Primary line with a secondary monospace line under it.
private struct Stacked: View {
    let title: String
    let detail: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.system(size: 13, weight: .bold))
                .lineLimit(1)
            if !detail.isEmpty {
                Text(detail)
                    .font(Dorf.mono(10))
                    .foregroundColor(Dorf.slate)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(detail)
            }
        }
        .textSelection(.enabled)
    }
}

private struct Mono: View {
    let text: String
    var color: Color = Dorf.carbon

    var body: some View {
        Text(text)
            .font(Dorf.mono(11, .semibold))
            .foregroundColor(color)
            .lineLimit(2)
            .textSelection(.enabled)
    }
}

private struct SectionPlate: View {
    let title: String
    var note: String = ""

    var body: some View {
        HStack(spacing: 10) {
            Text(title.uppercased())
                .font(Dorf.display(22))
                .tracking(1)
            Spacer(minLength: 8)
            if !note.isEmpty {
                Text(note)
                    .dorfCaps(10, weight: .semibold, spacing: 0.6)
                    .foregroundColor(Dorf.slate)
                    .multilineTextAlignment(.trailing)
            }
        }
        .padding(.bottom, 4)
    }
}

private struct BayMessage: View {
    let title: String
    let detail: String

    var body: some View {
        VStack(spacing: 10) {
            Text(title).dorfCaps(12, spacing: 2.4)
            Text(detail)
                .dorfCaps(10, weight: .semibold, spacing: 1)
                .foregroundColor(Dorf.slate)
                .multilineTextAlignment(.center)
        }
        .padding(24)
        .frame(maxWidth: .infinity, minHeight: 180)
        .overlay(
            CornerShape(topRight: 24)
                .stroke(Dorf.slate, style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
        )
    }
}

// MARK: - Screens

struct ScreenContent: View {
    @ObservedObject var vm: InspectorViewModel

    var body: some View {
        if let report = vm.report {
            switch vm.selectedTab {
            case .overview: OverviewScreen(report: report)
            case .security: PostureScreen(posture: report.securityPosture)
            case .apps: ApplicationsScreen(apps: report.applications)
            case .persistence: PersistenceScreen(entries: report.persistenceEntries)
            case .network: NetworkScreen(listeners: report.networkListeners)
            case .findings: FindingsScreen(findings: report.findings)
            case .aiReport: ReportScreen(vm: vm)
            }
        } else if vm.isScanning {
            BayMessage(title: "LOADING TELEMETRY", detail: "Collectors are running. Nothing leaves this Mac.")
        } else {
            BayMessage(
                title: "BAY EMPTY / NO TELEMETRY LOADED",
                detail: "Click RUN INSPECTION to execute all local, unprivileged inspection modules."
            )
        }
    }
}

struct OverviewScreen: View {
    let report: InspectionReport

    private static let columns: [DorfColumn] = [
        DorfColumn(title: "MODULE"),
        DorfColumn(title: "STATUS", width: 96),
        DorfColumn(title: "DURATION", width: 76, trailing: true),
        DorfColumn(title: "LOAD", width: 150)
    ]

    private var longest: Int {
        max(1, report.moduleResults.map(\.durationMs).max() ?? 1)
    }

    private var metrics: [(String, String)] {
        [
            ("MODEL", report.machineInfo.modelIdentifier),
            ("CHIP", report.machineInfo.chipOrProcessor),
            ("MACOS", "\(report.machineInfo.macOSVersion) (\(report.machineInfo.macOSBuild))"),
            ("MEMORY", report.machineInfo.physicalMemory),
            ("APPLICATIONS", "\(report.applications.count)"),
            ("PERSISTENCE", "\(report.persistenceEntries.count)"),
            ("LISTENERS", "\(report.networkListeners.count)"),
            ("FINDINGS", "\(report.findings.count)")
        ]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4), spacing: 10) {
                ForEach(Array(metrics.enumerated()), id: \.offset) { pair in
                    MetricPlate(label: pair.element.0, value: pair.element.1)
                }
            }
            SectionPlate(title: "Module matrix", note: "PARTIAL or FAILED means that view is incomplete.")
            DorfTable(columns: Self.columns, items: report.moduleResults) { result in
                Stacked(title: result.module.displayName, detail: (result.errors + result.warnings).first ?? "")
                    .cell(Self.columns[0])
                StatusBadge(status: result.status)
                    .cell(Self.columns[1])
                Mono(text: "\(result.durationMs) ms")
                    .cell(Self.columns[2])
                LoadBar(fraction: CGFloat(result.durationMs) / CGFloat(longest))
                    .cell(Self.columns[3])
            }
        }
    }
}

private struct MetricPlate: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).dorfCaps(9, spacing: 1.8).foregroundColor(Dorf.slate)
            Text(value)
                .font(Dorf.display(22))
                .lineLimit(1)
                .minimumScaleFactor(0.5)
                .textSelection(.enabled)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .dorfCard()
    }
}

private struct StatusBadge: View {
    let status: ModuleStatus

    var body: some View {
        switch status {
        case .completed: DorfBadge(text: status.rawValue, fill: Dorf.carbon, ink: Dorf.shell)
        case .partial: DorfBadge(text: status.rawValue, fill: Dorf.flare)
        case .skipped: DorfBadge(text: status.rawValue, ink: Dorf.slate, border: Dorf.steel)
        case .failed: DorfBadge(text: status.rawValue, fill: Dorf.alert, ink: .white)
        }
    }
}

private struct LoadBar: View {
    let fraction: CGFloat

    var body: some View {
        GeometryReader { proxy in
            ZStack(alignment: .leading) {
                Rectangle().fill(Dorf.shellShade)
                Rectangle()
                    .fill(Dorf.carbon)
                    .frame(width: max(2, proxy.size.width * min(1, fraction)))
            }
        }
        .frame(height: 8)
        .accessibilityHidden(true)
    }
}

struct PostureScreen: View {
    let posture: SecurityPosture

    private var controls: [(String, String)] {
        [
            ("SIP", posture.sipStatus),
            ("GATEKEEPER", posture.gatekeeperStatus),
            ("FILEVAULT", posture.fileVaultStatus),
            ("FIREWALL", posture.firewallStatus)
        ]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SectionPlate(title: "Security posture", note: "Values as reported by macOS.")
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12, alignment: .top), count: 2),
                      spacing: 12) {
                ForEach(Array(controls.enumerated()), id: \.offset) { pair in
                    VStack(alignment: .leading, spacing: 0) {
                        Text(pair.element.0)
                            .dorfCaps(11, spacing: 2)
                            .foregroundColor(Dorf.flareSoft)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(CornerShape(topRight: 14, bottomRight: 0, bottomLeft: 0).fill(Dorf.carbon))
                        Text(pair.element.1)
                            .font(Dorf.mono(12, .semibold))
                            .textSelection(.enabled)
                            .padding(12)
                            .frame(maxWidth: .infinity, minHeight: 62, alignment: .topLeading)
                    }
                    .dorfCard()
                }
            }
            bulletList("Security software indicators", posture.securitySoftwareIndicators)
            bulletList("Notes", posture.notes)
        }
    }

    @ViewBuilder
    private func bulletList(_ title: String, _ lines: [String]) -> some View {
        if !lines.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text(title.uppercased()).dorfCaps(10, spacing: 1.6).foregroundColor(Dorf.slate)
                ForEach(Array(lines.enumerated()), id: \.offset) { pair in
                    Text(pair.element).font(Dorf.mono(11)).textSelection(.enabled)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .dorfCard()
        }
    }
}

struct ApplicationsScreen: View {
    let apps: [AppEntry]

    private static let columns: [DorfColumn] = [
        DorfColumn(title: "APPLICATION / PATH"),
        DorfColumn(title: "BUNDLE ID", width: 190),
        DorfColumn(title: "ARCH", width: 96),
        DorfColumn(title: "VERSION", width: 96, trailing: true)
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionPlate(title: "Applications", note: "\(apps.count) rows")
            if apps.isEmpty {
                BayMessage(title: "NO APPLICATIONS RETURNED", detail: "Check the module matrix for collector errors.")
            } else {
                DorfTable(columns: Self.columns, items: apps) { app in
                    Stacked(title: app.name, detail: app.path).cell(Self.columns[0])
                    Mono(text: app.bundleIdentifier, color: Dorf.slate).cell(Self.columns[1])
                    Mono(text: app.architecture ?? "-").cell(Self.columns[2])
                    DorfBadge(text: app.version).cell(Self.columns[3])
                }
            }
        }
    }
}

struct PersistenceScreen: View {
    let entries: [PersistenceEntry]

    private static let columns: [DorfColumn] = [
        DorfColumn(title: "LABEL / PATH"),
        DorfColumn(title: "KIND", width: 118),
        DorfColumn(title: "TRIGGER", width: 130),
        DorfColumn(title: "STATE", width: 110),
        DorfColumn(title: "SCOPE", width: 78, trailing: true)
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionPlate(title: "Persistence", note: "\(entries.count) rows")
            if entries.isEmpty {
                BayMessage(title: "NO ENTRIES VISIBLE", detail: "Check the module matrix for collector errors.")
            } else {
                DorfTable(columns: Self.columns, items: entries) { item in
                    Stacked(title: item.label, detail: item.path).cell(Self.columns[0])
                    Mono(text: item.kind).cell(Self.columns[1])
                    Mono(text: item.trigger ?? "-", color: Dorf.slate).cell(Self.columns[2])
                    Mono(text: item.state ?? "-", color: Dorf.slate).cell(Self.columns[3])
                    DorfBadge(text: item.scope.uppercased()).cell(Self.columns[4])
                }
            }
        }
    }
}

struct NetworkScreen: View {
    let listeners: [NetworkListener]

    private static let columns: [DorfColumn] = [
        DorfColumn(title: "PROTO", width: 56),
        DorfColumn(title: "ADDRESS : PORT", width: 210),
        DorfColumn(title: "PROCESS / EXECUTABLE"),
        DorfColumn(title: "PID", width: 70, trailing: true)
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionPlate(title: "Network",
                         note: "Unprivileged view: sockets owned by root or other users are not visible.")
            if listeners.isEmpty {
                BayMessage(title: "NONE VISIBLE", detail: "No unprivileged listening sockets visible.")
            } else {
                DorfTable(columns: Self.columns, items: listeners) { listener in
                    DorfBadge(text: listener.proto, fill: Dorf.carbon, ink: Dorf.shell).cell(Self.columns[0])
                    Mono(text: "\(listener.address):\(listener.port)").cell(Self.columns[1])
                    Stacked(title: listener.processName, detail: listener.executablePath).cell(Self.columns[2])
                    Mono(text: listener.pid).cell(Self.columns[3])
                }
            }
        }
    }
}

struct FindingsScreen: View {
    let findings: [Finding]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionPlate(title: "Findings", note: "\(findings.count) flagged")
            if findings.isEmpty {
                BayMessage(title: "NO FINDINGS FLAGGED",
                           detail: "Limited to what an unprivileged scan can see. This is not a clean bill of health.")
            } else {
                LazyVStack(spacing: 12) {
                    ForEach(Array(findings.enumerated()), id: \.offset) { pair in
                        FindingCard(finding: pair.element)
                    }
                }
            }
        }
    }
}

private struct FindingCard: View {
    let finding: Finding

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Text(finding.id)
                    .dorfCaps(10, spacing: 1)
                    .foregroundColor(Dorf.flareSoft)
                    .lineLimit(1)
                Text(finding.module.displayName.uppercased())
                    .dorfCaps(10, spacing: 1)
                    .foregroundColor(Dorf.dim)
                    .lineLimit(1)
                Spacer(minLength: 8)
                severity
                DorfBadge(text: finding.confidence.rawValue, fill: Dorf.shell, border: Dorf.shell)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(CornerShape(topRight: 14, bottomRight: 0, bottomLeft: 0).fill(Dorf.carbon))

            VStack(alignment: .leading, spacing: 7) {
                Text(finding.title).font(.system(size: 14, weight: .bold))
                Text(finding.description).font(.system(size: 12))
                field("EVIDENCE", finding.supportingEvidence)
                field("SOURCE", finding.sourceCommandOrQuery)
                field("PATH / APP", finding.relevantPathOrApp)
                field("NEXT CHECK", finding.recommendedInvestigation ?? "")
            }
            .textSelection(.enabled)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .dorfCard()
    }

    @ViewBuilder
    private var severity: some View {
        switch finding.severity {
        case .critical, .high: DorfBadge(text: finding.severity.rawValue, fill: Dorf.alert, ink: .white, border: .white)
        case .medium: DorfBadge(text: finding.severity.rawValue, fill: Dorf.flare, border: Dorf.flare)
        case .low: DorfBadge(text: finding.severity.rawValue)
        case .info: DorfBadge(text: finding.severity.rawValue, fill: Dorf.carbon, ink: Dorf.shell, border: Dorf.dim)
        }
    }

    @ViewBuilder
    private func field(_ name: String, _ value: String) -> some View {
        if !value.isEmpty {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(name)
                    .dorfCaps(9, spacing: 1.2)
                    .foregroundColor(Dorf.slate)
                    .frame(width: 84, alignment: .leading)
                Text(value)
                    .font(Dorf.mono(11))
                    .lineLimit(6)
            }
        }
    }
}

struct ReportScreen: View {
    @ObservedObject var vm: InspectorViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionPlate(title: "AI-ready report",
                         note: "Redaction is heuristic. Read before you share.")
            HStack(spacing: 10) {
                DorfBadge(text: "PRIVACY-REDACTED PREVIEW", fill: Dorf.carbon, ink: Dorf.shell)
                DorfBadge(text: "~\(vm.aiReadyMarkdown.utf8.count / 4) TOKENS (ESTIMATE)")
                Spacer()
                Button(action: { vm.copyAIReport() }) {
                    Text("COPY TO CLIPBOARD").dorfCaps(11, spacing: 1.2)
                }
                .buttonStyle(KeyStyle(kind: .flare))
            }
            TerminalText(text: vm.aiReadyMarkdown)
                .frame(height: 420)
                .clipShape(CornerShape(topRight: 16))
                .overlay(CornerShape(topRight: 16).stroke(Dorf.carbon, lineWidth: 2))
        }
    }
}

/// NSTextView keeps a report of several hundred KB responsive and selectable.
struct TerminalText: NSViewRepresentable {
    let text: String

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        if let view = scroll.documentView as? NSTextView {
            view.isEditable = false
            view.isSelectable = true
            view.drawsBackground = true
            view.backgroundColor = Dorf.ns(0x17120F)
            view.textContainerInset = NSSize(width: 12, height: 12)
        }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? NSTextView, view.string != text else { return }
        view.string = text
        view.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        view.textColor = Dorf.ns(0xF5F3EF)
    }
}
