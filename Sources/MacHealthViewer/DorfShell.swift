import SwiftUI
import MacHealthCore

private let toolVersion: String = InspectionReport().toolVersion

struct ContentView: View {
    @StateObject private var vm = InspectorViewModel()

    var body: some View {
        DorfShell(vm: vm)
    }
}

/// Window frame: top deck, instrument rail, orange stage, status bar.
struct DorfShell: View {
    @ObservedObject var vm: InspectorViewModel

    var body: some View {
        VStack(spacing: 0) {
            TopDeck(vm: vm)
            HStack(spacing: 0) {
                InstrumentRail(vm: vm)
                Rectangle().fill(Dorf.carbon).frame(width: 2)
                Stage(vm: vm)
            }
            StatusBar()
        }
        .foregroundColor(Dorf.carbon)
        .preferredColorScheme(.light)
    }
}

// MARK: - Top deck

struct TopDeck: View {
    @ObservedObject var vm: InspectorViewModel

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 16) {
                brand
                Barcode()
                HStack(spacing: 8) {
                    Rectangle()
                        .fill(Dorf.cyan)
                        .frame(width: 8, height: 8)
                        .overlay(Rectangle().stroke(Dorf.carbon, lineWidth: 1.5))
                    Text("MACH / \(vm.selectedTab.rawValue.uppercased())")
                        .dorfCaps(11, spacing: 2)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                lastScan
                Button(action: { vm.copyAIReport() }) {
                    Text("COPY AI REPORT").dorfCaps(11, spacing: 1.2)
                }
                .buttonStyle(KeyStyle(kind: .dark, height: 40))
                .disabled(vm.aiReadyMarkdown.isEmpty)
                .help("Copy the redacted Markdown report to the clipboard")
            }
            .padding(.trailing, 22)
            .frame(height: 66)
            .background(
                ZStack {
                    Rectangle().fill(Dorf.gloss)
                    Tile(Tiles.scratchB)
                    Tile(Tiles.grain)
                }
            )
            .overlay(alignment: .trailing) {
                VStack {
                    Screw()
                    Spacer()
                    Screw()
                }
                .padding(5)
            }
            Rectangle().fill(Dorf.carbon).frame(height: 2)
            Tile(Tiles.hazardFlare).frame(height: 8).clipped()
            Rectangle().fill(Color.white).frame(height: 2)
        }
    }

    private var brand: some View {
        HStack(spacing: 11) {
            Reticle()
                .stroke(Color.white, lineWidth: 1.8)
                .frame(width: 30, height: 30)
            Text("MACH")
                .font(Dorf.display(34))
                .tracking(1.4)
                .foregroundColor(.white)
                .fixedSize()
            Text("MAC HEALTH\nINSPECTOR\nV\(toolVersion)")
                .dorfCaps(8, spacing: 1.2)
                .foregroundColor(Dorf.carbon)
                .fixedSize()
        }
        .padding(.leading, 16)
        .frame(width: 236, height: 66, alignment: .leading)
        .background(SlantShape().fill(Dorf.flare))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("MacH, Mac Health Inspector, version \(toolVersion)")
    }

    private var lastScan: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("LAST SCAN")
                .dorfCaps(9, spacing: 2)
                .foregroundColor(Dorf.dim)
            Text(stamp)
                .dorfCaps(12, spacing: 0.6)
                .foregroundColor(Dorf.flareSoft)
                .lineLimit(1)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .frame(minWidth: 170, alignment: .leading)
        .background(CornerShape(topLeft: 3, topRight: 12, bottomRight: 3, bottomLeft: 12).fill(Dorf.carbon))
    }

    private var stamp: String {
        guard let generated = vm.report?.generatedAt else { return "NO DATA" }
        return String(generated.prefix(19)).replacingOccurrences(of: "T", with: "  ")
    }
}

private struct Reticle: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path(ellipseIn: rect.insetBy(dx: rect.width * 0.16, dy: rect.height * 0.16))
        path.addEllipse(in: rect.insetBy(dx: rect.width * 0.38, dy: rect.height * 0.38))
        let mx = rect.midX
        let my = rect.midY
        let arm = rect.width * 0.26
        path.move(to: CGPoint(x: mx, y: rect.minY))
        path.addLine(to: CGPoint(x: mx, y: rect.minY + arm))
        path.move(to: CGPoint(x: mx, y: rect.maxY))
        path.addLine(to: CGPoint(x: mx, y: rect.maxY - arm))
        path.move(to: CGPoint(x: rect.minX, y: my))
        path.addLine(to: CGPoint(x: rect.minX + arm, y: my))
        path.move(to: CGPoint(x: rect.maxX, y: my))
        path.addLine(to: CGPoint(x: rect.maxX - arm, y: my))
        return path
    }
}

// MARK: - Instrument rail

struct InstrumentRail: View {
    @ObservedObject var vm: InspectorViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("SCREEN").dorfCaps(10, spacing: 2.4).foregroundColor(Dorf.shell)
                Spacer()
                Text(vm.selectedTab.screenNumber).dorfCaps(10, spacing: 2.4).foregroundColor(Dorf.flareSoft)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(CornerShape(topRight: 10).fill(Dorf.carbon))
            .padding(.bottom, 14)

            Button(action: { vm.startScan() }) {
                Text(vm.isScanning ? "SCANNING..." : "RUN INSPECTION").dorfCaps(12, spacing: 1.4)
            }
            .buttonStyle(KeyStyle(kind: .dark, height: 48, stretch: true))
            .keyboardShortcut("r", modifiers: .command)
            .disabled(vm.isScanning)

            if vm.isScanning || vm.progressValue > 0 {
                progress.padding(.top, 12)
            }

            Tile(Tiles.hazardLight)
                .frame(height: 8)
                .clipped()
                .padding(.vertical, 14)

            Text("VIEWS")
                .dorfCaps(10, spacing: 2)
                .foregroundColor(Dorf.slate)
                .padding(.horizontal, 4)
                .padding(.bottom, 6)

            ForEach(ViewerTab.allCases) { tab in
                RailChip(title: tab.rawValue, count: vm.count(for: tab), selected: vm.selectedTab == tab) {
                    vm.selectedTab = tab
                }
            }

            RailArt()
                .frame(minHeight: 0, maxHeight: .infinity)
                .padding(.vertical, 8)

            vent
        }
        .padding(.horizontal, 14)
        .padding(.top, 26)
        .padding(.bottom, 14)
        .frame(width: 212)
        .background(
            ZStack {
                LinearGradient(colors: [Dorf.shell, .white, Dorf.shellShade], startPoint: .leading, endPoint: .trailing)
                Tile(Tiles.scratchB)
                Tile(Tiles.grain)
            }
        )
        .overlay(alignment: .top) {
            HStack {
                Screw()
                Spacer()
                Screw()
            }
            .padding(.horizontal, 4)
            .padding(.top, 8)
        }
    }

    private var progress: some View {
        VStack(alignment: .leading, spacing: 5) {
            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    Rectangle().fill(Color.white)
                    Tile(Tiles.hazardFlare)
                        .frame(width: max(0, proxy.size.width * CGFloat(vm.progressValue)))
                        .clipped()
                }
            }
            .frame(height: 10)
            .overlay(Rectangle().stroke(Dorf.carbon, lineWidth: 2))
            Text(vm.currentModuleLabel)
                .dorfCaps(9, spacing: 0.6)
                .foregroundColor(Dorf.slate)
                .lineLimit(1)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Scan progress")
        .accessibilityValue("\(Int(vm.progressValue * 100)) percent, \(vm.currentModuleLabel)")
    }

    private var vent: some View {
        VStack(spacing: 7) {
            ForEach(0..<3, id: \.self) { _ in
                Rectangle().fill(Dorf.carbon).frame(height: 5)
            }
            Text("LOCAL ONLY").dorfCaps(9, spacing: 2)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .background(CornerShape(topLeft: 3, topRight: 20, bottomRight: 3, bottomLeft: 3).fill(Dorf.flare))
        .overlay(CornerShape(topLeft: 3, topRight: 20, bottomRight: 3, bottomLeft: 3).stroke(Dorf.carbon, lineWidth: 2))
    }
}

private struct RailChip: View {
    let title: String
    let count: Int?
    let selected: Bool
    let action: () -> Void

    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Rectangle()
                    .fill(selected ? Dorf.carbon : Color.clear)
                    .frame(width: 5)
                Text(title)
                    .font(.system(size: 13, weight: selected ? .bold : .semibold))
                    .lineLimit(1)
                Spacer(minLength: 2)
                if let count = count {
                    Text("\(count)")
                        .dorfCaps(10, spacing: 0)
                        .foregroundColor(.white)
                        .frame(minWidth: 26)
                        .padding(.vertical, 1)
                        .background(CornerShape(topRight: 6).fill(Dorf.carbon))
                }
            }
            .padding(.trailing, 7)
            .frame(height: 31)
            .background(CornerShape(topRight: 11).fill(fill))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var fill: Color {
        if selected { return Dorf.flare }
        return hovering ? Dorf.shellShade : Color.clear
    }
}

// MARK: - Stage

struct Stage: View {
    @ObservedObject var vm: InspectorViewModel

    var body: some View {
        ZStack {
            FieldBackdrop()
            VStack(spacing: 0) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        HeroBanner()
                        StatusPlate(vm: vm)
                            .padding(.top, 24)
                            .padding(.bottom, 14)
                        stageRule
                            .padding(.bottom, 18)
                        ScreenContent(vm: vm)
                            .opacity(vm.isScanning ? 0.45 : 1)
                            .dorfWell("BAY A / \(vm.selectedTab.rawValue.uppercased())")
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 20)
                    .padding(.bottom, 26)
                    .frame(maxWidth: 1600)
                    .frame(maxWidth: .infinity)
                }
                .padding(.horizontal, 20)
                FootNotes()
            }
            HStack {
                SideNotes(seed: 301)
                Spacer()
                SideNotes(seed: 302)
            }
            .padding(.vertical, 60)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .clipped()
    }

    private var stageRule: some View {
        HStack(spacing: 12) {
            Tile(Tiles.hazardLight)
                .frame(width: 56, height: 12)
                .clipped()
            Text("A CLEAN SCAN DOES NOT CERTIFY A MACHINE")
                .dorfCaps(10, spacing: 1.6)
                .foregroundColor(Dorf.shell)
                .lineLimit(1)
                .padding(.horizontal, 10)
                .padding(.vertical, 3)
                .background(Dorf.carbon)
                .layoutPriority(1)
            Ruler()
        }
    }
}

/// Quiet carbon plate when idle; orange with a radar sweep while a scan runs.
struct StatusPlate: View {
    @ObservedObject var vm: InspectorViewModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        if vm.isScanning {
            scanning
        } else {
            idle
        }
    }

    private var idle: some View {
        HStack(spacing: 14) {
            Rectangle()
                .fill(Dorf.cyan)
                .frame(width: 10, height: 10)
                .padding(3)
                .background(Dorf.shell)
            Text("STATUS").dorfCaps(10, spacing: 2).foregroundColor(Dorf.flareSoft)
            Text(vm.statusMessage)
                .dorfCaps(12, spacing: 0.6)
                .foregroundColor(Dorf.shell)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 46)
        .background(CornerShape(topRight: 18).fill(Dorf.carbon))
    }

    private var scanning: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30.0, paused: reduceMotion)) { timeline in
            let time: Double = reduceMotion ? 0 : timeline.date.timeIntervalSinceReferenceDate
            let pulse: Double = 0.5 + 0.5 * sin(time * 5.7)
            VStack(spacing: 0) {
                HStack(spacing: 18) {
                    radar(angle: time * 360)
                    Text("SCANNING")
                        .font(Dorf.display(32))
                        .tracking(2)
                        .foregroundColor(.white)
                        .shadow(color: Dorf.carbon, radius: 0, x: 2, y: 2)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(vm.currentModuleLabel).dorfCaps(13, spacing: 1).lineLimit(1)
                        Text(vm.statusMessage).dorfCaps(10, weight: .semibold, spacing: 0.4).lineLimit(1)
                    }
                    Spacer(minLength: 0)
                    Text("\(Int(vm.progressValue * 100))%")
                        .font(Dorf.display(32))
                }
                .padding(.horizontal, 22)
                .frame(height: 86)
                Tile(Tiles.hazardLight)
                    .frame(height: 9)
                    .padding(.leading, -20)
                    .offset(x: CGFloat((time * 28).truncatingRemainder(dividingBy: 20)))
                    .clipped()
            }
            .background(Dorf.flare.overlay(Color.white.opacity(0.28 * pulse)))
            .clipShape(CornerShape(topRight: 18))
            .overlay(CornerShape(topRight: 18).stroke(Color.white, lineWidth: 3))
        }
    }

    private func radar(angle: Double) -> some View {
        Circle()
            .fill(Dorf.carbon)
            .overlay(
                Circle().fill(
                    AngularGradient(
                        stops: [
                            .init(color: .clear, location: 0),
                            .init(color: .clear, location: 0.6),
                            .init(color: .white, location: 0.999),
                            .init(color: .clear, location: 1)
                        ],
                        center: .center
                    )
                )
                .rotationEffect(.degrees(angle.truncatingRemainder(dividingBy: 360)))
            )
            .overlay(Circle().stroke(Dorf.carbon, lineWidth: 3))
            .frame(width: 52, height: 52)
            .accessibilityHidden(true)
    }
}

// MARK: - Status bar

struct StatusBar: View {
    var body: some View {
        VStack(spacing: 0) {
            Rectangle().fill(Color.white).frame(height: 2)
            HStack(spacing: 24) {
                Tile(Tiles.hazardFlare)
                    .frame(width: 128)
                    .clipped()
                Text("MACH / V\(toolVersion)")
                Text("READ-ONLY / NO SUDO / NO NET")
                Text("GRID 160PX / PLATE DRF-08").accessibilityHidden(true)
                Spacer(minLength: 0)
                Ruler(color: Color.white.opacity(0.45))
                    .frame(width: 220)
                    .padding(.trailing, 18)
            }
            .font(Dorf.mono(10, .bold))
            .foregroundColor(Dorf.shell)
            .lineLimit(1)
            .frame(height: 28)
            .background(Dorf.carbon)
        }
    }
}
