import SwiftUI
import AppKit

// DORFic: orange field, white molded hardware, carbon plates, hazard stripes.
// Ported from the Atlas and Poly stylesheets. Visual layer only.

// MARK: - Tokens

enum Dorf {
    static func hex(_ value: UInt32, _ alpha: Double = 1) -> Color {
        Color(
            .sRGB,
            red: Double((value >> 16) & 0xFF) / 255,
            green: Double((value >> 8) & 0xFF) / 255,
            blue: Double(value & 0xFF) / 255,
            opacity: alpha
        )
    }

    static func ns(_ value: UInt32, _ alpha: CGFloat = 1) -> NSColor {
        NSColor(
            srgbRed: CGFloat((value >> 16) & 0xFF) / 255,
            green: CGFloat((value >> 8) & 0xFF) / 255,
            blue: CGFloat(value & 0xFF) / 255,
            alpha: alpha
        )
    }

    static let flare = hex(0xFF5A00)
    static let flareLo = hex(0xFF4D00)
    static let flareSoft = hex(0xFF8A3D)
    static let shell = hex(0xF5F3EF)
    static let shellShade = hex(0xE2DDD6)
    static let carbon = hex(0x17120F)
    static let carbon2 = hex(0x2A221D)
    static let slate = hex(0x574D46)
    static let steel = hex(0x978D85)
    static let dim = hex(0xBDB2A9)
    static let well = hex(0xEBE7E1)
    static let paper = hex(0xECE6DB)
    static let rowHover = hex(0xFFE3CF)

    // Contamination: off-palette colors. Cyan is the only one with a meaning (live signal).
    static let cyan = hex(0x18D4E8)
    static let pink = hex(0xFF4FA3)
    static let yolk = hex(0xFFD21F)
    static let acid = hex(0xB7FF1A)
    static let rust = hex(0x7A2A0C)

    // Semantic text colors on white plates.
    static let good = hex(0x0A6B33)
    static let warn = hex(0x8A5200)
    static let alert = hex(0xB3121F)

    static let gloss = LinearGradient(
        stops: [
            .init(color: .white, location: 0),
            .init(color: hex(0xFAF9F6), location: 0.46),
            .init(color: hex(0xE9E5DF), location: 0.54),
            .init(color: hex(0xF3F1EC), location: 1)
        ],
        startPoint: .top,
        endPoint: .bottom
    )

    static func mono(_ size: CGFloat, _ weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }

    static func display(_ size: CGFloat) -> Font {
        .custom("AvenirNextCondensed-Heavy", size: size)
    }
}

extension Text {
    /// Tracked monospace label.
    func dorfCaps(_ size: CGFloat, weight: Font.Weight = .bold, spacing: CGFloat = 1.6) -> Text {
        font(Dorf.mono(size, weight)).tracking(spacing)
    }
}

// MARK: - Shapes

/// Rectangle with an independent radius per corner.
struct CornerShape: Shape {
    var topLeft: CGFloat = 2
    var topRight: CGFloat = 2
    var bottomRight: CGFloat = 2
    var bottomLeft: CGFloat = 2

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX + topLeft, y: rect.minY))
        path.addArc(tangent1End: CGPoint(x: rect.maxX, y: rect.minY),
                    tangent2End: CGPoint(x: rect.maxX, y: rect.maxY), radius: topRight)
        path.addArc(tangent1End: CGPoint(x: rect.maxX, y: rect.maxY),
                    tangent2End: CGPoint(x: rect.minX, y: rect.maxY), radius: bottomRight)
        path.addArc(tangent1End: CGPoint(x: rect.minX, y: rect.maxY),
                    tangent2End: CGPoint(x: rect.minX, y: rect.minY), radius: bottomLeft)
        path.addArc(tangent1End: CGPoint(x: rect.minX, y: rect.minY),
                    tangent2End: CGPoint(x: rect.maxX, y: rect.minY), radius: topLeft)
        path.closeSubpath()
        return path
    }
}

/// Keycap outline: top-right and bottom-left corners cut.
struct ChamferShape: Shape {
    var cut: CGFloat = 8

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX - cut, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY + cut))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX + cut, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY - cut))
        path.closeSubpath()
        return path
    }
}

struct SlantShape: Shape {
    var slant: CGFloat = 22

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX - slant, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}

// MARK: - Textures (generated once, tiled)

enum Tiles {
    static func bitmap(_ width: Int, _ height: Int, _ draw: (CGContext) -> Void) -> NSImage {
        let size = NSSize(width: width, height: height)
        let image = NSImage(size: size)
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: width * 2, pixelsHigh: height * 2,
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
            colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
        ) else { return image }
        rep.size = size
        guard let graphics = NSGraphicsContext(bitmapImageRep: rep) else { return image }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = graphics
        draw(graphics.cgContext)
        NSGraphicsContext.restoreGraphicsState()
        image.addRepresentation(rep)
        return image
    }

    static func dots(spacing: Int, radius: CGFloat, color: NSColor) -> NSImage {
        bitmap(spacing, spacing) { g in
            g.setFillColor(color.cgColor)
            let mid = CGFloat(spacing) / 2
            g.fillEllipse(in: CGRect(x: mid - radius, y: mid - radius, width: radius * 2, height: radius * 2))
        }
    }

    static let fieldDots = dots(spacing: 8, radius: 1, color: Dorf.ns(0x17120F, 0.17))
    static let wellDots = dots(spacing: 10, radius: 1, color: Dorf.ns(0x17120F, 0.10))

    static let grain: NSImage = bitmap(220, 220) { g in
        var random = DorfRandom(11)
        for index in 0..<2600 {
            let x = random.next() * 220
            let y = random.next() * 220
            let s = 0.5 + random.next() * 0.9
            let alpha = 0.06 + random.next() * 0.16
            let color = index % 3 == 0 ? Dorf.ns(0xFFFFFF, alpha * 1.6) : Dorf.ns(0x17120F, alpha)
            g.setFillColor(color.cgColor)
            g.fill(CGRect(x: x, y: y, width: s, height: s))
        }
    }

    static func scratches(seed: UInt32, width: Int, height: Int, count: Int) -> NSImage {
        bitmap(width, height) { g in
            var random = DorfRandom(seed)
            g.setLineCap(.round)
            for index in 0..<count {
                let x = random.next() * CGFloat(width)
                let y = random.next() * CGFloat(height)
                let angle: CGFloat = random.next() < 0.6 ? 0.15 + random.next() * 0.35 : random.next() * 6.283
                let length = 24 + random.next() * random.next() * 220
                let light = index % 3 != 0
                g.setStrokeColor((light ? Dorf.ns(0xFFFFFF, 0.5) : Dorf.ns(0x17120F, 0.24)).cgColor)
                g.setLineWidth(light ? 0.7 : 0.6)
                g.move(to: CGPoint(x: x, y: y))
                g.addLine(to: CGPoint(x: x + cos(angle) * length, y: y + sin(angle) * length))
                g.strokePath()
            }
            g.setFillColor(Dorf.ns(0x17120F, 0.32).cgColor)
            for _ in 0..<(count / 3) {
                let x = random.next() * CGFloat(width)
                let y = random.next() * CGFloat(height)
                let s = 1.2 + random.next() * 3
                g.move(to: CGPoint(x: x, y: y))
                g.addLine(to: CGPoint(x: x + s * 1.6, y: y - s * 0.4))
                g.addLine(to: CGPoint(x: x + s * 1.9, y: y + s * 0.6))
                g.addLine(to: CGPoint(x: x + s * 0.7, y: y + s))
                g.fillPath()
            }
        }
    }

    static let scratchA = scratches(seed: 31, width: 640, height: 420, count: 46)
    static let scratchB = scratches(seed: 77, width: 470, height: 530, count: 38)

    /// Seamless 45 degree stripes.
    static func hazard(_ period: Int, stripe: NSColor, ground: NSColor) -> NSImage {
        bitmap(period, period) { g in
            let p = CGFloat(period)
            g.setFillColor(ground.cgColor)
            g.fill(CGRect(x: 0, y: 0, width: p, height: p))
            g.setFillColor(stripe.cgColor)
            for k in -2...1 {
                let x = CGFloat(k) * p
                g.move(to: CGPoint(x: x, y: 0))
                g.addLine(to: CGPoint(x: x + p / 2, y: 0))
                g.addLine(to: CGPoint(x: x + p * 1.5, y: p))
                g.addLine(to: CGPoint(x: x + p, y: p))
                g.fillPath()
            }
        }
    }

    static let hazardFlare = hazard(24, stripe: Dorf.ns(0x17120F), ground: Dorf.ns(0xFF5A00))
    static let hazardLight = hazard(20, stripe: Dorf.ns(0x17120F), ground: Dorf.ns(0xFFFFFF))
}

/// A texture layer that never takes clicks and is hidden from accessibility.
struct Tile: View {
    let image: NSImage

    init(_ image: NSImage) {
        self.image = image
    }

    var body: some View {
        Image(nsImage: image)
            .resizable(resizingMode: .tile)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

// MARK: - Hardware details

struct Screw: View {
    var body: some View {
        ZStack {
            Circle().fill(Dorf.carbon)
            Circle().fill(Dorf.steel).padding(0.7)
            Circle().fill(Color.white).padding(2)
            Circle().fill(Dorf.carbon).padding(4)
        }
        .frame(width: 11, height: 11)
        .accessibilityHidden(true)
    }
}

struct ScrewCorners: View {
    var inset: CGFloat = 4

    var body: some View {
        VStack {
            HStack {
                Screw()
                Spacer()
                Screw()
            }
            Spacer()
            HStack {
                Screw()
                Spacer()
                Screw()
            }
        }
        .padding(inset)
        .allowsHitTesting(false)
    }
}

/// Ruler with major and minor ticks, drawn in white over the orange field.
struct Ruler: View {
    var color: Color = .white

    var body: some View {
        Canvas { context, size in
            var path = Path()
            var x: CGFloat = 0
            var index = 0
            while x <= size.width {
                let height: CGFloat = index % 6 == 0 ? 14 : 7
                path.move(to: CGPoint(x: x + 0.5, y: size.height))
                path.addLine(to: CGPoint(x: x + 0.5, y: size.height - height))
                x += 10
                index += 1
            }
            path.move(to: CGPoint(x: 0, y: size.height - 0.75))
            path.addLine(to: CGPoint(x: size.width, y: size.height - 0.75))
            context.stroke(path, with: .color(color), lineWidth: 1.2)
        }
        .frame(height: 14)
        .accessibilityHidden(true)
    }
}

struct Barcode: View {
    var body: some View {
        HStack(spacing: 4) {
            ForEach(0..<4, id: \.self) { _ in
                Rectangle().fill(Dorf.carbon).frame(width: 3, height: 26)
            }
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Keys

enum KeyKind {
    case light, dark, flare
}

struct KeyStyle: ButtonStyle {
    var kind: KeyKind = .light
    var height: CGFloat = 36
    var stretch: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        KeyCap(configuration: configuration, kind: kind, height: height, stretch: stretch)
    }
}

private struct KeyCap: View {
    let configuration: ButtonStyleConfiguration
    let kind: KeyKind
    let height: CGFloat
    let stretch: Bool

    @State private var hovering = false
    @Environment(\.isEnabled) private var enabled

    private var face: Color {
        switch kind {
        case .light: return hovering ? Dorf.shellShade : Color.white
        case .dark: return hovering ? Dorf.flare : Dorf.carbon
        case .flare: return hovering ? Dorf.flareSoft : Dorf.flare
        }
    }

    private var ink: Color {
        if kind == .dark && !hovering { return Dorf.shell }
        return Dorf.carbon
    }

    private var lip: Color {
        switch kind {
        case .light: return Dorf.steel
        case .dark: return Color.black
        case .flare: return Dorf.carbon
        }
    }

    var body: some View {
        configuration.label
            .foregroundColor(ink)
            .padding(.horizontal, 14)
            .frame(maxWidth: stretch ? .infinity : nil, minHeight: height)
            .background(
                ZStack {
                    ChamferShape().fill(lip).offset(y: 4)
                    ChamferShape().fill(face)
                }
            )
            .offset(y: configuration.isPressed ? 2 : 0)
            .opacity(enabled ? 1 : 0.55)
            .contentShape(Rectangle())
            .onHover { hovering = $0 && enabled }
    }
}

// MARK: - Plates and badges

struct DorfBadge: View {
    let text: String
    var fill: Color = .white
    var ink: Color = Dorf.carbon
    var border: Color = Dorf.carbon

    var body: some View {
        Text(text)
            .dorfCaps(9, spacing: 1)
            .foregroundColor(ink)
            .lineLimit(1)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(CornerShape(topRight: 7).fill(fill))
            .overlay(CornerShape(topRight: 7).stroke(border, lineWidth: 1.5))
    }
}

/// White molded bezel with screws around a dotted reading surface.
struct DorfWell: ViewModifier {
    let bay: String

    private var bezel: CornerShape {
        CornerShape(topLeft: 4, topRight: 30, bottomRight: 4, bottomLeft: 30)
    }

    private var surface: CornerShape {
        CornerShape(topLeft: 2, topRight: 20, bottomRight: 2, bottomLeft: 20)
    }

    func body(content: Content) -> some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .background(
                ZStack {
                    Dorf.well
                    Tile(Tiles.wellDots)
                    Tile(Tiles.grain)
                }
            )
            .clipShape(surface)
            .padding(13)
            .background(bezel.fill(Dorf.gloss))
            .overlay(bezel.stroke(Dorf.carbon, lineWidth: 2))
            .overlay(ScrewCorners(inset: 2))
            .background(bezel.fill(Dorf.carbon.opacity(0.3)).offset(y: 9))
            .overlay(alignment: .bottomTrailing) {
                // The one element per screen that breaks the grid.
                Text(bay)
                    .dorfCaps(9, spacing: 1.8)
                    .foregroundColor(Dorf.shell)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 3)
                    .background(Dorf.carbon)
                    .rotationEffect(.degrees(-1))
                    .offset(x: -80, y: 9)
                    .accessibilityHidden(true)
            }
    }
}

extension View {
    func dorfWell(_ bay: String) -> some View {
        modifier(DorfWell(bay: bay))
    }

    /// White card with a carbon edge.
    func dorfCard(topRight: CGFloat = 14) -> some View {
        background(CornerShape(topRight: topRight).fill(Color.white))
            .overlay(CornerShape(topRight: topRight).stroke(Dorf.carbon, lineWidth: 2))
    }
}
