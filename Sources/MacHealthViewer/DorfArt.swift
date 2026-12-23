import SwiftUI

// Generated art, ported from Atlas (extension/entropy.js) and Poly (static/art.js).
// Decorative only: seeded so it never flickers, and it never reads report data.

// MARK: - Seeded randomness and noise

struct DorfRandom {
    private var state: UInt32

    init(_ seed: UInt32) {
        state = seed
    }

    /// Uniform value in 0..<1 (mulberry32).
    mutating func next() -> CGFloat {
        state = state &+ 0x6D2B79F5
        var t: UInt32 = state
        t = (t ^ (t >> 15)) &* (t | 1)
        t ^= t &+ ((t ^ (t >> 7)) &* (t | 61))
        return CGFloat(Double(t ^ (t >> 14)) / 4294967296.0)
    }

    mutating func pick<T>(_ values: [T]) -> T {
        let index = Int(next() * CGFloat(values.count))
        return values[min(index, values.count - 1)]
    }

    mutating func hex(_ digits: Int) -> String {
        let alphabet: [Character] = Array("0123456789ABCDEF")
        var out = ""
        for _ in 0..<digits { out.append(pick(alphabet)) }
        return out
    }
}

enum Noise {
    private static func lattice(_ x: Int, _ y: Int, _ seed: Int) -> CGFloat {
        var h: UInt32 = UInt32(truncatingIfNeeded: x) &* 374761393
        h = h &+ (UInt32(truncatingIfNeeded: y) &* 668265263)
        h = h &+ (UInt32(truncatingIfNeeded: seed) &* 1274126177)
        h = (h ^ (h >> 13)) &* 1274126177
        return CGFloat(Double(h ^ (h >> 16)) / 4294967296.0)
    }

    static func value(_ x: CGFloat, _ y: CGFloat, _ seed: Int) -> CGFloat {
        let ix = Int(floor(x))
        let iy = Int(floor(y))
        var fx: CGFloat = x - floor(x)
        var fy: CGFloat = y - floor(y)
        fx = fx * fx * (3 - 2 * fx)
        fy = fy * fy * (3 - 2 * fy)
        let a = lattice(ix, iy, seed)
        let b = lattice(ix + 1, iy, seed)
        let c = lattice(ix, iy + 1, seed)
        let d = lattice(ix + 1, iy + 1, seed)
        let top: CGFloat = a + (b - a) * fx
        let cross: CGFloat = (a - b - c + d) * fx * fy
        return top + (c - a) * fy + cross
    }

    static func fbm(_ x: CGFloat, _ y: CGFloat, _ seed: Int) -> CGFloat {
        var sum: CGFloat = 0
        var amplitude: CGFloat = 0.5
        var frequency: CGFloat = 1
        for octave in 0..<4 {
            sum += amplitude * value(x * frequency, y * frequency, seed + octave * 17)
            frequency *= 2.03
            amplitude *= 0.5
        }
        return sum
    }
}

// MARK: - Contours

enum Contours {
    /// Domain-warped noise plus a few peaks, in unit coordinates.
    static func terrain(seed: Int) -> (CGFloat, CGFloat) -> CGFloat {
        let peaks: [(CGFloat, CGFloat, CGFloat, CGFloat)] = [
            (0.66, 0.54, 0.30, 1.0), (0.24, 0.73, 0.20, 0.65), (0.90, 0.86, 0.22, 0.8), (0.46, 0.98, 0.18, 0.5)
        ]
        return { u, v in
            let wx: CGFloat = Noise.fbm(u * 2.2 + 13, v * 2.2 + 41, seed) * 0.9
            let wy: CGFloat = Noise.fbm(u * 2.2 + 41, v * 2.2 + 13, seed + 9) * 0.9
            var height: CGFloat = 0.62 * Noise.fbm(u * 3.1 + wx, v * 3.1 + wy, seed + 3)
            for peak in peaks {
                let dx: CGFloat = u - peak.0
                let dy: CGFloat = (v - peak.1) * 0.85
                let d: CGFloat = (dx * dx + dy * dy) / (peak.2 * peak.2)
                height += peak.3 * exp(-d) * 0.9
            }
            return height
        }
    }

    /// Marching squares. Returns (minor, index) line paths.
    static func paths(
        seed: Int, columns: Int, rows: Int, size: CGSize, levels: Int
    ) -> (minor: Path, major: Path) {
        let field = terrain(seed: seed)
        var grid = [CGFloat](repeating: 0, count: (columns + 1) * (rows + 1))
        for j in 0...rows {
            for i in 0...columns {
                grid[j * (columns + 1) + i] = field(CGFloat(i) / CGFloat(columns), CGFloat(j) / CGFloat(rows))
            }
        }
        let low: CGFloat = grid.min() ?? 0
        let high: CGFloat = grid.max() ?? 1
        let sx: CGFloat = size.width / CGFloat(columns)
        let sy: CGFloat = size.height / CGFloat(rows)
        var minor = Path()
        var major = Path()

        for k in 0..<levels {
            let level: CGFloat = low + (high - low) * (CGFloat(k) + 0.5) / CGFloat(levels)
            var segments = Path()
            for j in 0..<rows {
                for i in 0..<columns {
                    let a = grid[j * (columns + 1) + i]
                    let b = grid[j * (columns + 1) + i + 1]
                    let c = grid[(j + 1) * (columns + 1) + i + 1]
                    let d = grid[(j + 1) * (columns + 1) + i]
                    let x: CGFloat = CGFloat(i) * sx
                    let y: CGFloat = CGFloat(j) * sy
                    var points: [CGPoint] = []
                    if (a >= level) != (b >= level) {
                        points.append(CGPoint(x: x + (level - a) / (b - a) * sx, y: y))
                    }
                    if (b >= level) != (c >= level) {
                        points.append(CGPoint(x: x + sx, y: y + (level - b) / (c - b) * sy))
                    }
                    if (d >= level) != (c >= level) {
                        points.append(CGPoint(x: x + (level - d) / (c - d) * sx, y: y + sy))
                    }
                    if (a >= level) != (d >= level) {
                        points.append(CGPoint(x: x, y: y + (level - a) / (d - a) * sy))
                    }
                    var p = 0
                    while p + 1 < points.count {
                        segments.move(to: points[p])
                        segments.addLine(to: points[p + 1])
                        p += 2
                    }
                }
            }
            if k % 4 == 0 {
                major.addPath(segments)
            } else {
                minor.addPath(segments)
            }
        }
        return (minor, major)
    }
}

// MARK: - Drawing helpers

private func polyline(_ points: [CGPoint], closed: Bool = false) -> Path {
    var path = Path()
    path.addLines(points)
    if closed { path.closeSubpath() }
    return path
}

private func circle(_ x: CGFloat, _ y: CGFloat, _ r: CGFloat) -> Path {
    Path(ellipseIn: CGRect(x: x - r, y: y - r, width: r * 2, height: r * 2))
}

private func label(_ text: String, size: CGFloat, color: Color = Dorf.carbon) -> Text {
    Text(text).font(Dorf.mono(size)).foregroundColor(color)
}

private func splash(
    _ context: GraphicsContext, _ random: inout DorfRandom,
    at center: CGPoint, size: CGFloat, color: Color
) {
    var outline: [CGPoint] = []
    for i in 0..<28 {
        let t: CGFloat = CGFloat(i) / 28 * 6.283
        let spike: CGFloat = i % 7 == 0 ? 0.55 : 0
        let radius: CGFloat = size * (0.62 + random.next() * 0.5 + spike)
        outline.append(CGPoint(x: center.x + cos(t) * radius, y: center.y + sin(t) * radius * 0.8))
    }
    context.fill(polyline(outline, closed: true), with: .color(color))
    for _ in 0..<16 {
        let t: CGFloat = -0.6 + random.next() * 1.2
        let distance: CGFloat = size * (1.5 + random.next() * 3.2)
        let radius: CGFloat = max(1.2, size * 0.14 * random.next() + 1)
        let y: CGFloat = center.y + sin(t) * distance * 0.8 - random.next() * 14
        context.fill(circle(center.x + cos(t) * distance, y, radius), with: .color(color))
    }
}

// MARK: - Hero artifact

/// One panoramic composition: clashing scales, off-axis sheets, bleeding off both edges.
enum HeroArt {
    static let size = CGSize(width: 1600, height: 300)
    private static let terrain = Contours.paths(
        seed: 4117, columns: 200, rows: 40, size: CGSize(width: 1600, height: 300), levels: 13
    )

    static func draw(_ context: GraphicsContext) {
        var random = DorfRandom(9021)
        let ink = GraphicsContext.Shading.color(Dorf.carbon)

        context.fill(Path(CGRect(origin: .zero, size: size)), with: .color(Dorf.paper))
        context.stroke(terrain.minor, with: .color(Dorf.carbon.opacity(0.4)), lineWidth: 1)
        context.stroke(terrain.major, with: .color(Dorf.carbon.opacity(0.8)), lineWidth: 1.9)

        // Polar grid behind the planet.
        var polar = Path()
        for radius in [CGFloat(82), 112, 142] { polar.addPath(circle(1250, 118, radius)) }
        for step in 0..<24 {
            let t: CGFloat = CGFloat(step) * 0.2618
            polar.move(to: CGPoint(x: 1250 + cos(t) * 86, y: 118 + sin(t) * 86))
            polar.addLine(to: CGPoint(x: 1250 + cos(t) * 150, y: 118 + sin(t) * 150))
        }
        context.stroke(polar, with: .color(Dorf.carbon.opacity(0.45)), lineWidth: 0.8)

        let back = ridge(&random, base: 252, amplitude: 46, seed: 71, step: 14, from: 260, to: 1580)
        let front = ridge(&random, base: 290, amplitude: 52, seed: 74, step: 12, from: 560, to: 1596)
        let backPath = closeToFloor(back)
        let frontPath = closeToFloor(front)

        context.fill(backPath, with: .color(Dorf.hex(0xFF6A1F)))
        context.stroke(backPath, with: ink, lineWidth: 2.2)
        for _ in 0..<14 {
            let x: CGFloat = 330 + random.next() * 1180
            let y = nearest(back, x: x).y
            if y < 272 { conifer(context, &random, x: x, y: y + 4, height: 24 + random.next() * 30) }
        }

        contactSheet(context, &random, origin: CGPoint(x: -34, y: 26), columns: 6, rows: 3,
                     pivot: CGPoint(x: 90, y: 90), degrees: -6)
        blueprint(context, &random)
        machine(context, &random, x: 455, y: 196, radius: 150)
        spreadsheet(context, &random)
        planet(context)

        // Yellow disc and pink sphere.
        context.fill(circle(1452, 62, 30), with: .color(Dorf.yolk))
        context.stroke(circle(1447, 66, 30), with: ink, style: StrokeStyle(lineWidth: 2, dash: [5, 4]))
        context.fill(circle(236, 214, 44), with: .color(Dorf.pink))
        context.stroke(circle(232, 218, 44), with: ink, lineWidth: 2.4)
        context.fill(Path(ellipseIn: CGRect(x: 209, y: 192, width: 26, height: 16)),
                     with: .color(Color.white.opacity(0.85)))

        contactSheet(context, &random, origin: CGPoint(x: 1492, y: 118), columns: 4, rows: 3,
                     pivot: CGPoint(x: 1560, y: 180), degrees: 5)

        // Front ridge, strata, boulders, acid splash.
        context.fill(frontPath, with: .color(Dorf.flareLo))
        context.stroke(frontPath, with: ink, lineWidth: 2.8)
        var strata = context
        strata.clip(to: frontPath)
        var hatch = Path()
        var hx: CGFloat = 400
        while hx < 1720 {
            hatch.move(to: CGPoint(x: hx, y: 220))
            hatch.addLine(to: CGPoint(x: hx - 110, y: 310))
            hx += 9
        }
        strata.stroke(hatch, with: .color(Dorf.carbon.opacity(0.36)), lineWidth: 1.4)

        for rock in [(CGFloat(640), CGFloat(60)), (760, 42), (1350, 54), (1520, 38)] {
            let y = nearest(front, x: rock.0).y
            if y < 274 { boulder(context, &random, x: rock.0, y: y + 8, width: rock.1) }
        }
        splash(context, &random, at: CGPoint(x: 1085, y: 252), size: 15, color: Dorf.acid)

        penMarks(context)
    }

    private static func ridge(
        _ random: inout DorfRandom, base: CGFloat, amplitude: CGFloat, seed: Int,
        step: CGFloat, from: CGFloat, to: CGFloat
    ) -> [CGPoint] {
        func ease(_ a: CGFloat, _ b: CGFloat, _ v: CGFloat) -> CGFloat {
            let t: CGFloat = min(1, max(0, (v - a) / (b - a)))
            return t * t * (3 - 2 * t)
        }
        var points: [CGPoint] = []
        var x: CGFloat = from - 120
        while x <= to + 120 {
            let crease: CGFloat = 1 - abs(2 * Noise.value(x / 170, base / 90, seed) - 1)
            let rough: CGFloat = Noise.fbm(x / 60, base / 50, seed + 5) * 0.5
            let y: CGFloat = base - amplitude * (crease * 1.1 + rough) + (random.next() - 0.5) * 3
            let blend: CGFloat = ease(from - 120, from + 90, x) * (1 - ease(to - 90, to + 120, x))
            points.append(CGPoint(x: x, y: 330 - (330 - y) * blend))
            x += step
        }
        return points
    }

    private static func closeToFloor(_ points: [CGPoint]) -> Path {
        var all = points
        all.append(CGPoint(x: 1620, y: 330))
        all.append(CGPoint(x: -20, y: 330))
        return polyline(all, closed: true)
    }

    private static func nearest(_ points: [CGPoint], x: CGFloat) -> CGPoint {
        points.min { abs($0.x - x) < abs($1.x - x) } ?? CGPoint(x: x, y: 300)
    }

    private static func conifer(
        _ context: GraphicsContext, _ random: inout DorfRandom, x: CGFloat, y: CGFloat, height h: CGFloat
    ) {
        let w: CGFloat = h * 0.34
        let shape: [(CGFloat, CGFloat)] = [
            (0, -h), (-w, -h * 0.56), (-w * 0.5, -h * 0.56), (-w * 1.25, -h * 0.16), (-w * 0.15, -h * 0.16),
            (-w * 0.15, 0), (w * 0.15, 0), (w * 0.15, -h * 0.16), (w * 1.25, -h * 0.16),
            (w * 0.5, -h * 0.56), (w, -h * 0.56)
        ]
        var points: [CGPoint] = []
        for offset in shape {
            points.append(CGPoint(x: x + offset.0 + (random.next() - 0.5) * 2.2,
                                  y: y + offset.1 + (random.next() - 0.5) * 2.2))
        }
        let path = polyline(points, closed: true)
        context.fill(path, with: .color(Dorf.flareSoft))
        context.stroke(path, with: .color(Dorf.carbon), style: StrokeStyle(lineWidth: 2, lineJoin: .round))
    }

    private static func boulder(
        _ context: GraphicsContext, _ random: inout DorfRandom, x: CGFloat, y: CGFloat, width w: CGFloat
    ) {
        let h: CGFloat = w * (0.55 + random.next() * 0.2)
        let outline: [CGPoint] = [
            CGPoint(x: x, y: y), CGPoint(x: x + w * 0.05, y: y - h * 0.6), CGPoint(x: x + w * 0.3, y: y - h),
            CGPoint(x: x + w * 0.7, y: y - h * 0.9), CGPoint(x: x + w, y: y - h * 0.35),
            CGPoint(x: x + w * 0.95, y: y)
        ]
        let path = polyline(outline, closed: true)
        context.fill(path, with: .color(Dorf.paper))
        context.stroke(path, with: .color(Dorf.carbon), style: StrokeStyle(lineWidth: 2.2, lineJoin: .round))
        var facets = polyline([
            CGPoint(x: x + w * 0.3, y: y - h), CGPoint(x: x + w * 0.42, y: y - h * 0.45),
            CGPoint(x: x + w * 0.8, y: y - h * 0.4)
        ])
        facets.move(to: CGPoint(x: x + w * 0.42, y: y - h * 0.45))
        facets.addLine(to: CGPoint(x: x + w * 0.35, y: y))
        context.stroke(facets, with: .color(Dorf.carbon), lineWidth: 1.4)
    }

    private static func contactSheet(
        _ context: GraphicsContext, _ random: inout DorfRandom, origin: CGPoint,
        columns: Int, rows: Int, pivot: CGPoint, degrees: Double
    ) {
        var g = context
        g.translateBy(x: pivot.x, y: pivot.y)
        g.rotate(by: .degrees(degrees))
        g.translateBy(x: -pivot.x, y: -pivot.y)

        let frame = CGRect(x: origin.x, y: origin.y,
                           width: CGFloat(columns) * 38 + 14, height: CGFloat(rows) * 38 + 14)
        g.fill(Path(frame), with: .color(Dorf.paper))
        g.stroke(Path(frame), with: .color(Dorf.carbon), lineWidth: 2)

        for row in 0..<rows {
            for column in 0..<columns {
                let x: CGFloat = origin.x + 8 + CGFloat(column) * 38
                let y: CGFloat = origin.y + 8 + CGFloat(row) * 38
                g.stroke(Path(CGRect(x: x, y: y, width: 36, height: 36)),
                         with: .color(Dorf.carbon.opacity(0.5)), lineWidth: 0.6)
                let square = Path(CGRect(x: x + 9, y: y + 9, width: 18, height: 18))
                let ring = circle(x + 18, y + 18, 9)
                let kind = Int(random.next() * 6)
                if kind == 0 {
                    g.stroke(square, with: .color(Dorf.carbon), lineWidth: 2)
                } else if kind == 1 {
                    g.fill(square, with: .color(Dorf.carbon))
                } else if kind == 2 {
                    g.stroke(ring, with: .color(Dorf.carbon), lineWidth: 2)
                } else if kind == 3 {
                    let triangle = polyline([
                        CGPoint(x: x + 9, y: y + 27), CGPoint(x: x + 18, y: y + 9), CGPoint(x: x + 27, y: y + 27)
                    ], closed: true)
                    g.stroke(triangle, with: .color(Dorf.carbon), lineWidth: 2)
                } else if kind == 4 {
                    var cross = polyline([CGPoint(x: x + 9, y: y + 9), CGPoint(x: x + 27, y: y + 27)])
                    cross.move(to: CGPoint(x: x + 27, y: y + 9))
                    cross.addLine(to: CGPoint(x: x + 9, y: y + 27))
                    g.stroke(cross, with: .color(Dorf.carbon), lineWidth: 2)
                } else {
                    var half = Path()
                    half.addArc(center: CGPoint(x: x + 18, y: y + 18), radius: 9,
                                startAngle: .degrees(-90), endAngle: .degrees(90), clockwise: false)
                    half.closeSubpath()
                    g.fill(half, with: .color(Dorf.carbon))
                    g.stroke(ring, with: .color(Dorf.carbon), lineWidth: 2)
                }
            }
        }
    }

    private static func blueprint(_ context: GraphicsContext, _ random: inout DorfRandom) {
        var g = context
        g.translateBy(x: 840, y: 130)
        g.rotate(by: .degrees(-7))
        g.translateBy(x: -840, y: -130)

        var torn: [CGPoint] = []
        for i in 0...34 {
            let y: CGFloat = 214 - CGFloat(i) / 34 * 170
            torn.append(CGPoint(x: 690 + (random.next() - 0.5) * 14, y: y))
        }
        var sheet = [CGPoint(x: 690, y: 44), CGPoint(x: 990, y: 44), CGPoint(x: 990, y: 214)]
        sheet.append(contentsOf: torn)
        let outline = polyline(sheet, closed: true)
        g.fill(outline, with: .color(Dorf.paper))

        var grid = Path()
        var x: CGFloat = 702
        while x <= 982 {
            grid.move(to: CGPoint(x: x, y: 52))
            grid.addLine(to: CGPoint(x: x, y: 206))
            x += 22
        }
        var y: CGFloat = 52
        while y <= 206 {
            grid.move(to: CGPoint(x: 702, y: y))
            grid.addLine(to: CGPoint(x: 982, y: y))
            y += 22
        }
        g.stroke(grid, with: .color(Dorf.carbon.opacity(0.5)), lineWidth: 0.6)
        g.stroke(outline, with: .color(Dorf.carbon), lineWidth: 2)

        var protractor = Path()
        protractor.addArc(center: CGPoint(x: 758, y: 176), radius: 38,
                          startAngle: .degrees(180), endAngle: .degrees(360), clockwise: false)
        protractor.closeSubpath()
        g.stroke(protractor, with: .color(Dorf.carbon), lineWidth: 1.6)

        var lines = Path()
        for row in [(CGFloat(84), CGFloat(110)), (100, 80), (116, 96)] {
            lines.move(to: CGPoint(x: 830, y: row.0))
            lines.addLine(to: CGPoint(x: 830 + row.1, y: row.0))
        }
        g.stroke(lines, with: .color(Dorf.carbon.opacity(0.8)), lineWidth: 3)

        let highlight = polyline(torn.map { CGPoint(x: $0.x + 4, y: $0.y) })
        g.stroke(highlight, with: .color(.white), lineWidth: 2)
        let tape = polyline([
            CGPoint(x: 920, y: 36), CGPoint(x: 966, y: 34), CGPoint(x: 974, y: 60), CGPoint(x: 930, y: 64)
        ], closed: true)
        g.fill(tape, with: .color(Dorf.hex(0xF2D9A0, 0.78)))
    }

    /// The circular machine with irregular bolts.
    private static func machine(
        _ context: GraphicsContext, _ random: inout DorfRandom, x cx: CGFloat, y cy: CGFloat, radius r: CGFloat
    ) {
        let ink = GraphicsContext.Shading.color(Dorf.carbon)
        context.fill(circle(cx, cy, r), with: .color(Dorf.paper))
        context.stroke(circle(cx, cy, r), with: ink, lineWidth: 3.4)
        context.stroke(circle(cx, cy, r * 0.86), with: ink, lineWidth: 1.6)
        context.stroke(circle(cx, cy, r * 0.6), with: ink, style: StrokeStyle(lineWidth: 1, dash: [3, 5]))

        var ticks = Path()
        for step in 0..<120 {
            if random.next() < 0.22 { continue }
            let t: CGFloat = CGFloat(step) * 0.05236
            let inner: CGFloat = r * 0.64
            let outer: CGFloat = inner + random.pick([CGFloat(6), 6, 10, 16])
            ticks.move(to: CGPoint(x: cx + cos(t) * inner, y: cy + sin(t) * inner))
            ticks.addLine(to: CGPoint(x: cx + cos(t) * outer, y: cy + sin(t) * outer))
        }
        context.stroke(ticks, with: .color(Dorf.carbon.opacity(0.8)), lineWidth: 1)

        for i in 0..<5 {
            let a: CGFloat = CGFloat(i) * 1.2566 + (random.next() - 0.5) * 0.5
            let w: CGFloat = 0.05 + random.next() * 0.05
            let spoke = polyline([
                CGPoint(x: cx + cos(a - w) * r * 0.16, y: cy + sin(a - w) * r * 0.16),
                CGPoint(x: cx + cos(a) * r * 0.58, y: cy + sin(a) * r * 0.58),
                CGPoint(x: cx + cos(a + w) * r * 0.16, y: cy + sin(a + w) * r * 0.16)
            ], closed: true)
            context.fill(spoke, with: .color(Dorf.hex(0xD8D1C4)))
            context.stroke(spoke, with: ink, lineWidth: 1.6)
        }
        context.fill(circle(cx, cy, r * 0.17), with: ink)
        context.stroke(polyline([CGPoint(x: cx - 14, y: cy - 3), CGPoint(x: cx + 14, y: cy + 5)]),
                       with: .color(.white), lineWidth: 3)

        // Bolts at irregular angles, some missing, some rusting.
        var angle: CGFloat = random.next() * 6.28
        for _ in 0..<11 {
            angle += 0.5712 + (random.next() - 0.5) * 0.38
            let br: CGFloat = 7 + random.next() * 5
            let bx: CGFloat = cx + cos(angle) * r * 0.93
            let by: CGFloat = cy + sin(angle) * r * 0.93
            if random.next() < 0.16 {
                context.fill(circle(bx, by, br * 0.7), with: .color(Dorf.carbon.opacity(0.85)))
                continue
            }
            context.fill(circle(bx, by, br), with: .color(Dorf.hex(0xCFC8BC)))
            context.stroke(circle(bx, by, br), with: ink, lineWidth: 2)
            var slot = context
            slot.translateBy(x: bx, y: by)
            slot.rotate(by: .degrees(Double(random.next() * 180)))
            slot.stroke(polyline([CGPoint(x: -br * 0.7, y: 0), CGPoint(x: br * 0.7, y: 0)]), with: ink, lineWidth: 2)
            if random.next() < 0.4 {
                let length: CGFloat = 30 + random.next() * 50
                let streak = polyline([
                    CGPoint(x: bx - 3, y: by + br * 0.6), CGPoint(x: bx + 3, y: by + br * 0.6),
                    CGPoint(x: bx + 2, y: by + length)
                ], closed: true)
                context.fill(streak, with: .linearGradient(
                    Gradient(colors: [Dorf.rust.opacity(0.85), Dorf.rust.opacity(0)]),
                    startPoint: CGPoint(x: bx, y: by), endPoint: CGPoint(x: bx, y: by + length)))
            }
        }

        var scratch = Path()
        for _ in 0..<9 {
            let t: CGFloat = random.next() * 6.28
            let d: CGFloat = random.next() * r * 0.8
            let start = CGPoint(x: cx + cos(t) * d, y: cy + sin(t) * d)
            let length: CGFloat = 20 + random.next() * 70
            let q: CGFloat = random.next() * 6.28
            scratch.move(to: start)
            scratch.addLine(to: CGPoint(x: start.x + cos(q) * length, y: start.y + sin(q) * length))
        }
        context.stroke(scratch, with: .color(Color.white.opacity(0.9)), lineWidth: 1.2)

        let bloom = CGPoint(x: cx + r * 0.45, y: cy + r * 0.5)
        context.fill(circle(bloom.x, bloom.y, r * 0.34), with: .radialGradient(
            Gradient(colors: [Dorf.hex(0xA8460F, 0.5), Dorf.hex(0xA8460F, 0)]),
            center: bloom, startRadius: 0, endRadius: r * 0.34))

        // Stamped lettering around the rim.
        let rim: [Character] = Array("DRF-08 / READ ONLY / NO SUDO / 4X M6 / REV C / 0x3F7A / DO NOT SCALE / ")
        for (i, character) in rim.enumerated() {
            let t: CGFloat = 3.1416 + CGFloat(i) / CGFloat(rim.count) * 6.2832
            var g = context
            g.translateBy(x: cx + cos(t) * r * 0.76, y: cy + sin(t) * r * 0.76)
            g.rotate(by: .radians(Double(t) + 1.5708))
            g.draw(label(String(character), size: 10), at: .zero)
        }
    }

    /// Isometric spreadsheet overlapping the machine plate and blueprint.
    private static func spreadsheet(_ context: GraphicsContext, _ random: inout DorfRandom) {
        var g = context
        g.concatenate(CGAffineTransform(a: 0.866, b: 0.5, c: -0.866, d: 0.5, tx: 820, ty: 34))
        let width: CGFloat = 230
        let height: CGFloat = 150
        let cw: CGFloat = width / 8
        let rh: CGFloat = height / 6
        let frame = Path(CGRect(x: 0, y: 0, width: width, height: height))
        g.fill(frame, with: .color(Dorf.paper))
        g.fill(Path(CGRect(x: 0, y: 0, width: width, height: rh)), with: .color(Dorf.carbon))
        var lines = Path()
        for c in 1..<8 {
            lines.move(to: CGPoint(x: CGFloat(c) * cw, y: 0))
            lines.addLine(to: CGPoint(x: CGFloat(c) * cw, y: height))
        }
        for row in 1..<6 {
            lines.move(to: CGPoint(x: 0, y: CGFloat(row) * rh))
            lines.addLine(to: CGPoint(x: width, y: CGFloat(row) * rh))
        }
        g.stroke(lines, with: .color(Dorf.carbon.opacity(0.7)), lineWidth: 0.8)
        g.stroke(frame, with: .color(Dorf.carbon), lineWidth: 2)

        let cells = ["0x3F", "12.4", "A-07", "88", "K4", "+.02", "7/12", "B2", "0.91", "R-3", "44", "C9"]
        for row in 0..<6 {
            for c in 0..<8 {
                if random.next() < 0.18 { continue }
                let color: Color = row == 0 ? .white : Dorf.carbon
                g.draw(label(random.pick(cells), size: 8, color: color),
                       at: CGPoint(x: CGFloat(c) * cw + 4, y: CGFloat(row) * rh + rh / 2), anchor: .leading)
            }
        }
    }

    /// Cyan fill misregistered against its ink outline, with halftone shading and a ring.
    private static func planet(_ context: GraphicsContext) {
        func ring(from: Int, to: Int) -> Path {
            var points: [CGPoint] = []
            for i in from...to {
                let t: CGFloat = CGFloat(i) / 24 * 3.1416
                let x: CGFloat = cos(t) * 138
                let y: CGFloat = sin(t) * 28
                let c: CGFloat = 0.9848
                let s: CGFloat = -0.1736
                points.append(CGPoint(x: 1250 + x * c - y * s, y: 118 + x * s + y * c))
            }
            return polyline(points)
        }
        context.stroke(ring(from: 24, to: 48), with: .color(Dorf.carbon), lineWidth: 2.4)
        context.fill(circle(1255, 114, 62), with: .color(Dorf.cyan))

        var dots = Path()
        var y: CGFloat = 58
        while y < 180 {
            var x: CGFloat = 1190
            while x < 1310 {
                let inside: CGFloat = hypot(x - 1250, y - 118)
                if inside < 60 {
                    let shade: CGFloat = min(1, max(0, (hypot(x - 1275, y - 98) - 25) / 75))
                    if shade > 0.1 { dots.addPath(circle(x, y, shade * 2.4)) }
                }
                x += 6
            }
            y += 6
        }
        context.fill(dots, with: .color(Dorf.carbon))
        context.stroke(circle(1250, 118, 62), with: .color(Dorf.carbon), lineWidth: 2.6)
        context.stroke(ring(from: 0, to: 24), with: .color(Dorf.carbon), lineWidth: 2.6)
    }

    private static func penMarks(_ context: GraphicsContext) {
        var random = DorfRandom(515)
        var marks = Path()
        // Hand-drawn circle with an overshoot.
        var loop: [CGPoint] = []
        for i in 0...30 {
            let t: CGFloat = 0.7 + CGFloat(i) / 30 * 7.04
            let wobble: CGFloat = 1 + (random.next() - 0.5) * 0.1 + CGFloat(i) / 30 * 0.06
            loop.append(CGPoint(x: 1010 + cos(t) * 46 * wobble, y: 92 + sin(t) * 32 * wobble))
        }
        marks.addPath(polyline(loop))
        marks.move(to: CGPoint(x: 660, y: 62))
        marks.addQuadCurve(to: CGPoint(x: 578, y: 108), control: CGPoint(x: 610, y: 68))
        marks.move(to: CGPoint(x: 598, y: 105))
        marks.addLine(to: CGPoint(x: 578, y: 108))
        marks.addLine(to: CGPoint(x: 583, y: 89))
        marks.move(to: CGPoint(x: 306, y: 46))
        marks.addLine(to: CGPoint(x: 328, y: 68))
        marks.move(to: CGPoint(x: 328, y: 46))
        marks.addLine(to: CGPoint(x: 306, y: 68))

        // Waveform that wanders across the sky.
        var trace: [CGPoint] = []
        var x: CGFloat = 990
        while x <= 1110 {
            let spike: CGFloat = Int(x) % 40 == 30 ? 26 : 5
            trace.append(CGPoint(x: x, y: 40 + (random.next() - 0.5) * spike))
            x += 5
        }
        marks.addPath(polyline(trace))
        context.stroke(marks, with: .color(Dorf.carbon),
                       style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round))

        var ruler = Path()
        var tick: CGFloat = 0
        var index = 0
        while tick <= 1600 {
            let height: CGFloat = index % 10 == 0 ? 14 : (index % 5 == 0 ? 9 : 5)
            ruler.move(to: CGPoint(x: tick, y: 286))
            ruler.addLine(to: CGPoint(x: tick, y: 286 + height))
            tick += 10
            index += 1
        }
        context.stroke(ruler, with: .color(Dorf.carbon.opacity(0.55)), lineWidth: 1)
    }
}

struct HeroBanner: View {
    private var frameShape: CornerShape {
        CornerShape(topLeft: 3, topRight: 30, bottomRight: 3, bottomLeft: 3)
    }

    var body: some View {
        Canvas { context, size in
            let scale: CGFloat = max(size.width / HeroArt.size.width, size.height / HeroArt.size.height)
            var g = context
            g.translateBy(x: (size.width - HeroArt.size.width * scale) / 2,
                          y: (size.height - HeroArt.size.height * scale) / 2)
            g.scaleBy(x: scale, y: scale)
            HeroArt.draw(g)
        }
        .overlay(Tile(Tiles.scratchA))
        .overlay(Tile(Tiles.grain))
        .frame(height: 180)
        .clipShape(frameShape)
        .overlay(frameShape.stroke(Dorf.carbon, lineWidth: 2))
        .padding(6)
        .background(CornerShape(topLeft: 6, topRight: 36, bottomRight: 6, bottomLeft: 6).fill(Color.white))
        .background(CornerShape(topRight: 36).fill(Dorf.carbon.opacity(0.3)).offset(y: 9))
        .overlay(alignment: .bottomTrailing) {
            // Registration crosshair, deliberately bleeding past the frame.
            Canvas { context, size in
                let mid = CGPoint(x: size.width / 2, y: size.height / 2)
                var path = Path(ellipseIn: CGRect(x: 6, y: 6, width: size.width - 12, height: size.height - 12))
                path.move(to: CGPoint(x: 0, y: mid.y))
                path.addLine(to: CGPoint(x: size.width, y: mid.y))
                path.move(to: CGPoint(x: mid.x, y: 0))
                path.addLine(to: CGPoint(x: mid.x, y: size.height))
                context.stroke(path, with: .color(.white), lineWidth: 1.5)
            }
            .frame(width: 40, height: 40)
            .offset(x: 16, y: 16)
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Orange field

struct FieldBackdrop: View {
    var body: some View {
        ZStack {
            LinearGradient(colors: [Dorf.flare, Dorf.flareLo], startPoint: .topLeading, endPoint: .bottomTrailing)
            Tile(Tiles.fieldDots)
            Canvas { context, size in
                var grid = Path()
                var x: CGFloat = 80
                while x < size.width {
                    grid.move(to: CGPoint(x: x, y: 0))
                    grid.addLine(to: CGPoint(x: x, y: size.height))
                    x += 160
                }
                var y: CGFloat = 80
                while y < size.height {
                    grid.move(to: CGPoint(x: 0, y: y))
                    grid.addLine(to: CGPoint(x: size.width, y: y))
                    y += 160
                }
                context.stroke(grid, with: .color(Color.white.opacity(0.22)), lineWidth: 1)

                halftone(context, center: CGPoint(x: size.width * 0.58, y: 0),
                         radiusX: size.width * 0.34, radiusY: 130)
                halftone(context, center: CGPoint(x: size.width, y: size.height * 0.56),
                         radiusX: 130, radiusY: size.height * 0.30)

                var random = DorfRandom(23)
                splash(context, &random, at: CGPoint(x: size.width * 0.12, y: 14),
                       size: 22, color: Dorf.hex(0xFFF4E6, 0.8))
                splash(context, &random, at: CGPoint(x: size.width * 0.86, y: size.height * 0.82),
                       size: 9, color: Dorf.hex(0xFFB27A, 0.75))
            }
            Tile(Tiles.scratchA)
            Tile(Tiles.scratchB)
            Tile(Tiles.grain)
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private func halftone(_ context: GraphicsContext, center: CGPoint, radiusX: CGFloat, radiusY: CGFloat) {
        guard radiusX > 0, radiusY > 0 else { return }
        var dots = Path()
        var y: CGFloat = center.y - radiusY
        while y < center.y + radiusY {
            var x: CGFloat = center.x - radiusX
            while x < center.x + radiusX {
                let dx: CGFloat = (x - center.x) / radiusX
                let dy: CGFloat = (y - center.y) / radiusY
                let falloff: CGFloat = 1 - sqrt(dx * dx + dy * dy)
                if falloff > 0.08 { dots.addPath(circle(x, y, falloff * 2)) }
                x += 7
            }
            y += 7
        }
        context.fill(dots, with: .color(Dorf.carbon.opacity(0.45)))
    }
}

// MARK: - Margin micro-text (illegible on purpose, never real data)

enum MicroText {
    private static let words = [
        "DRF-08", "BAY A", "REV C", "TOL +/-0.02", "KEEP CLEAR", "SEE SHT 3/7", "FIG 12", "M6 X 4",
        "TORQUE 4.5", "LOT 4417-C", "ISSUE 2", "DO NOT SCALE", "DATUM B", "SCALE 1:2", "ASSY 22",
        "CAL 0.9981", "BLEED 3MM", "PASS 2/3", "PLATE 07"
    ]

    static func line(_ random: inout DorfRandom, length: Int) -> String {
        var out = ""
        while out.count < length {
            if random.next() < 0.42 {
                out += "0x" + random.hex(4)
            } else {
                out += random.pick(words)
            }
            out += "  "
        }
        return String(out.prefix(length))
    }

    static func block(seed: UInt32, lines: Int, length: Int) -> [String] {
        var random = DorfRandom(seed)
        var out: [String] = []
        for _ in 0..<lines { out.append(line(&random, length: length)) }
        return out
    }
}

/// Vertical annotation for a frame gutter.
struct SideNotes: View {
    let seed: UInt32
    private var lines: [String] { MicroText.block(seed: seed, lines: 2, length: 220) }

    var body: some View {
        Canvas { context, size in
            var g = context
            g.translateBy(x: 0, y: size.height)
            g.rotate(by: .degrees(-90))
            for (index, line) in lines.enumerated() {
                g.draw(label(line, size: 6, color: Dorf.carbon.opacity(0.6)),
                       at: CGPoint(x: 8, y: 6 + CGFloat(index) * 9), anchor: .leading)
            }
        }
        .frame(width: 20)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// Bottom-margin annotation blocks followed by an icon grid.
struct FootNotes: View {
    var body: some View {
        Canvas { context, size in
            var x: CGFloat = 22
            for block in 0..<4 {
                if x + 130 > size.width { return }
                let lines = MicroText.block(seed: UInt32(40 + block), lines: 3, length: 30)
                for (index, line) in lines.enumerated() {
                    context.draw(label(line, size: 5.5, color: Dorf.carbon.opacity(0.6)),
                                 at: CGPoint(x: x, y: 6 + CGFloat(index) * 8), anchor: .leading)
                }
                x += 132
            }
            var random = DorfRandom(5)
            var icons = Path()
            var solid = Path()
            while x < size.width - 20 {
                for row in 0..<3 {
                    let y: CGFloat = 6 + CGFloat(row) * 8
                    let kind = Int(random.next() * 4)
                    let box = CGRect(x: x, y: y - 2.5, width: 5, height: 5)
                    if kind == 0 {
                        icons.addRect(box)
                    } else if kind == 1 {
                        solid.addRect(box)
                    } else if kind == 2 {
                        icons.addEllipse(in: box)
                    } else {
                        icons.move(to: CGPoint(x: x, y: y))
                        icons.addLine(to: CGPoint(x: x + 5, y: y))
                    }
                }
                x += 10
            }
            context.stroke(icons, with: .color(Dorf.carbon.opacity(0.55)), lineWidth: 0.8)
            context.fill(solid, with: .color(Dorf.carbon.opacity(0.55)))
        }
        .frame(height: 28)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

// MARK: - Rail sketch

struct RailArt: View {
    private static let terrain = Contours.paths(
        seed: 24, columns: 48, rows: 60, size: CGSize(width: 184, height: 230), levels: 11
    )

    var body: some View {
        Canvas { context, size in
            var g = context
            g.translateBy(x: (size.width - 184) / 2, y: size.height - 230)
            g.stroke(RailArt.terrain.minor, with: .color(Dorf.carbon.opacity(0.42)), lineWidth: 0.9)
            g.stroke(RailArt.terrain.major, with: .color(Dorf.carbon.opacity(0.7)), lineWidth: 1.2)

            let cx: CGFloat = 122
            let cy: CGFloat = 164
            let r: CGFloat = 44
            g.fill(circle(cx, cy, r), with: .color(Dorf.shell.opacity(0.9)))
            g.stroke(circle(cx, cy, r), with: .color(Dorf.carbon), lineWidth: 1.4)
            g.stroke(circle(cx, cy, r * 0.62), with: .color(Dorf.carbon),
                     style: StrokeStyle(lineWidth: 1.2, dash: [2, 4]))
            var random = DorfRandom(19)
            var angle: CGFloat = random.next() * 6.28
            for _ in 0..<8 {
                angle += 0.785 + (random.next() - 0.5) * 0.35
                g.stroke(circle(cx + cos(angle) * r * 0.82, cy + sin(angle) * r * 0.82, 2 + random.next() * 1.8),
                         with: .color(Dorf.carbon), lineWidth: 1.2)
            }
            let lines = MicroText.block(seed: 88, lines: 5, length: 26)
            for (index, line) in lines.enumerated() {
                g.draw(label(line, size: 5.5, color: Dorf.carbon.opacity(0.65)),
                       at: CGPoint(x: 4, y: 30 + CGFloat(index) * 7), anchor: .leading)
            }
        }
        .clipped()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}
