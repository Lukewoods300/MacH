import SwiftUI
import MacHealthCore

enum DorfColors {
    static let obsidianBase = Color(red: 0x08 / 255.0, green: 0x09 / 255.0, blue: 0x0B / 255.0)
    static let carbonPanel = Color(red: 0x11 / 255.0, green: 0x13 / 255.0, blue: 0x18 / 255.0)
    static let graphiteBezel = Color(red: 0x1B / 255.0, green: 0x1F / 255.0, blue: 0x27 / 255.0)
    static let steelHairline = Color(red: 0x2B / 255.0, green: 0x31 / 255.0, blue: 0x3D / 255.0)
    static let safetyOrange = Color(red: 0xFF / 255.0, green: 0x5A / 255.0, blue: 0x00 / 255.0)
    static let emberAmber = Color(red: 0xFF / 255.0, green: 0x8C / 255.0, blue: 0x24 / 255.0)
    static let signalCrimson = Color(red: 0xE6 / 255.0, green: 0x2E / 255.0, blue: 0x2D / 255.0)
    static let phosphorWhite = Color(red: 0xF4 / 255.0, green: 0xF6 / 255.0, blue: 0xF8 / 255.0)
    static let titaniumGray = Color(red: 0x8E / 255.0, green: 0x97 / 255.0, blue: 0xA4 / 255.0)
}

struct DorfPanelModifier: ViewModifier {
    var accentBorder: Bool = false

    func body(content: Content) -> some View {
        content
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(DorfColors.carbonPanel)
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(
                                accentBorder ? DorfColors.safetyOrange.opacity(0.65) : DorfColors.steelHairline,
                                lineWidth: 1
                            )
                    )
                    .overlay(
                        // Subtle dark-glass top specular edge
                        VStack {
                            Rectangle()
                                .fill(Color.white.opacity(0.06))
                                .frame(height: 1)
                            Spacer()
                        }
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    )
            )
    }
}

extension View {
    func dorfPanel(accent: Bool = false) -> some View {
        modifier(DorfPanelModifier(accentBorder: accent))
    }
}

struct DorfStatusPill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .bold, design: .monospaced))
            .foregroundColor(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(
                RoundedRectangle(cornerRadius: 4)
                    .fill(color.opacity(0.14))
                    .overlay(
                        RoundedRectangle(cornerRadius: 4)
                            .stroke(color.opacity(0.5), lineWidth: 1)
                    )
            )
    }
}
