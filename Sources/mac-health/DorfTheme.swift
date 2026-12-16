import Foundation
import MacHealthCore

struct DorfTheme {
    let useColor: Bool

    init(noColorFlag: Bool = false) {
        let envNoColor = ProcessInfo.processInfo.environment["NO_COLOR"] != nil
        self.useColor = !noColorFlag && !envNoColor
    }

    // 24-bit ANSI Dark-Mode Orange & Black DORFic palette
    private func fg(_ r: Int, _ g: Int, _ b: Int, _ text: String) -> String {
        guard useColor else { return text }
        return "\u{001B}[38;2;\(r);\(g);\(b)m\(text)\u{001B}[0m"
    }

    private func boldFg(_ r: Int, _ g: Int, _ b: Int, _ text: String) -> String {
        guard useColor else { return text }
        return "\u{001B}[1;38;2;\(r);\(g);\(b)m\(text)\u{001B}[0m"
    }

    func safetyOrange(_ text: String) -> String { boldFg(255, 90, 0, text) }      // #FF5A00
    func emberAmber(_ text: String) -> String { fg(255, 140, 36, text) }         // #FF8C24
    func signalCrimson(_ text: String) -> String { boldFg(230, 46, 45, text) }   // #E62E2D
    func phosphorWhite(_ text: String) -> String { fg(244, 246, 248, text) }     // #F4F6F8
    func titaniumGray(_ text: String) -> String { fg(142, 151, 164, text) }      // #8E97A4
    func steelBorder(_ text: String) -> String { fg(72, 82, 98, text) }

    func banner() -> String {
        let top = steelBorder("┌──────────────────────────────────────────────────────────────────────┐")
        let title = steelBorder("│ ") + safetyOrange("MAC HEALTH INSPECTOR") + titaniumGray(" // ") + emberAmber("DORFIC TELEMETRY CONSOLE v1.0") + steelBorder("            │")
        let sub = steelBorder("│ ") + titaniumGray("LOCAL-ONLY · READ-ONLY · UNPRIVILEGED · ZERO NETWORK") + steelBorder("                 │")
        let bot = steelBorder("└──────────────────────────────────────────────────────────────────────┘")
        return [top, title, sub, bot].joined(separator: "\n")
    }

    func progressBar(completed: Int, total: Int, width: Int = 24) -> String {
        guard total > 0 else { return "" }
        let ratio = Double(completed) / Double(total)
        let filled = Int((ratio * Double(width)).rounded())
        let empty = max(0, width - filled)
        let bar = safetyOrange(String(repeating: "█", count: filled)) + titaniumGray(String(repeating: "░", count: empty))
        let pct = Int((ratio * 100.0).rounded())
        return "\(steelBorder("["))\(bar)\(steelBorder("]")) \(emberAmber(String(format: "%3d%%", pct)))"
    }

    func statusBadge(_ status: ModuleStatus) -> String {
        switch status {
        case .completed: return safetyOrange("[COMPLETED]")
        case .partial:   return emberAmber("[PARTIAL]  ")
        case .skipped:   return titaniumGray("[SKIPPED]  ")
        case .failed:    return signalCrimson("[FAILED]   ")
        }
    }

    func sectionHeader(_ title: String) -> String {
        "\n" + safetyOrange("▸ \(title.uppercased())") + "\n" + steelBorder(String(repeating: "─", count: 72))
    }
}
