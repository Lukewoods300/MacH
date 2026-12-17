import Foundation

/// Pure text parsers, kept free of I/O so fixtures can exercise them.
public enum Parsers {
    public struct Socket: Hashable, Sendable {
        public let pid: String
        public let command: String
        public let proto: String
        public let name: String
        public let state: String

        public var isConnected: Bool { name.contains("->") }
    }

    /// Parses `lsof -F pcPnT` field output, which survives spaces in process names.
    public static func lsofFields(_ text: String) -> [Socket] {
        var sockets: [Socket] = []
        var pid = "", command = "", proto = "", name = "", state = ""
        func flush() {
            if !name.isEmpty {
                sockets.append(Socket(pid: pid, command: command, proto: proto, name: name, state: state))
            }
            proto = ""; name = ""; state = ""
        }
        for line in text.split(separator: "\n") {
            guard let tag = line.first else { continue }
            let value = String(line.dropFirst())
            switch tag {
            case "p": flush(); pid = value; command = ""
            case "c": command = value
            case "f": flush()
            case "P": proto = value
            case "n": name = value
            case "T": if value.hasPrefix("ST=") { state = String(value.dropFirst(3)) }
            default: break
            }
        }
        flush()
        return sockets
    }

    /// Splits "[::1]:80", "127.0.0.1:80" or "*:80".
    public static func addressPort(_ raw: String) -> (String, String) {
        guard let index = raw.lastIndex(of: ":") else { return (raw, "Unknown") }
        return (String(raw[..<index]), String(raw[raw.index(after: index)...]))
    }

    /// Listening TCP sockets from `netstat -an -p tcp`, which shows every owner without root.
    public static func netstatListeners(_ text: String) -> [(address: String, port: String)] {
        var found: [(address: String, port: String)] = []
        for line in text.split(separator: "\n") {
            let columns = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard columns.count >= 6, columns[0].hasPrefix("tcp"), columns[5] == "LISTEN",
                  let dot = columns[3].lastIndex(of: ".") else { continue }
            found.append((String(columns[3][..<dot]), String(columns[3][columns[3].index(after: dot)...])))
        }
        return found
    }

    public struct ProcessRow: Sendable {
        public let pid: String
        public let cpu: Double
        public let memoryPercent: Double
        public let residentKB: Int64
        public let path: String

        public var name: String { path.split(separator: "/").last.map(String.init) ?? path }
    }

    /// Parses `ps -axo pid=,pcpu=,pmem=,rss=,comm=`. The command path is last and may contain spaces.
    public static func processes(_ text: String) -> [ProcessRow] {
        text.split(separator: "\n").compactMap { line in
            let columns = line.split(separator: " ", maxSplits: 4, omittingEmptySubsequences: true).map(String.init)
            guard columns.count == 5, let cpu = Double(columns[1]), let mem = Double(columns[2]),
                  let rss = Int64(columns[3]) else { return nil }
            return ProcessRow(pid: columns[0], cpu: cpu, memoryPercent: mem, residentKB: rss,
                              path: columns[4].trimmingCharacters(in: .whitespaces))
        }
    }

    /// Parses `launchctl list` into label -> (pid, last exit status).
    public static func launchctlList(_ text: String) -> [String: (pid: String, status: String)] {
        var result: [String: (pid: String, status: String)] = [:]
        for line in text.split(separator: "\n").dropFirst() {
            let columns = line.split(separator: "\t").map(String.init)
            if columns.count == 3 { result[columns[2]] = (columns[0], columns[1]) }
        }
        return result
    }

    /// Labels marked disabled in `launchctl print-disabled` output.
    public static func disabledLabels(_ text: String) -> Set<String> {
        var labels = Set<String>()
        for line in text.split(separator: "\n") {
            let parts = line.components(separatedBy: "=>")
            guard parts.count == 2 else { continue }
            let state = parts[1].trimmingCharacters(in: .whitespaces)
            guard state == "disabled" || state == "true" else { continue }
            labels.insert(parts[0].trimmingCharacters(in: CharacterSet(charactersIn: " \t\"")))
        }
        return labels
    }

    /// Parses the fixed-width `softwareupdate --history` table, newest first.
    public static func updateHistory(_ text: String) -> [(name: String, version: String, date: String)] {
        var rows: [(name: String, version: String, date: String)] = []
        for line in text.split(separator: "\n").map(String.init) {
            if line.hasPrefix("Display Name") || line.hasPrefix("---") { continue }
            let parts = line.components(separatedBy: "  ")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            if parts.count >= 3 {
                rows.append((parts[0], parts[parts.count - 2], parts[parts.count - 1]))
            } else if parts.count == 2 {
                rows.append((parts[0], "", parts[1]))
            }
        }
        // softwareupdate lists oldest first.
        return rows.reversed()
    }

    /// Process name from a diagnostic report file name such as "Foo-2026-12-01-101010.ips".
    public static func diagnosticProcessName(_ fileName: String) -> String {
        var stem = fileName
        if let dot = stem.lastIndex(of: ".") { stem = String(stem[..<dot]) }
        if let range = stem.range(of: "[-_]\\d{4}-\\d{2}-\\d{2}", options: .regularExpression) {
            stem = String(stem[..<range.lowerBound])
        }
        return stem.isEmpty ? "unknown" : stem
    }

    public static func versionComponents(_ text: String) -> [Int] {
        text.split(separator: ".").map { Int($0.prefix(while: { $0.isNumber })) ?? 0 }
    }

    public static func isVersion(_ lhs: String, olderThan rhs: String) -> Bool {
        var a = versionComponents(lhs), b = versionComponents(rhs)
        while a.count < b.count { a.append(0) }
        while b.count < a.count { b.append(0) }
        return a.lexicographicallyPrecedes(b)
    }

    /// CPU slices of a Mach-O file from its header bytes.
    public static func machOArchitecture(_ header: [UInt8]) -> String? {
        func word(_ offset: Int, bigEndian: Bool) -> UInt32? {
            guard header.count >= offset + 4 else { return nil }
            let bytes = header[offset..<(offset + 4)]
            let ordered = bigEndian ? Array(bytes) : Array(bytes.reversed())
            return ordered.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        }
        let arm64: UInt32 = 0x0100000C, x86: UInt32 = 0x01000007
        guard let magic = word(0, bigEndian: true) else { return nil }
        var types: [UInt32] = []
        if magic == 0xCAFEBABE || magic == 0xCAFEBABF {
            let stride = magic == 0xCAFEBABF ? 32 : 20
            guard let count = word(4, bigEndian: true), count < 20 else { return nil }
            for index in 0..<Int(count) {
                if let type = word(8 + index * stride, bigEndian: true) { types.append(type) }
            }
        } else if magic == 0xCFFAEDFE, let type = word(4, bigEndian: false) {
            types = [type]
        } else {
            return nil
        }
        switch (types.contains(arm64), types.contains(x86)) {
        case (true, true): return "universal"
        case (true, false): return "arm64"
        case (false, true): return "x86_64 (needs Rosetta)"
        default: return "other"
        }
    }
}
