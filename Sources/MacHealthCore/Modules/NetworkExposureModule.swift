import Foundation

public struct NetworkExposureModule: InspectionModule {
    public let id: ModuleID = .network
    public init() {}

    public static let unattributed = "(owner not visible: root or another user)"

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let probe = Probe(context: context)

        // `+c 0` stops lsof truncating process names to nine characters.
        let lsof = probe.run("/usr/sbin/lsof", ["+c", "0", "-nP", "-iTCP", "-iUDP", "-F", "pcPnT"], timeout: 15, acceptNonZero: true)
        if let reason = lsof.reason { warnings.append("lsof unavailable: \(reason)") }
        let sockets = Parsers.lsofFields(lsof.output ?? "")

        var listeners: [NetworkListener] = []
        var seen = Set<String>()
        func add(_ listener: NetworkListener) {
            if seen.insert(listener.id).inserted { listeners.append(listener) }
        }
        for socket in sockets where !socket.isConnected {
            let listeningTCP = socket.proto == "TCP" && socket.state == "LISTEN"
            // A UDP socket on "*:*" has no port bound, so nothing can reach it.
            let boundUDP = socket.proto == "UDP" && socket.name != "*:*"
            guard listeningTCP || boundUDP else { continue }
            let (address, port) = Parsers.addressPort(socket.name)
            add(NetworkListener(proto: socket.proto, address: address, port: port, processName: socket.command,
                                pid: socket.pid, executablePath: "Unavailable"))
        }

        // netstat sees root-owned listeners that unprivileged lsof cannot.
        let netstat = probe.run("/usr/sbin/netstat", ["-an", "-p", "tcp"])
        let attributedPorts = Set(listeners.filter { $0.proto == "TCP" }.map(\.port))
        for socket in Parsers.netstatListeners(netstat.output ?? "") where !attributedPorts.contains(socket.port) {
            let address = socket.address.contains(":") ? "[\(socket.address)]" : socket.address
            add(NetworkListener(proto: "TCP", address: address, port: socket.port, processName: Self.unattributed,
                                pid: "-", executablePath: "Unavailable"))
        }
        if let reason = netstat.reason {
            warnings.append("netstat unavailable, so root-owned listeners are not listed: \(reason)")
        }

        report.networkListeners = listeners.sorted { sortKey($0) < sortKey($1) }

        report.sections.append(connections(sockets, source: lsof.command, reason: lsof.reason))
        report.sections.append(interfaces(probe))
        report.sections.append(dns(probe))
        report.sections.append(routesProxyVPN(probe))
        let link = wifi(probe, report: &report)
        report.sections.append(link)
        report.sections.append(hosts())

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings)
    }

    private func sortKey(_ listener: NetworkListener) -> String {
        let port = String(format: "%05d", Int(listener.port) ?? 0)
        return [listener.proto, port, listener.processName.lowercased(), listener.address].joined(separator: " ")
    }

    /// Per-process summary of live connections. Remote addresses are deliberately not listed.
    private func connections(_ sockets: [Parsers.Socket], source: String, reason: String?) -> DataSection {
        var summary: [String: (count: Int, remotes: Set<String>, ports: Set<String>)] = [:]
        for socket in sockets where socket.isConnected {
            if socket.proto == "TCP" && socket.state != "ESTABLISHED" { continue }
            let remote = socket.name.components(separatedBy: "->").last ?? ""
            let (address, port) = Parsers.addressPort(remote)
            let key = "\(socket.command)\u{1}\(socket.proto)"
            var entry = summary[key] ?? (0, [], [])
            entry.count += 1
            entry.remotes.insert(address)
            entry.ports.insert(port)
            summary[key] = entry
        }
        let rows = summary.map { key, value -> [String] in
            let parts = key.components(separatedBy: "\u{1}")
            let ports = value.ports.sorted { (Int($0) ?? 0) < (Int($1) ?? 0) }.prefix(8).joined(separator: ", ")
            return [parts[0], parts[1], String(value.count), String(value.remotes.count), ports]
        }
        return DataSection(key: "network.connections", module: id, title: "Active connections by process",
                           columns: ["Process", "Protocol", "Connections", "Distinct remote hosts", "Remote ports"],
                           rows: Format.sortRows(rows), sources: [source], volatile: true, unavailableReason: reason,
                           notes: ["Current user's processes only."])
    }

    private func interfaces(_ probe: Probe) -> DataSection {
        let result = probe.run("/sbin/ifconfig", ["-a"])
        var rows: [[String]] = []
        var name = "", status = "", mtu = ""
        var addresses: [String] = []
        var tunnels = 0
        func flush() {
            if name.hasPrefix("utun") {
                tunnels += 1
            } else if !name.isEmpty && name != "lo0" && (!addresses.isEmpty || status == "active") {
                rows.append([name, status.isEmpty ? "-" : status, mtu, addresses.joined(separator: " ")])
            }
            status = ""; addresses = []
        }
        for line in (result.output ?? "").split(separator: "\n").map(String.init) {
            if let first = line.first, first != "\t", first != " ", line.contains(": flags=") {
                flush()
                name = String(line.prefix { $0 != ":" })
                mtu = line.components(separatedBy: " mtu ").dropFirst().first ?? ""
                continue
            }
            let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard words.count >= 2 else { continue }
            if words[0] == "inet" || words[0] == "inet6" { addresses.append(words[1]) }
            if words[0] == "status:" { status = words[1] }
        }
        flush()
        var notes: [String] = []
        if tunnels > 0 { notes.append("\(tunnels) utun tunnel interface(s) present (used by VPNs, iCloud Private Relay and system services).") }
        return DataSection(key: "network.interfaces", module: id, title: "Network interfaces",
                           columns: ["Interface", "Status", "MTU", "Addresses"], rows: Format.sortRows(rows),
                           sources: [result.command], unavailableReason: result.reason, notes: notes)
    }

    private func dns(_ probe: Probe) -> DataSection {
        let result = probe.run("/usr/sbin/scutil", ["--dns"])
        var servers: [String] = [], domains: [String] = []
        for line in (result.output ?? "").split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            if parts[0].hasPrefix("nameserver[") && !servers.contains(parts[1]) { servers.append(parts[1]) }
            if (parts[0].hasPrefix("search domain[") || parts[0] == "domain") && !domains.contains(parts[1]) { domains.append(parts[1]) }
        }
        var rows: [[String]] = []
        if !servers.isEmpty { rows.append(["Name servers", servers.joined(separator: ", ")]) }
        if !domains.isEmpty { rows.append(["Search and resolver domains", domains.sorted().joined(separator: ", ")]) }
        return DataSection(key: "network.dns", module: id, title: "DNS",
                           columns: ["Property", "Value"], rows: rows, sources: [result.command], unavailableReason: result.reason)
    }

    private func routesProxyVPN(_ probe: Probe) -> DataSection {
        var rows: [[String]] = []
        let routes = probe.run("/usr/sbin/netstat", ["-rn", "-f", "inet"])
        for line in (routes.output ?? "").split(separator: "\n") {
            let columns = line.split(separator: " ").map(String.init)
            if columns.count >= 4 && columns[0] == "default" {
                rows.append(["Default route", "via \(columns[1]) on \(columns[3])"])
            }
        }
        let proxy = probe.run("/usr/sbin/scutil", ["--proxy"])
        if let output = proxy.output {
            let enabled = output.split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { $0.hasSuffix("Enable : 1") }
                .map { $0.components(separatedBy: "Enable").first ?? $0 }
            rows.append(["Proxies enabled", enabled.isEmpty ? "none" : enabled.joined(separator: ", ")])
        }
        let vpn = probe.run("/usr/sbin/scutil", ["--nc", "list"])
        if let output = vpn.output {
            var count = 0
            for line in output.split(separator: "\n").map(String.init) where line.contains("(") && line.hasPrefix("*") {
                count += 1
                let state = line.components(separatedBy: "(").dropFirst().first?.components(separatedBy: ")").first ?? "unknown"
                let kind = line.components(separatedBy: "[").dropFirst().first?.components(separatedBy: "]").first ?? "unknown type"
                rows.append(["VPN service \(count)", "\(state), \(kind)"])
            }
            if count == 0 { rows.append(["VPN services", "none configured"]) }
        }
        return DataSection(key: "network.routes", module: id, title: "Routing, proxy and VPN",
                           columns: ["Property", "Value"], rows: rows,
                           sources: [routes.command, proxy.command, vpn.command],
                           notes: ["VPN service names are withheld; VPNs run by third-party apps may not appear here."])
    }

    private func wifi(_ probe: Probe, report: inout InspectionReport) -> DataSection {
        let result = probe.systemProfiler(["SPAirPortDataType"])
        var rows: [[String]] = []
        let interfaces = (result.root["SPAirPortDataType"] as? [[String: Any]])?
            .first?["spairport_airport_interfaces"] as? [[String: Any]] ?? []
        for interface in interfaces {
            guard let current = interface["spairport_current_network_information"] as? [String: Any] else { continue }
            // The network name is registered for scrubbing and left out of the table.
            if let ssid = current["_name"] as? String {
                report.sensitiveValues.append(SensitiveValue(kind: "SSID", value: ssid))
            }
            func value(_ key: String) -> String {
                current[key].map { "\($0)".replacingOccurrences(of: "spairport_security_mode_", with: "") } ?? "-"
            }
            rows.append([(interface["_name"] as? String) ?? "-", value("spairport_network_phymode"),
                         value("spairport_network_channel"), value("spairport_security_mode"),
                         value("spairport_signal_noise"), value("spairport_network_rate")])
        }
        // Signal and rate move constantly, so this table stays out of diffs.
        return DataSection(key: "network.wifi", module: id, title: "Current Wi-Fi link",
                           columns: ["Interface", "PHY mode", "Channel", "Security", "Signal / noise", "Tx rate (Mbit/s)"],
                           rows: rows, sources: [result.command], volatile: true, unavailableReason: result.reason)
    }

    private func hosts() -> DataSection {
        let defaults: Set<String> = ["127.0.0.1 localhost", "255.255.255.255 broadcasthost", "::1 localhost"]
        let text = (try? String(contentsOfFile: "/etc/hosts", encoding: .utf8)) ?? ""
        let custom = text.split(separator: "\n")
            .map { $0.split(whereSeparator: { $0 == " " || $0 == "\t" }).joined(separator: " ") }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") && !defaults.contains($0) }
        let rows = custom.prefix(30).map { [$0] }
        let notes = custom.count > 30 ? ["\(custom.count) custom entries; first 30 shown."] : []
        return DataSection(key: "network.hosts", module: id, title: "Custom /etc/hosts entries",
                           columns: ["Entry"], rows: Array(rows), sources: ["/etc/hosts"], notes: notes)
    }
}
