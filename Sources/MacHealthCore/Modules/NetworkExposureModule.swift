import Foundation

public struct NetworkExposureModule: InspectionModule {
    public let id: ModuleID = .network
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = [
            "Unprivileged inspection: only sockets owned by the current user or visible via unprivileged lsof/osquery are shown."
        ]
        var errors: [String] = []
        var listeners: [NetworkListener] = []

        do {
            let out = try context.runner.run(
                executablePath: "/usr/sbin/lsof",
                arguments: ["-i", "-P", "-n"],
                timeoutSeconds: context.config.commandTimeoutSeconds
            )
            if out.timedOut { warnings.append("lsof timed out.") }
            for line in out.stdout.split(separator: "\n").dropFirst() {
                let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                guard cols.count >= 9 else { continue }
                let command = cols[0]
                let pid = cols[1]
                let proto = cols[7] // TCP or UDP
                let nameCol = cols[8]
                let stateCol = cols.count > 9 ? cols[9] : ""

                let isTCPListener = proto.uppercased().contains("TCP") && (stateCol.contains("LISTEN") || line.contains("(LISTEN)"))
                let isUDPSocket = proto.uppercased().contains("UDP")
                guard isTCPListener || isUDPSocket else { continue }

                let (addr, port) = splitAddressPort(nameCol)
                listeners.append(NetworkListener(
                    proto: proto,
                    address: addr,
                    port: port,
                    processName: command,
                    pid: pid,
                    executablePath: "Unprivileged/See process"
                ))
            }
        } catch {
            errors.append("lsof failed: \(error.localizedDescription)")
        }

        // Deduplicate listeners
        var seen = Set<String>()
        report.networkListeners = listeners.filter { item in
            if seen.contains(item.id) { return false }
            seen.insert(item.id)
            return true
        }

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: errors.isEmpty ? .partial : .failed, durationMs: durationMs, warnings: warnings, errors: errors)
    }

    private func splitAddressPort(_ raw: String) -> (String, String) {
        if let idx = raw.lastIndex(of: ":") {
            let addr = String(raw[..<idx])
            let port = String(raw[raw.index(after: idx)...])
            return (addr, port)
        }
        return (raw, "Unknown")
    }
}
