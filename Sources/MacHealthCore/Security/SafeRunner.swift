import Foundation

public struct CommandOutput: Sendable {
    public let executable: String
    public let arguments: [String]
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String
    public let timedOut: Bool
    public let truncated: Bool

    public init(
        executable: String,
        arguments: [String],
        exitCode: Int32,
        stdout: String,
        stderr: String,
        timedOut: Bool = false,
        truncated: Bool = false
    ) {
        self.executable = executable
        self.arguments = arguments
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
        self.timedOut = timedOut
        self.truncated = truncated
    }
}

public enum SafeRunnerError: Error, LocalizedError, Equatable {
    case executableNotAllowlisted(String)
    case executableNotFound(String)
    case forbiddenArgument(String)
    case invalidOsquerySQL(String)

    public var errorDescription: String? {
        switch self {
        case .executableNotAllowlisted(let path):
            return "Executable not in strict allowlist: \(path)"
        case .executableNotFound(let path):
            return "Executable not found at path: \(path)"
        case .forbiddenArgument(let arg):
            return "Forbidden argument or shell metacharacter: \(arg)"
        case .invalidOsquerySQL(let sql):
            return "SQL statement is not in fixed reviewed allowlist: \(sql)"
        }
    }
}

public protocol CommandExecuting: Sendable {
    func run(executablePath: String, arguments: [String], timeoutSeconds: TimeInterval) throws -> CommandOutput
    func runOsquery(queryID: SafeRunner.ReviewedOsqueryQuery, timeoutSeconds: TimeInterval) throws -> CommandOutput
    func executableExists(_ path: String) -> Bool
}

/// Executes allowlisted macOS inspection binaries directly via `Process` without shell interpolation.
public final class SafeRunner: CommandExecuting, @unchecked Sendable {
    public static let maxOutputBytes = 2 * 1024 * 1024 // 2 MB cap per command

    /// Strict allowlist of explicit executable paths permitted by the inspection engine.
    public static let allowlistedExecutables: Set<String> = [
        "/usr/bin/sw_vers",
        "/usr/bin/uname",
        "/usr/sbin/sysctl",
        "/usr/bin/uptime",
        "/bin/df",
        "/usr/bin/csrutil",
        "/usr/sbin/spctl",
        "/usr/bin/fdesetup",
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        "/usr/sbin/softwareupdate",
        "/usr/sbin/system_profiler",
        "/usr/bin/codesign",
        "/usr/sbin/lsof",
        "/usr/bin/plutil",
        "/usr/bin/python3",
        "/usr/bin/git",
        "/usr/bin/java",
        "/usr/libexec/java_home",
        "/opt/homebrew/bin/brew",
        "/usr/local/bin/brew",
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/opt/homebrew/bin/docker",
        "/usr/local/bin/docker",
        "/opt/homebrew/bin/kubectl",
        "/usr/local/bin/kubectl",
        "/opt/homebrew/bin/terraform",
        "/usr/local/bin/terraform",
        "/usr/local/bin/osqueryi",
        "/opt/homebrew/bin/osqueryi"
    ]

    /// Fixed, reviewed read-only osquery SQL queries. Never accepts arbitrary SQL.
    public enum ReviewedOsqueryQuery: String, CaseIterable, Sendable {
        case osqueryVersion = "SELECT version FROM osquery_info;"
        case apps = "SELECT name, bundle_identifier, bundle_short_version, path FROM apps;"
        case launchd = "SELECT label, path, program, program_arguments, run_at_load FROM launchd;"
        case startupItems = "SELECT name, path, type, source FROM startup_items;"
        case listeningPorts = "SELECT pid, port, protocol, address FROM listening_ports;"
        case processes = "SELECT pid, name, path FROM processes;"
        case homebrewPackages = "SELECT name, version, path FROM homebrew_packages;"
        case chromeExtensions = "SELECT name, identifier, version, path, profile FROM chrome_extensions;"
    }

    private let additionalAllowlist: Set<String>
    private let fileManager = FileManager.default

    public init(additionalAllowlistForTesting: Set<String> = []) {
        self.additionalAllowlist = additionalAllowlistForTesting
    }

    public func executableExists(_ path: String) -> Bool {
        (Self.allowlistedExecutables.contains(path) || additionalAllowlist.contains(path))
            && fileManager.isExecutableFile(atPath: path)
    }

    public func validate(executablePath: String, arguments: [String]) throws {
        guard Self.allowlistedExecutables.contains(executablePath) || additionalAllowlist.contains(executablePath) else {
            throw SafeRunnerError.executableNotAllowlisted(executablePath)
        }
        // Reject sudo or shell interpreters unconditionally.
        let lowerName = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        if ["sudo", "sh", "bash", "zsh", "osascript"].contains(lowerName) {
            throw SafeRunnerError.executableNotAllowlisted(executablePath)
        }
        for arg in arguments {
            if arg.contains("\0") {
                throw SafeRunnerError.forbiddenArgument(arg)
            }
        }
    }

    public func runOsquery(queryID: ReviewedOsqueryQuery, timeoutSeconds: TimeInterval = 8.0) throws -> CommandOutput {
        let candidates = ["/usr/local/bin/osqueryi", "/opt/homebrew/bin/osqueryi"]
        guard let osqueryPath = candidates.first(where: { executableExists($0) }) else {
            throw SafeRunnerError.executableNotFound("/usr/local/bin/osqueryi")
        }
        return try run(
            executablePath: osqueryPath,
            arguments: ["--json", queryID.rawValue],
            timeoutSeconds: timeoutSeconds
        )
    }

    public func run(
        executablePath: String,
        arguments: [String] = [],
        timeoutSeconds: TimeInterval = 8.0
    ) throws -> CommandOutput {
        try validate(executablePath: executablePath, arguments: arguments)
        guard fileManager.isExecutableFile(atPath: executablePath) else {
            throw SafeRunnerError.executableNotFound(executablePath)
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        // Neutralize interactive prompts and keep environment minimal.
        process.environment = [
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "LC_ALL": "C",
            "HOME": NSHomeDirectory()
        ]

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe
        process.standardInput = FileHandle.nullDevice

        let semaphore = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            semaphore.signal()
        }

        try process.run()

        // Read pipes concurrently to prevent pipe buffer deadlocks.
        var stdoutData = Data()
        var stderrData = Data()
        var stdoutTruncated = false
        var stderrTruncated = false
        let readGroup = DispatchGroup()

        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            stdoutData = Self.readCapped(handle: stdoutPipe.fileHandleForReading, cap: Self.maxOutputBytes, truncated: &stdoutTruncated)
            readGroup.leave()
        }

        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            stderrData = Self.readCapped(handle: stderrPipe.fileHandleForReading, cap: 256 * 1024, truncated: &stderrTruncated)
            readGroup.leave()
        }

        let waitResult = semaphore.wait(timeout: .now() + timeoutSeconds)
        var timedOut = false
        if waitResult == .timedOut {
            timedOut = true
            process.terminate()
            _ = semaphore.wait(timeout: .now() + 1.0)
        }
        readGroup.wait()

        let outStr = String(data: stdoutData, encoding: .utf8) ?? ""
        let errStr = String(data: stderrData, encoding: .utf8) ?? ""

        return CommandOutput(
            executable: executablePath,
            arguments: arguments,
            exitCode: process.terminationStatus,
            stdout: outStr,
            stderr: errStr,
            timedOut: timedOut,
            truncated: stdoutTruncated || stderrTruncated
        )
    }

    private static func readCapped(handle: FileHandle, cap: Int, truncated: inout Bool) -> Data {
        var buffer = Data()
        while buffer.count < cap {
            let chunk = handle.readData(ofLength: min(65536, cap - buffer.count))
            if chunk.isEmpty { break }
            buffer.append(chunk)
        }
        if buffer.count >= cap {
            let extra = handle.readData(ofLength: 1)
            if !extra.isEmpty {
                truncated = true
            }
        }
        return buffer
    }
}
