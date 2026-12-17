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
        "/opt/homebrew/bin/osqueryi",
        "/opt/homebrew/bin/go",
        "/usr/local/bin/go",
        "/usr/local/go/bin/go",
        "/opt/homebrew/bin/gh",
        "/usr/local/bin/gh",
        "/usr/bin/swift",
        "/usr/bin/clang",
        "/usr/bin/xcode-select",
        "/usr/sbin/pkgutil",
        "/bin/launchctl",
        "/usr/bin/crontab",
        "/bin/ps",
        "/usr/bin/vm_stat",
        "/usr/bin/pmset",
        "/sbin/ifconfig",
        "/usr/sbin/netstat",
        "/usr/sbin/scutil",
        "/usr/bin/tmutil",
        "/usr/bin/profiles",
        "/usr/bin/systemextensionsctl",
        "/usr/bin/kmutil",
        "/usr/bin/pluginkit",
        "/usr/bin/sqlite3",
        "/usr/bin/id"
    ]

    /// Several allowlisted tools can also change system state. These rules pin each one to
    /// its read-only form, so a future collector cannot mutate anything by mistake.
    static func isReadOnlyInvocation(executablePath: String, arguments: [String]) -> Bool {
        let name = URL(fileURLWithPath: executablePath).lastPathComponent
        let first = arguments.first ?? ""
        switch name {
        case "launchctl": return ["list", "print-disabled"].contains(first)
        case "tmutil": return ["destinationinfo", "latestbackup", "listlocalsnapshots", "status"].contains(first)
        case "pmset": return first == "-g"
        case "crontab": return arguments == ["-l"]
        case "brew": return ["--version", "list"].contains(first)
        case "scutil":
            if first == "--nc" { return arguments == ["--nc", "list"] }
            return ["--dns", "--proxy", "--get"].contains(first)
        case "profiles": return arguments == ["status", "-type", "enrollment"]
        case "systemextensionsctl": return arguments == ["list"]
        case "kmutil": return first == "showloaded"
        case "pluginkit": return first.hasPrefix("-m") && !arguments.contains { ["-a", "-r", "-e"].contains($0) }
        case "sqlite3": return first == "-readonly"
        case "ifconfig": return arguments == ["-a"]
        case "softwareupdate": return arguments == ["--history"]
        case "spctl": return arguments == ["--status"] || first == "-a"
        case "csrutil": return arguments == ["status"] || arguments == ["authenticated-root", "status"]
        case "fdesetup": return arguments == ["status"]
        case "socketfilterfw": return arguments.count == 1 && first.hasPrefix("--get")
        case "sysctl": return !arguments.contains { $0 == "-w" || $0.contains("=") }
        case "codesign": return ["-dv", "-dvv", "--verify"].contains(first)
        case "pkgutil": return first == "--pkgs" || first.hasPrefix("--pkg-info=")
        case "xcode-select": return arguments == ["-p"]
        default: return true
        }
    }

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
        guard Self.isReadOnlyInvocation(executablePath: executablePath, arguments: arguments) else {
            throw SafeRunnerError.forbiddenArgument(arguments.joined(separator: " "))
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
        // Neutralize interactive prompts and keep environment minimal. The opt-outs stop
        // Homebrew and Terraform from reaching the network during a version query.
        process.environment = [
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "LC_ALL": "en_US.UTF-8",
            "HOME": NSHomeDirectory(),
            "HOMEBREW_NO_AUTO_UPDATE": "1",
            "HOMEBREW_NO_ANALYTICS": "1",
            "CHECKPOINT_DISABLE": "1"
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
        let stdoutBuffer = CappedBuffer(cap: Self.maxOutputBytes)
        let stderrBuffer = CappedBuffer(cap: 256 * 1024)
        let readGroup = DispatchGroup()

        for (pipe, buffer) in [(stdoutPipe, stdoutBuffer), (stderrPipe, stderrBuffer)] {
            readGroup.enter()
            DispatchQueue.global(qos: .utility).async {
                buffer.drain(pipe.fileHandleForReading)
                readGroup.leave()
            }
        }

        var timedOut = false
        if semaphore.wait(timeout: .now() + timeoutSeconds) == .timedOut {
            timedOut = true
            process.terminate()
            if semaphore.wait(timeout: .now() + 1.0) == .timedOut {
                kill(process.processIdentifier, SIGKILL)
                _ = semaphore.wait(timeout: .now() + 1.0)
            }
        }
        // A grandchild can keep the pipe open after the child exits, so never wait unbounded.
        if readGroup.wait(timeout: .now() + 2.0) == .timedOut {
            timedOut = true
        }

        return CommandOutput(
            executable: executablePath,
            arguments: arguments,
            // terminationStatus raises if the process is still running.
            exitCode: process.isRunning ? -1 : process.terminationStatus,
            stdout: stdoutBuffer.string,
            stderr: stderrBuffer.string,
            timedOut: timedOut,
            truncated: stdoutBuffer.truncated || stderrBuffer.truncated
        )
    }
}

/// Keeps the first `cap` bytes and discards the rest, so a chatty child never blocks on a full pipe.
private final class CappedBuffer: @unchecked Sendable {
    private let cap: Int
    private let lock = NSLock()
    private var data = Data()
    private var overflowed = false

    init(cap: Int) {
        self.cap = cap
    }

    func drain(_ handle: FileHandle) {
        while true {
            let chunk = handle.availableData
            if chunk.isEmpty { return }
            lock.lock()
            let room = cap - data.count
            if chunk.count > room { overflowed = true }
            if room > 0 { data.append(chunk.prefix(room)) }
            lock.unlock()
        }
    }

    var string: String {
        lock.lock()
        defer { lock.unlock() }
        // Lossy decoding: one bad byte must not discard the whole output.
        return String(decoding: data, as: UTF8.self)
    }

    var truncated: Bool {
        lock.lock()
        defer { lock.unlock() }
        return overflowed
    }
}
