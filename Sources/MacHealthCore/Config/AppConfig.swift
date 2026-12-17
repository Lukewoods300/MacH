import Foundation

public struct AppConfig: Codable, Sendable {
    public var enabledModules: [ModuleID]
    public var maxTraversalDepth: Int
    public var maxFilesPerDirectory: Int
    public var commandTimeoutSeconds: Double
    public var minecraftModsPath: String
    public var largeFileThresholdMB: Int

    public init(
        enabledModules: [ModuleID] = ModuleID.defaultModules,
        maxTraversalDepth: Int = 3,
        maxFilesPerDirectory: Int = 2000,
        commandTimeoutSeconds: Double = 8.0,
        minecraftModsPath: String = "\(NSHomeDirectory())/Library/Application Support/minecraft/mods",
        largeFileThresholdMB: Int = 250
    ) {
        self.enabledModules = enabledModules
        self.maxTraversalDepth = maxTraversalDepth
        self.maxFilesPerDirectory = maxFilesPerDirectory
        self.commandTimeoutSeconds = commandTimeoutSeconds
        self.minecraftModsPath = minecraftModsPath
        self.largeFileThresholdMB = largeFileThresholdMB
    }

    /// Missing keys fall back to defaults so an older config.json keeps its other settings.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = AppConfig()
        enabledModules = try c.decodeIfPresent([ModuleID].self, forKey: .enabledModules) ?? d.enabledModules
        maxTraversalDepth = try c.decodeIfPresent(Int.self, forKey: .maxTraversalDepth) ?? d.maxTraversalDepth
        maxFilesPerDirectory = try c.decodeIfPresent(Int.self, forKey: .maxFilesPerDirectory) ?? d.maxFilesPerDirectory
        commandTimeoutSeconds = try c.decodeIfPresent(Double.self, forKey: .commandTimeoutSeconds) ?? d.commandTimeoutSeconds
        minecraftModsPath = try c.decodeIfPresent(String.self, forKey: .minecraftModsPath) ?? d.minecraftModsPath
        largeFileThresholdMB = try c.decodeIfPresent(Int.self, forKey: .largeFileThresholdMB) ?? d.largeFileThresholdMB
    }
}

public enum StorageError: Error, LocalizedError, Equatable {
    case destinationOutsidePermittedScope(String)
    case fileAlreadyExists(String)

    public var errorDescription: String? {
        switch self {
        case .destinationOutsidePermittedScope(let path):
            return "Refusing to write outside permitted application data or explicitly selected destination: \(path)"
        case .fileAlreadyExists(let path):
            return "Refusing to overwrite existing file without explicit approval: \(path)"
        }
    }
}

/// Manages permitted local-only paths under ~/Library/Application Support/MacHealthInspector.
public final class StorageManager: Sendable {
    public let baseDirectory: URL
    public let reportsDirectory: URL
    public let snapshotsDirectory: URL
    public let logsDirectory: URL
    public let configURL: URL

    public init(baseDirectory: URL? = nil) {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let base = baseDirectory ?? appSupport.appendingPathComponent("MacHealthInspector", isDirectory: true)
        self.baseDirectory = base
        self.reportsDirectory = base.appendingPathComponent("reports", isDirectory: true)
        self.snapshotsDirectory = base.appendingPathComponent("snapshots", isDirectory: true)
        self.logsDirectory = base.appendingPathComponent("logs", isDirectory: true)
        self.configURL = base.appendingPathComponent("config.json", isDirectory: false)
    }

    public func ensureDirectories() throws {
        let fm = FileManager.default
        for dir in [baseDirectory, reportsDirectory, snapshotsDirectory, logsDirectory] {
            if !fm.fileExists(atPath: dir.path) {
                try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            }
        }
    }

    public func loadConfig() -> AppConfig {
        guard let data = try? Data(contentsOf: configURL),
              let decoded = try? JSONDecoder().decode(AppConfig.self, from: data) else {
            return AppConfig()
        }
        return decoded
    }

    public func saveConfig(_ config: AppConfig, overwrite: Bool = true) throws {
        try ensureDirectories()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(config)
        try writeSafe(data: data, to: configURL, allowExplicitOverwrite: overwrite, explicitlySelected: false)
    }

    /// Per-install secret that keys redaction placeholders: stable across runs, not reversible
    /// by anyone who only has the report.
    public func redactionSalt() -> Data {
        let url = baseDirectory.appendingPathComponent("redaction-salt", isDirectory: false)
        if let existing = try? Data(contentsOf: url), existing.count >= 16 { return existing }
        var generator = SystemRandomNumberGenerator()
        let salt = Data((0..<32).map { _ in UInt8.random(in: 0...255, using: &generator) })
        try? ensureDirectories()
        if (try? salt.write(to: url, options: .atomic)) != nil {
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
        return salt
    }

    public func writeSafe(
        data: Data,
        to destination: URL,
        allowExplicitOverwrite: Bool = false,
        explicitlySelected: Bool = false
    ) throws {
        let resolvedDest = destination.standardizedFileURL.resolvingSymlinksInPath()
        let resolvedBase = baseDirectory.standardizedFileURL.resolvingSymlinksInPath()
        let isInsideBase = resolvedDest.path.hasPrefix(resolvedBase.path + "/") || resolvedDest.path == resolvedBase.path

        if !isInsideBase && !explicitlySelected {
            throw StorageError.destinationOutsidePermittedScope(resolvedDest.path)
        }

        // Even for explicitly selected destinations, never write into system directories.
        let forbiddenPrefixes = [
            "/System", "/Library", "/usr", "/bin", "/sbin", "/etc", "/private/etc",
            "/var/root", "/var/db", "/var/log", "/private/var/root", "/private/var/db", "/private/var/log"
        ]
        for prefix in forbiddenPrefixes {
            if resolvedDest.path.hasPrefix(prefix + "/") || resolvedDest.path == prefix {
                throw StorageError.destinationOutsidePermittedScope(resolvedDest.path)
            }
        }

        let fm = FileManager.default
        if fm.fileExists(atPath: resolvedDest.path) && !allowExplicitOverwrite {
            throw StorageError.fileAlreadyExists(resolvedDest.path)
        }

        let parent = resolvedDest.deletingLastPathComponent()
        if !fm.fileExists(atPath: parent.path) {
            try fm.createDirectory(at: parent, withIntermediateDirectories: true)
        }
        try data.write(to: resolvedDest, options: .atomic)
    }
}
