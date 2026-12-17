import Foundation

public enum ModuleID: String, CaseIterable, Codable, Identifiable, Sendable {
    case hardware = "hardware"
    case security = "security"
    case applications = "applications"
    case signing = "signing"
    case persistence = "persistence"
    case network = "network"
    case devEnv = "dev-env"
    case browserExtensions = "browser-extensions"
    case files = "files"
    case minecraft = "minecraft"
    case storage = "storage"
    case performance = "performance"
    case diagnostics = "diagnostics"
    case backup = "backup"
    case peripherals = "peripherals"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .hardware: return "Hardware & OS"
        case .security: return "Security Posture"
        case .applications: return "Application Inventory"
        case .signing: return "Code Signing & Notarization"
        case .persistence: return "Persistence & Startup"
        case .network: return "Network Exposure"
        case .devEnv: return "Development Environment"
        case .browserExtensions: return "Browser Extensions"
        case .files: return "Files, Leftovers & Disk"
        case .minecraft: return "Targeted File Hashing"
        case .storage: return "Storage & Battery Health"
        case .performance: return "Performance & Power"
        case .diagnostics: return "Crash & Panic Reports"
        case .backup: return "Backup & Updates"
        case .peripherals: return "Peripherals"
        }
    }

    public static var defaultModules: [ModuleID] {
        allCases
    }
}

public enum ModuleStatus: String, Codable, Sendable {
    case completed = "COMPLETED"
    case partial = "PARTIAL"
    case skipped = "SKIPPED"
    case failed = "FAILED"
}

public enum Confidence: String, Codable, Sendable {
    case confirmed = "CONFIRMED"
    case probable = "PROBABLE"
    case inferred = "INFERRED"
    case unverified = "UNVERIFIED"
}

public enum Severity: String, Codable, Sendable, CaseIterable {
    case critical = "CRITICAL"
    case high = "HIGH"
    case medium = "MEDIUM"
    case low = "LOW"
    case info = "INFO"

    /// 0 is the most severe.
    public var rank: Int {
        switch self {
        case .critical: return 0
        case .high: return 1
        case .medium: return 2
        case .low: return 3
        case .info: return 4
        }
    }
}

/// A uniform inventory table. Every collector beyond the legacy typed models emits these,
/// so provenance, rendering and redaction apply to all of them the same way.
public struct DataSection: Codable, Sendable {
    public var key: String
    public var module: ModuleID
    public var title: String
    public var columns: [String]
    public var rows: [[String]]
    /// Commands or files the rows were read from.
    public var sources: [String]
    public var collectedAt: String
    /// Volatile sections (PIDs, load, counters) are excluded from diffs.
    public var volatile: Bool
    public var unavailableReason: String?
    public var notes: [String]

    public init(
        key: String,
        module: ModuleID,
        title: String,
        columns: [String],
        rows: [[String]] = [],
        sources: [String],
        collectedAt: String = Timestamps.now(),
        volatile: Bool = false,
        unavailableReason: String? = nil,
        notes: [String] = []
    ) {
        self.key = key
        self.module = module
        self.title = title
        self.columns = columns
        self.rows = rows
        self.sources = sources
        self.collectedAt = collectedAt
        self.volatile = volatile
        self.unavailableReason = unavailableReason
        self.notes = notes
    }

    /// Rows as column-name keyed dictionaries.
    public var records: [[String: String]] {
        rows.map { row in
            var record: [String: String] = [:]
            for (index, column) in columns.enumerated() where index < row.count {
                record[column] = row[index]
            }
            return record
        }
    }
}

public enum Timestamps {
    /// ISO 8601 with the local UTC offset, e.g. 2026-12-16T11:14:22-08:00.
    public static func string(from date: Date, timeZone: TimeZone = .current) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = timeZone
        return formatter.string(from: date)
    }

    public static func now() -> String {
        string(from: Date())
    }
}

/// A machine-specific value that must be scrubbed wherever it appears.
public struct SensitiveValue: Codable, Hashable, Sendable {
    public let kind: String // "SERIAL", "UUID", "SSID", "HOST", "USER"
    public let value: String

    public init(kind: String, value: String) {
        self.kind = kind
        self.value = value
    }
}

public struct ModuleExecutionResult: Codable, Sendable {
    public let module: ModuleID
    public let status: ModuleStatus
    public let durationMs: Int
    public let warnings: [String]
    public let errors: [String]
    /// ISO 8601 start time, the "when" for every value the module collected.
    public let startedAt: String?

    public init(module: ModuleID, status: ModuleStatus, durationMs: Int, warnings: [String] = [], errors: [String] = [], startedAt: String? = nil) {
        self.module = module
        self.status = status
        self.durationMs = durationMs
        self.warnings = warnings
        self.errors = errors
        self.startedAt = startedAt
    }
}

public struct Finding: Codable, Identifiable, Sendable {
    public let id: String
    public let module: ModuleID
    public let title: String
    public let description: String
    public let supportingEvidence: String
    public let sourceCommandOrQuery: String
    public let relevantPathOrApp: String
    public let confidence: Confidence
    public let recommendedInvestigation: String?
    public let severity: Severity

    public init(
        id: String,
        module: ModuleID,
        title: String,
        description: String,
        supportingEvidence: String,
        sourceCommandOrQuery: String,
        relevantPathOrApp: String,
        confidence: Confidence,
        recommendedInvestigation: String? = nil,
        severity: Severity = .info
    ) {
        self.id = id
        self.module = module
        self.title = title
        self.description = description
        self.supportingEvidence = supportingEvidence
        self.sourceCommandOrQuery = sourceCommandOrQuery
        self.relevantPathOrApp = relevantPathOrApp
        self.confidence = confidence
        self.recommendedInvestigation = recommendedInvestigation
        self.severity = severity
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        module = try c.decode(ModuleID.self, forKey: .module)
        title = try c.decode(String.self, forKey: .title)
        description = try c.decode(String.self, forKey: .description)
        supportingEvidence = try c.decode(String.self, forKey: .supportingEvidence)
        sourceCommandOrQuery = try c.decode(String.self, forKey: .sourceCommandOrQuery)
        relevantPathOrApp = try c.decode(String.self, forKey: .relevantPathOrApp)
        confidence = try c.decode(Confidence.self, forKey: .confidence)
        recommendedInvestigation = try c.decodeIfPresent(String.self, forKey: .recommendedInvestigation)
        severity = try c.decodeIfPresent(Severity.self, forKey: .severity) ?? .info
    }
}

public struct MachineInfo: Codable, Sendable {
    public var modelIdentifier: String = "Unavailable"
    public var chipOrProcessor: String = "Unavailable"
    public var architecture: String = "Unavailable"
    public var cpuCoreCount: String = "Unavailable"
    public var physicalMemory: String = "Unavailable"
    public var macOSVersion: String = "Unavailable"
    public var macOSBuild: String = "Unavailable"
    public var darwinKernel: String = "Unavailable"
    public var uptime: String = "Unavailable"
    public var bootVolume: String = "Unavailable"
    public var diskUsageSummary: [String] = []
    public var computerName: String = ""
    public var username: String = ""
    public var homeDirectory: String = ""
    public var osqueryAvailable: Bool = false
    public var osqueryVersion: String? = nil
    public var modelName: String? = nil

    public init() {}
}

public struct SecurityPosture: Codable, Sendable {
    public var sipStatus: String = "Unavailable"
    public var gatekeeperStatus: String = "Unavailable"
    public var fileVaultStatus: String = "Unavailable"
    public var firewallStatus: String = "Unavailable"
    public var softwareUpdateHistory: [String] = []
    public var securitySoftwareIndicators: [String] = []
    public var notes: [String] = []

    public init() {}
}

public struct AppEntry: Codable, Identifiable, Hashable, Sendable {
    public var id: String { path }
    public let name: String
    public let bundleIdentifier: String
    public let version: String
    public let path: String
    public let scope: String // "User" or "System / Shared"
    public let isDuplicateName: Bool
    public let source: String // "osquery" or "filesystem"
    /// "arm64", "x86_64 (needs Rosetta)", "universal". Optional for older snapshots.
    public let architecture: String?
    public let origin: String? // "App Store" or "Direct"

    public init(name: String, bundleIdentifier: String, version: String, path: String, scope: String, isDuplicateName: Bool = false, source: String, architecture: String? = nil, origin: String? = nil) {
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.path = path
        self.scope = scope
        self.isDuplicateName = isDuplicateName
        self.source = source
        self.architecture = architecture
        self.origin = origin
    }
}

public struct SignatureInfo: Codable, Identifiable, Sendable {
    public var id: String { path }
    public let appName: String
    public let path: String
    public let verificationStatus: String // "Valid", "Ad-hoc", "Unsigned", "Failed", "Unavailable"
    public let signingIdentifier: String
    public let teamIdentifier: String
    public let signingAuthority: String
    public let notarizationStatus: String
    public let errorDetail: String?

    public init(
        appName: String,
        path: String,
        verificationStatus: String,
        signingIdentifier: String,
        teamIdentifier: String,
        signingAuthority: String,
        notarizationStatus: String,
        errorDetail: String? = nil
    ) {
        self.appName = appName
        self.path = path
        self.verificationStatus = verificationStatus
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.signingAuthority = signingAuthority
        self.notarizationStatus = notarizationStatus
        self.errorDetail = errorDetail
    }
}

public struct PersistenceEntry: Codable, Identifiable, Hashable, Sendable {
    public var id: String { "\(scope):\(path):\(label)" }
    public let label: String
    public let scope: String // "User" or "System"
    public let kind: String // "LaunchAgent", "LaunchDaemon", "PrivilegedHelper", "LoginItem"
    public let program: String
    public let programArguments: [String]
    public let runAtLoad: String
    public let path: String
    public let signingIdentity: String
    /// launchd state: loaded, running, disabled, last exit status.
    public let state: String?
    /// What starts it: RunAtLoad, KeepAlive, interval, calendar, path watch.
    public let trigger: String?

    public init(
        label: String,
        scope: String,
        kind: String,
        program: String,
        programArguments: [String],
        runAtLoad: String,
        path: String,
        signingIdentity: String,
        state: String? = nil,
        trigger: String? = nil
    ) {
        self.label = label
        self.scope = scope
        self.kind = kind
        self.program = program
        self.programArguments = programArguments
        self.runAtLoad = runAtLoad
        self.path = path
        self.signingIdentity = signingIdentity
        self.state = state
        self.trigger = trigger
    }
}

public struct NetworkListener: Codable, Identifiable, Hashable, Sendable {
    public var id: String { "\(proto):\(address):\(stablePort):\(processName)" }

    /// Ports in the IANA dynamic range change on every launch.
    public var stablePort: String {
        if let number = Int(port), number >= 49152 { return "ephemeral" }
        return port
    }
    public let proto: String
    public let address: String
    public let port: String
    public let processName: String
    public let pid: String
    public let executablePath: String

    public init(proto: String, address: String, port: String, processName: String, pid: String, executablePath: String) {
        self.proto = proto
        self.address = address
        self.port = port
        self.processName = processName
        self.pid = pid
        self.executablePath = executablePath
    }
}

public struct DevToolEntry: Codable, Identifiable, Sendable {
    public var id: String { "\(name):\(path)" }
    public let name: String
    public let version: String
    public let path: String
    public let details: [String]

    public init(name: String, version: String, path: String, details: [String] = []) {
        self.name = name
        self.version = version
        self.path = path
        self.details = details
    }
}

public struct BrowserExtension: Codable, Identifiable, Hashable, Sendable {
    public var id: String { "\(browser):\(profile):\(extensionId):\(path)" }
    public let browser: String
    public let profile: String
    public let name: String
    public let extensionId: String
    public let version: String
    public let path: String
    public let permissions: String?

    public init(browser: String, profile: String, name: String, extensionId: String, version: String, path: String, permissions: String? = nil) {
        self.browser = browser
        self.profile = profile
        self.name = name
        self.extensionId = extensionId
        self.version = version
        self.path = path
        self.permissions = permissions
    }
}

public struct DirectorySizeEntry: Codable, Identifiable, Sendable {
    public var id: String { path }
    public let path: String
    public let sizeBytes: Int64
    public let category: String
    /// True when the scan stopped early or hit unreadable entries, so the real size is larger.
    public let isLowerBound: Bool?

    public init(path: String, sizeBytes: Int64, category: String, isLowerBound: Bool? = nil) {
        self.path = path
        self.sizeBytes = sizeBytes
        self.category = category
        self.isLowerBound = isLowerBound
    }
}

public struct FileInventoryResult: Codable, Sendable {
    public var largestDirectories: [DirectorySizeEntry] = []
    public var largeFiles: [DirectorySizeEntry] = []
    public var potentialLeftovers: [String] = []
    public var installerReceipts: [String] = []
    public var notableArchivesAndJars: [String] = []
    public var hiddenHomeDirectories: [String] = []
    public var notes: [String] = []

    public init() {}
}

public struct FileHashEntry: Codable, Identifiable, Hashable, Sendable {
    public var id: String { relativePath }
    public let filename: String
    public let relativePath: String
    public let sizeBytes: Int64
    public let modifiedAt: String
    public let sha256: String

    public init(filename: String, relativePath: String, sizeBytes: Int64, modifiedAt: String, sha256: String) {
        self.filename = filename
        self.relativePath = relativePath
        self.sizeBytes = sizeBytes
        self.modifiedAt = modifiedAt
        self.sha256 = sha256
    }
}

public struct TargetedHashReport: Codable, Sendable {
    public var targetDirectory: String = ""
    public var directoryExists: Bool = false
    public var entries: [FileHashEntry] = []
    public var truncated: Bool = false

    public init() {}
}

public struct InspectionReport: Codable, Sendable {
    public var reportVersion: String = "2.0.0"
    public var toolVersion: String = "1.1.0"
    public var generatedAt: String
    public var mode: String // "private" or "ai-ready"
    public var moduleResults: [ModuleExecutionResult] = []
    public var machineInfo: MachineInfo = MachineInfo()
    public var securityPosture: SecurityPosture = SecurityPosture()
    public var applications: [AppEntry] = []
    public var signatures: [SignatureInfo] = []
    public var persistenceEntries: [PersistenceEntry] = []
    public var networkListeners: [NetworkListener] = []
    public var devTools: [DevToolEntry] = []
    public var browserExtensions: [BrowserExtension] = []
    public var fileInventory: FileInventoryResult = FileInventoryResult()
    public var targetedHashes: TargetedHashReport = TargetedHashReport()
    public var findings: [Finding] = []
    public var rawEvidence: [String: String] = [:]
    public var sections: [DataSection] = []
    /// Kept in private snapshots so a later redaction can scrub them; emptied in AI-ready output.
    public var sensitiveValues: [SensitiveValue] = []

    public init(generatedAt: String = Timestamps.now(), mode: String = "private") {
        self.generatedAt = generatedAt
        self.mode = mode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        generatedAt = try c.decode(String.self, forKey: .generatedAt)
        mode = try c.decode(String.self, forKey: .mode)
        reportVersion = try c.decodeIfPresent(String.self, forKey: .reportVersion) ?? "1.0.0"
        toolVersion = try c.decodeIfPresent(String.self, forKey: .toolVersion) ?? "1.0.0"
        moduleResults = try c.decodeIfPresent([ModuleExecutionResult].self, forKey: .moduleResults) ?? []
        machineInfo = try c.decodeIfPresent(MachineInfo.self, forKey: .machineInfo) ?? MachineInfo()
        securityPosture = try c.decodeIfPresent(SecurityPosture.self, forKey: .securityPosture) ?? SecurityPosture()
        applications = try c.decodeIfPresent([AppEntry].self, forKey: .applications) ?? []
        signatures = try c.decodeIfPresent([SignatureInfo].self, forKey: .signatures) ?? []
        persistenceEntries = try c.decodeIfPresent([PersistenceEntry].self, forKey: .persistenceEntries) ?? []
        networkListeners = try c.decodeIfPresent([NetworkListener].self, forKey: .networkListeners) ?? []
        devTools = try c.decodeIfPresent([DevToolEntry].self, forKey: .devTools) ?? []
        browserExtensions = try c.decodeIfPresent([BrowserExtension].self, forKey: .browserExtensions) ?? []
        fileInventory = try c.decodeIfPresent(FileInventoryResult.self, forKey: .fileInventory) ?? FileInventoryResult()
        targetedHashes = try c.decodeIfPresent(TargetedHashReport.self, forKey: .targetedHashes) ?? TargetedHashReport()
        findings = try c.decodeIfPresent([Finding].self, forKey: .findings) ?? []
        rawEvidence = try c.decodeIfPresent([String: String].self, forKey: .rawEvidence) ?? [:]
        sections = try c.decodeIfPresent([DataSection].self, forKey: .sections) ?? []
        sensitiveValues = try c.decodeIfPresent([SensitiveValue].self, forKey: .sensitiveValues) ?? []
    }

    public func section(_ key: String) -> DataSection? {
        sections.first { $0.key == key }
    }
}

public struct SnapshotDiff: Codable, Sendable {
    public let baselineTimestamp: String
    public let currentTimestamp: String
    public let addedApplications: [AppEntry]
    public let removedApplications: [AppEntry]
    public let versionChangedApplications: [String]
    public let addedPersistence: [PersistenceEntry]
    public let removedPersistence: [PersistenceEntry]
    public let addedListeners: [NetworkListener]
    public let addedExtensions: [BrowserExtension]
    public let securityChanges: [String]
    public let addedHashedFiles: [FileHashEntry]
    public let removedHashedFiles: [FileHashEntry]
    public let moduleAvailabilityNotes: [String]
    public let sectionChanges: [String]

    public init(
        baselineTimestamp: String,
        currentTimestamp: String,
        addedApplications: [AppEntry] = [],
        removedApplications: [AppEntry] = [],
        versionChangedApplications: [String] = [],
        addedPersistence: [PersistenceEntry] = [],
        removedPersistence: [PersistenceEntry] = [],
        addedListeners: [NetworkListener] = [],
        addedExtensions: [BrowserExtension] = [],
        securityChanges: [String] = [],
        addedHashedFiles: [FileHashEntry] = [],
        removedHashedFiles: [FileHashEntry] = [],
        moduleAvailabilityNotes: [String] = [],
        sectionChanges: [String] = []
    ) {
        self.baselineTimestamp = baselineTimestamp
        self.currentTimestamp = currentTimestamp
        self.addedApplications = addedApplications
        self.removedApplications = removedApplications
        self.versionChangedApplications = versionChangedApplications
        self.addedPersistence = addedPersistence
        self.removedPersistence = removedPersistence
        self.addedListeners = addedListeners
        self.addedExtensions = addedExtensions
        self.securityChanges = securityChanges
        self.addedHashedFiles = addedHashedFiles
        self.removedHashedFiles = removedHashedFiles
        self.moduleAvailabilityNotes = moduleAvailabilityNotes
        self.sectionChanges = sectionChanges
    }
}
