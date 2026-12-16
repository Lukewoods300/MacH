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

public struct ModuleExecutionResult: Codable, Sendable {
    public let module: ModuleID
    public let status: ModuleStatus
    public let durationMs: Int
    public let warnings: [String]
    public let errors: [String]

    public init(module: ModuleID, status: ModuleStatus, durationMs: Int, warnings: [String] = [], errors: [String] = []) {
        self.module = module
        self.status = status
        self.durationMs = durationMs
        self.warnings = warnings
        self.errors = errors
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

    public init(
        id: String,
        module: ModuleID,
        title: String,
        description: String,
        supportingEvidence: String,
        sourceCommandOrQuery: String,
        relevantPathOrApp: String,
        confidence: Confidence,
        recommendedInvestigation: String? = nil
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

    public init(name: String, bundleIdentifier: String, version: String, path: String, scope: String, isDuplicateName: Bool = false, source: String) {
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.path = path
        self.scope = scope
        self.isDuplicateName = isDuplicateName
        self.source = source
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

    public init(
        label: String,
        scope: String,
        kind: String,
        program: String,
        programArguments: [String],
        runAtLoad: String,
        path: String,
        signingIdentity: String
    ) {
        self.label = label
        self.scope = scope
        self.kind = kind
        self.program = program
        self.programArguments = programArguments
        self.runAtLoad = runAtLoad
        self.path = path
        self.signingIdentity = signingIdentity
    }
}

public struct NetworkListener: Codable, Identifiable, Hashable, Sendable {
    public var id: String { "\(proto):\(address):\(port):\(processName)" }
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

    public init(browser: String, profile: String, name: String, extensionId: String, version: String, path: String) {
        self.browser = browser
        self.profile = profile
        self.name = name
        self.extensionId = extensionId
        self.version = version
        self.path = path
    }
}

public struct DirectorySizeEntry: Codable, Identifiable, Sendable {
    public var id: String { path }
    public let path: String
    public let sizeBytes: Int64
    public let category: String

    public init(path: String, sizeBytes: Int64, category: String) {
        self.path = path
        self.sizeBytes = sizeBytes
        self.category = category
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
    public var reportVersion: String = "1.0.0"
    public var toolVersion: String = "1.0.0"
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

    public init(generatedAt: String = ISO8601DateFormatter().string(from: Date()), mode: String = "private") {
        self.generatedAt = generatedAt
        self.mode = mode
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
        moduleAvailabilityNotes: [String] = []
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
    }
}
