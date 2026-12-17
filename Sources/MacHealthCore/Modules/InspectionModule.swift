import Foundation

public struct InspectionContext: Sendable {
    public let runner: CommandExecuting
    public let config: AppConfig
    public let homeDirectory: String
    public let username: String
    /// Set by the engine per collector; commands started after it report "unavailable".
    public var deadline: Date?
    /// Desktop, Documents and similar folders can raise a macOS consent prompt, so they are opt-in.
    public var includeUserFolders: Bool

    public init(
        runner: CommandExecuting = SafeRunner(),
        config: AppConfig = AppConfig(),
        homeDirectory: String = NSHomeDirectory(),
        username: String = NSUserName(),
        includeUserFolders: Bool = false
    ) {
        self.runner = runner
        self.config = config
        self.homeDirectory = homeDirectory
        self.username = username
        self.deadline = nil
        self.includeUserFolders = includeUserFolders
    }
}

public protocol InspectionModule: Sendable {
    var id: ModuleID { get }
    func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult
}
