import Foundation

public struct InspectionContext: Sendable {
    public let runner: CommandExecuting
    public let config: AppConfig
    public let homeDirectory: String
    public let username: String

    public init(
        runner: CommandExecuting = SafeRunner(),
        config: AppConfig = AppConfig(),
        homeDirectory: String = NSHomeDirectory(),
        username: String = NSUserName()
    ) {
        self.runner = runner
        self.config = config
        self.homeDirectory = homeDirectory
        self.username = username
    }
}

public protocol InspectionModule: Sendable {
    var id: ModuleID { get }
    func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult
}
