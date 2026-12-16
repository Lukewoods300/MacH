import Foundation

public struct InspectionProgress: Sendable {
    public let currentModule: ModuleID
    public let completedCount: Int
    public let totalCount: Int
    public let lastResult: ModuleExecutionResult?

    public init(currentModule: ModuleID, completedCount: Int, totalCount: Int, lastResult: ModuleExecutionResult? = nil) {
        self.currentModule = currentModule
        self.completedCount = completedCount
        self.totalCount = totalCount
        self.lastResult = lastResult
    }
}

public final class InspectionEngine: Sendable {
    private let modules: [ModuleID: InspectionModule]

    public init() {
        let all: [InspectionModule] = [
            HardwareOSModule(),
            SecurityPostureModule(),
            ApplicationInventoryModule(),
            CodeSigningModule(),
            PersistenceModule(),
            NetworkExposureModule(),
            DevEnvironmentModule(),
            BrowserExtensionsModule(),
            FileInventoryModule(),
            TargetedHashingModule()
        ]
        var map: [ModuleID: InspectionModule] = [:]
        for m in all { map[m.id] = m }
        self.modules = map
    }

    public func runScan(
        selectedModules: [ModuleID],
        context: InspectionContext = InspectionContext(),
        onProgress: ((InspectionProgress) -> Void)? = nil
    ) -> InspectionReport {
        var report = InspectionReport()
        let ordered = ModuleID.allCases.filter { selectedModules.contains($0) }

        // Ensure applications are scanned if signing is requested alone, or run in order
        for (index, modID) in ordered.enumerated() {
            onProgress?(InspectionProgress(currentModule: modID, completedCount: index, totalCount: ordered.count))
            guard let module = modules[modID] else {
                let res = ModuleExecutionResult(module: modID, status: .skipped, durationMs: 0, warnings: ["Module not registered."])
                report.moduleResults.append(res)
                continue
            }
            let result = module.run(context: context, report: &report)
            report.moduleResults.append(result)
            onProgress?(InspectionProgress(currentModule: modID, completedCount: index + 1, totalCount: ordered.count, lastResult: result))
        }

        // Record skipped modules that were not selected
        for modID in ModuleID.allCases where !ordered.contains(modID) {
            report.moduleResults.append(ModuleExecutionResult(
                module: modID,
                status: .skipped,
                durationMs: 0,
                warnings: ["Not selected for this scan."]
            ))
        }

        return report
    }
}
