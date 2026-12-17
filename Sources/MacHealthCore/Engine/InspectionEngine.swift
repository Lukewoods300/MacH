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
    private let budgetOverride: TimeInterval?

    public static var allModules: [InspectionModule] {
        [
            HardwareOSModule(),
            SecurityPostureModule(),
            ApplicationInventoryModule(),
            CodeSigningModule(),
            PersistenceModule(),
            NetworkExposureModule(),
            DevEnvironmentModule(),
            BrowserExtensionsModule(),
            FileInventoryModule(),
            TargetedHashingModule(),
            StorageHealthModule(),
            PerformanceModule(),
            DiagnosticsModule(),
            BackupModule(),
            PeripheralsModule()
        ]
    }

    public init(modules: [InspectionModule] = InspectionEngine.allModules, budgetOverride: TimeInterval? = nil) {
        var map: [ModuleID: InspectionModule] = [:]
        for module in modules { map[module.id] = module }
        self.modules = map
        self.budgetOverride = budgetOverride
    }

    /// Wall-clock ceiling for one collector.
    static func budget(for module: ModuleID) -> TimeInterval {
        switch module {
        case .signing: return 300
        case .files: return 150
        default: return 75
        }
    }

    public func runScan(
        selectedModules: [ModuleID],
        context: InspectionContext = InspectionContext(),
        onProgress: ((InspectionProgress) -> Void)? = nil
    ) -> InspectionReport {
        var report = InspectionReport()
        let ordered = ModuleID.allCases.filter { selectedModules.contains($0) }

        for (index, modID) in ordered.enumerated() {
            onProgress?(InspectionProgress(currentModule: modID, completedCount: index, totalCount: ordered.count))
            let started = Timestamps.now()
            let outcome: ModuleExecutionResult
            if let module = modules[modID] {
                outcome = runIsolated(module, context: context, report: &report)
            } else {
                outcome = ModuleExecutionResult(module: modID, status: .skipped, durationMs: 0, warnings: ["Module not registered."])
            }
            let result = ModuleExecutionResult(
                module: outcome.module, status: outcome.status, durationMs: outcome.durationMs,
                warnings: outcome.warnings, errors: outcome.errors, startedAt: started
            )
            report.moduleResults.append(result)
            onProgress?(InspectionProgress(currentModule: modID, completedCount: index + 1, totalCount: ordered.count, lastResult: result))
        }

        // Record skipped modules that were not selected
        for modID in ModuleID.allCases where !ordered.contains(modID) {
            report.moduleResults.append(ModuleExecutionResult(
                module: modID, status: .skipped, durationMs: 0, warnings: ["Not selected for this scan."]
            ))
        }

        report.findings = FindingsAnalyzer().analyze(report)
        return report
    }

    /// Runs a collector on its own thread against a copy of the report. A collector that
    /// hangs (say, on an unresponsive network volume) is abandoned and its partial data dropped.
    private func runIsolated(
        _ module: InspectionModule,
        context: InspectionContext,
        report: inout InspectionReport
    ) -> ModuleExecutionResult {
        let budget = budgetOverride ?? Self.budget(for: module.id)
        var scoped = context
        scoped.deadline = Date().addingTimeInterval(budget)

        let box = Box(report)
        let done = DispatchSemaphore(value: 0)
        let moduleContext = scoped
        DispatchQueue.global(qos: .userInitiated).async {
            var copy = box.report
            let result = module.run(context: moduleContext, report: &copy)
            box.finish(report: copy, result: result)
            done.signal()
        }

        if done.wait(timeout: .now() + budget + 5) == .timedOut {
            return ModuleExecutionResult(module: module.id, status: .failed, durationMs: Int(budget * 1000),
                                         errors: ["unavailable: collector exceeded its \(Int(budget)) s time budget"])
        }
        report = box.report
        return box.result ?? ModuleExecutionResult(module: module.id, status: .failed, durationMs: 0, errors: ["unavailable: no result"])
    }

    private final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var storedReport: InspectionReport
        private var storedResult: ModuleExecutionResult?

        init(_ report: InspectionReport) {
            storedReport = report
        }

        var report: InspectionReport {
            lock.lock()
            defer { lock.unlock() }
            return storedReport
        }

        var result: ModuleExecutionResult? {
            lock.lock()
            defer { lock.unlock() }
            return storedResult
        }

        func finish(report: InspectionReport, result: ModuleExecutionResult) {
            lock.lock()
            storedReport = report
            storedResult = result
            lock.unlock()
        }
    }
}
