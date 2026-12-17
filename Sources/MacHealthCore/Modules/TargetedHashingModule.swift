import Foundation
import CryptoKit

public struct TargetedHashingModule: InspectionModule {
    public let id: ModuleID = .minecraft
    public init() {}

    public func run(context: InspectionContext, report: inout InspectionReport) -> ModuleExecutionResult {
        let start = Date()
        var warnings: [String] = []
        let errors: [String] = []
        var hashReport = TargetedHashReport()

        let targetPath = context.config.minecraftModsPath
        hashReport.targetDirectory = targetPath

        let fm = FileManager.default
        guard fm.fileExists(atPath: targetPath) else {
            hashReport.directoryExists = false
            warnings.append("Target directory does not exist, nothing to hash.")
            report.targetedHashes = hashReport
            let durationMs = Int(Date().timeIntervalSince(start) * 1000)
            return ModuleExecutionResult(module: id, status: .skipped, durationMs: durationMs, warnings: warnings, errors: errors)
        }

        hashReport.directoryExists = true
        let rootURL = URL(fileURLWithPath: targetPath)
        let resolvedRoot = rootURL.resolvingSymlinksInPath().path
        let iso = ISO8601DateFormatter()
        var entries: [FileHashEntry] = []
        var count = 0
        let maxFiles = min(context.config.maxFilesPerDirectory, 500)

        if let enumerator = fm.enumerator(
            at: rootURL,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) {
            for case let fileURL as URL in enumerator {
                if count >= maxFiles {
                    hashReport.truncated = true
                    warnings.append("Hash traversal capped at \(maxFiles) files.")
                    break
                }
                guard let rv = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey]) else {
                    continue
                }
                if rv.isSymbolicLink == true {
                    let target = fileURL.resolvingSymlinksInPath().path
                    if !target.hasPrefix(resolvedRoot + "/") { continue }
                }
                guard rv.isRegularFile == true else { continue }
                count += 1

                let relPath = fileURL.path.replacingOccurrences(of: rootURL.path + "/", with: "")
                let size = Int64(rv.fileSize ?? 0)
                let modDate = rv.contentModificationDate.map { iso.string(from: $0) } ?? "Unknown"
                let digest = sha256(for: fileURL) ?? "Unavailable"

                entries.append(FileHashEntry(
                    filename: fileURL.lastPathComponent,
                    relativePath: relPath,
                    sizeBytes: size,
                    modifiedAt: modDate,
                    sha256: digest
                ))
            }
        }

        hashReport.entries = entries.sorted { ($0.filename.lowercased(), $0.relativePath) < ($1.filename.lowercased(), $1.relativePath) }
        report.targetedHashes = hashReport

        let durationMs = Int(Date().timeIntervalSince(start) * 1000)
        return ModuleExecutionResult(module: id, status: warnings.isEmpty ? .completed : .partial, durationMs: durationMs, warnings: warnings, errors: errors)
    }

    private func sha256(for url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let data = handle.readData(ofLength: 65536)
            if data.isEmpty { break }
            hasher.update(data: data)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
