# MacH — AI Context

## Product definition
MacH (Mac Health Inspector) is a macOS hardware, software, inventory, and security-posture scanner. It produces Markdown and JSON reports and supports snapshots/diffs. A redaction engine is applied to reports by default so users can share output more safely.

## Security posture and trust boundaries
The documented design is unprivileged and read-only:
- No privilege escalation, `sudo`, shell interpreters, or arbitrary shell interpolation.
- Subprocesses use explicit executable paths and argument arrays through Foundation `Process`.
- Command execution is allowlisted and bounded by timeouts and output caps.
- osquery access is restricted to reviewed fixed queries.
- Filesystem writes are constrained to the application's support directory unless the user explicitly selects an output destination; protected system directories remain blocked.
- The project documents no network clients in its core app/CLI/viewer.
- Redaction is heuristic, not a guarantee that every unusual secret is removed.

Read `docs/SECURITY_AUDIT.md` and verify every claim against current source before relying on it. If implementation changes, update the audit and identify residual risk.

## Architecture and data flow
The README describes independent inspection modules, a redaction engine, Markdown/JSON reporters, and snapshot support. Trace actual source before assuming type names or module boundaries.

Expected conceptual flow:
1. Discover and collect system metadata through narrowly scoped inspection modules.
2. Normalize results and findings.
3. Apply redaction before shareable report output.
4. Render Markdown and JSON.
5. Persist snapshots locally and compare historical snapshots.

The project also has a CLI and a native SwiftUI viewer. Confirm current targets and entry points in the package/build files.

## Supported environment
- Documented minimum: macOS 13.0 on Apple Silicon (arm64).
- Documented tested environment: macOS 13.5, arm64.
- Optional `osqueryi`; native fallbacks are documented.
- No Full Disk Access or administrator privileges are required by design.

## Repository navigation
- `README.md` — product overview, build/test commands, and docs index.
- `docs/INSTALL.md` — installation and build output.
- `docs/USAGE.md` — CLI and viewer usage, local storage location.
- `docs/LIMITATIONS.md` — visibility and platform limitations.
- `docs/SECURITY_AUDIT.md` — documented execution, filesystem, network, and redaction boundaries.
- Inspect the current Swift source and test directories to locate collectors, safe runner, storage, redaction, reporters, CLI, and viewer. Do not infer file paths not confirmed in the repository.

## Validation
- `./build.sh`
- `./test.sh`
- SwiftPM equivalents: `swift build` and `swift run MacHealthTests` (no XCTest; `swift test` does not run the checks).
- Use synthetic data for redaction and report tests. Never paste actual machine reports into issues or public logs.
- Validate both positive and negative cases: allowed command succeeds, disallowed command is rejected, timeout/output limits hold, unsafe paths are blocked, and sensitive values are redacted.
- A clean scan does not prove a machine is malware-free or fully observable.

## Agent task protocol
Before editing, state the data collected, privilege boundary, subprocesses, storage effects, redaction path, and relevant tests. After editing, report whether security boundaries changed, what tests prove, what remains unverified, and whether `SECURITY_AUDIT.md` needs revision.

## Implementation map (verified repository paths)

Status labels: **VERIFIED** means the path exists in the inspected branch. This is a path-level inventory; verify actual call flow and security behavior in source before asserting guarantees.

| Layer | Paths | Agent guidance |
|---|---|---|
| Package/build | `Package.swift`, `build.sh`, `test.sh` | Confirm target membership, platform, build flags, and actual test invocation. |
| CLI entry | `Sources/mac-health/main.swift` | Trace argument parsing, configuration, orchestration, output selection, and exit behavior. |
| Native viewer | `Sources/MacHealthViewer/`: `main.swift` (bootstrap), `InspectorViewModel.swift`, `DorfShell.swift` (frame), `DorfScreens.swift` (tables and views), `DorfDesignSystem.swift` (tokens and textures), `DorfArt.swift` (decorative art) | Keep viewer behavior separate from collection/security guarantees. Decorative art must never read report data. |
| Inspection orchestration | `Sources/MacHealthCore/Engine/InspectionEngine.swift` | Trace module registration/order, error and partial-result handling, and normalization. |
| Inspection modules | `Sources/MacHealthCore/Modules/` | Includes hardware/OS, application/file inventory, browser extensions, backup, code signing, dev environment, diagnostics, network exposure, performance, peripherals, persistence, security posture, storage health, targeted hashing, parsers, and shared inspection/probe abstractions. |
| Execution boundary | `Sources/MacHealthCore/Security/SafeRunner.swift` | Security-sensitive. Verify executable allowlist, argument handling, timeout, output caps, and failure behavior. |
| Redaction | `Sources/MacHealthCore/Security/RedactionEngine.swift` | Trace exactly where redaction occurs for every output path; heuristic redaction is not a guarantee. |
| Models/config | `Sources/MacHealthCore/Models/InspectionModels.swift`, `Config/AppConfig.swift` | Trace data shape, sensitivity classification, defaults, and configuration propagation. |
| Analysis | `Sources/MacHealthCore/Analysis/FindingsAnalyzer.swift` | Separate derived findings from raw inspection evidence. |
| Reports | `Sources/MacHealthCore/Reporting/MarkdownReporter.swift`, `JSONReporter.swift` | Confirm redaction ordering and serialization behavior for both formats. |
| Snapshots | `Sources/MacHealthCore/Snapshots/SnapshotManager.swift` | Inspect persistence paths, schema/versioning, comparison semantics, and redaction. |
| Tests | `Tests/MacHealthTests/Fixture.swift`, `Tests/MacHealthTests/main.swift` | Use synthetic fixtures and inspect output before sharing. |

### Main data path to trace

CLI/viewer configuration → InspectionEngine → selected modules/probes → normalized inspection models → findings analysis → redaction → Markdown/JSON reporting and/or snapshot persistence/comparison. Confirm exact ordering and whether snapshot storage intentionally differs from shareable report output by reading implementation.

### Security boundary registry

| Boundary | Primary source | Required negative tests / review |
|---|---|---|
| Process execution | `Security/SafeRunner.swift`, module call sites | Reject unapproved executable/arguments; enforce timeout and output limits; no shell interpolation |
| Collection scope | `Modules/*.swift`, `Config/AppConfig.swift` | No unexpected privileged collection; handle unavailable/permission-limited data honestly |
| Filesystem writes | `Snapshots/SnapshotManager.swift`, config and output code | Block protected paths; enforce explicit destination rules; avoid overwrites outside approved scope |
| Redaction | `Security/RedactionEngine.swift`, reporters and snapshot paths | Test synthetic identifiers, paths, tokens, hostnames, and unusual formats; verify all shareable output routes |
| Network isolation | package/source imports and module call sites | Do not infer “no network” from one file; inspect every network-capable dependency and path |
| Report claims | models, analyzer, reporters, LIMITATIONS and SECURITY_AUDIT docs | No malware-free or complete-coverage claims; represent partial visibility and unavailable probes |

### Change-impact map

| Change | Inspect together |
|---|---|
| New/changed inspection module | module protocol, InspectionEngine registration, models, SafeRunner/probes, tests, report output |
| Command/query behavior | SafeRunner, exact module call sites, allowlist/query definitions, timeout/output tests |
| Redaction behavior | RedactionEngine, both reporters, snapshot path, security audit, synthetic fixtures |
| Snapshot behavior | SnapshotManager, models/schema, output paths, redaction, comparison tests |
| Security claims or permissions | source + `docs/SECURITY_AUDIT.md` + `docs/LIMITATIONS.md` |

Do not treat the module inventory as proof that every module is enabled, succeeds, or has full visibility on every machine. Report permission and platform limitations explicitly.
