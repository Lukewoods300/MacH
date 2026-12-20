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
- SwiftPM equivalents: `swift build` and `swift test`.
- Use synthetic data for redaction and report tests. Never paste actual machine reports into issues or public logs.
- Validate both positive and negative cases: allowed command succeeds, disallowed command is rejected, timeout/output limits hold, unsafe paths are blocked, and sensitive values are redacted.
- A clean scan does not prove a machine is malware-free or fully observable.

## Agent task protocol
Before editing, state the data collected, privilege boundary, subprocesses, storage effects, redaction path, and relevant tests. After editing, report whether security boundaries changed, what tests prove, what remains unverified, and whether `SECURITY_AUDIT.md` needs revision.
