# Agent Instructions

## Mission
Maintain MacH as a read-only macOS inventory and security-posture inspector with a redaction-first reporting workflow. Preserve the unprivileged execution model, safe command runner, filesystem boundaries, and honest reporting of incomplete visibility.

## Required reading
1. Read `README.md` and the relevant documents under `docs/`.
2. Read `docs/AI_CONTEXT.md` for architecture, security boundaries, and validation.
3. Inspect implementation and tests before changing a module or security control. Treat source as authoritative and flag stale audit documentation.

## Non-negotiable constraints
- Inspection must remain read-only with no privilege escalation. Do not add `sudo`, shell interpreters, arbitrary command execution, or Full Disk Access requirements.
- Preserve explicit executable allowlists, argument-array process invocation, timeouts, output caps, and reviewed/fixed osquery query paths.
- Preserve filesystem write restrictions and explicit opt-in behavior for user-selected output paths.
- Redaction must remain applied by default to shareable reports. Never weaken redaction or include real user identifiers, paths, tokens, hostnames, or machine inventory in fixtures/examples.
- Never claim malware-free status or complete security coverage. Clearly represent permission-limited, unavailable, or incomplete inspection results.
- Do not add network clients, telemetry, or remote upload paths without explicit approval.
- Do not use real machine data as test fixtures. Use synthetic fixtures and inspect generated reports before sharing.

## Working procedure
1. Identify the inspection module, data collected, subprocesses, and report path affected.
2. Trace collection -> normalization -> redaction -> Markdown/JSON output -> snapshot/compare behavior.
3. Review security implications and update the security audit when a boundary changes.
4. Add tests for allowlist rejection, timeout/output limits, path restrictions, redaction, and partial-visibility behavior as applicable.
5. Run `./build.sh` and `./test.sh` (or the equivalent documented SwiftPM commands).
6. Report exact checks, OS/toolchain, security boundary changes, and residual risks.

## Security review standard
Any change to process execution, filesystem writes, redaction, network isolation, permissions, or collected identifiers is security-sensitive. Explain the threat model, allowed behavior, rejected behavior, and test evidence. Do not approve a change based solely on a successful build.
