# Security & Privacy Audit — Mac Health Inspector

## 1. Execution & Privilege Boundaries
- **Zero `sudo` / Privilege Escalation:** `SafeRunner.allowlistedExecutables` explicitly excludes `sudo`, `su`, `osascript`, and all shell interpreters (`/bin/sh`, `/bin/bash`, `/bin/zsh`). `SafeRunner.validate` rejects them at runtime.
- **No Shell Interpolation:** All subprocesses launch via Foundation `Process` with explicit executable paths and argument arrays (`process.executableURL`, `process.arguments`).
- **Fixed osquery SQL:** `SafeRunner.runOsquery` only accepts cases from `ReviewedOsqueryQuery` (fixed `SELECT` statements); arbitrary SQL is never accepted.
- **Timeouts & Output Caps:** Every subprocess enforces a timeout (default 8s) and a 2 MB stdout cap (`256 KB` stderr cap) with concurrent pipe reads to prevent deadlocks.

## 2. Filesystem Write Boundaries
- `StorageManager.writeSafe` restricts writes to `~/Library/Application Support/MacHealthInspector/` unless `explicitlySelected` is set by `--output`.
- System directories (`/System`, `/Library`, `/usr`, `/bin`, `/sbin`, `/etc`, `/var`) are unconditionally blocked even with `--output`.
- Existing files are never overwritten unless `--overwrite` is explicitly passed.

## 3. Network Isolation
- `MacHealthCore`, `mac-health`, and `MacHealthViewer` contain zero network clients (`URLSession`, `NWConnection`, `CFSocket`) and exclude `curl`/`nc`/`ssh` from `SafeRunner`.

## 4. Redacted Names
- `/etc/hosts` names, DNS search domains, volume names and connected Bluetooth device names are replaced with `<HOSTNAME:…>`, `<VOLUME:…>` and `<DEVICE:…>` tokens in redacted reports and in `compare`.
- `compare` and `report` redact by default. Snapshots on disk stay unredacted so `--private` can show real values.

## 5. Residual Risks
- **Device names:** USB, Thunderbolt and display product names are kept. Audio device names are withheld only when they match a connected Bluetooth device.
- **Heuristic Redaction:** While structured context values (username, home directory, computer name) and common secret patterns (tokens, private keys, IPv4/IPv6, MACs, UUIDs, emails) are redacted in `--ai-ready` mode, custom/unusual secrets embedded in third-party app names or arguments may not match regex patterns. Users should review `--preview` before sharing externally.
- **Unprivileged Visibility:** Without `sudo` or Full Disk Access, root-owned listening sockets and TCC-protected Safari containers may be omitted; the tool explicitly reports these as incomplete rather than assuming absence.
