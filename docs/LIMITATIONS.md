# Supported macOS Versions & Known Limitations

## Supported Platforms
- **Minimum OS:** macOS 13.0 (Ventura)
- **Tested OS:** macOS 13.5 (Build 22G74, Darwin 22.6.0, `arm64`)
- **Architecture:** Native Apple Silicon (`arm64`)

## Known Limitations (By Design — Unprivileged & No-FDA)
1. **Network Listeners (`lsof`):** Running without `sudo` means `lsof -i -P -n` only reports sockets owned by the current user. System/root daemons listening on ports are not visible and are noted as incomplete.
2. **Safari Extensions (TCC):** On macOS 13+, `~/Library/Containers/com.apple.Safari` may be protected by Transparency, Consent, and Control (TCC) without Full Disk Access. When restricted, the module logs a warning and skips safely.
3. **osquery Dependency:** Optional. When `osqueryi` is absent or a table is unsupported on a given macOS version, `MacHealthCore` falls back to native `FileManager`, `PropertyListSerialization`, `codesign`, `spctl`, and `lsof`.
4. **Bounded Traversal:** `FileInventoryModule` has no depth or file-count limit. It stops at a time budget (8 s per location), reports partial sizes as lower bounds, and does not follow symlinks. `TargetedHashingModule` hashes at most `maxFilesPerDirectory` files (never more than 500) and skips symlinks pointing outside its directory.
5. **No Malware Certification:** This tool reports configuration and metadata; it never certifies a machine as malware-free or completely secure.
