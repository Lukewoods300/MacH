# Installation Guide — Mac Health Inspector

## Requirements
- macOS 13.0 (Ventura) or later on Apple Silicon (`arm64`)
- Xcode Command Line Tools (`xcode-select --install`) or Xcode
- Optional: `osqueryi` (detected automatically at `/usr/local/bin/osqueryi` or `/opt/homebrew/bin/osqueryi`; not required)

## Build from Source
```bash
./build.sh
```

This produces:
- `build/libMacHealthCore.dylib`
- `build/mac-health` (DORFic Dark-Mode CLI)
- `build/MacHealthViewer` (standalone binary)
- `build/MacHealthViewer.app` (DORFic Dark-Mode SwiftUI Viewer app bundle with icon)

## Optional: Install CLI to `/usr/local/bin`
```bash
sudo cp build/mac-health build/libMacHealthCore.dylib /usr/local/bin/
```
*(Or add `<repo>/build` to your `PATH` without using `sudo`.)*

No administrator privileges, `sudo`, or Full Disk Access permissions are required to run `mac-health` or `MacHealthViewer`.
