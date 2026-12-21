# Installation Guide — Mac Health Inspector

## Requirements
- macOS 13.0 (Ventura) or later on Apple Silicon (`arm64`)
- Xcode Command Line Tools (`xcode-select --install`) or Xcode
- Optional: `osqueryi` (detected automatically at `/usr/local/bin/osqueryi` or `/opt/homebrew/bin/osqueryi`; not required)

## Download a Release
Download `MacH-<version>-macos-arm64.zip` and its `.sha256` file from the [releases page](https://github.com/Lukewoods300/MacH/releases), then:
```bash
shasum -a 256 -c MacH-*.zip.sha256
unzip MacH-*.zip
```
Releases are ad-hoc signed and not notarized, so macOS blocks them on first launch. After the checksum passes, remove the quarantine flag:
```bash
xattr -dr com.apple.quarantine MacH-*-macos-arm64
```
Keep `mac-health` and `libMacHealthCore.dylib` in the same folder.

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
