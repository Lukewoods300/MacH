#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"
SDK_PATH="${SDK_PATH:-$(xcrun --sdk macosx --show-sdk-path)}"
TARGET="arm64-apple-macosx13.0"
VERSION="$(tr -d '[:space:]' < "$ROOT_DIR/VERSION")"

mkdir -p "$BUILD_DIR"

echo "▸ [1/3] Compiling MacHealthCore module ($TARGET)..."
CORE_SOURCES=$(find "$ROOT_DIR/Sources/MacHealthCore" -name '*.swift' | sort)
swiftc \
  -target "$TARGET" \
  -sdk "$SDK_PATH" \
  -O \
  -parse-as-library \
  -emit-module \
  -emit-module-path "$BUILD_DIR/MacHealthCore.swiftmodule" \
  -emit-library \
  -module-name MacHealthCore \
  -o "$BUILD_DIR/libMacHealthCore.dylib" \
  $CORE_SOURCES

# Set install_name so binaries resolve @rpath/libMacHealthCore.dylib
install_name_tool -id "@rpath/libMacHealthCore.dylib" "$BUILD_DIR/libMacHealthCore.dylib"

echo "▸ [2/3] Compiling mac-health CLI ($TARGET)..."
CLI_SOURCES=$(find "$ROOT_DIR/Sources/mac-health" -name '*.swift' | sort)
swiftc \
  -target "$TARGET" \
  -sdk "$SDK_PATH" \
  -O \
  -I "$BUILD_DIR" \
  -L "$BUILD_DIR" \
  -lMacHealthCore \
  -Xlinker -rpath -Xlinker "@executable_path" \
  -o "$BUILD_DIR/mac-health" \
  $CLI_SOURCES

echo "▸ [3/3] Compiling MacHealthViewer SwiftUI app ($TARGET)..."
VIEWER_SOURCES=$(find "$ROOT_DIR/Sources/MacHealthViewer" -name '*.swift' | sort)
swiftc \
  -target "$TARGET" \
  -sdk "$SDK_PATH" \
  -O \
  -I "$BUILD_DIR" \
  -L "$BUILD_DIR" \
  -lMacHealthCore \
  -framework SwiftUI \
  -framework AppKit \
  -Xlinker -rpath -Xlinker "@executable_path" \
  -o "$BUILD_DIR/MacHealthViewer" \
  $VIEWER_SOURCES

echo "▸ [4/4] Packaging MacHealthViewer.app bundle with DORFic icon..."
APP_BUNDLE="$BUILD_DIR/MacHealthViewer.app"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
cp "$BUILD_DIR/MacHealthViewer" "$APP_BUNDLE/Contents/MacOS/MacHealthViewer"
cp "$BUILD_DIR/libMacHealthCore.dylib" "$APP_BUNDLE/Contents/MacOS/libMacHealthCore.dylib"
if [ -f "$ROOT_DIR/assets/AppIcon.icns" ]; then
  cp "$ROOT_DIR/assets/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>MacHealthViewer</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIconName</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.local.MacHealthViewer</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Mac Health Inspector</string>
    <key>CFBundleDisplayName</key>
    <string>Mac Health Inspector</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0</string>
    <key>CFBundleVersion</key>
    <string>0</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" "$APP_BUNDLE/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $VERSION" "$APP_BUNDLE/Contents/Info.plist"

# Sign the bundle as a whole. Without this, only the linker's ad-hoc signature on the
# executable exists and codesign reports "code has no resources but signature indicates
# they must be present".
codesign --force --sign - "$APP_BUNDLE/Contents/MacOS/libMacHealthCore.dylib"
codesign --force --sign - "$APP_BUNDLE"

echo "✔ Build complete:"
echo "  - $BUILD_DIR/libMacHealthCore.dylib"
echo "  - $BUILD_DIR/mac-health"
echo "  - $BUILD_DIR/MacHealthViewer"
echo "  - $APP_BUNDLE"
