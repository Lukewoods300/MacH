#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
TARGET="arm64-apple-macosx13.0"

if [ ! -f "$BUILD_DIR/libMacHealthCore.dylib" ]; then
  "$ROOT_DIR/build.sh"
fi

echo "▸ Compiling MacHealthTests ($TARGET)..."
swiftc \
  -target "$TARGET" \
  -sdk "$SDK_PATH" \
  -I "$BUILD_DIR" \
  -L "$BUILD_DIR" \
  -lMacHealthCore \
  -Xlinker -rpath -Xlinker "$BUILD_DIR" \
  -o "$BUILD_DIR/MacHealthTests" \
  "$ROOT_DIR/Tests/MacHealthTests/main.swift"

"$BUILD_DIR/MacHealthTests"
