#!/usr/bin/env bash
# Builds and zips a release into dist/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
VERSION="$(tr -d '[:space:]' < "$ROOT_DIR/VERSION")"
NAME="MacH-$VERSION-macos-arm64"
DIST="$ROOT_DIR/dist"
STAGE="$DIST/$NAME"

"$ROOT_DIR/build.sh"

rm -rf "$DIST"
mkdir -p "$STAGE"
ditto "$ROOT_DIR/build/MacHealthViewer.app" "$STAGE/MacHealthViewer.app"
# The CLI loads the library from its own folder, so the two stay together.
cp "$ROOT_DIR/build/mac-health" "$ROOT_DIR/build/libMacHealthCore.dylib" "$ROOT_DIR/LICENSE" "$STAGE/"
ditto -c -k --keepParent "$STAGE" "$DIST/$NAME.zip"
(cd "$DIST" && shasum -a 256 "$NAME.zip" > "$NAME.zip.sha256")

# Check the packaged copy, not the build folder.
CHECK="$(mktemp -d)"
ditto -x -k "$DIST/$NAME.zip" "$CHECK"
"$CHECK/$NAME/mac-health" help > /dev/null
codesign --verify --strict "$CHECK/$NAME/MacHealthViewer.app"
rm -rf "$CHECK"

echo "✔ $DIST/$NAME.zip"
