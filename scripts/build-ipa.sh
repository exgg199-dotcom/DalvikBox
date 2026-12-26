#!/usr/bin/env bash
set -euo pipefail

# Builds an unsigned arm64 iOS DalvikBox.ipa on macOS with Xcode + XcodeGen.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "Error: xcodegen not found. Install with: brew install xcodegen" >&2
  exit 1
fi

echo "==> Generating DalvikBox.xcodeproj..."
xcodegen generate

echo "==> Building DalvikBox.app for iOS (arm64, unsigned)..."
rm -rf build
xcodebuild \
  -project DalvikBox.xcodeproj \
  -scheme DalvikBox \
  -configuration Release \
  -destination "generic/platform=iOS" \
  -derivedDataPath build/DerivedData \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  AD_HOC_CODE_SIGNING_ALLOWED=YES \
  build

APP_PATH="build/DerivedData/Build/Products/Release-iphoneos/DalvikBox.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Error: Expected app bundle not found at $APP_PATH" >&2
  exit 1
fi

echo "==> Packaging DalvikBox.ipa..."
mkdir -p build/Payload
cp -R "$APP_PATH" build/Payload/
(cd build && zip -r -y -q DalvikBox.ipa Payload)

echo "==> Done! Output: $ROOT_DIR/build/DalvikBox.ipa"
ls -lh "$ROOT_DIR/build/DalvikBox.ipa"
