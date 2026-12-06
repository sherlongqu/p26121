#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-/tmp/bitlocker_build}"
DIST_DIR="${ROOT_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/BitLockerNTFS.app"
EXT_BUNDLE="${APP_BUNDLE}/Contents/Extensions/BitLockerNTFSExtension.appex"

mkdir -p /tmp/swift_cache /tmp/clang_cache
export TMPDIR=/tmp
export CLANG_MODULE_CACHE_PATH=/tmp/clang_cache

echo "Building Universal/arm64 binaries..."
swift build \
  --package-path "${ROOT_DIR}" \
  --disable-sandbox \
  --scratch-path "${BUILD_DIR}" \
  -c release \
  -Xswiftc -module-cache-path -Xswiftc /tmp/swift_cache

BIN_PATH="$(swift build --package-path "${ROOT_DIR}" --disable-sandbox --scratch-path "${BUILD_DIR}" -c release --show-bin-path)"

rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS"
mkdir -p "${EXT_BUNDLE}/Contents/MacOS"

cp "${BIN_PATH}/BitLockerNTFSApp" "${APP_BUNDLE}/Contents/MacOS/BitLockerNTFSApp"
cp "${BIN_PATH}/blntfs" "${APP_BUNDLE}/Contents/MacOS/blntfs"
cp "${ROOT_DIR}/Resources/App-Info.plist" "${APP_BUNDLE}/Contents/Info.plist"

cp "${BIN_PATH}/BitLockerNTFSExtension" "${EXT_BUNDLE}/Contents/MacOS/BitLockerNTFSExtension"
cp "${ROOT_DIR}/Resources/Extension-Info.plist" "${EXT_BUNDLE}/Contents/Info.plist"

if [ -n "${SIGNING_IDENTITY:-}" ]; then
  echo "Signing with identity: ${SIGNING_IDENTITY}"
  codesign --force --options runtime --entitlements "${ROOT_DIR}/Resources/Extension.entitlements" --sign "${SIGNING_IDENTITY}" "${EXT_BUNDLE}"
  codesign --force --options runtime --entitlements "${ROOT_DIR}/Resources/App.entitlements" --sign "${SIGNING_IDENTITY}" "${APP_BUNDLE}"
else
  echo "Ad-hoc signing for local development (set SIGNING_IDENTITY for Apple Developer ID signing)..."
  codesign --force --sign - "${EXT_BUNDLE}"
  codesign --force --sign - "${APP_BUNDLE}"
fi

echo "Built app bundle at: ${APP_BUNDLE}"
