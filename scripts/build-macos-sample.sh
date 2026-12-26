#!/bin/sh
# Builds "Remozio Sample.app" in .build/sample. It shows the real Mac views with invented data.
# Extra options go to "swift build".
# App Sandbox without a network or file entitlement keeps it away from the installed Remozio services.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/.build/sample"
app="$out/Remozio Sample.app"
swift build --package-path "$root/macos/app" --scratch-path "$root/.build/macos-app-package" --product SetupPreviewSnapshots "$@"
binary=$(swift build --package-path "$root/macos/app" --scratch-path "$root/.build/macos-app-package" --show-bin-path)
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$binary/SetupPreviewSnapshots" "$app/Contents/MacOS/Remozio Sample"
cp "$root/macos/app/Snapshots/Sample-Info.plist" "$app/Contents/Info.plist"
codesign --force --sign - --entitlements "$root/macos/app/Snapshots/Sample.entitlements" "$app"
echo "$app"
