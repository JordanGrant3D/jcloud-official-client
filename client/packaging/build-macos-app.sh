#!/usr/bin/env bash
# Build a macOS GUI .app bundle and package it as a zip (x86_64 or arm64).
#
# Usage: packaging/build-macos-app.sh [arch] [path/to/zig-out/bin] [output.zip]
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
client_dir="$(cd "$script_dir/.." && pwd)"
arch="${1:-arm64}"
bin_dir="${2:-$client_dir/zig-out/bin}"

case "$arch" in
  x86_64|arm64) ;;
  *)
    echo "error: unsupported architecture '$arch' (expected x86_64 or arm64)" >&2
    exit 1
    ;;
esac

name="jcloud_macOS_${arch}_gui"
out_path="${3:-$bin_dir/${name}.zip}"
binary="$bin_dir/$name"

if [ ! -x "$binary" ]; then
  echo "error: $binary not found; run zig build with matching -Dtarget first" >&2
  exit 1
fi

version="$(sed -n 's/^pub const VERSION = "\([^"]*\)";.*/\1/p' "$client_dir/src/core.zig" | head -n1)"
version="${version:-1.0.0}"

mkdir -p "$(dirname "$out_path")"
out_dir="$(cd "$(dirname "$out_path")" && pwd)"
out_path="$out_dir/$(basename "$out_path")"

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/jcloud-macos-app.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

app_dir="$work_dir/$name.app"
macos_dir="$app_dir/Contents/MacOS"
resources_dir="$app_dir/Contents/Resources"
mkdir -p "$macos_dir" "$resources_dir"

cp "$binary" "$macos_dir/$name"
cp "$bin_dir"/*.dylib "$macos_dir/"
cp -R "$bin_dir/resources" "$macos_dir/resources"
cp -R "$bin_dir/resources" "$resources_dir/resources"

# macOS app icon (icns). Generated from the PNG so no macOS-only tools
# are required during cross-packaging on Linux.
icon_png="$client_dir/assets/jcloud-client.png"
if [ -f "$icon_png" ]; then
  python3 - "$icon_png" "$resources_dir/jcloud.icns" <<'PY'
import struct, sys
png = open(sys.argv[1], 'rb').read()
entry = b'ic08' + struct.pack('>I', 8 + len(png)) + png
open(sys.argv[2], 'wb').write(b'icns' + struct.pack('>I', 8 + len(entry)) + entry)
PY
fi

# On macOS AppCore resolves the "." file-system path relative to
# Contents/Resources/, so `ulSettingsSetFileSystemPath(".")` finds the
# engine data in Contents/Resources/resources/.
cat > "$app_dir/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>$name</string>
  <key>CFBundleIconFile</key>
  <string>jcloud.icns</string>
  <key>CFBundleIdentifier</key>
  <string>com.jordangrant3d.jcloud</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>jcloud</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$version</string>
  <key>CFBundleVersion</key>
  <string>$version</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
EOF

rm -f "$out_path"
( cd "$work_dir" && zip -qry "$out_path" "$name.app" )
echo "created $out_path"
