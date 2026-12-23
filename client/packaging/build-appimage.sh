#!/usr/bin/env bash
# Build a Linux GUI AppImage (x86_64 or arm64).
#
# Usage: packaging/build-appimage.sh [arch] [path/to/zig-out/bin] [output.AppImage]
# appimagetool is read from $APPIMAGETOOL (or PATH).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
client_dir="$(cd "$script_dir/.." && pwd)"
arch="${1:-x86_64}"
bin_dir="${2:-$client_dir/zig-out/bin}"

case "$arch" in
  x86_64) appimage_arch="x86_64" ;;
  arm64) appimage_arch="aarch64" ;;
  *)
    echo "error: unsupported architecture '$arch' (expected x86_64 or arm64)" >&2
    exit 1
    ;;
esac

name="jcloud_linux_${arch}_gui"
out_path="${3:-$bin_dir/${name}.AppImage}"
appimagetool="${APPIMAGETOOL:-appimagetool}"

if ! command -v "$appimagetool" >/dev/null 2>&1; then
  echo "error: appimagetool not found; set APPIMAGETOOL or add it to PATH" >&2
  exit 1
fi

binary="$bin_dir/$name"
if [ ! -x "$binary" ]; then
  echo "error: $binary not found; run zig build with matching -Dtarget first" >&2
  exit 1
fi

runtime_args=()
if [ -n "${APPIMAGE_RUNTIME_FILE:-}" ]; then
  runtime_args=(--runtime-file "$APPIMAGE_RUNTIME_FILE")
fi

mkdir -p "$(dirname "$out_path")"
appdir="$(mktemp -d "${TMPDIR:-/tmp}/jcloud-appdir.XXXXXX")"
chmod 755 "$appdir"
trap 'rm -rf "$appdir"' EXIT

cp "$binary" "$appdir/$name"
cp "$bin_dir"/*.so "$appdir/"
cp -r "$bin_dir/resources" "$appdir/resources"
install -m755 "$script_dir/AppRun" "$appdir/AppRun"
cat > "$appdir/$name.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=jcloud client
Comment=End-to-end encrypted file client
Exec=$name
Icon=$name
Terminal=false
Categories=Network;FileTransfer;
EOF
cp "$client_dir/assets/jcloud-client.png" "$appdir/$name.png"

ARCH="$appimage_arch" "$appimagetool" --appimage-extract-and-run \
  "${runtime_args[@]}" "$appdir" "$out_path"
