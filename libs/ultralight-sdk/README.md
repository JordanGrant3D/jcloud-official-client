# ultralight-sdk

Vendored headers and runtime files for the prebuilt **Ultralight 1.4.0**
(WebKit) engine used by the jcloud GUI client. Ultralight 1.4 ships
Linux and macOS runtimes for both x86_64 and arm64.

The upstream renderer source lives in the `libs/Ultralight` git submodule.
The engine itself is a proprietary binary distributed by
[ultralig.ht](https://ultralig.ht); this directory holds what the Zig
build and the running client need.

## Layout

```
include/                  C and C++ headers (AppCore + Ultralight + JavaScriptCore)
linux-x64/bin/            libUltralight.so, libUltralightCore.so, libWebCore.so, libAppCore.so
linux-x64/resources/      icudt67l.dat, cacert.pem
linux-arm64/bin/          the same shared libraries built for aarch64
linux-arm64/resources/
macos-x64/bin/            the same libraries as .dylib for macOS x86_64
macos-x64/resources/
macos-arm64/bin/          the same dylibs for macOS arm64
macos-arm64/resources/
```

`client/src/ul.zig` translates `AppCore/CAPI.h` into Zig through the build
system, so the headers here are the single source of truth for the binding.

## Getting the runtime files

The engine libraries and resources are **not committed** (see
`.gitignore`). The Linux SDK packages can be downloaded from the public
Ultralight API:

```sh
for platform in linux-x64 linux-arm64 macos-x64 macos-arm64; do
  curl -fsSL \
    "https://ultralig.ht/api/v1/sdk/download?platform=${platform}&version=1.4.0&edition=free" \
    -o "ultralight-1.4.0-${platform}.7z"
done
```

Extract each archive and copy its `bin/` and `resources/` directories
into the matching `linux-x64/`, `linux-arm64/`, `macos-x64/` or
`macos-arm64/` directory. Without them the TUI and terminal clients
still build and run; only the GUI needs the engine.

At runtime the client looks for `resources/` next to the executable on
Linux (inside the AppImage) and under `Contents/Resources/resources/` on
macOS (inside the `.app` bundle). The Linux SDK binaries target glibc, so
the Linux GUI is built for `x86_64`/`arm64` with the `gnu` ABI and
packaged as an AppImage. macOS itself has no separate libc ABI; the GUI
is packaged as a `.zip` containing a `.app` bundle.
