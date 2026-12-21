# ultralight-sdk

Vendored headers and runtime files for the prebuilt **Ultralight 1.3.0**
(WebKit) engine used by the jcloud GUI client.

The upstream renderer source lives in the `libs/Ultralight` git submodule.
The engine itself is a proprietary binary distributed by
[ultralig.ht](https://ultralig.ht); this directory holds what the Zig
build and the running client need.

## Layout

```
include/                  C and C++ headers (AppCore + Ultralight + JavaScriptCore)
linux-x64/lib/            libUltralight.so, libUltralightCore.so, libWebCore.so, libAppCore.so
linux-x64/resources/      icudt67l.dat, cacert.pem
mac-x64/lib/              the same libraries as .dylib
mac-x64/resources/
win-x64/bin/              Ultralight.dll, UltralightCore.dll, WebCore.dll, AppCore.dll
win-x64/resources/
```

`client/src/ul.zig` translates `AppCore/CAPI.h` into Zig through the build
system, so the headers here are the single source of truth for the binding.

## Getting the runtime files

The engine libraries and resources are **not committed** (see
`.gitignore`). Download the Ultralight SDK for your platform from
[ultralig.ht](https://ultralig.ht) and copy the shared libraries plus
`resources/` into the matching `<platform>/` directory. Without them the
terminal client (`client-tui`) still builds and runs; only the GUI needs
the engine.

At runtime the client looks for `resources/` next to the executable, and
the build installs the engine libraries there as well.
