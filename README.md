# jcloud client

The **jcloud** client: an end-to-end encrypted file service with three
front ends sharing one logic core: a website-style desktop GUI, a
full-screen terminal UI (TUI), and a line-oriented terminal-only client.
It speaks a custom binary protocol (v2) over the **`jnet`** transport
(Ed25519-pinned handshake, forward-secret X25519 session keys,
ChaCha20-Poly1305 records) with **OTP-only** authentication (no
passwords). The service can't read your files, file names, or master
key — except files you explicitly share, which are stored as a plaintext
copy until the last share is revoked. The TUI and terminal clients run
on **Linux**, **macOS**, and **Windows**; the GUI runs on **Linux** and
**macOS** (x86_64 and arm64) and is written in **Zig**.

All application logic — login/signup, file operations, sharing,
account management, self-updates and protocol/crypto helpers — lives in
`client/src/core.zig`. The front ends import that module and only
handle presentation and input. The GUI is an HTML/CSS/JS front end
rendered by **Ultralight** (WebKit), driven from Zig through a JSON
component bridge. The same screens are also rendered in the terminal
by the `tui` backend, while the `_terminal` build provides a portable
standard-input/output interface.

This repository contains only the client (`client/`) and the
standalone Zig libraries it uses (`libs/`).

## Build

Requires **Zig 0.17.1** (see `.zigversion`) and `libc`. The transport
and crypto are pure Zig standard library — no OpenSSL or other system
libraries.

```
cd client && zig build -Doptimize=ReleaseSafe     # native build (GUI on Linux/macOS x86_64 or arm64)
cd client && zig build                            # debug build
cd client && zig build test                       # unit tests (core + TUI + terminal)
cd client && zig build release                    # cross-build all TUI + terminal binaries
cd client && APPIMAGETOOL=/path/to/appimagetool zig build appimage  # Linux GUI AppImage
cd client && zig build -Dtarget=aarch64-linux-gnu -Dcpu=baseline -Doptimize=ReleaseSafe
cd client && APPIMAGETOOL=/path/to/appimagetool zig build appimage -Dtarget=aarch64-linux-gnu -Dcpu=baseline -Doptimize=ReleaseSafe  # Linux arm64 GUI AppImage
cd client && zig build -Dtarget=aarch64-macos.11.3 -Dcpu=baseline -Doptimize=ReleaseSafe
cd client && zig build macos-app -Dtarget=aarch64-macos.11.3 -Dcpu=baseline -Doptimize=ReleaseSafe  # macOS arm64 GUI .app (.zip)
cd client && zig build macos-app -Dtarget=x86_64-macos.11.3 -Dcpu=baseline -Doptimize=ReleaseSafe   # macOS x86_64 GUI .app (.zip)
```

Builds are named `jcloud_<os>_<arch>_<frontend>`. `zig build` produces
`jcloud_linux_x86_64_gui` (the Ultralight GUI, Linux or macOS, x86_64
or arm64), `jcloud_linux_x86_64_tui` (the full-screen terminal UI) and
`jcloud_linux_x86_64_terminal` (the line-oriented terminal client) on a
Linux x86_64 host, with the same names for other targets (`macOS`,
`windows`, `x86_64`, `arm64`). On Linux x86_64/arm64 (glibc) and macOS
x86_64/arm64 the GUI is built automatically for the selected target;
pass `-Dgui=false` to skip it. `zig build appimage` packages the Linux
GUI as `jcloud_linux_<arch>_gui.AppImage`, while `zig build macos-app`
packages the macOS GUI as a zip containing
`jcloud_macOS_<arch>_gui.app`. On other targets (such as Windows or
Linux musl) only the TUI and terminal clients are built. Ultralight 1.4
ships Linux and macOS runtimes for both x86_64 and arm64.

The GUI links the prebuilt Ultralight SDK from
`libs/ultralight-sdk/<platform>/` (headers in `include/`, engine
libraries and `resources/` per platform). The upstream renderer source
is vendored as the `libs/Ultralight` git submodule; the engine itself is
a proprietary binary distributed by [ultralig.ht](https://ultralig.ht),
so the SDK runtime files are not committed. Linux GUI AppImages require
the glibc-based `x86_64`/`arm64` runtime libraries; macOS GUI bundles
include the Ultralight dylibs in `Contents/MacOS/` and resources in
`Contents/Resources/resources/`.

`zig build release` produces twelve binaries in `client/zig-out/bin/`:
the TUI and terminal clients for macOS, Linux, and Windows, each for
x86_64 and arm64:

```
jcloud_linux_x86_64_tui           jcloud_linux_x86_64_terminal
jcloud_linux_arm64_tui            jcloud_linux_arm64_terminal
jcloud_macOS_x86_64_tui           jcloud_macOS_x86_64_terminal
jcloud_macOS_arm64_tui            jcloud_macOS_arm64_terminal
jcloud_windows_x86_64_tui.exe     jcloud_windows_x86_64_terminal.exe
jcloud_windows_arm64_tui.exe      jcloud_windows_arm64_terminal.exe
```

The GUIs are packaged separately as
`jcloud_linux_x86_64_gui.AppImage`, `jcloud_linux_arm64_gui.AppImage`,
`jcloud_macOS_x86_64_gui.zip`, and `jcloud_macOS_arm64_gui.zip` (each
macOS zip contains `jcloud_macOS_<arch>_gui.app`).

The first build fetches the `tui` package (and its `tint`/`zigantic`
dependencies) from GitHub via `client/build.zig.zon`. **No prebuilt
binaries are committed; build on the target.**

### GitHub Releases

Pushing a version tag (for example `v1.0.5`) runs
`.github/workflows/release.yml`: GitHub Actions cross-builds the TUI
and terminal clients, builds the Ultralight GUIs for Linux and macOS on
x86_64 and arm64, packages the Linux GUIs as AppImages and the macOS
GUIs as `.app` zips, generates `SHA256SUMS.txt`, and publishes
everything to a GitHub Release. Release assets:

```
jcloud_linux_x86_64_gui.AppImage
jcloud_linux_x86_64_tui
jcloud_linux_x86_64_terminal
jcloud_linux_arm64_gui.AppImage
jcloud_linux_arm64_tui
jcloud_linux_arm64_terminal
jcloud_macOS_x86_64_gui.zip
jcloud_macOS_x86_64_tui
jcloud_macOS_x86_64_terminal
jcloud_macOS_arm64_gui.zip
jcloud_macOS_arm64_tui
jcloud_macOS_arm64_terminal
jcloud_windows_x86_64_tui.exe
jcloud_windows_x86_64_terminal.exe
```

(`jcloud_macOS_*_gui.zip` contains the `jcloud_macOS_<arch>_gui.app`
bundle; Windows executables include `.exe`.) The workflow can also be
run manually with **Actions → Release → Run workflow** and a tag name.

### Automatic updates

The TUI checks GitHub Releases for a newer version at startup (except
`--headless`); the terminal client offers the `update` command. When an
update exists, the TUI offers **Yes — Update** and **Skip**. Updating
downloads the asset for the current OS and architecture and replaces
the running executable: the TUI uses
`jcloud_{linux|macOS|windows}_{x86_64|arm64}_tui` and the terminal
client uses
`jcloud_{linux|macOS|windows}_{x86_64|arm64}_terminal` (with `.exe`
on Windows). Start the client again to run the new version. If the
check fails or the latest release is not newer, the client continues
normally.

### With Nix

The flake provides Zig 0.17.1 and packages the client (no system
packages needed):

```
nix build path:.             # -> result/bin/jcloud_linux_x86_64_gui
nix run path:. -- --help     # run the client
nix develop                  # shell with zig + git; then plain `zig build` above
nix flake check path:.       # builds the client + runs `zig build test`
```

(`path:.` uses the checked-out `libs/` submodules; plain
`nix build .#client` instead uses the same libraries pinned as flake
inputs — Nix's git fetcher doesn't recurse into submodules — and needs
read access to those repos, like cloning the submodules does. Keep the
input revisions in `flake.nix` in sync with `git submodule status`.)

## Libraries (`libs/`)

Every package under `libs/` is a standalone Zig package other projects
can depend on (each has a README with add-to-project snippets, tests
via `zig build test`, and an MIT LICENSE). App-specific code lives in
`client/`, not in fake libraries:

- `jnetworking` (module `jnet`, submodule) — Ed25519-pinned,
  X25519/ChaCha20-Poly1305 transport.
- `TypeHelper` (submodule; modules `IsItA` + `DecodeType`) — string
  format validators/decoders; the source of truth for input shapes.
- `jprotocol` — jcloud wire format (v2 packets), base58, and
  end-to-end file encryption.
- `jvalidate` — jcloud's canonical input rules (username, OTP code,
  blob name, host/port/path, hex ids) built on TypeHelper.
- `jqueue` — generic bounded blocking queue (`Queue(T, capacity)`;
  `PacketQueue` is the `[]u8` specialisation) fed by a reader thread
  over the blocking `jnet` connection.
- `jtotp` — TOTP/HOTP generation + constant-time verification and
  `otpauth://` URIs.
- `Ultralight` (submodule) — upstream Ultralight renderer source; the
  GUI links the prebuilt SDK instead.
- `ultralight-sdk` — vendored Ultralight 1.4/AppCore SDK headers plus
  the Linux and macOS x86_64/arm64 engine libraries and resources
  (runtime files ignored by git).

`client/` contains the client programs. `core.zig` is the single shared
logic file (pinned connection management, local master-key storage,
protocol helpers, login/signup, file upload/download/delete, sharing,
account management, CLI parsing and self-updates). `gui_main.zig`,
`tui_main.zig`, and `terminal_main.zig` are thin entry points for the
GUI, TUI and line-oriented terminal clients respectively.
`client_tui.zig` holds the shared screens (rendered either by the
`tui` backend or the HTML/Ultralight backend in `client_gui.zig`),
`qr.zig` is the built-in QR encoder, `file_picker.zig` wraps native
file dialogs, and `web/` holds the GUI's HTML, CSS and JavaScript,
which are embedded into the binary at build time.

## Run

```
jcloud_linux_x86_64_gui                  # GUI, Linux x86_64/arm64 (fetches the published server address)
jcloud_linux_x86_64_gui HOST PORT        # GUI against a specific server (positional)
jcloud_linux_x86_64_gui --host HOST --port PORT  # same, named flags
jcloud_linux_arm64_gui                   # same GUI built for Linux arm64
jcloud_macOS_arm64_gui.app               # GUI app bundle for macOS (x86_64 and arm64)
jcloud_linux_x86_64_tui                  # full-screen TUI (all platforms)
jcloud_linux_x86_64_tui HOST PORT        # TUI against a specific server
jcloud_linux_x86_64_terminal             # line-oriented terminal client (all platforms)
jcloud_linux_x86_64_terminal HOST PORT   # terminal client against a specific server
jcloud_linux_x86_64_tui --headless       # render the login screen to stdout and exit (smoke test)
jcloud_linux_x86_64_gui --help           # usage
jcloud_linux_x86_64_gui --version        # version
```

At startup the clients fetch the server's address from the published
`server_ip.txt` in the `jcloud-server-data` repo
(`https://raw.githubusercontent.com/JordanGrant3D/jcloud-server-data/refs/heads/main/server_ip.txt`).
A host given on the command line (`HOST`, `--host HOST`) overrides the
fetched address. The GUI needs a desktop session on Linux or macOS; the
terminal UI (`jcloud_<os>_<arch>_tui`) needs an interactive terminal
(stdin and stdout must both be a TTY); the `_terminal` build only uses
standard input/output and works everywhere.

Unknown arguments are rejected.

### GUI

The GUI is a single-page app rendered by Ultralight: an app bar, file
list, account/storage panel, forms and dialogs, with mouse and keyboard
input. The page code lives in `client/src/web/` and talks to the Zig
client through a JSON action queue.

### TUI

The TUI is a keyboard-driven full-screen interface on the pinned,
encrypted connection:

- **Log in**: username + 6-digit OTP code. On a **new device** (no
  master key stored here yet) a masked master-key field appears —
  paste your 256-bit base58 master key once; it is stored encrypted on
  this device only and never sent to the server. When a master key **is**
  stored locally, the login screen offers **Show master key** (reveals
  the base58 key, with a Hide toggle) and **Wipe master key** (deletes
  the encrypted key and per-device key from this device, returning to
  the new-device entry screen). `F2` switches to
  account creation: the username is checked for availability first (a
  taken name stops signup there), then the OTP secret is shown once to
  save in your authenticator app — as a scannable QR code rendered in
  the terminal by the client itself (no external tool needed) — and
  account creation is sent only once you fill in the code; the server
  verifies it against the OTP secret and only creates the account if
  it matches). The freshly generated master key
  is then shown once to write down.
- **Files**: decrypted names + sizes, account tier/storage pane,
  `r` refresh. Keys: `u` upload (absolute-path field with `~`
  expansion plus an optional server-side name; when an OS file
  browser is available, **Browse...** opens the native file picker,
  otherwise the absolute-path field is used directly), `d` download
  (defaults to `~/Downloads/<name>`; **Browse...** opens the native
  save dialog when available, with the same absolute-path fallback),
  `s` share (the **[Share]** button shown on each file — clickable in
  the selected-file pane too — opens the share dialog; see
  **Sharing files** below), `x` delete (press twice to confirm),
  `D` delete your account (type your exact username + OTP code; the
  OTP is verified by the server), `l` logout, `q` quit (Esc never quits). Transfers
  run in the background with a live progress readout.
- `--headless` renders the screens to stdout and exits (smoke test, no
  TTY needed).

## Sharing files

Sharing deliberately trades end-to-end encryption for usability: a
shared file is stored **unencrypted on the server** so the grantee can
read it without the owner's master key. The TUI dialog shows a
prominent warning and requires explicit confirmation; unshared files
stay end-to-end encrypted.

Every file in the TUI files list carries a **[Share]** button (press
`s` on the selected file, or click the button in the selected-file
pane). The share dialog asks for:

* **Account name** — only a real jcloud account can be chosen. The
  client validates the name shape, refuses your own name, and looks the
  account up on the server (fetching its published share key, below);
  the server re-checks that the account exists, is confirmed, isn't
  you, and that you own the file.
* **Access** — **read-only**, or **read + write** (the grantee may
  replace the file's contents; deleting stays owner-only).
* **Expiry** — how long the share lasts (`30m`, `24h`, `7d`, `never`).
  Expired grants stop working immediately and disappear from lists.

The TUI dialog also lists who the file is currently shared with, and
`x` there revokes the selected share.

**What happens on disk.** The first share converts the owner's existing
encrypted blob into one plaintext blob **under the same server file id**
(download, decrypt locally, replace in place — no duplicate file). While
any grant exists the file is plaintext, and the owner's upload updates
that same plaintext entry so live grants keep working. Revoking the
last live grant re-encrypts the file in place with a fresh file
key/nonce, restoring end-to-end encryption. Expiry ends access by
itself; revoke the expired grant when you want the file re-encrypted.

**Share keys.** Each account derives an X25519 share key pair
deterministically from its master key (HKDF-SHA256, domain-separated —
the secret half never leaves the client and works from any device
holding the master key) and publishes the public half to the server at
login. To share, the owner seals the file's plaintext name for the
recipient's public key (ephemeral X25519 + HKDF + ChaCha20-Poly1305);
the server stores only that opaque blob plus grant metadata (both
usernames, the server file id, write bit, expiry). The recipient
sees the shared file under its real name, download writes the server's
plaintext bytes as-is, and an upload to the same name replaces them
when (and only when) the grant allows writing — under the owner's
tier/quota.

A recipient must have logged in once with an updated client so their
share public key is published; sharing to an account that hasn't is
refused with that explanation.

The client also requires a server that supports the current sharing
protocol. Against an older server sharing is disabled and the client
says so, rather than sending packet kinds the old server would treat
as a protocol violation and drop the connection over.

## Tokens, daily decay, and account locks

Accounts may carry a token balance that the service charges daily for
storage. The client enforces the server's answers:

* **Balance below zero** → uploading (including shared write-replaces)
  is refused by the server; listing, downloading, and deleting keep
  working. The server's response is shown in the TUI.
* **Account locked by an administrator** → the account cannot log in at
  all: the server answers `account_locked` before any OTP check, live
  sessions are told the same and closed, and the client displays
  "This account is locked by admin."

Token balances, storage limits, and lock state are managed on the
service side; the client surfaces the relevant errors in the TUI.

## Security model (client view)

- **Transport** (`jnet`): Ed25519 server-key pinning, forward-secret
  X25519 sessions, ChaCha20-Poly1305 records with replay protection;
  non-`jnet` traffic is rejected at the handshake. Clients pin the
  server public key (`JCLOUD_SERVER_PUBKEY` as raw 64-hex chars or a
  file path, cached, or fetched from the
  `jcloud-server-data` repo); the pinned key is the identity.
- **Authentication**: OTP-only 256-bit secrets, TOTP SHA-1 6 digits /
  30s, **all** of the account's secrets checked, **4 steps behind
  through 4 ahead**, constant-time match. Signup checks username
  availability first (`username_check`), issues the OTP secret with no
  account yet (`signup_secret`, remembered on the connection), and the
  client sends `create_account` (`username\n<code>`) only once the
  code is filled in; the server verifies it against that secret and
  only creates the account on a correct code — a wrong code writes
  nothing. Account deletion
  (`delete_account`) requires login plus a correct OTP code checked
  server-side, and the client additionally requires typing the exact
  username. Per-IP/per-account OTP lockouts, throttling, packet caps,
  and blob-name validation are enforced by the service.
- **End-to-end encryption**: per-file random 256-bit key; the body is
  **AEGIS-256** under a per-revision content key (HKDF-SHA256 of the
  file key and the versioned header); the file key is **wrapped with a
  key derived from the user master key** (HKDF-SHA256 — the master key
  never encrypts data or the file key directly). The **master key is
  never sent**: the client hard-blocks any request containing the raw
  or base58 master key. The client-visible server file name is a
  fixed-length random 256-bit id (64 lowercase hex chars), globally
  unique and independent of account; the deterministic encrypted name
  (`name_nonce=SHA256(name)` + ChaCha20-Poly1305 under the master key)
  is stored in the server's id -> encrypted-name map, so the service
  can't read file names; the service is not involved in the key
  derivation.
- **Sharing** is the deliberate exception: a shared file is converted to
  one plaintext server-side blob (same manifest entry) so the service
  can serve it to the grantee; unshared files stay encrypted. Each
  account's X25519 share key pair is derived from its master key
  on-device (only the public key is published, at login); a share grant
  stores only the plaintext name sealed to the recipient (ephemeral
  X25519 + HKDF + ChaCha20-Poly1305), a write-access bit, and expiry.
  Grants expire, are revocable, and are checked server-side on every
  list/download/upload; revoking the last live grant re-encrypts the
  file.
