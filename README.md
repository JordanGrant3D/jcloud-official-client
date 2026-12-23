# jcloud client

The **jcloud** client: a website-style desktop GUI for an end-to-end
encrypted file service, with a full-screen terminal UI as a fallback.
It speaks a custom binary protocol (v2) over the **`jnet`** transport
(Ed25519-pinned handshake, forward-secret X25519 session keys,
ChaCha20-Poly1305 records) with **OTP-only** authentication (no
passwords). The service can't read your files, file names, or master
key — except files you explicitly share, which are stored as a plaintext
copy until the last share is revoked. The client runs on **Linux**,
**macOS**, and **Windows** and is written in **Zig**.

The GUI is an HTML/CSS/JS front end rendered by **Ultralight**
(WebKit), driven from Zig through a JSON component bridge. The same
screens are also rendered in the terminal by the `tui` backend.

This repository contains only the client (`client/`) and the
standalone Zig libraries it uses (`libs/`).

## Build

Requires **Zig 0.17.1** (see `.zigversion`) and `libc`. The transport
and crypto are pure Zig standard library — no OpenSSL or other system
libraries.

```
cd client && zig build -Doptimize=ReleaseSafe     # -> client/zig-out/bin/client (GUI)
cd client && zig build                            # debug build (client + client-tui)
cd client && zig build test                       # unit tests (core + TUI)
cd client && zig build release                    # cross-build all release binaries
```

`zig build` produces two binaries on the host: `client` (the
Ultralight GUI) and `client-tui` (the terminal UI). On a cross target
(`-Dtarget=...`) only the terminal client is built, since the
Ultralight SDK is distributed as host binaries.

The GUI links the prebuilt Ultralight SDK from
`libs/ultralight-sdk/<platform>/` (headers in `include/`, engine
libraries and `resources/` per platform). The upstream renderer source
is vendored as the `libs/Ultralight` git submodule; the engine itself is
a proprietary binary distributed by [ultralig.ht](https://ultralig.ht),
so the SDK runtime files are not committed.

`zig build release` produces six binaries in `client/zig-out/bin/`:
macOS, Linux, and Windows, each for x86_64 and arm64
(`client-macos-x86_64`, `client-macos-arm64`, `client-linux-x86_64`,
`client-linux-arm64`, `client-windows-x86_64.exe`,
`client-windows-arm64.exe`).

The first build fetches the `tui` package (and its `tint`/`zigantic`
dependencies) from GitHub via `client/build.zig.zon`. **No prebuilt
binaries are committed; build on the target.**

### GitHub Releases

Pushing a version tag (for example `v1.0.0`) runs
`.github/workflows/release.yml`: GitHub Actions cross-builds all six
targets (macOS, Linux, and Windows on x86_64 and arm64) as terminal
clients (the Ultralight GUI needs the SDK for each target and is built
on the host), packages them
(`.tar.gz` for macOS/Linux, `.zip` for Windows) with `SHA256SUMS.txt`,
and publishes them to a GitHub Release. The workflow can also be run
manually with **Actions → Release → Run workflow** and a tag name.

### Automatic updates

Every time the client starts (except `--headless`), it checks GitHub
Releases for a newer version. When one exists, an update screen offers
**Yes — Update** and **Skip**. Updating downloads the asset for the current
OS and architecture (`jcloud-client-{linux|macos|windows}-{x86_64|arm64}`),
replaces the running executable, and closes the client. Start the client
again to run the new version. If the check fails or the latest release is
not newer, the client goes straight to the login screen.

### With Nix

The flake provides Zig 0.17.1 and packages the client (no system
packages needed):

```
nix build path:.             # -> result/bin/client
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
- `ultralight-sdk` — vendored Ultralight/AppCore SDK headers plus the
  per-platform engine libraries and resources (runtime files ignored by
  git).

`client/` contains the client executable: `main.zig` is a thin entry
point over `client.zig` (pinned connection management, local master-key
storage, protocol helpers, sharing, CLI parsing), `client_gui.zig` is
the HTML/Ultralight front end over that silent core, `client_tui.zig`
is the full-screen terminal UI (plus the built-in QR encoder in
`qr.zig`), and `web/` holds the GUI's HTML, CSS and JavaScript, which
are embedded into the binary at build time.

## Run

```
client                                   # GUI (fetches the published server address)
client HOST PORT                         # GUI against a specific server (positional)
client --host HOST --port PORT           # same, named flags
client-tui                               # terminal UI instead of the GUI
client --headless                        # render the login screen to stdout and exit (smoke test)
client --help                            # usage
client --version                         # version
```

At startup the client fetches the server's address from the published
`server_ip.txt` in the `jcloud-server-data` repo
(`https://raw.githubusercontent.com/JordanGrant3D/jcloud-server-data/refs/heads/main/server_ip.txt`).
A host given on the command line (`client HOST`, `--host HOST`)
overrides the fetched address. The GUI needs a desktop session; the
terminal UI (`client-tui`) needs an interactive terminal (stdin and
stdout must both be a TTY).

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
