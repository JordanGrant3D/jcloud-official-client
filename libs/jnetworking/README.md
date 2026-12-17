# jnet — high-level authenticated TCP networking for Zig

A small Zig library that makes client/server communication over TCP feel
like calling functions: connect with a pinned server key, then send and
receive whole messages or stream files. Every connection is authenticated
and encrypted from the first byte.

- **Transport:** TCP (`std.Io.net`)
- **Auth:** the client pins the server's Ed25519 public key; the server
  proves possession of the matching private key during the handshake
- **Encryption:** forward-secret X25519 session keys, HKDF-SHA256 key
  derivation bound to the handshake transcript, ChaCha20-Poly1305 records
  with replay/reordering protection
- **Zero dependencies:** pure Zig standard library (Zig 0.17.x)

## Quick start

### Server

```zig
const std = @import("std");
const jnet = @import("jnet");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();

    // Generate (or load) the server identity. Share `public_key` with
    // every client — it is not secret. Keep the private key on the server.
    const identity = try jnet.Identity.loadOrCreate(io, alloc, std.Io.Dir.cwd(), "server.seed");
    std.debug.print("server public key: {s}\n", .{identity.publicKeyHex()});

    var server = try jnet.Server.listenOn(io, alloc, "127.0.0.1:9000", identity);
    defer server.deinit();

    var dummy: u8 = 0;
    try server.serveThreaded(&dummy, jnet.echoHandler); // handles clients forever
}
```

### Client

```zig
const std = @import("std");
const jnet = @import("jnet");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();

    // The key the server printed above. The client refuses to talk to any
    // other server, even one with a valid handshake of its own.
    const server_pub = try jnet.parsePublicKeyHex("...64 hex chars...");

    var conn = try jnet.connect(io, alloc, "127.0.0.1:9000", server_pub);
    defer conn.deinit();

    try conn.sendMessage("hello server");          // any binary payload
    const reply = try conn.recvMessage(alloc);     // caller frees
    defer alloc.free(reply);

    try conn.sendFile(io, std.Io.Dir.cwd(), "report.pdf");  // streamed + hash-verified
    conn.close();                                     // graceful close_notify
}
```

Or the shortest possible client — one round-trip:

```zig
const reply = try jnet.request(io, alloc, "127.0.0.1:9000", server_pub, "ping");
defer alloc.free(reply);
```

## Identities and key pinning

The server owns an Ed25519 key pair (`jnet.Identity`):

- `identity.public_key` — 32 bytes, published to all clients (hex form via
  `identity.publicKeyHex()`), used by clients as the pin.
- `identity.secret_seed` — the private key material. It never leaves the
  server and never crosses the wire. Persist it with `saveSecretFile`
  (created with `0600` permissions on POSIX) or manage the seed yourself
  with `Identity.fromSeed`.

The client only accepts a connection if the server presents **exactly**
the pinned public key *and* signs the handshake transcript with the
matching private key (verified under the pinned key). An impostor without
the private key — or a man-in-the-middle swapping key-exchange keys — is
rejected before any application data flows. `Identity.fingerprintHex(pub)`
gives a SHA-256 fingerprint for out-of-band key comparison.

## API at a glance

### Client

| Function | Description |
|---|---|
| `jnet.connect(io, alloc, "host:port", pub)` | Connect + verify pin (literal IPs, `[v6]:port`, `localhost`, `:port` for listen) |
| `jnet.connectTo(io, alloc, ip_address, pub)` | Same, with a pre-resolved `std.Io.net.IpAddress` |
| `jnet.request(io, alloc, addr, pub, payload)` | Connect, one message out, one reply back, close |

### Server

| Function | Description |
|---|---|
| `jnet.Server.listenOn(io, alloc, "127.0.0.1:9000", identity)` | Listen by address text (port `0` = ephemeral; read `server.port()`) |
| `jnet.Server.listen(io, alloc, ip, identity)` | Listen on a resolved address |
| `server.serve(ctx, handler)` | Accept loop, one connection at a time |
| `server.serveThreaded(ctx, handler)` | Accept loop, one OS thread per connection |
| `server.stop()` | Wake a blocked accept and end the loop (callable from a handler or another thread) |
| `server.accept()` | Accept + handshake a single connection manually |
| `jnet.echoHandler` | Ready-made handler that echoes every message |

Handlers have the signature `fn (*anyopaque, *jnet.Conn) anyerror!void`.
Failed handshakes (port scans, wrong-key probes, garbage) are logged and
skipped — they never take the server down. For `serveThreaded`, the
context must be thread-safe.

### Connection (`jnet.Conn`)

| Method | Description |
|---|---|
| `sendMessage(bytes)` / `recvMessage(alloc)` | Whole-message semantics, binary-safe, up to 8 MiB |
| `call(alloc, payload)` | Send one message, receive one reply |
| `writeAll(bytes)` / `read(buf)` / `readExact(buf)` | Reliable byte-stream semantics (like a TLS socket) |
| `ping()` | Encrypted ping; the peer answers pong automatically |
| `sendFile(io, dir, path)` | Send a file (header + stream + SHA-256 trailer) |
| `sendFileBytes(name, data)` | Send in-memory bytes as a file |
| `recvFile(io, dir)` / `recvFileTo(io, dir, path)` | Receive + verify; bad names and hash mismatches are rejected (file deleted) |
| `close()` / `deinit()` | Graceful encrypted close / free resources |

A `Conn` is safe to share between threads: sends are serialised (messages
never interleave) and receives are serialised. For file transfers, one
thread should be the only sender on that connection at a time.

## Protocol and security design

The wire protocol is a TLS-style handshake + record layer designed for
this library (not a reimplementation of RFC 8446 — Zig's standard library
ships a TLS *client* only, and this library needs a server with key
pinning). It provides the guarantees TLS does:

1. **ClientHello:** client random (32 B) + ephemeral X25519 public key.
2. **ServerHello:** server random + ephemeral X25519 public key + the
   server's Ed25519 identity public key + an Ed25519 signature over
   `labelSpace ‖ clientRandom ‖ serverRandom ‖ clientEphemeral ‖
   serverEphemeral ‖ identityKey`. The client checks the identity key
   against its pin, then verifies the signature under the pinned key.
3. **Key derivation:** `shared = X25519(...)`, transcript =
   `SHA256(label ‖ all of the above)`, master key via HKDF-SHA256 with the
   transcript as salt, then separate client→server / server→client keys.
   Ephemeral keys are discarded — sessions have forward secrecy.
4. **Finished:** both sides exchange HMAC-SHA256 MACs over the transcript
   under the master key, proving both derived the same keys from the same
   handshake. Any tampered handshake field changes every derived key.
5. **Records:** `length(4BE) ‖ kind(1) ‖ ChaCha20-Poly1305(payload)`
   with the sequence number in the nonce and `(kind, seq, length)` as
   associated data. Records cannot be replayed, reordered, reflected, or
   altered without failing authentication. Max 16 KiB plaintext per
   record, like TLS.

File transfers layer on top: a header message (magic, size, plain file
name), the file bytes as a stream, and a trailing SHA-256 message. The
receiver validates the name (no paths, no `..`), verifies the hash, and
deletes the file on mismatch.

### Limitations — read before relying on this in adversarial networks

- This is a **custom protocol**, not interoperable with TLS stacks
  (OpenSSL, browsers, `curl`). It implements the same security properties
  with standard primitives, but it has not had a public audit the way TLS
  implementations have.
- **Server authentication only.** The public key is public by design, so
  *anyone* can connect to the server; there is no client authentication.
  (Mutual authentication can be added later by extending the handshake.)
- Blocking reads/writes have **no application timeouts** (the threaded
  `Io` backend cannot time out a connect); run operations on threads you
  can abandon, or wrap sockets yourself, if you need deadlines.
- Address text supports literal IPs and `localhost`; resolve other host
  names yourself and use `connectTo` / `Server.listen`.
- No rate limiting or handshake throttling: a hostile peer can make the
  server do handshake work (Ed25519 verify + X25519) per connection.

## Running the demo and examples

```sh
zig build run            # self-contained loopback demo (echo + file, wrong-key rejection)
zig build test           # 45 tests (see below)

zig build run-echo-server  -- 127.0.0.1:9000 server.seed   # prints PUBLIC_KEY=...
zig build run-echo-client  -- 127.0.0.1:9000 <PUBLIC_KEY> hello there

zig build run-file-server  -- 127.0.0.1:9000 server.seed zig-out/inbox
zig build run-file-client  -- 127.0.0.1:9000 <PUBLIC_KEY> ./big.iso
```

Install artifacts with `zig build` (binaries land in `zig-out/bin/`).

## Tests

`zig build test` runs the full suite (45 tests):

- **Keys:** deterministic derivation, sign/verify, tamper/wrong-key
  rejection, hex parsing strictness, seed file persistence.
- **Crypto core:** transcript binding, directional key derivation,
  Finished MACs, record seal/open across wrong key/sequence/kind/
  direction/tampering, replay resistance.
- **Handshake attacks (raw-socket fake servers):** wrong pin, impostor
  identity, signing with another key while presenting the pinned key,
  ephemeral-key substitution after signing, corrupted signatures, garbage
  bytes.
- **Data plane:** empty/binary/2 MiB messages, 300-message ordering with
  interleaved pings, multi-megabyte streams with tiny reads, concurrent
  senders (no interleaving), oversized-message handling, graceful vs
  abrupt close, truncated records.
- **Files:** byte-exact binary and empty transfers, path-traversal
  rejection, SHA-256 trailer mismatch (file deleted), rename-on-receive.
- **Servers:** serial and threaded serve loops, `stop()` wakeup,
  resilience to garbage traffic and wrong-key probes.
- **MITM proxy:** a forwarding proxy that flips one ciphertext byte in
  transit — the record must fail authentication.

## Project layout

```
build.zig / build.zig.zon   package + demo/example/test build steps
src/jnet.zig                public API root (re-exports everything)
src/identity.zig            Ed25519 server identity, hex keys, seed files
src/crypto.zig              transcript, HKDF session keys, AEAD records (pure, unit-tested)
src/conn.zig                Conn: handshake, records, messages, streams, files
src/server.zig              listener, serve/serveThreaded loops, echo handler
src/client.zig              connect / connectTo / request
src/addr.zig                "host:port" parsing
src/integration_tests.zig   end-to-end socket tests (incl. MITM impostors)
src/main.zig                `zig build run` loopback demo
examples/                    echo-server, echo-client, file-server, file-client
```

## Adding jnet to your project

Reference this package from your `build.zig.zon`:

```zig
.dependencies = .{
    .jnetworking = .{ .path = "../jnetworking" }, // or a git url + hash
},
```

then import the module named `jnet` in your build (the library module is
added with `b.addModule("jnet", ...)` in this repo's `build.zig`) and use
`const jnet = @import("jnet");` in your code. Your `main` should take
`std.process.Init` to get an allocator and an `Io` instance:

```zig
pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();
    // ...
}
```

In tests, use `std.testing.io` and `std.testing.allocator` the same way.
