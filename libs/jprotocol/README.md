# jprotocol — the jcloud wire protocol (v2) for Zig

The shared contract between a jcloud client and server, packaged
so other projects can implement compatible clients or servers.
Transport-agnostic: packets travel inside the encrypted `jnet`
stream (see the `jnetworking` package); this library deals only
in whole packets and the cryptography around them.

## Wire format

```
[kind:1][protocol_version:2 BE][payload ...]
```

* `PROTOCOL_VERSION = 2`. A mismatched version, unknown kind, or
  short frame on decode is a (fatal) protocol error.
* Authentication success payloads (`login`, `authenticate_account`,
  `create_account`) start with `[tier: u32 LE]`. Current servers
  append `[features: u32 LE]` (see `AUTH_FEATURE_SHARING`); legacy
  servers send only the 4-byte tier, which clients treat as
  `features = 0` via `authPayloadFeatures()`. Clients must not send
  sharing packet kinds unless the feature bit was advertised, because
  older servers close the connection on unknown kinds.
* `Kind` — `nil`, `success`, `failure`, `setup_totp`,
  `fatal_error`, `create_account`, `totp_secret`,
  `authenticate_account`, `login`, `req_data`, `send_data`,
  `data`, `list`, `list_response`, `get_size`,
  `get_size_response`, `rm`, `otp_remove`, `otp_list`,
  `otp_list_response`, `otp_timeout`, `server_overloaded`,
  `queue_ping`, `queued`, `get_id`, `tier_info`,
  `settings_updated`, `data_size` (server announces a blob's exact
  stored size as LE64 at the start of every `req_data` transfer),
  `username_check`, `signup_secret`, `signup_confirm` (deferred
  signup: availability pre-flight, then a connection-held OTP
  secret completed by `create_account` carrying `username\n<code>`
  within 5 seconds of the `signup_confirm` submit signal),
  `delete_account` (authenticated; OTP-verified self-deletion),
  `share_key` / `share_key_request` / `share_key_response` (publish
  and fetch an account's X25519 share public key), `share_add` /
  `share_revoke` / `share_list` / `share_list_response` /
  `share_shared_list` / `share_shared_list_response` /
  `share_wrapped` (share grants), `file_header` / `file_perms` /
  `file_perms_set` (blob header peek and per-file permission levels),
  and `account_locked` (server → client: the account is locked by an
  administrator; sent instead of a login result, and pushed to a live
  session when the lock lands).

## Cryptography

* **Base58** (`base58Encode`/`base58Decode`) — presentation form
  for 256-bit secrets (OTP secrets, master keys).
* **At-rest symmetric** (`encryptS`/`decryptS`) — ChaCha20-Poly1305
  with a 3-byte validity prefix, for data that must stay
  confidential *on the server* (blob names, server-side OTP
  secrets).
* **End-to-end file encryption** (`encryptFile`/`decryptFile`) —
  per-file random AEGIS-256 key, wrapped with the user's 256-bit
  master key (which never leaves the client):

  ```
  blob = [file_nonce:32][wrapped_file_key:48][ciphertext + 16-byte tag]
  ```

  Streaming variants (`FileEncryptor`/`FileDecryptor`) process
  caller-sized chunks with constant memory and produce
  byte-identical blobs, so arbitrarily large files never need to
  be held in memory. Note the decryptor releases plaintext before
  the final tag is verified — only trust it after `finish`
  succeeds (e.g. temp file + rename).
* **Sharing** — every file carries required `Permissions`
  (`read: u8`, `write: u8`, invariant `read >= write`). A
  `ShareGrant` is either **levels mode** (the grantee's own u8
  read/write pair, same invariant, checked against the file's
  levels by `allowsRead`/`allowsWrite`) or **simple mode** (no
  levels; membership plus one `write_access` bool), and always
  carries an expiry (`expires_at_s`, 0 = never; expired grants
  allow nothing). To let a recipient decrypt, each account derives
  an X25519 pair from its master key (`deriveShareKeyPair`,
  HKDF-SHA256 — only the public key is ever sent anywhere); the
  owner extracts the file key from the blob header
  (`fileKeyFromHeader`) and seals `file_key || plain_name` for the
  recipient (`wrapFileKeyFor` / `unwrapFileKeyFor`: ephemeral
  X25519 + HKDF + ChaCha20-Poly1305). Grantees decrypt bodies with
  that file key via `FileDecryptor.initWithFileKey`; a shared write
  uses `FileEncryptor.initWithFileKey`, which keeps the sealed file
  key but bumps the header's content version, deriving a fresh body
  key/nonce for every revision (no AEGIS key/nonce reuse).
  `validSharedReplaceHeader` pins that invariant (the server checks
  it too). Blob headers are versioned: v2 (`wrap prefix | magic |
  version | sealed key`) is current, legacy v1 headers still decrypt
  but cannot be share-rewritten. Wire/storage codecs: `encodeShareAdd` /
  `decodeShareAdd`, `formatShareRecord` / `parseShareRecord`,
  `ShareListEntry.format` / `parse`.
* **Tokens** — `tokenDecayPerDay(effective_limit_bytes)` is the
  server's daily charge: 1 token per whole GiB of effective limit,
  rounded up (0 for a zero limit). Balances may go negative;
  negative locks pushing, an admin override unlocks it, and a
  separate admin lock refuses login entirely (`account_locked`).

Requires Zig 0.17.1. No dependencies, no libc needed.

## Adding jprotocol to your project

```zig
// build.zig.zon
.dependencies = .{ .jprotocol = .{ .path = "../jprotocol" } },
// build.zig
const dep = b.dependency("jprotocol", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("jprotocol", dep.module("jprotocol"));
```

(Inside the jcloud repo the path is `../libs/jprotocol`.)

## Usage

```zig
const std = @import("std");
const jp = @import("jprotocol");

// Packet codec
var pkt = jp.Packet{ .kind = .login, .rawData = @constCast("alice") };
const wire = try pkt.encode(allocator);
defer allocator.free(wire);

var decoded = jp.Packet{ .kind = .nil, .rawData = &.{} };
try decoded.decode(allocator, wire);
defer allocator.free(decoded.rawData);

// End-to-end file blob (master key stays client-side)
const blob = try jp.encryptFile(allocator, io, master_key, plaintext, file_id, file_nonce);
defer allocator.free(blob);
const back = try jp.decryptFile(allocator, master_key, blob);
defer allocator.free(back);

// Streaming equivalent (bounded memory, identical blob):
var enc = jp.FileEncryptor.init(master_key, file_id, file_nonce);
// send enc.header first, then enc.encrypt(out, chunk) per chunk,
// then a final enc.finish(out, &tag) + tag.
```

## Tests

```
zig build test
```

## License

MIT (see LICENSE).
