# jtotp — TOTP/HOTP codes (RFC 4226 / RFC 6238) for Zig

Generate and verify the 6-digit time-based codes authenticator
apps (Google Authenticator, Duo Mobile, Aegis, …) accept, and
build the `otpauth://totp/` URIs they scan to enroll a secret.

* `generate(cfg, io)` / `generateAt(cfg, unix_seconds)` — the code
  for now / for a caller-controlled time.
* `verify(cfg, code, io, window)` / `verifyAt(...)` — constant-time
  check accepting the current step ± `window` steps (window 1 is
  the usual previous/current/next clock-skew tolerance).
* `hotp(secret, algorithm, counter, digits)` — raw RFC 4226.
* `Config.fromBase32` / `base32Decode` / `base32Encode` — the
  base32 secret form authenticator apps present.
* `generateTotpSecret(alloc, io)` — a fresh 160-bit secret, base32.
* `otpauthUri(alloc, cfg, label, issuer)` — enrollment URI.

`Config` defaults match authenticator apps: SHA-1, 6 digits,
30-second period. SHA-256/SHA-512 and other sizes/periods are
supported. Verified against the RFC 4226/6238 test vectors.

Requires Zig 0.17.1. No dependencies, no libc needed.

## Adding jtotp to your project

```zig
// build.zig.zon
.dependencies = .{ .jtotp = .{ .path = "../jtotp" } },
// build.zig
const dep = b.dependency("jtotp", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("jtotp", dep.module("jtotp"));
```

(Inside the jcloud repo the path is `../libs/jtotp`.)

## Usage

```zig
const std = @import("std");
const jtotp = @import("jtotp");

// Enroll: secret issued as base32 (authenticator-app form).
const cfg = try jtotp.Config.fromBase32(allocator, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
defer allocator.free(cfg.secret);
const uri = try jtotp.otpauthUri(allocator, cfg, "My App:alice", "My App");
defer allocator.free(uri); // show this QR/URI once, at enrollment

// Per login attempt (6-digit code from the user):
if (jtotp.verify(cfg, user_code, io, 1)) { /* accept */ }
```

## Tests

```
zig build test
```

## License

MIT (see LICENSE).
