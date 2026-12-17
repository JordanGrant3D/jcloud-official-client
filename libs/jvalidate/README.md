# jvalidate — canonical input validators for Zig

One definition each for the string shapes jcloud accepts, built
on TypeHelper (`IsItA` validators + `DecodeType` splitters) so a
jcloud client and server can never drift apart: a username the
client accepts is exactly one the server accepts.

The jcloud rules are the defaults (`username`, `otpCode`, …);
where a limit is policy rather than shape, parametrized variants
let other projects reuse the same rules with their own limits.

| Validator | Rule |
|---|---|
| `username(s)` | 1–64 chars, letters/digits/`_`/`-` (no INI injection) |
| `usernameCapped(s, max_len)` | same shape, caller-supplied cap |
| `otpCode(s)` | exactly 6 ASCII digits |
| `otpCodeOfLen(s, len)` | exactly `len` ASCII digits |
| `blobName(s)` | non-empty, no NUL/CR/LF (a storage key, never a path) |
| `host(s)` | IPv4/IPv6 literal or hostname (numeric-dotted must be valid IPv4) |
| `parsePort(s) ?u16` | digits only, 0–65535 |
| `absolutePath(s)` | absolute filesystem path |
| `hexId(s, byte_len)` | exactly `2*byte_len` hex chars |
| `parseI64(s) ?i64` | strict signed decimal (`12x`, `""`, overflow → null) |

`IsItA` and `DecodeType` are re-exported for one-off shape checks
at call sites.

Requires Zig 0.17.1 and TypeHelper (the `IsItA` package). In this
repo: `../TypeHelper`; if you vendor jvalidate elsewhere, point
its `IsItA` dependency at your TypeHelper copy.

## Adding jvalidate to your project

```zig
// build.zig.zon
.dependencies = .{ .jvalidate = .{ .path = "../jvalidate" } },
// build.zig
const dep = b.dependency("jvalidate", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("jvalidate", dep.module("jvalidate"));
```

(Inside the jcloud repo the path is `../libs/jvalidate`.)

## Usage

```zig
const std = @import("std");
const jvalidate = @import("jvalidate");

if (!jvalidate.username(name)) return error.InvalidUsername;
if (!jvalidate.otpCode(code)) return error.InvalidCode;
const port = jvalidate.parsePort("9000") orelse return error.InvalidPort;
// Other projects with different limits:
if (!jvalidate.usernameCapped(name, 32)) return error.InvalidUsername;
if (!jvalidate.otpCodeOfLen(code, 8)) return error.InvalidCode;
```

## Tests

```
zig build test
```

## License

MIT (see LICENSE).
