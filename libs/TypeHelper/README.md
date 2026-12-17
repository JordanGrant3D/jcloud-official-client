# IsItA + DecodeType

One Zig package, **two modules**:

- **`IsItA`** — boolean format validators. *"Is it a …?"*
- **`DecodeType`** — the same formats, split into structured parts.
  *"Is it a …, and if so, what are its pieces?"*

```zig
const IsItA = @import("IsItA");
const DecodeType = @import("DecodeType");

if (IsItA.emailAddr(input)) { /* a valid email address */ }
if (IsItA.username(input)) { /* letters/digits/`_`/`-` only */ }

if (DecodeType.emailAddr(input)) |mail| {
    // mail.local  == "first.last+tag"
    // mail.domain == "sub.example.co.uk"
    // mail.tld    == "uk"
}
if (DecodeType.website(input)) |site| {
    // site.scheme == "https", site.host == "example.com"
    // site.port   == 8080,    site.path == "/p", site.query == "q=…"
}
```

- **65 validators + 25 decoders** — emails, IPs, URLs/websites, UUIDs,
  semver, dates, credit cards, IBANs, JSON, encodings, case styles, and
  more (full lists below).
- **Zero dependencies, zero allocation.** `IsItA` is the single file
  `src/IsItA.zig`; `DecodeType` (`src/DecodeType.zig`) only uses `std`
  plus the `IsItA` module for validation. Decoded structs borrow slices
  of the input string — no allocator is ever needed.
- Requires **Zig 0.17.1**.

## Installation

### As a package dependency (Zig package manager)

From your project root, add this package as a dependency in
`build.zig.zon`:

```zig
.{
    .dependencies = .{
        .IsItA = .{ .path = "../TypeHelper" },
    },
}
```

(or `zig fetch --save=IsItA <url>` once it is published), then wire
either or both modules into your executable in `build.zig`:

```zig
const dep = b.dependency("IsItA", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("IsItA", dep.module("IsItA"));
exe.root_module.addImport("DecodeType", dep.module("DecodeType"));
```

Taking the `DecodeType` module automatically brings its dependency on
the `IsItA` module along, so importing `DecodeType` alone works too.

### As single files (the drop-in way)

Copy `src/IsItA.zig` next to your code and import it by path — no build
changes needed:

```zig
const IsItA = @import("IsItA.zig");
```

`DecodeType` works the same way, except it imports the module named
`"IsItA"` for validation, so copy both files and make sure your build
maps that module name to `IsItA.zig` (the package-dependency way above
does this for you).

## `IsItA` — "is it a …?"

Every validator takes a `[]const u8` and returns `bool`, e.g.
`IsItA.emailAddr(s)`. The short noun-style names are the primary API;
the older `is*` spellings are kept as aliases of the same functions, so
`IsItA.isEmail(s)` and `IsItA.emailAddr(s)` are interchangeable.

### Conventions

Every validator follows the same rules unless its documentation says
otherwise:

- **No trimming.** Leading/trailing whitespace makes the result `false`;
  the string is examined exactly as given.
- **Empty string is `false`** for every function except `empty`/`blank`
  (also spelled `isEmpty`/`isBlank`).
- **ASCII-oriented.** Checks work on ASCII syntax; non-ASCII bytes are
  rejected. The exceptions are `utf8`, and the contents of strings
  inside `json`.
- **Format only.** `url` does not fetch anything, `creditCard` checks
  the Luhn checksum but not the issuer, `countryCode` checks shape
  (2–3 uppercase letters) but not membership in ISO 3166, `path` does
  not touch the filesystem, and so on.
- A few functions ignore *internal* separators by design:
  `creditCard` (spaces/hyphens), `iban` (spaces), and `isbn`
  (hyphens/spaces).

### Functions

#### Network and web

- `emailAddr(s)` (alias `email`) — email addr-spec (no display name);
  domain must be a domain name or a bracketed IP literal like
  `[192.0.2.1]`.
- `url(s)` (alias `website`) — URL with scheme and `://` authority; host
  name, IPv4, or bracketed IPv6.
- `httpUrl(s)` — like `url`, but the scheme must be `http`/`https`.
- `ipv4(s)` — dotted-quad IPv4 (leading zeros in octets rejected).
- `ipv6(s)` — IPv6, including `::` compression and embedded IPv4 tails.
- `ip(s)` — IPv4 or IPv6.
- `macAddress(s)` — six hex pairs separated by `:` or `-`.
- `hostname(s)` — host name (labels 1–63 chars, optional trailing dot).
- `domain(s)` — host name with a dot and an all-letter TLD of ≥ 2 chars.
- `port(s)` — digits only, value 0–65535.
- `mimeType(s)` — media type, e.g. `text/plain; charset=utf-8`.
- `jwt(s)` — three base64url segments separated by dots (structural
  only: not decoded, signature not verified).
- `percentEncoded(s)` — every `%` starts a valid `%XX` triplet.

#### Identifiers, codes, and case styles

- `uuid(s)` — canonical RFC 9562 UUID (nil/max UUIDs also pass).
- `uuidV4(s)` — version-4 UUID.
- `semver(s)` — SemVer 2.0.0 version, e.g. `1.2.3-beta.1+build`.
- `version(s)` — dotted numeric version with ≥ 2 parts, e.g. `1.2.3`.
- `slug(s)` — lowercase words joined by single hyphens.
- `kebabCase(s)` — like `slug` but either letter case.
- `snakeCase(s)` / `screamingSnakeCase(s)` — `hello_world` / `HELLO_WORLD`.
- `camelCase(s)` / `pascalCase(s)` — `helloWorld` / `HelloWorld`.
- `identifier(s)` — programming identifier (`A-Za-z_$` start).
- `username(s)` — one or more of letters (`a-z`, `A-Z`), digits
  (`0-9`), `_`, and `-` only. No spaces, no dots, no other specials.
- `hexColor(s)` — `#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`.
- `creditCard(s)` — 13–19 digits (spaces/hyphens ignored) passing Luhn.
- `iban(s)` — IBAN (spaces ignored) passing the mod-97 checksum.
- `isbn(s)` — ISBN-10 or ISBN-13 (hyphens/spaces ignored), checksum valid.
- `ssn(s)` — US SSN `123456789` / `123-45-6789`, rejecting invalid groups.
- `usZipCode(s)` — `12345` or `12345-6789`.
- `phoneNumber(s)` — E.164: `+` then 7–15 digits, first digit non-zero.
- `currencyCode(s)` — shape of ISO 4217: 3 uppercase letters.
- `countryCode(s)` — shape of ISO 3166: 2 or 3 uppercase letters.
- `languageCode(s)` — simplified BCP 47 tag, e.g. `en`, `en-US`, `zh-Hans-CN`.
- `md5(s)` / `sha1(s)` / `sha256(s)` / `sha512(s)` — hex digest of
  the right length (32 / 40 / 64 / 128 hex chars).

#### Strings, characters, and numbers

- `ascii(s)` — all bytes < 0x80.
- `printableAscii(s)` — all bytes in 0x20–0x7E.
- `alpha(s)` — ASCII letters only.
- `digits(s)` — digits `0-9` only.
- `alphanumeric(s)` — ASCII letters/digits only.
- `lowercase(s)` / `uppercase(s)` — at least one letter, all letters
  the same case (digits/punctuation allowed).
- `empty(s)` — `""`.
- `blank(s)` — empty or whitespace only.
- `binary(s)` — `0`/`1` only.
- `hex(s)` — hex digits only (any length).
- `integer(s)` — optional sign + digits.
- `decimal(s)` — decimal number with optional fraction/exponent
  (`.5` and `5.` both pass).
- `latitude(s)` / `longitude(s)` — decimal in -90..=90 / -180..=180.

#### Dates and times

- `date(s)` — ISO `YYYY-MM-DD` that exists on the calendar
  (leap days handled).
- `time(s)` — `HH:MM` with optional `:SS` and `.fraction`.
- `dateTime(s)` — date + `T`/`t`/space + time, optional zone
  (`Z`, `+HH`, `+HH:MM`, `+HHMM`, …).

#### Encodings and structured data

- `utf8(s)` — well-formed UTF-8.
- `base64(s)` — padded standard base64.
- `base64Url(s)` — base64url; padding optional.
- `base32(s)` — RFC 4648 base32 (uppercase, padded).
- `json(s)` — a complete JSON document per RFC 8259 (nesting depth
  limited to 512).

#### Paths

- `absolutePath(s)` — starts with `/`, a Windows drive (`C:\…`, `C:/…`),
  or a UNC prefix (`\\server\share`).
- `relativePath(s)` — non-empty, not absolute, no NUL byte.
- `path(s)` — non-empty, no NUL byte. (Shape only; nothing is checked
  against any real filesystem.)

## `DecodeType` — break it into pieces

Every decoder takes a `[]const u8` and returns a struct, or `null` when
the string is not a valid value of that type — validity is exactly the
matching `IsItA` check (`DecodeType.emailAddr(s) != null` iff
`IsItA.emailAddr(s)`). All slices in a returned struct point into the
input (no allocation, no trimming), so the input must outlive the
struct. Function names match `IsItA`'s short names; `email` is an alias
of `emailAddr`, and `website` is `url` plus a fallback for a bare domain
name like `www.example.com` (then `scheme` is `""`).

| Decoder | Returns | Fields |
| --- | --- | --- |
| `emailAddr(s)` / `email(s)` | `Email` | `address`/`email` (full), `local`/`localPart`, `domain`, `tld` (null for IP literals), `isIpLiteral` |
| `url(s)` / `website(s)` / `httpUrl(s)` | `Url` | `url` (full), `scheme` (`""` for a bare-domain `website`), `userinfo`, `username`, `password`, `host` (IPv6 brackets removed), `domain`, `tld`, `isIpv6`, `port`, `path`, `query`, `fragment` |
| `domain(s)` | `Domain` | `host` (full, trailing dot removed), `domain` (last two labels), `subdomain` (nullable), `tld`, `labelCount` |
| `hostname(s)` | `Hostname` | `host`, `tld` (nullable), `labelCount` |
| `ipv4(s)` | `Ipv4` | `address`, `octets` (`[4]u8`) |
| `ipv6(s)` | `Ipv6` | `address`, `groups` (`[8]u16`, `::`/IPv4 tails expanded) |
| `ip(s)` | `Ip` | `address`, `version` (`.v4` / `.v6`), `ipv4`, `ipv6` |
| `macAddress(s)` | `MacAddress` | `address`, `octets` (`[6]u8`), `separator` |
| `port(s)` | `Port` | `text`, `value` (`u16`) |
| `date(s)` | `Date` | `text`, `year`, `month`, `day` |
| `time(s)` | `Time` | `text`, `hour`, `minute`, `second`, `hasSeconds`, `fraction` |
| `dateTime(s)` | `DateTime` | `text`, `date`, `time`, `zone` (raw, nullable), `separator` |
| `semver(s)` | `Semver` | `text`, `major`, `minor`, `patch` (nullable `u64`), `prerelease`, `build` |
| `uuid(s)` | `Uuid` | `text`, `groups` (`[5][]const u8`), `version`, `variant`, `isNil`, `isMax` |
| `hexColor(s)` | `HexColor` | `text`, `r`, `g`, `b`, `a`, `hasAlpha` |
| `mimeType(s)` | `MimeType` | `text`, `type`, `subtype`, `parameters` (raw, nullable) |
| `jwt(s)` | `Jwt` | `text`, `header`, `payload`, `signature` (segments, still encoded) |
| `phoneNumber(s)` | `PhoneNumber` | `text`, `digits` (without `+`), `digitCount` |
| `integer(s)` | `Integer` | `text`, `value` (nullable `i128`) |
| `decimal(s)` / `latitude(s)` / `longitude(s)` | `Decimal` | `text`, `value` (nullable `f64`), `hasFraction`, `hasExponent` |
| `username(s)` | `Username` | `text`/`name` (the same slice; nothing further to split) |

Notes:

- Absent optional parts are `null` (`port`, `query`, `tld`, …), except
  `Url.path`, which is `""` when the URL has no path.
- `Domain.domain` is a plain last-two-labels split (no public-suffix
  list), so in `www.example.co.uk` it is `co.uk` and the subdomain is
  `www.example`; use `host` for the full name.
- Numeric fields that can overflow (`Semver.major`, `Integer.value`,
  `Decimal.value`) are nullable and are `null` only when the valid
  literal does not fit — the surrounding struct still succeeds.
- This is *splitting*, not transcoding: base64/JWT payloads stay
  encoded, and nothing touches the network or filesystem.

## Development

```sh
zig build test     # run the test suites (src/IsItA.zig and src/DecodeType.zig)
zig build example  # run examples/main.zig, which uses both modules
zig test src/IsItA.zig   # IsItA's tests alone, no build.zig needed
```

## License

MIT — see `LICENSE`.
