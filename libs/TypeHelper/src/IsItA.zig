//! IsItA — a drop-in library of boolean format validators.
//!
//! Every public function takes a `[]const u8` and returns `bool`:
//! `IsItA.emailAddr(s)`, `IsItA.ipv4(s)`, and so on. The short noun-style
//! names are the primary API; the older `is*` spellings (`IsItA.isEmail`,
//! `IsItA.isIpv4`, …) are kept as aliases of exactly the same functions.
//!
//! The companion module `DecodeType` (src/DecodeType.zig) goes the other
//! way: instead of answering "is it a …?", it breaks a valid string down
//! into a struct, e.g. `DecodeType.emailAddr(s)` gives the local part and
//! domain of an email address.
//!
//! Conventions (apply to every function unless documented otherwise):
//! - No allocation, no trimming: leading/trailing whitespace makes the
//!   result `false` (arguments are examined exactly as given).
//! - The empty string is `false` for every validator except `isEmpty`
//!   and `isBlank`.
//! - Checks are ASCII-oriented unless stated (`isUtf8`, and the string
//!   contents inside `isJson`, are the exceptions).
//! - Checks are format-only: they do not test reachability, existence on
//!   disk, issuer allocation, or membership in a list (e.g.
//!   `isCountryCode` checks shape, not that the code is assigned).

const std = @import("std");

// ---------------------------------------------------------------------------
// Small character helpers (all private)
// ---------------------------------------------------------------------------

fn isDigit(c: u8) bool {
    return std.ascii.isDigit(c);
}

fn isAlphaByte(c: u8) bool {
    return std.ascii.isAlphabetic(c);
}

fn isUpper(c: u8) bool {
    return std.ascii.isUpper(c);
}

fn isLower(c: u8) bool {
    return std.ascii.isLower(c);
}

fn isAlnum(c: u8) bool {
    return std.ascii.isAlphanumeric(c);
}

fn isHexDigit(c: u8) bool {
    return std.ascii.isHex(c);
}

fn hexValue(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => 0,
    };
}

fn isAllDigits(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!isDigit(c)) return false;
    }
    return true;
}

/// Digits only, and no leading zero unless the value is exactly "0".
fn isNumericNoLeadingZero(s: []const u8) bool {
    if (!isAllDigits(s)) return false;
    if (s.len > 1 and s[0] == '0') return false;
    return true;
}

fn isHexOfLen(s: []const u8, len: usize) bool {
    if (s.len != len) return false;
    for (s) |c| {
        if (!isHexDigit(c)) return false;
    }
    return true;
}

/// Port value check shared by `isPort` and URL parsing: digits, 0..=65535.
fn isPortValue(s: []const u8) bool {
    if (s.len == 0) return false;
    var value: usize = 0;
    for (s) |c| {
        if (!isDigit(c)) return false;
        value = value * 10 + (c - '0');
        if (value > 65535) return false;
    }
    return true;
}

fn stripTrailingDot(s: []const u8) []const u8 {
    if (s.len > 0 and s[s.len - 1] == '.') return s[0 .. s.len - 1];
    return s;
}

// ---------------------------------------------------------------------------
// Strings and characters
// ---------------------------------------------------------------------------

/// True iff the string is empty (`""`).
pub fn isEmpty(s: []const u8) bool {
    return s.len == 0;
}

/// True iff the string is empty or contains only whitespace.
pub fn isBlank(s: []const u8) bool {
    for (s) |c| {
        if (!std.ascii.isWhitespace(c)) return false;
    }
    return true;
}

/// True iff every byte is ASCII (< 0x80) and the string is non-empty.
pub fn isAscii(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (c >= 0x80) return false;
    }
    return true;
}

/// True iff every byte is printable ASCII (0x20..0x7E) and non-empty.
pub fn isPrintableAscii(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (c < 0x20 or c > 0x7e) return false;
    }
    return true;
}

/// True iff every character is an ASCII letter (A-Z, a-z), non-empty.
pub fn isAlpha(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!isAlphaByte(c)) return false;
    }
    return true;
}

/// True iff every character is a digit (0-9), non-empty.
pub fn isDigits(s: []const u8) bool {
    return isAllDigits(s);
}

/// True iff every character is an ASCII letter or digit, non-empty.
pub fn isAlphanumeric(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!isAlnum(c)) return false;
    }
    return true;
}

/// True iff the string contains at least one ASCII letter, no uppercase
/// ASCII letter, and no non-ASCII byte. Digits/punctuation/spaces allowed.
pub fn isLowercase(s: []const u8) bool {
    var has_letter = false;
    for (s) |c| {
        if (c >= 0x80 or isUpper(c)) return false;
        if (isLower(c)) has_letter = true;
    }
    return has_letter;
}

/// True iff the string contains at least one ASCII letter, no lowercase
/// ASCII letter, and no non-ASCII byte. Digits/punctuation/spaces allowed.
pub fn isUppercase(s: []const u8) bool {
    var has_letter = false;
    for (s) |c| {
        if (c >= 0x80 or isLower(c)) return false;
        if (isUpper(c)) has_letter = true;
    }
    return has_letter;
}

/// True iff every character is `0` or `1`, non-empty.
pub fn isBinary(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (c != '0' and c != '1') return false;
    }
    return true;
}

/// True iff every character is a hex digit (0-9, a-f, A-F), non-empty.
/// Any length is accepted; see `isMd5`, `isSha256`, ... for fixed sizes.
pub fn isHex(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!isHexDigit(c)) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

/// True iff the string is an integer literal: optional `+`/`-` sign followed
/// by one or more digits. Format only — arbitrarily long values pass and
/// leading zeros are allowed.
pub fn isInteger(s: []const u8) bool {
    var i: usize = 0;
    if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
    if (i >= s.len) return false;
    for (s[i..]) |c| {
        if (!isDigit(c)) return false;
    }
    return true;
}

/// True iff the string is a decimal number: optional sign, digits with an
/// optional fractional part (`.5` and `5.` both pass), and an optional
/// exponent (`e`/`E`, optional sign, one or more digits).
pub fn isDecimal(s: []const u8) bool {
    var i: usize = 0;
    if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
    var int_digits: usize = 0;
    while (i < s.len and isDigit(s[i])) : (i += 1) {
        int_digits += 1;
    }
    var frac_digits: usize = 0;
    if (i < s.len and s[i] == '.') {
        i += 1;
        while (i < s.len and isDigit(s[i])) : (i += 1) {
            frac_digits += 1;
        }
    }
    if (int_digits == 0 and frac_digits == 0) return false;
    if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
        i += 1;
        if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
        const exp_start = i;
        while (i < s.len and isDigit(s[i])) : (i += 1) {}
        if (i == exp_start) return false;
    }
    return i == s.len;
}

/// True iff the string is a decimal number in the range -90..=90.
pub fn isLatitude(s: []const u8) bool {
    if (!isDecimal(s)) return false;
    const v = std.fmt.parseFloat(f64, s) catch return false;
    return v >= -90 and v <= 90;
}

/// True iff the string is a decimal number in the range -180..=180.
pub fn isLongitude(s: []const u8) bool {
    if (!isDecimal(s)) return false;
    const v = std.fmt.parseFloat(f64, s) catch return false;
    return v >= -180 and v <= 180;
}

// ---------------------------------------------------------------------------
// Network and web
// ---------------------------------------------------------------------------

/// True iff the string is a valid IPv4 address in dotted-quad form.
/// Octets with leading zeros (e.g. `010`) are rejected.
pub fn isIpv4(s: []const u8) bool {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        count += 1;
        if (count > 4) return false;
        if (part.len == 0 or part.len > 3) return false;
        if (part.len > 1 and part[0] == '0') return false;
        var value: usize = 0;
        for (part) |c| {
            if (!isDigit(c)) return false;
            value = value * 10 + (c - '0');
        }
        if (value > 255) return false;
    }
    return count == 4;
}

/// True iff the string is a valid IPv6 address, including `::` compression
/// and an embedded IPv4 tail (e.g. `::ffff:192.0.2.1`). Zone ids (`%eth0`)
/// are not accepted.
pub fn isIpv6(s: []const u8) bool {
    if (s.len < 2) return false;
    if (std.mem.indexOfScalar(u8, s, '%') != null) return false;
    var groups: usize = 0;
    var compressed = false;
    var i: usize = 0;
    if (s[0] == ':') {
        if (s[1] != ':') return false;
        compressed = true;
        i = 2;
        if (i == s.len) return true; // "::"
    }
    while (i < s.len) {
        const start = i;
        while (i < s.len and isHexDigit(s[i])) i += 1;
        const hex_len = i - start;
        if (i < s.len and s[i] == '.') {
            // Embedded IPv4 tail occupies the final two groups.
            if (!isIpv4(s[start..])) return false;
            groups += 2;
            break;
        }
        if (hex_len == 0 or hex_len > 4) return false;
        groups += 1;
        if (groups > 8) return false;
        if (i == s.len) break;
        if (s[i] != ':') return false;
        i += 1; // consume ':'
        if (i == s.len) return false; // trailing single ':'
        if (s[i] == ':') {
            if (compressed) return false;
            compressed = true;
            i += 1;
            if (i == s.len) break; // ends with "::"
        }
    }
    if (compressed) return groups <= 7;
    return groups == 8;
}

/// True iff the string is a valid IPv4 or IPv6 address.
pub fn isIp(s: []const u8) bool {
    return isIpv4(s) or isIpv6(s);
}

/// True iff the string is a host name: dot-separated labels of letters,
/// digits and hyphens (labels may not start or end with a hyphen), each
/// label 1..63 characters, total length at most 253. A single trailing
/// dot (fully-qualified form) is allowed.
pub fn isHostname(s: []const u8) bool {
    const h = stripTrailingDot(s);
    if (h.len == 0 or h.len > 253) return false;
    var it = std.mem.splitScalar(u8, h, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        if (!isAlnum(label[0]) or !isAlnum(label[label.len - 1])) return false;
        for (label) |c| {
            if (!isAlnum(c) and c != '-') return false;
        }
    }
    return true;
}

/// True iff the string is a domain name: a host name with at least one dot
/// whose final label (the TLD) is all letters and at least 2 characters.
pub fn isDomain(s: []const u8) bool {
    const h = stripTrailingDot(s);
    if (!isHostname(h)) return false;
    const last_dot = std.mem.lastIndexOfScalar(u8, h, '.') orelse return false;
    const tld = h[last_dot + 1 ..];
    if (tld.len < 2) return false;
    for (tld) |c| {
        if (!isAlphaByte(c)) return false;
    }
    return true;
}

fn isAtext(c: u8) bool {
    if (isAlnum(c)) return true;
    return switch (c) {
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~' => true,
        else => false,
    };
}

fn isDotAtom(s: []const u8) bool {
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        if (part.len == 0) return false;
        for (part) |c| {
            if (!isAtext(c)) return false;
        }
    }
    return true;
}

/// True iff the string is an email address (addr-spec only — no display
/// name or comments). The local part is a dot-atom (max 64 chars) or a
/// quoted string; the domain must be a domain name (see `isDomain`) or a
/// bracketed IP literal such as `[192.0.2.1]`. Total length max 254.
/// ASCII only.
pub fn isEmail(s: []const u8) bool {
    if (s.len == 0 or s.len > 254) return false;
    var domain_start: usize = undefined;
    if (s[0] == '"') {
        var i: usize = 1;
        var closed = false;
        while (i < s.len) {
            const c = s[i];
            if (c == '\\') {
                if (i + 1 >= s.len) return false;
                const escaped = s[i + 1];
                if (escaped < 0x20 or escaped >= 0x7f) return false;
                i += 2;
            } else if (c == '"') {
                closed = true;
                i += 1;
                break;
            } else if (c < 0x20 or c >= 0x7f) {
                return false;
            } else {
                i += 1;
            }
        }
        if (!closed or i >= s.len or s[i] != '@') return false;
        if (i > 64) return false; // local part including quotes
        domain_start = i + 1;
    } else {
        const at = std.mem.indexOfScalar(u8, s, '@') orelse return false;
        if (std.mem.indexOfScalarPos(u8, s, at + 1, '@') != null) return false;
        const local = s[0..at];
        if (local.len == 0 or local.len > 64) return false;
        if (!isDotAtom(local)) return false;
        domain_start = at + 1;
    }
    const domain_part = s[domain_start..];
    if (domain_part.len == 0 or domain_part.len > 255) return false;
    if (domain_part[0] == '[') {
        if (domain_part.len < 3 or domain_part[domain_part.len - 1] != ']') return false;
        return isIp(domain_part[1 .. domain_part.len - 1]);
    }
    return isDomain(domain_part);
}

fn isSchemeChar(c: u8, first: bool) bool {
    if (isAlphaByte(c)) return true;
    if (first) return false;
    return isDigit(c) or c == '+' or c == '-' or c == '.';
}

fn urlHostIsValid(host: []const u8) bool {
    if (!isHostname(host)) return false;
    // A dotted all-numeric host must be a real IPv4 address.
    var all_numeric_dotted = std.mem.indexOfScalar(u8, host, '.') != null;
    if (all_numeric_dotted) {
        for (host) |c| {
            if (!isDigit(c) and c != '.') {
                all_numeric_dotted = false;
                break;
            }
        }
    }
    if (all_numeric_dotted and !isIpv4(host)) return false;
    return true;
}

fn isUrlImpl(s: []const u8, http_only: bool) bool {
    const scheme_end = std.mem.indexOf(u8, s, "://") orelse return false;
    const scheme = s[0..scheme_end];
    if (scheme.len == 0) return false;
    for (scheme, 0..) |c, idx| {
        if (!isSchemeChar(c, idx == 0)) return false;
    }
    if (http_only) {
        if (!std.ascii.eqlIgnoreCase(scheme, "http") and
            !std.ascii.eqlIgnoreCase(scheme, "https"))
        {
            return false;
        }
    }
    for (s) |c| {
        if (c <= 0x20 or c >= 0x7f) return false;
        switch (c) {
            '"', '<', '>', '\\', '^', '`', '{', '|', '}' => return false,
            else => {},
        }
    }
    // Every '%' must be a percent-encoding triplet.
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '%') {
            if (i + 2 >= s.len) return false;
            if (!isHexDigit(s[i + 1]) or !isHexDigit(s[i + 2])) return false;
            i += 3;
        } else {
            i += 1;
        }
    }
    const rest = s[scheme_end + 3 ..];
    if (rest.len == 0) return false;
    var auth_end: usize = 0;
    while (auth_end < rest.len) : (auth_end += 1) {
        const c = rest[auth_end];
        if (c == '/' or c == '?' or c == '#') break;
    }
    const authority = rest[0..auth_end];
    if (authority.len == 0) return false;
    var hostport = authority;
    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
        const userinfo = authority[0..at];
        if (userinfo.len == 0) return false;
        for (userinfo) |c| {
            const ok = isAlnum(c) or c == '-' or c == '.' or c == '_' or c == '~' or
                c == '%' or c == '!' or c == '$' or c == '&' or c == '\'' or
                c == '(' or c == ')' or c == '*' or c == '+' or c == ',' or
                c == ';' or c == '=' or c == ':';
            if (!ok) return false;
        }
        hostport = authority[at + 1 ..];
        if (hostport.len == 0) return false;
    }
    if (hostport[0] == '[') {
        const close = std.mem.indexOfScalar(u8, hostport, ']') orelse return false;
        if (!isIpv6(hostport[1..close])) return false;
        const after = hostport[close + 1 ..];
        if (after.len == 0) return true;
        if (after[0] != ':') return false;
        return isPortValue(after[1..]);
    }
    var host = hostport;
    if (std.mem.indexOfScalar(u8, hostport, ':')) |colon| {
        host = hostport[0..colon];
        if (!isPortValue(hostport[colon + 1 ..])) return false;
    }
    if (host.len == 0) return false;
    return urlHostIsValid(host);
}

/// True iff the string is a URL with a scheme and `://` authority, e.g.
/// `https://user@example.com:8080/path?q=1#frag`. The host must be a valid
/// host name / IPv4 address or a bracketed IPv6 literal; percent-encodings
/// must be well formed. Spaces and control characters are not allowed.
/// (Structural check only — reachability is not tested.)
pub fn isUrl(s: []const u8) bool {
    return isUrlImpl(s, false);
}

/// True iff the string is a URL whose scheme is `http` or `https`.
pub fn isHttpUrl(s: []const u8) bool {
    return isUrlImpl(s, true);
}

/// True iff the string is a port number in text form: digits only, value
/// in 0..=65535 (leading zeros allowed).
pub fn isPort(s: []const u8) bool {
    return isPortValue(s);
}

/// True iff the string is a MAC address: six groups of two hex digits
/// separated by `:` or `-` (the separator must be consistent).
pub fn isMacAddress(s: []const u8) bool {
    if (s.len != 17) return false;
    const sep = s[2];
    if (sep != ':' and sep != '-') return false;
    for (s, 0..) |c, idx| {
        if (idx % 3 == 2) {
            if (c != sep) return false;
        } else if (!isHexDigit(c)) {
            return false;
        }
    }
    return true;
}

fn isTokenChar(c: u8) bool {
    if (isAlnum(c)) return true;
    return switch (c) {
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

fn scanToken(s: []const u8, pos: *usize) bool {
    const start = pos.*;
    while (pos.* < s.len and isTokenChar(s[pos.*])) pos.* += 1;
    return pos.* > start;
}

fn skipOws(s: []const u8, pos: *usize) void {
    while (pos.* < s.len and (s[pos.*] == ' ' or s[pos.*] == '\t')) pos.* += 1;
}

/// True iff the string is a MIME type (media type), e.g. `text/plain` or
/// `text/plain; charset=utf-8`. Parameters are `name=value` pairs separated
/// by `;`; values may be tokens or quoted strings.
pub fn isMimeType(s: []const u8) bool {
    var pos: usize = 0;
    if (!scanToken(s, &pos)) return false;
    if (pos >= s.len or s[pos] != '/') return false;
    pos += 1;
    if (!scanToken(s, &pos)) return false;
    while (true) {
        skipOws(s, &pos);
        if (pos >= s.len) return true;
        if (s[pos] != ';') return false;
        pos += 1;
        skipOws(s, &pos);
        if (!scanToken(s, &pos)) return false;
        skipOws(s, &pos);
        if (pos >= s.len or s[pos] != '=') return false;
        pos += 1;
        skipOws(s, &pos);
        if (pos < s.len and s[pos] == '"') {
            pos += 1;
            var closed = false;
            while (pos < s.len) {
                const c = s[pos];
                if (c == '\\') {
                    if (pos + 1 >= s.len) return false;
                    const escaped = s[pos + 1];
                    if (escaped < 0x20 or escaped >= 0x7f) return false;
                    pos += 2;
                } else if (c == '"') {
                    closed = true;
                    pos += 1;
                    break;
                } else if (c < 0x20 or c >= 0x7f) {
                    return false;
                } else {
                    pos += 1;
                }
            }
            if (!closed) return false;
        } else if (!scanToken(s, &pos)) {
            return false;
        }
    }
}

/// True iff the string is structured like a JWT: three non-empty
/// base64url segments (header.payload.signature) separated by dots,
/// without padding. This is a structural check only — the segments are
/// not decoded and the signature is not verified.
pub fn isJwt(s: []const u8) bool {
    var segments: usize = 0;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |seg| {
        segments += 1;
        if (seg.len == 0 or seg.len % 4 == 1) return false;
        for (seg) |c| {
            const ok = isAlnum(c) or c == '-' or c == '_';
            if (!ok) return false;
        }
    }
    return segments == 3;
}

/// True iff the string is valid percent-encoding: every `%` is followed
/// by two hex digits and there are no control characters. A string with
/// no `%` at all (e.g. `"hello"`) therefore passes.
pub fn isPercentEncoded(s: []const u8) bool {
    if (s.len == 0) return false;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c < 0x20 or c == 0x7f) return false;
        if (c == '%') {
            if (i + 2 >= s.len) return false;
            if (!isHexDigit(s[i + 1]) or !isHexDigit(s[i + 2])) return false;
            i += 3;
        } else {
            i += 1;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Identifiers, codes, and case styles
// ---------------------------------------------------------------------------

fn isUuidShape(s: []const u8) bool {
    if (s.len != 36) return false;
    for (s, 0..) |c, idx| {
        switch (idx) {
            8, 13, 18, 23 => {
                if (c != '-') return false;
            },
            else => {
                if (!isHexDigit(c)) return false;
            },
        }
    }
    return true;
}

fn uuidVariantOk(s: []const u8) bool {
    return switch (s[19]) {
        '8', '9', 'a', 'b', 'A', 'B' => true,
        else => false,
    };
}

/// True iff the string is a canonical UUID (`xxxxxxxx-xxxx-xxxx-xxxx-
/// xxxxxxxxxxxx`) as per RFC 9562: version nibble 1-8, variant `8`,`9`,
/// `a` or `b`. The nil UUID (all zeros) and max UUID (all `f`) also pass.
pub fn isUuid(s: []const u8) bool {
    if (!isUuidShape(s)) return false;
    var all_zero = true;
    var all_f = true;
    for (s) |c| {
        if (c == '-') continue;
        if (c != '0') all_zero = false;
        if (c != 'f' and c != 'F') all_f = false;
    }
    if (all_zero or all_f) return true;
    if (s[14] < '1' or s[14] > '8') return false;
    return uuidVariantOk(s);
}

/// True iff the string is a version-4 (random) UUID.
pub fn isUuidV4(s: []const u8) bool {
    if (!isUuidShape(s)) return false;
    if (s[14] != '4') return false;
    return uuidVariantOk(s);
}

fn isSemverIdentifiers(s: []const u8, numeric_no_leading_zero: bool) bool {
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        if (part.len == 0) return false;
        var all_digits = true;
        for (part) |c| {
            if (!isAlnum(c) and c != '-') return false;
            if (!isDigit(c)) all_digits = false;
        }
        if (numeric_no_leading_zero and all_digits and part.len > 1 and part[0] == '0') {
            return false;
        }
    }
    return true;
}

/// True iff the string is a Semantic Versioning 2.0.0 version, e.g.
/// `1.2.3`, `1.2.3-alpha.1`, `1.2.3+build.5`. Core components must not
/// have leading zeros; neither may numeric prerelease identifiers.
pub fn isSemver(s: []const u8) bool {
    if (s.len == 0) return false;
    var rest = s;
    if (std.mem.indexOfScalar(u8, rest, '+')) |plus| {
        if (!isSemverIdentifiers(rest[plus + 1 ..], false)) return false;
        rest = rest[0..plus];
    }
    var core = rest;
    if (std.mem.indexOfScalar(u8, rest, '-')) |dash| {
        if (!isSemverIdentifiers(rest[dash + 1 ..], true)) return false;
        core = rest[0..dash];
    }
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, core, '.');
    while (it.next()) |part| {
        count += 1;
        if (!isNumericNoLeadingZero(part)) return false;
    }
    return count == 3;
}

/// True iff the string is a dotted numeric version with at least two
/// components, e.g. `1.2` or `10.0.3`. Components must not have leading
/// zeros (except the component `"0"` itself).
pub fn isVersion(s: []const u8) bool {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        count += 1;
        if (!isNumericNoLeadingZero(part)) return false;
    }
    return count >= 2;
}

/// True iff the string is a slug: lowercase words of letters/digits
/// separated by single hyphens, e.g. `hello-world-42`. No leading,
/// trailing, or doubled hyphens.
pub fn isSlug(s: []const u8) bool {
    if (s.len == 0) return false;
    if (!isLower(s[0]) and !isDigit(s[0])) return false;
    var prev_hyphen = false;
    for (s) |c| {
        if (c == '-') {
            if (prev_hyphen) return false;
            prev_hyphen = true;
        } else if (isLower(c) or isDigit(c)) {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    return !prev_hyphen;
}

/// True iff the string is kebab-case: words of letters/digits (either
/// case) separated by single hyphens. Like `isSlug` but uppercase letters
/// are also allowed.
pub fn isKebabCase(s: []const u8) bool {
    if (s.len == 0) return false;
    if (!isAlnum(s[0])) return false;
    var prev_hyphen = false;
    for (s) |c| {
        if (c == '-') {
            if (prev_hyphen) return false;
            prev_hyphen = true;
        } else if (isAlnum(c)) {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    return !prev_hyphen;
}

/// True iff the string is snake_case: starts with a lowercase letter,
/// followed by lowercase letters/digits and single underscores
/// (no trailing or doubled underscores).
pub fn isSnakeCase(s: []const u8) bool {
    if (s.len == 0 or !isLower(s[0])) return false;
    var prev_us = false;
    for (s) |c| {
        if (c == '_') {
            if (prev_us) return false;
            prev_us = true;
        } else if (isLower(c) or isDigit(c)) {
            prev_us = false;
        } else {
            return false;
        }
    }
    return !prev_us;
}

/// True iff the string is SCREAMING_SNAKE_CASE: starts with an uppercase
/// letter, followed by uppercase letters/digits and single underscores
/// (no trailing or doubled underscores).
pub fn isScreamingSnakeCase(s: []const u8) bool {
    if (s.len == 0 or !isUpper(s[0])) return false;
    var prev_us = false;
    for (s) |c| {
        if (c == '_') {
            if (prev_us) return false;
            prev_us = true;
        } else if (isUpper(c) or isDigit(c)) {
            prev_us = false;
        } else {
            return false;
        }
    }
    return !prev_us;
}

/// True iff the string is camelCase: starts with a lowercase letter and
/// contains only letters and digits.
pub fn isCamelCase(s: []const u8) bool {
    if (s.len == 0 or !isLower(s[0])) return false;
    for (s[1..]) |c| {
        if (!isAlnum(c)) return false;
    }
    return true;
}

/// True iff the string is PascalCase: starts with an uppercase letter and
/// contains only letters and digits.
pub fn isPascalCase(s: []const u8) bool {
    if (s.len == 0 or !isUpper(s[0])) return false;
    for (s[1..]) |c| {
        if (!isAlnum(c)) return false;
    }
    return true;
}

/// True iff the string is a programming identifier: a letter, `_` or `$`,
/// followed by letters, digits, `_` or `$`.
pub fn isIdentifier(s: []const u8) bool {
    if (s.len == 0) return false;
    const first = s[0];
    if (!isAlphaByte(first) and first != '_' and first != '$') return false;
    for (s[1..]) |c| {
        if (!isAlnum(c) and c != '_' and c != '$') return false;
    }
    return true;
}

/// True iff the string looks like a username: one or more characters,
/// each a letter (A-Z, a-z), a digit (0-9), `_`, or `-`. No spaces, dots,
/// or other special characters.
pub fn isUsername(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!isAlnum(c) and c != '_' and c != '-') return false;
    }
    return true;
}

/// True iff the string is a hex colour: `#RGB`, `#RGBA`, `#RRGGBB` or
/// `#RRGGBBAA` (the leading `#` is required).
pub fn isHexColor(s: []const u8) bool {
    if (s.len == 0 or s[0] != '#') return false;
    return switch (s.len) {
        4, 5, 7, 9 => isHex(s[1..]),
        else => false,
    };
}

/// True iff the string is a credit-card number: 13-19 digits (spaces and
/// hyphens are ignored as separators) that passes the Luhn checksum.
/// Issuer/length combinations are not otherwise checked.
pub fn isCreditCard(s: []const u8) bool {
    var card_digits: [19]u8 = undefined;
    var count: usize = 0;
    for (s) |c| {
        if (c == ' ' or c == '-') continue;
        if (!isDigit(c)) return false;
        if (count >= card_digits.len) return false;
        card_digits[count] = c - '0';
        count += 1;
    }
    if (count < 13 or count > 19) return false;
    var sum: usize = 0;
    var alt = false;
    var i: usize = count;
    while (i > 0) {
        i -= 1;
        var d: usize = card_digits[i];
        if (alt) {
            d *= 2;
            if (d > 9) d -= 9;
        }
        sum += d;
        alt = !alt;
    }
    return sum % 10 == 0;
}

/// True iff the string is an IBAN: 2 uppercase country letters, 2 check
/// digits, then up to 30 uppercase letters/digits (15-34 characters in
/// total, spaces ignored), passing the mod-97 checksum. Per-country
/// lengths are not enforced.
pub fn isIban(s: []const u8) bool {
    var buf: [34]u8 = undefined;
    var n: usize = 0;
    for (s) |c| {
        if (c == ' ') continue;
        if (n >= buf.len) return false;
        buf[n] = c;
        n += 1;
    }
    if (n < 15 or n > 34) return false;
    if (!isUpper(buf[0]) or !isUpper(buf[1])) return false;
    if (!isDigit(buf[2]) or !isDigit(buf[3])) return false;
    for (buf[4..n]) |c| {
        if (!isUpper(c) and !isDigit(c)) return false;
    }
    var rem: usize = 0;
    var k: usize = 0;
    while (k < n) : (k += 1) {
        const c = buf[(k + 4) % n];
        if (isDigit(c)) {
            rem = (rem * 10 + (c - '0')) % 97;
        } else {
            const v: usize = c - 'A' + 10;
            rem = (rem * 10 + v / 10) % 97;
            rem = (rem * 10 + v % 10) % 97;
        }
    }
    return rem == 1;
}

/// True iff the string is an ISBN-10 (last digit may be `X`) or an
/// ISBN-13 (`978`/`979` prefix), with a valid checksum. Hyphens and
/// spaces are ignored as separators.
pub fn isIsbn(s: []const u8) bool {
    var buf: [13]u8 = undefined;
    var n: usize = 0;
    for (s) |c| {
        if (c == '-' or c == ' ') continue;
        if (n >= buf.len) return false;
        buf[n] = c;
        n += 1;
    }
    if (n == 10) {
        var sum: usize = 0;
        for (buf[0..10], 0..) |c, idx| {
            var v: usize = undefined;
            if (isDigit(c)) {
                v = c - '0';
            } else if ((c == 'X' or c == 'x') and idx == 9) {
                v = 10;
            } else {
                return false;
            }
            sum += (10 - idx) * v;
        }
        return sum % 11 == 0;
    }
    if (n == 13) {
        for (buf[0..13]) |c| {
            if (!isDigit(c)) return false;
        }
        const is_978 = buf[0] == '9' and buf[1] == '7' and buf[2] == '8';
        const is_979 = buf[0] == '9' and buf[1] == '7' and buf[2] == '9';
        if (!is_978 and !is_979) return false;
        var sum: usize = 0;
        for (buf[0..13], 0..) |c, idx| {
            const v: usize = c - '0';
            sum += if (idx % 2 == 0) v else v * 3;
        }
        return sum % 10 == 0;
    }
    return false;
}

/// True iff the string is a US Social Security number: `123456789` or
/// `123-45-6789`, rejecting officially invalid groups (area `000`, `666`
/// or `900-999`; group `00`; serial `0000`).
pub fn isSsn(s: []const u8) bool {
    var ssn_digits: [9]u8 = undefined;
    if (s.len == 9) {
        for (s, 0..) |c, idx| {
            if (!isDigit(c)) return false;
            ssn_digits[idx] = c;
        }
    } else if (s.len == 11 and s[3] == '-' and s[6] == '-') {
        var n: usize = 0;
        for (s) |c| {
            if (c == '-') continue;
            if (!isDigit(c)) return false;
            ssn_digits[n] = c;
            n += 1;
        }
        if (n != 9) return false;
    } else {
        return false;
    }
    var vals: [9]usize = undefined;
    for (ssn_digits, 0..) |d, idx| {
        vals[idx] = d - '0';
    }
    const area = vals[0] * 100 + vals[1] * 10 + vals[2];
    const group = vals[3] * 10 + vals[4];
    const serial = vals[5] * 1000 + vals[6] * 100 + vals[7] * 10 + vals[8];
    if (area == 0 or area == 666 or area >= 900) return false;
    if (group == 0 or serial == 0) return false;
    return true;
}

/// True iff the string is a US ZIP code: `12345` or `12345-6789`.
pub fn isUsZipCode(s: []const u8) bool {
    if (s.len == 5) return isAllDigits(s);
    if (s.len == 10 and s[5] == '-') {
        return isAllDigits(s[0..5]) and isAllDigits(s[6..10]);
    }
    return false;
}

/// True iff the string is a phone number in E.164 format: a leading `+`,
/// a non-zero first digit, and 7-15 digits in total.
pub fn isPhoneNumber(s: []const u8) bool {
    if (s.len < 2 or s[0] != '+') return false;
    const phone_digits = s[1..];
    if (phone_digits.len < 7 or phone_digits.len > 15) return false;
    if (phone_digits[0] == '0') return false;
    return isAllDigits(phone_digits);
}

/// True iff the string is an ISO 4217 currency code in shape: exactly 3
/// uppercase ASCII letters. Membership in the standard is not checked.
pub fn isCurrencyCode(s: []const u8) bool {
    if (s.len != 3) return false;
    for (s) |c| {
        if (!isUpper(c)) return false;
    }
    return true;
}

/// True iff the string is an ISO 3166 country code in shape: 2 or 3
/// uppercase ASCII letters (alpha-2 or alpha-3). Membership in the
/// standard is not checked.
pub fn isCountryCode(s: []const u8) bool {
    if (s.len != 2 and s.len != 3) return false;
    for (s) |c| {
        if (!isUpper(c)) return false;
    }
    return true;
}

/// True iff the string is a language tag in (simplified) BCP 47 shape:
/// a 2-3 letter lowercase primary tag (`en`, `eng`) followed by up to
/// several subtags of 2-8 characters (2 letters or 3 digits for regions,
/// 4 letters for scripts, 5-8 alphanumerics for variants), e.g.
/// `en-US`, `zh-Hans-CN`. Singleton extension subtags are not supported.
pub fn isLanguageCode(s: []const u8) bool {
    if (s.len == 0) return false;
    var first = true;
    var it = std.mem.splitScalar(u8, s, '-');
    while (it.next()) |part| {
        if (first) {
            first = false;
            if (part.len < 2 or part.len > 3) return false;
            for (part) |c| {
                if (!isLower(c)) return false;
            }
            continue;
        }
        if (part.len == 2) {
            for (part) |c| {
                if (!isAlphaByte(c)) return false;
            }
        } else if (part.len == 3) {
            var all_alpha = true;
            var all_digit = true;
            for (part) |c| {
                if (!isAlphaByte(c)) all_alpha = false;
                if (!isDigit(c)) all_digit = false;
            }
            if (!all_alpha and !all_digit) return false;
        } else if (part.len == 4) {
            for (part) |c| {
                if (!isAlphaByte(c)) return false;
            }
        } else if (part.len >= 5 and part.len <= 8) {
            for (part) |c| {
                if (!isAlnum(c)) return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

/// True iff the string is an MD5 digest in hex form (32 hex characters).
pub fn isMd5(s: []const u8) bool {
    return isHexOfLen(s, 32);
}

/// True iff the string is a SHA-1 digest in hex form (40 hex characters).
pub fn isSha1(s: []const u8) bool {
    return isHexOfLen(s, 40);
}

/// True iff the string is a SHA-256 digest in hex form (64 hex characters).
pub fn isSha256(s: []const u8) bool {
    return isHexOfLen(s, 64);
}

/// True iff the string is a SHA-512 digest in hex form (128 hex characters).
pub fn isSha512(s: []const u8) bool {
    return isHexOfLen(s, 128);
}

// ---------------------------------------------------------------------------
// Dates and times (ISO 8601 / RFC 3339 shapes)
// ---------------------------------------------------------------------------

fn parseNDigits(s: []const u8, start: usize, len: usize) ?u32 {
    if (start + len > s.len) return null;
    var v: u32 = 0;
    for (0..len) |k| {
        const c = s[start + k];
        if (!isDigit(c)) return null;
        v = v * 10 + (c - '0');
    }
    return v;
}

fn isLeapYear(y: u32) bool {
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0);
}

fn validDateParts(y: u32, m: u32, d: u32) bool {
    if (m < 1 or m > 12) return false;
    const days: u32 = switch (m) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(y)) @as(u32, 29) else 28,
        else => 0,
    };
    return d >= 1 and d <= days;
}

fn validTimeParts(h: u32, min: u32, sec: u32) bool {
    return h <= 23 and min <= 59 and sec <= 59;
}

/// Parses `HH:MM`, optional `:SS`, optional `.fraction` starting at
/// `start`. Returns the index just past the time, or null if invalid.
fn parseTimeAt(s: []const u8, start: usize) ?usize {
    if (start + 5 > s.len) return null;
    if (s[start + 2] != ':') return null;
    const hh = parseNDigits(s, start, 2) orelse return null;
    const mm = parseNDigits(s, start + 3, 2) orelse return null;
    var idx = start + 5;
    var sec: u32 = 0;
    if (idx < s.len and s[idx] == ':') {
        sec = parseNDigits(s, idx + 1, 2) orelse return null;
        idx += 3;
    }
    if (!validTimeParts(hh, mm, sec)) return null;
    if (idx < s.len and s[idx] == '.') {
        idx += 1;
        const frac_start = idx;
        while (idx < s.len and isDigit(s[idx])) idx += 1;
        if (idx == frac_start) return null;
    }
    return idx;
}

/// True iff the string is an ISO 8601 calendar date `YYYY-MM-DD` that
/// exists on the (proleptic Gregorian) calendar, leap days included.
pub fn isDate(s: []const u8) bool {
    if (s.len != 10 or s[4] != '-' or s[7] != '-') return false;
    const y = parseNDigits(s, 0, 4) orelse return false;
    const m = parseNDigits(s, 5, 2) orelse return false;
    const d = parseNDigits(s, 8, 2) orelse return false;
    return validDateParts(y, m, d);
}

/// True iff the string is a time of day `HH:MM` with optional `:SS` and
/// optional `.fraction`, in the ranges 00-23 : 00-59 : 00-59.
pub fn isTime(s: []const u8) bool {
    const end = parseTimeAt(s, 0) orelse return false;
    return end == s.len;
}

/// True iff the string is an ISO 8601 / RFC 3339 date-time:
/// `YYYY-MM-DD` + (`T`, `t`, or space) + time as in `isTime`, with an
/// optional zone (`Z`/`z`, `+HH`/`-HH`, `+HH:MM`/`-HH:MM`, or
/// `+HHMM`/`-HHMM`).
pub fn isDateTime(s: []const u8) bool {
    if (s.len < 16) return false;
    if (!isDate(s[0..10])) return false;
    const sep = s[10];
    if (sep != 'T' and sep != 't' and sep != ' ') return false;
    const end = parseTimeAt(s, 11) orelse return false;
    const zone = s[end..];
    if (zone.len == 0) return true;
    if (zone.len == 1 and (zone[0] == 'Z' or zone[0] == 'z')) return true;
    if (zone[0] != '+' and zone[0] != '-') return false;
    if (zone.len == 3) {
        const hh = parseNDigits(zone, 1, 2) orelse return false;
        return hh <= 23;
    }
    if (zone.len == 5) {
        const hh = parseNDigits(zone, 1, 2) orelse return false;
        const mm = parseNDigits(zone, 3, 2) orelse return false;
        return hh <= 23 and mm <= 59;
    }
    if (zone.len == 6 and zone[3] == ':') {
        const hh = parseNDigits(zone, 1, 2) orelse return false;
        const mm = parseNDigits(zone, 4, 2) orelse return false;
        return hh <= 23 and mm <= 59;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Encodings and structured data
// ---------------------------------------------------------------------------

/// True iff the string is well-formed UTF-8 (and non-empty).
pub fn isUtf8(s: []const u8) bool {
    if (s.len == 0) return false;
    return std.unicode.utf8ValidateSlice(s);
}

fn isBase64Char(c: u8) bool {
    return isAlnum(c) or c == '+' or c == '/';
}

/// True iff the string is canonical padded base64 (standard alphabet,
/// length a multiple of 4, correct `=` padding). Trailing-bit
/// canonicality of the final character is not checked.
pub fn isBase64(s: []const u8) bool {
    if (s.len == 0 or s.len % 4 != 0) return false;
    var pad: usize = 0;
    while (pad < s.len and s[s.len - 1 - pad] == '=') pad += 1;
    if (pad > 2) return false;
    for (s[0 .. s.len - pad]) |c| {
        if (!isBase64Char(c)) return false;
    }
    return true;
}

/// True iff the string is base64url (alphabet `A-Za-z0-9-_`). Padding is
/// optional; if present it must complete a multiple-of-4 length.
pub fn isBase64Url(s: []const u8) bool {
    if (s.len == 0) return false;
    var pad: usize = 0;
    while (pad < s.len and s[s.len - 1 - pad] == '=') pad += 1;
    if (pad > 2) return false;
    const body = s[0 .. s.len - pad];
    if (body.len == 0) return false;
    for (body) |c| {
        if (!isAlnum(c) and c != '-' and c != '_') return false;
    }
    if (pad > 0) return s.len % 4 == 0;
    return body.len % 4 != 1;
}

/// True iff the string is RFC 4648 base32 (uppercase alphabet `A-Z2-7`,
/// correct `=` padding, length a multiple of 8). Lowercase is rejected.
pub fn isBase32(s: []const u8) bool {
    if (s.len == 0 or s.len % 8 != 0) return false;
    var pad: usize = 0;
    while (pad < s.len and s[s.len - 1 - pad] == '=') pad += 1;
    switch (pad) {
        0, 1, 3, 4, 6 => {},
        else => return false,
    }
    for (s[0 .. s.len - pad]) |c| {
        const ok = (c >= 'A' and c <= 'Z') or (c >= '2' and c <= '7');
        if (!ok) return false;
    }
    return true;
}

const JsonParser = struct {
    s: []const u8,
    pos: usize = 0,
};

fn jsonSkipWs(p: *JsonParser) void {
    while (p.pos < p.s.len) {
        switch (p.s[p.pos]) {
            ' ', '\t', '\n', '\r' => p.pos += 1,
            else => return,
        }
    }
}

fn jsonParseString(p: *JsonParser) bool {
    // p.s[p.pos] == '"'
    p.pos += 1;
    while (true) {
        if (p.pos >= p.s.len) return false;
        const c = p.s[p.pos];
        if (c == '"') {
            p.pos += 1;
            return true;
        }
        if (c < 0x20) return false;
        if (c == '\\') {
            p.pos += 1;
            if (p.pos >= p.s.len) return false;
            const esc = p.s[p.pos];
            switch (esc) {
                '"', '\\', '/', 'b', 'f', 'n', 'r', 't' => {
                    p.pos += 1;
                },
                'u' => {
                    if (p.pos + 4 >= p.s.len) return false;
                    for (p.s[p.pos + 1 .. p.pos + 5]) |h| {
                        if (!isHexDigit(h)) return false;
                    }
                    p.pos += 5;
                },
                else => return false,
            }
            continue;
        }
        if (c < 0x80) {
            p.pos += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(c) catch return false;
        if (p.pos + seq_len > p.s.len) return false;
        if (!std.unicode.utf8ValidateSlice(p.s[p.pos .. p.pos + seq_len])) return false;
        p.pos += seq_len;
    }
}

fn jsonParseNumber(p: *JsonParser) bool {
    if (p.pos < p.s.len and p.s[p.pos] == '-') p.pos += 1;
    if (p.pos >= p.s.len) return false;
    if (p.s[p.pos] == '0') {
        p.pos += 1;
    } else if (p.s[p.pos] >= '1' and p.s[p.pos] <= '9') {
        while (p.pos < p.s.len and isDigit(p.s[p.pos])) p.pos += 1;
    } else {
        return false;
    }
    if (p.pos < p.s.len and p.s[p.pos] == '.') {
        p.pos += 1;
        if (p.pos >= p.s.len or !isDigit(p.s[p.pos])) return false;
        while (p.pos < p.s.len and isDigit(p.s[p.pos])) p.pos += 1;
    }
    if (p.pos < p.s.len and (p.s[p.pos] == 'e' or p.s[p.pos] == 'E')) {
        p.pos += 1;
        if (p.pos < p.s.len and (p.s[p.pos] == '+' or p.s[p.pos] == '-')) p.pos += 1;
        if (p.pos >= p.s.len or !isDigit(p.s[p.pos])) return false;
        while (p.pos < p.s.len and isDigit(p.s[p.pos])) p.pos += 1;
    }
    return true;
}

fn jsonParseValue(p: *JsonParser, depth: usize) bool {
    if (depth > 512) return false;
    jsonSkipWs(p);
    if (p.pos >= p.s.len) return false;
    switch (p.s[p.pos]) {
        '{' => {
            p.pos += 1;
            jsonSkipWs(p);
            if (p.pos < p.s.len and p.s[p.pos] == '}') {
                p.pos += 1;
                return true;
            }
            while (true) {
                jsonSkipWs(p);
                if (p.pos >= p.s.len or p.s[p.pos] != '"') return false;
                if (!jsonParseString(p)) return false;
                jsonSkipWs(p);
                if (p.pos >= p.s.len or p.s[p.pos] != ':') return false;
                p.pos += 1;
                if (!jsonParseValue(p, depth + 1)) return false;
                jsonSkipWs(p);
                if (p.pos >= p.s.len) return false;
                if (p.s[p.pos] == ',') {
                    p.pos += 1;
                    continue;
                }
                if (p.s[p.pos] == '}') {
                    p.pos += 1;
                    return true;
                }
                return false;
            }
        },
        '[' => {
            p.pos += 1;
            jsonSkipWs(p);
            if (p.pos < p.s.len and p.s[p.pos] == ']') {
                p.pos += 1;
                return true;
            }
            while (true) {
                if (!jsonParseValue(p, depth + 1)) return false;
                jsonSkipWs(p);
                if (p.pos >= p.s.len) return false;
                if (p.s[p.pos] == ',') {
                    p.pos += 1;
                    continue;
                }
                if (p.s[p.pos] == ']') {
                    p.pos += 1;
                    return true;
                }
                return false;
            }
        },
        '"' => return jsonParseString(p),
        't' => return jsonExpectLiteral(p, "true"),
        'f' => return jsonExpectLiteral(p, "false"),
        'n' => return jsonExpectLiteral(p, "null"),
        '-', '0'...'9' => return jsonParseNumber(p),
        else => return false,
    }
}

fn jsonExpectLiteral(p: *JsonParser, lit: []const u8) bool {
    if (p.pos + lit.len > p.s.len) return false;
    if (!std.mem.eql(u8, p.s[p.pos .. p.pos + lit.len], lit)) return false;
    p.pos += lit.len;
    return true;
}

/// True iff the string is a valid JSON document (RFC 8259 grammar) with
/// nothing but whitespace around it. Strings must be valid UTF-8 with
/// valid escapes; numbers follow the strict JSON grammar. Nesting deeper
/// than 512 levels is rejected. Duplicate keys are not checked.
pub fn isJson(s: []const u8) bool {
    var p = JsonParser{ .s = s };
    if (!jsonParseValue(&p, 0)) return false;
    jsonSkipWs(&p);
    return p.pos == s.len;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// True iff the string is an absolute path: starting with `/`, a Windows
/// drive path (`C:\...` or `C:/...`), or a UNC path (`\\server\share`).
pub fn isAbsolutePath(s: []const u8) bool {
    if (s.len == 0) return false;
    if (s[0] == '/') return true;
    if (s.len >= 2 and s[0] == '\\' and s[1] == '\\') return true;
    if (s.len >= 3 and isAlphaByte(s[0]) and s[1] == ':' and (s[2] == '/' or s[2] == '\\')) {
        return true;
    }
    return false;
}

/// True iff the string is a relative path: non-empty, not absolute, and
/// containing no NUL byte. (Shape only — existence is not checked.)
pub fn isRelativePath(s: []const u8) bool {
    if (s.len == 0) return false;
    if (isAbsolutePath(s)) return false;
    return std.mem.indexOfScalar(u8, s, 0) == null;
}

/// True iff the string looks like a path at all: non-empty and containing
/// no NUL byte. (Shape only — existence and validity on any particular
/// filesystem are not checked.)
pub fn isPath(s: []const u8) bool {
    if (s.len == 0) return false;
    return std.mem.indexOfScalar(u8, s, 0) == null;
}

// ---------------------------------------------------------------------------
// Short names
//
// The primary API is noun-style — `IsItA.emailAddr(s)`, `IsItA.ipv4(s)`,
// `IsItA.username(s)` — rather than `IsItA.isEmail(s)` and so on. Each
// short name below is an alias of the `is*` function above it in spirit:
// same function, same behaviour, kept so both spellings work.
// ---------------------------------------------------------------------------

pub const emailAddr = isEmail;
/// Alias of `emailAddr`.
pub const email = isEmail;
pub const url = isUrl;
/// Alias of `url`: a website address.
pub const website = isUrl;
pub const httpUrl = isHttpUrl;
pub const ipv4 = isIpv4;
pub const ipv6 = isIpv6;
pub const ip = isIp;
pub const macAddress = isMacAddress;
pub const hostname = isHostname;
pub const domain = isDomain;
pub const port = isPort;
pub const mimeType = isMimeType;
pub const jwt = isJwt;
pub const percentEncoded = isPercentEncoded;
pub const uuid = isUuid;
pub const uuidV4 = isUuidV4;
pub const semver = isSemver;
pub const version = isVersion;
pub const slug = isSlug;
pub const kebabCase = isKebabCase;
pub const snakeCase = isSnakeCase;
pub const screamingSnakeCase = isScreamingSnakeCase;
pub const camelCase = isCamelCase;
pub const pascalCase = isPascalCase;
pub const identifier = isIdentifier;
pub const username = isUsername;
pub const hexColor = isHexColor;
pub const creditCard = isCreditCard;
pub const iban = isIban;
pub const isbn = isIsbn;
pub const ssn = isSsn;
pub const usZipCode = isUsZipCode;
pub const phoneNumber = isPhoneNumber;
pub const currencyCode = isCurrencyCode;
pub const countryCode = isCountryCode;
pub const languageCode = isLanguageCode;
pub const md5 = isMd5;
pub const sha1 = isSha1;
pub const sha256 = isSha256;
pub const sha512 = isSha512;
pub const ascii = isAscii;
pub const printableAscii = isPrintableAscii;
pub const alpha = isAlpha;
pub const digits = isDigits;
pub const alphanumeric = isAlphanumeric;
pub const lowercase = isLowercase;
pub const uppercase = isUppercase;
pub const empty = isEmpty;
pub const blank = isBlank;
pub const binary = isBinary;
pub const hex = isHex;
pub const integer = isInteger;
pub const decimal = isDecimal;
pub const latitude = isLatitude;
pub const longitude = isLongitude;
pub const date = isDate;
pub const time = isTime;
pub const dateTime = isDateTime;
pub const utf8 = isUtf8;
pub const base64 = isBase64;
pub const base64Url = isBase64Url;
pub const base32 = isBase32;
pub const json = isJson;
pub const absolutePath = isAbsolutePath;
pub const relativePath = isRelativePath;
pub const path = isPath;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn expectValid(comptime func: fn ([]const u8) bool, cases: []const []const u8) !void {
    for (cases) |c| {
        if (!func(c)) {
            std.debug.print("expected valid but was rejected: '{s}'\n", .{c});
            return error.TestUnexpectedResult;
        }
    }
}

fn expectInvalid(comptime func: fn ([]const u8) bool, cases: []const []const u8) !void {
    for (cases) |c| {
        if (func(c)) {
            std.debug.print("expected invalid but was accepted: '{s}'\n", .{c});
            return error.TestUnexpectedResult;
        }
    }
}

test "isEmpty" {
    try testing.expect(isEmpty(""));
    try testing.expect(!isEmpty(" "));
    try testing.expect(!isEmpty("a"));
}

test "isBlank" {
    try expectValid(isBlank, &.{ "", " ", "   ", "\t\n\r \x0c" });
    try expectInvalid(isBlank, &.{ " a ", "a", ".", "\x01" });
}

test "isAscii" {
    try expectValid(isAscii, &.{ "hello", "Hello, World! 123 ~", "\x01\x02\x7f" });
    try expectInvalid(isAscii, &.{ "", "café", "😀" });
}

test "isPrintableAscii" {
    try expectValid(isPrintableAscii, &.{ "Hello, World!", " ~!@#$%^&*()", "a" });
    try expectInvalid(isPrintableAscii, &.{ "", "tab\there", "line\nbreak", "café", "\x7f" });
}

test "isAlpha" {
    try expectValid(isAlpha, &.{ "abcXYZ", "a", "Zz" });
    try expectInvalid(isAlpha, &.{ "", "abc1", "ab c", "ab-c", "é" });
}

test "isDigits" {
    try expectValid(isDigits, &.{ "0", "0123456789", "123" });
    try expectInvalid(isDigits, &.{ "", "12a", "-1", "1.0", " 1" });
}

test "isAlphanumeric" {
    try expectValid(isAlphanumeric, &.{ "abc123", "Z9", "0" });
    try expectInvalid(isAlphanumeric, &.{ "", "ab c", "ab-c", "é1" });
}

test "isLowercase" {
    try expectValid(isLowercase, &.{ "hello", "hello world 123", "abc!", "a" });
    try expectInvalid(isLowercase, &.{ "", "Hello", "HELLO", "12345", "héllo", "abcDEF" });
}

test "isUppercase" {
    try expectValid(isUppercase, &.{ "HELLO", "HELLO WORLD 123", "ABC!", "A" });
    try expectInvalid(isUppercase, &.{ "", "Hello", "hello", "12345", "HÉLLO" });
}

test "isBinary" {
    try expectValid(isBinary, &.{ "0", "1", "1010", "111100001111" });
    try expectInvalid(isBinary, &.{ "", "102", "ab", "10 10", "2" });
}

test "isHex" {
    try expectValid(isHex, &.{ "deadBEEF0123", "FF", "0", "f" });
    try expectInvalid(isHex, &.{ "", "xyz", "12g4", "0xFF" });
}

test "isInteger" {
    try expectValid(isInteger, &.{ "0", "-42", "+42", "007", "-0", "123456789012345678901234567890" });
    try expectInvalid(isInteger, &.{ "", "-", "+", "4.2", "4e5", " 4", "4 ", "--1", "+-1", "1_000" });
}

test "isDecimal" {
    try expectValid(isDecimal, &.{ "0", "-1.5", "+3.14", ".5", "5.", "1e10", "1.5E-3", "-0.25e+10", "007.50" });
    try expectInvalid(isDecimal, &.{ "", ".", "e5", "1e", "1e+", "abc", "1.2.3", "--1", "1_000.5", "NaN", "inf", "1,5", " 1.5" });
}

test "isLatitude" {
    try expectValid(isLatitude, &.{ "0", "90", "-90", "45.5", "-45.5", "+12.34", "89.999", "90.0" });
    try expectInvalid(isLatitude, &.{ "90.0001", "-90.1", "180", "abc", "", "91", "1e2" });
}

test "isLongitude" {
    try expectValid(isLongitude, &.{ "0", "180", "-180", "179.999", "-179.5" });
    try expectInvalid(isLongitude, &.{ "180.1", "-181", "999", "abc", "", "-180.0001" });
}

test "isIpv4" {
    try expectValid(isIpv4, &.{ "192.168.0.1", "0.0.0.0", "255.255.255.255", "127.0.0.1", "8.8.8.8", "9.9.9.9" });
    try expectInvalid(isIpv4, &.{ "256.0.0.1", "192.168.1", "192.168.1.1.1", "01.2.3.4", "192.168.01.1", "a.b.c.d", "", "192.168.1.", ".192.168.1.1", "192..168.1", "192.168.1.-1", "300.300.300.300", "192.168.1.1 ", "1.2.3.4:80" });
}

test "isIpv6" {
    try expectValid(isIpv6, &.{
        "::1",                                     "::",                       "1::",              "1::8",            "2001:db8::1",
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334", "fe80::1ff:fe23:4567:890a", "::ffff:192.0.2.1", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4",
        "FFFF::ABCD",
    });
    try expectInvalid(isIpv6, &.{
        ":1:2:3:4:5:6:7:8",    "1:2:3:4:5:6:7:8:9",     "1:2:3:4:5:6:7",    "1::2::3",
        "12345::",             "gggg::",                "1:2:3:4:5:6:7:8:", "::ffff:256.0.0.1",
        "1.2.3.4",             "",                      ":",                ":::",
        "fe80::1%eth0",        "1:2:3:4:5:6:7:1.2.3.4", "12:34::56::78",    "-1::",
        "1:2:3:4:5:6:7:8:9:a",
    });
}

test "isIp" {
    try expectValid(isIp, &.{ "192.168.0.1", "::1", "::ffff:192.0.2.1", "255.255.255.255" });
    try expectInvalid(isIp, &.{ "999.1.1.1", "hello", "", "1.2.3", ":::" });
}

test "isMacAddress" {
    try expectValid(isMacAddress, &.{ "00:1B:44:11:3A:B7", "00-1B-44-11-3A-B7", "aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF" });
    try expectInvalid(isMacAddress, &.{ "00:1B:44:11:3A", "00:1B:44:11:3A:B7:99", "00:1B-44:11-3A:B7", "0:1B:44:11:3A:B7", "GG:1B:44:11:3A:B7", "001B44113AB7", "" });
}

test "isPort" {
    try expectValid(isPort, &.{ "0", "80", "443", "65535", "080", "8080" });
    try expectInvalid(isPort, &.{ "65536", "-1", "+80", "abc", "", "80.0", "99999", " 80", "80 " });
}

test "isHostname" {
    try expectValid(isHostname, &.{ "example.com", "localhost", "a.b.c.d", "my-host.example.com", "host123", "example.com.", "a", "123.example.com" });
    try expectInvalid(isHostname, &.{ "", "-example.com", "example-.com", "exam_ple.com", "exam ple.com", "a..b", ".example.com", "example.com..", "example.com-" });
}

test "hostname label length limits" {
    var buf: [80]u8 = undefined;
    @memset(buf[0..63], 'a');
    @memcpy(buf[63..67], ".com");
    try testing.expect(isHostname(buf[0..67]));
    try testing.expect(isDomain(buf[0..67]));
    @memset(buf[0..64], 'a');
    @memcpy(buf[64..68], ".com");
    try testing.expect(!isHostname(buf[0..68]));
    try testing.expect(!isDomain(buf[0..68]));
}

test "isDomain" {
    try expectValid(isDomain, &.{ "example.com", "sub.example.co.uk", "example.museum", "a.bc", "example.com.", "123.com" });
    try expectInvalid(isDomain, &.{ "localhost", "example.c", "example.123", "192.168.1.1", "example", "", "example.c0m", "-bad.com" });
}

test "isEmail" {
    try expectValid(isEmail, &.{
        "user@example.com",               "first.last+tag@sub.example.co.uk", "u@ab.cd",
        "USER@EXAMPLE.COM",               "user@[192.0.2.1]",                 "user@[::1]",
        "\"quoted @ local\"@example.com", "o'brien@example.com",
    });
    try expectInvalid(isEmail, &.{
        "plainaddress",      "@example.com",           "user@",             "user@example",      "user@example.c",
        "user@@example.com", "user..name@example.com", ".user@example.com", "user.@example.com", "user name@example.com",
        "user@exam ple.com", "user@exam_ple.com",      "user@[256.0.0.1]",  "user@example.com ", " user@example.com",
        "",                  "user@.example.com",      "user@example..com",
    });
}

test "isUrl" {
    try expectValid(isUrl, &.{
        "https://example.com",                            "http://example.com/path?q=1#frag",
        "https://user:pass@example.com:8080/a/b?x=1&y=2", "ftp://files.example.com/file.txt",
        "https://192.168.0.1:8080/path",                  "https://[2001:db8::1]/path",
        "custom-scheme://example.com",                    "https://example.com/%20hello",
        "https://example.com?query=only",                 "https://example.com#frag",
    });
    try expectInvalid(isUrl, &.{
        "example.com",               "https://",                   "https://exa mple.com",       "://example.com",
        "https://example .com/path", "https://example.com:99999/", "https://example.com:abc/",   "https://999.1.1.1/",
        "https://[not-an-ip]/",      "https://exam_ple.com/",      " https://example.com",       "https://example.com/%zz",
        "https://example.com/%2",    "https:\\\\example.com",      "https://example.com:80:90/", "",
    });
}

test "isHttpUrl" {
    try expectValid(isHttpUrl, &.{ "http://example.com", "https://example.com/path", "HTTP://example.com" });
    try expectInvalid(isHttpUrl, &.{ "ftp://example.com", "httpss://example.com", "ws://example.com", "//example.com", "http://", "" });
}

test "isMimeType" {
    try expectValid(isMimeType, &.{
        "text/plain",                                                          "application/json",              "text/html; charset=utf-8",
        "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW", "text/plain; charset=\"utf-8\"", "application/vnd.api+json",
    });
    try expectInvalid(isMimeType, &.{
        "textplain",                 "text/",        "/plain", "text/plain;", "text/plain; charset",
        "text/plain; charset=",      "text / plain", "",       "text//plain", "text/plain; =utf-8",
        "text/plain; charset=utf 8",
    });
}

test "isJwt" {
    try expectValid(isJwt, &.{
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "aaa.bbb.ccc",
    });
    try expectInvalid(isJwt, &.{ "aaa.bbb", "aaa.bbb.ccc.ddd", "aaa..ccc", ".bbb.ccc", "aaa.bbb.", "aaa bbb.ccc", "a.b.c", "eyJ+.eyJ+.sig", "" });
}

test "isPercentEncoded" {
    try expectValid(isPercentEncoded, &.{ "%20", "%2Fpath%3Fq", "hello", "100%25sure", "%C3%A9" });
    try expectInvalid(isPercentEncoded, &.{ "", "%", "%2", "%zz", "%1x", "hello%20world%", "line\nbreak" });
}

test "isUuid" {
    try expectValid(isUuid, &.{
        "550e8400-e29b-41d4-a716-446655440000",
        "123e4567-e89b-12d3-a456-426614174000",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
    });
    try expectInvalid(isUuid, &.{
        "550e8400e29b41d4a716446655440000",       "550e8400-e29b-41d4-a716-44665544000g",
        "550e8400-e29b-91d4-a716-446655440000",   "550e8400-e29b-41d4-c716-446655440000",
        "",                                       "550e8400-e29b-41d4-a716-44665544000",
        "{550e8400-e29b-41d4-a716-446655440000}",
    });
}

test "isUuidV4" {
    try expectValid(isUuidV4, &.{ "550e8400-e29b-41d4-a716-446655440000", "123e4567-e89b-42d3-a456-426614174000" });
    try expectInvalid(isUuidV4, &.{ "123e4567-e89b-12d3-a456-426614174000", "00000000-0000-0000-0000-000000000000", "550e8400-e29b-41d4-c716-446655440000", "" });
}

test "isSemver" {
    try expectValid(isSemver, &.{
        "1.2.3",          "0.0.0",           "10.20.30",             "1.0.0-alpha",                "1.0.0-alpha.1",  "1.0.0-0.3.7",
        "1.0.0-x-y-z.--", "1.0.0-alpha+001", "1.2.3+20130313144700", "1.2.3-beta+exp.sha.5114f85", "1.0.0+21AF26D3",
    });
    try expectInvalid(isSemver, &.{
        "1.2",    "1",              "1.2.3.4",       "01.2.3", "1.02.3",  "1.2.03", "1.2.3-01", "1.2.3-",
        "1.2.3+", "1.2.3-alpha..1", "1.2.3-alpha_1", "v1.2.3", "1.2.3-+", "1.2.x",  "",         "1.2.3-alpha.01",
        "-1.2.3",
    });
}

test "isVersion" {
    try expectValid(isVersion, &.{ "1.2", "0.0", "10.20.30", "1.0.0.1" });
    try expectInvalid(isVersion, &.{ "1", "01.2", "1.02", "1.", ".1", "1..2", "a.b", "1.2-beta", "", "1.2." });
}

test "isSlug" {
    try expectValid(isSlug, &.{ "hello", "hello-world", "hello-world-42", "a1-b2", "abc123" });
    try expectInvalid(isSlug, &.{ "", "-hello", "hello-", "hello--world", "Hello", "hello_world", "hello world", "hello!" });
}

test "isKebabCase" {
    try expectValid(isKebabCase, &.{ "hello-world", "Hello-World", "ABC-123", "a" });
    try expectInvalid(isKebabCase, &.{ "", "-a", "a-", "a--b", "a_b", "a b" });
}

test "isSnakeCase" {
    try expectValid(isSnakeCase, &.{ "hello", "hello_world", "hello_world_2", "a1_b2", "x" });
    try expectInvalid(isSnakeCase, &.{ "", "_hello", "hello_", "hello__world", "Hello", "helloWorld", "hello-world", "9lives", "hello_World" });
}

test "isScreamingSnakeCase" {
    try expectValid(isScreamingSnakeCase, &.{ "HELLO", "HELLO_WORLD", "MAX_SIZE_2", "A1" });
    try expectInvalid(isScreamingSnakeCase, &.{ "", "_HELLO", "HELLO_", "HELLO__WORLD", "Hello", "1ABC" });
}

test "isCamelCase" {
    try expectValid(isCamelCase, &.{ "hello", "helloWorld", "helloWorld123", "a", "x1Y" });
    try expectInvalid(isCamelCase, &.{ "", "Hello", "HelloWorld", "hello_world", "hello-world", "9lives", "hello world" });
}

test "isPascalCase" {
    try expectValid(isPascalCase, &.{ "Hello", "HelloWorld", "A", "X1Y2" });
    try expectInvalid(isPascalCase, &.{ "", "hello", "helloWorld", "Hello_World", "9Lives" });
}

test "isIdentifier" {
    try expectValid(isIdentifier, &.{ "hello", "_private", "$special", "camelCase123", "__init__", "A" });
    try expectInvalid(isIdentifier, &.{ "", "9lives", "hello-world", "hello world", "foo.bar", "foo@bar" });
}

test "isUsername" {
    // Only a-z, A-Z, 0-9, `_` and `-` — no spaces, dots, or specials.
    try expectValid(isUsername, &.{ "john", "john_doe", "john-doe1", "a", "ab", "user_name123", "John_Doe-42", "_john-", "123" });
    try expectInvalid(isUsername, &.{ "", "john.doe", ".john", "john.", "john..doe", "john doe", "john@doe", "john!", "café", "john_doe " });
}

test "short names alias the is* names" {
    try testing.expectEqual(isEmail("user@example.com"), emailAddr("user@example.com"));
    try testing.expectEqual(isEmail("nope"), emailAddr("nope"));
    try testing.expectEqual(isEmail("user@example.com"), email("user@example.com"));
    try testing.expectEqual(isIpv4("192.168.0.1"), ipv4("192.168.0.1"));
    try testing.expectEqual(isUrl("https://example.com"), url("https://example.com"));
    try testing.expectEqual(isUsername("john_doe-1"), username("john_doe-1"));
    try testing.expectEqual(isDate("2024-02-29"), date("2024-02-29"));
    try testing.expectEqual(isJson("{}"), json("{}"));
}

test "isHexColor" {
    try expectValid(isHexColor, &.{ "#fff", "#FFFF", "#ff0000", "#FF000080", "#12345678" });
    try expectInvalid(isHexColor, &.{ "fff", "#ff", "#fffff", "#ggg", "#12345g", "", "#", "#1234567" });
}

test "isCreditCard" {
    try expectValid(isCreditCard, &.{
        "4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111",
        "378282246310005",  "6011111111111117",    "5555555555554444",
    });
    try expectInvalid(isCreditCard, &.{
        "4111111111111112",     "4111 1111 1111 1112", "411111111111",
        "41111111111111111111", "abcd",                "",
        "4111a111111111111",
    });
}

test "isIban" {
    try expectValid(isIban, &.{
        "GB29 NWBK 6016 1331 9268 19", "GB29NWBK60161331926819",
        "DE89370400440532013000",      "FR1420041010050500013M02606",
    });
    try expectInvalid(isIban, &.{
        "GB29NWBK60161331926818", "gb29nwbk60161331926819", "",
        "GB29NWBK6016",           "123456789012345",        "GB2XNWBK60161331926819",
        "GB29NWBK6016133192681!",
    });
}

test "isIsbn" {
    try expectValid(isIsbn, &.{
        "978-3-16-148410-0", "9783161484100", "3-16-148410-X",
        "0-306-40615-2",     "0-8044-2957-X", "0-8044-2957-x",
    });
    try expectInvalid(isIsbn, &.{
        "978-3-16-148410-1", "0-306-40615-3", "97831614841",       "1234567890",
        "0-306-40615-X",     "",              "978-3-16-148410-X", "1234567890123",
    });
}

test "isSsn" {
    try expectValid(isSsn, &.{ "123-45-6789", "123456789", "078-05-1120" });
    try expectInvalid(isSsn, &.{
        "000-45-6789", "666-45-6789", "900-45-6789", "123-00-6789",
        "123-45-0000", "12345678",    "123-45-678",  "12a-45-6789",
        "123 45 6789", "",            "123-456-789", "999-99-9999",
    });
}

test "isUsZipCode" {
    try expectValid(isUsZipCode, &.{ "12345", "90210", "12345-6789", "00000" });
    try expectInvalid(isUsZipCode, &.{ "1234", "123456", "12345-678", "12345-67890", "abcde", "12345_6789", "" });
}

test "isPhoneNumber" {
    try expectValid(isPhoneNumber, &.{ "+14155552671", "+442071838750", "+12025550123", "+1234567", "+123456789012345" });
    try expectInvalid(isPhoneNumber, &.{
        "14155552671",     "+01234567",       "+123456",       "+1234567890123456",
        "+1 415 555 2671", "+1-415-555-2671", "++14155552671", "",
        "+",
    });
}

test "isCurrencyCode" {
    try expectValid(isCurrencyCode, &.{ "USD", "EUR", "JPY", "GBP" });
    try expectInvalid(isCurrencyCode, &.{ "usd", "US", "USDD", "U1D", "", "US D" });
}

test "isCountryCode" {
    try expectValid(isCountryCode, &.{ "US", "USA", "GB", "FRA", "DE" });
    try expectInvalid(isCountryCode, &.{ "us", "Us", "U", "USAA", "U1", "", "usa" });
}

test "isLanguageCode" {
    try expectValid(isLanguageCode, &.{ "en", "eng", "en-US", "en-GB", "zh-Hans", "zh-Hant-CN", "es-419", "en-US-posix" });
    try expectInvalid(isLanguageCode, &.{ "EN", "e", "english", "en-", "-en", "en--US", "en-U", "en-1", "123", "", "en_US", "en!" });
}

test "hex digests" {
    try expectValid(isMd5, &.{ "d41d8cd98f00b204e9800998ecf8427e", "D41D8CD98F00B204E9800998ECF8427E" });
    try expectValid(isSha1, &.{"da39a3ee5e6b4b0d3255bfef95601890afd80709"});
    try expectValid(isSha256, &.{"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"});
    try expectValid(isSha512, &.{"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"});
    try expectInvalid(isMd5, &.{ "", "d41d8cd98f00b204e9800998ecf8427", "g41d8cd98f00b204e9800998ecf8427e" });
    try expectInvalid(isSha1, &.{ "d41d8cd98f00b204e9800998ecf8427e", "" });
    try expectInvalid(isSha256, &.{ "da39a3ee5e6b4b0d3255bfef95601890afd80709", "" });
    try expectInvalid(isSha512, &.{ "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "" });
}

test "isDate" {
    try expectValid(isDate, &.{ "2024-02-29", "2000-02-29", "2023-01-31", "1999-12-31", "0001-01-01", "2024-04-30" });
    try expectInvalid(isDate, &.{
        "2023-02-29", "1900-02-29", "2024-13-01", "2024-00-01", "2024-01-00",
        "2024-04-31", "2024-1-01",  "24-01-01",   "2024/01/01", "2024-01-01Z",
        "",           "2024-02-30", "abcd-ef-gh", "2024-01-32",
    });
}

test "isTime" {
    try expectValid(isTime, &.{ "00:00", "23:59", "12:34:56", "12:34:56.789", "12:34.5" });
    try expectInvalid(isTime, &.{
        "24:00", "12:60", "12:34:60",  "12:34:56.",      "12:34:", "12:3", "1:34",
        "12-34", "",      "12:34:56Z", "12:34:56.789.1",
    });
}

test "isDateTime" {
    try expectValid(isDateTime, &.{
        "2024-01-15T10:30:00Z",     "2024-01-15T10:30:00+05:30",
        "2024-01-15T10:30:00-0500", "2024-01-15 10:30:00",
        "2024-02-29t23:59:59.999z", "2024-01-15T10:30+14",
        "2024-01-15T10:30",
    });
    try expectInvalid(isDateTime, &.{
        "2024-13-15T10:30:00Z",        "2024-01-15T25:30:00Z",      "2024-01-15",
        "2024-01-15T10:30:00+25:00",   "2024-01-15T10:30:00+05:60", "2024-01-15X10:30:00",
        "2024-01-15T10:30:00+5:30",    "",                          "2024-01-15T10:30:00UTC",
        "2024-01-15T10:30:00+0530:00",
    });
}

test "isUtf8" {
    try expectValid(isUtf8, &.{ "hello", "café", "héllo wörld", "😀 emoji", "日本語" });
    try expectInvalid(isUtf8, &.{ "", "\xff\xfe", "\xc3\x28", "\xe2\x82", "\x80" });
}

test "isBase64" {
    try expectValid(isBase64, &.{ "QQ==", "QUI=", "QUJD", "SGVsbG8sIFdvcmxkIQ==", "////", "++//" });
    try expectInvalid(isBase64, &.{ "", "QQ", "Q===", "====", "QQ=A", "QUJDRA", "SGVsbG8sIFdvcmxkIQ", "!!!!", "QQ== " });
}

test "isBase64Url" {
    try expectValid(isBase64Url, &.{ "QQ", "QUI", "QUJD", "QQ==", "QUI=", "SGVsbG8sIFdvcmxkIQ", "-_--", "PDw_Pz8-" });
    try expectInvalid(isBase64Url, &.{ "", "Q", "QQQQQ", "QQ+=", "Q===", "QQ=A", "====", "SGVsbG8sIFdvcmxkIQ===" });
}

test "isBase32" {
    try expectValid(isBase32, &.{ "MY======", "MZXQ====", "MZXW6===", "MZXW6YQ=", "MZXW6YTB", "MZXW6YTBOI======" });
    try expectInvalid(isBase32, &.{ "", "my======", "MZXW6YTBOI", "MZXW6YQ", "MY=====", "MZXW6YT1" });
}

test "isJson valid" {
    try expectValid(isJson, &.{
        "{}",        "[]",        "null",    "true",                                               "false",                                  "123",                "-0.5e+10", "0", "-0",
        "\"hello\"", "{\"a\":1}", "[1,2,3]", "{ \"key\": [true, null, {\"nested\": \"value\"}] }", "\"escapes: \\n \\t \\\" \\\\ \\u0041\"", "  {\"a\": [1,2]}  ",
        "\"café\"",
    });
}

test "isJson invalid" {
    try expectInvalid(isJson, &.{
        "",               "{",                  "}",   "[1,]",     "{\"a\":}",    "{\"a\":1,}",      "{'a':1}",
        "\"unterminated", "\"bad \\x escape\"", "01",  "1.",       "+.5",         "tru",             "nulll",
        "[1 2]",          "{\"a\" 1}",          "NaN", "Infinity", "\"\\u00G1\"", "\"line\nbreak\"", "[}",
        "{\"a\":1",       "1e",                 ".5",  "--1",
    });
}

test "isJson nesting depth limit" {
    var buf: [1200]u8 = undefined;
    // 100 levels deep is fine.
    @memset(buf[0..100], '[');
    @memset(buf[100..200], ']');
    try testing.expect(isJson(buf[0..200]));
    // 600 levels deep exceeds the limit.
    @memset(buf[0..600], '[');
    @memset(buf[600..1200], ']');
    try testing.expect(!isJson(buf[0..1200]));
}

test "isAbsolutePath" {
    try expectValid(isAbsolutePath, &.{
        "/",                     "/usr/bin",      "/home/user/file.txt",
        "C:\\Windows\\System32", "C:/Users/test", "\\\\server\\share",
        "//server/share",
    });
    try expectInvalid(isAbsolutePath, &.{
        "", "relative/path", "./here", "../up", "home/user", "C:relative", "\\single\\backslash",
    });
}

test "isRelativePath" {
    try expectValid(isRelativePath, &.{ "relative/path", "./here", "../up", "file.txt", "C:relative", ".", ".." });
    try expectInvalid(isRelativePath, &.{ "", "/absolute", "C:\\absolute", "\\\\server\\share" });
}

test "isPath" {
    try expectValid(isPath, &.{ "/absolute", "relative", ".", "file.txt", "a/b/c.txt" });
    try expectInvalid(isPath, &.{ "", "a\x00b" });
}
