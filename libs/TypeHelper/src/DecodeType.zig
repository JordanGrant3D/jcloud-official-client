//! DecodeType — the companion to `IsItA`, for when "is it a …?" is not
//! enough and you need the pieces.
//!
//! Every public function takes a `[]const u8` and returns a struct split
//! into its component parts, or `null` when the string is not a valid
//! value of that type (validity is exactly the `IsItA` check of the same
//! name — `DecodeType.emailAddr(s)` is non-null iff `IsItA.emailAddr(s)`):
//!
//! ```zig
//! const DecodeType = @import("DecodeType");
//!
//! if (DecodeType.emailAddr("first.last@sub.example.co.uk")) |mail| {
//!     // mail.local  == "first.last"
//!     // mail.domain == "sub.example.co.uk"
//!     // mail.tld    == "uk"
//! }
//! if (DecodeType.url("https://example.com:8080/p?q=1")) |site| {
//!     // site.scheme == "https", site.host == "example.com"
//!     // site.port   == 8080,      site.path == "/p", site.query == "q=1"
//! }
//! ```
//!
//! Conventions:
//! - No allocation. Every slice in a returned struct points into the
//!   input string, so the input must outlive the struct.
//! - `null` means "not a valid value of this type" — the same validity
//!   rules as the matching `IsItA` function (no trimming, ASCII-oriented,
//!   format only).
//! - Function names match the short names in `IsItA` (`emailAddr`,
//!   `ipv4`, `macAddress`, …). A few obvious synonyms are aliased:
//!   `email` for `emailAddr`. `website` is `url` plus a fallback for a
//!   bare domain name like `www.example.com` (scheme-less, `scheme`
//!   comes back as `""`).
//! - This module imports the `IsItA` module from the same package for
//!   validation (wired up in `build.zig`); taking the `DecodeType`
//!   module from the package brings that dependency along.

const std = @import("std");
const IsItA = @import("IsItA");

// ---------------------------------------------------------------------------
// Small helpers (all private)
// ---------------------------------------------------------------------------

fn isDigit(c: u8) bool {
    return std.ascii.isDigit(c);
}

fn hexValue(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => 0,
    };
}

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

fn parseHexPair(s: []const u8) u8 {
    // Caller has validated the input, so both characters are hex digits.
    return (hexValue(s[0]) << 4) | hexValue(s[1]);
}

fn stripTrailingDot(s: []const u8) []const u8 {
    if (s.len > 0 and s[s.len - 1] == '.') return s[0 .. s.len - 1];
    return s;
}

/// The final label of a (validated) domain/host name — its TLD-ish tail —
/// or null if there is no dot. A trailing dot is ignored.
fn lastLabel(s: []const u8) ?[]const u8 {
    const h = stripTrailingDot(s);
    const dot = std.mem.lastIndexOfScalar(u8, h, '.') orelse return null;
    if (dot + 1 >= h.len) return null;
    return h[dot + 1 ..];
}

// ---------------------------------------------------------------------------
// Email addresses
// ---------------------------------------------------------------------------

/// An email address broken into its parts. All slices point into the
/// input; `local`/`domain` are exactly the text before/after the `@`
/// (a quoted local part keeps its quotes), and `domain` keeps IP-literal
/// brackets when present.
pub const Email = struct {
    /// The full address, exactly as given.
    address: []const u8,
    /// Alias of `address`: the full address.
    email: []const u8,
    /// Local part (before the `@`), quotes included if quoted.
    local: []const u8,
    /// Alias of `local`.
    localPart: []const u8,
    /// Domain part (after the `@`), brackets included for IP literals.
    domain: []const u8,
    /// Final label of the domain, or null for an IP-literal domain.
    tld: ?[]const u8,
    /// True iff the domain was a bracketed IP literal like `[192.0.2.1]`.
    isIpLiteral: bool,
};

/// Splits an email address into local part and domain. Null if
/// `IsItA.emailAddr(s)` is false.
pub fn emailAddr(s: []const u8) ?Email {
    if (!IsItA.emailAddr(s)) return null;
    var at: usize = undefined;
    if (s[0] == '"') {
        // Quoted local part: find its closing quote, `@` follows it.
        var i: usize = 1;
        var closed = false;
        while (i < s.len) : (i += 1) {
            if (s[i] == '\\') {
                i += 1;
            } else if (s[i] == '"') {
                closed = true;
                i += 1;
                break;
            }
        }
        if (!closed or i >= s.len or s[i] != '@') return null;
        at = i;
    } else {
        at = std.mem.indexOfScalar(u8, s, '@') orelse return null;
    }
    const domain_part = s[at + 1 ..];
    const is_ip_literal = domain_part.len > 0 and domain_part[0] == '[';
    return .{
        .address = s,
        .email = s,
        .local = s[0..at],
        .localPart = s[0..at],
        .domain = domain_part,
        .tld = if (is_ip_literal) null else lastLabel(domain_part),
        .isIpLiteral = is_ip_literal,
    };
}

/// Alias of `emailAddr`.
pub const email = emailAddr;

// ---------------------------------------------------------------------------
// Domain names and host names
// ---------------------------------------------------------------------------

/// A domain name split into subdomain / domain / TLD, where "domain" is
/// the last two labels (`example.com` in `www.example.com`). This is a
/// plain label split, not a public-suffix lookup, so in
/// `www.example.co.uk` the domain is `co.uk` and the subdomain is
/// `www.example`. All slices point into the input.
pub const Domain = struct {
    /// The full host name, with any trailing dot removed.
    host: []const u8,
    /// The last two labels (the label before the TLD, plus the TLD).
    domain: []const u8,
    /// Everything before `domain`, or null if there is none.
    subdomain: ?[]const u8,
    /// The final label.
    tld: []const u8,
    /// Number of dot-separated labels in `host`.
    labelCount: usize,
};

/// Splits a domain name into subdomain, domain, and TLD. Null if
/// `IsItA.domain(s)` is false.
pub fn domain(s: []const u8) ?Domain {
    if (!IsItA.domain(s)) return null;
    const host = stripTrailingDot(s);
    const tld_dot = std.mem.lastIndexOfScalar(u8, host, '.') orelse return null;
    var subdomain: ?[]const u8 = null;
    var dom = host;
    if (std.mem.lastIndexOfScalar(u8, host[0..tld_dot], '.')) |prev_dot| {
        subdomain = host[0..prev_dot];
        dom = host[prev_dot + 1 ..];
    }
    var label_count: usize = 1;
    for (host) |c| {
        if (c == '.') label_count += 1;
    }
    return .{
        .host = host,
        .domain = dom,
        .subdomain = subdomain,
        .tld = host[tld_dot + 1 ..],
        .labelCount = label_count,
    };
}

/// A host name (see `Domain`, but for names without a required TLD).
pub const Hostname = struct {
    /// The full host name, with any trailing dot removed.
    host: []const u8,
    /// The final label, or null for a single-label name like `localhost`.
    tld: ?[]const u8,
    /// Number of dot-separated labels in `host`.
    labelCount: usize,
};

/// Splits a host name. Null if `IsItA.hostname(s)` is false.
pub fn hostname(s: []const u8) ?Hostname {
    if (!IsItA.hostname(s)) return null;
    const host = stripTrailingDot(s);
    var label_count: usize = 1;
    for (host) |c| {
        if (c == '.') label_count += 1;
    }
    return .{
        .host = host,
        .tld = lastLabel(host),
        .labelCount = label_count,
    };
}

// ---------------------------------------------------------------------------
// URLs / websites
// ---------------------------------------------------------------------------

/// A URL broken into its components. All slices point into the input.
/// `host` has no brackets (an IPv6 host is given bare, see `isIpv6`);
/// `path` is `""` when the URL has no path part; `query`/`fragment` are
/// null when absent (an empty query after a bare `?` gives `""`).
pub const Url = struct {
    /// The full URL, exactly as given.
    url: []const u8,
    /// Scheme before `://`, e.g. `https`.
    scheme: []const u8,
    /// Everything before the host's `@`, or null if there is no userinfo.
    userinfo: ?[]const u8,
    /// User name part of the userinfo (before its first `:`), or null.
    username: ?[]const u8,
    /// Password part of the userinfo (after its first `:`), or null.
    password: ?[]const u8,
    /// Host: a host name, an IPv4 address, or a bare IPv6 address
    /// (brackets removed).
    host: []const u8,
    /// The host if it is a domain name, else null (IP hosts, single
    /// labels). A trailing dot is removed.
    domain: ?[]const u8,
    /// Final label of a domain host, else null.
    tld: ?[]const u8,
    /// True iff the host was a bracketed IPv6 literal.
    isIpv6: bool,
    /// Port number, or null if the URL has no `:port`.
    port: ?u16,
    /// Path part, including its leading `/`; `""` if there is none.
    path: []const u8,
    /// Query string after `?` (without the `?`), or null if absent.
    query: ?[]const u8,
    /// Fragment after `#` (without the `#`), or null if absent.
    fragment: ?[]const u8,
};

fn decodeUrl(s: []const u8) ?Url {
    // The caller has already validated `s` with IsItA, so the pieces
    // below are guaranteed to be present; the `orelse`/`catch` branches
    // are only defensive.
    const scheme_end = std.mem.indexOf(u8, s, "://") orelse return null;
    const scheme = s[0..scheme_end];
    const rest = s[scheme_end + 3 ..];

    var auth_end: usize = 0;
    while (auth_end < rest.len and rest[auth_end] != '/' and rest[auth_end] != '?' and rest[auth_end] != '#') : (auth_end += 1) {}
    const authority = rest[0..auth_end];
    const remainder = rest[auth_end..];

    var userinfo: ?[]const u8 = null;
    var user_name: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    var hostport = authority;
    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
        userinfo = authority[0..at];
        if (std.mem.indexOfScalar(u8, userinfo.?, ':')) |colon| {
            user_name = userinfo.?[0..colon];
            password = userinfo.?[colon + 1 ..];
        } else {
            user_name = userinfo;
        }
        hostport = authority[at + 1 ..];
    }

    var host: []const u8 = undefined;
    var is_ipv6 = false;
    var port_value: ?u16 = null;
    if (hostport.len > 0 and hostport[0] == '[') {
        const close = std.mem.indexOfScalar(u8, hostport, ']') orelse return null;
        host = hostport[1..close];
        is_ipv6 = true;
        const after = hostport[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return null;
            port_value = std.fmt.parseInt(u16, after[1..], 10) catch return null;
        }
    } else if (std.mem.indexOfScalar(u8, hostport, ':')) |colon| {
        host = hostport[0..colon];
        port_value = std.fmt.parseInt(u16, hostport[colon + 1 ..], 10) catch return null;
    } else {
        host = hostport;
    }

    var path_end: usize = 0;
    while (path_end < remainder.len and remainder[path_end] != '?' and remainder[path_end] != '#') : (path_end += 1) {}
    const path = remainder[0..path_end];
    var tail = remainder[path_end..];
    var query: ?[]const u8 = null;
    var fragment: ?[]const u8 = null;
    if (tail.len > 0 and tail[0] == '?') {
        tail = tail[1..];
        if (std.mem.indexOfScalar(u8, tail, '#')) |hash| {
            query = tail[0..hash];
            fragment = tail[hash + 1 ..];
        } else {
            query = tail;
        }
    } else if (tail.len > 0 and tail[0] == '#') {
        fragment = tail[1..];
    }

    const is_domain = IsItA.domain(host);
    return .{
        .url = s,
        .scheme = scheme,
        .userinfo = userinfo,
        .username = user_name,
        .password = password,
        .host = host,
        .domain = if (is_domain) stripTrailingDot(host) else null,
        .tld = if (is_domain) lastLabel(host) else null,
        .isIpv6 = is_ipv6,
        .port = port_value,
        .path = path,
        .query = query,
        .fragment = fragment,
    };
}

/// Splits a URL into scheme, userinfo, host, port, path, query, and
/// fragment. Null if `IsItA.url(s)` is false.
pub fn url(s: []const u8) ?Url {
    if (!IsItA.url(s)) return null;
    return decodeUrl(s);
}

/// Decodes a website address: a full URL as in `url`, or a bare domain
/// name like `www.example.com` (in which case `scheme` is `""` and the
/// URL-only fields are empty/null). Null if neither matches.
pub fn website(s: []const u8) ?Url {
    if (url(s)) |u| return u;
    const dom = domain(s) orelse return null;
    return .{
        .url = s,
        .scheme = "",
        .userinfo = null,
        .username = null,
        .password = null,
        .host = dom.host,
        .domain = dom.host,
        .tld = dom.tld,
        .isIpv6 = false,
        .port = null,
        .path = "",
        .query = null,
        .fragment = null,
    };
}

/// Like `url`, but the scheme must be `http`/`https`. Null if
/// `IsItA.httpUrl(s)` is false.
pub fn httpUrl(s: []const u8) ?Url {
    if (!IsItA.httpUrl(s)) return null;
    return decodeUrl(s);
}

// ---------------------------------------------------------------------------
// IP addresses and MAC addresses
// ---------------------------------------------------------------------------

/// A parsed IPv4 address.
pub const Ipv4 = struct {
    /// The full address, exactly as given.
    address: []const u8,
    /// The four octets.
    octets: [4]u8,
};

/// Splits a dotted-quad IPv4 address into its octets. Null if
/// `IsItA.ipv4(s)` is false.
pub fn ipv4(s: []const u8) ?Ipv4 {
    if (!IsItA.ipv4(s)) return null;
    var octets: [4]u8 = undefined;
    var i: usize = 0;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        octets[i] = std.fmt.parseInt(u8, part, 10) catch return null;
        i += 1;
    }
    if (i != 4) return null;
    return .{ .address = s, .octets = octets };
}

/// A parsed IPv6 address, expanded to its eight 16-bit groups
/// (`::` compression and any embedded IPv4 tail already resolved).
pub const Ipv6 = struct {
    /// The full address, exactly as given.
    address: []const u8,
    /// The eight groups, most significant first.
    groups: [8]u16,
};

fn collectV6Side(side: []const u8, out: *[8]u16, count: *usize) void {
    if (side.len == 0) return;
    var it = std.mem.splitScalar(u8, side, ':');
    while (it.next()) |token| {
        if (std.mem.indexOfScalar(u8, token, '.')) |_| {
            // Embedded IPv4 tail: two groups. Validated already.
            const v4 = ipv4(token) orelse continue;
            out[count.*] = (@as(u16, v4.octets[0]) << 8) | v4.octets[1];
            count.* += 1;
            out[count.*] = (@as(u16, v4.octets[2]) << 8) | v4.octets[3];
            count.* += 1;
        } else {
            var v: u16 = 0;
            for (token) |c| v = (v << 4) | hexValue(c);
            out[count.*] = v;
            count.* += 1;
        }
    }
}

/// Parses an IPv6 address into its eight groups. Null if
/// `IsItA.ipv6(s)` is false.
pub fn ipv6(s: []const u8) ?Ipv6 {
    if (!IsItA.ipv6(s)) return null;
    var groups: [8]u16 = @splat(0);
    if (std.mem.indexOf(u8, s, "::")) |idx| {
        var head: [8]u16 = undefined;
        var head_count: usize = 0;
        collectV6Side(s[0..idx], &head, &head_count);
        var tail: [8]u16 = undefined;
        var tail_count: usize = 0;
        collectV6Side(s[idx + 2 ..], &tail, &tail_count);
        for (head[0..head_count], 0..) |g, i| groups[i] = g;
        const tail_start = 8 - tail_count;
        for (tail[0..tail_count], 0..) |g, i| groups[tail_start + i] = g;
    } else {
        var tmp: [8]u16 = undefined;
        var n: usize = 0;
        collectV6Side(s, &tmp, &n);
        for (tmp[0..n], 0..) |g, i| groups[i] = g;
    }
    return .{ .address = s, .groups = groups };
}

/// Which version an `Ip` is.
pub const IpVersion = enum { v4, v6 };

/// A parsed IP address of either version; exactly one of `ipv4`/`ipv6`
/// is non-null, matching `version`.
pub const Ip = struct {
    /// The full address, exactly as given.
    address: []const u8,
    version: IpVersion,
    ipv4: ?Ipv4,
    ipv6: ?Ipv6,
};

/// Parses an IPv4 or IPv6 address. Null if `IsItA.ip(s)` is false.
pub fn ip(s: []const u8) ?Ip {
    if (ipv4(s)) |v4| return .{ .address = s, .version = .v4, .ipv4 = v4, .ipv6 = null };
    if (ipv6(s)) |v6| return .{ .address = s, .version = .v6, .ipv4 = null, .ipv6 = v6 };
    return null;
}

/// A parsed MAC address.
pub const MacAddress = struct {
    /// The full address, exactly as given.
    address: []const u8,
    /// The six octets.
    octets: [6]u8,
    /// The separator used between octets (`:` or `-`).
    separator: u8,
};

/// Splits a MAC address into its six octets. Null if
/// `IsItA.macAddress(s)` is false.
pub fn macAddress(s: []const u8) ?MacAddress {
    if (!IsItA.macAddress(s)) return null;
    var octets: [6]u8 = undefined;
    for (0..6) |i| {
        octets[i] = parseHexPair(s[i * 3 ..][0..2]);
    }
    return .{ .address = s, .octets = octets, .separator = s[2] };
}

// ---------------------------------------------------------------------------
// Ports, dates, and times
// ---------------------------------------------------------------------------

/// A parsed port number.
pub const Port = struct {
    /// The digits, exactly as given (leading zeros kept).
    text: []const u8,
    /// The numeric value, 0..=65535.
    value: u16,
};

/// Parses a port number. Null if `IsItA.port(s)` is false.
pub fn port(s: []const u8) ?Port {
    if (!IsItA.port(s)) return null;
    const value = std.fmt.parseInt(u16, s, 10) catch return null;
    return .{ .text = s, .value = value };
}

/// A parsed calendar date.
pub const Date = struct {
    text: []const u8,
    year: u32,
    month: u32,
    day: u32,
};

/// Parses an ISO date `YYYY-MM-DD`. Null if `IsItA.date(s)` is false.
pub fn date(s: []const u8) ?Date {
    if (!IsItA.date(s)) return null;
    return .{
        .text = s,
        .year = parseNDigits(s, 0, 4) orelse return null,
        .month = parseNDigits(s, 5, 2) orelse return null,
        .day = parseNDigits(s, 8, 2) orelse return null,
    };
}

/// A parsed time of day. `second` is 0 when no `:SS` part was given
/// (see `hasSeconds`); `fraction` is the digits after the `.`, if any.
pub const Time = struct {
    text: []const u8,
    hour: u32,
    minute: u32,
    second: u32,
    hasSeconds: bool,
    fraction: ?[]const u8,
};

/// Parses a time `HH:MM` with optional `:SS`/`.fraction`. Null if
/// `IsItA.time(s)` is false.
pub fn time(s: []const u8) ?Time {
    if (!IsItA.time(s)) return null;
    const has_seconds = s.len >= 8 and s[5] == ':';
    return .{
        .text = s,
        .hour = parseNDigits(s, 0, 2) orelse return null,
        .minute = parseNDigits(s, 3, 2) orelse return null,
        .second = if (has_seconds) parseNDigits(s, 6, 2) orelse return null else 0,
        .hasSeconds = has_seconds,
        .fraction = if (std.mem.indexOfScalar(u8, s, '.')) |dot| s[dot + 1 ..] else null,
    };
}

/// A parsed date-time: a `Date` and a `Time` plus the raw zone slice
/// (`Z`, `+05:30`, …, or null) and the separator that joined them.
pub const DateTime = struct {
    /// The full date-time, exactly as given.
    text: []const u8,
    date: Date,
    time: Time,
    /// Raw zone text (`Z`, `+05`, `-0500`, …), or null if none was given.
    zone: ?[]const u8,
    /// The character between date and time: `T`, `t`, or space.
    separator: u8,
};

/// Parses an ISO 8601 / RFC 3339 date-time. Null if
/// `IsItA.dateTime(s)` is false.
pub fn dateTime(s: []const u8) ?DateTime {
    if (!IsItA.dateTime(s)) return null;
    var time_end: usize = 11 + 5; // "HH:MM"
    if (time_end < s.len and s[time_end] == ':') time_end += 3;
    if (time_end < s.len and s[time_end] == '.') {
        time_end += 1;
        while (time_end < s.len and isDigit(s[time_end])) time_end += 1;
    }
    return .{
        .text = s,
        .date = date(s[0..10]) orelse return null,
        .time = time(s[11..time_end]) orelse return null,
        .zone = if (time_end < s.len) s[time_end..] else null,
        .separator = s[10],
    };
}

// ---------------------------------------------------------------------------
// Versions, UUIDs, colours, MIME types, JWTs
// ---------------------------------------------------------------------------

/// A parsed semantic version. The numeric core fields are null only if a
/// component is too large for a `u64` (the string is still a valid
/// semver per `IsItA.semver`); `prerelease`/`build` are the raw slices
/// after `-`/`+`, or null when absent.
pub const Semver = struct {
    text: []const u8,
    major: ?u64,
    minor: ?u64,
    patch: ?u64,
    prerelease: ?[]const u8,
    build: ?[]const u8,
};

fn parseU64OrNull(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 10) catch null;
}

/// Parses a SemVer 2.0.0 version. Null if `IsItA.semver(s)` is false.
pub fn semver(s: []const u8) ?Semver {
    if (!IsItA.semver(s)) return null;
    var rest = s;
    var build: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, rest, '+')) |plus| {
        build = rest[plus + 1 ..];
        rest = rest[0..plus];
    }
    var prerelease: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, rest, '-')) |dash| {
        prerelease = rest[dash + 1 ..];
        rest = rest[0..dash];
    }
    var parts: [3][]const u8 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, rest, '.');
    while (it.next()) |part| {
        if (count >= 3) return null;
        parts[count] = part;
        count += 1;
    }
    if (count != 3) return null;
    return .{
        .text = s,
        .major = parseU64OrNull(parts[0]),
        .minor = parseU64OrNull(parts[1]),
        .patch = parseU64OrNull(parts[2]),
        .prerelease = prerelease,
        .build = build,
    };
}

/// A parsed UUID: its five hex groups (slices into the input, dashes
/// removed) plus version/variant nibble information. For the nil and
/// max UUIDs, `version` and `variant` are null.
pub const Uuid = struct {
    text: []const u8,
    /// Hex groups of 8-4-4-4-12 characters, in order.
    groups: [5][]const u8,
    /// Version nibble (1-8) as a number, or null (nil/max UUID).
    version: ?u8,
    /// Variant nibble character (`8`, `9`, `a`, `b`, …), or null.
    variant: ?u8,
    isNil: bool,
    isMax: bool,
};

/// Splits a UUID into its groups. Null if `IsItA.uuid(s)` is false.
pub fn uuid(s: []const u8) ?Uuid {
    if (!IsItA.uuid(s)) return null;
    var is_nil = true;
    var is_max = true;
    for (s) |c| {
        if (c == '-') continue;
        if (c != '0') is_nil = false;
        if (c != 'f' and c != 'F') is_max = false;
    }
    const version_nibble = s[14];
    const variant_nibble = s[19];
    return .{
        .text = s,
        .groups = .{ s[0..8], s[9..13], s[14..18], s[19..23], s[24..36] },
        .version = if (version_nibble >= '1' and version_nibble <= '8') version_nibble - '0' else null,
        .variant = switch (variant_nibble) {
            '8', '9', 'a', 'b', 'A', 'B' => variant_nibble,
            else => null,
        },
        .isNil = is_nil,
        .isMax = is_max,
    };
}

/// A parsed hex colour. `a` is 255 when the input has no alpha digits;
/// 3/4-digit forms are expanded by doubling each nibble.
pub const HexColor = struct {
    text: []const u8,
    r: u8,
    g: u8,
    b: u8,
    a: u8,
    hasAlpha: bool,
};

fn expandNibble(c: u8) u8 {
    const v = hexValue(c);
    return (v << 4) | v;
}

/// Parses `#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`. Null if
/// `IsItA.hexColor(s)` is false.
pub fn hexColor(s: []const u8) ?HexColor {
    if (!IsItA.hexColor(s)) return null;
    const d = s[1..];
    return switch (d.len) {
        3 => .{ .text = s, .r = expandNibble(d[0]), .g = expandNibble(d[1]), .b = expandNibble(d[2]), .a = 255, .hasAlpha = false },
        4 => .{ .text = s, .r = expandNibble(d[0]), .g = expandNibble(d[1]), .b = expandNibble(d[2]), .a = expandNibble(d[3]), .hasAlpha = true },
        6 => .{ .text = s, .r = parseHexPair(d[0..2]), .g = parseHexPair(d[2..4]), .b = parseHexPair(d[4..6]), .a = 255, .hasAlpha = false },
        8 => .{ .text = s, .r = parseHexPair(d[0..2]), .g = parseHexPair(d[2..4]), .b = parseHexPair(d[4..6]), .a = parseHexPair(d[6..8]), .hasAlpha = true },
        else => null,
    };
}

/// A parsed MIME type. `parameters` is the raw text after the first
/// `;` (leading/trailing whitespace removed) — parse it further with
/// your own `name=value` splitting if you need individual parameters.
pub const MimeType = struct {
    text: []const u8,
    /// Part before the `/`, e.g. `text`.
    type: []const u8,
    /// Part after the `/`, before any `;`, e.g. `plain`.
    subtype: []const u8,
    /// Raw parameters after the first `;`, or null if there are none.
    parameters: ?[]const u8,
};

fn isTokenChar(c: u8) bool {
    if (std.ascii.isAlphanumeric(c)) return true;
    return switch (c) {
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

/// Splits a MIME type into type, subtype, and raw parameters. Null if
/// `IsItA.mimeType(s)` is false.
pub fn mimeType(s: []const u8) ?MimeType {
    if (!IsItA.mimeType(s)) return null;
    const slash = std.mem.indexOfScalar(u8, s, '/') orelse return null;
    var end = slash + 1;
    while (end < s.len and isTokenChar(s[end])) end += 1;
    var parameters: ?[]const u8 = null;
    if (std.mem.indexOfScalarPos(u8, s, end, ';')) |semi| {
        var start = semi + 1;
        while (start < s.len and (s[start] == ' ' or s[start] == '\t')) start += 1;
        var stop = s.len;
        while (stop > start and (s[stop - 1] == ' ' or s[stop - 1] == '\t')) stop -= 1;
        parameters = s[start..stop];
    }
    return .{
        .text = s,
        .type = s[0..slash],
        .subtype = s[slash + 1 .. end],
        .parameters = parameters,
    };
}

/// A JWT split into its three segments (still base64url-encoded —
/// decoding the JSON inside them is left to you, as is verifying the
/// signature).
pub const Jwt = struct {
    text: []const u8,
    header: []const u8,
    payload: []const u8,
    signature: []const u8,
};

/// Splits a JWT into header, payload, and signature segments. Null if
/// `IsItA.jwt(s)` is false.
pub fn jwt(s: []const u8) ?Jwt {
    if (!IsItA.jwt(s)) return null;
    const d1 = std.mem.indexOfScalar(u8, s, '.') orelse return null;
    const d2 = std.mem.indexOfScalarPos(u8, s, d1 + 1, '.') orelse return null;
    return .{
        .text = s,
        .header = s[0..d1],
        .payload = s[d1 + 1 .. d2],
        .signature = s[d2 + 1 ..],
    };
}

// ---------------------------------------------------------------------------
// Numbers, phone numbers, usernames
// ---------------------------------------------------------------------------

/// A parsed E.164 phone number. Country-code splitting is not attempted
/// (that needs a country table); `digits` is the number without its `+`.
pub const PhoneNumber = struct {
    text: []const u8,
    /// Digits after the leading `+`.
    digits: []const u8,
    digitCount: usize,
};

/// Parses an E.164 phone number. Null if `IsItA.phoneNumber(s)` is false.
pub fn phoneNumber(s: []const u8) ?PhoneNumber {
    if (!IsItA.phoneNumber(s)) return null;
    return .{ .text = s, .digits = s[1..], .digitCount = s.len - 1 };
}

/// A parsed integer literal. `value` is null only if the literal does
/// not fit in an `i128` (it is still an integer per `IsItA.integer`).
pub const Integer = struct {
    text: []const u8,
    value: ?i128,
};

/// Parses an integer literal into an `i128` where possible. Null if
/// `IsItA.integer(s)` is false.
pub fn integer(s: []const u8) ?Integer {
    if (!IsItA.integer(s)) return null;
    const digits = if (s.len > 0 and s[0] == '+') s[1..] else s;
    return .{ .text = s, .value = std.fmt.parseInt(i128, digits, 10) catch null };
}

/// A parsed decimal number. `value` is null only if the literal overflows
/// an `f64`.
pub const Decimal = struct {
    text: []const u8,
    value: ?f64,
    hasFraction: bool,
    hasExponent: bool,
};

/// Parses a decimal literal into an `f64` where possible. Null if
/// `IsItA.decimal(s)` is false.
pub fn decimal(s: []const u8) ?Decimal {
    if (!IsItA.decimal(s)) return null;
    var has_fraction = false;
    var has_exponent = false;
    for (s) |c| {
        if (c == '.' and !has_exponent) has_fraction = true;
        if (c == 'e' or c == 'E') has_exponent = true;
    }
    return .{
        .text = s,
        .value = std.fmt.parseFloat(f64, s) catch null,
        .hasFraction = has_fraction,
        .hasExponent = has_exponent,
    };
}

/// A parsed latitude: a `Decimal` already known to be in -90..=90.
pub const Latitude = Decimal;

/// Parses a latitude. Null if `IsItA.latitude(s)` is false.
pub fn latitude(s: []const u8) ?Latitude {
    if (!IsItA.latitude(s)) return null;
    return decimal(s);
}

/// A parsed longitude: a `Decimal` already known to be in -180..=180.
pub const Longitude = Decimal;

/// Parses a longitude. Null if `IsItA.longitude(s)` is false.
pub fn longitude(s: []const u8) ?Longitude {
    if (!IsItA.longitude(s)) return null;
    return decimal(s);
}

/// A parsed username. The allowed character set is letters, digits,
/// `_`, and `-` (see `IsItA.username`), so there is nothing further to
/// split — this just confirms validity and hands back the slice.
pub const Username = struct {
    text: []const u8,
    /// Alias of `text`.
    name: []const u8,
};

/// Confirms a username. Null if `IsItA.username(s)` is false.
pub fn username(s: []const u8) ?Username {
    if (!IsItA.username(s)) return null;
    return .{ .text = s, .name = s };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "emailAddr" {
    const e = emailAddr("first.last+tag@sub.example.co.uk").?;
    try testing.expectEqualStrings("first.last+tag@sub.example.co.uk", e.address);
    try testing.expectEqualStrings("first.last+tag@sub.example.co.uk", e.email);
    try testing.expectEqualStrings("first.last+tag", e.local);
    try testing.expectEqualStrings("first.last+tag", e.localPart);
    try testing.expectEqualStrings("sub.example.co.uk", e.domain);
    try testing.expectEqualStrings("uk", e.tld.?);
    try testing.expect(!e.isIpLiteral);

    const ip_literal = emailAddr("user@[192.0.2.1]").?;
    try testing.expectEqualStrings("user", ip_literal.local);
    try testing.expectEqualStrings("[192.0.2.1]", ip_literal.domain);
    try testing.expect(ip_literal.tld == null);
    try testing.expect(ip_literal.isIpLiteral);

    const quoted = emailAddr("\"quoted @ local\"@example.com").?;
    try testing.expectEqualStrings("\"quoted @ local\"", quoted.local);
    try testing.expectEqualStrings("example.com", quoted.domain);
    try testing.expectEqualStrings("com", quoted.tld.?);

    try testing.expect(emailAddr("not-an-email") == null);
    try testing.expect(email("user@example.com") != null);
}

test "domain and hostname" {
    const d = domain("www.example.com").?;
    try testing.expectEqualStrings("www.example.com", d.host);
    try testing.expectEqualStrings("example.com", d.domain);
    try testing.expectEqualStrings("www", d.subdomain.?);
    try testing.expectEqualStrings("com", d.tld);
    try testing.expectEqual(3, d.labelCount);

    const bare = domain("example.com.").?;
    try testing.expectEqualStrings("example.com", bare.host);
    try testing.expect(bare.subdomain == null);
    try testing.expectEqual(2, bare.labelCount);

    try testing.expect(domain("localhost") == null);
    try testing.expect(domain("not a domain") == null);

    const h = hostname("my-host.example.com.").?;
    try testing.expectEqualStrings("my-host.example.com", h.host);
    try testing.expectEqualStrings("com", h.tld.?);
    try testing.expectEqual(3, h.labelCount);

    const single = hostname("localhost").?;
    try testing.expect(single.tld == null);
    try testing.expectEqual(1, single.labelCount);
    try testing.expect(hostname("exam_ple.com") == null);
}

test "url and website" {
    const u = url("https://user:pass@example.com:8080/a/b?x=1&y=2#frag").?;
    try testing.expectEqualStrings("https://user:pass@example.com:8080/a/b?x=1&y=2#frag", u.url);
    try testing.expectEqualStrings("https", u.scheme);
    try testing.expectEqualStrings("user:pass", u.userinfo.?);
    try testing.expectEqualStrings("user", u.username.?);
    try testing.expectEqualStrings("pass", u.password.?);
    try testing.expectEqualStrings("example.com", u.host);
    try testing.expectEqualStrings("example.com", u.domain.?);
    try testing.expectEqualStrings("com", u.tld.?);
    try testing.expect(!u.isIpv6);
    try testing.expectEqual(8080, u.port.?);
    try testing.expectEqualStrings("/a/b", u.path);
    try testing.expectEqualStrings("x=1&y=2", u.query.?);
    try testing.expectEqualStrings("frag", u.fragment.?);

    const bare = website("http://example.com").?;
    try testing.expectEqualStrings("http", bare.scheme);
    try testing.expect(bare.userinfo == null);
    try testing.expect(bare.username == null);
    try testing.expect(bare.port == null);
    try testing.expectEqualStrings("", bare.path);
    try testing.expect(bare.query == null);
    try testing.expect(bare.fragment == null);

    const ip_url = url("https://[2001:db8::1]:8443/p?q=1").?;
    try testing.expectEqualStrings("2001:db8::1", ip_url.host);
    try testing.expect(ip_url.isIpv6);
    try testing.expect(ip_url.domain == null);
    try testing.expect(ip_url.tld == null);
    try testing.expectEqual(8443, ip_url.port.?);
    try testing.expectEqualStrings("/p", ip_url.path);
    try testing.expectEqualStrings("q=1", ip_url.query.?);

    const q_only = url("https://example.com?query=only").?;
    try testing.expectEqualStrings("", q_only.path);
    try testing.expectEqualStrings("query=only", q_only.query.?);

    // website also accepts a bare domain name (no scheme).
    const bare_site = website("www.example.com").?;
    try testing.expectEqualStrings("", bare_site.scheme);
    try testing.expectEqualStrings("www.example.com", bare_site.host);
    try testing.expectEqualStrings("www.example.com", bare_site.domain.?);
    try testing.expectEqualStrings("com", bare_site.tld.?);
    try testing.expect(bare_site.port == null);
    try testing.expect(website("localhost") == null);

    try testing.expect(url("example.com") == null);
    try testing.expect(httpUrl("ftp://example.com") == null);
    try testing.expect(httpUrl("https://example.com") != null);
}

test "ipv4, ipv6, ip, macAddress" {
    const v4 = ipv4("192.168.0.1").?;
    try testing.expectEqual([4]u8{ 192, 168, 0, 1 }, v4.octets);
    try testing.expect(ipv4("256.0.0.1") == null);

    const full = ipv6("2001:db8:85a3:0:0:8a2e:370:7334").?;
    try testing.expectEqual([8]u16{ 0x2001, 0x0db8, 0x85a3, 0, 0, 0x8a2e, 0x0370, 0x7334 }, full.groups);

    const compressed = ipv6("2001:db8::1").?;
    try testing.expectEqual([8]u16{ 0x2001, 0x0db8, 0, 0, 0, 0, 0, 1 }, compressed.groups);

    const loopback = ipv6("::1").?;
    try testing.expectEqual([8]u16{ 0, 0, 0, 0, 0, 0, 0, 1 }, loopback.groups);

    const unspec = ipv6("::").?;
    try testing.expectEqual([8]u16{ 0, 0, 0, 0, 0, 0, 0, 0 }, unspec.groups);

    const mapped = ipv6("::ffff:192.0.2.1").?;
    try testing.expectEqual([8]u16{ 0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201 }, mapped.groups);

    try testing.expect(ipv6("1::2::3") == null);

    const any = ip("8.8.8.8").?;
    try testing.expectEqual(IpVersion.v4, any.version);
    try testing.expectEqual([4]u8{ 8, 8, 8, 8 }, any.ipv4.?.octets);
    try testing.expect(any.ipv6 == null);

    const any6 = ip("::1").?;
    try testing.expectEqual(IpVersion.v6, any6.version);
    try testing.expect(any6.ipv4 == null);
    try testing.expect(ip("hello") == null);

    const mac = macAddress("00:1B:44:11:3A:B7").?;
    try testing.expectEqual([6]u8{ 0x00, 0x1b, 0x44, 0x11, 0x3a, 0xb7 }, mac.octets);
    try testing.expectEqual(@as(u8, ':'), mac.separator);
    const mac2 = macAddress("aa-bb-cc-dd-ee-ff").?;
    try testing.expectEqual(@as(u8, '-'), mac2.separator);
    try testing.expect(macAddress("zz:zz:zz:zz:zz:zz") == null);
}

test "port, date, time, dateTime" {
    try testing.expectEqual(8080, port("8080").?.value);
    try testing.expectEqual(80, port("080").?.value);
    try testing.expectEqualStrings("080", port("080").?.text);
    try testing.expect(port("65536") == null);

    const d = date("2024-02-29").?;
    try testing.expectEqual(2024, d.year);
    try testing.expectEqual(2, d.month);
    try testing.expectEqual(29, d.day);
    try testing.expect(date("2023-02-29") == null);

    const t = time("12:34:56.789").?;
    try testing.expectEqual(12, t.hour);
    try testing.expectEqual(34, t.minute);
    try testing.expectEqual(56, t.second);
    try testing.expect(t.hasSeconds);
    try testing.expectEqualStrings("789", t.fraction.?);

    const t2 = time("12:34").?;
    try testing.expectEqual(0, t2.second);
    try testing.expect(!t2.hasSeconds);
    try testing.expect(t2.fraction == null);
    try testing.expect(time("24:00") == null);

    const dt = dateTime("2024-01-15T10:30:00+05:30").?;
    try testing.expectEqual(2024, dt.date.year);
    try testing.expectEqual(15, dt.date.day);
    try testing.expectEqual(10, dt.time.hour);
    try testing.expectEqual(30, dt.time.minute);
    try testing.expectEqualStrings("+05:30", dt.zone.?);
    try testing.expectEqual(@as(u8, 'T'), dt.separator);

    const dt2 = dateTime("2024-01-15 10:30").?;
    try testing.expect(dt2.zone == null);
    try testing.expectEqual(@as(u8, ' '), dt2.separator);
    try testing.expect(dateTime("2024-01-15") == null);
}

test "semver, uuid, hexColor" {
    const v = semver("1.2.3-beta.1+build.5").?;
    try testing.expectEqual(1, v.major.?);
    try testing.expectEqual(2, v.minor.?);
    try testing.expectEqual(3, v.patch.?);
    try testing.expectEqualStrings("beta.1", v.prerelease.?);
    try testing.expectEqualStrings("build.5", v.build.?);

    const plain = semver("0.0.0").?;
    try testing.expect(plain.prerelease == null);
    try testing.expect(plain.build == null);
    try testing.expect(semver("1.2") == null);

    const u = uuid("550e8400-e29b-41d4-a716-446655440000").?;
    try testing.expectEqualStrings("550e8400", u.groups[0]);
    try testing.expectEqualStrings("e29b", u.groups[1]);
    try testing.expectEqualStrings("41d4", u.groups[2]);
    try testing.expectEqual(4, u.version.?);
    try testing.expectEqual(@as(u8, 'a'), u.variant.?);
    try testing.expect(!u.isNil and !u.isMax);
    try testing.expect(uuid("550e8400-e29b-41d4-a716-44665544000g") == null);

    const nil = uuid("00000000-0000-0000-0000-000000000000").?;
    try testing.expect(nil.isNil);
    try testing.expect(nil.version == null);

    const red = hexColor("#f00").?;
    try testing.expectEqual(255, red.r);
    try testing.expectEqual(0, red.g);
    try testing.expect(!red.hasAlpha);
    try testing.expectEqual(255, red.a);

    const rgba = hexColor("#f008").?;
    try testing.expectEqual(0x88, rgba.a);
    try testing.expect(rgba.hasAlpha);

    const rgb = hexColor("#FF000080").?;
    try testing.expectEqual(255, rgb.r);
    try testing.expectEqual(128, rgb.a);
    try testing.expect(hexColor("#ggg") == null);
}

test "mimeType and jwt" {
    const m = mimeType("text/plain; charset=utf-8").?;
    try testing.expectEqualStrings("text", m.type);
    try testing.expectEqualStrings("plain", m.subtype);
    try testing.expectEqualStrings("charset=utf-8", m.parameters.?);

    const bare = mimeType("application/json").?;
    try testing.expectEqualStrings("application", bare.type);
    try testing.expectEqualStrings("json", bare.subtype);
    try testing.expect(bare.parameters == null);
    try testing.expect(mimeType("textplain") == null);

    const j = jwt("aaa.bbb.ccc").?;
    try testing.expectEqualStrings("aaa", j.header);
    try testing.expectEqualStrings("bbb", j.payload);
    try testing.expectEqualStrings("ccc", j.signature);
    try testing.expect(jwt("aaa.bbb") == null);
}

test "phoneNumber, integer, decimal, latitude, longitude, username" {
    const p = phoneNumber("+14155552671").?;
    try testing.expectEqualStrings("14155552671", p.digits);
    try testing.expectEqual(11, p.digitCount);
    try testing.expect(phoneNumber("14155552671") == null);

    try testing.expectEqual(-42, integer("-42").?.value.?);
    try testing.expectEqual(42, integer("+42").?.value.?);
    try testing.expect(integer("4.2") == null);
    // Valid integer literal too large for i128: struct, but no value.
    const huge = integer("12345678901234567890123456789012345678901234567890").?;
    try testing.expect(huge.value == null);

    const dec = decimal("1.5E-3").?;
    try testing.expectEqual(0.0015, dec.value.?);
    try testing.expect(dec.hasFraction);
    try testing.expect(dec.hasExponent);
    const int_dec = decimal("42").?;
    try testing.expect(!int_dec.hasFraction);
    try testing.expect(!int_dec.hasExponent);
    try testing.expect(decimal("1.2.3") == null);

    try testing.expectEqual(45.5, latitude("45.5").?.value.?);
    try testing.expect(latitude("91") == null);
    try testing.expectEqual(-179.5, longitude("-179.5").?.value.?);
    try testing.expect(longitude("181") == null);

    try testing.expectEqualStrings("john_doe-1", username("john_doe-1").?.name);
    try testing.expect(username("john.doe") == null);
    try testing.expect(username("john doe") == null);
    try testing.expect(username("") == null);
}
