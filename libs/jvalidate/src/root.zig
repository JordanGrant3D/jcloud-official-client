//! jvalidate — canonical input validators, jcloud's shapes by default.
//!
//! One definition each for the string shapes jcloud accepts, built
//! extensively on TypeHelper (`IsItA` validators + `DecodeType`
//! splitters) so the client and server cannot drift apart: a
//! username the client accepts is exactly one the server accepts,
//! an OTP code is the same six digits on both sides, and so on.
//! The TypeHelper modules themselves are re-exported (`IsItA`,
//! `DecodeType`) for the one-off shape checks at call sites.
//!
//! Where a limit is jcloud policy rather than shape (the 64-char
//! username cap, the 6-digit OTP), a parametrized variant
//! (`usernameCapped`, `otpCodeOfLen`) takes the limit explicitly;
//! the plain names are the jcloud defaults built on them, so other
//! projects can reuse the same rules with their own limits.

const std = @import("std");

pub const IsItA = @import("IsItA");
pub const DecodeType = @import("DecodeType");

/// Maximum username length (the TypeHelper username shape itself has
/// no length cap; jcloud adds this one).
pub const MAX_USERNAME_LEN: usize = 64;

/// A jcloud username: 1..64 characters, letters / digits / `_` / `-`
/// only (TypeHelper's `username` shape, via `DecodeType.username`).
/// No spaces, dots, or other specials — the same rule on the client
/// (before sending) and the server (before creating the account), so
/// a username can never inject into the INI-shaped settings text.
pub fn username(name: []const u8) bool {
    return usernameCapped(name, MAX_USERNAME_LEN);
}

/// `username` with a caller-supplied length cap (1..`max_len`).
pub fn usernameCapped(name: []const u8, max_len: usize) bool {
    if (name.len == 0 or name.len > max_len) return false;
    return DecodeType.username(name) != null;
}

/// A jcloud OTP code on the wire / at the prompt: exactly six ASCII
/// digits (zero-padded). Input that allows spaces between digits
/// strips them first, then checks with this.
pub fn otpCode(code: []const u8) bool {
    return otpCodeOfLen(code, 6);
}

/// `otpCode` with a caller-supplied digit count.
pub fn otpCodeOfLen(code: []const u8, len: usize) bool {
    return code.len == len and IsItA.isDigits(code);
}

/// A stored-blob / remote file name: non-empty, no NUL / CR / LF
/// (those would corrupt framing or storage keys). Everything else —
/// spaces, dots, arbitrary filename bytes — is allowed; names are
/// LMDB keys, never paths, so traversal is impossible by construction.
pub fn blobName(name: []const u8) bool {
    if (IsItA.isEmpty(name)) return false;
    return std.mem.indexOfScalar(u8, name, 0) == null and
        std.mem.indexOfScalar(u8, name, '\n') == null and
        std.mem.indexOfScalar(u8, name, '\r') == null;
}

/// A host to connect to: an IP literal (v4 or v6) or a host name
/// (`localhost` included). Format only — DNS resolution happens at
/// connect time. An all-numeric dotted string must be a *valid*
/// IPv4 address (TypeHelper's hostname shape alone would pass
/// "256.0.0.1", which is neither a valid IP nor a resolvable name
/// anyone means).
pub fn host(s: []const u8) bool {
    if (IsItA.isIpv6(s)) return true;
    if (IsItA.isIpv4(s)) return true;
    if (!IsItA.isHostname(s)) return false;
    var all_numeric = s.len > 0;
    for (s) |c| {
        if (!std.ascii.isDigit(c) and c != '.') all_numeric = false;
    }
    if (all_numeric and std.mem.indexOfScalar(u8, s, '.') != null) return false;
    return true;
}

/// Parse a port number ("9000") via TypeHelper's `DecodeType.port`:
/// digits only, 0..=65535. Null when not a valid port.
pub fn parsePort(s: []const u8) ?u16 {
    const p = DecodeType.port(s) orelse return null;
    return p.value;
}

/// An absolute filesystem path (TypeHelper's `absolutePath` shape):
/// the client requires these for push/pull destinations so a bare
/// relative name can never silently mean somewhere unexpected.
pub fn absolutePath(s: []const u8) bool {
    return IsItA.isAbsolutePath(s);
}

/// A hex identifier of exactly `byte_len` bytes (e.g. the 64-hex
/// account id: `hexId(s, 32)`).
pub fn hexId(s: []const u8, byte_len: usize) bool {
    return s.len == byte_len * 2 and IsItA.isHex(s);
}

/// Parse a signed decimal integer the strict way (TypeHelper shape
/// check first, then the value — so "12x", "", and overflows are
/// all uniformly null rather than parse quirks).
pub fn parseI64(s: []const u8) ?i64 {
    if (!IsItA.isInteger(s)) return null;
    return std.fmt.parseInt(i64, s, 10) catch null;
}

test "username: TypeHelper shape + jcloud length cap" {
    try std.testing.expect(username("alice"));
    try std.testing.expect(username("a-b_c9"));
    try std.testing.expect(!username(""));
    try std.testing.expect(!username("a.b"));
    try std.testing.expect(!username("a@b"));
    try std.testing.expect(!username("[account]"));
    try std.testing.expect(!username("a b"));
    try std.testing.expect(!username("a\tb"));
    var long_name: [65]u8 = @splat('a');
    try std.testing.expect(!username(&long_name));
    try std.testing.expect(username(long_name[0..64]));
}

test "parametrized variants keep the jcloud defaults" {
    // usernameCapped with a different cap.
    try std.testing.expect(usernameCapped("alice", 8));
    try std.testing.expect(usernameCapped("alicebob", 8));
    try std.testing.expect(!usernameCapped("alice", 4));
    try std.testing.expect(!usernameCapped("", 8));
    // otpCodeOfLen with a different digit count.
    try std.testing.expect(otpCodeOfLen("12345678", 8));
    try std.testing.expect(!otpCodeOfLen("123456", 8));
    try std.testing.expect(!otpCodeOfLen("1234567a", 8));
    // Defaults are exactly as before.
    try std.testing.expectEqual(username("alice"), usernameCapped("alice", MAX_USERNAME_LEN));
    try std.testing.expectEqual(otpCode("123456"), otpCodeOfLen("123456", 6));
}

test "otpCode: exactly six digits" {
    try std.testing.expect(otpCode("000000"));
    try std.testing.expect(otpCode("123456"));
    try std.testing.expect(otpCode("999999"));
    try std.testing.expect(!otpCode(""));
    try std.testing.expect(!otpCode("12345"));
    try std.testing.expect(!otpCode("1234567"));
    try std.testing.expect(!otpCode("12345a"));
    try std.testing.expect(!otpCode(" 12345"));
}

test "blobName: non-empty, no NUL/CR/LF" {
    try std.testing.expect(blobName("a"));
    try std.testing.expect(blobName("hello world.txt"));
    try std.testing.expect(blobName("..")); // LMDB key, never a path
    try std.testing.expect(!blobName(""));
    try std.testing.expect(!blobName("a\nb"));
    try std.testing.expect(!blobName("a\rb"));
    try std.testing.expect(!blobName("a\x00b"));
}

test "host / parsePort / absolutePath / hexId / parseI64" {
    try std.testing.expect(host("127.0.0.1"));
    try std.testing.expect(host("::1"));
    try std.testing.expect(host("localhost"));
    try std.testing.expect(host("example.com"));
    try std.testing.expect(!host(""));
    try std.testing.expect(!host("not a host"));
    try std.testing.expect(!host("256.0.0.1"));

    try std.testing.expectEqual(@as(u16, 9000), parsePort("9000").?);
    try std.testing.expectEqual(@as(u16, 0), parsePort("0").?);
    try std.testing.expect(parsePort("65536") == null);
    try std.testing.expect(parsePort("-1") == null);
    try std.testing.expect(parsePort("12x") == null);
    try std.testing.expect(parsePort("") == null);

    try std.testing.expect(absolutePath("/tmp/x"));
    try std.testing.expect(absolutePath("/"));
    try std.testing.expect(!absolutePath("relative/x"));
    try std.testing.expect(!absolutePath(""));

    try std.testing.expect(hexId("abababababababababababababababababababababababababababababababab", 32));
    try std.testing.expect(!hexId("abab", 32));
    try std.testing.expect(!hexId("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", 32));

    try std.testing.expectEqual(@as(i64, -42), parseI64("-42").?);
    try std.testing.expectEqual(@as(i64, 7), parseI64("7").?);
    try std.testing.expect(parseI64("7x") == null);
    try std.testing.expect(parseI64("") == null);
}
