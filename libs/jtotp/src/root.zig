//! jtotp — Time-based One-Time Password (TOTP) codes, RFC 4226 (HOTP) and
//! RFC 6238 (TOTP).
//!
//! Easy-to-use library for generating and verifying TOTP codes of the
//! kind authenticator apps (Google Authenticator, Duo Mobile, Aegis,
//! ...) accept. Those apps scan standard `otpauth://totp/` URIs, so
//! the defaults in `Config` (SHA-1, 6 digits, 30-second periods)
//! match what they produce.
//!
//! Typical use with a base32-encoded secret (the form authenticator
//! apps present when scanning a QR code or typing manual entry):
//!
//! ```zig
//! const std = @import("std");
//! const jtotp = @import("jtotp");
//!
//! pub fn main(init: std.process.Init) !void {
//!     const allocator = init.arena.allocator();
//!
//!     // Authenticator apps hand out the secret as base32;
//!     // Config.fromBase32 decodes it into the raw bytes used here.
//!     const cfg = try jtotp.Config.fromBase32(allocator, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
//!
//!     // The 6-digit code valid right now:
//!     const code = jtotp.generate(cfg, init.io);
//!     std.debug.print("code: {d}\n", .{code});
//!
//!     // Or print an otpauth URI for an authenticator app to scan:
//!     const uri = try jtotp.otpauthUri(allocator, cfg, "My App", "myapp.example");
//!     defer allocator.free(uri);
//! }
//! ```

const std = @import("std");
const crypto = std.crypto;
const hmac = crypto.auth.hmac;
const Allocator = std.mem.Allocator;

pub const Algorithm = enum {
    sha1,
    sha256,
    sha512,

    fn name(self: Algorithm) []const u8 {
        return switch (self) {
            .sha1 => "SHA1",
            .sha256 => "SHA256",
            .sha512 => "SHA512",
        };
    }
};

pub const Config = struct {
    /// The shared secret as raw bytes (usually 20 or 32 bytes);
    /// use `Config.fromBase32` with the base32 string an
    /// authenticator app was issued.
    secret: []const u8,
    /// Defaults to `.sha1`: the algorithm authenticator QR codes use.
    algorithm: Algorithm = .sha1,
    /// Number of digits of the code (authenticator apps use 6).
    digits: u8 = 6,
    /// Time step in seconds (authenticator apps use 30).
    period: u32 = 30,

    /// Decodes a base32-encoded secret (the form authenticator apps
    /// present, e.g. when scanning a QR code or typing the manual
    /// entry code) into raw secret bytes. Accepts upper/lower case
    /// and optional `=` padding. Returns a buffer owned by the caller.
    pub fn fromBase32(allocator: Allocator, encoded: []const u8) !Config {
        return .{ .secret = try base32Decode(allocator, encoded) };
    }
};

/// Generates the TOTP code valid right now, using the system's real clock.
pub fn generate(cfg: Config, io: std.Io) u32 {
    return generateAt(cfg, std.Io.Clock.real.now(io).toSeconds());
}

pub fn generateTotpSecret(allocator: std.mem.Allocator, io: std.Io) ![]u8 {
    // 160-bit cryptographically secure random secret
    var raw: [20]u8 = undefined;
    try std.Io.randomSecure(io, &raw);

    // Encode as Base32 for authenticator compatibility
    return try base32Encode(allocator, &raw);
}
/// Generates the TOTP code for a specific Unix time (seconds). Useful for
/// tests, or for verifying a code against a time the caller controls.
pub fn generateAt(cfg: Config, unix_seconds: i64) u32 {
    return hotp(cfg.secret, cfg.algorithm, timeStep(unix_seconds, cfg.period), cfg.digits);
}

/// Constant-time check of `code` against the codes for the time step
/// containing `unix_seconds` and `window` steps either side of it
/// (`window = 1` accepts the previous, current and next codes — the
/// usual clock-skew tolerance). Every candidate is computed and
/// OR-accumulated, so the result does not reveal which step (if any)
/// matched. Counters before the epoch are clamped away.
pub fn verifyAt(cfg: Config, code: u32, unix_seconds: i64, window: u32) bool {
    const current = timeStep(unix_seconds, cfg.period);
    var match: u32 = 0;
    var offset: i64 = -@as(i64, @intCast(window));
    while (offset <= @as(i64, @intCast(window))) : (offset += 1) {
        const counter_i: i64 = @as(i64, @intCast(current)) + offset;
        if (counter_i < 0) continue;
        const expected = hotp(cfg.secret, cfg.algorithm, @intCast(counter_i), cfg.digits);
        match |= @intFromBool(expected == code);
    }
    return match != 0;
}

/// Constant-time check of `code` against the current time step ±
/// `window` steps, using the system's real clock. See `verifyAt`.
pub fn verify(cfg: Config, code: u32, io: std.Io, window: u32) bool {
    return verifyAt(cfg, code, std.Io.Clock.real.now(io).toSeconds(), window);
}

/// Returns the time-step counter (RFC 6238 `T` in seconds) for a Unix
/// timestamp: `counter = floor(unix_seconds / period)`, clamped to be
/// non-negative and to have a nonzero period.
pub fn timeStep(unix_seconds: i64, period: u32) u64 {
    const seconds: u64 = @intCast(@max(unix_seconds, 0));
    return seconds / @max(period, 1);
}

/// RFC 4226 HOTP: the one-time password for `counter`, truncated to
/// `digits` (clamped to 1–9) digits.
pub fn hotp(
    secret: []const u8,
    algorithm: Algorithm,
    counter: u64,
    digits: u8,
) u32 {
    var msg: [8]u8 = undefined;
    std.mem.writeInt(u64, &msg, counter, .big);

    var digest: [hmac.sha2.HmacSha512.mac_length]u8 = undefined;
    const dlen: usize = switch (algorithm) {
        .sha1 => hmac.HmacSha1.mac_length,
        .sha256 => hmac.sha2.HmacSha256.mac_length,
        .sha512 => hmac.sha2.HmacSha512.mac_length,
    };
    switch (algorithm) {
        .sha1 => hmac.HmacSha1.create(digest[0..hmac.HmacSha1.mac_length], &msg, secret),
        .sha256 => hmac.sha2.HmacSha256.create(digest[0..hmac.sha2.HmacSha256.mac_length], &msg, secret),
        .sha512 => hmac.sha2.HmacSha512.create(digest[0..hmac.sha2.HmacSha512.mac_length], &msg, secret),
    }

    // Dynamic truncation per RFC 4226 Appendix D: the low nibble of the last
    // byte of the digest selects the 4-byte dynamic binary code.
    const offset: usize = @min(@as(usize, digest[dlen - 1] & 0x0f), dlen - 4);
    var binary: u32 = 0;
    for (offset..offset + 4) |i| {
        binary = (binary << 8) | digest[i];
    }
    binary &= 0x7f_ffff_ff;

    const mod: u32 = switch (@min(@max(digits, 1), 9)) {
        1 => 10,
        2 => 100,
        3 => 1_000,
        4 => 10_000,
        5 => 100_000,
        6 => 1_000_000,
        7 => 10_000_000,
        8 => 100_000_000,
        9 => 1_000_000_000,
        else => unreachable,
    };
    return binary % mod;
}

/// Decodes an RFC 4648 base32 string (upper or lower case, with or without
/// `=` padding). Returns a buffer owned by the caller.
pub fn base32Decode(allocator: Allocator, encoded: []const u8) ![]u8 {
    // Number of characters that carry data (skips `=` padding, whitespace
    // and any other non-alphabet characters).
    var data_len: usize = 0;
    for (encoded) |c| {
        if (base32Value(c) != null) data_len += 1;
    }
    // `data_len` data characters encode floor(data_len * 5 / 8) bytes.
    const out = try allocator.alloc(u8, (data_len * 5) / 8);
    errdefer allocator.free(out);

    var acc: u32 = 0;
    var bits: u5 = 0;
    var out_len: usize = 0;
    for (encoded) |c| {
        const value = base32Value(c) orelse continue;
        acc = (acc << 5) | @as(u32, value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out[out_len] = @truncate(acc >> bits);
            acc &= (@as(u32, 1) << bits) - 1;
            out_len += 1;
        }
    }
    return out[0..out_len];
}

/// Encodes raw bytes as an RFC 4648 base32 string (upper case, no padding).
/// Returns a buffer owned by the caller.
pub fn base32Encode(allocator: Allocator, raw: []const u8) ![]u8 {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const out = try allocator.alloc(u8, (raw.len * 8 + 4) / 5);
    errdefer allocator.free(out);

    var acc: u32 = 0;
    var bits: u5 = 0;
    var written: usize = 0;
    for (raw) |byte| {
        acc = (acc << 8) | @as(u32, byte);
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[written] = alphabet[@intCast((acc >> bits) & 0x1f)];
            written += 1;
        }
    }
    if (bits > 0) {
        out[written] = alphabet[@intCast((acc << (5 - bits)) & 0x1f)];
        written += 1;
    }
    return out[0..written];
}

/// Builds a standard `otpauth://totp/...` URI an authenticator app can scan.
/// `label` is typically `Issuer:Account`. Returns a buffer owned by the
/// caller.
pub fn otpauthUri(
    allocator: Allocator,
    cfg: Config,
    label: []const u8,
    issuer: []const u8,
) ![]u8 {
    const secret_b32 = try base32Encode(allocator, cfg.secret);
    defer allocator.free(secret_b32);
    const encoded_label = try percentEncode(allocator, label);
    defer allocator.free(encoded_label);
    const encoded_issuer = try percentEncode(allocator, issuer);
    defer allocator.free(encoded_issuer);

    return std.fmt.allocPrint(
        allocator,
        "otpauth://totp/{s}?secret={s}&issuer={s}&algorithm={s}&digits={d}&period={d}",
        .{ encoded_label, secret_b32, encoded_issuer, cfg.algorithm.name(), cfg.digits, cfg.period },
    );
}

fn base32Value(c: u8) ?u5 {
    return switch (c) {
        'A'...'Z' => @intCast(c - 'A'),
        'a'...'z' => @intCast(c - 'a'),
        '2'...'7' => @intCast(c - '2' + 26),
        else => null,
    };
}

/// Percent-encodes a string leaving RFC 3986 unreserved characters
/// (`A-Za-z0-9-._~`) as-is, as needed in the path and query of an otpauth
/// URI. Returns a buffer owned by the caller.
fn percentEncode(allocator: Allocator, raw: []const u8) ![]u8 {
    const hex_digits = "0123456789ABCDEF";
    var buf: std.Io.Writer.Allocating = .init(allocator);
    defer buf.deinit();
    for (raw) |c| {
        if (switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => true,
            else => false,
        }) {
            try buf.writer.writeByte(c);
        } else {
            try buf.writer.writeByte('%');
            try buf.writer.writeByte(hex_digits[@as(usize, c >> 4)]);
            try buf.writer.writeByte(hex_digits[@as(usize, c & 0x0f)]);
        }
    }
    return buf.toOwnedSlice();
}

// ============================================================================
// Tests
// ============================================================================

const test_secret = "12345678901234567890"; // RFC 4226 / 6238 test key

test "hotp RFC 4226 vectors" {
    const expected = [_]u32{ 755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489 };
    for (expected, 0..expected.len) |want, i| {
        const counter: u64 = @intCast(i);
        try std.testing.expectEqual(want, hotp(test_secret, .sha1, counter, 6));
    }
}

test "totp RFC 6238 SHA-1, 6 digits, 30s period" {
    const times = [_]i64{ 59, 1111111109, 1111111111, 1234567890, 2_000_000_000, 20_000_000_000 };
    const expected = [_]u32{ 287082, 81804, 50471, 5924, 279037, 353130 };
    for (times, expected) |t, want| {
        try std.testing.expectEqual(want, generateAt(.{ .secret = test_secret }, t));
    }
}

test "totp RFC 6238 SHA-1, 8 digits, 30s period" {
    const times = [_]i64{ 59, 1111111109, 1111111111, 1234567890, 2_000_000_000, 20_000_000_000 };
    const expected = [_]u32{ 94287082, 7081804, 14050471, 89005924, 69279037, 65353130 };
    for (times, expected) |t, want| {
        try std.testing.expectEqual(want, hotp(test_secret, .sha1, timeStep(t, 30), 8));
    }
}

test "totp RFC 6238 SHA-256" {
    const secret32 = "12345678901234567890123456789012"; // RFC 6238 SHA-256 example key
    const times = [_]i64{ 59, 1111111109, 1111111111, 1234567890, 2_000_000_000, 20_000_000_000 };
    const expected = [_]u32{ 46119246, 68084774, 67062674, 91819424, 90698825, 77737706 };
    for (times, expected) |t, want| {
        try std.testing.expectEqual(want, hotp(secret32, .sha256, timeStep(t, 30), 8));
    }
}

test "totp RFC 6238 SHA-512" {
    const times = [_]i64{ 59, 1111111109, 1111111111, 1234567890, 2_000_000_000, 20_000_000_000 };
    const expected = [_]u32{ 69342147, 63049338, 54380122, 76671578, 56464532, 69481994 };
    for (times, expected) |t, want| {
        try std.testing.expectEqual(want, hotp(test_secret, .sha512, timeStep(t, 30), 8));
    }
}

test "generateAt matches RFC vectors" {
    const cfg: Config = .{ .secret = test_secret, .digits = 8 };
    try std.testing.expectEqual(@as(u32, 94287082), generateAt(cfg, 59));
    try std.testing.expectEqual(@as(u32, 7081804), generateAt(cfg, 1111111109));
    const cfg6: Config = .{ .secret = test_secret };
    try std.testing.expectEqual(@as(u32, 287082), generateAt(cfg6, 59));
    try std.testing.expectEqual(@as(u32, 81804), generateAt(cfg6, 1111111109));
}

test "generate produces a 6-digit code" {
    const cfg: Config = .{ .secret = test_secret };
    const code = generateAt(cfg, 59);
    try std.testing.expectEqual(@as(u32, 287082), code);
    try std.testing.expect(code < 1_000_000);
}

test "verifyAt accepts current step ± window, rejects beyond" {
    const cfg: Config = .{ .secret = test_secret }; // SHA-1, 6 digits, 30s
    const t: i64 = 59; // step 1
    const prev = generateAt(cfg, t - 30);
    const curr = generateAt(cfg, t);
    const next = generateAt(cfg, t + 30);
    const two_away = generateAt(cfg, t + 60);

    // window 0: only the current step.
    try std.testing.expect(verifyAt(cfg, curr, t, 0));
    try std.testing.expect(!verifyAt(cfg, prev, t, 0));
    try std.testing.expect(!verifyAt(cfg, next, t, 0));

    // window 1: previous/current/next, as the jcloud server accepts.
    try std.testing.expect(verifyAt(cfg, prev, t, 1));
    try std.testing.expect(verifyAt(cfg, curr, t, 1));
    try std.testing.expect(verifyAt(cfg, next, t, 1));
    try std.testing.expect(!verifyAt(cfg, two_away, t, 1));

    // A code that matches no window step is rejected at any window.
    try std.testing.expect(!verifyAt(cfg, 999_999, t, 2));

    // Before the epoch the counter clamps to step 0 (no negative steps).
    try std.testing.expect(verifyAt(cfg, generateAt(cfg, 0), 0, 1));
    try std.testing.expect(verifyAt(cfg, generateAt(cfg, 29), 0, 1));
}

test "totp cross-check with independent reference (secret = bytes 1..32, t = 1000)" {
    // Expected values from an independent Python implementation of RFC 4226/6238.
    var secret: [32]u8 = undefined;
    for (0..secret.len) |i| secret[i] = @intCast(i + 1);
    const cfg: Config = .{ .secret = &secret };
    try std.testing.expectEqual(@as(u32, 278609), generateAt(cfg, 1000));
    try std.testing.expectEqual(@as(u32, 2278609), generateAt(.{ .secret = &secret, .digits = 8 }, 1000));
    try std.testing.expectEqual(@as(u32, 818161), hotp(&secret, .sha256, timeStep(1000, 30), 6));
    try std.testing.expectEqual(@as(u32, 5732), hotp(&secret, .sha512, timeStep(1000, 30), 6));
}

test "timeStep" {
    try std.testing.expectEqual(@as(u64, 0), timeStep(0, 30));
    try std.testing.expectEqual(@as(u64, 0), timeStep(29, 30));
    try std.testing.expectEqual(@as(u64, 1), timeStep(30, 30));
    try std.testing.expectEqual(@as(u64, 1), timeStep(59, 30));
    try std.testing.expectEqual(@as(u64, 1_000_000), timeStep(30_000_000, 30));
    // Negative times clamp to the 0 counter.
    try std.testing.expectEqual(@as(u64, 0), timeStep(-5, 30));
    // A zero period behaves as a 1-second step (no division by zero).
    try std.testing.expectEqual(@as(u64, 45), timeStep(45, 0));
}

test "base32 encode known values" {
    const encoded = try base32Encode(std.testing.allocator, "hello");
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, "NBSWY3DP", encoded);

    const encoded_abc = try base32Encode(std.testing.allocator, "abc");
    defer std.testing.allocator.free(encoded_abc);
    try std.testing.expectEqualSlices(u8, "MFRGG", encoded_abc);
}

test "base32 decode known values" {
    const decoded = try base32Decode(std.testing.allocator, "NBSWY3DP");
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualSlices(u8, "hello", decoded);

    // Lower case and `=` padding are accepted.
    const decoded_padded = try base32Decode(std.testing.allocator, "mfrggzdfmy====");
    defer std.testing.allocator.free(decoded_padded);
    try std.testing.expectEqualSlices(u8, "abcdef", decoded_padded);
}

test "base32 encode/decode roundtrip" {
    const inputs = [_][]const u8{ "", "a", "ab", "abc", "abcd", "abcde", "hello", "foobar", "0123456789abcdefghijklmnopqrstuvwxyz", test_secret };
    for (inputs) |raw| {
        const encoded = try base32Encode(std.testing.allocator, raw);
        defer std.testing.allocator.free(encoded);
        const decoded = try base32Decode(std.testing.allocator, encoded);
        defer std.testing.allocator.free(decoded);
        try std.testing.expectEqualSlices(u8, raw, decoded);
    }
    var bytes: [32]u8 = undefined;
    for (0..bytes.len) |i| bytes[i] = @intCast(i + 1);
    const encoded = try base32Encode(std.testing.allocator, &bytes);
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, "AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYUCULBOGAZDINRYHI6D4QA", encoded);
    const decoded = try base32Decode(std.testing.allocator, encoded);
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualSlices(u8, &bytes, decoded);
}

test "Config.fromBase32 decodes Duo-style secrets" {
    const cfg = try Config.fromBase32(std.testing.allocator, "NBSWY3DP");
    defer std.testing.allocator.free(cfg.secret);
    try std.testing.expectEqualSlices(u8, "hello", cfg.secret);
    try std.testing.expectEqual(Algorithm.sha1, cfg.algorithm);
    try std.testing.expectEqual(@as(u8, 6), cfg.digits);
    try std.testing.expectEqual(@as(u32, 30), cfg.period);
}

test "otpauthUri builds Duo-compatible URI" {
    const cfg: Config = .{ .secret = "hello", .algorithm = .sha256, .digits = 8, .period = 30 };
    const uri = try otpauthUri(std.testing.allocator, cfg, "myapp:alice", "myapp");
    defer std.testing.allocator.free(uri);

    try std.testing.expect(std.mem.startsWith(u8, uri, "otpauth://totp/myapp%3Aalice?"));
    try std.testing.expect(std.mem.indexOf(u8, uri, "secret=NBSWY3DP") != null);
    try std.testing.expect(std.mem.indexOf(u8, uri, "issuer=myapp") != null);
    try std.testing.expect(std.mem.indexOf(u8, uri, "algorithm=SHA256") != null);
    try std.testing.expect(std.mem.indexOf(u8, uri, "digits=8") != null);
    try std.testing.expect(std.mem.indexOf(u8, uri, "period=30") != null);
}
