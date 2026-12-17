//! Server identity: an Ed25519 key pair.
//!
//! The security model of this library is key pinning:
//! * the server owns a private key (held in an `Identity`, secret),
//! * *everyone* who is allowed to talk to that server knows the matching
//!   public key (32 bytes, usually shared as 64 hex characters),
//! * during the handshake the server proves possession of the private key by
//!   signing the handshake transcript, and the client only continues if the
//!   presented public key is exactly the pinned one *and* the signature
//!   verifies under that pinned key.
//!
//! An impostor therefore cannot impersonate the server without the private
//! key, even if it can intercept the TCP connection.

const std = @import("std");
const Io = std.Io;
const Dir = std.Io.Dir;

const Ed25519 = std.crypto.sign.Ed25519;

pub const PublicKey = [32]u8;
pub const SecretSeed = [32]u8;
pub const Signature = [64]u8;

/// A server identity. `secret_seed` is the Ed25519 seed (the private key
/// material): it must never leave the server. `public_key` is safe — and
/// intended — to be published to every client.
pub const Identity = struct {
    secret_seed: SecretSeed,
    public_key: PublicKey,

    /// Generate a fresh random identity.
    pub fn generate(io: Io) Identity {
        while (true) {
            var seed: SecretSeed = undefined;
            io.random(&seed);
            const id = fromSeed(seed) catch continue;
            return id;
        }
    }

    /// Derive an identity deterministically from a 32-byte seed.
    /// Useful for tests and for loading a saved key. Production servers
    /// should normally use `generate` once and persist the seed with
    /// `saveSecretFile`.
    pub fn fromSeed(seed: SecretSeed) !Identity {
        const kp = try Ed25519.KeyPair.generateDeterministic(seed);
        return .{
            .secret_seed = seed,
            .public_key = kp.public_key.toBytes(),
        };
    }

    /// The underlying std Ed25519 key pair for this identity.
    pub fn keyPair(self: *const Identity) !Ed25519.KeyPair {
        return Ed25519.KeyPair.generateDeterministic(self.secret_seed);
    }

    /// Sign `msg` with randomized Ed25519 signing (as recommended by the
    /// Ed25519 API) using randomness from `io`.
    pub fn sign(self: *const Identity, io: Io, msg: []const u8) ![64]u8 {
        const kp = try self.keyPair();
        var noise: [Ed25519.noise_length]u8 = undefined;
        io.random(&noise);
        const sig = try Ed25519.KeyPair.sign(kp, msg, noise);
        return sig.toBytes();
    }

    /// Verify `sig` over `msg` under `public_key`. Returns `true` only for a
    /// valid signature under exactly that key.
    pub fn verify(public_key: PublicKey, msg: []const u8, sig: Signature) bool {
        const pk = Ed25519.PublicKey.fromBytes(public_key) catch return false;
        const signature = Ed25519.Signature.fromBytes(sig);
        signature.verify(msg, pk) catch return false;
        return true;
    }

    /// Human-shareable form of the public key: 64 lowercase hex characters.
    /// This is the value clients pin.
    pub fn publicKeyHex(self: *const Identity) [64]u8 {
        return hexEncodePublicKey(self.public_key);
    }

    /// Short fingerprint of a public key: hex SHA-256 of the key bytes.
    /// Handy for comparing keys out-of-band ("does your fingerprint end in
    /// 9f3a …?").
    pub fn fingerprintHex(public_key: PublicKey) [64]u8 {
        var digest: [32]u8 = undefined;
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(&public_key);
        digest = h.finalResult();
        return hexEncode32(digest);
    }

    /// Persist the secret seed as hex text (with a trailing newline) so the
    /// server keeps the same identity across restarts. On POSIX the file is
    /// created with 0600 permissions where supported.
    pub fn saveSecretFile(self: *const Identity, io: Io, dir: Dir, sub_path: []const u8) !void {
        var hex_buf: [65]u8 = undefined;
        hex_buf[0..64].* = hexEncode32(self.secret_seed);
        hex_buf[64] = '\n';
        const permissions: Dir.Permissions = comptime blk: {
            if (@TypeOf(std.posix.mode_t) == u0) break :blk .default_file;
            break :blk .fromMode(0o600);
        };
        try dir.writeFile(io, .{
            .sub_path = sub_path,
            .data = &hex_buf,
            .flags = .{ .permissions = permissions },
        });
    }

    /// Load a secret seed previously written with `saveSecretFile`
    /// (hex text, surrounding whitespace tolerated).
    pub fn loadSecretFile(io: Io, allocator: std.mem.Allocator, dir: Dir, sub_path: []const u8) !Identity {
        const data = try dir.readFileAlloc(io, sub_path, allocator, .limited(4096));
        defer allocator.free(data);
        const seed = try parseHexSeed(data);
        return fromSeed(seed);
    }

    /// Load the identity from `sub_path` if the file exists, otherwise
    /// generate a fresh identity and save it there. A corrupt existing
    /// file is an error (never silently replaced).
    pub fn loadOrCreate(io: Io, allocator: std.mem.Allocator, dir: Dir, sub_path: []const u8) !Identity {
        return loadSecretFile(io, allocator, dir, sub_path) catch |err| {
            if (err != error.FileNotFound) return err;
            const fresh = generate(io);
            try fresh.saveSecretFile(io, dir, sub_path);
            return fresh;
        };
    }
};

pub fn hexEncode32(bytes: [32]u8) [64]u8 {
    const digits = "0123456789abcdef";
    var out: [64]u8 = undefined;
    for (bytes, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0x0f];
    }
    return out;
}

pub fn hexEncodePublicKey(public_key: PublicKey) [64]u8 {
    return hexEncode32(public_key);
}

pub const ParsePublicKeyError = error{InvalidPublicKey};

/// Parse a pinned public key from 64 hex characters (upper or lower case,
/// surrounding whitespace ignored). This is the format clients receive.
pub fn parsePublicKeyHex(text: []const u8) ParsePublicKeyError!PublicKey {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len != 64) return error.InvalidPublicKey;
    var out: PublicKey = undefined;
    _ = std.fmt.hexToBytes(&out, trimmed) catch return error.InvalidPublicKey;
    return out;
}

pub const ParseSeedError = error{InvalidSecretSeed};

pub fn parseHexSeed(text: []const u8) ParseSeedError!SecretSeed {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len != 64) return error.InvalidSecretSeed;
    var out: SecretSeed = undefined;
    _ = std.fmt.hexToBytes(&out, trimmed) catch return error.InvalidSecretSeed;
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "identity: fromSeed is deterministic and sign/verify round-trips" {
    const seed: [32]u8 = @splat(1);
    const a = try Identity.fromSeed(seed);
    const b = try Identity.fromSeed(seed);
    try std.testing.expectEqual(a.public_key, b.public_key);

    const io = std.testing.io;
    const sig = try a.sign(io, "hello server");
    try std.testing.expect(Identity.verify(a.public_key, "hello server", sig));
}

test "identity: signatures fail under wrong key, wrong message, tampered sig" {
    const io = std.testing.io;
    const a = try Identity.fromSeed(@splat(2));
    const impostor = try Identity.fromSeed(@splat(3));
    const sig = try a.sign(io, "handshake transcript");

    try std.testing.expect(Identity.verify(a.public_key, "handshake transcript", sig));
    // Wrong pinned key (impostor scenario):
    try std.testing.expect(!Identity.verify(impostor.public_key, "handshake transcript", sig));
    // Different message:
    try std.testing.expect(!Identity.verify(a.public_key, "other transcript", sig));
    // Tampered signature byte:
    var bad = sig;
    bad[10] ^= 0xff;
    try std.testing.expect(!Identity.verify(a.public_key, "handshake transcript", bad));
    // Tampered message byte:
    try std.testing.expect(!Identity.verify(a.public_key, "handshake transcrupt", sig));
}

test "identity: generate produces distinct working identities" {
    const io = std.testing.io;
    const a = Identity.generate(io);
    const b = Identity.generate(io);
    try std.testing.expect(!std.mem.eql(u8, &a.public_key, &b.public_key));
    const sig = try a.sign(io, "x");
    try std.testing.expect(Identity.verify(a.public_key, "x", sig));
}

test "identity: public key hex round-trips and parsing is strict" {
    const id = try Identity.fromSeed(@splat(7));
    const hex = id.publicKeyHex();
    const parsed = try parsePublicKeyHex(&hex);
    try std.testing.expectEqual(id.public_key, parsed);

    // Uppercase and surrounding whitespace are accepted.
    var upper: [64]u8 = undefined;
    for (&upper, hex) |*c, h| c.* = std.ascii.toUpper(h);
    const parsed_upper = try parsePublicKeyHex("  " ++ upper ++ "\n");
    try std.testing.expectEqual(id.public_key, parsed_upper);

    // Bad lengths and non-hex are rejected.
    try std.testing.expectError(error.InvalidPublicKey, parsePublicKeyHex("abcd"));
    const zs: [64]u8 = @splat('z');
    try std.testing.expectError(error.InvalidPublicKey, parsePublicKeyHex(&zs));
    var almost = hex;
    almost[63] = 'g';
    try std.testing.expectError(error.InvalidPublicKey, parsePublicKeyHex(&almost));
}

test "identity: fingerprint is stable per key and differs across keys" {
    const io = std.testing.io;
    const a = Identity.generate(io);
    const b = Identity.generate(io);
    try std.testing.expectEqual(Identity.fingerprintHex(a.public_key), Identity.fingerprintHex(a.public_key));
    try std.testing.expect(!std.mem.eql(u8, &Identity.fingerprintHex(a.public_key), &Identity.fingerprintHex(b.public_key)));
}

test "identity: secret seed save/load round-trips through a file" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const original = try Identity.fromSeed(@splat(9));
    try original.saveSecretFile(io, tmp.dir, "server.seed");
    const loaded = try Identity.loadSecretFile(io, alloc, tmp.dir, "server.seed");
    try std.testing.expectEqual(original.public_key, loaded.public_key);
    try std.testing.expectEqual(original.secret_seed, loaded.secret_seed);

    // Corrupt seed file is rejected.
    try tmp.dir.writeFile(io, .{ .sub_path = "bad.seed", .data = "not hex at all\n" });
    try std.testing.expectError(error.InvalidSecretSeed, Identity.loadSecretFile(io, alloc, tmp.dir, "bad.seed"));
}

test "identity: loadOrCreate creates once, then loads the same identity" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const created = try Identity.loadOrCreate(io, alloc, tmp.dir, "server.seed");
    const loaded = try Identity.loadOrCreate(io, alloc, tmp.dir, "server.seed");
    try std.testing.expectEqual(created.public_key, loaded.public_key);

    // A corrupt existing file is an error, not a silent key rotation.
    try tmp.dir.writeFile(io, .{ .sub_path = "server.seed", .data = "garbage\n" });
    try std.testing.expectError(error.InvalidSecretSeed, Identity.loadOrCreate(io, alloc, tmp.dir, "server.seed"));
}
