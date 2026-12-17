//! Pure cryptographic core of the handshake and record layer.
//!
//! Everything in this file is deterministic and socket-free so it can be
//! unit-tested directly:
//! * transcript hashing (binds every handshake field into key derivation),
//! * session-key derivation from an X25519 shared secret (HKDF-SHA256),
//! * TLS-style `Finished` MACs,
//! * ChaCha20-Poly1305 record sealing/opening with sequence-number nonces
//!   (replay- and reordering-resistant).
//!
//! Protocol summary (see README for the full description):
//! 1. Client sends random + ephemeral X25519 public key.
//! 2. Server replies with its random, ephemeral X25519 public key, its
//!    pinned Ed25519 identity public key, and an Ed25519 signature over the
//!    transcript. The client verifies the signature against the *pinned*
//!    public key — proof the server holds the private key.
//! 3. Both sides run X25519 and derive directional session keys with HKDF
//!    salted by the transcript hash (forward secrecy: ephemeral keys are
//!    discarded after the handshake).
//! 4. Both sides exchange keyed `Finished` MACs, then all application data
//!    travels in AEAD records.

const std = @import("std");

pub const protocol_version: u8 = 1;
pub const magic = "JN01";

pub const random_len = 32;
pub const ephemeral_key_len = 32;
pub const identity_public_key_len = 32;
pub const signature_len = 64;
pub const finished_len = 32;

pub const client_hello_len = 4 + 1 + random_len + ephemeral_key_len;
pub const server_hello_len = 4 + 1 + random_len + ephemeral_key_len + identity_public_key_len + signature_len;

/// Largest plaintext carried by a single encrypted record (like TLS records).
pub const max_record_plain: usize = 16 * 1024;
pub const record_tag_len = 16;
pub const record_header_len = 4 + 1; // length (BE u32) + kind

pub const RecordKind = enum(u8) {
    data = 1,
    ping = 2,
    pong = 3,
    close_notify = 4,
    _,
};

const server_hello_label = "JNET1-server-hello-v1";
const transcript_label = "JNET1-transcript-v1";

/// The exact bytes the server signs: domain label + both randoms + both
/// ephemeral keys + the identity public key. Signing the ephemeral key is
/// what prevents a man-in-the-middle from swapping in its own key-exchange
/// key: the signature would no longer verify.
pub const ServerSignatureMessage = struct {
    pub const len = server_hello_label.len + 32 * 5;

    pub fn build(
        client_random: [32]u8,
        server_random: [32]u8,
        client_ephemeral: [32]u8,
        server_ephemeral: [32]u8,
        identity_public: [32]u8,
    ) [len]u8 {
        var out: [len]u8 = undefined;
        var i: usize = 0;
        @memcpy(out[i..][0..server_hello_label.len], server_hello_label);
        i += server_hello_label.len;
        for ([_][32]u8{ client_random, server_random, client_ephemeral, server_ephemeral, identity_public }) |part| {
            @memcpy(out[i..][0..32], &part);
            i += 32;
        }
        return out;
    }
};

/// SHA-256 over the labelled handshake fields. Used as the HKDF salt so the
/// session keys are cryptographically bound to this exact handshake.
pub fn transcriptHash(
    client_random: [32]u8,
    server_random: [32]u8,
    client_ephemeral: [32]u8,
    server_ephemeral: [32]u8,
    identity_public: [32]u8,
) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(transcript_label);
    h.update(&client_random);
    h.update(&server_random);
    h.update(&client_ephemeral);
    h.update(&server_ephemeral);
    h.update(&identity_public);
    return h.finalResult();
}

pub const SessionKeys = struct {
    master: [32]u8,
    client_to_server: [32]u8,
    server_to_client: [32]u8,
};

/// Derive directional session keys from the X25519 shared secret and the
/// transcript hash. Both honest peers compute identical keys; any tampering
/// with a handshake field (randoms, ephemeral keys, identity key) yields a
/// completely different transcript and therefore different keys.
pub fn deriveSessionKeys(shared_secret: [32]u8, transcript: [32]u8) SessionKeys {
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    const master = Hkdf.extract(&transcript, &shared_secret);
    var keys: SessionKeys = .{
        .master = master,
        .client_to_server = undefined,
        .server_to_client = undefined,
    };
    Hkdf.expand(&keys.client_to_server, "JNET1 client-to-server v1", master);
    Hkdf.expand(&keys.server_to_client, "JNET1 server-to-client v1", master);
    return keys;
}

/// TLS-style Finished MAC: proves the sender derived the same session keys
/// (and therefore saw the same handshake transcript) as the receiver.
pub fn finishedMac(keys: SessionKeys, server: bool, transcript: [32]u8) [32]u8 {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    var h = Hmac.init(&keys.master);
    h.update(if (server) "JNET1 server finished v1" else "JNET1 client finished v1");
    h.update(&transcript);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

pub fn finishedMatches(expected: [32]u8, actual: [32]u8) bool {
    return std.crypto.timing_safe.eql([32]u8, expected, actual);
}

fn nonce(direction: u32, seq: u64) [12]u8 {
    var n: [12]u8 = undefined;
    std.mem.writeInt(u32, n[0..4], direction, .big);
    std.mem.writeInt(u64, n[4..12], seq, .big);
    return n;
}

fn aad(kind: RecordKind, seq: u64, plain_len: usize) [13]u8 {
    var a: [13]u8 = undefined;
    a[0] = @backingInt(kind);
    std.mem.writeInt(u64, a[1..9], seq, .big);
    std.mem.writeInt(u32, a[9..13], @intCast(plain_len), .big);
    return a;
}

/// Encrypt one record. `out` must hold `plaintext.len + 16` bytes.
/// The sequence number is the nonce suffix, so identical plaintexts encrypt
/// differently every record, records cannot be replayed or reordered, and a
/// record decrypted under the wrong sequence (or direction key) fails its
/// Poly1305 tag.
pub fn sealRecord(out: []u8, kind: RecordKind, plaintext: []const u8, seq: u64, key: [32]u8, direction: u32) void {
    std.debug.assert(out.len == plaintext.len + record_tag_len);
    std.debug.assert(plaintext.len <= max_record_plain);
    const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
    var tag: [record_tag_len]u8 = undefined;
    Aead.encrypt(out[0..plaintext.len], &tag, plaintext, &aad(kind, seq, plaintext.len), nonce(direction, seq), key);
    @memcpy(out[plaintext.len..], &tag);
}

pub const OpenRecordError = error{AuthenticationFailed};

/// Decrypt one record. `ciphertext` is `plaintext || tag`.
pub fn openRecord(out: []u8, kind: RecordKind, ciphertext: []const u8, seq: u64, key: [32]u8, direction: u32) OpenRecordError!void {
    if (ciphertext.len < record_tag_len) return error.AuthenticationFailed;
    const plain_len = ciphertext.len - record_tag_len;
    if (out.len != plain_len) return error.AuthenticationFailed;
    const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
    var tag: [record_tag_len]u8 = undefined;
    @memcpy(&tag, ciphertext[plain_len..]);
    Aead.decrypt(out, ciphertext[0..plain_len], tag, &aad(kind, seq, plain_len), nonce(direction, seq), key) catch
        return error.AuthenticationFailed;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn field(v: u8) [32]u8 {
    return @splat(v);
}

test "crypto: transcript hash binds every handshake field" {
    const base = transcriptHash(field(1), field(2), field(3), field(4), field(5));
    try std.testing.expectEqual(base, transcriptHash(field(1), field(2), field(3), field(4), field(5)));
    // Changing any single field changes the transcript (and hence all keys).
    try std.testing.expect(!std.mem.eql(u8, &base, &transcriptHash(field(9), field(2), field(3), field(4), field(5))));
    try std.testing.expect(!std.mem.eql(u8, &base, &transcriptHash(field(1), field(9), field(3), field(4), field(5))));
    try std.testing.expect(!std.mem.eql(u8, &base, &transcriptHash(field(1), field(2), field(9), field(4), field(5))));
    try std.testing.expect(!std.mem.eql(u8, &base, &transcriptHash(field(1), field(2), field(3), field(9), field(5))));
    try std.testing.expect(!std.mem.eql(u8, &base, &transcriptHash(field(1), field(2), field(3), field(4), field(9))));
}

test "crypto: session key derivation is deterministic and directional" {
    const shared = field(0xaa);
    const transcript = field(0xbb);
    const a = deriveSessionKeys(shared, transcript);
    const b = deriveSessionKeys(shared, transcript);
    try std.testing.expectEqual(a.client_to_server, b.client_to_server);
    try std.testing.expectEqual(a.server_to_client, b.server_to_client);
    // Directional keys differ from each other and from the master.
    try std.testing.expect(!std.mem.eql(u8, &a.client_to_server, &a.server_to_client));
    try std.testing.expect(!std.mem.eql(u8, &a.client_to_server, &a.master));
    // Different shared secret or transcript -> completely different keys.
    const c = deriveSessionKeys(field(0xcc), transcript);
    try std.testing.expect(!std.mem.eql(u8, &c.client_to_server, &a.client_to_server));
    const d = deriveSessionKeys(shared, field(0xdd));
    try std.testing.expect(!std.mem.eql(u8, &d.server_to_client, &a.server_to_client));
}

test "crypto: finished MACs verify only for the right role and transcript" {
    const keys = deriveSessionKeys(field(1), field(2));
    const client_mac = finishedMac(keys, false, field(2));
    const server_mac = finishedMac(keys, true, field(2));
    try std.testing.expect(finishedMatches(client_mac, client_mac));
    try std.testing.expect(!finishedMatches(client_mac, server_mac));
    var tampered = client_mac;
    tampered[0] ^= 1;
    try std.testing.expect(!finishedMatches(client_mac, tampered));
    const other = finishedMac(keys, false, field(3));
    try std.testing.expect(!finishedMatches(client_mac, other));
}

test "crypto: record seal/open round-trips including empty and max-size" {
    const key = field(0x42);
    const one_zero: [1]u8 = @splat(0);
    const ffs: [256]u8 = @splat(0xff);
    const plaintexts = [_][]const u8{ "", "hello", &one_zero, &ffs };
    for (plaintexts, 0..) |pt, idx| {
        const seq: u64 = @intCast(idx);
        var ct: [max_record_plain + record_tag_len]u8 = undefined;
        sealRecord(ct[0 .. pt.len + record_tag_len], .data, pt, seq, key, 0);
        var out: [max_record_plain]u8 = undefined;
        try openRecord(out[0..pt.len], .data, ct[0 .. pt.len + record_tag_len], seq, key, 0);
        try std.testing.expectEqualSlices(u8, pt, out[0..pt.len]);
    }
    // Max-size record.
    var big_pt: [max_record_plain]u8 = undefined;
    for (&big_pt, 0..) |*b, i| b.* = @truncate(i * 31 + 7);
    var big_ct: [max_record_plain + record_tag_len]u8 = undefined;
    sealRecord(&big_ct, .data, &big_pt, 99, key, 1);
    var big_out: [max_record_plain]u8 = undefined;
    try openRecord(&big_out, .data, &big_ct, 99, key, 1);
    try std.testing.expectEqualSlices(u8, &big_pt, &big_out);
}

test "crypto: records reject wrong key, sequence, direction, kind, and tampering" {
    const key = field(1);
    const pt = "attack at dawn";
    var ct: [64]u8 = undefined;
    sealRecord(ct[0 .. pt.len + 16], .data, pt, 7, key, 0);
    var out: [64]u8 = undefined;

    // Wrong sequence (replay/reorder attempt):
    try std.testing.expectError(error.AuthenticationFailed, openRecord(out[0..pt.len], .data, ct[0 .. pt.len + 16], 8, key, 0));
    // Wrong direction key:
    try std.testing.expectError(error.AuthenticationFailed, openRecord(out[0..pt.len], .data, ct[0 .. pt.len + 16], 7, key, 1));
    // Wrong key:
    try std.testing.expectError(error.AuthenticationFailed, openRecord(out[0..pt.len], .data, ct[0 .. pt.len + 16], 7, field(2), 0));
    // Wrong kind (e.g. flipping a data record into a close_notify):
    try std.testing.expectError(error.AuthenticationFailed, openRecord(out[0..pt.len], .ping, ct[0 .. pt.len + 16], 7, key, 0));
    // Tampered ciphertext:
    var bad = ct;
    bad[0] ^= 0xff;
    try std.testing.expectError(error.AuthenticationFailed, openRecord(out[0..pt.len], .data, bad[0 .. pt.len + 16], 7, key, 0));
    // Tampered tag:
    var bad_tag = ct;
    bad_tag[pt.len] ^= 0xff;
    try std.testing.expectError(error.AuthenticationFailed, openRecord(out[0..pt.len], .data, bad_tag[0 .. pt.len + 16], 7, key, 0));
    // Truncated:
    try std.testing.expectError(error.AuthenticationFailed, openRecord(out[0..pt.len], .data, ct[0 .. pt.len + 8], 7, key, 0));
}

test "crypto: identical plaintexts encrypt differently per sequence number" {
    const key = field(3);
    var a: [33]u8 = undefined;
    var b: [33]u8 = undefined;
    sealRecord(&a, .data, "same same same sa", 0, key, 0);
    sealRecord(&b, .data, "same same same sa", 1, key, 0);
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
}

test "crypto: server signature message covers all fields" {
    const base = ServerSignatureMessage.build(field(1), field(2), field(3), field(4), field(5));
    const diff_ephemeral = ServerSignatureMessage.build(field(1), field(2), field(3), field(9), field(5));
    const diff_identity = ServerSignatureMessage.build(field(1), field(2), field(3), field(4), field(9));
    try std.testing.expect(!std.mem.eql(u8, &base, &diff_ephemeral));
    try std.testing.expect(!std.mem.eql(u8, &base, &diff_identity));
}
