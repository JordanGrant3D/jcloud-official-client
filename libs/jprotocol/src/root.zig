//! jprotocol — the jcloud wire protocol (v2), its packet codec, and
//! the client-side cryptography built on it.
//!
//! This is the shared contract between a jcloud client and server,
//! packaged so other projects can implement compatible clients or
//! servers without copying the format:
//!
//!   * `Packet` — `[kind:1][version:2 BE][payload]` inside the
//!     encrypted `jnet` transport stream (see the `jnetworking`
//!     package for the transport itself; this package is
//!     transport-agnostic and deals only in whole packets).
//!   * `Kind` — every packet kind, with `PROTOCOL_VERSION` checked
//!     on decode (mismatch / unknown kind / short frame = fatal).
//!   * `base58Encode`/`base58Decode` — the presentation encoding
//!     for 256-bit secrets (OTP secrets, master keys).
//!   * `encryptS`/`decryptS` — ChaCha20-Poly1305 at-rest encryption
//!     with a validity prefix (blob names, server-side OTP secrets).
//!   * `encryptFile`/`decryptFile` — end-to-end file encryption:
//!     a per-file AEGIS-256 key wrapped with the user's master key
//!     (which never leaves the client), blob layout
//!     `[nonce:32][wrapped key:48][ciphertext+tag]`.
//!
//! See README.md for the wire-format details.

const std = @import("std");

pub const default_port: u16 = 9000;

/// Wire protocol version.
///
/// Version 2 (current): packets travel inside a `jnet` encrypted
/// stream as `[kind:1][version:2 BE][payload]`. The old version-1
/// design carried a per-packet X25519/ChaCha20-Poly1305 layer, wire
/// nonces and an application session token in the application
/// protocol itself; all of that moved into the transport (`jnet`),
/// which provides confidentiality, integrity and server
/// authentication (the client pins the server's Ed25519 public key).
pub const PROTOCOL_VERSION: u16 = 2;

pub const Kind = enum(u8) {
    nil = 1,
    success = 2,
    failure = 3,
    setup_totp = 4,
    fatal_error = 9,
    create_account = 10,
    totp_secret = 11,
    authenticate_account = 14,
    login = 15,
    req_data = 16,
    send_data = 17,
    data = 18,
    list = 19,
    list_response = 20,
    get_size = 21,
    get_size_response = 22,
    rm = 23,
    otp_remove = 24,
    otp_list = 25,
    otp_list_response = 26,
    otp_timeout = 27,
    server_overloaded = 28,
    queue_ping = 29,
    queued = 30,
    get_id = 31,
    tier_info = 32,
    /// Server -> client, unsolicited: this account's `settings` file was
    /// edited on the server and the connection is being told to reload.
    /// Payload matches `tier_info` (LE32 tier, LE64 usage, LE64 limit).
    settings_updated = 33,
    /// Server -> client, once at the start of a `req_data` transfer
    /// with the blob present (instead of `failure`): payload is the
    /// blob's total stored size as LE64, sent before any `data`
    /// packets. Both sides treat a transfer whose byte count
    /// differs from this (or from the `send_data` header's blobSize
    /// on upload) as a protocol error.
    data_size = 34,
    /// Client -> server, unauthenticated signup pre-flight: payload
    /// is a username; `success` = available, `failure` =
    /// taken/invalid/throttled. Creates nothing.
    username_check = 35,
    /// Client -> server, unauthenticated: payload is a username;
    /// replies `totp_secret` (the signup OTP secret, base58) and
    /// remembers it on this connection. No account exists until
    /// `create_account` (`username\n<otp code>`) verifies a code
    /// against it and persists the account.
    signup_secret = 36,
    /// Client -> server, authenticated only: payload is a 6-digit
    /// OTP code for the connection's own account. On a correct code
    /// the server deletes the account and all its data, replies
    /// `success`, and closes the connection; otherwise `failure`
    /// (or `otp_timeout` while account-locked) and nothing changes.
    delete_account = 38,
    /// Client -> server, authenticated only: publish this account's
    /// X25519 share public key (payload = 32 raw bytes, derived on
    /// the client from the master key — see `deriveShareKeyPair`).
    /// Other clients fetch it to wrap a per-file key for this
    /// account when its owner shares a file. Replies `success` /
    /// `failure`.
    share_key = 39,
    /// Client -> server, authenticated only: payload is a username.
    /// Replies `share_key_response` (payload = the account's 32-byte
    /// share public key) or `failure` when there is no such
    /// account or it has published no share key yet.
    share_key_request = 40,
    /// Server -> client: payload is a 32-byte X25519 public key.
    share_key_response = 41,
    /// Client -> server, authenticated only (owner only): add or
    /// replace a share grant. Payload is `encodeShareAdd` output:
    /// write access bool + expiry + recipient username + the file's
    /// server name + the plaintext name sealed for the recipient.
    /// The owner's file must already be stored unencrypted on the
    /// server (shared files are plaintext server-side). Replies
    /// `success` / `failure` (invalid recipient, file not owned,
    /// file still encrypted, bad expiry, ...).
    share_add = 42,
    /// Client -> server, authenticated only (owner only): payload
    /// is `username\n<server name>`; deletes that share grant.
    /// Replies `success` / `failure`.
    share_revoke = 43,
    /// Client -> server, authenticated only: payload is a server
    /// file name, or empty for all files. Replies
    /// `share_list_response` with the grants this account has made
    /// as owner (one tab-separated line per grant).
    share_list = 44,
    /// Server -> client: lines of `formatShareListLine` (grants I made).
    share_list_response = 45,
    /// Client -> server, authenticated only: payload empty. Replies
    /// `share_shared_list_response` with the live grants made TO
    /// this account (one tab-separated line per grant).
    share_shared_list = 46,
    /// Server -> client: lines of `formatShareListLine` (grants to me).
    share_shared_list_response = 47,
    /// Client -> server, authenticated only (the grantee): payload
    /// is `<owner username>\n<server name>`. Replies `success` with
    /// the wrapped plaintext-name blob for this grant, or `failure`.
    share_wrapped = 48,
    /// Server -> client: the account is locked by an administrator
    /// (`admin_locked=1` in its settings). Sent instead of a login
    /// result when login is attempted, and pushed to a live session
    /// the moment the account is locked; the connection then
    /// closes. Payload is a short human-readable reason
    /// ("locked by admin").
    account_locked = 52,
    /// Server -> client during a `req_data` transfer, before
    /// `data_size`: the blob is stored as plaintext (a shared file)
    /// so the client must not attempt end-to-end decryption. Sent
    /// only for plaintext blobs.
    data_plain = 53,
    /// Client -> server, authenticated only: payload is a server
    /// file name. Replies `success` + one byte (`FileState`) when
    /// the caller owns the file or holds a live share on it, else
    /// `failure`.
    file_state = 54,
    /// Client -> server, authenticated only: upload (or replace)
    /// a file as PLAINTEXT on the server, same header layout as
    /// `send_data`. The target must already exist: either the
    /// caller owns it (converting an encrypted file or updating an
    /// already-plaintext file) or holds a live write grant on
    /// another owner's plaintext file. The manifest is marked
    /// plaintext; no copy of the file is kept.
    send_plain = 55,
    /// Client -> server, authenticated only (owner only): upload
    /// an ENCRYPTED blob replacing the owner's existing plaintext
    /// file (used when the last share is revoked). Same header
    /// layout as `send_data`; the manifest is marked encrypted.
    send_encrypted = 56,
};

/// What `file_state` reports for a server file name.
pub const FileState = enum(u8) {
    /// The caller owns the file; it is stored encrypted.
    owned_encrypted = 0,
    /// The caller owns the file; it is stored plaintext (shared).
    owned_plaintext = 1,
    /// Another account owns the plaintext file and shared it with
    /// the caller read-only.
    shared_readonly = 2,
    /// Another account owns the plaintext file and shared it with
    /// the caller with write access.
    shared_readwrite = 3,
};

// Feature bits advertised in an authentication success payload
// (`login`, `authenticate_account`, `create_account`). The payload
// starts with the legacy 4-byte little-endian tier; newer servers
// append a little-endian u32 feature mask, so older clients keep
// reading the tier while newer clients can avoid sending packet
// kinds an older server does not understand.

/// Legacy level-based sharing (`file_header`/`file_perms` and the
/// old `share_add` record layout). Servers that only set this bit
/// close the connection when they receive the plaintext-sharing
/// kinds below.
pub const AUTH_FEATURE_SHARING: u32 = 1 << 0;

/// Plaintext-sharing protocol: `file_state`, `send_plain`,
/// `send_encrypted`, and `data_plain`. Clients must require this
/// bit before sending any sharing request; an old sharing server
/// would otherwise treat the unknown kind as a protocol violation
/// and drop the session.
pub const AUTH_FEATURE_PLAINTEXT_SHARING: u32 = 1 << 1;

/// Everything a current server advertises.
pub const AUTH_FEATURES_SUPPORTED: u32 = AUTH_FEATURE_SHARING | AUTH_FEATURE_PLAINTEXT_SHARING;

/// Public server-side file identifier: 256 random bits rendered as a
/// fixed-length 64 lowercase hex character string. The server stores a
/// global mapping from this id to the client-encrypted real file name,
/// so the id is stable and unique regardless of which account asks.
pub const SERVER_NAME_BYTES: usize = 32;
pub const SERVER_NAME_HEX_LEN: usize = SERVER_NAME_BYTES * 2;

/// Fixed prefix of an upload request header (`send_data`, `send_plain`,
/// `send_encrypted`):
///   LE64 blob_size | LE32 packet_size | LE16 server_name_len | LE16 encrypted_name_len
/// followed by `server_name || encrypted_name`.
///
/// `server_name` is the fixed 64-hex random file id. `encrypted_name`
/// is the encrypt-with-master-key name stored in the server's global
/// id->name map; it may be empty for replace uploads (`send_plain` /
/// `send_encrypted`), meaning "keep the encrypted name already in the
/// DB for this id" (needed for plaintext conversions, re-encryption and
/// write-grantee updates).
pub const UPLOAD_HEADER_LEN: usize = 8 + 4 + 2 + 2;

pub const UploadHeader = struct {
    blob_size: u64,
    packet_size: u32,
    server_name: []const u8,
    encrypted_name: []const u8,
};

/// Encode an upload header. Caller owns the result.
pub fn encodeUploadHeader(
    allocator: std.mem.Allocator,
    blob_size: u64,
    packet_size: u32,
    server_name: []const u8,
    encrypted_name: []const u8,
) ![]u8 {
    if (server_name.len > std.math.maxInt(u16)) return error.TextTooLong;
    if (encrypted_name.len > std.math.maxInt(u16)) return error.TextTooLong;
    const out = try allocator.alloc(u8, UPLOAD_HEADER_LEN + server_name.len + encrypted_name.len);
    errdefer allocator.free(out);
    std.mem.writeInt(u64, out[0..8], blob_size, .little);
    std.mem.writeInt(u32, out[8..12], packet_size, .little);
    std.mem.writeInt(u16, out[12..14], @intCast(server_name.len), .little);
    std.mem.writeInt(u16, out[14..16], @intCast(encrypted_name.len), .little);
    @memcpy(out[UPLOAD_HEADER_LEN..][0..server_name.len], server_name);
    @memcpy(out[UPLOAD_HEADER_LEN + server_name.len ..], encrypted_name);
    return out;
}

/// Decode an upload header. The returned slices borrow from `data`.
pub fn decodeUploadHeader(data: []const u8) !UploadHeader {
    if (data.len < UPLOAD_HEADER_LEN) return error.InvalidUploadHeader;
    const blob_size = std.mem.readInt(u64, data[0..8], .little);
    const packet_size = std.mem.readInt(u32, data[8..12], .little);
    const server_len: usize = std.mem.readInt(u16, data[12..14], .little);
    const enc_len: usize = std.mem.readInt(u16, data[14..16], .little);
    if (data.len != UPLOAD_HEADER_LEN + server_len + enc_len) return error.InvalidUploadHeader;
    return .{
        .blob_size = blob_size,
        .packet_size = packet_size,
        .server_name = data[UPLOAD_HEADER_LEN..][0..server_len],
        .encrypted_name = data[UPLOAD_HEADER_LEN + server_len ..][0..enc_len],
    };
}

/// One line of a `list_response`: `<server_name>\t<encrypted_name>`.
/// Legacy responses (no tab) are accepted and interpreted as the same
/// string for both fields so an old name still decrypts.
pub const ListEntry = struct {
    server_name: []const u8,
    encrypted_name: []const u8,

    pub fn format(self: ListEntry, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}\t{s}", .{ self.server_name, self.encrypted_name });
    }

    pub fn parse(line: []const u8) ?ListEntry {
        if (line.len == 0) return null;
        if (std.mem.indexOfScalar(u8, line, '\t')) |tab| {
            const server_name = line[0..tab];
            const encrypted_name = line[tab + 1 ..];
            if (server_name.len == 0) return null;
            if (std.mem.indexOfScalar(u8, encrypted_name, '\t') != null) return null;
            return .{ .server_name = server_name, .encrypted_name = encrypted_name };
        }
        return .{ .server_name = line, .encrypted_name = line };
    }
};

/// Feature mask carried by an authentication success payload, or 0
/// for a legacy server that only sent the 4-byte tier.
pub fn authPayloadFeatures(payload: []const u8) u32 {
    if (payload.len < 8) return 0;
    return std.mem.readInt(u32, payload[4..8], .little);
}

pub const OTP_WIRE_LEN: usize = 6;
pub const OTP_SECRET_LEN: usize = 32;
pub const MASTER_KEY_LEN: usize = 32;
pub const FILE_KEY_LEN: usize = 32;
pub const FILE_NONCE_LEN: usize = 32;

pub const MAX_SYMMETRIC_BYTES: usize = 64 * 1024 * 1024;
/// Prefix that `encryptS`/`decryptS` authenticate so a decrypted blob can
/// never be a random byte string that happens to decrypt.
pub const VALIDITY_BYTES: [3]u8 = .{ 0x5, 0x3, 0x9 };

/// Bytes every packet adds on the wire: kind (1) + version (2).
pub const PACKET_HEADER_LEN: usize = 3;
/// Safety margin for the transport record that carries one packet
/// (record header, AEAD tag). Used when sizing data chunks so a
/// packet always fits the server's 1 MiB frame limit.
pub const RECORD_MARGIN: usize = 64;

/// Hard protocol limit: no packet may exceed 1 MiB on the wire
/// (header + payload), in either direction. Enforced by `Packet`
/// encode/decode here and by both endpoints on receipt; bulk
/// transfers are chunked into payloads of at most
/// `MAX_PACKET_DATA` bytes (one chunk read, sent, discarded, next).
pub const MAX_PACKET_LEN: usize = 1024 * 1024;
/// Largest payload a single packet may carry.
pub const MAX_PACKET_DATA: usize = MAX_PACKET_LEN - PACKET_HEADER_LEN;

pub const SymmetricAead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const LogDirection = enum { send, recv };

pub fn log(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    const now_ms = std.Io.Clock.real.now(io).toMilliseconds();
    var buf: [512]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "[{d}] " ++ fmt ++ "\n", .{now_ms} ++ args) catch return;
    std.Io.File.stderr().writeStreamingAll(io, line) catch {};
}

pub fn logPacket(
    io: std.Io,
    peer: []const u8,
    direction: LogDirection,
    kind: Kind,
    bytes: usize,
) void {
    log(io, "{s} {s} kind={s} n={d} bytes={d}", .{
        peer,
        if (direction == .send) "SEND" else "RECV",
        @tagName(kind),
        bytes,
        bytes,
    });
}

// ============================================================
// base58 (OTP secret presentation)
// ============================================================

pub const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58Value(c: u8) ?u32 {
    for (BASE58_ALPHABET, 0..) |a, i| {
        if (a == c) return @intCast(i);
    }
    return null;
}

pub fn base58Encode(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var zeros: usize = 0;
    while (zeros < data.len and data[zeros] == 0) zeros += 1;

    const work = try allocator.alloc(u8, data.len);
    defer allocator.free(work);
    @memcpy(work, data);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var start: usize = zeros;
    while (start < work.len) {
        var remainder: u32 = 0;
        var i: usize = start;
        while (i < work.len) : (i += 1) {
            const acc: u32 = (remainder << 8) | @as(u32, work[i]);
            work[i] = @intCast(acc / 58);
            remainder = acc % 58;
        }
        try out.append(allocator, BASE58_ALPHABET[remainder]);
        while (start < work.len and work[start] == 0) start += 1;
    }

    var i: usize = 0;
    while (i < zeros) : (i += 1) try out.append(allocator, '1');

    const slice = try out.toOwnedSlice(allocator);
    std.mem.reverse(u8, slice);
    return slice;
}

pub fn base58Decode(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    var zeros: usize = 0;
    while (zeros < text.len and text[zeros] == '1') zeros += 1;

    // Big-endian base-256 accumulator, padded to a safe capacity. Each
    // base58 digit multiplies the whole number by 58 and adds the digit;
    // carry must always propagate all the way to byte 0.
    const cap = text.len * 3 / 4 + 4;
    const num = try allocator.alloc(u8, cap);
    defer allocator.free(num);
    @memset(num, 0);

    for (text[zeros..]) |c| {
        const val = base58Value(c) orelse return error.InvalidBase58;
        var carry: u32 = val;
        var i: usize = cap;
        while (i > 0) {
            i -= 1;
            const acc: u32 = (@as(u32, num[i]) * 58) + carry;
            num[i] = @intCast(acc & 0xff);
            carry = acc >> 8;
        }
        // `cap` is sized so a valid base58 string never overflows; treat
        // leftover carry as invalid input rather than silently truncating.
        if (carry != 0) return error.InvalidBase58;
    }

    // Find the first significant byte; leading zero bytes are dropped,
    // then re-added as `zeros` explicit zero bytes for leading '1's.
    var start: usize = 0;
    while (start < cap and num[start] == 0) start += 1;
    const num_len = cap - start;

    const total = zeros + num_len;
    const out = try allocator.alloc(u8, total);
    errdefer allocator.free(out);
    @memset(out[0..zeros], 0);
    @memcpy(out[zeros..], num[start..]);
    return out;
}

// ============================================================
// Packet codec
// ============================================================
//
// Wire layout (inside the `jnet` encrypted stream; the message
// framing is added by jnetworking):
//
//   [kind : 1 byte][protocol_version : 2 bytes BE][payload ...]
//
// The payload is application data only — confidentiality and integrity
// over the network come from the `jnet` transport. Payloads that must
// stay confidential
// AT REST on the server (file blobs, blob names) are encrypted
// separately by the client with the user's master key (encryptFile /
// encryptS).

pub const Packet = struct {
    protocol_version: u16 = PROTOCOL_VERSION,
    kind: Kind,
    rawData: []u8,

    pub fn encode(self: *const Packet, allocator: std.mem.Allocator) ![]u8 {
        if (self.rawData.len > MAX_PACKET_DATA) return error.PacketTooLarge;
        const out = try allocator.alloc(u8, PACKET_HEADER_LEN + self.rawData.len);
        errdefer allocator.free(out);
        out[0] = @backingInt(self.kind);
        std.mem.writeInt(u16, out[1..3], self.protocol_version, .big);
        @memcpy(out[PACKET_HEADER_LEN..], self.rawData);
        return out;
    }

    /// Parses a raw frame. Any unknown kind, short frame or version
    /// mismatch is a protocol error — the caller treats it as fatal.
    pub fn decode(self: *Packet, allocator: std.mem.Allocator, data: []const u8) !void {
        if (data.len > MAX_PACKET_LEN) return error.PacketTooLarge;
        if (data.len < PACKET_HEADER_LEN) return error.InvalidPacket;
        const decoded_kind: Kind = std.enums.fromInt(Kind, data[0]) orelse
            return error.InvalidPacketKind;
        const version = std.mem.readInt(u16, data[1..3], .big);
        if (version != PROTOCOL_VERSION) return error.VersionMismatch;
        self.protocol_version = version;
        self.kind = decoded_kind;
        self.rawData = try allocator.dupe(u8, data[PACKET_HEADER_LEN..]);
    }
};

// ============================================================
// At-rest symmetric encryption (blob names, server-side OTP secrets)
// ============================================================

pub fn encryptS(
    allocator: std.mem.Allocator,
    plaintext: []const u8,
    key: [SymmetricAead.key_length]u8,
    nonce: [SymmetricAead.nonce_length]u8,
) ![]u8 {
    if (plaintext.len > MAX_SYMMETRIC_BYTES - VALIDITY_BYTES.len) {
        return error.TextTooLong;
    }
    const message = try allocator.alloc(u8, VALIDITY_BYTES.len + plaintext.len);
    defer allocator.free(message);
    @memcpy(message[0..VALIDITY_BYTES.len], &VALIDITY_BYTES);
    @memcpy(message[VALIDITY_BYTES.len..], plaintext);
    const output_len = message.len + SymmetricAead.tag_length;
    const output = try allocator.alloc(u8, output_len);
    errdefer allocator.free(output);
    SymmetricAead.encrypt(output[0..message.len], output[message.len..][0..SymmetricAead.tag_length], message, &.{}, nonce, key);
    return output;
}

pub fn decryptS(
    allocator: std.mem.Allocator,
    ciphertext: []const u8,
    key: [SymmetricAead.key_length]u8,
    nonce: [SymmetricAead.nonce_length]u8,
) ![]u8 {
    if (ciphertext.len < SymmetricAead.tag_length + VALIDITY_BYTES.len) {
        return error.InvalidCiphertext;
    }
    const plaintext_len = ciphertext.len - SymmetricAead.tag_length;
    if (plaintext_len > MAX_SYMMETRIC_BYTES) {
        return error.TextTooLong;
    }
    const plaintext = try allocator.alloc(u8, plaintext_len);
    defer allocator.free(plaintext);
    SymmetricAead.decrypt(plaintext, ciphertext[0..plaintext_len], ciphertext[plaintext_len..][0..SymmetricAead.tag_length].*, &.{}, nonce, key) catch {
        return error.DecryptionFailed;
    };
    if (!std.mem.startsWith(u8, plaintext, &VALIDITY_BYTES)) {
        return error.InvalidBytes;
    }
    return try allocator.dupe(u8, plaintext[VALIDITY_BYTES.len..]);
}

// ============================================================
// Client-side file encryption (end-to-end, at rest on the server)
// ============================================================
//
// Blob layout stored on the server (header is always
// FILE_HEADER_LEN = 80 bytes; the body/tag follow):
//
//   v2 (current):
//     [wrap_prefix : 24]          random per file, stable across revisions
//     [version_magic : 5]         "JCLD2"
//     [content_version : 3 LE]    bumps on every share-write revision
//     [wrapped_file_key : 48]     file_key sealed with the file-wrap key
//     [ciphertext ... + 16 tag]
//
//   v1 (legacy, still readable):
//     [nonce : 32][wrapped_file_key : 48][ciphertext ... + 16 tag]
//
// The *file key* is random per file. It is NEVER sent to the server
// in the clear: v2 seals it with a dedicated file-wrap key derived
// from the master key (HKDF-SHA256), using a nonce made from the
// stable `wrap_prefix`. The body is encrypted with a *content key*
// derived from the file key and the whole 32-byte version field
// (prefix + magic + content_version), so every revision of a file
// gets a fresh key and nonce even when a share grantee (who only
// knows the file key, never the owner's master key) replaces the
// contents. v1 used the file key directly and therefore could not
// be safely rewritten by a grantee; such files stay read-only for
// grantees until the owner deletes and re-uploads them.
//
// Overhead vs plaintext: FILE_HEADER_LEN + FILE_TAG_LEN (unchanged).

pub const FileAead = std.crypto.aead.aegis.Aegis256;
pub const FILE_TAG_LEN: usize = 16;
pub const WRAPPED_KEY_LEN: usize = FILE_KEY_LEN + FILE_TAG_LEN;
pub const FILE_HEADER_LEN: usize = FILE_NONCE_LEN + WRAPPED_KEY_LEN;
pub const FILE_OVERHEAD: usize = FILE_HEADER_LEN + FILE_TAG_LEN;

/// v2 header layout: the first 24 nonce bytes are a stable wrap
/// prefix; bytes 24..29 are a magic marker; 29..32 are a 24-bit
/// little-endian content version. Together, bytes 0..32 are also
/// the content nonce, so bumping the version makes both the body
/// key and its nonce fresh without touching the sealed file key.
pub const FILE_WRAP_PREFIX_LEN: usize = 24;
pub const FILE_VERSION_OFFSET: usize = FILE_WRAP_PREFIX_LEN;
pub const FILE_VERSION_MAGIC: [5]u8 = .{ 'J', 'C', 'L', 'D', '2' };
pub const FILE_COUNTER_OFFSET: usize = FILE_VERSION_OFFSET + FILE_VERSION_MAGIC.len;
pub const FILE_COUNTER_MAX: u32 = (1 << 24) - 1;

/// True when `header` (the first FILE_HEADER_LEN bytes of a blob)
/// uses the v2 layout. v1 headers have random bytes there, so a
/// false positive is a 1-in-2^40 chance (accepted; the file would
/// then fail authentication rather than silently decrypt).
pub fn isV2Header(header: []const u8) bool {
    return header.len >= FILE_HEADER_LEN and
        std.mem.eql(u8, header[FILE_VERSION_OFFSET..][0..FILE_VERSION_MAGIC.len], &FILE_VERSION_MAGIC);
}

/// The 24-bit body revision stored in a v2 header (0 for v1).
pub fn contentVersion(header: []const u8) u32 {
    if (!isV2Header(header)) return 0;
    return @as(u32, header[FILE_COUNTER_OFFSET]) |
        (@as(u32, header[FILE_COUNTER_OFFSET + 1]) << 8) |
        (@as(u32, header[FILE_COUNTER_OFFSET + 2]) << 16);
}

fn writeContentVersion(header: []u8, version: u32) void {
    std.debug.assert(version <= FILE_COUNTER_MAX);
    header[FILE_COUNTER_OFFSET] = @intCast(version & 0xff);
    header[FILE_COUNTER_OFFSET + 1] = @intCast((version >> 8) & 0xff);
    header[FILE_COUNTER_OFFSET + 2] = @intCast((version >> 16) & 0xff);
}

/// AEGIS nonce used to seal the file key under the file-wrap key.
/// The last 8 bytes are zero and never change across revisions, so
/// a grantee can rewrite the body without re-sealing the file key.
fn fileWrapNonce(header: []const u8) [FILE_NONCE_LEN]u8 {
    var nonce: [FILE_NONCE_LEN]u8 = @splat(0);
    @memcpy(nonce[0..FILE_WRAP_PREFIX_LEN], header[0..FILE_WRAP_PREFIX_LEN]);
    return nonce;
}

/// Dedicated key-encryption key for file keys, derived from the
/// master key so the master key itself never directly encrypts
/// anything. The secret half never leaves the client.
fn fileWrapKey(master_key: [MASTER_KEY_LEN]u8) [MASTER_KEY_LEN]u8 {
    const prk = std.crypto.kdf.hkdf.HkdfSha256.extract("jcloud file wrap v2", &master_key);
    var key: [MASTER_KEY_LEN]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&key, "jcloud file wrap key v2", prk);
    return key;
}

/// Per-revision body key: HKDF-SHA256(file_key, salt=header[0..32]).
/// Changing the content version changes the salt, so replacing a
/// shared file never reuses a key/nonce pair.
fn deriveContentKey(file_key: [FILE_KEY_LEN]u8, header: []const u8) [FILE_KEY_LEN]u8 {
    const prk = std.crypto.kdf.hkdf.HkdfSha256.extract(header[0..FILE_NONCE_LEN], &file_key);
    var key: [FILE_KEY_LEN]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&key, "jcloud file content key v2", prk);
    return key;
}

/// Encrypts `plaintext` for upload. `master_key` is the user's secret
/// 256-bit master key; it is used locally only. Returns the full blob
/// (header || ciphertext) to store on the server. Caller owns result.
pub fn encryptFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    master_key: [MASTER_KEY_LEN]u8,
    plaintext: []const u8,
    file_id: [FILE_KEY_LEN]u8,
    file_nonce: [FILE_NONCE_LEN]u8,
) ![]u8 {
    _ = io;
    // `file_id` is the random 256-bit file key and `file_nonce` the
    // random 256-bit nonce generated per file on the client. The file
    // key is sealed under a dedicated wrap key derived from the master
    // key; the body is encrypted under a per-revision content key
    // derived from the file key and the header. The master key itself
    // never encrypts file data or the file key directly.

    const out = try allocator.alloc(u8, FILE_HEADER_LEN + plaintext.len + FILE_TAG_LEN);
    errdefer allocator.free(out);

    const header = fileHeaderBytes(master_key, file_id, file_nonce);
    @memcpy(out[0..FILE_HEADER_LEN], &header);

    var content_key = deriveContentKey(file_id, &header);
    defer std.crypto.secureZero(u8, @volatileCast(&content_key));

    const body = out[FILE_HEADER_LEN..];
    const ct = body[0..plaintext.len];
    const tag = body[plaintext.len..][0..FILE_TAG_LEN];
    FileAead.encrypt(ct, tag, plaintext, &.{}, header[0..FILE_NONCE_LEN].*, content_key);

    return out;
}

/// Reverse of `encryptFile`. Requires the secret 256-bit master key.
/// Caller owns the returned plaintext.
///
/// NOTE: this allocates the whole plaintext. For large blobs use
/// `FileDecryptor` below, which streams in bounded memory and
/// produces byte-identical results.
pub fn decryptFile(
    allocator: std.mem.Allocator,
    master_key: [MASTER_KEY_LEN]u8,
    blob: []const u8,
) ![]u8 {
    if (blob.len < FILE_OVERHEAD) return error.InvalidCiphertext;

    var file_id = try fileKeyFromHeader(master_key, blob[0..FILE_HEADER_LEN]);
    defer std.crypto.secureZero(u8, @volatileCast(&file_id));

    // v2 derives a per-revision body key; v1 used the file key directly.
    var content_key: [FILE_KEY_LEN]u8 = undefined;
    const derived = isV2Header(blob);
    if (derived) {
        content_key = deriveContentKey(file_id, blob);
    } else {
        content_key = file_id;
    }
    defer if (derived) std.crypto.secureZero(u8, @volatileCast(&content_key));

    const body = blob[FILE_HEADER_LEN..];
    const plaintext_len = body.len - FILE_TAG_LEN;
    const plaintext = try allocator.alloc(u8, plaintext_len);
    errdefer allocator.free(plaintext);

    FileAead.decrypt(
        plaintext,
        body[0..plaintext_len],
        body[plaintext_len..][0..FILE_TAG_LEN].*,
        &.{},
        blob[0..FILE_NONCE_LEN].*,
        content_key,
    ) catch return error.DecryptionFailed;

    return plaintext;
}

// ============================================================
// Streaming file encryption (bounded memory, byte-identical blobs)
//
// `encryptFile`/`decryptFile` above are one-shot: they allocate the
// entire plaintext/ciphertext. `FileEncryptor`/`FileDecryptor` below
// process input in caller-sized chunks (one network packet at a
// time) with only constant internal state (< 100 bytes), so a blob
// of any size can be encrypted/decrypted without ever holding it
// all in memory.
//
// The output is BYTE-IDENTICAL to the one-shot format (v2):
//   [wrap prefix:24][magic:5][version:3][wrapped key:48][ct...][tag:16]
// i.e. a blob produced by streaming encryption decrypts with
// `decryptFile` and vice versa. Zig's stdlib only exposes one-shot
// AEGIS-256, so the (degree-1) AEGIS state machine is mirrored here
// from `std.crypto.aegis` purely to expose block-at-a-time
// processing; the equivalence is pinned by tests below against
// `encryptFile`/`decryptFile` for many lengths and chunk splits.
//
// Decryptor caveat: plaintext is released BEFORE the final tag is
// verified (the tag is the last 16 bytes of the blob). Callers must
// not treat streamed plaintext as trusted until `finish` succeeds
// (write to a temp file and rename only on success).
// ============================================================

/// AEGIS-256 block size (degree-1 rate).
const AEGIS_BLOCK_LEN: usize = 16;

/// Mirror of stdlib's degree-1 Aegis256 state (see note above).
const Aegis256StreamState = struct {
    blocks: [6]BlockVec,

    const BlockVec = std.crypto.core.aes.BlockVec(1);

    fn init(key: [32]u8, nonce: [32]u8) Aegis256StreamState {
        const c1_bytes: [AEGIS_BLOCK_LEN]u8 = .{ 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd };
        const c2_bytes: [AEGIS_BLOCK_LEN]u8 = .{ 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 };
        const c1 = BlockVec.fromBytes(&c1_bytes);
        const c2 = BlockVec.fromBytes(&c2_bytes);
        const key_block1_bytes: [AEGIS_BLOCK_LEN]u8 = key[0..16].*;
        const key_block2_bytes: [AEGIS_BLOCK_LEN]u8 = key[16..32].*;
        const nonce_block1_bytes: [AEGIS_BLOCK_LEN]u8 = nonce[0..16].*;
        const nonce_block2_bytes: [AEGIS_BLOCK_LEN]u8 = nonce[16..32].*;
        const key_block1 = BlockVec.fromBytes(&key_block1_bytes);
        const key_block2 = BlockVec.fromBytes(&key_block2_bytes);
        const nonce_block1 = BlockVec.fromBytes(&nonce_block1_bytes);
        const nonce_block2 = BlockVec.fromBytes(&nonce_block2_bytes);
        const kxn1 = key_block1.xorBlocks(nonce_block1);
        const kxn2 = key_block2.xorBlocks(nonce_block2);
        var state = Aegis256StreamState{ .blocks = .{
            kxn1,
            kxn2,
            c1,
            c2,
            key_block1.xorBlocks(c2),
            key_block2.xorBlocks(c1),
        } };
        for (0..4) |_| {
            state.update(key_block1);
            state.update(key_block2);
            state.update(kxn1);
            state.update(kxn2);
        }
        return state;
    }

    fn update(self: *Aegis256StreamState, d: BlockVec) void {
        const blocks = &self.blocks;
        const tmp = blocks[5].encrypt(blocks[0]);
        comptime var i: usize = 5;
        inline while (i > 0) : (i -= 1) {
            blocks[i] = blocks[i - 1].encrypt(blocks[i]);
        }
        blocks[0] = tmp.xorBlocks(d);
    }

    fn encBlock(self: *Aegis256StreamState, dst: *[AEGIS_BLOCK_LEN]u8, src: *const [AEGIS_BLOCK_LEN]u8) void {
        const blocks = &self.blocks;
        const msg = BlockVec.fromBytes(src);
        var tmp = msg.xorBlocks(blocks[5]).xorBlocks(blocks[4]).xorBlocks(blocks[1]);
        tmp = tmp.xorBlocks(blocks[2].andBlocks(blocks[3]));
        dst.* = tmp.toBytes();
        self.update(msg);
    }

    fn decBlock(self: *Aegis256StreamState, dst: *[AEGIS_BLOCK_LEN]u8, src: *const [AEGIS_BLOCK_LEN]u8) void {
        const blocks = &self.blocks;
        var msg = BlockVec.fromBytes(src).xorBlocks(blocks[5]).xorBlocks(blocks[4]).xorBlocks(blocks[1]);
        msg = msg.xorBlocks(blocks[2].andBlocks(blocks[3]));
        dst.* = msg.toBytes();
        self.update(msg);
    }

    /// Decrypt the final partial block (src.len < 16), mirroring the
    /// one-shot path: XOR with the keystream block, then absorb the
    /// plaintext block zero-padded to 16 bytes.
    fn decLastBlock(self: *Aegis256StreamState, dst: []u8, src: []const u8) void {
        const blocks = &self.blocks;
        const z = blocks[5].xorBlocks(blocks[4]).xorBlocks(blocks[1]).xorBlocks(blocks[2].andBlocks(blocks[3]));
        var pad = z.toBytes();
        for (pad[0..src.len], src) |*p, x| p.* ^= x;
        @memcpy(dst, pad[0..src.len]);
        @memset(pad[src.len..], 0);
        self.update(BlockVec.fromBytes(&pad));
    }

    fn finalizeTag(self: *Aegis256StreamState, m_len: u64) [FILE_TAG_LEN]u8 {
        const blocks = &self.blocks;
        var sizes: [AEGIS_BLOCK_LEN]u8 = undefined;
        // Associated data is always empty for file encryption.
        std.mem.writeInt(u64, sizes[0..8], 0, .little);
        std.mem.writeInt(u64, sizes[8..16], m_len * 8, .little);
        const tmp = BlockVec.fromBytes(&sizes).xorBlocks(blocks[3]);
        for (0..7) |_| self.update(tmp);
        var tag_multi = blocks[0].xorBlocks(blocks[1]).xorBlocks(blocks[2]).xorBlocks(blocks[3]).xorBlocks(blocks[4]).xorBlocks(blocks[5]).toBytes();
        const tag = tag_multi[0..FILE_TAG_LEN].*;
        @memset(&tag_multi, 0);
        return tag;
    }
};

/// Build the 80-byte v2 blob header
/// ([wrap prefix][magic][version][wrapped key]) exactly as
/// `encryptFile` does. The first 24 bytes of `file_nonce` become the
/// stable wrap prefix; its last 8 bytes are replaced by the version
/// field, and the content version starts at 0.
fn fileHeaderBytes(master_key: [MASTER_KEY_LEN]u8, file_id: [FILE_KEY_LEN]u8, file_nonce: [FILE_NONCE_LEN]u8) [FILE_HEADER_LEN]u8 {
    var header: [FILE_HEADER_LEN]u8 = undefined;
    @memcpy(header[0..FILE_WRAP_PREFIX_LEN], file_nonce[0..FILE_WRAP_PREFIX_LEN]);
    @memcpy(header[FILE_VERSION_OFFSET..][0..FILE_VERSION_MAGIC.len], &FILE_VERSION_MAGIC);
    writeContentVersion(&header, 0);

    var wrap_key = fileWrapKey(master_key);
    defer std.crypto.secureZero(u8, @volatileCast(&wrap_key));
    const wrap_nonce = fileWrapNonce(&header);
    const wrapped = header[FILE_NONCE_LEN..FILE_HEADER_LEN];
    const wrapped_ct = wrapped[0..FILE_KEY_LEN];
    const wrapped_tag = wrapped[FILE_KEY_LEN..][0..FILE_TAG_LEN];
    FileAead.encrypt(wrapped_ct, wrapped_tag, &file_id, &.{}, wrap_nonce, wrap_key);
    return header;
}

/// Streaming equivalent of `encryptFile`. Feed plaintext in chunks
/// of any size; ciphertext is emitted per complete 16-byte block
/// (a trailing partial block is held until `finish`). The caller
/// sends `header` first, then the emitted ciphertext, then the
/// 16-byte tag from `finish` — the result is byte-identical to
/// `encryptFile` over the whole plaintext. Holds only constant
/// state, regardless of blob size.
pub const FileEncryptor = struct {
    header: [FILE_HEADER_LEN]u8,
    state: Aegis256StreamState,
    tail: [AEGIS_BLOCK_LEN]u8 = undefined,
    tail_len: usize = 0,
    total: u64 = 0,
    finished: bool = false,

    pub fn init(master_key: [MASTER_KEY_LEN]u8, file_id: [FILE_KEY_LEN]u8, file_nonce: [FILE_NONCE_LEN]u8) FileEncryptor {
        const header = fileHeaderBytes(master_key, file_id, file_nonce);
        var content_key = deriveContentKey(file_id, &header);
        defer std.crypto.secureZero(u8, @volatileCast(&content_key));
        return .{
            .header = header,
            .state = Aegis256StreamState.init(content_key, header[0..FILE_NONCE_LEN].*),
        };
    }

    /// Body encryptor for a share grantee replacing an existing
    /// file's contents. `header` is the file's CURRENT blob header
    /// (fetched from the server) and `file_id` the file key sealed
    /// for the grantee by the owner. The returned encryptor's
    /// `header` field is a copy with the same wrap prefix and sealed
    /// file key but a FRESH content version, so the caller must send
    /// `encryptor.header` (not the old bytes). This gives the new
    /// body its own key and nonce without needing the owner's
    /// master key, and without ever reusing an AEGIS key/nonce pair.
    ///
    /// Legacy v1 blobs cannot be rotated safely this way (their
    /// header has no separate wrap prefix), so they return
    /// `error.LegacyHeader` and remain read-only for grantees until
    /// the owner deletes and re-uploads them.
    pub fn initWithFileKey(header: []const u8, file_id: [FILE_KEY_LEN]u8) !FileEncryptor {
        if (header.len < FILE_HEADER_LEN) return error.InvalidCiphertext;
        if (!isV2Header(header)) return error.LegacyHeader;
        var next: [FILE_HEADER_LEN]u8 = header[0..FILE_HEADER_LEN].*;
        const version = contentVersion(&next);
        if (version >= FILE_COUNTER_MAX) return error.ContentVersionExhausted;
        writeContentVersion(&next, version + 1);
        var content_key = deriveContentKey(file_id, &next);
        defer std.crypto.secureZero(u8, @volatileCast(&content_key));
        return .{
            .header = next,
            .state = Aegis256StreamState.init(content_key, next[0..FILE_NONCE_LEN].*),
        };
    }

    /// Encrypt `input` into `out` (out.len must be >=
    /// input.len + 15: completing a held partial block emits a
    /// full 16-byte block for as little as 1 new input byte).
    /// Returns the number of ciphertext bytes written
    /// (<= input.len + 15; a final partial block stays buffered).
    pub fn encrypt(self: *FileEncryptor, out: []u8, input: []const u8) usize {
        std.debug.assert(!self.finished);
        std.debug.assert(out.len >= input.len + AEGIS_BLOCK_LEN - 1);
        self.total += @intCast(input.len);
        var written: usize = 0;
        var i: usize = 0;

        if (self.tail_len > 0) {
            const take = @min(AEGIS_BLOCK_LEN - self.tail_len, input.len);
            @memcpy(self.tail[self.tail_len..][0..take], input[0..take]);
            self.tail_len += take;
            i += take;
            if (self.tail_len == AEGIS_BLOCK_LEN) {
                var dst: [AEGIS_BLOCK_LEN]u8 = undefined;
                self.state.encBlock(&dst, &self.tail);
                @memcpy(out[written..][0..AEGIS_BLOCK_LEN], &dst);
                written += AEGIS_BLOCK_LEN;
                self.tail_len = 0;
            }
        }
        while (i + AEGIS_BLOCK_LEN <= input.len) : (i += AEGIS_BLOCK_LEN) {
            const src: [AEGIS_BLOCK_LEN]u8 = input[i..][0..AEGIS_BLOCK_LEN].*;
            var dst: [AEGIS_BLOCK_LEN]u8 = undefined;
            self.state.encBlock(&dst, &src);
            @memcpy(out[written..][0..AEGIS_BLOCK_LEN], &dst);
            written += AEGIS_BLOCK_LEN;
        }
        if (i < input.len) {
            @memcpy(self.tail[0 .. input.len - i], input[i..]);
            self.tail_len = input.len - i;
        }
        return written;
    }

    /// Flush the held partial block (if any) as ciphertext into
    /// `out` (out.len must be >= 15) and write the final tag.
    /// Returns the number of ciphertext bytes written.
    pub fn finish(self: *FileEncryptor, out: []u8, tag: *[FILE_TAG_LEN]u8) usize {
        std.debug.assert(!self.finished);
        var written: usize = 0;
        if (self.tail_len > 0) {
            var src: [AEGIS_BLOCK_LEN]u8 = @splat(0);
            @memcpy(src[0..self.tail_len], self.tail[0..self.tail_len]);
            var dst: [AEGIS_BLOCK_LEN]u8 = undefined;
            self.state.encBlock(&dst, &src);
            @memcpy(out[0..self.tail_len], dst[0..self.tail_len]);
            written = self.tail_len;
            self.tail_len = 0;
        }
        tag.* = self.state.finalizeTag(self.total);
        self.finished = true;
        return written;
    }
};

/// Streaming equivalent of `decryptFile`. Feed the blob body
/// (ciphertext || tag, i.e. everything after the 80-byte header) in
/// chunks of any size; plaintext is emitted as soon as whole blocks
/// are safely past the held-back tail. The last <= 47 bytes are
/// always held back (one partial block + the tag) until `finish`
/// verifies the tag. Holds only constant state, regardless of blob
/// size.
///
/// WARNING: plaintext returned before `finish` succeeds is NOT yet
/// authenticated. Write it to a temp file and rename into place
/// only after `finish` returns success.
pub const FileDecryptor = struct {
    /// Bytes always held back: up to 31 ciphertext bytes (one full
    /// block plus a partial) plus the 16-byte tag.
    const HOLD_LEN: usize = (2 * AEGIS_BLOCK_LEN - 1) + FILE_TAG_LEN;

    state: Aegis256StreamState,
    pending: [HOLD_LEN]u8 = undefined,
    pending_len: usize = 0,
    fed: u64 = 0,
    finished: bool = false,

    /// `header` is the first FILE_HEADER_LEN bytes of the blob.
    /// Handles both current v2 blobs and legacy v1 blobs.
    pub fn init(master_key: [MASTER_KEY_LEN]u8, header: []const u8) !FileDecryptor {
        if (header.len < FILE_HEADER_LEN) return error.InvalidCiphertext;
        var file_id = try fileKeyFromHeader(master_key, header);
        defer std.crypto.secureZero(u8, @volatileCast(&file_id));

        if (isV2Header(header)) {
            var content_key = deriveContentKey(file_id, header);
            defer std.crypto.secureZero(u8, @volatileCast(&content_key));
            return .{ .state = Aegis256StreamState.init(content_key, header[0..FILE_NONCE_LEN].*) };
        }
        return .{ .state = Aegis256StreamState.init(file_id, header[0..FILE_NONCE_LEN].*) };
    }

    /// Decryptor for a file key obtained out of band (legacy share
    /// grants): identical body decryption
    /// to `init`, without needing the owner's master key. `header`
    /// supplies the content version (and, for v1, the nonce).
    pub fn initWithFileKey(file_id: [FILE_KEY_LEN]u8, header: []const u8) !FileDecryptor {
        if (header.len < FILE_HEADER_LEN) return error.InvalidCiphertext;
        if (isV2Header(header)) {
            var content_key = deriveContentKey(file_id, header);
            defer std.crypto.secureZero(u8, @volatileCast(&content_key));
            return .{ .state = Aegis256StreamState.init(content_key, header[0..FILE_NONCE_LEN].*) };
        }
        return .{ .state = Aegis256StreamState.init(file_id, header[0..FILE_NONCE_LEN].*) };
    }

    /// Decrypt `input` (ciphertext bytes; the tag travels as the
    /// final 16 bytes of the fed stream) into `out`.
    /// out.len must be at least input.len + 16. Returns plaintext
    /// bytes written (<= input.len + 16).
    pub fn decrypt(self: *FileDecryptor, out: []u8, input: []const u8) usize {
        std.debug.assert(!self.finished);
        std.debug.assert(out.len >= input.len + AEGIS_BLOCK_LEN);
        var written: usize = 0;
        var i: usize = 0;
        while (i < input.len) {
            if (self.pending_len == HOLD_LEN) {
                // Buffer is full and more data follows: the first
                // block is definitely ciphertext, not tag/tail.
                const src: [AEGIS_BLOCK_LEN]u8 = self.pending[0..AEGIS_BLOCK_LEN].*;
                var dst: [AEGIS_BLOCK_LEN]u8 = undefined;
                self.state.decBlock(&dst, &src);
                @memcpy(out[written..][0..AEGIS_BLOCK_LEN], &dst);
                written += AEGIS_BLOCK_LEN;
                std.mem.copyForwards(u8, self.pending[0 .. HOLD_LEN - AEGIS_BLOCK_LEN], self.pending[AEGIS_BLOCK_LEN..HOLD_LEN]);
                self.pending_len = HOLD_LEN - AEGIS_BLOCK_LEN;
            }
            const take = @min(HOLD_LEN - self.pending_len, input.len - i);
            @memcpy(self.pending[self.pending_len..][0..take], input[i..][0..take]);
            self.pending_len += take;
            i += take;
            self.fed += @intCast(take);
        }
        return written;
    }

    /// Verify the tag over everything fed so far, emitting the
    /// held-back tail plaintext (out.len must be >= 31). Returns
    /// error.DecryptionFailed on tag mismatch (or pending plaintext
    /// garbage in `out` that the caller must discard) and
    /// error.InvalidCiphertext if fewer than 16 body bytes were fed.
    pub fn finish(self: *FileDecryptor, out: []u8) !usize {
        std.debug.assert(!self.finished);
        self.finished = true;
        if (self.pending_len < FILE_TAG_LEN or self.fed < FILE_TAG_LEN) {
            return error.InvalidCiphertext;
        }
        const tag: [FILE_TAG_LEN]u8 = self.pending[self.pending_len - FILE_TAG_LEN ..][0..FILE_TAG_LEN].*;
        const ct_end = self.pending_len - FILE_TAG_LEN;
        var written: usize = 0;
        var i: usize = 0;
        while (i + AEGIS_BLOCK_LEN <= ct_end) : (i += AEGIS_BLOCK_LEN) {
            const src: [AEGIS_BLOCK_LEN]u8 = self.pending[i..][0..AEGIS_BLOCK_LEN].*;
            var dst: [AEGIS_BLOCK_LEN]u8 = undefined;
            self.state.decBlock(&dst, &src);
            @memcpy(out[written..][0..AEGIS_BLOCK_LEN], &dst);
            written += AEGIS_BLOCK_LEN;
        }
        if (i < ct_end) {
            const rem = ct_end - i;
            self.state.decLastBlock(out[written..][0..rem], self.pending[i..ct_end]);
            written += rem;
        }
        self.pending_len = 0;
        const computed = self.state.finalizeTag(self.fed - FILE_TAG_LEN);
        if (!std.crypto.timing_safe.eql([FILE_TAG_LEN]u8, computed, tag)) {
            return error.DecryptionFailed;
        }
        return written;
    }
};

// ============================================================
// Sharing: share grants, expiry, and sealing a plaintext file
// name for a recipient account.
//
// Shared files are stored PLAINTEXT on the server (so the server
// can read them); unshared files stay end-to-end encrypted. A
// grant therefore only needs to convey the plaintext display name
// to the grantee (the server name is already in the shared list),
// plus one permission bit and an expiry:
//
//   * `write_access == false`: read-only;
//   * `write_access == true`: read + replace the contents;
//   * `expires_at_s == 0`: never expires, otherwise dead from
//     that instant on.
//
// Cryptography: each account derives an X25519 key pair
// deterministically from its master key (`deriveShareKeyPair` —
// the master key never leaves the client; only the public key is
// published to the server). The owner fetches the recipient's
// public key and seals the plaintext name to them
// (`wrapPlainNameFor`): ephemeral X25519 + HKDF-SHA256 +
// ChaCha20-Poly1305. The server stores that opaque blob on the
// grant; only the recipient's client (which re-derives the
// private key) can open it.
// ============================================================

/// One share grant (owner -> one account, for one file).
/// `wrapped` is only populated on the wire (`share_add`) and in
/// the server's stored record; list lines omit it.
pub const ShareGrant = struct {
    /// True = read + replace contents, false = read-only.
    write_access: bool = false,
    /// Unix seconds when the grant stops working; 0 = never.
    expires_at_s: i64 = 0,
    /// The plaintext name, sealed for the recipient
    /// (`wrapPlainNameFor` output). Opaque to the server.
    wrapped: []const u8 = &.{},

    /// `expires_at_s == 0` never expires; otherwise the grant is
    /// dead from `expires_at_s` on (`now_s >= expires_at_s`).
    pub fn expired(self: ShareGrant, now_s: i64) bool {
        return self.expires_at_s != 0 and now_s >= self.expires_at_s;
    }

    pub fn allowsRead(self: ShareGrant, now_s: i64) bool {
        return !self.expired(now_s);
    }

    pub fn allowsWrite(self: ShareGrant, now_s: i64) bool {
        return !self.expired(now_s) and self.write_access;
    }
};

/// Hard caps for share payloads (a wrapped plaintext name is tiny;
/// the cap is generous but bounded, and well under one packet).
pub const SHARE_MAX_WRAPPED_LEN: usize = 256 * 1024;
pub const SHARE_ADD_HEADER_LEN: usize = 20;

/// Encode a `share_add` payload:
/// `[write_access:1][reserved:3 = 0][expires LE64:8]`
/// `[username_len LE16:2][server_name_len LE16:2][wrapped_len LE32:4]`
/// `username || server_name || wrapped`.
/// Caller owns the result.
pub fn encodeShareAdd(
    allocator: std.mem.Allocator,
    grant: ShareGrant,
    username: []const u8,
    server_name: []const u8,
) ![]u8 {
    if (username.len > std.math.maxInt(u16)) return error.TextTooLong;
    if (server_name.len > std.math.maxInt(u16)) return error.TextTooLong;
    if (grant.wrapped.len > SHARE_MAX_WRAPPED_LEN) return error.TextTooLong;
    const out = try allocator.alloc(u8, SHARE_ADD_HEADER_LEN + username.len + server_name.len + grant.wrapped.len);
    errdefer allocator.free(out);
    out[0] = @intFromBool(grant.write_access);
    out[1] = 0;
    out[2] = 0;
    out[3] = 0;
    std.mem.writeInt(i64, out[4..12], grant.expires_at_s, .little);
    std.mem.writeInt(u16, out[12..14], @intCast(username.len), .little);
    std.mem.writeInt(u16, out[14..16], @intCast(server_name.len), .little);
    std.mem.writeInt(u32, out[16..20], @intCast(grant.wrapped.len), .little);
    @memcpy(out[SHARE_ADD_HEADER_LEN..][0..username.len], username);
    @memcpy(out[SHARE_ADD_HEADER_LEN + username.len ..][0..server_name.len], server_name);
    @memcpy(out[SHARE_ADD_HEADER_LEN + username.len + server_name.len ..], grant.wrapped);
    return out;
}

/// Decoded `share_add`. All slices borrow from `data`.
pub const DecodedShareAdd = struct {
    grant: ShareGrant,
    username: []const u8,
    server_name: []const u8,
};

pub fn decodeShareAdd(data: []const u8) !DecodedShareAdd {
    if (data.len < SHARE_ADD_HEADER_LEN) return error.InvalidShareAdd;
    if (data[0] > 1 or data[1] != 0 or data[2] != 0 or data[3] != 0) return error.InvalidShareAdd;
    const expires_at_s = std.mem.readInt(i64, data[4..12], .little);
    const username_len: usize = std.mem.readInt(u16, data[12..14], .little);
    const server_len: usize = std.mem.readInt(u16, data[14..16], .little);
    const wrapped_len: usize = std.mem.readInt(u32, data[16..20], .little);
    if (username_len == 0 or server_len == 0) return error.InvalidShareAdd;
    if (wrapped_len == 0 or wrapped_len > SHARE_MAX_WRAPPED_LEN) return error.InvalidShareAdd;
    const total = SHARE_ADD_HEADER_LEN + username_len + server_len + wrapped_len;
    if (data.len != total) return error.InvalidShareAdd;
    return .{
        .grant = .{
            .write_access = data[0] != 0,
            .expires_at_s = expires_at_s,
            .wrapped = data[SHARE_ADD_HEADER_LEN + username_len + server_len ..],
        },
        .username = data[SHARE_ADD_HEADER_LEN..][0..username_len],
        .server_name = data[SHARE_ADD_HEADER_LEN + username_len ..][0..server_len],
    };
}

/// Tokens charged per day for a storage allowance: 1 token per
/// whole GiB of EFFECTIVE limit (tier 0's effective limit is 0
/// bytes, so free accounts decay by 0), rounded UP so any positive
/// allowance costs at least 1/day (a legacy fractional limit like
/// 0.1 GiB costs 1). Storage limits are edited in the dashboard in
/// whole-GiB increments, so for dashboard-set limits this is exact:
/// 5 GiB max storage = 5 tokens/day. Balances may go negative; a
/// negative balance locks pushing (server-side, see server core).
pub fn tokenDecayPerDay(effective_limit_bytes: f64) i64 {
    if (!std.math.isFinite(effective_limit_bytes) or effective_limit_bytes <= 0) return 0;
    const gib = effective_limit_bytes / 1073741824.0;
    const rounded = @ceil(gib);
    if (rounded >= 1.0e15) return std.math.maxInt(i64);
    return @intFromFloat(rounded);
}

/// One line of a share list response:
/// `other_username \t server_name \t write_access(0|1) \t expires_at_s`
/// (`other` is the recipient in owner lists, the owner in
/// shared-with-me lists; usernames and server names never contain
/// tabs/newlines).
pub const ShareListEntry = struct {
    other: []const u8,
    server_name: []const u8,
    grant: ShareGrant,

    pub fn format(self: ShareListEntry, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}\t{s}\t{d}\t{d}", .{
            self.other,
            self.server_name,
            @intFromBool(self.grant.write_access),
            self.grant.expires_at_s,
        });
    }

    pub fn parse(line: []const u8) ?ShareListEntry {
        var fields: [4][]const u8 = undefined;
        var it = std.mem.splitScalar(u8, line, '\t');
        for (&fields) |*f| {
            f.* = it.next() orelse return null;
        }
        if (it.next() != null) return null;
        if (fields[0].len == 0 or fields[1].len == 0) return null;
        if (fields[2].len != 1 or (fields[2][0] != '0' and fields[2][0] != '1')) return null;
        const expires_at_s = std.fmt.parseInt(i64, fields[3], 10) catch return null;
        const grant = ShareGrant{
            .write_access = fields[2][0] == '1',
            .expires_at_s = expires_at_s,
        };
        return .{ .other = fields[0], .server_name = fields[1], .grant = grant };
    }
};

fn hexEncodeLower(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    const hex = "0123456789abcdef";
    const out = try allocator.alloc(u8, data.len * 2);
    for (data, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
    return out;
}

fn hexDecodeAlloc(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    if (text.len % 2 != 0) return error.InvalidHex;
    const out = try allocator.alloc(u8, text.len / 2);
    errdefer allocator.free(out);
    const nibble = struct {
        fn f(c: u8) ?u8 {
            return switch (c) {
                '0'...'9' => c - '0',
                'a'...'f' => c - 'a' + 10,
                'A'...'F' => c - 'A' + 10,
                else => null,
            };
        }
    }.f;
    for (0..out.len) |i| {
        const hi = nibble(text[i * 2]) orelse return error.InvalidHex;
        const lo = nibble(text[i * 2 + 1]) orelse return error.InvalidHex;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

/// Server-side stored form of one grant:
/// `v2 <write_access> <expires_at_s> <wrapped_hex>`
/// Caller owns the result.
pub fn formatShareRecord(allocator: std.mem.Allocator, grant: ShareGrant) ![]u8 {
    const hex = try hexEncodeLower(allocator, grant.wrapped);
    defer allocator.free(hex);
    return std.fmt.allocPrint(allocator, "v2 {d} {d} {s}", .{
        @intFromBool(grant.write_access),
        grant.expires_at_s,
        hex,
    });
}

/// Parse a stored share record. The returned grant's `wrapped`
/// slice is allocator-owned (caller frees it). Legacy `v1` records
/// (which carried levels and an encrypted file key) are rejected:
/// they cannot be safely served as plaintext grants.
pub fn parseShareRecord(allocator: std.mem.Allocator, text: []const u8) !ShareGrant {
    var it = std.mem.splitScalar(u8, text, ' ');
    const ver = it.next() orelse return error.InvalidShareRecord;
    if (!std.mem.eql(u8, ver, "v2")) return error.InvalidShareRecord;
    const wb_s = it.next() orelse return error.InvalidShareRecord;
    if (wb_s.len != 1 or (wb_s[0] != '0' and wb_s[0] != '1')) return error.InvalidShareRecord;
    const expires_at_s = std.fmt.parseInt(i64, it.next() orelse return error.InvalidShareRecord, 10) catch
        return error.InvalidShareRecord;
    const wrapped_hex = it.next() orelse return error.InvalidShareRecord;
    if (it.next() != null) return error.InvalidShareRecord;
    const wrapped = try hexDecodeAlloc(allocator, wrapped_hex);
    errdefer allocator.free(wrapped);
    if (wrapped.len == 0 or wrapped.len > SHARE_MAX_WRAPPED_LEN) return error.InvalidShareRecord;
    return .{
        .write_access = wb_s[0] == '1',
        .expires_at_s = expires_at_s,
        .wrapped = wrapped,
    };
}

/// Unwrap a blob header's per-file key with the owner's master
/// key. `header` is the first `FILE_HEADER_LEN` bytes of a blob.
/// v2 seals the key under a derived file-wrap key and a stable
/// wrap nonce; v1 used the master key and the full nonce directly.
pub fn fileKeyFromHeader(master_key: [MASTER_KEY_LEN]u8, header: []const u8) ![FILE_KEY_LEN]u8 {
    if (header.len < FILE_HEADER_LEN) return error.InvalidCiphertext;
    const v2 = isV2Header(header);
    var wrap_key = if (v2) fileWrapKey(master_key) else master_key;
    defer if (v2) std.crypto.secureZero(u8, @volatileCast(&wrap_key));
    const nonce = if (v2) fileWrapNonce(header) else header[0..FILE_NONCE_LEN].*;
    const wrapped = header[FILE_NONCE_LEN..FILE_HEADER_LEN];
    var file_id: [FILE_KEY_LEN]u8 = undefined;
    FileAead.decrypt(
        &file_id,
        wrapped[0..FILE_KEY_LEN],
        wrapped[FILE_KEY_LEN..][0..FILE_TAG_LEN].*,
        &.{},
        nonce,
        wrap_key,
    ) catch return error.DecryptionFailed;
    return file_id;
}

const ShareAead = SymmetricAead;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
pub const SHARE_KEY_LEN: usize = 32;
/// Wrapped share blob: `[eph pub:32][nonce:12][ct + tag:16]`.
pub const SHARE_WRAP_OVERHEAD: usize = 32 + SymmetricAead.nonce_length + SymmetricAead.tag_length;

/// Derive this account's X25519 share key pair from its master
/// key (HKDF-SHA256, domain-separated). Deterministic: every
/// device holding the master key derives the same pair, so a
/// share wrapped on one device opens on any other. The secret
/// half never leaves the client; only `pair.public_key` is
/// published to the server.
pub fn deriveShareKeyPair(master_key: [MASTER_KEY_LEN]u8) std.crypto.dh.X25519.KeyPair {
    const prk = HkdfSha256.extract("jcloud-share-v1", &master_key);
    var seed: [SHARE_KEY_LEN]u8 = undefined;
    HkdfSha256.expand(&seed, "jcloud share x25519 v1", prk);
    const pair = std.crypto.dh.X25519.KeyPair.generateDeterministic(seed);
    defer std.crypto.secureZero(u8, @volatileCast(&seed));
    return pair;
}

fn shareWrapKey(shared_secret: [std.crypto.dh.X25519.shared_length]u8, eph_pub: [32]u8, recipient_pub: [32]u8) [SHARE_KEY_LEN]u8 {
    var salt: [64]u8 = undefined;
    @memcpy(salt[0..32], &eph_pub);
    @memcpy(salt[32..64], &recipient_pub);
    const prk = HkdfSha256.extract(&salt, &shared_secret);
    var key: [SHARE_KEY_LEN]u8 = undefined;
    HkdfSha256.expand(&key, "jcloud share wrap v1", prk);
    return key;
}

/// Seal the plaintext file name for `recipient_pub` (an X25519
/// public key previously published by the recipient's client).
/// Caller owns the result. The plain name must not contain NUL
/// (file names never do — see `jvalidate.blobName`).
pub fn wrapPlainNameFor(
    allocator: std.mem.Allocator,
    io: std.Io,
    recipient_pub: [SHARE_KEY_LEN]u8,
    plain_name: []const u8,
) ![]u8 {
    if (plain_name.len == 0 or std.mem.indexOfScalar(u8, plain_name, 0) != null)
        return error.InvalidName;
    const eph = std.crypto.dh.X25519.KeyPair.generate(io);
    var shared = std.crypto.dh.X25519.scalarmult(eph.secret_key, recipient_pub) catch
        return error.InvalidPublicKey;
    defer std.crypto.secureZero(u8, @volatileCast(&shared));
    var key = shareWrapKey(shared, eph.public_key, recipient_pub);
    defer std.crypto.secureZero(u8, @volatileCast(&key));
    var nonce: [SymmetricAead.nonce_length]u8 = undefined;
    try io.randomSecure(&nonce);
    const pt_len = 1 + plain_name.len;
    const out = try allocator.alloc(u8, SHARE_WRAP_OVERHEAD + pt_len);
    errdefer allocator.free(out);
    @memcpy(out[0..32], &eph.public_key);
    @memcpy(out[32..44], &nonce);
    const ct = out[44 .. 44 + pt_len];
    const tag = out[44 + pt_len ..][0..SymmetricAead.tag_length];
    // Assemble the plaintext in a scratch buffer (never sent).
    const pt = try allocator.alloc(u8, pt_len);
    defer {
        std.crypto.secureZero(u8, @volatileCast(pt));
        allocator.free(pt);
    }
    pt[0] = SHARE_NAME_VERSION;
    @memcpy(pt[1..], plain_name);
    ShareAead.encrypt(ct, tag, pt, &.{}, nonce, key);
    return out;
}

const SHARE_NAME_VERSION: u8 = 1;

/// Open a name sealed by `wrapPlainNameFor` with the recipient's
/// X25519 secret key. Caller owns the returned name.
pub fn unwrapPlainNameFor(
    allocator: std.mem.Allocator,
    secret_key: [SHARE_KEY_LEN]u8,
    wrapped: []const u8,
) ![]u8 {
    if (wrapped.len < SHARE_WRAP_OVERHEAD + 2) return error.InvalidCiphertext;
    const eph_pub: [32]u8 = wrapped[0..32].*;
    const nonce: [SymmetricAead.nonce_length]u8 = wrapped[32..44].*;
    const recipient_pub = std.crypto.dh.X25519.recoverPublicKey(secret_key);
    var shared = std.crypto.dh.X25519.scalarmult(secret_key, eph_pub) catch
        return error.InvalidPublicKey;
    defer std.crypto.secureZero(u8, @volatileCast(&shared));
    var key = shareWrapKey(shared, eph_pub, recipient_pub);
    defer std.crypto.secureZero(u8, @volatileCast(&key));
    const pt_len = wrapped.len - SHARE_WRAP_OVERHEAD;
    const pt = try allocator.alloc(u8, pt_len);
    errdefer allocator.free(pt);
    const ct = wrapped[44 .. 44 + pt_len];
    const tag_len = SymmetricAead.tag_length;
    ShareAead.decrypt(pt, ct, wrapped[44 + pt_len ..][0..tag_len].*, &.{}, nonce, key) catch
        return error.DecryptionFailed;
    defer {
        std.crypto.secureZero(u8, @volatileCast(pt));
        allocator.free(pt);
    }
    if (pt_len < 2 or pt[0] != SHARE_NAME_VERSION) return error.InvalidCiphertext;
    if (std.mem.indexOfScalar(u8, pt[1..], 0) != null) return error.InvalidName;
    return try allocator.dupe(u8, pt[1..]);
}

// ============================================================
// Additional tests
// ============================================================

test "base58 roundtrip incl. leading zeros" {
    const a = std.testing.allocator;
    const cases = [_][]const u8{ "", "\x00", "\x00\x00\x01", "hello", "\x00\x00\x00\x00", "The quick brown fox" };
    for (cases) |raw| {
        const enc = try base58Encode(a, raw);
        defer a.free(enc);
        const dec = try base58Decode(a, enc);
        defer a.free(dec);
        try std.testing.expectEqualSlices(u8, raw, dec);
    }
    // empty -> empty
    const e = try base58Encode(a, "");
    defer a.free(e);
    try std.testing.expectEqual(@as(usize, 0), e.len);
}

test "base58 rejects invalid chars" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.InvalidBase58, base58Decode(a, "0OIl")); // 0 O I l not in alphabet
}

test "Packet encode/decode + version mismatch + unknown kind" {
    const a = std.testing.allocator;
    var p = Packet{ .kind = .login, .rawData = @constCast("hello") };
    const enc = try p.encode(a);
    defer a.free(enc);
    try std.testing.expectEqual(@as(u8, @backingInt(Kind.login)), enc[0]);
    try std.testing.expectEqual(PROTOCOL_VERSION, std.mem.readInt(u16, enc[1..3], .big));
    var d = Packet{ .kind = .nil, .rawData = &.{} };
    try d.decode(a, enc);
    try std.testing.expectEqual(Kind.login, d.kind);
    try std.testing.expectEqualStrings("hello", d.rawData);
    defer a.free(d.rawData);
    // too short
    try std.testing.expectError(error.InvalidPacket, d.decode(a, enc[0..2]));
    // bad kind
    var bad = try a.dupe(u8, enc);
    defer a.free(bad);
    bad[0] = 0xff;
    try std.testing.expectError(error.InvalidPacketKind, d.decode(a, bad));
    // version mismatch
    bad[0] = @backingInt(Kind.login);
    std.mem.writeInt(u16, bad[1..3], 999, .big);
    try std.testing.expectError(error.VersionMismatch, d.decode(a, bad));
}

test "encryptS/decryptS roundtrip + tamper + wrong nonce" {
    const a = std.testing.allocator;
    const key: [SymmetricAead.key_length]u8 = @splat(1);
    const nonce: [SymmetricAead.nonce_length]u8 = @splat(2);
    const ct = try encryptS(a, "secret-name", key, nonce);
    defer a.free(ct);
    // validity prefix means a random string can't accidentally decrypt
    const pt = try decryptS(a, ct, key, nonce);
    defer a.free(pt);
    try std.testing.expectEqualStrings("secret-name", pt);
    // tamper
    var tampered = try a.dupe(u8, ct);
    defer a.free(tampered);
    tampered[tampered.len - 1] ^= 0xff;
    try std.testing.expectError(error.DecryptionFailed, decryptS(a, tampered, key, nonce));
    // wrong nonce
    const other_nonce: [SymmetricAead.nonce_length]u8 = @splat(9);
    try std.testing.expectError(error.DecryptionFailed, decryptS(a, ct, key, other_nonce));
    // wrong key
    const other_key: [SymmetricAead.key_length]u8 = @splat(9);
    try std.testing.expectError(error.DecryptionFailed, decryptS(a, ct, other_key, nonce));
    // truncated
    try std.testing.expectError(error.InvalidCiphertext, decryptS(a, ct[0..4], key, nonce));
}

test "encryptFile/decryptFile roundtrip + tamper + wrong master" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const master: [MASTER_KEY_LEN]u8 = @splat(7);
    const file_id: [FILE_KEY_LEN]u8 = @splat(3);
    const file_nonce: [FILE_NONCE_LEN]u8 = @splat(4);
    const blob = try encryptFile(a, io, master, "hello world", file_id, file_nonce);
    defer a.free(blob);
    // layout overhead
    try std.testing.expectEqual(FILE_OVERHEAD + "hello world".len, blob.len);
    const pt = try decryptFile(a, master, blob);
    defer a.free(pt);
    try std.testing.expectEqualStrings("hello world", pt);
    // tamper body
    var t = try a.dupe(u8, blob);
    defer a.free(t);
    t[t.len - 1] ^= 1;
    try std.testing.expectError(error.DecryptionFailed, decryptFile(a, master, t));
    // tamper wrapped key
    t[FILE_NONCE_LEN] ^= 1;
    try std.testing.expectError(error.DecryptionFailed, decryptFile(a, master, t));
    // wrong master key
    try std.testing.expectError(error.DecryptionFailed, decryptFile(a, @as([MASTER_KEY_LEN]u8, @splat(9)), blob));
    // too short
    try std.testing.expectError(error.InvalidCiphertext, decryptFile(a, master, blob[0..4]));
}

fn testPattern(len: usize) []u8 {
    // Deterministic pseudo-random-ish content without allocation
    // helpers: caller provides the buffer via this allocating shim
    // only in tests (small sizes).
    const buf = std.testing.allocator.alloc(u8, len) catch unreachable;
    for (buf, 0..) |*b, i| b.* = @truncate(i *% 131 +% 17 ^ (i >> 3));
    return buf;
}

test "streaming encrypt/decrypt byte-identical to one-shot" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const master: [MASTER_KEY_LEN]u8 = @splat(7);
    const file_id: [FILE_KEY_LEN]u8 = @splat(3);
    const file_nonce: [FILE_NONCE_LEN]u8 = @splat(4);

    const sizes = [_]usize{ 0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 100, 255, 256, 1000, 65536, 65537 };
    const splits = [_]usize{ 1, 3, 7, 16, 17, 64, 1024, 1 << 20 };

    for (sizes) |size| {
        const pt = testPattern(size);
        defer a.free(pt);
        const blob = try encryptFile(a, io, master, pt, file_id, file_nonce);
        defer a.free(blob);

        for (splits) |split| {
            // --- streaming encrypt ---
            var enc = FileEncryptor.init(master, file_id, file_nonce);
            var streamed: std.ArrayList(u8) = .empty;
            defer streamed.deinit(a);
            try streamed.appendSlice(a, &enc.header);
            // Tightest allowed buffer: chunk len + 15 (see encrypt).
            const enc_buf = try a.alloc(u8, split + 15);
            defer a.free(enc_buf);
            var off: usize = 0;
            while (off < pt.len) {
                const end = @min(off + split, pt.len);
                const n = enc.encrypt(enc_buf, pt[off..end]);
                try streamed.appendSlice(a, enc_buf[0..n]);
                off = end;
            }
            var tag: [FILE_TAG_LEN]u8 = undefined;
            const tail_n = enc.finish(enc_buf, &tag);
            try streamed.appendSlice(a, enc_buf[0..tail_n]);
            try streamed.appendSlice(a, &tag);
            try std.testing.expectEqualSlices(u8, blob, streamed.items);

            // --- streaming decrypt (of the one-shot blob) ---
            var dec = try FileDecryptor.init(master, blob[0..FILE_HEADER_LEN]);
            var roundtrip: std.ArrayList(u8) = .empty;
            defer roundtrip.deinit(a);
            const dec_buf = try a.alloc(u8, split + 64);
            defer a.free(dec_buf);
            off = FILE_HEADER_LEN;
            while (off < blob.len) {
                const end = @min(off + split, blob.len);
                const n = dec.decrypt(dec_buf, blob[off..end]);
                try roundtrip.appendSlice(a, dec_buf[0..n]);
                off = end;
            }
            // dec_buf must hold the <=31-byte tail: reuse with slack.
            const fin_n = try dec.finish(dec_buf);
            try roundtrip.appendSlice(a, dec_buf[0..fin_n]);
            try std.testing.expectEqualSlices(u8, pt, roundtrip.items);
        }
    }
}

test "streaming encrypt: packet-sized chunks (tail-completion overflow regression)" {
    // Regression: with 1048573-byte chunks the held partial block
    // is 13 bytes, so the next encrypt() emits 16 bytes for the
    // first 3 new plaintext bytes — output exceeds input.len.
    // A buffer of exactly input.len + 15 must suffice.
    const a = std.testing.allocator;
    const io = std.testing.io;
    const master: [MASTER_KEY_LEN]u8 = @splat(7);
    const file_id: [FILE_KEY_LEN]u8 = @splat(3);
    const file_nonce: [FILE_NONCE_LEN]u8 = @splat(4);

    const chunk: usize = 1048573;
    const size: usize = chunk * 2 + 12345;
    const pt = testPattern(size);
    defer a.free(pt);
    const blob = try encryptFile(a, io, master, pt, file_id, file_nonce);
    defer a.free(blob);

    var enc = FileEncryptor.init(master, file_id, file_nonce);
    var streamed: std.ArrayList(u8) = .empty;
    defer streamed.deinit(a);
    try streamed.appendSlice(a, &enc.header);
    const enc_buf = try a.alloc(u8, chunk + 15);
    defer a.free(enc_buf);
    var off: usize = 0;
    while (off < pt.len) {
        const end = @min(off + chunk, pt.len);
        const n = enc.encrypt(enc_buf, pt[off..end]);
        try streamed.appendSlice(a, enc_buf[0..n]);
        off = end;
    }
    var tag: [FILE_TAG_LEN]u8 = undefined;
    const tail_n = enc.finish(enc_buf, &tag);
    try streamed.appendSlice(a, enc_buf[0..tail_n]);
    try streamed.appendSlice(a, &tag);
    try std.testing.expectEqualSlices(u8, blob, streamed.items);
}

test "streaming decrypt: tamper, truncation, wrong key" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const master: [MASTER_KEY_LEN]u8 = @splat(7);
    const file_id: [FILE_KEY_LEN]u8 = @splat(3);
    const file_nonce: [FILE_NONCE_LEN]u8 = @splat(4);
    const pt = "hello streaming world, hello streaming world!!";
    const blob = try encryptFile(a, io, master, pt, file_id, file_nonce);
    defer a.free(blob);

    var out_buf: [1024]u8 = undefined;

    // Tampered tag -> finish fails.
    {
        var dec = try FileDecryptor.init(master, blob[0..FILE_HEADER_LEN]);
        _ = dec.decrypt(&out_buf, blob[FILE_HEADER_LEN .. blob.len - 1]);
        var last: [1]u8 = .{blob[blob.len - 1] ^ 0xff};
        _ = dec.decrypt(&out_buf, &last);
        try std.testing.expectError(
            error.DecryptionFailed,
            dec.finish(&out_buf),
        );
    }
    // Tampered ciphertext -> finish fails.
    {
        var dec = try FileDecryptor.init(master, blob[0..FILE_HEADER_LEN]);
        const tampered = try a.dupe(u8, blob);
        defer a.free(tampered);
        tampered[FILE_HEADER_LEN + 2] ^= 1;
        _ = dec.decrypt(&out_buf, tampered[FILE_HEADER_LEN..]);
        try std.testing.expectError(error.DecryptionFailed, dec.finish(&out_buf));
    }
    // Truncated body -> finish fails (tag bytes missing/short).
    {
        var dec = try FileDecryptor.init(master, blob[0..FILE_HEADER_LEN]);
        _ = dec.decrypt(&out_buf, blob[FILE_HEADER_LEN .. FILE_HEADER_LEN + 4]);
        try std.testing.expectError(error.InvalidCiphertext, dec.finish(&out_buf));
    }
    // Wrong master key -> init fails.
    try std.testing.expectError(
        error.DecryptionFailed,
        FileDecryptor.init(@as([MASTER_KEY_LEN]u8, @splat(9)), blob[0..FILE_HEADER_LEN]),
    );
    // Short header -> init fails.
    try std.testing.expectError(
        error.InvalidCiphertext,
        FileDecryptor.init(master, blob[0..10]),
    );
}

test "packet hard size limit: encode/decode reject > 1 MiB" {
    const a = std.testing.allocator;

    // Payload exactly at the limit encodes to a 1 MiB frame.
    const at_limit = try a.alloc(u8, MAX_PACKET_DATA);
    defer a.free(at_limit);
    @memset(at_limit, 0xAB);
    var p = Packet{ .kind = .data, .rawData = at_limit };
    const enc = try p.encode(a);
    defer a.free(enc);
    try std.testing.expectEqual(MAX_PACKET_LEN, enc.len);

    // One byte over the payload limit: encode refuses.
    const over = try a.alloc(u8, MAX_PACKET_DATA + 1);
    defer a.free(over);
    var p_over = Packet{ .kind = .data, .rawData = over };
    try std.testing.expectError(error.PacketTooLarge, p_over.encode(a));

    // Frame over the limit: decode refuses (before any checks).
    const big_frame = try a.alloc(u8, MAX_PACKET_LEN + 1);
    defer a.free(big_frame);
    @memset(big_frame, 0);
    big_frame[0] = @backingInt(Kind.data);
    std.mem.writeInt(u16, big_frame[1..3], PROTOCOL_VERSION, .big);
    var d = Packet{ .kind = .nil, .rawData = &.{} };
    try std.testing.expectError(error.PacketTooLarge, d.decode(a, big_frame));

    // Frame exactly at the limit decodes fine.
    try d.decode(a, enc);
    try std.testing.expectEqual(MAX_PACKET_DATA, d.rawData.len);
    defer a.free(d.rawData);
}

test "share grants: read-only vs write, expiry" {
    const now: i64 = 1_700_000_000;

    const read_only = ShareGrant{};
    try std.testing.expect(read_only.allowsRead(now));
    try std.testing.expect(!read_only.allowsWrite(now));

    const read_write = ShareGrant{ .write_access = true };
    try std.testing.expect(read_write.allowsRead(now));
    try std.testing.expect(read_write.allowsWrite(now));

    // Expiry beats both permissions; expires_at_s == 0 never expires.
    var expiring = read_write;
    expiring.expires_at_s = now;
    try std.testing.expect(expiring.expired(now));
    try std.testing.expect(!expiring.allowsRead(now));
    try std.testing.expect(!expiring.allowsWrite(now));
    expiring.expires_at_s = now + 1;
    try std.testing.expect(!expiring.expired(now));
    try std.testing.expect(expiring.allowsWrite(now));
}

test "share_add wire + share record + list line roundtrips" {
    const a = std.testing.allocator;
    const grant = ShareGrant{
        .write_access = true,
        .expires_at_s = 1_800_000_000,
        .wrapped = "wrapped-bytes\x00\x01\xff",
    };
    const enc = try encodeShareAdd(a, grant, "bob", "deadbeef");
    defer a.free(enc);
    const dec = try decodeShareAdd(enc);
    try std.testing.expect(dec.grant.write_access);
    try std.testing.expectEqual(@as(i64, 1_800_000_000), dec.grant.expires_at_s);
    try std.testing.expectEqualStrings("bob", dec.username);
    try std.testing.expectEqualStrings("deadbeef", dec.server_name);
    try std.testing.expectEqualSlices(u8, grant.wrapped, dec.grant.wrapped);
    // Truncated / tampered payloads are rejected.
    try std.testing.expectError(error.InvalidShareAdd, decodeShareAdd(enc[0 .. enc.len - 1]));
    try std.testing.expectError(error.InvalidShareAdd, decodeShareAdd(enc[0..10]));
    var bad = try a.dupe(u8, enc);
    defer a.free(bad);
    bad[0] = 99;
    try std.testing.expectError(error.InvalidShareAdd, decodeShareAdd(bad));
    bad[0] = 1;
    bad[1] = 7; // reserved byte must be zero
    try std.testing.expectError(error.InvalidShareAdd, decodeShareAdd(bad));

    const rec = try formatShareRecord(a, grant);
    defer a.free(rec);
    const parsed = try parseShareRecord(a, rec);
    defer a.free(parsed.wrapped);
    try std.testing.expect(parsed.write_access);
    try std.testing.expectEqual(@as(i64, 1_800_000_000), parsed.expires_at_s);
    try std.testing.expectEqualSlices(u8, grant.wrapped, parsed.wrapped);
    // Legacy v1 records are intentionally not accepted.
    try std.testing.expectError(error.InvalidShareRecord, parseShareRecord(a, "v1 0 7 3 1 1800000000 00ff"));

    const entry = ShareListEntry{ .other = "bob", .server_name = "deadbeef", .grant = grant };
    const line = try entry.format(a);
    defer a.free(line);
    const parsed_entry = ShareListEntry.parse(line) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("bob", parsed_entry.other);
    try std.testing.expectEqualStrings("deadbeef", parsed_entry.server_name);
    try std.testing.expect(parsed_entry.grant.write_access);
    try std.testing.expectEqual(@as(i64, 1_800_000_000), parsed_entry.grant.expires_at_s);
    try std.testing.expect(ShareListEntry.parse("bob\tdeadbeef\t0\t1\t9") == null); // too many fields
    try std.testing.expect(ShareListEntry.parse("bob\tdeadbeef\t0") == null); // missing field
    try std.testing.expect(ShareListEntry.parse("bob\tdeadbeef\t2\t0") == null); // bad flag
}

test "plaintext name wrap/unwrap: roundtrip, wrong key, tamper; key derivation deterministic" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const recip_master: [MASTER_KEY_LEN]u8 = @splat(22);
    const other_master: [MASTER_KEY_LEN]u8 = @splat(33);

    const recip = deriveShareKeyPair(recip_master);
    // Deterministic: same master key, same pair, on every device.
    const recip2 = deriveShareKeyPair(recip_master);
    try std.testing.expectEqualSlices(u8, &recip.public_key, &recip2.public_key);
    try std.testing.expectEqualSlices(u8, &recip.secret_key, &recip2.secret_key);
    const other = deriveShareKeyPair(other_master);
    try std.testing.expect(!std.mem.eql(u8, &recip.public_key, &other.public_key));

    const wrapped = try wrapPlainNameFor(a, io, recip.public_key, "report final.pdf");
    defer a.free(wrapped);
    try std.testing.expect(wrapped.len > SHARE_WRAP_OVERHEAD + 1);

    const opened = try unwrapPlainNameFor(a, recip.secret_key, wrapped);
    defer a.free(opened);
    try std.testing.expectEqualStrings("report final.pdf", opened);

    // Wrong recipient cannot open it; tampering is detected.
    try std.testing.expectError(error.DecryptionFailed, unwrapPlainNameFor(a, other.secret_key, wrapped));
    var tampered = try a.dupe(u8, wrapped);
    defer a.free(tampered);
    tampered[tampered.len - 1] ^= 0xff;
    try std.testing.expectError(error.DecryptionFailed, unwrapPlainNameFor(a, recip.secret_key, tampered));
    try std.testing.expectError(error.InvalidCiphertext, unwrapPlainNameFor(a, recip.secret_key, wrapped[0..20]));
    try std.testing.expectError(error.InvalidName, wrapPlainNameFor(a, io, recip.public_key, ""));
}

test "fileKeyFromHeader: owner can unwrap; wrong key fails" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const master: [MASTER_KEY_LEN]u8 = @splat(7);
    const file_key: [FILE_KEY_LEN]u8 = @splat(3);
    const file_nonce: [FILE_NONCE_LEN]u8 = @splat(4);
    const pt = "ordinary encrypted body, ordinary encrypted body!!";
    const blob = try encryptFile(a, io, master, pt, file_key, file_nonce);
    defer a.free(blob);

    try std.testing.expect(isV2Header(blob[0..FILE_HEADER_LEN]));
    try std.testing.expectEqual(@as(u32, 0), contentVersion(blob[0..FILE_HEADER_LEN]));

    const extracted = try fileKeyFromHeader(master, blob[0..FILE_HEADER_LEN]);
    try std.testing.expectEqualSlices(u8, &file_key, &extracted);
    try std.testing.expectError(error.DecryptionFailed, fileKeyFromHeader(@as([MASTER_KEY_LEN]u8, @splat(9)), blob[0..FILE_HEADER_LEN]));

    const owner_pt = try decryptFile(a, master, blob);
    defer a.free(owner_pt);
    try std.testing.expectEqualStrings(pt, owner_pt);
}

test "legacy v1 blobs stay readable" {
    const a = std.testing.allocator;
    const master: [MASTER_KEY_LEN]u8 = @splat(7);
    const file_key: [FILE_KEY_LEN]u8 = @splat(3);
    const file_nonce: [FILE_NONCE_LEN]u8 = @splat(4);
    const pt = "legacy v1 contents, legacy v1 contents!!";

    // Build the pre-v2 layout by hand: the full 32-byte nonce both
    // wraps the file key under the master key and encrypts the body
    // directly with the file key.
    const v1 = try a.alloc(u8, FILE_HEADER_LEN + pt.len + FILE_TAG_LEN);
    defer a.free(v1);
    @memcpy(v1[0..FILE_NONCE_LEN], &file_nonce);
    const wrapped = v1[FILE_NONCE_LEN..FILE_HEADER_LEN];
    FileAead.encrypt(
        wrapped[0..FILE_KEY_LEN],
        wrapped[FILE_KEY_LEN..][0..FILE_TAG_LEN],
        &file_key,
        &.{},
        file_nonce,
        master,
    );
    const body = v1[FILE_HEADER_LEN..];
    FileAead.encrypt(
        body[0..pt.len],
        body[pt.len..][0..FILE_TAG_LEN],
        pt,
        &.{},
        file_nonce,
        file_key,
    );
    try std.testing.expect(!isV2Header(v1[0..FILE_HEADER_LEN]));

    const extracted = try fileKeyFromHeader(master, v1[0..FILE_HEADER_LEN]);
    try std.testing.expectEqualSlices(u8, &file_key, &extracted);

    const owner_pt = try decryptFile(a, master, v1);
    defer a.free(owner_pt);
    try std.testing.expectEqualStrings(pt, owner_pt);
}

test "tokenDecayPerDay: whole GiB exact, fractional rounds up, zero free" {
    const GIB: f64 = 1073741824.0;
    try std.testing.expectEqual(@as(i64, 0), tokenDecayPerDay(0));
    try std.testing.expectEqual(@as(i64, 0), tokenDecayPerDay(-5));
    try std.testing.expectEqual(@as(i64, 1), tokenDecayPerDay(0.1 * GIB));
    try std.testing.expectEqual(@as(i64, 1), tokenDecayPerDay(1 * GIB));
    try std.testing.expectEqual(@as(i64, 5), tokenDecayPerDay(5 * GIB));
    try std.testing.expectEqual(@as(i64, 6), tokenDecayPerDay(5.2 * GIB));
    try std.testing.expectEqual(@as(i64, 0), tokenDecayPerDay(std.math.inf(f64)));
}

test "auth success feature bits are backward compatible" {
    // Legacy 4-byte tier-only payload parses as no features.
    const legacy = [_]u8{ 3, 0, 0, 0 };
    try std.testing.expectEqual(@as(u32, 0), authPayloadFeatures(&legacy));

    // Extended payload: tier in bytes 0..4, features in bytes 4..8.
    var extended: [8]u8 = undefined;
    std.mem.writeInt(u32, extended[0..4], 1, .little);
    std.mem.writeInt(u32, extended[4..8], AUTH_FEATURES_SUPPORTED, .little);
    const features = authPayloadFeatures(&extended);
    try std.testing.expect(features & AUTH_FEATURE_SHARING != 0);
    try std.testing.expect(features & AUTH_FEATURE_PLAINTEXT_SHARING != 0);
    try std.testing.expectEqual(AUTH_FEATURES_SUPPORTED, features);
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, extended[0..4], .little));
}

test "upload header round-trips both server id and encrypted name" {
    const a = std.testing.allocator;
    const sid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const enc = "deadbeefcafe";
    const hdr = try encodeUploadHeader(a, 12345, 4096, sid, enc);
    defer a.free(hdr);
    try std.testing.expectEqual(UPLOAD_HEADER_LEN + sid.len + enc.len, hdr.len);
    const dec = try decodeUploadHeader(hdr);
    try std.testing.expectEqual(@as(u64, 12345), dec.blob_size);
    try std.testing.expectEqual(@as(u32, 4096), dec.packet_size);
    try std.testing.expectEqualStrings(sid, dec.server_name);
    try std.testing.expectEqualStrings(enc, dec.encrypted_name);

    // Replace uploads carry no encrypted name.
    const repl = try encodeUploadHeader(a, 0, 1, sid, "");
    defer a.free(repl);
    const rdec = try decodeUploadHeader(repl);
    try std.testing.expectEqualStrings(sid, rdec.server_name);
    try std.testing.expectEqual(@as(usize, 0), rdec.encrypted_name.len);

    try std.testing.expectError(error.InvalidUploadHeader, decodeUploadHeader("short"));
    try std.testing.expectError(error.InvalidUploadHeader, decodeUploadHeader(hdr[0 .. hdr.len - 1]));
    try std.testing.expectError(error.InvalidUploadHeader, decodeUploadHeader(hdr[0 .. UPLOAD_HEADER_LEN - 1]));
}

test "list entry format/parse and legacy fallback" {
    const a = std.testing.allocator;
    const line = try (ListEntry{ .server_name = "abcd", .encrypted_name = "1234" }).format(a);
    defer a.free(line);
    try std.testing.expectEqualStrings("abcd\t1234", line);
    const p = ListEntry.parse(line).?;
    try std.testing.expectEqualStrings("abcd", p.server_name);
    try std.testing.expectEqualStrings("1234", p.encrypted_name);
    // Empty encrypted name (shared placeholder) is valid.
    const empty = ListEntry.parse("abcd\t").?;
    try std.testing.expectEqualStrings("abcd", empty.server_name);
    try std.testing.expectEqual(@as(usize, 0), empty.encrypted_name.len);
    // Legacy single-field line.
    const legacy = ListEntry.parse("deadbeef").?;
    try std.testing.expectEqualStrings("deadbeef", legacy.server_name);
    try std.testing.expectEqualStrings("deadbeef", legacy.encrypted_name);
    try std.testing.expect(ListEntry.parse("") == null);
    try std.testing.expect(ListEntry.parse("\tabc") == null);
}

test "constants" {
    try std.testing.expectEqual(@as(u16, 2), PROTOCOL_VERSION);
    try std.testing.expectEqual(@as(u16, 9000), default_port);
    try std.testing.expectEqual(@as(usize, 6), OTP_WIRE_LEN);
    try std.testing.expectEqual(@as(usize, 32), OTP_SECRET_LEN);
    try std.testing.expectEqual(@as(usize, 32), MASTER_KEY_LEN);
    try std.testing.expectEqual(@as(usize, 3), PACKET_HEADER_LEN);
    try std.testing.expectEqual(@as(u8, 34), @backingInt(Kind.data_size));
    try std.testing.expectEqual(@as(u8, 39), @backingInt(Kind.share_key));
    try std.testing.expectEqual(@as(u8, 55), @backingInt(Kind.send_plain));
    try std.testing.expectEqual(@as(u8, 52), @backingInt(Kind.account_locked));
    try std.testing.expectEqual(@as(usize, 1024 * 1024), MAX_PACKET_LEN);
    try std.testing.expectEqual(MAX_PACKET_LEN - PACKET_HEADER_LEN, MAX_PACKET_DATA);
    try std.testing.expectEqualSlices(u8, &.{ 0x05, 0x03, 0x09 }, &VALIDITY_BYTES);
}
