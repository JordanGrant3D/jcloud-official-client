//! jcloud TUI client core (pinned connection management, local master-key
//! storage, protocol helpers and sharing). This is application code, not a
//! standalone library: `client/src/main.zig` is the thin executable that calls
//! `main` here, and `client_tui.zig` implements the full-screen TUI on top.
//! Everything reusable it needs comes from the standalone packages in `libs/`
//! (jnet, jprotocol, jqueue, jvalidate/TypeHelper, jtotp).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const client_tui = @import("client_tui.zig");
const build_options = @import("build_options");
const jn = @import("jnet");
const jqueue = @import("jqueue");
const jvalidate = @import("jvalidate");
const IsItA = @import("IsItA");
const jp = @import("jprotocol");
const posix = std.posix;
const crypto = std.crypto;
const jtotp = @import("jtotp");

// ============================================================
// Configuration
// ============================================================

pub const VERSION = "1.0.3";
const APP_NAME = "jcloud-client";

pub const MAX_USERNAME_LEN = jvalidate.MAX_USERNAME_LEN;
const TOTP_DIGITS = 6;

const SymmetricAead = crypto.aead.chacha_poly.ChaCha20Poly1305;

// ============================================================
// Session State
// ============================================================
// Transport crypto (the pinned-Ed25519 handshake, X25519 session keys,
// per-record encryption) lives entirely in jnetworking (`jnet`). What
// remains here is only state the UI layer needs.

// Client-side view of session (not protocol; used only for display/safety).
pub var session_logged_in = false;
pub var session_mfa = false;
pub var user_tier: u32 = 0;
/// Feature bits advertised by the server in its last authentication
/// success payload. Zero on legacy servers (4-byte tier-only reply).
var server_features: u32 = 0;
/// Cached storage figures (refreshed by settings pushes); read by the
/// TUI's account pane.
pub var storage_usage: u64 = 0;
pub var storage_limit: u64 = 0;
var session_user_buf: [MAX_USERNAME_LEN]u8 = undefined;
var session_user_len: usize = 0;

// Connection info for the TUI.
pub var g_host: []const u8 = "192.168.2.200";
pub var g_port: u16 = jp.default_port;

/// How long a request waits for its server response before giving up.
pub const READ_TIMEOUT_MS: i64 = 60_000;

/// One live server connection: the `jnet` Conn plus the reader thread
/// feeding its `jqueue.PacketQueue`. Heap-allocated and only ever used through
/// a pointer (the Conn owns mutexes/atomics and must not be copied).
pub const ClientConn = struct {
    io: std.Io,
    conn: jn.Conn,
    queue: jqueue.PacketQueue = .{},
    reader: ?std.Thread = null,

    fn readerMain(self: *ClientConn) void {
        const io = self.io;
        while (true) {
            const msg = self.conn.recvMessage(std.heap.page_allocator) catch break;
            if (!self.queue.put(io, msg)) {
                std.heap.page_allocator.free(msg);
                break;
            }
        }
        self.queue.finish(io);
    }

    fn deinit(self: *ClientConn) void {
        // Stop the reader thread before freeing the Conn buffers:
        // closing the queue wakes a producer blocked on a full queue,
        // shutting the socket down wakes one blocked in `recvMessage`.
        self.queue.close(self.io);
        self.conn.stream.shutdown(self.io, .both) catch {};
        self.conn.close();
    }
};

var g_conn: ?*ClientConn = null;
// The pinned server Ed25519 public key (resolved once per process;
// see ensureServerPubkey).
var g_server_pubkey: ?jn.PublicKey = null;
// A connection dropped *after* we were authenticated.
var session_dropped: bool = false;
var g_env: ?*const std.process.Environ.Map = null;

// ============================================================
// Sanitized printing
// ============================================================

/// Returns a printable copy with control characters (incl. ESC, CR, LF, NUL,
/// DEL) removed so untrusted user/server data can't inject terminal escapes
/// or forge extra lines. Invalid UTF-8 bytes are shown as '.'.
pub fn sanitize(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    // Fast path: already clean printable ASCII (TypeHelper shape).
    if (IsItA.isPrintableAscii(s)) return allocator.dupe(u8, s);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try list.ensureTotalCapacity(allocator, s.len);
    var i: usize = 0;
    while (i < s.len) {
        const b = s[i];
        if (b < 0x20 or b == 0x7f) {
            i += 1; // drop control chars
            continue;
        }
        if (b < 0x80) {
            try list.append(allocator, b);
            i += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch {
            try list.append(allocator, '.');
            i += 1;
            continue;
        };
        if (i + seq_len > s.len) {
            try list.append(allocator, '.');
            i += 1;
            continue;
        }
        const seq = s[i .. i + seq_len];
        if (std.unicode.utf8ValidateSlice(seq)) {
            try list.appendSlice(allocator, seq);
        } else {
            try list.append(allocator, '.');
        }
        i += seq_len;
    }
    return list.toOwnedSlice(allocator);
}

// ============================================================
// Protocol helpers (wire format unchanged; safe error handling added)
// ============================================================

pub fn sendPacket(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    kind: jp.Kind,
    rawData: []const u8,
) !void {
    // Hard guarantee, checked before the connection is touched:
    // every protocol packet funnels through here, and none may ever
    // carry the master key in raw or base58 form.
    if (payloadContainsMasterKey(rawData)) return error.MasterKeyLeakBlocked;
    const data_copy = try allocator.dupe(u8, rawData);
    var pkt = jp.Packet{
        .protocol_version = jp.PROTOCOL_VERSION,
        .kind = kind,
        .rawData = data_copy,
    };
    const encoded = try pkt.encode(allocator);
    defer allocator.free(encoded);
    conn.conn.sendMessage(encoded) catch {
        secureZero(data_copy);
        allocator.free(data_copy);
        // Any transport failure means the socket is gone; the caller
        // reconnects on the next request.
        return error.ConnectionLost;
    };
    // wipe our copy of plaintext payload; `encoded` travels inside the
    // encrypted `jnet` stream
    secureZero(data_copy);
    allocator.free(data_copy);
}

const ClientProtocolError = error{
    Protocol,
    ServerFatal,
    ConnectionLost,
};

/// True when `e` means the socket is unusable and the connection must be
/// dropped (the next request reconnects).
pub fn isConnectionError(e: anyerror) bool {
    return switch (e) {
        error.ConnectionLost,
        error.ServerFatal,
        error.ReadTimeout,
        error.EndOfStream,
        error.ConnectionBroken,
        error.WriteFailed,
        => true,
        else => false,
    };
}

/// Reads exactly one packet off the wire, waiting at most `timeout_ms`
/// for the connection's reader thread to deliver it. Callers that must
/// not block check the queue first (or pass a 0 timeout, like the
/// prompt's push drainer).
fn readOnePacket(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    io: std.Io,
    timeout_ms: i64,
) !jp.Packet {
    const raw = switch (conn.queue.popWait(io, timeout_ms)) {
        .item => |p| p,
        .timeout => return error.ReadTimeout,
        .eof => return error.ConnectionLost,
    };
    // `raw` is page-allocated by the reader thread; `decode` dupes
    // what it keeps into `allocator`.
    defer std.heap.page_allocator.free(raw);
    // Hard 1 MiB packet limit (jp.MAX_PACKET_LEN), enforced on
    // receipt before decode copies anything. A conforming server
    // chunks bulk data to fit; anything bigger is a protocol error.
    if (raw.len > jp.MAX_PACKET_LEN) return error.Protocol;
    if (raw.len < jp.PACKET_HEADER_LEN) return error.Protocol;

    var resp = jp.Packet{
        .protocol_version = jp.PROTOCOL_VERSION,
        .kind = .nil,
        .rawData = &.{},
    };
    resp.decode(allocator, raw) catch return error.Protocol;

    if (resp.kind == jp.Kind.fatal_error) return error.ServerFatal;
    return resp;
}

pub fn recvPacket(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    io: std.Io,
    timeout_ms: i64,
) !jp.Packet {
    while (true) {
        const resp = try readOnePacket(conn, allocator, io, timeout_ms);

        // An unsolicited settings push may land between a request and
        // its response: show it and keep reading for the real answer.
        if (resp.kind == jp.Kind.settings_updated) {
            handleSettingsUpdated(&resp);
            continue;
        }

        return resp;
    }
}

fn secureZero(buf: []u8) void {
    crypto.secureZero(u8, @volatileCast(buf));
}

// ============================================================
// Master key (secret 256-bit; base58; NEVER sent to the server, even
// encrypted). On account creation a fresh master key is generated on
// this device, shown once in base58, and the user is told to WRITE IT
// DOWN. On a new device the user must INPUT their master key. It is
// stored AT REST ENCRYPTED on this device with a random per-device key
// (separate 0600 file), never in plaintext.
// ============================================================

pub const MasterKey = jp.MASTER_KEY_LEN;

var g_master_key: [MasterKey]u8 = undefined;
var g_master_key_set: bool = false;
/// Cached base58 form of the in-memory master key, used only as a
/// needle by the sendPacket leak guard. Page-allocated for the
/// process lifetime; refreshed whenever the key is set, dropped
/// when it is wiped.
var g_master_key_b58: ?[]u8 = null;

const MASTER_FILE = "master.key.enc"; // encrypted master key on disk
const DEVICE_FILE = "device.key"; // random per-device key, 0600

const DeviceAead = crypto.aead.aegis.Aegis256;
const DEVICE_KEY_LEN = 32;
const MASTER_ENC_LEN = DeviceAead.nonce_length + MasterKey + DeviceAead.tag_length;

/// Refresh/drop the cached base58 master key (see g_master_key_b58).
fn refreshMasterKeyB58Cache() void {
    if (g_master_key_b58) |old| {
        secureZero(old);
        std.heap.page_allocator.free(old);
        g_master_key_b58 = null;
    }
    if (!g_master_key_set) return;
    g_master_key_b58 = jp.base58Encode(std.heap.page_allocator, &g_master_key) catch null;
}

/// True when `payload` contains the master key in raw-byte or
/// base58 form. sendPacket refuses such payloads outright: the
/// master key must never be transmitted in any form. (Ciphertexts
/// produced locally with it — wrapped per-file keys, encrypted blob
/// names, encrypted file data — contain neither form and pass; the
/// key itself is not recoverable from them.)
fn payloadContainsMasterKey(payload: []const u8) bool {
    if (!g_master_key_set) return false;
    if (std.mem.indexOf(u8, payload, g_master_key[0..]) != null) return true;
    if (g_master_key_b58) |b58| {
        if (b58.len > 0 and std.mem.indexOf(u8, payload, b58) != null) return true;
    }
    return false;
}

fn configDir(allocator: std.mem.Allocator) ![]u8 {
    // explicit override
    if (g_env) |env| {
        if (env.get("JCLOUD_CONFIG_DIR")) |d| {
            if (d.len > 0) return try allocator.dupe(u8, d);
        }
    }
    // XDG
    if (g_env) |env| {
        if (env.get("XDG_CONFIG_HOME")) |x| {
            if (x.len > 0) return try std.fs.path.join(allocator, &.{ x, "jcloud" });
        }
    }
    // HOME (~/.jcloud) — portable Linux + macOS
    if (g_env) |env| {
        if (env.get("HOME")) |home| {
            if (home.len > 0) return try std.fs.path.join(allocator, &.{ home, ".jcloud" });
        }
    }
    return try allocator.dupe(u8, ".jcloud");
}

fn ensureConfigDir(io: std.Io, allocator: std.mem.Allocator, dir: []const u8) !void {
    Io.Dir.cwd().createDirPath(io, dir) catch {};
    _ = allocator;
}

fn readFileIfExists(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ?[]u8 {
    var file = Io.Dir.openFileAbsolute(io, path, .{}) catch return null;
    defer file.close(io);
    var reader = file.reader(io, &.{});
    return reader.interface.allocRemaining(allocator, .unlimited) catch null;
}

fn writeFileSecure(io: std.Io, path: []const u8, data: []const u8) !void {
    var file = try Io.Dir.createFileAbsolute(io, path, .{
        .permissions = @fromBackingInt(@intCast(0o600)),
        .truncate = true,
    });
    defer file.close(io);
    var writer = file.writer(io, &.{});
    try writer.interface.writeAll(data);
    try writer.interface.flush();
}

/// Loads or creates the random per-device key used to encrypt the
/// master key at rest.
fn loadOrCreateDeviceKey(io: std.Io, allocator: std.mem.Allocator, dir: []const u8) ![DEVICE_KEY_LEN]u8 {
    const path = try std.fs.path.join(allocator, &.{ dir, DEVICE_FILE });
    defer allocator.free(path);

    if (readFileIfExists(io, allocator, path)) |data| {
        defer allocator.free(data);
        if (data.len == DEVICE_KEY_LEN) {
            var key: [DEVICE_KEY_LEN]u8 = undefined;
            @memcpy(&key, data[0..DEVICE_KEY_LEN]);
            return key;
        }
    }

    var key: [DEVICE_KEY_LEN]u8 = undefined;
    try io.randomSecure(&key);
    try writeFileSecure(io, path, &key);
    return key;
}

fn masterEncPath(allocator: std.mem.Allocator, dir: []const u8) ![]u8 {
    return std.fs.path.join(allocator, &.{ dir, MASTER_FILE });
}

/// Persist the master key AT REST ENCRYPTED with the per-device key.
fn storeMasterKey(io: std.Io, allocator: std.mem.Allocator, dir: []const u8, key: [MasterKey]u8) !void {
    const device_key = try loadOrCreateDeviceKey(io, allocator, dir);

    var dev_nonce: [DeviceAead.nonce_length]u8 = undefined;
    try io.randomSecure(&dev_nonce);

    var buf: [MASTER_ENC_LEN]u8 = undefined;
    @memcpy(buf[0..dev_nonce.len], &dev_nonce);
    const ct = buf[dev_nonce.len .. dev_nonce.len + MasterKey];
    const tag = buf[dev_nonce.len + MasterKey ..];
    DeviceAead.encrypt(ct, tag[0..DeviceAead.tag_length], &key, &.{}, dev_nonce, device_key);

    const path = try masterEncPath(allocator, dir);
    defer allocator.free(path);
    try writeFileSecure(io, path, &buf);
}

/// Load master key from at-rest-encrypted local storage, if present.
fn loadMasterKey(io: std.Io, allocator: std.mem.Allocator, dir: []const u8) bool {
    const path = masterEncPath(allocator, dir) catch return false;
    defer allocator.free(path);
    const data = readFileIfExists(io, allocator, path) orelse return false;
    defer allocator.free(data);
    if (data.len != MASTER_ENC_LEN) return false;

    const device_path = std.fs.path.join(allocator, &.{ dir, DEVICE_FILE }) catch return false;
    defer allocator.free(device_path);
    const dev = readFileIfExists(io, allocator, device_path) orelse return false;
    defer allocator.free(dev);
    if (dev.len != DEVICE_KEY_LEN) return false;
    var device_key: [DEVICE_KEY_LEN]u8 = undefined;
    @memcpy(&device_key, dev[0..DEVICE_KEY_LEN]);

    var dev_nonce: [DeviceAead.nonce_length]u8 = undefined;
    @memcpy(&dev_nonce, data[0..dev_nonce.len]);
    var key: [MasterKey]u8 = undefined;
    DeviceAead.decrypt(
        &key,
        data[dev_nonce.len .. dev_nonce.len + MasterKey],
        data[dev_nonce.len + MasterKey ..][0..DeviceAead.tag_length].*,
        &.{},
        dev_nonce,
        device_key,
    ) catch return false;

    g_master_key = key;
    g_master_key_set = true;
    refreshMasterKeyB58Cache();
    return true;
}

/// base58-decode + validate a 256-bit master key.
fn decodeMasterKey(allocator: std.mem.Allocator, text_raw: []const u8) ![MasterKey]u8 {
    const text = std.mem.trim(u8, text_raw, " \t\r\n");
    const raw = try jp.base58Decode(allocator, text);
    defer allocator.free(raw);
    if (raw.len != MasterKey) return error.InvalidMasterKey;
    var key: [MasterKey]u8 = undefined;
    @memcpy(&key, raw[0..MasterKey]);
    return key;
}

fn setMasterKey(io: std.Io, allocator: std.mem.Allocator, dir: []const u8, key: [MasterKey]u8) !void {
    g_master_key = key;
    g_master_key_set = true;
    refreshMasterKeyB58Cache();
    try storeMasterKey(io, allocator, dir, key);
}

/// Forget the on-device master key completely: zero the globals
/// and delete the at-rest-encrypted file. Used when a signup's OTP
/// check fails (no account was created server-side, so this device
/// forgets the key too, like it never happened).
pub fn wipeLocalMasterKey(io: std.Io, allocator: std.mem.Allocator) void {
    secureZero(g_master_key[0..]);
    g_master_key_set = false;
    refreshMasterKeyB58Cache(); // drops (and zeroes) the cached base58 form
    const dir = configDir(allocator) catch return;
    defer allocator.free(dir);
    const path = masterEncPath(allocator, dir) catch return;
    defer allocator.free(path);
    Io.Dir.deleteFileAbsolute(io, path) catch {};
    const device_path = std.fs.path.join(allocator, &.{ dir, DEVICE_FILE }) catch return;
    defer allocator.free(device_path);
    Io.Dir.deleteFileAbsolute(io, device_path) catch {};
}

/// On a new device (no local encrypted master key) REQUIRE the user to
/// input their master key (hidden), then store it at rest encrypted.
pub fn hasLocalMasterKey(io: std.Io, allocator: std.mem.Allocator) bool {
    if (g_master_key_set) return true;
    const dir = configDir(allocator) catch return false;
    defer allocator.free(dir);
    return loadMasterKey(io, allocator, dir);
}

/// Return the locally stored master key as base58 text for local
/// display. The caller owns the returned string and should zero it
/// before freeing. Never sent over the network.
pub fn localMasterKeyBase58(io: std.Io, allocator: std.mem.Allocator) ![]u8 {
    if (!hasLocalMasterKey(io, allocator)) return error.MasterKeyRequired;
    return jp.base58Encode(allocator, &g_master_key);
}

/// Accept a master key typed by the user (TUI new-device flow):
/// decode the base58 text, keep it in memory, and store it at rest
/// encrypted on this device. Never sent to the server.
pub fn acceptMasterKeyText(io: std.Io, allocator: std.mem.Allocator, text_raw: []const u8) !void {
    var key = decodeMasterKey(allocator, text_raw) catch return error.InvalidMasterKey;
    defer secureZero(key[0..]);
    const dir = try configDir(allocator);
    defer allocator.free(dir);
    try ensureConfigDir(io, allocator, dir);
    try setMasterKey(io, allocator, dir, key);
}

/// Persist a master key already held in memory (TUI create-account
/// flow, after the signup OTP check passes).
pub fn persistMasterKey(io: std.Io, allocator: std.mem.Allocator, key: [MasterKey]u8) !void {
    const dir = try configDir(allocator);
    defer allocator.free(dir);
    try ensureConfigDir(io, allocator, dir);
    try setMasterKey(io, allocator, dir, key);
}

/// The user's home directory ($HOME), owned by the caller.
pub fn homeDir(allocator: std.mem.Allocator) ?[]u8 {
    if (g_env) |env| {
        if (env.get("HOME")) |h| {
            if (h.len > 0) return allocator.dupe(u8, h) catch null;
        }
    }
    return null;
}

/// The remembered session username (empty when not logged in).
pub fn currentUsername() []const u8 {
    return session_user_buf[0..session_user_len];
}

/// Remember the username for display (set once login succeeds).
pub fn rememberSessionUser(name: []const u8) void {
    const ulen = @min(name.len, session_user_buf.len);
    @memcpy(session_user_buf[0..ulen], name[0..ulen]);
    session_user_len = ulen;
}

/// Whether a server connection is currently established.
pub fn isConnected() bool {
    return g_conn != null;
}

/// True when the connected server advertised the current plaintext
/// sharing protocol in its authentication success payload. Servers
/// that only set the legacy sharing bit close the connection when
/// they receive the newer kinds (`file_state`, `send_plain`), so
/// they must be treated as unsupported rather than probed.
pub fn serverSupportsSharing() bool {
    return (server_features & jp.AUTH_FEATURE_PLAINTEXT_SHARING) != 0;
}

/// True when the server advertised any sharing support at all,
/// including the old level-based protocol. Used only to explain
/// *why* sharing is unavailable.
/// Record the feature mask from an authentication success payload and
/// return the account tier (0 for malformed/empty payloads). Legacy
/// 4-byte payloads leave `server_features` at 0.
pub fn applyAuthSuccessPayload(payload: []const u8) u32 {
    server_features = jp.authPayloadFeatures(payload);
    if (payload.len < 4) return 0;
    return std.mem.readInt(u32, payload[0..4], .little);
}

/// Point the client at `host` (an IP literal or host name), keeping a
/// sanitized copy for the process lifetime. Returns false — leaving
/// the current host unchanged — when the value is not a usable host
/// or allocation fails. Used for the published startup address and
/// the CLI override.
pub fn setHost(allocator: std.mem.Allocator, host: []const u8) bool {
    if (!jvalidate.host(host)) return false;
    g_host = sanitize(allocator, host) catch return false;
    return true;
}

/// Accessor used by file encryption; never transmitted.
pub fn masterKey() ![MasterKey]u8 {
    if (!g_master_key_set) return error.MasterKeyRequired;
    return g_master_key;
}

// ============================================================
// Sharing: share keys, grants, and shared-file material.
//
// Each account derives an X25519 share key pair from its master
// key (see `jp.deriveShareKeyPair`); the public half is published
// to the server after login (`publishShareKey`) so an owner can
// seal the plaintext file name for this account. Grants carry only
// a write-access bit and an expiry (`jp.ShareGrant`); shared files
// are plaintext on the server, so no file key is wrapped.
// ============================================================

/// Current unix time in seconds (grant expiry arithmetic).
pub fn nowSeconds(io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toSeconds();
}

/// This account's X25519 share public key, derived from the
/// in-memory master key.
pub fn ownSharePublicKey() ![jp.SHARE_KEY_LEN]u8 {
    const mk = try masterKey();
    return jp.deriveShareKeyPair(mk).public_key;
}

/// Send one request and read its response, transparently waiting
/// out a `queued` (at-capacity) reply: ping for a slot, then
/// re-send the original request. Used by every share operation
/// (which, unlike push/pull, never streams).
pub fn shareRequest(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, kind: jp.Kind, payload: []const u8) !jp.Packet {
    // Older servers close the connection when they decode an unknown
    // packet kind; never send sharing requests unless the server
    // advertised support in its authentication reply.
    if (!serverSupportsSharing()) return error.ServerUnsupported;
    try sendPacket(conn, allocator, kind, payload);
    var resp = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
    var waited: u32 = 0;
    while (resp.kind == .queued) {
        allocator.free(resp.rawData);
        var promoted = false;
        while (waited < 240) {
            waited += 1;
            io.sleep(.fromMilliseconds(500), .awake) catch {};
            try sendPacket(conn, allocator, .queue_ping, &.{});
            const pr = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
            defer allocator.free(pr.rawData);
            if (pr.kind == .success) {
                promoted = true;
                break;
            }
            if (pr.kind != .queued) return error.Protocol;
        }
        if (!promoted) return error.ReadTimeout;
        try sendPacket(conn, allocator, kind, payload);
        resp = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
    }
    return resp;
}

/// Publish this account's share public key (best-effort at login:
/// a failure here only means nobody can share TO this account
/// until a later login succeeds — pulling existing shares
/// re-publishes on demand in the TUI refresh path).
pub fn publishShareKey(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io) !void {
    const pubkey = try ownSharePublicKey();
    const resp = try shareRequest(conn, allocator, io, .share_key, &pubkey);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .success) return error.Protocol;
}

pub fn publishShareKeyBestEffort(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io) void {
    publishShareKey(conn, allocator, io) catch {};
}

/// Fetch a (confirmed) account's published share public key, or
/// null when there is no such account / it has published none.
pub fn fetchSharePublicKey(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, username: []const u8) !?[jp.SHARE_KEY_LEN]u8 {
    const resp = try shareRequest(conn, allocator, io, .share_key_request, username);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return null;
    if (resp.kind != .share_key_response or resp.rawData.len != jp.SHARE_KEY_LEN) return error.Protocol;
    var pubkey: [jp.SHARE_KEY_LEN]u8 = undefined;
    @memcpy(&pubkey, resp.rawData);
    return pubkey;
}

/// Whether a server name is owned by me (encrypted or plaintext),
/// shared read-only, or shared with write access.
pub fn fetchFileState(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, server_name: []const u8) !jp.FileState {
    const resp = try shareRequest(conn, allocator, io, .file_state, server_name);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .success or resp.rawData.len != 1) return error.Protocol;
    return std.enums.fromInt(jp.FileState, resp.rawData[0]) orelse error.Protocol;
}

/// True when `server_name` is one of OUR files and is currently
/// stored plaintext on the server (it has at least one share, or is
/// awaiting its last revocation). A missing file is simply false;
/// connection errors still propagate.
pub fn isOwnPlaintextFile(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, server_name: []const u8) !bool {
    const state = fetchFileState(conn, allocator, io, server_name) catch |e| {
        if (isConnectionError(e)) return e;
        return false;
    };
    return state == .owned_plaintext;
}

/// One row of the server's `list_response`: the fixed-length random
/// server file id (64 lowercase hex) and the client-encrypted real
/// name stored in the server's global `names` map. Shared entries
/// carry an empty encrypted name (the grantee gets the plaintext name
/// from the share list instead).
pub const ListedFile = struct {
    server_name: []u8,
    encrypted_name: []u8,
};

pub fn freeListedFiles(allocator: std.mem.Allocator, files: []ListedFile) void {
    for (files) |f| {
        allocator.free(f.server_name);
        allocator.free(f.encrypted_name);
    }
    allocator.free(files);
}

/// Fetch the logged-in account's file list as `(server_id, encrypted_name)`
/// pairs. Legacy single-field lines are accepted (both fields equal).
pub fn fetchFileList(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io) ![]ListedFile {
    const resp = try sendRequestAwaitSlot(conn, allocator, io, .list, &.{});
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .list_response) return error.Protocol;
    var out: std.ArrayList(ListedFile) = .empty;
    errdefer {
        for (out.items) |f| {
            allocator.free(f.server_name);
            allocator.free(f.encrypted_name);
        }
        out.deinit(allocator);
    }
    var lines = std.mem.splitScalar(u8, resp.rawData, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const parsed = jp.ListEntry.parse(line) orelse continue;
        const server_name = try allocator.dupe(u8, parsed.server_name);
        errdefer allocator.free(server_name);
        const encrypted_name = try allocator.dupe(u8, parsed.encrypted_name);
        errdefer allocator.free(encrypted_name);
        try out.append(allocator, .{ .server_name = server_name, .encrypted_name = encrypted_name });
    }
    return try out.toOwnedSlice(allocator);
}

/// One parsed share-list line, with owned strings.
pub const ShareEntry = struct {
    other: []u8,
    server_name: []u8,
    grant: jp.ShareGrant,
};

pub fn freeShareEntries(allocator: std.mem.Allocator, entries: []ShareEntry) void {
    for (entries) |e| {
        allocator.free(e.other);
        allocator.free(e.server_name);
    }
    allocator.free(entries);
}

fn parseShareEntries(allocator: std.mem.Allocator, data: []const u8) ![]ShareEntry {
    var out = std.ArrayList(ShareEntry).empty;
    errdefer {
        for (out.items) |e| {
            allocator.free(e.other);
            allocator.free(e.server_name);
        }
        out.deinit(allocator);
    }
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const parsed = jp.ShareListEntry.parse(line) orelse continue;
        const other = try allocator.dupe(u8, parsed.other);
        errdefer allocator.free(other);
        const server_name = try allocator.dupe(u8, parsed.server_name);
        errdefer allocator.free(server_name);
        try out.append(allocator, .{ .other = other, .server_name = server_name, .grant = parsed.grant });
    }
    return try out.toOwnedSlice(allocator);
}

/// Grants I made as owner (`filter` = a server name, or "").
pub fn fetchShareList(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, filter: []const u8) ![]ShareEntry {
    const resp = try shareRequest(conn, allocator, io, .share_list, filter);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .share_list_response) return error.Protocol;
    return try parseShareEntries(allocator, resp.rawData);
}

/// Live grants made TO me.
pub fn fetchSharedList(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io) ![]ShareEntry {
    const resp = try shareRequest(conn, allocator, io, .share_shared_list, &.{});
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .share_shared_list_response) return error.Protocol;
    return try parseShareEntries(allocator, resp.rawData);
}

/// The wrapped file-key blob for one grant to me. Caller owns it.
pub fn fetchWrappedKey(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, owner_username: []const u8, server_name: []const u8) ![]u8 {
    const payload = try std.fmt.allocPrint(allocator, "{s}\n{s}", .{ owner_username, server_name });
    defer allocator.free(payload);
    const resp = try shareRequest(conn, allocator, io, .share_wrapped, payload);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .success) return error.Protocol;
    return try allocator.dupe(u8, resp.rawData);
}

/// Everything needed to read/write one shared file: who owns it,
/// the unexpired grant, and the plaintext name (all owned; see
/// `freeSharedMaterial`). Shared files are plaintext on the server,
/// so no file key is involved.
pub const SharedMaterial = struct {
    owner: []u8,
    server_name: []u8,
    grant: jp.ShareGrant,
    plain_name: []u8,
};

pub fn freeSharedMaterial(allocator: std.mem.Allocator, mat: *SharedMaterial) void {
    allocator.free(mat.owner);
    allocator.free(mat.server_name);
    allocator.free(mat.plain_name);
    mat.owner = &.{};
    mat.server_name = &.{};
    mat.plain_name = &.{};
}

pub fn materialFromEntry(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, entry: ShareEntry) ?SharedMaterial {
    const wrapped = fetchWrappedKey(conn, allocator, io, entry.other, entry.server_name) catch return null;
    defer allocator.free(wrapped);
    const mk = masterKey() catch return null;
    const pair = jp.deriveShareKeyPair(mk);
    const plain = jp.unwrapPlainNameFor(allocator, pair.secret_key, wrapped) catch return null;
    const owner = allocator.dupe(u8, entry.other) catch {
        allocator.free(plain);
        return null;
    };
    const server_name = allocator.dupe(u8, entry.server_name) catch {
        allocator.free(owner);
        allocator.free(plain);
        return null;
    };
    return .{
        .owner = owner,
        .server_name = server_name,
        .grant = entry.grant,
        .plain_name = plain,
    };
}

/// The shared file with this exact server name, if one is live
/// for me and unwraps with my share key. Connection errors from
/// the list request propagate; per-entry failures just skip.
pub fn findSharedByServerName(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, server_name: []const u8) !?SharedMaterial {
    const entries = try fetchSharedList(conn, allocator, io);
    defer freeShareEntries(allocator, entries);
    for (entries) |entry| {
        if (!std.mem.eql(u8, entry.server_name, server_name)) continue;
        return materialFromEntry(conn, allocator, io, entry);
    }
    return null;
}

/// The shared file with this exact plaintext name, if any.
pub fn findSharedByPlainName(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, plain_name: []const u8) !?SharedMaterial {
    const entries = try fetchSharedList(conn, allocator, io);
    defer freeShareEntries(allocator, entries);
    for (entries) |entry| {
        const mat = materialFromEntry(conn, allocator, io, entry) orelse continue;
        if (std.mem.eql(u8, mat.plain_name, plain_name)) return mat;
        var m = mat;
        freeSharedMaterial(allocator, &m);
    }
    return null;
}

/// Parse a share duration: `never` (or `0`) = no expiry, else a
/// non-negative integer with an optional `s`/`m`/`h`/`d`/`w`
/// suffix (bare digits are seconds). Returns seconds.
pub fn parseShareDuration(s_raw: []const u8) !i64 {
    const s = std.mem.trim(u8, s_raw, " \t\r");
    if (s.len == 0) return error.InvalidDuration;
    if (std.ascii.eqlIgnoreCase(s, "never") or std.ascii.eqlIgnoreCase(s, "none")) return 0;
    var digits = s;
    var mult: i64 = 1;
    switch (s[s.len - 1]) {
        's' => digits = s[0 .. s.len - 1],
        'm' => {
            digits = s[0 .. s.len - 1];
            mult = 60;
        },
        'h' => {
            digits = s[0 .. s.len - 1];
            mult = 3_600;
        },
        'd' => {
            digits = s[0 .. s.len - 1];
            mult = 86_400;
        },
        'w' => {
            digits = s[0 .. s.len - 1];
            mult = 604_800;
        },
        else => {},
    }
    if (digits.len == 0) return error.InvalidDuration;
    var v: i64 = 0;
    for (digits) |c| {
        if (c < '0' or c > '9') return error.InvalidDuration;
        v = v * 10 + (c - '0');
        if (v > 100 * 366 * 86_400) return error.InvalidDuration; // ~100 years max
    }
    return v * mult;
}

/// Human remaining-lifetime text for a grant expiry
/// (`never`, `expired`, `in 3d`, `in 5h`, `in 12m`, `in 40s`).
pub fn formatShareRemaining(now_s: i64, expires_at_s: i64, buf: []u8) []const u8 {
    if (expires_at_s == 0) return "never";
    const rem = expires_at_s - now_s;
    if (rem <= 0) return "expired";
    if (rem >= 86_400) return std.fmt.bufPrint(buf, "in {d}d", .{@divTrunc(rem, 86_400)}) catch "in ?d";
    if (rem >= 3_600) return std.fmt.bufPrint(buf, "in {d}h", .{@divTrunc(rem, 3_600)}) catch "in ?h";
    if (rem >= 60) return std.fmt.bufPrint(buf, "in {d}m", .{@divTrunc(rem, 60)}) catch "in ?m";
    return std.fmt.bufPrint(buf, "in {d}s", .{rem}) catch "in ?s";
}

/// Validates a TOTP code: exactly TOTP_DIGITS digits (spaces allowed inside,
/// e.g. "123 456"), numeric range 0..999999. Returns the u32 code.
pub fn parseTotpCode(input: []const u8) !u32 {
    var digits_buf: [TOTP_DIGITS + 4]u8 = undefined;
    var n: usize = 0;
    for (input) |c| {
        if (c == ' ') continue; // allow "123 456"
        if (c < '0' or c > '9') return error.InvalidTotpCode;
        if (n >= digits_buf.len) return error.InvalidTotpCode;
        digits_buf[n] = c;
        n += 1;
    }
    if (!jvalidate.otpCode(digits_buf[0..n])) return error.InvalidTotpCode;
    var v: u32 = 0;
    for (digits_buf[0..n]) |c| v = v * 10 + (c - '0');
    if (v >= 1_000_000) return error.InvalidTotpCode;
    return v;
}

// ============================================================
// Data blob: push / pull
//
// Server protocol (unchanged): kind `send_data` (17) then `req_data` (16),
// symmetric encryption, chunked `kind=data` (18) packets; server stores /
// retrieves raw bytes at data/<{x} blobName>. We add ONLY client-side
// confidentiality: file data and the file name are encrypted with your
// secret master key before anything is sent; the wire framing, packet kinds,
// nonces and server storage are untouched.
// ============================================================

pub const Blob = struct {
    // ---- crypto ----
    //
    // Each uploaded file is encrypted with a random 256-bit key and a
    // random 256-bit nonce/salt (AEGIS-256); that key is encrypted
    // ("wrapped") with the secret 256-bit master key and stored on the
    // server. The master key itself is NEVER sent to the server, even
    // encrypted. See jp.encryptFile / jp.decryptFile.

    /// Client-encrypted file name stored in the server's global
    /// server-id -> encrypted-name map:
    ///   name_nonce(12) || encrypt_with_masterkey( dataName )
    /// Hex-encoded so it can never contain 0x0A / `\n` and is
    /// filename-safe for the server. The server only ever sees this
    /// encrypted name; it never learns `dataName`.
    ///
    /// DETERMINISTIC: the same `dataName` under the same master key
    /// always produces the SAME encrypted name. The (non-secret)
    /// ChaCha20 `name_nonce` is NOT random — it is
    /// `SHA-256(dataName)[0..12]`, so it is unique per name and
    /// re-derivable. ChaCha20-Poly1305 nonce is unique per distinct
    /// name and only ever reused for the identical message.
    ///
    /// This is no longer the client-visible server name: that is a
    /// separate fixed-length random 256-bit id (`makeServerName`).
    /// The server still rejects a duplicate encrypted name for the
    /// same account, and lookup of an existing own plaintext file
    /// matches this encrypted name via the server list.
    pub fn makeEncryptedName(allocator: std.mem.Allocator, master_key: [MasterKey]u8, dataName: []const u8) ![]u8 {
        // Deterministic 12-byte nonce: SHA-256(dataName)[0..12].
        var name_nonce: [SymmetricAead.nonce_length]u8 = undefined;
        var name_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(dataName, &name_hash, .{});
        @memcpy(&name_nonce, name_hash[0..SymmetricAead.nonce_length]);

        const enc = try jp.encryptS(allocator, dataName, master_key, name_nonce);
        defer allocator.free(enc);

        // name_nonce alongside the ciphertext so `getBlobName` can
        // reverse it (with the master key); not an id, not random.
        const combined = try allocator.alloc(u8, SymmetricAead.nonce_length + enc.len);
        defer allocator.free(combined);
        @memcpy(combined[0..SymmetricAead.nonce_length], &name_nonce);
        @memcpy(combined[SymmetricAead.nonce_length..], enc);
        return hexEncode(allocator, combined);
    }

    /// Fresh random server-side file id: 256 random bits rendered as
    /// 64 lowercase hex characters. This is the name the client sees
    /// and uses for all file operations and sharing; it is independent
    /// of the account and globally unique on the server.
    pub fn makeServerName(allocator: std.mem.Allocator, io: std.Io) ![]u8 {
        var raw: [32]u8 = undefined;
        try io.randomSecure(&raw);
        return std.fmt.allocPrint(allocator, "{x}", .{raw});
    }

    pub fn getBlobName(
        allocator: std.mem.Allocator,
        master_key: [MasterKey]u8,
        blobName: []const u8,
    ) ![]u8 {
        const combined = try hexDecode(allocator, blobName);
        defer allocator.free(combined);

        if (combined.len < SymmetricAead.nonce_length) return error.InvalidBlobName;
        const name_nonce: [SymmetricAead.nonce_length]u8 = combined[0..SymmetricAead.nonce_length].*;
        const enc = combined[SymmetricAead.nonce_length..];

        const pt = try jp.decryptS(allocator, enc, master_key, name_nonce);
        defer allocator.free(pt);

        // pt is the original data name.
        return try allocator.dupe(u8, pt);
    }

    // ---- packet sizing ----

    /// Hard packet-size limit (shared with the server in
    /// jprotocol): no packet frame may exceed 1 MiB, in either
    /// direction. Outgoing chunks are sized to fit; incoming
    /// packets over the limit are rejected in readOnePacket.
    const MAX_FRAME: usize = jp.MAX_PACKET_LEN;

    /// Bytes a `kind=data` packet adds on top of rawData. Measured
    /// with the real jp.Packet encoder (plain packet — the `jnet`
    /// transport carries it encrypted).
    fn packetOverhead(allocator: std.mem.Allocator) !usize {
        var probe = jp.Packet{
            .protocol_version = jp.PROTOCOL_VERSION,
            .kind = jp.Kind.data,
            .rawData = &.{},
        };
        const enc = try probe.encode(allocator);
        defer allocator.free(enc);
        return enc.len;
    }

    fn packetFits(allocator: std.mem.Allocator, raw_len: usize) !bool {
        const filler = try allocator.alloc(u8, raw_len);
        defer allocator.free(filler);
        @memset(filler, 0);
        var probe = jp.Packet{
            .protocol_version = jp.PROTOCOL_VERSION,
            .kind = jp.Kind.data,
            .rawData = filler,
        };
        const enc = try probe.encode(allocator);
        defer allocator.free(enc);
        // one transport frame, never splitting the packet up
        return enc.len <= MAX_FRAME;
    }

    /// The `packetSize` field itself is carried inside the packet and (for
    /// `send_data`) inside a LE32 field; keep its 4-byte little-endian
    /// encoding free of 0x0A (`\n` separator) and `stfu`.
    fn le32Safe(v: usize) bool {
        if (v > std.math.maxInt(u32)) return false;
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &buf, @intCast(v), .little);
        for (buf) |b| if (b == 0x0A) return false;
        if (std.mem.indexOf(u8, &buf, "stfu") != null) return false;
        return true;
    }

    /// Optimal packet data size: largest packet payload that still fits a
    /// single transport frame WITHOUT splitting any packet, safe in the
    /// protocol's integer fields, verified by building a real packet.
    /// `total_len` caps it so tiny blobs aren't padded. Never returns 0.
    pub fn optimalPacketSize(allocator: std.mem.Allocator, total_len: usize) !usize {
        const overhead = try packetOverhead(allocator);
        const hardMax: usize = if (MAX_FRAME > overhead) MAX_FRAME - overhead else 1;

        var p: usize = hardMax;
        if (total_len != 0) p = @min(p, total_len);

        // shrink until the integer field is safe and a max-size packet
        // provably fits in one frame (no packet is ever split up)
        while (p > 1 and !le32Safe(p)) p -= 1;
        while (p > 1 and !(try packetFits(allocator, p))) p -= 1;

        return if (p == 0) 1 else p;
    }

    // ---- encoding ----

    fn hexEncode(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
        const hex = "0123456789abcdef";
        const out = try allocator.alloc(u8, bytes.len * 2);
        for (bytes, 0..) |b, i| {
            out[i * 2] = hex[b >> 4];
            out[i * 2 + 1] = hex[b & 0x0f];
        }
        return out;
    }

    fn hexDecode(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
        if (hex.len % 2 != 0) return error.InvalidHex;

        const out = try allocator.alloc(u8, hex.len / 2);

        for (0..out.len) |i| {
            const high = hexCharToNibble(hex[i * 2]) orelse {
                allocator.free(out);
                return error.InvalidHex;
            };

            const low = hexCharToNibble(hex[i * 2 + 1]) orelse {
                allocator.free(out);
                return error.InvalidHex;
            };

            out[i] = (high << 4) | low;
        }

        return out;
    }

    fn hexCharToNibble(c: u8) ?u8 {
        return switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            'A'...'F' => c - 'A' + 10,
            else => null,
        };
    }

    // ---- file io ----

    pub fn writeFileAbsolute(io: std.Io, abs_path: []const u8, data: []const u8) !void {
        var file = try std.Io.Dir.createFileAbsolute(io, abs_path, .{});
        defer file.close(io);
        var writer = file.writer(io, &.{});
        try writer.interface.writeAll(data);
        try writer.interface.flush();
    }
};

test "master key leak guard: raw and base58 forms blocked, clean payloads pass" {
    const alloc = std.testing.allocator;
    // Deterministic stand-in key (test-only, never a user key).
    for (&g_master_key, 0..) |*b, i| b.* = @intCast(i + 1);
    g_master_key_set = true;
    g_master_key_b58 = try jp.base58Encode(std.heap.page_allocator, &g_master_key);
    defer {
        if (g_master_key_b58) |b58| {
            secureZero(b58);
            std.heap.page_allocator.free(b58);
            g_master_key_b58 = null;
        }
        secureZero(g_master_key[0..]);
        g_master_key_set = false;
    }
    const b58 = g_master_key_b58.?;

    // Raw key bytes embedded in a payload are detected...
    const evil_raw = try std.mem.concat(alloc, u8, &.{ "user", g_master_key[0..], "x" });
    defer alloc.free(evil_raw);
    try std.testing.expect(payloadContainsMasterKey(evil_raw));

    // ...and so is the base58 form.
    const evil_b58 = try std.mem.concat(alloc, u8, &.{ "key=", b58 });
    defer alloc.free(evil_b58);
    try std.testing.expect(payloadContainsMasterKey(evil_b58));

    // Ordinary protocol payloads pass.
    try std.testing.expect(!payloadContainsMasterKey("alice\n123456"));
    try std.testing.expect(!payloadContainsMasterKey("create_account-username"));
    try std.testing.expect(!payloadContainsMasterKey(""));

    // sendPacket refuses before touching the connection (the
    // undefined conn would fault if the guard did not fire first).
    var conn: ClientConn = undefined;
    try std.testing.expectError(error.MasterKeyLeakBlocked, sendPacket(&conn, alloc, .login, evil_raw));
    try std.testing.expectError(error.MasterKeyLeakBlocked, sendPacket(&conn, alloc, .login, evil_b58));

    // With no key set the guard is inert.
    g_master_key_set = false;
    try std.testing.expect(!payloadContainsMasterKey(evil_raw));
    g_master_key_set = true;
}

test "localMasterKeyBase58 returns the local key" {
    const alloc = std.testing.allocator;
    for (&g_master_key, 0..) |*b, i| b.* = @intCast(i + 1);
    g_master_key_set = true;
    g_master_key_b58 = null;
    defer {
        if (g_master_key_b58) |b58| {
            secureZero(b58);
            std.heap.page_allocator.free(b58);
            g_master_key_b58 = null;
        }
        secureZero(g_master_key[0..]);
        g_master_key_set = false;
    }

    const shown = try localMasterKeyBase58(std.testing.io, alloc);
    defer {
        secureZero(shown);
        alloc.free(shown);
    }
    const expected = try jp.base58Encode(alloc, &g_master_key);
    defer alloc.free(expected);
    try std.testing.expectEqualStrings(expected, shown);
}

test "persist, reveal, and wipe local master key" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", alloc);
    defer alloc.free(dir);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    try env.put("JCLOUD_CONFIG_DIR", dir);
    const old_env = g_env;
    g_env = &env;
    defer g_env = old_env;
    defer {
        if (g_master_key_b58) |b58| {
            secureZero(b58);
            std.heap.page_allocator.free(b58);
            g_master_key_b58 = null;
        }
        secureZero(g_master_key[0..]);
        g_master_key_set = false;
    }

    var key: [MasterKey]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast(i + 1);
    defer secureZero(key[0..]);

    try persistMasterKey(io, alloc, key);
    // Forget in-memory state so the next call has to load from disk.
    secureZero(g_master_key[0..]);
    g_master_key_set = false;
    refreshMasterKeyB58Cache();

    try std.testing.expect(hasLocalMasterKey(io, alloc));
    const shown = try localMasterKeyBase58(io, alloc);
    defer {
        secureZero(shown);
        alloc.free(shown);
    }
    const expected = try jp.base58Encode(alloc, &key);
    defer {
        secureZero(expected);
        alloc.free(expected);
    }
    try std.testing.expectEqualStrings(expected, shown);

    wipeLocalMasterKey(io, alloc);
    try std.testing.expect(!hasLocalMasterKey(io, alloc));

    const master_path = try masterEncPath(alloc, dir);
    defer alloc.free(master_path);
    try std.testing.expectError(error.FileNotFound, Io.Dir.openFileAbsolute(io, master_path, .{}));
    const device_path = try std.fs.path.join(alloc, &.{ dir, DEVICE_FILE });
    defer alloc.free(device_path);
    try std.testing.expectError(error.FileNotFound, Io.Dir.openFileAbsolute(io, device_path, .{}));
}

test "setHost: valid hosts replace, invalid hosts keep the current one" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const saved = g_host;
    defer g_host = saved;

    try std.testing.expect(setHost(alloc, "192.168.2.200"));
    try std.testing.expectEqualStrings("192.168.2.200", g_host);
    try std.testing.expect(setHost(alloc, "server.example.com"));
    try std.testing.expectEqualStrings("server.example.com", g_host);
    try std.testing.expect(!setHost(alloc, "256.0.0.1"));
    try std.testing.expectEqualStrings("server.example.com", g_host);
    try std.testing.expect(!setHost(alloc, ""));
    try std.testing.expectEqualStrings("server.example.com", g_host);
}

test "share durations: suffixes, bare seconds, never, invalid" {
    try std.testing.expectEqual(@as(i64, 0), try parseShareDuration("never"));
    try std.testing.expectEqual(@as(i64, 0), try parseShareDuration(" NEVER "));
    try std.testing.expectEqual(@as(i64, 0), try parseShareDuration("0"));
    try std.testing.expectEqual(@as(i64, 45), try parseShareDuration("45"));
    try std.testing.expectEqual(@as(i64, 45), try parseShareDuration("45s"));
    try std.testing.expectEqual(@as(i64, 30 * 60), try parseShareDuration("30m"));
    try std.testing.expectEqual(@as(i64, 24 * 3_600), try parseShareDuration("24h"));
    try std.testing.expectEqual(@as(i64, 7 * 86_400), try parseShareDuration("7d"));
    try std.testing.expectEqual(@as(i64, 2 * 604_800), try parseShareDuration("2w"));
    try std.testing.expectError(error.InvalidDuration, parseShareDuration(""));
    try std.testing.expectError(error.InvalidDuration, parseShareDuration("-5m"));
    try std.testing.expectError(error.InvalidDuration, parseShareDuration("soon"));
    try std.testing.expectError(error.InvalidDuration, parseShareDuration("1.5h"));
    try std.testing.expectError(error.InvalidDuration, parseShareDuration("999999999999d"));

    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("never", formatShareRemaining(1_000, 0, &buf));
    try std.testing.expectEqualStrings("expired", formatShareRemaining(2_000, 1_000, &buf));
    try std.testing.expectEqualStrings("in 7d", formatShareRemaining(0, 7 * 86_400 + 5, &buf));
    try std.testing.expectEqualStrings("in 5h", formatShareRemaining(0, 5 * 3_600 + 60, &buf));
    try std.testing.expectEqualStrings("in 12m", formatShareRemaining(0, 12 * 60 + 5, &buf));
    try std.testing.expectEqualStrings("in 40s", formatShareRemaining(0, 40, &buf));
}

test "blob names: deterministic encrypted name vs random 256-bit server id" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var master_key: [MasterKey]u8 = undefined;
    for (&master_key, 0..) |*b, i| b.* = @intCast(i + 1);

    const enc1 = try Blob.makeEncryptedName(alloc, master_key, "report final.pdf");
    defer alloc.free(enc1);
    const enc2 = try Blob.makeEncryptedName(alloc, master_key, "report final.pdf");
    defer alloc.free(enc2);
    try std.testing.expectEqualStrings(enc1, enc2);
    const plain = try Blob.getBlobName(alloc, master_key, enc1);
    defer alloc.free(plain);
    try std.testing.expectEqualStrings("report final.pdf", plain);

    const sid1 = try Blob.makeServerName(alloc, io);
    defer alloc.free(sid1);
    const sid2 = try Blob.makeServerName(alloc, io);
    defer alloc.free(sid2);
    try std.testing.expectEqual(@as(usize, 64), sid1.len);
    try std.testing.expectEqual(@as(usize, 64), sid2.len);
    try std.testing.expect(!std.mem.eql(u8, sid1, sid2));
    for (sid1) |c| {
        try std.testing.expect((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'));
    }
}

/// Gathers a byte stream (blob header || ciphertext || tag) into
/// `data` packets of exactly the negotiated packet size, so a push
/// only ever holds one packet of ciphertext in memory — files of
/// any size stream through with bounded RAM.
pub const Packetizer = struct {
    buf: []u8,
    len: usize = 0,

    pub fn push(self: *Packetizer, conn: *ClientConn, allocator: std.mem.Allocator, data: []const u8) !void {
        var off: usize = 0;
        while (off < data.len) {
            if (self.len == self.buf.len) {
                try sendPacket(conn, allocator, jp.Kind.data, self.buf[0..self.len]);
                self.len = 0;
            }
            const take = @min(self.buf.len - self.len, data.len - off);
            @memcpy(self.buf[self.len..][0..take], data[off..][0..take]);
            self.len += take;
            off += take;
        }
    }

    pub fn flush(self: *Packetizer, conn: *ClientConn, allocator: std.mem.Allocator) !void {
        if (self.len > 0) {
            try sendPacket(conn, allocator, jp.Kind.data, self.buf[0..self.len]);
            self.len = 0;
        }
    }
};

/// Upload an existing local file as PLAINTEXT to `server_name`.
/// The server requires the target to be an existing file (owner
/// conversion/update or a write-grantee update) and commits the
/// replacement under the same manifest name — no duplicate.
pub fn uploadPlainFileToServer(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    io: std.Io,
    abs_path: []const u8,
    plain_size: u64,
    server_name: []const u8,
) !void {
    const packet_size = try Blob.optimalPacketSize(allocator, @intCast(plain_size));
    const header = try jp.encodeUploadHeader(allocator, plain_size, @intCast(packet_size), server_name, "");
    defer allocator.free(header);

    var resp = try sendRequestAwaitSlot(conn, allocator, io, .send_plain, header);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .success) return error.Protocol;

    var file = try std.Io.Dir.openFileAbsolute(io, abs_path, .{});
    defer file.close(io);
    const buf = try allocator.alloc(u8, packet_size);
    defer allocator.free(buf);
    const pkt_buf = try allocator.alloc(u8, packet_size);
    defer allocator.free(pkt_buf);
    var packetizer = Packetizer{ .buf = pkt_buf };

    if (plain_size == 0) {
        // The server commits an upload when the promised byte count
        // is reached; a zero-byte file still needs one (empty) data
        // packet so the transfer can complete instead of hanging.
        try sendPacket(conn, allocator, .data, &.{});
    } else {
        var offset: u64 = 0;
        while (offset < plain_size) {
            const want: usize = @intCast(@min(@as(u64, @intCast(packet_size)), plain_size - offset));
            const n = try file.readPositionalAll(io, buf[0..want], offset);
            if (n == 0) return error.FileChangedDuringTransfer;
            try packetizer.push(conn, allocator, buf[0..n]);
            offset += n;
        }
        try packetizer.flush(conn, allocator);
    }

    resp = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .success) return error.Protocol;
}

/// Upload an encrypted file to an EXISTING manifest name (used to
/// re-encrypt a file after its last share is revoked). The server
/// replaces the plaintext blob and marks the manifest encrypted;
/// no duplicate entry is created.
fn uploadEncryptedReplaceFile(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    io: std.Io,
    abs_path: []const u8,
    plain_size: u64,
    server_name: []const u8,
    master_key: [MasterKey]u8,
) !void {
    var file_id: [jp.FILE_KEY_LEN]u8 = undefined;
    try io.randomSecure(&file_id);
    defer secureZero(file_id[0..]);
    var file_nonce: [jp.FILE_NONCE_LEN]u8 = undefined;
    try io.randomSecure(&file_nonce);
    defer secureZero(file_nonce[0..]);

    var encryptor = jp.FileEncryptor.init(master_key, file_id, file_nonce);
    const encrypted_len: u64 = plain_size + jp.FILE_OVERHEAD;
    const packet_size = try Blob.optimalPacketSize(allocator, @intCast(encrypted_len));

    const header = try jp.encodeUploadHeader(allocator, encrypted_len, @intCast(packet_size), server_name, "");
    defer allocator.free(header);

    var resp = try sendRequestAwaitSlot(conn, allocator, io, .send_encrypted, header);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .success) return error.Protocol;

    var file = try std.Io.Dir.openFileAbsolute(io, abs_path, .{});
    defer file.close(io);
    const plain_buf = try allocator.alloc(u8, packet_size);
    defer {
        secureZero(plain_buf);
        allocator.free(plain_buf);
    }
    const ct_buf = try allocator.alloc(u8, packet_size + 16);
    defer {
        secureZero(ct_buf);
        allocator.free(ct_buf);
    }
    const pkt_buf = try allocator.alloc(u8, packet_size);
    defer allocator.free(pkt_buf);
    var packetizer = Packetizer{ .buf = pkt_buf };
    try packetizer.push(conn, allocator, &encryptor.header);

    var offset: u64 = 0;
    while (offset < plain_size) {
        const want: usize = @intCast(@min(@as(u64, @intCast(packet_size)), plain_size - offset));
        const n = try file.readPositionalAll(io, plain_buf[0..want], offset);
        if (n == 0) return error.FileChangedDuringTransfer;
        const ct_n = encryptor.encrypt(ct_buf, plain_buf[0..n]);
        try packetizer.push(conn, allocator, ct_buf[0..ct_n]);
        offset += n;
    }
    var tag: [jp.FILE_TAG_LEN]u8 = undefined;
    var tail_buf: [jp.FILE_TAG_LEN]u8 = undefined;
    const tail_n = encryptor.finish(&tail_buf, &tag);
    try packetizer.push(conn, allocator, tail_buf[0..tail_n]);
    try packetizer.push(conn, allocator, &tag);
    try packetizer.flush(conn, allocator);

    resp = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
    defer allocator.free(resp.rawData);
    if (resp.kind == .failure) return error.ServerRejected;
    if (resp.kind != .success) return error.Protocol;
}

fn conversionTempPath(allocator: std.mem.Allocator, io: std.Io) ![]u8 {
    var rnd: [8]u8 = undefined;
    try io.randomSecure(&rnd);
    return std.fmt.allocPrint(allocator, "/tmp/jcloud-share-{x}.tmp", .{rnd});
}

/// Download the owner's encrypted blob, decrypt it locally, and
/// replace it with the SAME manifest entry as plaintext. Nothing
/// is duplicated on the server (or in the account's file list).
pub fn convertFileToPlaintext(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    io: std.Io,
    master_key: [MasterKey]u8,
    server_name: []const u8,
) !void {
    const tmp_path = try conversionTempPath(allocator, io);
    defer {
        std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
        allocator.free(tmp_path);
    }
    const size = try downloadServerBlobTo(conn, allocator, io, server_name, tmp_path, master_key);
    try uploadPlainFileToServer(conn, allocator, io, tmp_path, size, server_name);
}

/// Re-encrypt an existing plaintext file in place (same manifest
/// name), restoring end-to-end encryption after the last grant is
/// revoked.
pub fn reencryptFile(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    io: std.Io,
    master_key: [MasterKey]u8,
    server_name: []const u8,
) !void {
    const tmp_path = try conversionTempPath(allocator, io);
    defer {
        std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
        allocator.free(tmp_path);
    }
    const size = try downloadServerBlobTo(conn, allocator, io, server_name, tmp_path, master_key);
    try uploadEncryptedReplaceFile(conn, allocator, io, tmp_path, size, server_name, master_key);
}

/// Wait out a `queued` (at-capacity) reply by pinging for a slot.
fn waitForSlotConn(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io) !void {
    var waited: u32 = 0;
    while (waited < 240) : (waited += 1) {
        io.sleep(.fromMilliseconds(500), .awake) catch {};
        try sendPacket(conn, allocator, .queue_ping, &.{});
        const pr = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
        defer allocator.free(pr.rawData);
        if (pr.kind == .success) return;
        if (pr.kind != .queued) return error.Protocol;
    }
    return error.ReadTimeout;
}

/// Send a request and read its first reply, transparently waiting
/// out `queued` and re-sending. Used by the built-in data paths.
fn sendRequestAwaitSlot(conn: *ClientConn, allocator: std.mem.Allocator, io: std.Io, kind: jp.Kind, payload: []const u8) !jp.Packet {
    try sendPacket(conn, allocator, kind, payload);
    var resp = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
    while (resp.kind == .queued) {
        allocator.free(resp.rawData);
        try waitForSlotConn(conn, allocator, io);
        try sendPacket(conn, allocator, kind, payload);
        resp = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
    }
    return resp;
}

/// Download one server blob into `abs_path` (via a temp file that is
/// renamed only on success). The server flags plaintext (shared)
/// blobs with `data_plain`; those bytes are written as-is, while
/// encrypted blobs are stream-decrypted with `master_key` and only
/// trusted after the final tag verifies. Returns bytes written.
pub fn downloadServerBlobTo(
    conn: *ClientConn,
    allocator: std.mem.Allocator,
    io: std.Io,
    server_name: []const u8,
    abs_path: []const u8,
    master_key: [MasterKey]u8,
) !u64 {
    const packet_size = try Blob.optimalPacketSize(allocator, std.math.maxInt(u32));

    const req = try allocator.alloc(u8, 4 + 1 + server_name.len);
    defer allocator.free(req);
    std.mem.writeInt(u32, req[0..4], @intCast(packet_size), .little);
    req[4] = '\n';
    @memcpy(req[5..], server_name);

    const first = try sendRequestAwaitSlot(conn, allocator, io, .req_data, req);
    defer allocator.free(first.rawData);
    if (first.kind == .failure) return error.ServerRejected;
    if (first.kind != .data_plain and first.kind != .data_size and
        first.kind != .data and first.kind != .success)
    {
        return error.Protocol;
    }

    var rnd: [8]u8 = undefined;
    try io.randomSecure(&rnd);
    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.jcloud-part-{x}", .{ abs_path, rnd });
    defer allocator.free(tmp_path);

    var tmp_file = try std.Io.Dir.createFileAbsolute(io, tmp_path, .{ .truncate = true });
    var tmp_open = true;
    errdefer {
        if (tmp_open) tmp_file.close(io);
        std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
    }
    const wbuf = try allocator.alloc(u8, 32 * 1024);
    defer allocator.free(wbuf);
    var writer = tmp_file.writer(io, wbuf);

    var dec_out = try allocator.alloc(u8, packet_size + 64);
    defer {
        secureZero(dec_out);
        allocator.free(dec_out);
    }

    var header_buf: [jp.FILE_HEADER_LEN]u8 = undefined;
    var header_len: usize = 0;
    var decryptor: ?jp.FileDecryptor = null;
    var plain = false;
    var written: u64 = 0;
    var announced_total: ?u64 = null;
    var received_bytes: u64 = 0;

    var resp = first;
    var first_pending = true;
    while (true) {
        var owned_by_loop = false;
        if (!first_pending) {
            resp = try recvPacket(conn, allocator, io, READ_TIMEOUT_MS);
            owned_by_loop = true;
        }
        first_pending = false;
        if (resp.kind == .success) {
            if (owned_by_loop) allocator.free(resp.rawData);
            break;
        }
        if (resp.kind == .failure) {
            if (owned_by_loop) allocator.free(resp.rawData);
            return error.ServerRejected;
        }
        if (resp.kind == .data_plain) {
            if (plain or received_bytes > 0 or announced_total != null) {
                if (owned_by_loop) allocator.free(resp.rawData);
                return error.Protocol;
            }
            plain = true;
            if (owned_by_loop) allocator.free(resp.rawData);
            continue;
        }
        if (resp.kind == .data_size) {
            if (announced_total != null or received_bytes > 0) {
                if (owned_by_loop) allocator.free(resp.rawData);
                return error.Protocol;
            }
            if (resp.rawData.len != 8) {
                if (owned_by_loop) allocator.free(resp.rawData);
                return error.Protocol;
            }
            announced_total = std.mem.readInt(u64, resp.rawData[0..8], .little);
            if (owned_by_loop) allocator.free(resp.rawData);
            continue;
        }
        if (resp.kind != .data) {
            if (owned_by_loop) allocator.free(resp.rawData);
            return error.Protocol;
        }
        received_bytes += resp.rawData.len;
        if (announced_total) |total| {
            if (received_bytes > total) {
                if (owned_by_loop) allocator.free(resp.rawData);
                return error.Protocol;
            }
        }

        if (plain) {
            // Shared plaintext blob: write bytes exactly as stored.
            try writer.interface.writeAll(resp.rawData);
            written += resp.rawData.len;
        } else {
            var chunk: []const u8 = resp.rawData;
            while (chunk.len > 0) {
                if (decryptor == null) {
                    const take = @min(jp.FILE_HEADER_LEN - header_len, chunk.len);
                    @memcpy(header_buf[header_len..][0..take], chunk[0..take]);
                    header_len += take;
                    chunk = chunk[take..];
                    if (header_len == jp.FILE_HEADER_LEN) {
                        decryptor = try jp.FileDecryptor.init(master_key, &header_buf);
                    }
                } else {
                    if (chunk.len + 16 > dec_out.len) {
                        const bigger = try allocator.alloc(u8, chunk.len + 16);
                        secureZero(dec_out);
                        allocator.free(dec_out);
                        dec_out = bigger;
                    }
                    const n = decryptor.?.decrypt(dec_out, chunk);
                    try writer.interface.writeAll(dec_out[0..n]);
                    written += n;
                    chunk = &.{};
                }
            }
        }
        if (owned_by_loop) allocator.free(resp.rawData);
    }

    if (announced_total) |total| {
        if (received_bytes != total) return error.Protocol;
    }

    if (!plain) {
        var dec = decryptor orelse return error.InvalidCiphertext;
        const fin_n = try dec.finish(dec_out);
        try writer.interface.writeAll(dec_out[0..fin_n]);
        written += fin_n;
    } else {
        written = received_bytes;
    }

    try writer.interface.flush();
    try tmp_file.sync(io);
    tmp_file.close(io);
    tmp_open = false;
    try std.Io.Dir.renameAbsolute(tmp_path, abs_path, io);
    return written;
}

// ============================================================
// OTP secret presentation (Duo Mobile / mainstream authenticator apps)
//
// The server generates a random 256-bit secret and hands it over
// base58-encoded, but Duo Mobile and mainstream authenticator apps
// (Google Authenticator, Microsoft Authenticator, Authy, 1Password,
// etc.) expect an RFC 4648 base32 secret — upper case, no padding —
// for standard TOTP. TOTP itself is HMAC-SHA1, 6-digit codes, 30-second
// periods, which matches those apps' defaults. We re-encode the exact
// same raw secret as base32 for display and emit an `otpauth://` URI
// for QR/manual entry; nothing about the secret material changes, so
// server-side validation keeps working.
// ============================================================

const OTP_ISSUER = "jcloud";

/// Decode an OTP secret given as base32 (RFC 4648) OR base58 into raw bytes.
/// Returns null unless it decodes to exactly OTP_SECRET_LEN bytes.
pub fn decodeOtpSecret(allocator: std.mem.Allocator, s: []const u8) ?[jp.OTP_SECRET_LEN]u8 {
    // Trim surrounding whitespace a user might paste in.
    const t = std.mem.trim(u8, s, " \t\r\n");
    if (t.len == 0) return null;

    var out: [jp.OTP_SECRET_LEN]u8 = undefined;

    // Preferred form: base32 (what we print for Duo / mainstream apps).
    if (jtotp.base32Decode(allocator, t)) |b32| {
        defer allocator.free(b32);
        if (b32.len == jp.OTP_SECRET_LEN) {
            @memcpy(&out, b32[0..jp.OTP_SECRET_LEN]);
            return out;
        }
    } else |_| {}

    // Backward compatibility: base58 (original server wire format).
    if (jp.base58Decode(allocator, t)) |b58| {
        defer allocator.free(b58);
        if (b58.len == jp.OTP_SECRET_LEN) {
            @memcpy(&out, b58[0..jp.OTP_SECRET_LEN]);
            return out;
        }
    } else |_| {}

    return null;
}

// ============================================================
// Friendly error reporting
// ============================================================

pub fn friendlyErrorName(e: anyerror) []const u8 {
    return switch (e) {
        error.InvalidTotpCode => "TOTP code must be exactly 6 digits",
        error.MasterKeyLeakBlocked => "refused to send: packet contains the master key (blocked)",
        error.InvalidUsername => "invalid username",
        error.PathNotAbsolute => "path must be absolute",
        error.Cancelled => "cancelled",
        error.CreateAccountRejected => "server rejected account creation",
        error.InvalidName => "invalid file name",
        error.NotAuthed => "requires full authentication (login + mfa)",
        error.ServerRejected => "server rejected the request",
        error.EndOfStream => "end of input",
        error.Protocol => "protocol error (unexpected server response); connection may be unsafe",
        error.ServerFatal => "server reported a fatal error; connection will close",
        error.ConnectionLost => "connection to server lost",
        error.ReadTimeout => "server response timed out",
        error.WriteFailed => "could not write to server (connection may be closed)",
        error.PubkeyFetchFailed => "could not download the server public key",
        error.InvalidPubkey => "server public key is not 64 hex characters",
        error.ServerIpFetchFailed => "could not download the server address",
        error.InvalidServerIp => "published server address is not a valid IP address or host name",
        error.NoCacheDir => "no home/cache directory to pin the server public key in",
        error.InvalidShare => "invalid share request (check the account name and expiry)",
        error.SharedReadOnly => "that file is shared with you read-only",
        error.InvalidDuration => "invalid duration (try 30m, 24h, 7d, or never)",
        error.ServerUnsupported => "this server is an older build and does not support the current sharing protocol (upgrade the server to enable sharing)",
        else => @errorName(e),
    };
}

/// The published-pin URL: the server's Ed25519 public key (64 hex
/// chars) in the jcloud-server-data repository, published there when
/// the server key is rotated.
const DEFAULT_PUBKEY_URL = "https://raw.githubusercontent.com/JordanGrant3D/jcloud-server-data/main/server_pubkey.txt";

/// The published server address (IP or host name) in the
/// jcloud-server-data repository, fetched at startup so the client
/// points at the current server without asking for it.
const DEFAULT_SERVER_IP_URL = "https://raw.githubusercontent.com/JordanGrant3D/jcloud-server-data/refs/heads/main/server_ip.txt";

/// Fetch the server public key published in the jcloud-server-data
/// repository. Returns the hex text (caller frees).
fn fetchServerPubkey(io: std.Io, allocator: std.mem.Allocator) ![]u8 {
    var http_client = std.http.Client{ .io = io, .allocator = allocator };
    defer http_client.deinit();

    const uri = try std.Uri.parse(DEFAULT_PUBKEY_URL);
    // Ask for no compression: `readerDecompressing` below handles a
    // server that ignores this, but plain identity is simplest.
    var request = try http_client.request(.GET, uri, .{
        .headers = .{ .accept_encoding = .{ .override = "identity" } },
    });
    defer request.deinit();

    try request.sendBodiless();
    var redirect_buf: [8192]u8 = undefined;
    var response = try request.receiveHead(&redirect_buf);
    if (response.head.status != .ok) return error.PubkeyFetchFailed;

    // The pin is 64 hex characters; cap the body so a hijacked
    // response can never fill memory. Read through
    // `readerDecompressing` so a server that ignores `identity` and
    // sends gzip/deflate anyway is still handled; the cap applies to
    // the decoded output.
    var transfer_buf: [4096]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const decompress_buf = try allocator.alloc(u8, @max(
        std.compress.flate.max_window_len,
        std.compress.zstd.default_window_len,
    ));
    defer allocator.free(decompress_buf);
    const body = try response
        .readerDecompressing(&transfer_buf, &decompress, decompress_buf)
        .allocRemaining(allocator, .limited(16 * 1024));
    errdefer allocator.free(body);

    if (jn.parsePublicKeyHex(body)) |_| {} else |_| return error.InvalidPubkey;
    return body;
}

/// Fetch the published server address from the jcloud-server-data
/// repository. Returns the trimmed host (caller frees); errors on a
/// bad status, empty/invalid host, or network failure.
fn fetchServerIp(io: std.Io, allocator: std.mem.Allocator) ![]u8 {
    var http_client = std.http.Client{ .io = io, .allocator = allocator };
    defer http_client.deinit();

    const uri = try std.Uri.parse(DEFAULT_SERVER_IP_URL);
    var request = try http_client.request(.GET, uri, .{
        .headers = .{ .accept_encoding = .{ .override = "identity" } },
    });
    defer request.deinit();

    try request.sendBodiless();
    var redirect_buf: [8192]u8 = undefined;
    var response = try request.receiveHead(&redirect_buf);
    if (response.head.status != .ok) return error.ServerIpFetchFailed;

    var transfer_buf: [4096]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const decompress_buf = try allocator.alloc(u8, @max(
        std.compress.flate.max_window_len,
        std.compress.zstd.default_window_len,
    ));
    defer allocator.free(decompress_buf);
    const body = try response
        .readerDecompressing(&transfer_buf, &decompress, decompress_buf)
        .allocRemaining(allocator, .limited(4096));
    errdefer allocator.free(body);

    const host = std.mem.trim(u8, body, " \t\r\n");
    if (host.len == 0 or !jvalidate.host(host)) return error.InvalidServerIp;
    if (host.len == body.len) return body;
    const out = try allocator.dupe(u8, host);
    allocator.free(body);
    return out;
}

/// Point the client at the server address published in
/// jcloud-server-data. Returns false (leaving `g_host` unchanged)
/// when the address cannot be fetched or is not a valid host.
fn applyPublishedServerHost(io: std.Io, allocator: std.mem.Allocator) bool {
    const body = fetchServerIp(io, allocator) catch return false;
    defer allocator.free(body);
    return setHost(allocator, body);
}

/// Read a pin file (64 hex chars, surrounding whitespace tolerated)
/// and parse it as an Ed25519 public key.
fn readPubkeyFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !jn.PublicKey {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var reader = file.reader(io, &.{});
    const data = try reader.interface.allocRemaining(allocator, .limited(4096));
    defer allocator.free(data);
    return jn.parsePublicKeyHex(data) catch error.InvalidPubkey;
}

/// Where a fetched pin is cached so later runs still work offline.
/// Returns the full file path; the caller frees it.
fn pinCachePath(allocator: std.mem.Allocator) ![]u8 {
    var base_buf: ?[]u8 = null;
    defer if (base_buf) |b| allocator.free(b);
    var base: []const u8 = "";
    if (g_env) |env| {
        if (env.get("XDG_CACHE_HOME")) |x| {
            if (x.len > 0) base = x;
        }
        if (base.len == 0) {
            if (env.get("HOME")) |h| {
                if (h.len > 0) {
                    const joined = try std.fs.path.join(allocator, &.{ h, ".cache" });
                    base_buf = joined;
                    base = joined;
                }
            }
        }
    }
    if (base.len == 0) return error.NoCacheDir;
    return try std.fs.path.join(allocator, &.{ base, "jcloud", "server_pubkey.txt" });
}

/// Store the fetched pin so later runs can trust the server without
/// the network.
fn writePinCache(io: std.Io, path: []const u8, text: []const u8) !void {
    if (std.fs.path.dirname(path)) |dir| {
        if (std.fs.path.dirname(dir)) |grand| {
            std.Io.Dir.createDirAbsolute(io, grand, .default_dir) catch {};
        }
        std.Io.Dir.createDirAbsolute(io, dir, .default_dir) catch {};
    }
    const f = try std.Io.Dir.createFileAbsolute(io, path, .{ .truncate = true });
    defer f.close(io);
    try f.writeStreamingAll(io, text);
}

// ============================================================
// Connection lifecycle
//
// The connection is established LAZILY: the first command that needs
// the server loads the pinned server public key and runs the `jnet`
// handshake (the pin IS the server's identity; the handshake proves
// it holds the matching private key). The server only gives a fresh
// socket LOGIN_WINDOW_MS to finish authenticating, so connecting at
// startup — while the user is still reading `help` — would get the
// socket kicked before they could log in.
//
// If the socket dies later (idle kick, login window, server restart)
// we drop it and transparently reconnect on the next command. Auth
// state is per-connection, so the user simply logs in again.
// ============================================================

/// Resolve (once per process) the pinned server Ed25519 public key.
/// Lookup order:
///
///   1. $JCLOUD_SERVER_PUBKEY — either the 64-hex key itself, or a
///      path to a file containing it (if set, it must work). The
///      legacy $JCLOUD_SERVER_CERT name is also accepted, as a path
///      to a file containing the hex key.
///   2. the pin published in the jcloud-server-data repo (fresh, so a
///      key rotation propagates), cached on disk
///   3. the cached pin (works offline / when GitHub is unreachable)
fn ensureServerPubkey(io: std.Io, allocator: std.mem.Allocator) !jn.PublicKey {
    if (g_server_pubkey) |k| return k;

    // 1. explicit override — if it is set it must work, no fallback.
    if (g_env) |env| {
        if (env.get("JCLOUD_SERVER_PUBKEY")) |v| {
            if (v.len > 0) {
                if (jn.parsePublicKeyHex(v)) |k| {
                    g_server_pubkey = k;
                    return k;
                } else |_| {}
                // Not raw hex: treat it as a file path.
                const k = try readPubkeyFile(io, allocator, v);
                g_server_pubkey = k;
                return k;
            }
        }
        if (env.get("JCLOUD_SERVER_CERT")) |p| {
            if (p.len > 0) {
                const k = try readPubkeyFile(io, allocator, p);
                g_server_pubkey = k;
                return k;
            }
        }
    }

    const cache_path = try pinCachePath(allocator);
    defer allocator.free(cache_path);

    // 2. fresh pin from the repo; 3. fall back to the cached copy.
    if (fetchServerPubkey(io, allocator)) |body| {
        defer allocator.free(body);
        // Cache best-effort: the in-memory copy is what we use now.
        writePinCache(io, cache_path, body) catch {};
        const k = jn.parsePublicKeyHex(body) catch return error.InvalidPubkey;
        g_server_pubkey = k;
        return k;
    } else |fetch_err| {
        // Offline or the repo is unreachable: the cached pin still
        // identifies the server we already trust. With no usable cache
        // the original fetch error surfaces (network needed on first
        // run).
        const k = readPubkeyFile(io, allocator, cache_path) catch return fetch_err;
        g_server_pubkey = k;
        return k;
    }
}

/// Close the current connection (if any) and forget the auth state
/// negotiated on it. The pin (g_server_pubkey) stays: it identifies
/// the server, not the session. The next command reconnects from
/// scratch.
pub fn dropConnection() void {
    if (session_logged_in or session_mfa) session_dropped = true;
    if (g_conn) |c| {
        c.deinit();
        g_conn = null;
    }
    session_logged_in = false;
    session_mfa = false;
    server_features = 0;
}

pub const PushDrain = enum { none, settings, fatal, locked };

/// Non-blocking drain of already-queued server pushes, for the TUI's
/// idle tick: applies `settings_updated` figures silently and drops
/// the connection on `fatal_error`. Must only be called when no
/// request is in flight.
pub fn drainPushes(io: std.Io, allocator: std.mem.Allocator) PushDrain {
    const conn = g_conn orelse return .none;
    while (conn.queue.hasData(io)) {
        const pkt = readOnePacket(conn, allocator, io, 0) catch |e| {
            if (e == error.ReadTimeout) return .none;
            dropConnection();
            return .fatal;
        };
        if (pkt.kind == jp.Kind.settings_updated) {
            handleSettingsUpdated(&pkt);
            allocator.free(pkt.rawData);
            return .settings;
        }
        const was_fatal = pkt.kind == jp.Kind.fatal_error;
        const was_locked = pkt.kind == jp.Kind.account_locked;
        // Unexpected unsolicited traffic while idle: drop it rather
        // than mistake it for a later response (nonce already moved).
        allocator.free(pkt.rawData);
        if (was_locked) {
            session_logged_in = false;
            session_mfa = false;
            dropConnection();
            return .locked;
        }
        if (was_fatal) {
            dropConnection();
            return .fatal;
        }
        return .none;
    }
    return .none;
}

pub fn ensureConnectedSilent(io: std.Io, allocator: std.mem.Allocator) !*ClientConn {
    if (g_conn) |c| return c;

    const pubkey = try ensureServerPubkey(io, allocator);

    // Resolve hostnames ourselves (`jnet.connectTo` takes a resolved
    // address; its text parser only accepts literals/localhost).
    const addr = std.Io.net.IpAddress.resolve(io, g_host, g_port) catch {
        return error.ConnectionLost;
    };

    var conn = jn.connectTo(io, allocator, addr, pubkey) catch {
        return error.ConnectionLost;
    };

    const cc = std.heap.page_allocator.create(ClientConn) catch {
        conn.deinit();
        return error.ConnectionLost;
    };
    cc.* = .{ .io = io, .conn = conn };
    cc.reader = std.Thread.spawn(.{}, ClientConn.readerMain, .{cc}) catch null;
    if (cc.reader == null) {
        // No reader thread: mark the producer done so reads fail fast
        // with ConnectionLost instead of hanging forever.
        cc.queue.finish(io);
    }

    g_conn = cc;
    session_dropped = false;
    server_features = 0;
    return cc;
}

/// Apply a pushed `settings_updated` packet: refresh the cached tier and
/// storage figures silently (the TUI picks them up on its next tick).
fn handleSettingsUpdated(resp: *const jp.Packet) void {
    if (resp.rawData.len >= 20) {
        user_tier = std.mem.readInt(u32, resp.rawData[0..4], .little);
        storage_usage = std.mem.readInt(u64, resp.rawData[4..12], .little);
        storage_limit = std.mem.readInt(u64, resp.rawData[12..20], .little);
    }
}

fn alreadyReported(e: anyerror) bool {
    return switch (e) {
        error.Cancelled,
        error.CreateAccountRejected,
        error.InvalidUsername,
        error.InvalidMasterKey,
        error.InvalidArgs,
        error.NotAuthed,
        error.InvalidShare,
        error.SharedReadOnly,
        error.InvalidDuration,
        => true,
        else => false,
    };
}

// ============================================================
// CLI argument parsing (TUI only)
// ============================================================

const CliOptions = struct {
    headless: bool = false,
    host: []const u8 = "127.0.0.1",
    /// The host was named on the command line (positional or `--host`):
    /// the published server address is not fetched.
    host_explicit: bool = false,
    port: u16 = jp.default_port,
    show_help: bool = false,
    show_version: bool = false,
};

fn printCliHelp(io: std.Io) void {
    const out = Io.File.stdout();
    const text =
        APP_NAME ++ " v" ++ VERSION ++ "\n\n" ++
        "Usage: " ++ APP_NAME ++ " [host] [port] [options]\n\n" ++
        "Arguments:\n" ++
        "  host               Server host (overrides the address fetched at\n" ++
        "                     startup from jcloud-server-data/server_ip.txt)\n" ++
        "  port               Server port (default " ++ "9000" ++ ")\n\n" ++
        "Options:\n" ++
        "  --host HOST        Server host (overrides the fetched address)\n" ++
        "  --port PORT        Server port\n" ++
        "  --headless         Render the login screen to stdout and exit\n" ++
        "                     (smoke test; no TTY needed)\n" ++
        "  --help             Show this help and exit\n" ++
        "  --version          Print version and exit\n\n" ++
        "Environment:\n" ++
        "  JCLOUD_SERVER_PUBKEY  pinned server Ed25519 public key: 64 hex chars,\n" ++
        "                        or a path to a file containing them\n";
    out.writeStreamingAll(io, text) catch {};
}

pub fn main(init: std.process.Init) void {
    runMain(init) catch |e| {
        if (!alreadyReported(e)) {
            var buf: [512]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "error: {s}\n", .{friendlyErrorName(e)}) catch "error\n";
            Io.File.stderr().writeStreamingAll(init.io, msg) catch {};
        }
        std.process.exit(1);
    };
}

fn runMain(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.arena.allocator();
    g_env = init.environ_map;

    // Socket writes raise SIGPIPE when the server has already
    // disconnected: ignore it so a dead server can never kill the
    // client mid-request. Windows has no SIGPIPE.
    if (builtin.os.tag != .windows) {
        const ign = posix.Sigaction{
            .handler = .{ .handler = @ptrFromInt(1) }, // SIG_IGN
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        posix.sigaction(posix.SIG.PIPE, &ign, null);
    }

    const args = try init.minimal.args.toSlice(allocator);

    var opts = CliOptions{};
    {
        var i: usize = 1;
        var positional: usize = 0;
        while (i < args.len) : (i += 1) {
            const a = args[i];
            if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
                opts.show_help = true;
            } else if (std.mem.eql(u8, a, "--version")) {
                opts.show_version = true;
            } else if (std.mem.eql(u8, a, "--headless")) {
                opts.headless = true;
            } else if (std.mem.eql(u8, a, "--host")) {
                i += 1;
                if (i >= args.len) {
                    return error.InvalidArgs;
                }
                opts.host = args[i];
                opts.host_explicit = true;
            } else if (std.mem.startsWith(u8, a, "--host=")) {
                opts.host = a["--host=".len..];
                opts.host_explicit = true;
            } else if (std.mem.eql(u8, a, "--port")) {
                i += 1;
                if (i >= args.len) {
                    return error.InvalidArgs;
                }
                opts.port = jvalidate.parsePort(args[i]) orelse return error.InvalidArgs;
            } else if (std.mem.startsWith(u8, a, "--port=")) {
                opts.port = jvalidate.parsePort(a["--port=".len..]) orelse return error.InvalidArgs;
            } else if (a.len > 0 and a[0] == '-') {
                return error.InvalidArgs;
            } else {
                if (positional == 0) {
                    opts.host = a;
                    opts.host_explicit = true;
                } else if (positional == 1) {
                    opts.port = jvalidate.parsePort(a) orelse return error.InvalidArgs;
                } else {
                    return error.InvalidArgs;
                }
                positional += 1;
            }
        }
    }

    if (opts.show_version) {
        const out = Io.File.stdout();
        out.writeStreamingAll(io, APP_NAME ++ " " ++ VERSION ++ "\n") catch {};
        return;
    }
    if (opts.show_help) {
        printCliHelp(io);
        return;
    }

    g_host = sanitize(allocator, opts.host) catch opts.host;
    if (!jvalidate.host(opts.host)) {
        return error.InvalidArgs;
    }
    g_port = opts.port;

    // Point at the published server address unless the command line
    // named a host (or this is an offline headless smoke run).
    if (!opts.host_explicit and !opts.headless) {
        _ = applyPublishedServerHost(io, allocator);
    }

    if (!opts.headless and !build_options.gui) {
        const tty_in = Io.File.stdin().isTty(io) catch false;
        const tty_out = Io.File.stdout().isTty(io) catch false;
        if (!tty_in or !tty_out) {
            Io.File.stderr().writeStreamingAll(io, "error: the TUI needs an interactive terminal (stdin and stdout must be a TTY).\n") catch {};
            return error.InvalidArgs;
        }
    }
    try client_tui.run(init, opts.headless);
}
