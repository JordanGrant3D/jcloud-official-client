//! jcloud client logic core.
//!
//! This single module contains all application logic shared by the GUI, TUI
//! and terminal-only clients: pinned connection management, local master-key
//! storage, protocol helpers, login/signup, file listing, upload/download,
//! deletion, sharing, account management, and self-updates. The front ends
//! (`gui_main.zig`, `tui_main.zig`, `terminal_main.zig` and the shared
//! presentation layer) only present this logic and never implement protocol,
//! crypto or file operations of their own.
//! Everything reusable it needs comes from the standalone packages in `libs/`
//! (jnet, jprotocol, jqueue, jvalidate/TypeHelper, jtotp).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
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

pub const VERSION = "1.0.6";
pub const APP_NAME = "jcloud-client";

/// Canonical build/asset name for this platform and front end:
/// `jcloud_<os>_<arch>_<gui|tui|terminal>`.
pub fn programName(comptime frontend: []const u8) []const u8 {
    const os_name = switch (builtin.os.tag) {
        .linux => "linux",
        .macos => "macOS",
        .windows => "windows",
        else => @tagName(builtin.os.tag),
    };
    const arch_name = switch (builtin.cpu.arch) {
        .x86_64 => "x86_64",
        .aarch64 => "arm64",
        else => @tagName(builtin.cpu.arch),
    };
    return std.fmt.comptimePrint("jcloud_{s}_{s}_{s}", .{ os_name, arch_name, frontend });
}

pub const MAX_USERNAME_LEN = jvalidate.MAX_USERNAME_LEN;
const TOTP_DIGITS = 6;

const SymmetricAead = crypto.aead.chacha_poly.ChaCha20Poly1305;

// ============================================================
// Session State
// ============================================================
// Transport crypto (the pinned-Ed25519 handshake, X25519 session keys,
// per-record encryption) lives entirely in jnetworking (`jnet`). What
// remains here is only ctx the UI layer needs.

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

// ============================================================
// Logging
// ============================================================

var log_mutex: std.Io.Mutex = .init;

fn logConfigDirBuf(buf: []u8) ?[]const u8 {
    if (g_env) |env| {
        if (env.get("JCLOUD_CONFIG_DIR")) |d| {
            if (d.len > 0 and d.len <= buf.len) {
                @memcpy(buf[0..d.len], d);
                return buf[0..d.len];
            }
        }
    }
    if (builtin.os.tag == .windows) {
        if (g_env) |env| {
            if (env.get("APPDATA")) |a| {
                const suffix = "\\jcloud";
                if (a.len + suffix.len <= buf.len) {
                    @memcpy(buf[0..a.len], a);
                    @memcpy(buf[a.len..][0..suffix.len], suffix);
                    return buf[0 .. a.len + suffix.len];
                }
            }
        }
    }
    if (g_env) |env| {
        if (env.get("XDG_CONFIG_HOME")) |x| {
            if (x.len > 0) {
                const suffix = "/jcloud";
                if (x.len + suffix.len <= buf.len) {
                    @memcpy(buf[0..x.len], x);
                    @memcpy(buf[x.len..][0..suffix.len], suffix);
                    return buf[0 .. x.len + suffix.len];
                }
            }
        }
    }
    if (g_env) |env| {
        if (env.get("HOME")) |home| {
            if (home.len > 0) {
                const suffix = "/.jcloud";
                if (home.len + suffix.len <= buf.len) {
                    @memcpy(buf[0..home.len], home);
                    @memcpy(buf[home.len..][0..suffix.len], suffix);
                    return buf[0 .. home.len + suffix.len];
                }
            }
        }
    }
    const fallback = ".jcloud";
    if (fallback.len <= buf.len) {
        @memcpy(buf[0..fallback.len], fallback);
        return buf[0..fallback.len];
    }
    return null;
}

fn logFilePath(buf: []u8) ?[]const u8 {
    const dir = logConfigDirBuf(buf) orelse return null;
    const name = if (builtin.os.tag == .windows) "\\jcloud-client.log" else "/jcloud-client.log";
    if (dir.len + name.len > buf.len) return null;
    @memcpy(buf[dir.len..][0..name.len], name);
    return buf[0 .. dir.len + name.len];
}

/// Append one line to the client logfile (best-effort; never fails caller).
pub fn logEvent(io: Io, comptime fmt: []const u8, args: anytype) void {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = logFilePath(&path_buf) orelse return;
    if (std.fs.path.dirname(path)) |dir| {
        std.Io.Dir.createDirAbsolute(io, dir, .default_dir) catch |e| switch (e) {
            error.PathAlreadyExists => {},
            else => {},
        };
    }

    var msg_buf: [4096]u8 = undefined;
    const ts = std.Io.Clock.real.now(io).toSeconds();
    const line = std.fmt.bufPrint(&msg_buf, "[{d}] " ++ fmt ++ "\n", .{ts} ++ args) catch return;

    log_mutex.lockUncancelable(io);
    defer log_mutex.unlock(io);

    const file = std.Io.Dir.openFileAbsolute(io, path, .{ .mode = .read_write }) catch blk: {
        break :blk std.Io.Dir.createFileAbsolute(io, path, .{ .truncate = false }) catch return;
    };
    defer file.close(io);
    const end = file.length(io) catch return;
    file.writePositionalAll(io, line, end) catch return;
}

/// Log a server response that represents an error/rejection.
pub fn logServerError(io: Io, context: []const u8, resp: jp.Packet) void {
    logEvent(io, "server error: {s}: kind={s} payload_len={d}", .{ context, @tagName(resp.kind), resp.rawData.len });
}

/// Log a server error with an extra message.
pub fn logServerErrorMsg(io: Io, context: []const u8, msg: []const u8) void {
    logEvent(io, "server error: {s}: {s}", .{ context, msg });
}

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
    switch (resp.kind) {
        .failure, .fatal_error, .account_locked, .otp_timeout => {
            logEvent(io, "server error: request={s} response={s} payload_len={d}", .{ @tagName(kind), @tagName(resp.kind), resp.rawData.len });
        },
        else => {},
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
    if (resp.kind == .failure) {
        logServerError(io, "share_key", resp);
        return error.ServerRejected;
    }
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
    const ctx = fetchFileState(conn, allocator, io, server_name) catch |e| {
        if (isConnectionError(e)) return e;
        return false;
    };
    return ctx == .owned_plaintext;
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
    // Forget in-memory ctx so the next call has to load from disk.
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
    switch (resp.kind) {
        .failure, .fatal_error, .account_locked, .otp_timeout => {
            logEvent(io, "server error: request={s} response={s} payload_len={d}", .{ @tagName(kind), @tagName(resp.kind), resp.rawData.len });
        },
        else => {},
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
    if (first.kind == .failure) {
        logServerError(io, "req_data", first);
        return error.ServerRejected;
    }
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
// ctx is per-connection, so the user simply logs in again.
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

/// Close the current connection (if any) and forget the auth ctx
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
            logEvent(io, "server error: push_read_failed err={s}", .{@errorName(e)});
            dropConnection();
            return .fatal;
        };
        if (pkt.kind == jp.Kind.settings_updated) {
            handleSettingsUpdated(&pkt);
            allocator.free(pkt.rawData);
            logEvent(io, "event: push settings_updated", .{});
            return .settings;
        }
        const was_fatal = pkt.kind == jp.Kind.fatal_error;
        const was_locked = pkt.kind == jp.Kind.account_locked;
        const kind_name = @tagName(pkt.kind);
        // Unexpected unsolicited traffic while idle: drop it rather
        // than mistake it for a later response (nonce already moved).
        allocator.free(pkt.rawData);
        if (was_locked) {
            logEvent(io, "server error: push kind={s} (account locked)", .{kind_name});
            session_logged_in = false;
            session_mfa = false;
            dropConnection();
            return .locked;
        }
        if (was_fatal) {
            logEvent(io, "server error: push kind={s}", .{kind_name});
            dropConnection();
            return .fatal;
        }
        logEvent(io, "event: unexpected_push kind={s}", .{kind_name});
        return .none;
    }
    return .none;
}

pub fn ensureConnectedSilent(io: std.Io, allocator: std.mem.Allocator) !*ClientConn {
    if (g_conn) |c| return c;

    logEvent(io, "event: connect_start host={s} port={d}", .{ g_host, g_port });
    const pubkey = try ensureServerPubkey(io, allocator);

    // Resolve hostnames ourselves (`jnet.connectTo` takes a resolved
    // address; its text parser only accepts literals/localhost).
    const addr = std.Io.net.IpAddress.resolve(io, g_host, g_port) catch {
        logEvent(io, "event: connect_failed host={s} port={d} err=resolve", .{ g_host, g_port });
        return error.ConnectionLost;
    };

    var conn = jn.connectTo(io, allocator, addr, pubkey) catch {
        logEvent(io, "event: connect_failed host={s} port={d} err=connect", .{ g_host, g_port });
        return error.ConnectionLost;
    };

    const cc = std.heap.page_allocator.create(ClientConn) catch {
        conn.deinit();
        logEvent(io, "event: connect_failed host={s} port={d} err=alloc", .{ g_host, g_port });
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
    logEvent(io, "event: connect_ok host={s} port={d}", .{ g_host, g_port });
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

pub fn alreadyReported(e: anyerror) bool {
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

// ===========================================================================
// Jobs: silent background operations
// ===========================================================================
pub const JobContext = struct {
    alloc: std.mem.Allocator,
    io: Io,
    prog_done: *std.atomic.Value(u64),
    prog_total: *std.atomic.Value(u64),
};

pub const JobKind = enum { login, create1, create2, refresh, upload, download, delete, delete_account, share, share_list, share_revoke };

pub fn jobLabel(kind: JobKind) []const u8 {
    return switch (kind) {
        .login => "Logging in",
        .create1 => "Creating account",
        .create2 => "Verifying OTP",
        .refresh => "Refreshing files",
        .upload => "Uploading",
        .download => "Downloading",
        .delete => "Deleting",
        .delete_account => "Deleting account",
        .share => "Sharing",
        .share_list => "Loading shares",
        .share_revoke => "Revoking share",
    };
}

/// Errors with phrasing better than the generic friendly names.
pub const OpError = error{
    DuplicateOrStorage,
    ServerRejected,
    NoSuchFile,
    AccountDeleted,
    SharedReadOnly,
    LegacySharedFile,
};

pub fn opErrorText(e: anyerror) ?[]const u8 {
    if (e == error.DuplicateOrStorage) {
        return "Server rejected the upload (not enough storage space, or a file with that name already exists on the server).";
    }
    if (e == error.ServerRejected) return "Server rejected the request.";
    if (e == error.NoSuchFile) return "The server has no file with that name.";
    if (e == error.AccountDeleted) {
        return "OTP verification failed. No account was created; start again with a new signup.";
    }
    if (e == error.SharedReadOnly) {
        return "That file is shared with you read-only; only its owner can change its contents.";
    }
    if (e == error.LegacySharedFile) {
        return "That file was uploaded by an older jcloud client and cannot be safely overwritten. Ask its owner to delete and re-upload it before writing.";
    }
    return null;
}

pub const FileEntry = struct {
    /// Decrypted (plaintext) name, or the encrypted name when it
    /// could not be decrypted (e.g. wrong master key). For shared
    /// files this is the name sealed for us by the owner.
    plain: []const u8,
    /// Encrypted server-side blob name.
    server_name: []const u8,
    size: ?u64 = null,
    /// Owning account's username for a file shared TO us; empty
    /// (static) for our own files.
    owner: []const u8 = &.{},
    /// True when this file belongs to another account.
    shared: bool = false,
    /// The grant TO us (meaningful only when `shared`).
    grant_write_access: bool = false,
    grant_expires_at_s: i64 = 0,
};

pub fn freeFiles(alloc: std.mem.Allocator, files: []FileEntry) void {
    for (files) |*f| {
        alloc.free(f.plain);
        alloc.free(f.server_name);
        if (f.owner.len > 0) alloc.free(f.owner);
    }
    alloc.free(files);
}

pub const JobParams = struct {
    kind: JobKind,
    username: []const u8 = "",
    otp: []const u8 = "",
    /// Upload: expanded absolute local path. Download: expanded
    /// absolute destination path.
    local_path: []const u8 = "",
    /// Upload: remote name ("" = use the local basename).
    remote_name: []const u8 = "",
    /// Download/delete: encrypted server-side name.
    server_name: []const u8 = "",
    /// Download/delete: plaintext name, for messages.
    plain_name: []const u8 = "",
    pending_master: [MasterKey]u8 = undefined,
    has_pending_master: bool = false,
    manual: bool = false,
    /// Share jobs: the recipient (share) / grantee (revoke) account.
    share_account: []const u8 = "",
    share_write_access: bool = false,
    share_expires_at_s: i64 = 0,
};

pub fn freeParams(alloc: std.mem.Allocator, p: JobParams) void {
    alloc.free(p.username);
    alloc.free(p.otp);
    alloc.free(p.local_path);
    alloc.free(p.remote_name);
    alloc.free(p.server_name);
    alloc.free(p.plain_name);
    alloc.free(p.share_account);
    if (p.has_pending_master) {
        var copy = p;
        std.crypto.secureZero(u8, @volatileCast(copy.pending_master[0..]));
    }
}

pub const JobResult = struct {
    kind: JobKind,
    ok: bool = false,
    err: ?anyerror = null,
    message: []const u8 = "",
    username: []const u8 = "",
    tier: u32 = 0,
    usage: u64 = 0,
    limit: u64 = 0,
    files: []FileEntry = &.{},
    /// create1: freshly generated master key (kept in memory only
    /// until the OTP check passes).
    pending_master: [MasterKey]u8 = undefined,
    has_pending_master: bool = false,
    create_account_deleted: bool = false,
    otp_secret_b58: []const u8 = "",
    otp_id: []const u8 = "",
    master_b58: []const u8 = "",
    uploaded_remote: []const u8 = "",
    uploaded_size: u64 = 0,
    downloaded_path: []const u8 = "",
    plain_name: []const u8 = "",
    /// refresh: the user pressed 'r' (show a confirmation message).
    manual: bool = false,
    /// share_list: grants for the file on the share screen.
    shares: []ShareEntry = &.{},
};

pub fn freeResult(alloc: std.mem.Allocator, r: *JobResult) void {
    alloc.free(r.message);
    alloc.free(r.username);
    freeFiles(alloc, r.files);
    alloc.free(r.otp_secret_b58);
    alloc.free(r.otp_id);
    alloc.free(r.master_b58);
    alloc.free(r.uploaded_remote);
    alloc.free(r.downloaded_path);
    alloc.free(r.plain_name);
    freeShareEntries(alloc, r.shares);
    const had_pending = r.has_pending_master;
    const kind = r.kind;
    if (had_pending) {
        std.crypto.secureZero(u8, @volatileCast(r.pending_master[0..]));
    }
    r.* = .{ .kind = kind };
}

fn errResult(alloc: std.mem.Allocator, kind: JobKind, ctx: []const u8, e: anyerror) JobResult {
    const msg: []const u8 = if (opErrorText(e)) |t|
        (alloc.dupe(u8, t) catch "")
    else
        (std.fmt.allocPrint(alloc, "{s}: {s}", .{ ctx, friendlyErrorName(e) }) catch "");
    return .{ .kind = kind, .ok = false, .err = e, .message = msg };
}

// -- queued-at-capacity handling (core request helper) --------------

fn waitForSlot(ctx: *JobContext, conn: *ClientConn) !void {
    var waited: u32 = 0;
    while (waited < 120) : (waited += 1) {
        ctx.prog_total.store(120, .release);
        ctx.prog_done.store(waited, .release);
        ctx.io.sleep(.fromMilliseconds(500), .awake) catch {};
        try sendPacket(conn, ctx.alloc, .queue_ping, &.{});
        const resp = try recvPacket(conn, ctx.alloc, ctx.io, READ_TIMEOUT_MS);
        defer ctx.alloc.free(resp.rawData);
        if (resp.kind == .success) return;
        if (resp.kind == .queued) continue;
        return error.Protocol;
    }
    return error.ReadTimeout;
}

/// Send a one-shot request and read its response, transparently
/// waiting out a `queued` (at-capacity) reply and re-sending, exactly
/// like the core request helper.
fn requestResponse(ctx: *JobContext, conn: *ClientConn, kind: jp.Kind, payload: []const u8) !jp.Packet {
    try sendPacket(conn, ctx.alloc, kind, payload);
    var resp = try recvPacket(conn, ctx.alloc, ctx.io, READ_TIMEOUT_MS);
    while (resp.kind == .queued) {
        ctx.alloc.free(resp.rawData);
        try waitForSlot(ctx, conn);
        try sendPacket(conn, ctx.alloc, kind, payload);
        resp = try recvPacket(conn, ctx.alloc, ctx.io, READ_TIMEOUT_MS);
    }
    switch (resp.kind) {
        .failure, .fatal_error, .account_locked, .otp_timeout => {
            logEvent(ctx.io, "server error: request={s} response={s} payload_len={d}", .{ @tagName(kind), @tagName(resp.kind), resp.rawData.len });
        },
        else => {},
    }
    return resp;
}

// -- individual operations (all silent; progress via ctx atomics) -

fn doLogin(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const io = ctx.io;
    logEvent(io, "event: login_start user={s}", .{p.username});
    const conn = ensureConnectedSilent(io, alloc) catch |e| {
        logEvent(io, "event: login_connect_failed user={s} err={s}", .{ p.username, @errorName(e) });
        return errResult(alloc, .login, "Could not connect to the server", e);
    };
    const payload = std.fmt.allocPrint(alloc, "{s}\n{s}", .{ p.username, p.otp }) catch |e| {
        return errResult(alloc, .login, "Login failed", e);
    };
    defer alloc.free(payload);
    const resp = requestResponse(ctx, conn, .login, payload) catch |e| {
        logEvent(io, "event: login_request_failed user={s} err={s}", .{ p.username, @errorName(e) });
        return errResult(alloc, .login, "Login failed", e);
    };
    defer alloc.free(resp.rawData);
    switch (resp.kind) {
        .success => {
            const tier = applyAuthSuccessPayload(resp.rawData);
            session_logged_in = true;
            session_mfa = true;
            user_tier = tier;
            rememberSessionUser(p.username);
            logEvent(io, "event: login_ok user={s} tier={d}", .{ p.username, tier });
            // Publish the share public key derived from the master
            // key so other accounts can share files TO this one
            // (best-effort: login success does not depend on it, and
            // it is skipped on legacy servers without sharing).
            publishShareKeyBestEffort(conn, alloc, io);
            return .{
                .kind = .login,
                .ok = true,
                .tier = tier,
                .username = alloc.dupe(u8, p.username) catch "",
            };
        },
        .failure => {
            logServerError(io, "login", resp);
            return .{
                .kind = .login,
                .ok = false,
                .message = alloc.dupe(u8, "Login failed: incorrect username or OTP code.") catch "",
            };
        },
        .account_locked => {
            logServerError(io, "login(account_locked)", resp);
            return .{
                .kind = .login,
                .ok = false,
                .message = alloc.dupe(u8, "This account is locked by admin. Contact the administrator.") catch "",
            };
        },
        .otp_timeout => {
            var mins: u64 = 0;
            if (resp.rawData.len >= 8) {
                const rem_ms = std.mem.readInt(u64, resp.rawData[0..8], .little);
                mins = (rem_ms + 59_999) / 60_000;
            }
            logServerError(io, "login(otp_timeout)", resp);
            return .{
                .kind = .login,
                .ok = false,
                .message = std.fmt.allocPrint(alloc, "Login refused: too many failed OTP attempts. Try again in ~{d} min.", .{mins}) catch "",
            };
        },
        else => {
            logServerError(io, "login(unexpected)", resp);
            return errResult(alloc, .login, "Login failed", error.Protocol);
        },
    }
}

fn doCreate1(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const io = ctx.io;
    const conn = ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .create1, "Could not connect to the server", e);
    };

    var master_key: [MasterKey]u8 = undefined;
    io.randomSecure(&master_key) catch |e| {
        return errResult(alloc, .create1, "Create account failed", e);
    };
    defer std.crypto.secureZero(u8, @volatileCast(master_key[0..]));

    // Pre-flight: is the username free? If not, stop here — no
    // secret is issued and the user does not continue.
    {
        const resp = requestResponse(ctx, conn, .username_check, p.username) catch |e| {
            return errResult(alloc, .create1, "Create account failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind == .failure) {
            return .{
                .kind = .create1,
                .ok = false,
                .message = std.fmt.allocPrint(alloc, "Username '{s}' is already taken. Pick another name.", .{p.username}) catch "",
            };
        }
        if (resp.kind != .success) return errResult(alloc, .create1, "Create account failed", error.Protocol);
    }

    // Ask the server to issue the OTP secret. Still no account:
    // the server remembers it on this connection; create_account
    // is only sent after the code is filled in.
    var secret_b58: []const u8 = "";
    {
        const resp = requestResponse(ctx, conn, .signup_secret, p.username) catch |e| {
            return errResult(alloc, .create1, "Create account failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind == .failure) {
            logServerError(io, "signup_secret", resp);
            return .{
                .kind = .create1,
                .ok = false,
                .message = alloc.dupe(u8, "Create account failed: that username may have just been taken, or the server rejected it.") catch "",
            };
        }
        if (resp.kind != .totp_secret) {
            logServerError(io, "signup_secret(unexpected)", resp);
            return errResult(alloc, .create1, "Create account failed", error.Protocol);
        }
        // Base58 secret (a trailing `\nid` is tolerated for shape
        // compatibility, but the deferred secret has no account yet).
        var shown = resp.rawData;
        if (std.mem.lastIndexOfScalar(u8, resp.rawData, '\n')) |nl| {
            shown = resp.rawData[0..nl];
        }
        secret_b58 = alloc.dupe(u8, shown) catch "";
    }

    return .{
        .kind = .create1,
        .ok = true,
        .username = alloc.dupe(u8, p.username) catch "",
        .pending_master = master_key,
        .has_pending_master = true,
        .otp_secret_b58 = secret_b58,
    };
}

fn doCreate2(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const io = ctx.io;
    var res: JobResult = .{ .kind = .create2 };
    res.pending_master = p.pending_master;
    res.has_pending_master = p.has_pending_master;
    res.username = alloc.dupe(u8, p.username) catch "";

    const conn = ensureConnectedSilent(io, alloc) catch |e| {
        res.err = e;
        res.message = std.fmt.allocPrint(alloc, "Verification failed: {s}", .{friendlyErrorName(e)}) catch "";
        return res;
    };
    // The create_account command is sent only now that the OTP code
    // has been filled in: payload `username\n<code>`. The server
    // verifies the code against the in-memory signup secret and only
    // persists the account if it matches.
    const payload = std.fmt.allocPrint(alloc, "{s}\n{s}", .{ p.username, p.otp }) catch |e| {
        res.err = e;
        res.message = std.fmt.allocPrint(alloc, "Verification failed: {s}", .{friendlyErrorName(e)}) catch "";
        return res;
    };
    defer alloc.free(payload);
    const resp = requestResponse(ctx, conn, .create_account, payload) catch |e| {
        res.err = e;
        res.message = std.fmt.allocPrint(alloc, "Verification failed: {s}", .{friendlyErrorName(e)}) catch "";
        return res;
    };
    defer alloc.free(resp.rawData);

    switch (resp.kind) {
        .success => {
            res.tier = applyAuthSuccessPayload(resp.rawData);
            persistMasterKey(io, alloc, p.pending_master) catch |e| {
                res.err = e;
                res.message = std.fmt.allocPrint(alloc, "Account created, but saving the master key on this device failed: {s}", .{friendlyErrorName(e)}) catch "";
                return res;
            };
            session_logged_in = true;
            session_mfa = true;
            user_tier = res.tier;
            rememberSessionUser(p.username);
            // Publish the new account's share public key (best-effort,
            // skipped on legacy servers without sharing).
            publishShareKeyBestEffort(conn, alloc, io);
            res.ok = true;
            res.has_pending_master = false;
            std.crypto.secureZero(u8, @volatileCast(res.pending_master[0..]));
            res.master_b58 = jp.base58Encode(alloc, &p.pending_master) catch "";
            return res;
        },
        .failure, .otp_timeout => {
            // Wrong code (or no signup secret): no account was
            // created and nothing was written to the server DB.
            // Nothing was saved on this device either (the in-memory
            // master key was never persisted).
            res.err = error.AccountDeleted;
            res.create_account_deleted = true;
            res.has_pending_master = false;
            std.crypto.secureZero(u8, @volatileCast(res.pending_master[0..]));
            res.message = alloc.dupe(u8, "OTP verification failed. No account was created — sign up again to retry.") catch "";
            return res;
        },
        else => {
            logServerError(io, "create_account(unexpected)", resp);
            res.err = error.Protocol;
            res.message = std.fmt.allocPrint(alloc, "Verification failed: unexpected server response ({s}).", .{@tagName(resp.kind)}) catch "";
            return res;
        },
    }
}

fn fileLessThan(_: void, a: FileEntry, b: FileEntry) bool {
    const ord = std.mem.order(u8, a.plain, b.plain);
    if (ord != .eq) return ord == .lt;
    return std.mem.order(u8, a.server_name, b.server_name) == .lt;
}

fn doRefresh(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const io = ctx.io;
    const conn = ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .refresh, "Refresh failed", e);
    };
    const master_key = masterKey() catch |e| {
        return errResult(alloc, .refresh, "Refresh failed", e);
    };

    var res: JobResult = .{ .kind = .refresh, .ok = true, .manual = p.manual };

    // Tier / usage / limit.
    {
        var resp = requestResponse(ctx, conn, .tier_info, &.{}) catch |e| {
            return errResult(alloc, .refresh, "Refresh failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind != .success) {
            logServerError(io, "tier_info", resp);
            return errResult(alloc, .refresh, "Refresh failed", error.Protocol);
        }
        if (resp.rawData.len < 20) return errResult(alloc, .refresh, "Refresh failed", error.Protocol);
        res.tier = std.mem.readInt(u32, resp.rawData[0..4], .little);
        res.usage = std.mem.readInt(u64, resp.rawData[4..12], .little);
        res.limit = std.mem.readInt(u64, resp.rawData[12..20], .little);
    }

    // File list (encrypted names -> decrypted locally).
    var entries = std.ArrayList(FileEntry).empty;
    // Frees whatever is still in the list at exit; after
    // toOwnedSlice below the list is empty (ownership moved out).
    defer {
        for (entries.items) |f| {
            alloc.free(f.plain);
            alloc.free(f.server_name);
        }
        entries.deinit(alloc);
    }
    {
        const resp = requestResponse(ctx, conn, .list, &.{}) catch |e| {
            return errResult(alloc, .refresh, "Refresh failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind == .failure) {
            logServerError(io, "list", resp);
            return errResult(alloc, .refresh, "Refresh failed", error.ServerRejected);
        }
        if (resp.kind != .list_response) {
            logServerError(io, "list(unexpected)", resp);
            return errResult(alloc, .refresh, "Refresh failed", error.Protocol);
        }
        var it = std.mem.splitScalar(u8, resp.rawData, '\n');
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const parsed = jp.ListEntry.parse(line) orelse continue;
            const server_owned = alloc.dupe(u8, parsed.server_name) catch continue;
            // Encrypted names are stored in the global names map; a
            // shared placeholder has none (its plaintext name is
            // filled in from share_shared_list below), and legacy
            // single-field lines fall back to the raw line.
            const enc_name = if (parsed.encrypted_name.len > 0)
                parsed.encrypted_name
            else
                parsed.server_name;
            const plain_owned: []const u8 = blk: {
                if (Blob.getBlobName(alloc, master_key, enc_name)) |pt| {
                    break :blk pt;
                } else |_| {
                    break :blk alloc.dupe(u8, enc_name) catch {
                        alloc.free(server_owned);
                        continue;
                    };
                }
            };
            entries.append(alloc, .{ .plain = plain_owned, .server_name = server_owned }) catch {
                alloc.free(plain_owned);
                alloc.free(server_owned);
                continue;
            };
        }
    }
    // Files shared TO me: unwrap the plaintext name sealed for my
    // share key so shared files list under their real names.
    {
        const shared_entries: []ShareEntry = fetchSharedList(conn, alloc, io) catch &.{};
        defer freeShareEntries(alloc, shared_entries);
        for (shared_entries) |se| {
            // Shared files also appear in `list` under their opaque
            // server names, so the `list` pass above has already
            // added a placeholder row for them. Replace that row
            // once the sealed plaintext name unwraps instead of
            // skipping it (which left the long server id showing).
            var plain_owned: []u8 = alloc.dupe(u8, se.server_name) catch continue;
            var owner_owned: []const u8 = &.{};
            if (materialFromEntry(conn, alloc, io, se)) |mat| {
                var m = mat;
                alloc.free(plain_owned);
                plain_owned = m.plain_name;
                m.plain_name = &.{};
                owner_owned = alloc.dupe(u8, se.other) catch &.{};
                freeSharedMaterial(alloc, &m);
            }
            var existing_idx: ?usize = null;
            for (entries.items, 0..) |own, i| {
                if (std.mem.eql(u8, own.server_name, se.server_name)) {
                    existing_idx = i;
                    break;
                }
            }
            if (existing_idx) |idx| {
                const own = &entries.items[idx];
                alloc.free(own.plain);
                if (own.owner.len > 0) alloc.free(own.owner);
                own.plain = plain_owned;
                own.owner = owner_owned;
                own.shared = true;
                own.grant_write_access = se.grant.write_access;
                own.grant_expires_at_s = se.grant.expires_at_s;
                continue;
            }
            const server_owned = alloc.dupe(u8, se.server_name) catch {
                alloc.free(plain_owned);
                if (owner_owned.len > 0) alloc.free(owner_owned);
                continue;
            };
            entries.append(alloc, .{
                .plain = plain_owned,
                .server_name = server_owned,
                .owner = owner_owned,
                .shared = true,
                .grant_write_access = se.grant.write_access,
                .grant_expires_at_s = se.grant.expires_at_s,
            }) catch {
                alloc.free(plain_owned);
                alloc.free(server_owned);
                if (owner_owned.len > 0) alloc.free(owner_owned);
                continue;
            };
        }
    }
    const owned = entries.toOwnedSlice(alloc) catch |e| {
        return errResult(alloc, .refresh, "Refresh failed", e);
    };
    std.mem.sort(FileEntry, owned, {}, fileLessThan);
    res.files = owned;

    // Sizes (best effort per file; a refusal just leaves "…").
    ctx.prog_total.store(@intCast(owned.len), .release);
    ctx.prog_done.store(0, .release);
    for (owned, 0..) |*entry, i| {
        if (requestResponse(ctx, conn, .get_size, entry.server_name)) |resp| {
            defer alloc.free(resp.rawData);
            if (resp.kind == .get_size_response and resp.rawData.len == 8) {
                entry.size = std.mem.readInt(u64, resp.rawData[0..8], .little);
            }
        } else |e| {
            if (isConnectionError(e)) {
                var bad = errResult(alloc, .refresh, "Refresh failed", e);
                freeFiles(alloc, res.files);
                bad.files = &.{};
                return bad;
            }
        }
        ctx.prog_done.store(@intCast(i + 1), .release);
    }
    ctx.prog_total.store(0, .release);
    ctx.prog_done.store(0, .release);
    return res;
}

fn uploadInner(ctx: *JobContext, p: JobParams) !struct { remote: []const u8, size: u64 } {
    const alloc = ctx.alloc;
    const io = ctx.io;

    if (!session_mfa) return error.NotAuthed;

    var file = try std.Io.Dir.openFileAbsolute(io, p.local_path, .{});
    defer file.close(io);
    const plain_size: u64 = (try file.stat(io)).size;
    if (plain_size > std.math.maxInt(u64) - jp.FILE_OVERHEAD) return error.FileTooLarge;

    const master_key = try masterKey();
    const data_name: []const u8 = if (p.remote_name.len > 0)
        p.remote_name
    else
        std.fs.path.basename(p.local_path);
    if (!jvalidate.blobName(data_name)) return error.InvalidName;

    // Shared-write replace (see the upload path): a writable share is
    // plaintext on the server, so upload the new bytes as-is to the
    // owner's manifest entry. The free-tier check applies only to
    // own uploads.
    const conn = try ensureConnectedSilent(io, alloc);
    var shared_mat: ?SharedMaterial = findSharedByPlainName(conn, alloc, io, data_name) catch null;
    defer if (shared_mat) |*m| freeSharedMaterial(alloc, m);
    if (shared_mat) |*m| {
        if (!m.grant.allowsWrite(nowSeconds(io))) return error.SharedReadOnly;
        ctx.prog_total.store(plain_size, .release);
        ctx.prog_done.store(0, .release);
        uploadPlainFileToServer(conn, alloc, io, p.local_path, plain_size, m.server_name) catch |e| {
            ctx.prog_total.store(0, .release);
            ctx.prog_done.store(0, .release);
            return e;
        };
        ctx.prog_total.store(0, .release);
        ctx.prog_done.store(0, .release);
        const shared_sidecar = try std.mem.concat(alloc, u8, &.{ p.local_path, ".jcloud-name" });
        defer alloc.free(shared_sidecar);
        Blob.writeFileAbsolute(io, shared_sidecar, m.server_name) catch {};
        return .{ .remote = try alloc.dupe(u8, data_name), .size = plain_size };
    }
    if (user_tier == 0) return error.ServerRejected;

    var file_id: [jp.FILE_KEY_LEN]u8 = undefined;
    try io.randomSecure(&file_id);
    defer std.crypto.secureZero(u8, @volatileCast(file_id[0..]));
    var file_nonce: [jp.FILE_NONCE_LEN]u8 = undefined;
    try io.randomSecure(&file_nonce);
    defer std.crypto.secureZero(u8, @volatileCast(file_nonce[0..]));

    const encrypted_name = try Blob.makeEncryptedName(alloc, master_key, data_name);
    defer alloc.free(encrypted_name);

    // Match an existing own file by its deterministic encrypted name
    // (the visible server name is a random id now). This finds an own
    // plaintext file to replace in place without duplicating, and
    // reproduces the old duplicate-name rejection for encrypted files.
    var existing_server_name: ?[]u8 = null;
    defer if (existing_server_name) |s| alloc.free(s);
    {
        const listed = try fetchFileList(conn, alloc, io);
        defer freeListedFiles(alloc, listed);
        for (listed) |entry| {
            if (entry.encrypted_name.len == 0) continue;
            if (std.mem.eql(u8, entry.encrypted_name, encrypted_name)) {
                existing_server_name = try alloc.dupe(u8, entry.server_name);
                break;
            }
        }
    }
    // Owner updating a currently shared (or plaintext) file: replace
    // its bytes in place, preserving every live grant.
    if (existing_server_name) |sid| {
        if (!(try isOwnPlaintextFile(conn, alloc, io, sid))) {
            return error.DuplicateOrStorage;
        }
        ctx.prog_total.store(plain_size, .release);
        ctx.prog_done.store(0, .release);
        uploadPlainFileToServer(conn, alloc, io, p.local_path, plain_size, sid) catch |e| {
            ctx.prog_total.store(0, .release);
            ctx.prog_done.store(0, .release);
            return e;
        };
        ctx.prog_total.store(0, .release);
        ctx.prog_done.store(0, .release);
        const own_sidecar = try std.mem.concat(alloc, u8, &.{ p.local_path, ".jcloud-name" });
        defer alloc.free(own_sidecar);
        Blob.writeFileAbsolute(io, own_sidecar, sid) catch {};
        return .{ .remote = try alloc.dupe(u8, data_name), .size = plain_size };
    }

    var encryptor = jp.FileEncryptor.init(master_key, file_id, file_nonce);
    const encrypted_len: u64 = plain_size + jp.FILE_OVERHEAD;
    const packet_size = try Blob.optimalPacketSize(alloc, @intCast(encrypted_len));

    const server_name = try Blob.makeServerName(alloc, io);
    defer alloc.free(server_name);
    const header = try jp.encodeUploadHeader(alloc, encrypted_len, @intCast(packet_size), server_name, encrypted_name);
    defer alloc.free(header);

    // Phase 1: storage/duplicate check before any data is sent.
    try sendPacket(conn, alloc, .send_data, header);
    var resp = try recvPacket(conn, alloc, io, READ_TIMEOUT_MS);
    while (resp.kind == .queued) {
        alloc.free(resp.rawData);
        try waitForSlot(ctx, conn);
        try sendPacket(conn, alloc, .send_data, header);
        resp = try recvPacket(conn, alloc, io, READ_TIMEOUT_MS);
    }
    defer alloc.free(resp.rawData);
    if (resp.kind == .failure) return error.DuplicateOrStorage;
    if (resp.kind != .success) return error.Protocol;

    // Phase 2: stream header || ciphertext || tag, packet by packet.
    const plain_buf = try alloc.alloc(u8, packet_size);
    defer {
        std.crypto.secureZero(u8, @volatileCast(plain_buf));
        alloc.free(plain_buf);
    }
    const ct_buf = try alloc.alloc(u8, packet_size + 16);
    defer {
        std.crypto.secureZero(u8, @volatileCast(ct_buf));
        alloc.free(ct_buf);
    }
    const pkt_buf = try alloc.alloc(u8, packet_size);
    defer alloc.free(pkt_buf);
    var packetizer = Packetizer{ .buf = pkt_buf };
    try packetizer.push(conn, alloc, &encryptor.header);

    ctx.prog_total.store(plain_size, .release);
    ctx.prog_done.store(0, .release);
    var offset: u64 = 0;
    while (offset < plain_size) {
        const want: usize = @intCast(@min(@as(u64, @intCast(packet_size)), plain_size - offset));
        const n = try file.readPositionalAll(io, plain_buf[0..want], offset);
        if (n == 0) return error.FileChangedDuringTransfer;
        const ct_n = encryptor.encrypt(ct_buf, plain_buf[0..n]);
        try packetizer.push(conn, alloc, ct_buf[0..ct_n]);
        offset += n;
        ctx.prog_done.store(offset, .release);
    }
    var tag: [jp.FILE_TAG_LEN]u8 = undefined;
    var tail_buf: [jp.FILE_TAG_LEN]u8 = undefined;
    const tail_n = encryptor.finish(&tail_buf, &tag);
    try packetizer.push(conn, alloc, tail_buf[0..tail_n]);
    try packetizer.push(conn, alloc, &tag);
    try packetizer.flush(conn, alloc);
    ctx.prog_total.store(0, .release);
    ctx.prog_done.store(0, .release);

    const done = try recvPacket(conn, alloc, io, READ_TIMEOUT_MS);
    defer alloc.free(done.rawData);
    if (done.kind == .failure) return error.ServerRejected;
    if (done.kind != .success) return error.Protocol;

    // Sidecar: remember the server id.
    const sidecar = try std.mem.concat(alloc, u8, &.{ p.local_path, ".jcloud-name" });
    defer alloc.free(sidecar);
    Blob.writeFileAbsolute(io, sidecar, server_name) catch {};

    return .{ .remote = try alloc.dupe(u8, data_name), .size = plain_size };
}

fn doUpload(ctx: *JobContext, p: JobParams) JobResult {
    const up = uploadInner(ctx, p) catch |e| {
        return errResult(ctx.alloc, .upload, "Upload failed", e);
    };
    return .{
        .kind = .upload,
        .ok = true,
        .uploaded_remote = up.remote,
        .uploaded_size = up.size,
    };
}

fn downloadInner(ctx: *JobContext, p: JobParams) !void {
    const alloc = ctx.alloc;
    const io = ctx.io;

    if (!session_mfa) return error.NotAuthed;

    const master_key = try masterKey();
    const packet_size = try Blob.optimalPacketSize(alloc, std.math.maxInt(u32));

    const req = try alloc.alloc(u8, 4 + 1 + p.server_name.len);
    defer alloc.free(req);
    std.mem.writeInt(u32, req[0..4], @intCast(packet_size), .little);
    req[4] = '\n';
    @memcpy(req[5..], p.server_name);

    const conn = try ensureConnectedSilent(io, alloc);

    try sendPacket(conn, alloc, .req_data, req);
    var first = try recvPacket(conn, alloc, io, READ_TIMEOUT_MS);
    while (first.kind == .queued) {
        alloc.free(first.rawData);
        try waitForSlot(ctx, conn);
        try sendPacket(conn, alloc, .req_data, req);
        first = try recvPacket(conn, alloc, io, READ_TIMEOUT_MS);
    }
    defer alloc.free(first.rawData);
    // `first` may already be data_plain/data_size/data/success/failure;
    // hand it to the receive loop by processing it as the first chunk.
    if (first.kind == .failure) return error.NoSuchFile;
    if (first.kind != .data_plain and first.kind != .data_size and
        first.kind != .data and first.kind != .success)
    {
        return error.Protocol;
    }

    // Create the destination directory if needed (friendly default
    // is ~/Downloads/<name>), then stream to a temp file next to it.
    if (std.fs.path.dirname(p.local_path)) |parent| {
        std.Io.Dir.cwd().createDirPath(io, parent) catch {};
    }
    var rnd: [8]u8 = undefined;
    try io.randomSecure(&rnd);
    const tmp_path = try std.fmt.allocPrint(alloc, "{s}.jcloud-part-{x}", .{ p.local_path, rnd });
    defer alloc.free(tmp_path);

    var tmp_file = try std.Io.Dir.createFileAbsolute(io, tmp_path, .{ .truncate = true });
    var tmp_open = true;
    errdefer {
        if (tmp_open) tmp_file.close(io);
        std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
    }
    const wbuf = try alloc.alloc(u8, 32 * 1024);
    defer alloc.free(wbuf);
    var writer = tmp_file.writer(io, wbuf);

    var dec_out = try alloc.alloc(u8, packet_size + 64);
    defer {
        std.crypto.secureZero(u8, @volatileCast(dec_out));
        alloc.free(dec_out);
    }

    var header_buf: [jp.FILE_HEADER_LEN]u8 = undefined;
    var header_len: usize = 0;
    var decryptor: ?jp.FileDecryptor = null;
    var plain = false;
    var announced_total: ?u64 = null;
    var received_bytes: u64 = 0;

    var resp = first;
    var first_pending = true;
    while (true) {
        // `first`'s buffer is freed by the defer above; buffers from
        // later recvs are freed explicitly at the end of their
        // iteration (a defer inside this loop would only run once,
        // at function exit, with the last packet's buffer).
        var owned_by_loop = false;
        if (!first_pending) {
            resp = try recvPacket(conn, alloc, io, READ_TIMEOUT_MS);
            owned_by_loop = true;
        }
        first_pending = false;
        if (resp.kind == .success) {
            if (owned_by_loop) alloc.free(resp.rawData);
            break;
        }
        if (resp.kind == .failure) {
            if (owned_by_loop) alloc.free(resp.rawData);
            return error.NoSuchFile;
        }
        if (resp.kind == .data_plain) {
            if (plain or received_bytes > 0 or announced_total != null) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            plain = true;
            if (owned_by_loop) alloc.free(resp.rawData);
            continue;
        }
        if (resp.kind == .data_size) {
            if (announced_total != null or received_bytes > 0) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            if (resp.rawData.len != 8) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            announced_total = std.mem.readInt(u64, resp.rawData[0..8], .little);
            ctx.prog_total.store(announced_total.?, .release);
            ctx.prog_done.store(0, .release);
            if (owned_by_loop) alloc.free(resp.rawData);
            continue;
        }
        if (resp.kind != .data) {
            if (owned_by_loop) alloc.free(resp.rawData);
            return error.Protocol;
        }
        received_bytes += resp.rawData.len;
        if (announced_total) |total| {
            if (received_bytes > total) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            ctx.prog_done.store(received_bytes, .release);
        }

        if (plain) {
            // Shared plaintext blob: write bytes exactly as stored.
            try writer.interface.writeAll(resp.rawData);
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
                        const bigger = try alloc.alloc(u8, chunk.len + 16);
                        std.crypto.secureZero(u8, @volatileCast(dec_out));
                        alloc.free(dec_out);
                        dec_out = bigger;
                    }
                    const n = decryptor.?.decrypt(dec_out, chunk);
                    try writer.interface.writeAll(dec_out[0..n]);
                    chunk = &.{};
                }
            }
        }
        if (owned_by_loop) alloc.free(resp.rawData);
    }

    if (announced_total) |total| {
        if (received_bytes != total) return error.Protocol;
    }
    ctx.prog_total.store(0, .release);
    ctx.prog_done.store(0, .release);

    if (!plain) {
        var dec = decryptor orelse return error.InvalidCiphertext;
        const fin_n = try dec.finish(dec_out);
        try writer.interface.writeAll(dec_out[0..fin_n]);
    }

    try writer.interface.flush();
    try tmp_file.sync(io);
    tmp_file.close(io);
    tmp_open = false;
    try std.Io.Dir.renameAbsolute(tmp_path, p.local_path, io);
}

fn doDownload(ctx: *JobContext, p: JobParams) JobResult {
    downloadInner(ctx, p) catch |e| {
        return errResult(ctx.alloc, .download, "Download failed", e);
    };
    return .{
        .kind = .download,
        .ok = true,
        .downloaded_path = ctx.alloc.dupe(u8, p.local_path) catch "",
        .plain_name = ctx.alloc.dupe(u8, p.plain_name) catch "",
    };
}

fn doDelete(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const conn = ensureConnectedSilent(ctx.io, alloc) catch |e| {
        return errResult(alloc, .delete, "Delete failed", e);
    };
    const resp = requestResponse(ctx, conn, .rm, p.server_name) catch |e| {
        return errResult(alloc, .delete, "Delete failed", e);
    };
    defer alloc.free(resp.rawData);
    if (resp.kind == .success) {
        return .{
            .kind = .delete,
            .ok = true,
            .plain_name = alloc.dupe(u8, p.plain_name) catch "",
        };
    }
    if (resp.kind == .failure) return errResult(alloc, .delete, "Delete failed", error.NoSuchFile);
    return errResult(alloc, .delete, "Delete failed", error.Protocol);
}

/// Delete the logged-in account itself. The OTP in `p.otp` is
/// checked server-side against this account's secrets; the
/// exact-username typing check happens client-side before this
/// job is even started. On success the server deletes everything
/// and closes the connection right after replying.
fn doDeleteAccount(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const conn = ensureConnectedSilent(ctx.io, alloc) catch |e| {
        return errResult(alloc, .delete_account, "Delete account failed", e);
    };
    const resp = requestResponse(ctx, conn, .delete_account, p.otp) catch |e| {
        return errResult(alloc, .delete_account, "Delete account failed", e);
    };
    defer alloc.free(resp.rawData);
    switch (resp.kind) {
        .success => {
            dropConnection();
            return .{ .kind = .delete_account, .ok = true };
        },
        .failure => {
            return .{
                .kind = .delete_account,
                .ok = false,
                .message = alloc.dupe(u8, "OTP code incorrect; account not deleted.") catch "",
            };
        },
        .otp_timeout => {
            var mins: u64 = 0;
            if (resp.rawData.len >= 8) {
                const rem_ms = std.mem.readInt(u64, resp.rawData[0..8], .little);
                mins = (rem_ms + 59_999) / 60_000;
            }
            return .{
                .kind = .delete_account,
                .ok = false,
                .message = std.fmt.allocPrint(alloc, "Too many failed OTP attempts: try again in ~{d} min. Account not deleted.", .{mins}) catch "",
            };
        },
        else => return errResult(alloc, .delete_account, "Delete account failed", error.Protocol),
    }
}

/// Share the selected file (JobParams carries the validated
/// dialog values): look the recipient up on the server (their
/// published share key proves the account exists), convert the
/// file to plaintext if it is still encrypted, seal its plaintext
/// name for the recipient, and send the grant. If the grant cannot
/// be created after conversion, the file is re-encrypted again.
fn doShare(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const io = ctx.io;
    logEvent(io, "event: share_start account={s} file={s}", .{ p.share_account, p.plain_name });
    const conn = ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const master_key = masterKey() catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const recip_opt = fetchSharePublicKey(conn, alloc, io, p.share_account) catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const recip_key = recip_opt orelse {
        return .{
            .kind = .share,
            .ok = false,
            .message = std.fmt.allocPrint(alloc, "No account named '{s}' (or it has no share key yet — ask them to log in with an updated client). Nothing was shared.", .{p.share_account}) catch "",
            .username = alloc.dupe(u8, p.share_account) catch "",
            .plain_name = alloc.dupe(u8, p.plain_name) catch "",
        };
    };

    const file_state = fetchFileState(conn, alloc, io, p.server_name) catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const already_plain = switch (file_state) {
        .owned_plaintext => true,
        .owned_encrypted => false,
        else => {
            return .{
                .kind = .share,
                .ok = false,
                .message = alloc.dupe(u8, "That file is not yours, so it cannot be shared by you.") catch "",
                .username = alloc.dupe(u8, p.share_account) catch "",
                .plain_name = alloc.dupe(u8, p.plain_name) catch "",
            };
        },
    };

    var converted = false;
    if (!already_plain) {
        convertFileToPlaintext(conn, alloc, io, master_key, p.server_name) catch |e| {
            return errResult(alloc, .share, "Share failed", e);
        };
        converted = true;
    }

    const wrapped = jp.wrapPlainNameFor(alloc, io, recip_key, p.plain_name) catch |e| {
        if (converted) reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", e);
    };
    defer alloc.free(wrapped);
    const grant = jp.ShareGrant{
        .write_access = p.share_write_access,
        .expires_at_s = p.share_expires_at_s,
        .wrapped = wrapped,
    };
    const payload = jp.encodeShareAdd(alloc, grant, p.share_account, p.server_name) catch |e| {
        if (converted) reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", e);
    };
    defer alloc.free(payload);
    const resp = shareRequest(conn, alloc, io, .share_add, payload) catch |e| {
        if (converted) reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", e);
    };
    defer alloc.free(resp.rawData);
    if (resp.kind == .failure) {
        if (converted) reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return .{
            .kind = .share,
            .ok = false,
            .message = alloc.dupe(u8, "The server refused the share (invalid account, or the file is not yours). Nothing was shared.") catch "",
            .username = alloc.dupe(u8, p.share_account) catch "",
            .plain_name = alloc.dupe(u8, p.plain_name) catch "",
        };
    }
    if (resp.kind != .success) {
        if (converted) reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", error.Protocol);
    }
    return .{
        .kind = .share,
        .ok = true,
        .username = alloc.dupe(u8, p.share_account) catch "",
        .plain_name = alloc.dupe(u8, p.plain_name) catch "",
    };
}

fn doShareList(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const io = ctx.io;
    const conn = ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .share_list, "Could not load shares", e);
    };
    const entries = fetchShareList(conn, alloc, io, p.server_name) catch |e| {
        return errResult(alloc, .share_list, "Could not load shares", e);
    };
    return .{ .kind = .share_list, .ok = true, .shares = entries };
}

fn doShareRevoke(ctx: *JobContext, p: JobParams) JobResult {
    const alloc = ctx.alloc;
    const io = ctx.io;
    const conn = ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .share_revoke, "Revoke failed", e);
    };
    const payload = std.fmt.allocPrint(alloc, "{s}\n{s}", .{ p.share_account, p.server_name }) catch |e| {
        return errResult(alloc, .share_revoke, "Revoke failed", e);
    };
    defer alloc.free(payload);
    const resp = shareRequest(conn, alloc, io, .share_revoke, payload) catch |e| {
        return errResult(alloc, .share_revoke, "Revoke failed", e);
    };
    defer alloc.free(resp.rawData);
    if (resp.kind == .failure) {
        return .{
            .kind = .share_revoke,
            .ok = false,
            .message = std.fmt.allocPrint(alloc, "No share of this file to '{s}' exists.", .{p.share_account}) catch "",
            .username = alloc.dupe(u8, p.share_account) catch "",
        };
    }
    if (resp.kind != .success) return errResult(alloc, .share_revoke, "Revoke failed", error.Protocol);

    // If that was the last live grant, re-encrypt the file in place
    // (same manifest name) so it is end-to-end encrypted again.
    var message: []const u8 = "";
    if (fetchShareList(conn, alloc, io, p.server_name)) |entries| {
        defer freeShareEntries(alloc, entries);
        var live = false;
        for (entries) |entry| {
            if (!entry.grant.expired(nowSeconds(io))) {
                live = true;
                break;
            }
        }
        if (!live) {
            if (masterKey()) |master_key| {
                reencryptFile(conn, alloc, io, master_key, p.server_name) catch |e| {
                    message = std.fmt.allocPrint(alloc, "Revoked the share to {s}, but re-encrypting the file failed ({s}); it is still plaintext on the server.", .{ p.share_account, friendlyErrorName(e) }) catch "";
                };
                if (message.len == 0) {
                    message = std.fmt.allocPrint(alloc, "Revoked the share to {s}; the file is encrypted end-to-end again.", .{p.share_account}) catch "";
                }
            } else |_| {}
        }
    } else |_| {
        message = std.fmt.allocPrint(alloc, "Revoked the share to {s}, but the remaining shares could not be checked; the file may still be plaintext.", .{p.share_account}) catch "";
    }
    return .{
        .kind = .share_revoke,
        .ok = true,
        .username = alloc.dupe(u8, p.share_account) catch "",
        .message = message,
    };
}

pub fn runJob(ctx: *JobContext, p: JobParams) JobResult {
    return switch (p.kind) {
        .login => doLogin(ctx, p),
        .create1 => doCreate1(ctx, p),
        .create2 => doCreate2(ctx, p),
        .refresh => doRefresh(ctx, p),
        .upload => doUpload(ctx, p),
        .download => doDownload(ctx, p),
        .delete => doDelete(ctx, p),
        .delete_account => doDeleteAccount(ctx, p),
        .share => doShare(ctx, p),
        .share_list => doShareList(ctx, p),
        .share_revoke => doShareRevoke(ctx, p),
    };
}

// -- high-level operation wrappers -----------------------------------
// These own copies of all inputs so front ends can call them with
// borrowed slices (line buffers, UI fields) and only manage the result.

fn dupParam(alloc: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (s.len == 0) return "";
    return alloc.dupe(u8, s);
}

pub fn login(ctx: *JobContext, username: []const u8, otp: []const u8) JobResult {
    const alloc = ctx.alloc;
    const user = dupParam(alloc, username) catch return errResult(alloc, .login, "Login failed", error.OutOfMemory);
    const code = dupParam(alloc, otp) catch {
        alloc.free(user);
        return errResult(alloc, .login, "Login failed", error.OutOfMemory);
    };
    const p = JobParams{ .kind = .login, .username = user, .otp = code };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn createAccountStart(ctx: *JobContext, username: []const u8) JobResult {
    const alloc = ctx.alloc;
    const user = dupParam(alloc, username) catch return errResult(alloc, .create1, "Create account failed", error.OutOfMemory);
    const p = JobParams{ .kind = .create1, .username = user };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn createAccountVerify(
    ctx: *JobContext,
    username: []const u8,
    otp: []const u8,
    pending_master: [MasterKey]u8,
    has_pending_master: bool,
) JobResult {
    const alloc = ctx.alloc;
    const user = dupParam(alloc, username) catch return errResult(alloc, .create2, "Verification failed", error.OutOfMemory);
    const code = dupParam(alloc, otp) catch {
        alloc.free(user);
        return errResult(alloc, .create2, "Verification failed", error.OutOfMemory);
    };
    const p = JobParams{
        .kind = .create2,
        .username = user,
        .otp = code,
        .pending_master = pending_master,
        .has_pending_master = has_pending_master,
    };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn refreshFiles(ctx: *JobContext, manual: bool) JobResult {
    const p = JobParams{ .kind = .refresh, .manual = manual };
    defer freeParams(ctx.alloc, p);
    return runJob(ctx, p);
}

pub fn uploadFile(ctx: *JobContext, local_path: []const u8, remote_name: []const u8) JobResult {
    const alloc = ctx.alloc;
    const path = dupParam(alloc, local_path) catch return errResult(alloc, .upload, "Upload failed", error.OutOfMemory);
    const remote = dupParam(alloc, remote_name) catch {
        alloc.free(path);
        return errResult(alloc, .upload, "Upload failed", error.OutOfMemory);
    };
    const p = JobParams{ .kind = .upload, .local_path = path, .remote_name = remote };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn downloadFile(
    ctx: *JobContext,
    server_name: []const u8,
    local_path: []const u8,
    plain_name: []const u8,
) JobResult {
    const alloc = ctx.alloc;
    const server = dupParam(alloc, server_name) catch return errResult(alloc, .download, "Download failed", error.OutOfMemory);
    const path = dupParam(alloc, local_path) catch {
        alloc.free(server);
        return errResult(alloc, .download, "Download failed", error.OutOfMemory);
    };
    const plain = dupParam(alloc, plain_name) catch {
        alloc.free(server);
        alloc.free(path);
        return errResult(alloc, .download, "Download failed", error.OutOfMemory);
    };
    const p = JobParams{
        .kind = .download,
        .server_name = server,
        .local_path = path,
        .plain_name = plain,
    };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn deleteFile(ctx: *JobContext, server_name: []const u8, plain_name: []const u8) JobResult {
    const alloc = ctx.alloc;
    const server = dupParam(alloc, server_name) catch return errResult(alloc, .delete, "Delete failed", error.OutOfMemory);
    const plain = dupParam(alloc, plain_name) catch {
        alloc.free(server);
        return errResult(alloc, .delete, "Delete failed", error.OutOfMemory);
    };
    const p = JobParams{ .kind = .delete, .server_name = server, .plain_name = plain };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn deleteAccount(ctx: *JobContext, otp: []const u8) JobResult {
    const alloc = ctx.alloc;
    const code = dupParam(alloc, otp) catch return errResult(alloc, .delete_account, "Delete account failed", error.OutOfMemory);
    const p = JobParams{ .kind = .delete_account, .otp = code };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn shareFile(
    ctx: *JobContext,
    server_name: []const u8,
    plain_name: []const u8,
    account: []const u8,
    write_access: bool,
    expires_at_s: i64,
) JobResult {
    const alloc = ctx.alloc;
    const server = dupParam(alloc, server_name) catch return errResult(alloc, .share, "Share failed", error.OutOfMemory);
    const plain = dupParam(alloc, plain_name) catch {
        alloc.free(server);
        return errResult(alloc, .share, "Share failed", error.OutOfMemory);
    };
    const acct = dupParam(alloc, account) catch {
        alloc.free(server);
        alloc.free(plain);
        return errResult(alloc, .share, "Share failed", error.OutOfMemory);
    };
    const p = JobParams{
        .kind = .share,
        .server_name = server,
        .plain_name = plain,
        .share_account = acct,
        .share_write_access = write_access,
        .share_expires_at_s = expires_at_s,
    };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn listShares(ctx: *JobContext, server_name: []const u8) JobResult {
    const alloc = ctx.alloc;
    const server = dupParam(alloc, server_name) catch return errResult(alloc, .share_list, "Could not load shares", error.OutOfMemory);
    const p = JobParams{ .kind = .share_list, .server_name = server };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

pub fn revokeShare(ctx: *JobContext, server_name: []const u8, account: []const u8) JobResult {
    const alloc = ctx.alloc;
    const server = dupParam(alloc, server_name) catch return errResult(alloc, .share_revoke, "Revoke failed", error.OutOfMemory);
    const acct = dupParam(alloc, account) catch {
        alloc.free(server);
        return errResult(alloc, .share_revoke, "Revoke failed", error.OutOfMemory);
    };
    const p = JobParams{ .kind = .share_revoke, .server_name = server, .share_account = acct };
    defer freeParams(alloc, p);
    return runJob(ctx, p);
}

// ============================================================
// Self-update support
// ============================================================

pub const repository = "JordanGrant3D/jcloud-official-client";
pub const latest_release_url = "https://api.github.com/repos/" ++ repository ++ "/releases/latest";
pub const user_agent = "jcloud-client";

pub const AssetKind = enum {
    raw,
    tar_gz,
    zip,
};

pub const Platform = struct {
    /// Release asset file name, e.g. `jcloud_linux_x86_64_tui`.
    asset_name: []const u8,
    /// Executable file name inside the asset.
    binary_name: []const u8,
    kind: AssetKind,
};

pub const UpdateChannel = enum {
    /// Full-screen TUI (`jcloud_<os>_<arch>_tui`).
    tui,
    /// Line-oriented terminal client (`jcloud_<os>_<arch>_terminal`).
    terminal,
    /// Ultralight HTML GUI (`jcloud_<os>_<arch>_gui`).
    gui,
};

pub fn platformForChannel(
    comptime os_tag: std.Target.Os.Tag,
    comptime arch: std.Target.Cpu.Arch,
    comptime channel: UpdateChannel,
) ?Platform {
    const os_name = switch (os_tag) {
        .linux => "linux",
        .macos => "macOS",
        .windows => "windows",
        else => return null,
    };
    const arch_name = switch (arch) {
        .x86_64 => "x86_64",
        .aarch64 => "arm64",
        else => return null,
    };
    const frontend = switch (channel) {
        .tui => "tui",
        .terminal => "terminal",
        .gui => "gui",
    };
    const base = std.fmt.comptimePrint("jcloud_{s}_{s}_{s}", .{ os_name, arch_name, frontend });
    if (os_tag == .windows) {
        // No GUI Windows release is packaged.
        if (channel == .gui) return null;
        return .{
            .asset_name = base ++ ".exe",
            .binary_name = base ++ ".exe",
            .kind = .raw,
        };
    }
    if (channel == .gui) {
        if (os_tag == .linux) {
            return .{
                .asset_name = base ++ ".AppImage",
                .binary_name = base ++ ".AppImage",
                .kind = .raw,
            };
        }
        if (os_tag == .macos) {
            const app_bin = std.fmt.comptimePrint("{s}.app/Contents/MacOS/{s}", .{ base, base });
            return .{
                .asset_name = base ++ ".zip",
                .binary_name = app_bin,
                .kind = .zip,
            };
        }
    }
    return .{
        .asset_name = base,
        .binary_name = base,
        .kind = .raw,
    };
}

pub fn platformFor(comptime os_tag: std.Target.Os.Tag, comptime arch: std.Target.Cpu.Arch) ?Platform {
    return platformForChannel(os_tag, arch, .tui);
}

pub fn currentPlatformFor(comptime channel: UpdateChannel) ?Platform {
    return platformForChannel(builtin.os.tag, builtin.cpu.arch, channel);
}

pub fn currentPlatform() ?Platform {
    return currentPlatformFor(.tui);
}

pub const Release = struct {
    tag: []const u8,
    asset_name: []const u8,
    asset_url: []const u8,
    html_url: []const u8,

    pub fn deinit(self: *Release, allocator: std.mem.Allocator) void {
        allocator.free(self.tag);
        allocator.free(self.asset_name);
        allocator.free(self.asset_url);
        allocator.free(self.html_url);
        self.* = undefined;
    }
};

pub const Progress = struct {
    ctx: ?*anyopaque = null,
    callback: ?*const fn (ctx: ?*anyopaque, done: u64, total: u64) void = null,
};

fn reportProgress(progress: Progress, done: u64, total: u64) void {
    if (progress.callback) |callback| callback(progress.ctx, done, total);
}

/// Parse the numeric components of a version/tag. Accepts an optional
/// leading `v`/`V` and ignores pre-release/build suffixes.
pub fn parseVersion(text: []const u8) [3]u64 {
    var s = std.mem.trim(u8, text, " \t\r\n");
    if (s.len > 0 and (s[0] == 'v' or s[0] == 'V')) s = s[1..];
    if (std.mem.indexOfScalar(u8, s, '-')) |idx| s = s[0..idx];
    if (std.mem.indexOfScalar(u8, s, '+')) |idx| s = s[0..idx];

    var out = [3]u64{ 0, 0, 0 };
    var it = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= out.len) break;
        out[i] = std.fmt.parseInt(u64, part, 10) catch 0;
    }
    return out;
}

pub fn compareVersions(a: []const u8, b: []const u8) std.math.Order {
    const av = parseVersion(a);
    const bv = parseVersion(b);
    for (av, bv) |x, y| {
        if (x < y) return .lt;
        if (x > y) return .gt;
    }
    return .eq;
}

pub fn isNewer(candidate: []const u8, current: []const u8) bool {
    return compareVersions(candidate, current) == .gt;
}

const AssetJson = struct {
    name: []const u8,
    browser_download_url: []const u8,
};

const ReleaseJson = struct {
    tag_name: []const u8,
    html_url: []const u8 = "",
    assets: []const AssetJson = &.{},
};

fn selectAsset(assets: []const AssetJson, asset_name: []const u8) ?AssetJson {
    for (assets) |asset| {
        if (std.mem.eql(u8, asset.name, asset_name)) return asset;
    }
    return null;
}

pub fn parseReleaseJson(
    allocator: std.mem.Allocator,
    body: []const u8,
    platform: Platform,
) !Release {
    var parsed = try std.json.parseFromSlice(ReleaseJson, allocator, body, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    const root = parsed.value;
    const asset = selectAsset(root.assets, platform.asset_name) orelse return error.NoMatchingAsset;

    const tag = try allocator.dupe(u8, root.tag_name);
    errdefer allocator.free(tag);
    const asset_name = try allocator.dupe(u8, asset.name);
    errdefer allocator.free(asset_name);
    const asset_url = try allocator.dupe(u8, asset.browser_download_url);
    errdefer allocator.free(asset_url);
    const html_url = try allocator.dupe(u8, root.html_url);
    errdefer allocator.free(html_url);

    return .{
        .tag = tag,
        .asset_name = asset_name,
        .asset_url = asset_url,
        .html_url = html_url,
    };
}

/// Query GitHub for the latest release. Returns null when the latest release
/// is not newer than `current_version` or when no asset matches the platform.
pub fn checkLatestFor(
    io: Io,
    allocator: std.mem.Allocator,
    current_version: []const u8,
    comptime channel: UpdateChannel,
) !?Release {
    const platform = currentPlatformFor(channel) orelse return null;

    var http_client = std.http.Client{ .io = io, .allocator = allocator };
    defer http_client.deinit();

    const uri = try std.Uri.parse(latest_release_url);
    var request = try http_client.request(.GET, uri, .{
        .redirect_behavior = .init(16),
        .headers = .{
            .user_agent = .{ .override = user_agent },
            .accept_encoding = .{ .override = "identity" },
        },
    });
    defer request.deinit();

    try request.sendBodiless();
    var redirect_buf: [16 * 1024]u8 = undefined;
    var response = try request.receiveHead(&redirect_buf);
    if (response.head.status != .ok) return error.BadResponse;

    var transfer_buf: [8 * 1024]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const decompress_buf = try allocator.alloc(u8, @max(
        std.compress.flate.max_window_len,
        std.compress.zstd.default_window_len,
    ));
    defer allocator.free(decompress_buf);
    const body = try response
        .readerDecompressing(&transfer_buf, &decompress, decompress_buf)
        .allocRemaining(allocator, .limited(1024 * 1024));
    defer allocator.free(body);

    var release = try parseReleaseJson(allocator, body, platform);
    if (!isNewer(release.tag, current_version)) {
        release.deinit(allocator);
        return null;
    }
    return release;
}

pub fn checkLatest(
    io: Io,
    allocator: std.mem.Allocator,
    current_version: []const u8,
) !?Release {
    return checkLatestFor(io, allocator, current_version, .tui);
}

fn downloadToFile(
    io: Io,
    allocator: std.mem.Allocator,
    url: []const u8,
    dest_path: []const u8,
    progress: Progress,
) !void {
    var http_client = std.http.Client{ .io = io, .allocator = allocator };
    defer http_client.deinit();

    const uri = try std.Uri.parse(url);
    var request = try http_client.request(.GET, uri, .{
        .redirect_behavior = .init(16),
        .headers = .{
            .user_agent = .{ .override = user_agent },
            .accept_encoding = .{ .override = "identity" },
        },
    });
    defer request.deinit();

    try request.sendBodiless();
    var redirect_buf: [16 * 1024]u8 = undefined;
    var response = try request.receiveHead(&redirect_buf);
    if (response.head.status != .ok) return error.BadResponse;

    const total: u64 = response.head.content_length orelse 0;
    var transfer_buf: [16 * 1024]u8 = undefined;
    const reader = response.reader(&transfer_buf);

    const file = try std.Io.Dir.createFileAbsolute(io, dest_path, .{ .truncate = true });
    defer file.close(io);

    reportProgress(progress, 0, total);
    var buf: [64 * 1024]u8 = undefined;
    var done: u64 = 0;
    while (true) {
        const n = reader.readSliceShort(&buf) catch return error.DownloadFailed;
        if (n == 0) break;
        file.writeStreamingAll(io, buf[0..n]) catch return error.DownloadFailed;
        done += n;
        reportProgress(progress, done, total);
    }
}

fn extractArchive(
    io: Io,
    platform: Platform,
    archive_path: []const u8,
    dest_path: []const u8,
) !void {
    var archive = try std.Io.Dir.openFileAbsolute(io, archive_path, .{});
    defer archive.close(io);
    var dest = try std.Io.Dir.openDirAbsolute(io, dest_path, .{ .iterate = true });
    defer dest.close(io);

    switch (platform.kind) {
        .tar_gz => {
            var file_buf: [16 * 1024]u8 = undefined;
            var file_reader = archive.reader(io, &file_buf);
            var gzip_buf: [std.compress.flate.max_window_len]u8 = undefined;
            var gzip = std.compress.flate.Decompress.init(&file_reader.interface, .gzip, &gzip_buf);
            try std.tar.extract(io, dest, &gzip.reader, .{});
        },
        .zip => {
            var file_buf: [16 * 1024]u8 = undefined;
            var file_reader = archive.reader(io, &file_buf);
            try std.zip.extract(dest, &file_reader, .{});
        },
        .raw => unreachable,
    }
}

const fs_retry_timeout_seconds = 30;
const fs_retry_interval_ms = 100;

fn retryDeadline(io: Io) Io.Timestamp {
    return Io.Timestamp.now(io, .awake).addDuration(Io.Duration.fromSeconds(fs_retry_timeout_seconds));
}

fn isRetryableFsError(err: anyerror) bool {
    return switch (err) {
        error.FileNotFound, error.FileBusy, error.AntivirusInterference => true,
        else => false,
    };
}

fn retryFsAfterError(io: Io, deadline: Io.Timestamp, err: anyerror) bool {
    if (!isRetryableFsError(err)) return false;
    if (Io.Timestamp.now(io, .awake).compare(.gte, deadline)) return false;
    io.sleep(Io.Duration.fromMilliseconds(fs_retry_interval_ms), .awake) catch {};
    return true;
}

fn envTempDir(name: [*:0]const u8) ?[]const u8 {
    const raw = std.c.getenv(name) orelse return null;
    const value = std.mem.span(raw);
    if (value.len == 0 or !std.fs.path.isAbsolute(value)) return null;
    return value;
}

const deleted_marker = " (deleted)";

/// Linux appends ` (deleted)` to `/proc/self/exe` once the running
/// executable's path has been replaced on disk (for example by
/// `installUpdate`). The real path still exists and now holds the new
/// binary, so strip the marker to get the real path.
fn stripDeletedMarker(path: []const u8) []const u8 {
    if (std.mem.endsWith(u8, path, deleted_marker)) return path[0 .. path.len - deleted_marker.len];
    return path;
}

/// Path of the running executable, without Linux's trailing ` (deleted)`
/// marker after a self-replacement.
pub fn executablePathAlloc(io: Io, allocator: std.mem.Allocator) ![]u8 {
    const raw = try std.process.executablePathAlloc(io, allocator);
    const clean = stripDeletedMarker(raw);
    if (clean.len == raw.len) return raw;
    const trimmed = allocator.dupe(u8, clean) catch |err| {
        allocator.free(raw);
        return err;
    };
    allocator.free(raw);
    return trimmed;
}

fn tempBaseDir(io: Io, allocator: std.mem.Allocator) ![]u8 {
    const candidates: []const [*:0]const u8 = if (builtin.os.tag == .windows)
        &.{ "TEMP", "TMP" }
    else
        &.{ "TMPDIR", "TMP", "TEMP" };
    for (candidates) |name| {
        if (envTempDir(name)) |base| return allocator.dupe(u8, base);
    }
    if (builtin.os.tag == .windows) {
        const cwd = try std.process.currentPathAlloc(io, allocator);
        defer allocator.free(cwd);
        return allocator.dupe(u8, cwd);
    }
    return allocator.dupe(u8, "/tmp");
}

fn openExtractedExecutable(io: Io, path: []const u8) !std.Io.File {
    const deadline = retryDeadline(io);
    while (true) {
        const file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return error.InvalidArchive;
        };
        const st = file.stat(io) catch |err| {
            file.close(io);
            if (retryFsAfterError(io, deadline, err)) continue;
            return error.InvalidArchive;
        };
        if (st.kind != .file) {
            file.close(io);
            return error.InvalidArchive;
        }
        return file;
    }
}

fn waitForExecutable(io: Io, path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        const file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        const st = file.stat(io) catch |err| {
            file.close(io);
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        file.close(io);
        if (st.kind != .file) return error.InvalidArchive;
        return;
    }
}

fn setPermissionsWithRetry(io: Io, file: std.Io.File, permissions: std.Io.File.Permissions) !void {
    const deadline = retryDeadline(io);
    while (true) {
        file.setPermissions(io, permissions) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

fn renameWithRetry(io: Io, old_path: []const u8, new_path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        std.Io.Dir.renameAbsolute(old_path, new_path, io) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

fn copyFileWithRetry(io: Io, src_path: []const u8, dest_path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        std.Io.Dir.copyFileAbsolute(src_path, dest_path, io, .{ .replace = true }) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

/// Move `src_path` to `dest_path`, falling back to an atomic copy when the
/// temp directory and the executable live on different filesystems.
fn moveFileWithRetry(io: Io, src_path: []const u8, dest_path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        std.Io.Dir.renameAbsolute(src_path, dest_path, io) catch |err| {
            if (err == error.CrossDevice) return copyFileWithRetry(io, src_path, dest_path);
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

/// Download, extract, and replace the running executable. The archive lives in
/// a temporary directory, and the extracted binary is renamed to match the
/// currently running executable before installation. On POSIX the running
/// executable is replaced atomically (the running process keeps its old inode
/// until it exits). On Windows the old executable is renamed aside first.
pub fn installUpdateFor(
    io: Io,
    allocator: std.mem.Allocator,
    release: Release,
    progress: Progress,
    comptime channel: UpdateChannel,
) !void {
    const platform = currentPlatformFor(channel) orelse return error.UnsupportedPlatform;
    if (!std.mem.eql(u8, release.asset_name, platform.asset_name)) return error.NoMatchingAsset;

    const exe_path_owned = try executablePathAlloc(io, allocator);
    defer allocator.free(exe_path_owned);
    const exe_path: []const u8 = exe_path_owned;
    if (std.fs.path.dirname(exe_path) == null) return error.InvalidExePath;
    const exe_name = std.fs.path.basename(exe_path);

    const temp_base = try tempBaseDir(io, allocator);
    defer allocator.free(temp_base);
    var temp_parent = try std.Io.Dir.openDirAbsolute(io, temp_base, .{ .iterate = true });
    defer temp_parent.close(io);

    const stamp = std.Io.Timestamp.now(io, .real).toNanoseconds();
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const tmp_name = try std.fmt.allocPrint(allocator, ".jcloud-update-{d}-{x}", .{ stamp, nonce });
    defer allocator.free(tmp_name);
    temp_parent.createDir(io, tmp_name, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    defer temp_parent.deleteTree(io, tmp_name) catch {};

    const tmp_dir = try std.fs.path.join(allocator, &.{ temp_base, tmp_name });
    defer allocator.free(tmp_dir);

    const download_path = try std.fs.path.join(allocator, &.{ tmp_dir, platform.asset_name });
    defer allocator.free(download_path);
    try downloadToFile(io, allocator, release.asset_url, download_path, progress);

    const extract_dir = if (platform.kind == .raw)
        try allocator.dupe(u8, tmp_dir)
    else
        try std.fs.path.join(allocator, &.{ tmp_dir, "extract" });
    defer allocator.free(extract_dir);
    if (platform.kind != .raw) {
        try std.Io.Dir.createDirAbsolute(io, extract_dir, .default_dir);
        try extractArchive(io, platform, download_path, extract_dir);
    }

    const extracted_path = try std.fs.path.join(allocator, &.{ extract_dir, platform.binary_name });
    defer allocator.free(extracted_path);
    const named_path = try std.fs.path.join(allocator, &.{ extract_dir, exe_name });
    defer allocator.free(named_path);

    {
        const extracted = try openExtractedExecutable(io, extracted_path);
        defer extracted.close(io);
        if (comptime builtin.os.tag != .windows) {
            try setPermissionsWithRetry(io, extracted, @fromBackingInt(@intCast(@as(std.posix.mode_t, 0o755))));
        }
    }

    // Keep the running executable's file name, even if the user renamed it.
    if (!std.mem.eql(u8, platform.binary_name, exe_name)) {
        try renameWithRetry(io, extracted_path, named_path);
    }
    try waitForExecutable(io, named_path);

    if (comptime builtin.os.tag == .windows) {
        const staging_path = try std.fmt.allocPrint(allocator, "{s}.new", .{exe_path});
        defer allocator.free(staging_path);
        defer std.Io.Dir.deleteFileAbsolute(io, staging_path) catch {};
        std.Io.Dir.deleteFileAbsolute(io, staging_path) catch {};
        try moveFileWithRetry(io, named_path, staging_path);

        const old_path = try std.fmt.allocPrint(allocator, "{s}.old", .{exe_path});
        defer allocator.free(old_path);
        std.Io.Dir.deleteFileAbsolute(io, old_path) catch {};
        try renameWithRetry(io, exe_path, old_path);
        renameWithRetry(io, staging_path, exe_path) catch |err| {
            std.Io.Dir.renameAbsolute(old_path, exe_path, io) catch {};
            return err;
        };
    } else {
        try moveFileWithRetry(io, named_path, exe_path);
    }
    try waitForExecutable(io, exe_path);
    reportProgress(progress, 0, 0);
}

pub fn installUpdate(
    io: Io,
    allocator: std.mem.Allocator,
    release: Release,
    progress: Progress,
    comptime channel: UpdateChannel,
) !void {
    return installUpdateFor(io, allocator, release, progress, channel);
}

test "strip Linux deleted marker from executable path" {
    try std.testing.expectEqualStrings("/home/user/bin/client", stripDeletedMarker("/home/user/bin/client (deleted)"));
    try std.testing.expectEqualStrings("/home/user/bin/client", stripDeletedMarker("/home/user/bin/client"));
    try std.testing.expectEqualStrings("", stripDeletedMarker(" (deleted)"));
}

test "version comparison" {
    try std.testing.expect(isNewer("v1.0.1", "1.0.0"));
    try std.testing.expect(isNewer("1.1.0", "1.0.9"));
    try std.testing.expect(isNewer("v2", "1.99.99"));
    try std.testing.expect(isNewer("v1.0.0", "0.9.9"));
    try std.testing.expect(!isNewer("v1.0.0", "1.0.0"));
    try std.testing.expect(!isNewer("v0.0.0", "1.0.0"));
    try std.testing.expect(!isNewer("1.0", "1.0.0"));
    try std.testing.expectEqual(std.math.Order.eq, compareVersions(" v1.2.3 ", "1.2.3"));
    try std.testing.expectEqual(std.math.Order.gt, compareVersions("v1.2.3-beta", "1.2.2"));
}

test "platform asset names" {
    const linux_arm = platformFor(.linux, .aarch64).?;
    try std.testing.expectEqualStrings("jcloud_linux_arm64_tui", linux_arm.asset_name);
    try std.testing.expectEqualStrings("jcloud_linux_arm64_tui", linux_arm.binary_name);
    try std.testing.expectEqual(AssetKind.raw, linux_arm.kind);

    const mac_x64 = platformFor(.macos, .x86_64).?;
    try std.testing.expectEqualStrings("jcloud_macOS_x86_64_tui", mac_x64.asset_name);
    try std.testing.expectEqualStrings("jcloud_macOS_x86_64_tui", mac_x64.binary_name);

    const win_arm = platformFor(.windows, .aarch64).?;
    try std.testing.expectEqualStrings("jcloud_windows_arm64_tui.exe", win_arm.asset_name);
    try std.testing.expectEqualStrings("jcloud_windows_arm64_tui.exe", win_arm.binary_name);
    try std.testing.expectEqual(AssetKind.raw, win_arm.kind);

    try std.testing.expect(platformFor(.linux, .riscv64) == null);
    try std.testing.expect(platformFor(.freebsd, .x86_64) == null);
}

test "terminal update channel asset names" {
    const linux_arm = platformForChannel(.linux, .aarch64, .terminal).?;
    try std.testing.expectEqualStrings("jcloud_linux_arm64_terminal", linux_arm.asset_name);
    try std.testing.expectEqualStrings("jcloud_linux_arm64_terminal", linux_arm.binary_name);
    const win_x64 = platformForChannel(.windows, .x86_64, .terminal).?;
    try std.testing.expectEqualStrings("jcloud_windows_x86_64_terminal.exe", win_x64.asset_name);
    try std.testing.expectEqualStrings("jcloud_windows_x86_64_terminal.exe", win_x64.binary_name);
}

test "gui update channel asset names" {
    const linux_arm = platformForChannel(.linux, .aarch64, .gui).?;
    try std.testing.expectEqualStrings("jcloud_linux_arm64_gui.AppImage", linux_arm.asset_name);
    try std.testing.expectEqualStrings("jcloud_linux_arm64_gui.AppImage", linux_arm.binary_name);
    try std.testing.expectEqual(AssetKind.raw, linux_arm.kind);

    const mac_arm = platformForChannel(.macos, .aarch64, .gui).?;
    try std.testing.expectEqualStrings("jcloud_macOS_arm64_gui.zip", mac_arm.asset_name);
    try std.testing.expectEqualStrings("jcloud_macOS_arm64_gui.app/Contents/MacOS/jcloud_macOS_arm64_gui", mac_arm.binary_name);
    try std.testing.expectEqual(AssetKind.zip, mac_arm.kind);

    try std.testing.expect(platformForChannel(.windows, .x86_64, .gui) == null);
}

test "parse release JSON selects platform asset" {
    const alloc = std.testing.allocator;
    const body =
        \\{
        \\  "tag_name": "v2.3.4",
        \\  "html_url": "https://github.com/JordanGrant3D/jcloud-official-client/releases/tag/v2.3.4",
        \\  "assets": [
        \\    { "name": "SHA256SUMS.txt", "browser_download_url": "https://example.com/SHA256SUMS.txt" },
        \\    { "name": "jcloud_linux_arm64_tui", "browser_download_url": "https://example.com/a" },
        \\    { "name": "jcloud_linux_x86_64_tui", "browser_download_url": "https://example.com/b" }
        \\  ]
        \\}
    ;
    var rel = try parseReleaseJson(alloc, body, platformFor(.linux, .aarch64).?);
    defer rel.deinit(alloc);
    try std.testing.expectEqualStrings("v2.3.4", rel.tag);
    try std.testing.expectEqualStrings("jcloud_linux_arm64_tui", rel.asset_name);
    try std.testing.expectEqualStrings("https://example.com/a", rel.asset_url);

    try std.testing.expectError(error.NoMatchingAsset, parseReleaseJson(alloc, body, platformFor(.windows, .x86_64).?));
}

// ============================================================
// Shared CLI/bootstrap and presentation data helpers
// ============================================================

pub const CliOptions = struct {
    headless: bool = false,
    host: []const u8 = "127.0.0.1",
    /// The host was named on the command line (positional or `--host`):
    /// the published server address is not fetched.
    host_explicit: bool = false,
    port: u16 = jp.default_port,
    show_help: bool = false,
    show_version: bool = false,
};

pub fn parseCliOptions(args: []const []const u8) !CliOptions {
    var opts = CliOptions{};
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
            if (i >= args.len) return error.InvalidArgs;
            opts.host = args[i];
            opts.host_explicit = true;
        } else if (std.mem.startsWith(u8, a, "--host=")) {
            opts.host = a["--host=".len..];
            opts.host_explicit = true;
        } else if (std.mem.eql(u8, a, "--port")) {
            i += 1;
            if (i >= args.len) return error.InvalidArgs;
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
    return opts;
}

pub fn setupRuntime(environ_map: ?*const std.process.Environ.Map) void {
    g_env = environ_map;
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
}

pub fn applyCliOptions(io: std.Io, allocator: std.mem.Allocator, opts: CliOptions) !void {
    g_host = sanitize(allocator, opts.host) catch opts.host;
    if (!jvalidate.host(opts.host)) return error.InvalidArgs;
    g_port = opts.port;

    // Point at the published server address unless the command line
    // named a host (or this is an offline headless smoke run).
    if (!opts.host_explicit and !opts.headless) {
        _ = applyPublishedServerHost(io, allocator);
    }
}

pub fn printVersion(io: std.Io) void {
    const out = Io.File.stdout();
    out.writeStreamingAll(io, APP_NAME ++ " " ++ VERSION ++ "\n") catch {};
}

pub fn printCliHelp(io: std.Io, program: []const u8, description: []const u8) void {
    const out = Io.File.stdout();
    var buf: [2048]u8 = undefined;
    const text = std.fmt.bufPrint(
        &buf,
        "{s} v{s}\n\n" ++
            "Usage: {s} [host] [port] [options]\n\n" ++
            "{s}\n\n" ++
            "Arguments:\n" ++
            "  host               Server host (overrides the address fetched at\n" ++
            "                     startup from jcloud-server-data/server_ip.txt)\n" ++
            "  port               Server port (default {d})\n\n" ++
            "Options:\n" ++
            "  --host HOST        Server host (overrides the fetched address)\n" ++
            "  --port PORT        Server port\n" ++
            "  --headless         Render the login screen to stdout and exit\n" ++
            "                     (smoke test; no TTY needed)\n" ++
            "  --help             Show this help and exit\n" ++
            "  --version          Print version and exit\n\n" ++
            "Environment:\n" ++
            "  JCLOUD_SERVER_PUBKEY  pinned server Ed25519 public key: 64 hex chars,\n" ++
            "                        or a path to a file containing them\n",
        .{ APP_NAME, VERSION, program, description, jp.default_port },
    ) catch return;
    out.writeStreamingAll(io, text) catch {};
}

pub const OtpSetup = struct {
    base32: []u8,
    uri: []u8,
    /// The raw decoded TOTP secret bytes from the server.
    secret: [jp.OTP_SECRET_LEN]u8,

    pub fn deinit(self: *OtpSetup, allocator: std.mem.Allocator) void {
        allocator.free(self.base32);
        allocator.free(self.uri);
        self.* = undefined;
    }
};

/// Decode the server's base58 signup secret and build the base32 secret
/// and `otpauth://` URI shown to the user. Returns null when the server
/// sent a secret in an unexpected format.
pub fn buildOtpSetup(
    allocator: std.mem.Allocator,
    secret_b58: []const u8,
    username: []const u8,
) !?OtpSetup {
    const raw = decodeOtpSecret(allocator, secret_b58) orelse return null;
    const base32 = try jtotp.base32Encode(allocator, &raw);
    errdefer allocator.free(base32);
    const label = try std.fmt.allocPrint(allocator, "jcloud:{s}", .{username});
    defer allocator.free(label);
    const uri = try jtotp.otpauthUri(allocator, .{ .secret = &raw }, label, OTP_ISSUER);
    return .{ .base32 = base32, .uri = uri, .secret = raw };
}

/// True when `s` is a valid jcloud username.
pub fn validUsername(s: []const u8) bool {
    return jvalidate.username(s);
}

/// True when `s` is an acceptable remote file name.
pub fn validBlobName(s: []const u8) bool {
    return jvalidate.blobName(s);
}

/// Validate a 6-digit OTP entered as text and return the zero-padded
/// digit string the server expects. Owned by `allocator`.
pub fn normalizeOtp(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    const code = try parseTotpCode(std.mem.trim(u8, text, " \t\r\n"));
    return std.fmt.allocPrint(allocator, "{d:0>6}", .{code});
}

/// Expand a leading `~` (or `~/…`) using `home`; anything else, and
/// a missing home, is returned unchanged (owned copy).
pub fn expandHomeWith(allocator: std.mem.Allocator, home: ?[]const u8, text: []const u8) ![]u8 {
    const h = home orelse return allocator.dupe(u8, text);
    if (std.mem.eql(u8, text, "~")) return allocator.dupe(u8, h);
    if (std.mem.startsWith(u8, text, "~/")) {
        return std.fs.path.join(allocator, &.{ h, text[2..] });
    }
    return allocator.dupe(u8, text);
}

/// Expand `~` using the current user's home directory.
pub fn expandHome(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    const home = homeDir(allocator);
    defer if (home) |h| allocator.free(h);
    return expandHomeWith(allocator, home, text);
}
