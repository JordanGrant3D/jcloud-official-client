//! `Conn`: one authenticated, encrypted connection (and the TCP plumbing
//! under it).
//!
//! High-level operations, all of which speak the encrypted record layer:
//! * messages      — `sendMessage` / `recvMessage` (length-prefixed, any
//!   binary payload up to `max_message_bytes`),
//! * byte streams  — `writeAll` / `readExact` / `read` (TLS-like stream
//!   semantics; ping records are answered automatically),
//! * files         — `sendFile` / `recvFile` (header message + streamed
//!   bytes + SHA-256 trailer, verified on receipt),
//! * request/reply — `call` (send one message, receive one message).
//!
//! A `Conn` may be used concurrently from multiple threads: sending is
//! serialised by a mutex (so messages never interleave) and receiving by
//! another.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const Dir = std.Io.Dir;
const File = std.Io.File;
const Allocator = std.mem.Allocator;

const identity_mod = @import("identity.zig");
const crypto_mod = @import("crypto.zig");

const Identity = identity_mod.Identity;
pub const PublicKey = identity_mod.PublicKey;

pub const max_message_bytes: usize = 8 * 1024 * 1024;
pub const max_record_bytes: usize = crypto_mod.max_record_plain;

/// Direction tags mixed into record nonces. The two directions use different
/// keys *and* different nonce prefixes, so a record reflected back to its
/// sender never decrypts.
const dir_client_to_server: u32 = 0;
const dir_server_to_client: u32 = 1;

pub const HandshakeError = error{
    ServerIdentityMismatch,
    InvalidServerSignature,
    HandshakeFailed,
    AuthenticationFailed,
    EndOfStream,
    ConnectionBroken,
} || net.IpAddress.ConnectError || net.Stream.Reader.Error || net.Stream.Writer.Error || Allocator.Error || Io.UnexpectedError || Io.Cancelable || error{ WriteFailed, ReadFailed };

pub const Conn = struct {
    io: Io,
    allocator: Allocator,
    stream: net.Stream,

    send_key: [32]u8,
    recv_key: [32]u8,
    send_dir: u32,
    recv_dir: u32,

    send_seq: u64 = 0,
    recv_seq: u64 = 0,
    send_mutex: Io.Mutex = .init,
    recv_mutex: Io.Mutex = .init,

    plain_buf: []u8,
    plain_pos: usize = 0,
    plain_end: usize = 0,
    cipher_buf: []u8,
    write_buf: []u8,

    closed: std.atomic.Value(bool) = .init(false),
    broken: std.atomic.Value(bool) = .init(false),
    peer_closed: bool = false,

    fn init(io: Io, allocator: Allocator, stream: net.Stream, keys: crypto_mod.SessionKeys, is_client: bool) !Conn {
        const plain_buf = try allocator.alloc(u8, crypto_mod.max_record_plain);
        errdefer allocator.free(plain_buf);
        const cipher_buf = try allocator.alloc(u8, crypto_mod.max_record_plain + crypto_mod.record_tag_len);
        errdefer allocator.free(cipher_buf);
        const write_buf = try allocator.alloc(u8, 32 * 1024);
        errdefer allocator.free(write_buf);
        return .{
            .io = io,
            .allocator = allocator,
            .stream = stream,
            .send_key = if (is_client) keys.client_to_server else keys.server_to_client,
            .recv_key = if (is_client) keys.server_to_client else keys.client_to_server,
            .send_dir = if (is_client) dir_client_to_server else dir_server_to_client,
            .recv_dir = if (is_client) dir_server_to_client else dir_client_to_server,
            .plain_buf = plain_buf,
            .cipher_buf = cipher_buf,
            .write_buf = write_buf,
        };
    }

    /// Free buffers and close the socket without a graceful close_notify.
    /// Safe to call after `close`. The connection must not be used afterwards.
    pub fn deinit(self: *Conn) void {
        if (!self.closed.swap(true, .seq_cst)) {
            self.stream.close(self.io);
        }
        @memset(self.plain_buf, 0);
        @memset(self.cipher_buf, 0);
        @memset(self.write_buf, 0);
        @memset(&self.send_key, 0);
        @memset(&self.recv_key, 0);
        self.allocator.free(self.plain_buf);
        self.allocator.free(self.cipher_buf);
        self.allocator.free(self.write_buf);
    }

    /// Graceful close: sends an encrypted close_notify record (best effort)
    /// so the peer sees a clean end-of-stream, then closes the socket.
    /// Does not free memory — still call `deinit`.
    pub fn close(self: *Conn) void {
        if (self.closed.load(.seq_cst)) return;
        // Send the close_notify *before* marking closed or closing the
        // socket, so sendRecord's open-check passes and the peer receives
        // a clean end-of-stream rather than a bare TCP FIN.
        self.sendRecord(.close_notify, "") catch {};
        if (!self.closed.swap(true, .seq_cst)) {
            self.stream.close(self.io);
        }
    }

    fn checkOpen(self: *Conn) !void {
        if (self.broken.load(.seq_cst)) return error.ConnectionBroken;
        if (self.closed.load(.seq_cst)) return error.EndOfStream;
    }

    // -- raw stream helpers --------------------------------------------------

    fn writeRaw(stream: net.Stream, io: Io, bytes: []const u8) !void {
        var stack_buf: [8192]u8 = undefined;
        var w = stream.writer(io, &stack_buf);
        try w.interface.writeAll(bytes);
        try w.interface.flush();
    }

    fn readRawExact(stream: net.Stream, io: Io, buf: []u8) !void {
        var got: usize = 0;
        while (got < buf.len) {
            var iovecs = [_][]u8{buf[got..]};
            const n = try stream.read(io, &iovecs);
            if (n == 0) return error.EndOfStream;
            got += n;
        }
    }

    // -- record layer (send side; caller holds send_mutex) -------------------

    fn sendRecordLocked(self: *Conn, kind: crypto_mod.RecordKind, plaintext: []const u8) !void {
        std.debug.assert(plaintext.len <= crypto_mod.max_record_plain);
        var header: [crypto_mod.record_header_len]u8 = undefined;
        const ct_len = 1 + plaintext.len + crypto_mod.record_tag_len;
        std.mem.writeInt(u32, header[0..4], @intCast(ct_len), .big);
        header[4] = @backingInt(kind);
        const seq = self.send_seq;
        crypto_mod.sealRecord(self.cipher_buf[0 .. plaintext.len + crypto_mod.record_tag_len], kind, plaintext, seq, self.send_key, self.send_dir);
        self.send_seq += 1;

        var w = self.stream.writer(self.io, self.write_buf);
        w.interface.writeAll(&header) catch |err| {
            self.broken.store(true, .seq_cst);
            return err;
        };
        w.interface.writeAll(self.cipher_buf[0 .. plaintext.len + crypto_mod.record_tag_len]) catch |err| {
            self.broken.store(true, .seq_cst);
            return err;
        };
        w.interface.flush() catch |err| {
            self.broken.store(true, .seq_cst);
            return err;
        };
    }

    fn sendRecord(self: *Conn, kind: crypto_mod.RecordKind, plaintext: []const u8) !void {
        try self.checkOpen();
        try self.send_mutex.lock(self.io);
        defer self.send_mutex.unlock(self.io);
        try self.checkOpen();
        try self.sendRecordLocked(kind, plaintext);
    }

    // -- record layer (receive side; caller holds recv_mutex) ----------------

    /// Fill `plain_buf` with the next data record, transparently handling
    /// ping/pong/close_notify control records. Returns error.EndOfStream on
    /// clean peer close.
    fn fillPlain(self: *Conn) !void {
        while (true) {
            var header: [crypto_mod.record_header_len]u8 = undefined;
            readRawExact(self.stream, self.io, &header) catch |err| {
                if (err == error.EndOfStream) self.peer_closed = true;
                return err;
            };
            const frame_len = std.mem.readInt(u32, header[0..4], .big);
            const kind: crypto_mod.RecordKind = @fromBackingInt(@intCast(header[4]));
            const inner = frame_len -% 1;
            if (frame_len < 1 + crypto_mod.record_tag_len or inner -% crypto_mod.record_tag_len > crypto_mod.max_record_plain) {
                self.broken.store(true, .seq_cst);
                return error.ProtocolViolation;
            }
            const plain_len = inner - crypto_mod.record_tag_len;
            try readRawExact(self.stream, self.io, self.cipher_buf[0..inner][0 .. plain_len + crypto_mod.record_tag_len]);
            const seq = self.recv_seq;
            self.recv_seq += 1;
            crypto_mod.openRecord(self.plain_buf[0..plain_len], kind, self.cipher_buf[0 .. plain_len + crypto_mod.record_tag_len], seq, self.recv_key, self.recv_dir) catch {
                self.broken.store(true, .seq_cst);
                return error.AuthenticationFailed;
            };
            switch (kind) {
                .data => {
                    self.plain_pos = 0;
                    self.plain_end = plain_len;
                    return;
                },
                .ping => {
                    // Answer automatically; does not disturb the stream.
                    self.sendRecord(.pong, "") catch {};
                    continue;
                },
                .pong => continue,
                .close_notify => {
                    self.peer_closed = true;
                    self.plain_pos = 0;
                    self.plain_end = 0;
                    return error.EndOfStream;
                },
                _ => {
                    self.broken.store(true, .seq_cst);
                    return error.ProtocolViolation;
                },
            }
        }
    }

    /// Read up to `buf.len` stream bytes. Returns 0 only at end-of-stream.
    /// Caller must hold `recv_mutex`.
    fn readSomeLocked(self: *Conn, buf: []u8) !usize {
        if (buf.len == 0) return 0;
        while (self.plain_pos >= self.plain_end) {
            if (self.peer_closed) return 0;
            try self.fillPlain();
            if (self.plain_end == 0 and self.peer_closed) return 0;
            // A zero-length data record simply loops to the next record.
        }
        const n = @min(buf.len, self.plain_end - self.plain_pos);
        @memcpy(buf[0..n], self.plain_buf[self.plain_pos..][0..n]);
        self.plain_pos += n;
        return n;
    }

    /// Caller must hold `recv_mutex`.
    fn readUpToLocked(self: *Conn, buf: []u8) !usize {
        var total: usize = 0;
        while (total < buf.len) {
            const n = self.readSomeLocked(buf[total..]) catch |err| {
                if (err == error.EndOfStream and total == 0) return 0;
                return err;
            };
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    fn readUpTo(self: *Conn, buf: []u8) !usize {
        try self.checkOpen();
        try self.recv_mutex.lock(self.io);
        defer self.recv_mutex.unlock(self.io);
        return self.readUpToLocked(buf);
    }

    // -- public stream API ---------------------------------------------------

    /// Write all bytes to the stream (chunked into encrypted records).
    pub fn writeAll(self: *Conn, bytes: []const u8) !void {
        try self.checkOpen();
        try self.send_mutex.lock(self.io);
        defer self.send_mutex.unlock(self.io);
        try self.checkOpen();
        try self.writeStreamLocked(bytes);
    }

    fn writeStreamLocked(self: *Conn, bytes: []const u8) !void {
        var off: usize = 0;
        while (off < bytes.len) {
            const n = @min(bytes.len - off, crypto_mod.max_record_plain);
            try self.sendRecordLocked(.data, bytes[off..][0..n]);
            off += n;
        }
    }

    /// Read some stream bytes; returns 0 at end-of-stream.
    pub fn read(self: *Conn, buf: []u8) !usize {
        return self.readUpTo(buf);
    }

    /// Read exactly `buf.len` stream bytes or fail with error.EndOfStream /
    /// error.TruncatedStream.
    pub fn readExact(self: *Conn, buf: []u8) !void {
        var got: usize = 0;
        while (got < buf.len) {
            const n = try self.readUpTo(buf[got..]);
            if (n == 0) {
                if (got == 0) return error.EndOfStream;
                return error.TruncatedStream;
            }
            got += n;
        }
    }

    /// Send a keepalive ping. The peer answers automatically with a pong;
    /// this call does not wait for the pong (like TLS ping, it is mainly
    /// useful to keep NAT mappings / load balancers alive and to confirm
    /// the peer is still decrypting correctly).
    pub fn ping(self: *Conn) !void {
        try self.sendRecord(.ping, "");
    }

    // -- public message API --------------------------------------------------

    /// Send one complete message. The payload may contain arbitrary bytes
    /// (including zeros) and may be empty. Messages are delivered reliably,
    /// in order, and atomically with respect to other local senders.
    pub fn sendMessage(self: *Conn, payload: []const u8) !void {
        if (payload.len > max_message_bytes) return error.MessageTooLarge;
        try self.checkOpen();
        try self.send_mutex.lock(self.io);
        defer self.send_mutex.unlock(self.io);
        try self.checkOpen();
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(payload.len), .big);
        try self.writeStreamLocked(&len_buf);
        try self.writeStreamLocked(payload);
    }

    /// Receive one complete message. The caller owns the returned slice.
    /// Returns error.EndOfStream when the peer has closed cleanly.
    pub fn recvMessage(self: *Conn, allocator: Allocator) ![]u8 {
        // Hold the recv mutex across header + payload so concurrent
        // receivers can never split a message between them.
        try self.checkOpen();
        try self.recv_mutex.lock(self.io);
        defer self.recv_mutex.unlock(self.io);
        var len_buf: [4]u8 = undefined;
        const n = try self.readUpToLocked(&len_buf);
        if (n == 0) return error.EndOfStream;
        if (n < 4) return error.TruncatedMessage;
        const len = std.mem.readInt(u32, &len_buf, .big);
        if (len > max_message_bytes) {
            // Cannot resynchronise a stream whose framing we rejected.
            self.broken.store(true, .seq_cst);
            return error.MessageTooLarge;
        }
        const payload = try allocator.alloc(u8, len);
        errdefer allocator.free(payload);
        var got: usize = 0;
        while (got < payload.len) {
            const m = self.readSomeLocked(payload[got..]) catch |err| {
                if (err == error.EndOfStream) return error.TruncatedMessage;
                return err;
            };
            if (m == 0) return error.TruncatedMessage;
            got += m;
        }
        return payload;
    }

    /// Convenience request/response: send one message and receive one reply.
    /// The caller owns the returned slice.
    pub fn call(self: *Conn, allocator: Allocator, payload: []const u8) ![]u8 {
        try self.sendMessage(payload);
        return self.recvMessage(allocator);
    }

    // -- file transfer -------------------------------------------------------

    pub const file_header_magic = "JFILE1";
    pub const FileHash = [32]u8;

    pub const SendFileResult = struct {
        size: u64,
        sha256: FileHash,
        name: []const u8,
    };

    pub const ReceivedFile = struct {
        /// File name as sent by the peer (allocated; caller frees).
        name: []u8,
        size: u64,
        sha256: FileHash,
    };

    fn fileHeader(allocator: Allocator, name: []const u8, size: u64) ![]u8 {
        const out = try allocator.alloc(u8, file_header_magic.len + 8 + 2 + name.len);
        @memcpy(out[0..file_header_magic.len], file_header_magic);
        std.mem.writeInt(u64, out[file_header_magic.len..][0..8], size, .big);
        std.mem.writeInt(u16, out[file_header_magic.len + 8 ..][0..2], @intCast(name.len), .big);
        @memcpy(out[file_header_magic.len + 10 ..], name);
        return out;
    }

    fn validateFileName(name: []const u8) !void {
        if (name.len == 0 or name.len > 255) return error.InvalidFileName;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidFileName;
        for (name) |c| {
            if (c == '/' or c == '\\' or c == 0) return error.InvalidFileName;
        }
        if (std.fs.path.isAbsolute(name)) return error.InvalidFileName;
    }

    fn baseName(path: []const u8) []const u8 {
        const trimmed = std.mem.trimEnd(u8, path, "/\\");
        const idx = std.mem.lastIndexOfAny(u8, trimmed, "/\\") orelse return trimmed;
        return trimmed[idx + 1 ..];
    }

    /// Send a file from disk: header message (name + size), then the bytes
    /// as a stream, then a SHA-256 trailer message. The receiver verifies
    /// the hash before keeping the file.
    pub fn sendFile(self: *Conn, io: Io, dir: Dir, sub_path: []const u8) !SendFileResult {
        var file = try dir.openFile(io, sub_path, .{});
        defer file.close(io);
        return self.sendFileFrom(io, file, baseName(sub_path));
    }

    /// Send an already-open file under a display name (the name is what the
    /// receiver will save the file as; it must be a plain file name, not a
    /// path).
    pub fn sendFileFrom(self: *Conn, io: Io, file: File, display_name: []const u8) !SendFileResult {
        try validateFileName(display_name);
        const stat = try file.stat(io);
        const size = stat.size;

        const header = try fileHeader(self.allocator, display_name, size);
        defer self.allocator.free(header);
        try self.sendMessage(header);

        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var chunk: [16 * 1024]u8 = undefined;
        var offset: u64 = 0;
        while (offset < size) {
            const want: usize = @intCast(@min(@as(u64, chunk.len), size - offset));
            const n = try file.readPositionalAll(io, chunk[0..want], offset);
            if (n == 0) return error.FileChangedDuringTransfer;
            hasher.update(chunk[0..n]);
            try self.writeAll(chunk[0..n]);
            offset += n;
        }
        const digest = hasher.finalResult();
        try self.sendMessage(&digest);
        return .{ .size = size, .sha256 = digest, .name = display_name };
    }

    /// Send in-memory bytes as a file.
    pub fn sendFileBytes(self: *Conn, display_name: []const u8, data: []const u8) !SendFileResult {
        try validateFileName(display_name);
        const header = try fileHeader(self.allocator, display_name, data.len);
        defer self.allocator.free(header);
        try self.sendMessage(header);
        try self.writeAll(data);
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(data);
        const digest = hasher.finalResult();
        try self.sendMessage(&digest);
        return .{ .size = data.len, .sha256 = digest, .name = display_name };
    }

    /// Receive a file into `dest_dir` under the name sent by the peer.
    /// The name is validated to be a plain file name (no paths). On hash
    /// mismatch the partial file is deleted and error.FileHashMismatch is
    /// returned.
    pub fn recvFile(self: *Conn, io: Io, dest_dir: Dir) !ReceivedFile {
        return self.recvFileImpl(io, dest_dir, null);
    }

    /// Receive a file into `dest_dir` under an explicit local sub-path
    /// (the peer's name is still validated and reported in the result).
    pub fn recvFileTo(self: *Conn, io: Io, dest_dir: Dir, dest_sub_path: []const u8) !ReceivedFile {
        return self.recvFileImpl(io, dest_dir, dest_sub_path);
    }

    fn recvFileImpl(self: *Conn, io: Io, dest_dir: Dir, dest_override: ?[]const u8) !ReceivedFile {
        const header = try self.recvMessage(self.allocator);
        defer self.allocator.free(header);
        if (header.len < file_header_magic.len + 8 + 2) return error.InvalidFileHeader;
        if (!std.mem.eql(u8, header[0..file_header_magic.len], file_header_magic)) return error.InvalidFileHeader;
        var off: usize = file_header_magic.len;
        const size = std.mem.readInt(u64, header[off..][0..8], .big);
        off += 8;
        const name_len = std.mem.readInt(u16, header[off..][0..2], .big);
        off += 2;
        if (header.len != off + name_len) return error.InvalidFileHeader;
        const name = header[off..];
        try validateFileName(name);

        const dest_name = dest_override orelse name;
        var file = try dest_dir.createFile(io, dest_name, .{});
        errdefer file.close(io);
        errdefer dest_dir.deleteFile(io, dest_name) catch {};

        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var remaining: u64 = size;
        var buf: [16 * 1024]u8 = undefined;
        while (remaining > 0) {
            const want: usize = @intCast(@min(@as(u64, buf.len), remaining));
            try self.readExact(buf[0..want]);
            hasher.update(buf[0..want]);
            try file.writeStreamingAll(io, buf[0..want]);
            remaining -= want;
        }
        const digest = hasher.finalResult();

        const trailer = try self.recvMessage(self.allocator);
        defer self.allocator.free(trailer);
        if (trailer.len != 32 or !std.mem.eql(u8, trailer, &digest)) {
            return error.FileHashMismatch;
        }
        file.close(io);
        const owned_name = try self.allocator.dupe(u8, name);
        return .{ .name = owned_name, .size = size, .sha256 = digest };
    }
};

// ---------------------------------------------------------------------------
// Handshakes
// ---------------------------------------------------------------------------

fn buildClientHello(io: Io, out: *[crypto_mod.client_hello_len]u8, client_random: *[32]u8, ephemeral_pub: *const [32]u8) void {
    io.random(client_random);
    @memcpy(out[0..4], crypto_mod.magic);
    out[4] = crypto_mod.protocol_version;
    @memcpy(out[5..37], client_random);
    @memcpy(out[37..69], ephemeral_pub);
}

/// Client side of the handshake over an already-connected TCP stream.
/// Fails unless the server presents exactly `expected_public_key` and proves
/// possession of the matching private key. On failure the stream is closed.
pub fn clientHandshake(io: Io, allocator: Allocator, stream: net.Stream, expected_public_key: PublicKey) HandshakeError!Conn {
    var conn_owned = false;
    errdefer if (!conn_owned) stream.close(io);

    const client_eph = std.crypto.dh.X25519.KeyPair.generate(io);
    var client_random: [32]u8 = undefined;
    var hello: [crypto_mod.client_hello_len]u8 = undefined;
    buildClientHello(io, &hello, &client_random, &client_eph.public_key);
    try Conn.writeRaw(stream, io, &hello);

    var server_hello: [crypto_mod.server_hello_len]u8 = undefined;
    try Conn.readRawExact(stream, io, &server_hello);
    if (!std.mem.eql(u8, server_hello[0..4], crypto_mod.magic) or server_hello[4] != crypto_mod.protocol_version) {
        return error.HandshakeFailed;
    }
    var server_random: [32]u8 = undefined;
    var server_eph_pub: [32]u8 = undefined;
    var identity_pub: [32]u8 = undefined;
    var signature: [64]u8 = undefined;
    @memcpy(&server_random, server_hello[5..37]);
    @memcpy(&server_eph_pub, server_hello[37..69]);
    @memcpy(&identity_pub, server_hello[69..101]);
    @memcpy(&signature, server_hello[101..165]);

    // Pinning check FIRST: refuse any identity other than the expected one.
    if (!std.crypto.timing_safe.eql([32]u8, identity_pub, expected_public_key)) {
        return error.ServerIdentityMismatch;
    }
    // Proof of private-key possession, verified under the PINNED key and
    // bound to both ephemeral keys and both randoms.
    const signed_msg = crypto_mod.ServerSignatureMessage.build(client_random, server_random, client_eph.public_key, server_eph_pub, identity_pub);
    if (!Identity.verify(expected_public_key, &signed_msg, signature)) {
        return error.InvalidServerSignature;
    }

    const shared = std.crypto.dh.X25519.scalarmult(client_eph.secret_key, server_eph_pub) catch
        return error.HandshakeFailed;
    const transcript = crypto_mod.transcriptHash(client_random, server_random, client_eph.public_key, server_eph_pub, identity_pub);
    const keys = crypto_mod.deriveSessionKeys(shared, transcript);

    var conn = try Conn.init(io, allocator, stream, keys, true);
    conn_owned = true;
    errdefer conn.deinit();

    const client_finished = crypto_mod.finishedMac(keys, false, transcript);
    try Conn.writeRaw(stream, io, &client_finished);
    var server_finished: [32]u8 = undefined;
    try Conn.readRawExact(stream, io, &server_finished);
    if (!crypto_mod.finishedMatches(crypto_mod.finishedMac(keys, true, transcript), server_finished)) {
        return error.HandshakeFailed;
    }
    return conn;
}

/// Server side of the handshake over an already-accepted TCP stream.
/// On failure the stream is closed and an error is returned; the listener
/// (and thus the server) is unaffected.
pub fn serverHandshake(io: Io, allocator: Allocator, stream: net.Stream, identity: Identity) HandshakeError!Conn {
    var conn_owned = false;
    errdefer if (!conn_owned) stream.close(io);

    var hello: [crypto_mod.client_hello_len]u8 = undefined;
    try Conn.readRawExact(stream, io, &hello);
    if (!std.mem.eql(u8, hello[0..4], crypto_mod.magic) or hello[4] != crypto_mod.protocol_version) {
        return error.HandshakeFailed;
    }
    var client_random: [32]u8 = undefined;
    var client_eph_pub: [32]u8 = undefined;
    @memcpy(&client_random, hello[5..37]);
    @memcpy(&client_eph_pub, hello[37..69]);

    const server_eph = std.crypto.dh.X25519.KeyPair.generate(io);
    var server_random: [32]u8 = undefined;
    io.random(&server_random);

    const signed_msg = crypto_mod.ServerSignatureMessage.build(client_random, server_random, client_eph_pub, server_eph.public_key, identity.public_key);
    const signature = identity.sign(io, &signed_msg) catch return error.HandshakeFailed;

    var server_hello: [crypto_mod.server_hello_len]u8 = undefined;
    @memcpy(server_hello[0..4], crypto_mod.magic);
    server_hello[4] = crypto_mod.protocol_version;
    @memcpy(server_hello[5..37], &server_random);
    @memcpy(server_hello[37..69], &server_eph.public_key);
    @memcpy(server_hello[69..101], &identity.public_key);
    @memcpy(server_hello[101..165], &signature);
    try Conn.writeRaw(stream, io, &server_hello);

    const shared = std.crypto.dh.X25519.scalarmult(server_eph.secret_key, client_eph_pub) catch
        return error.HandshakeFailed;
    const transcript = crypto_mod.transcriptHash(client_random, server_random, client_eph_pub, server_eph.public_key, identity.public_key);
    const keys = crypto_mod.deriveSessionKeys(shared, transcript);

    var conn = try Conn.init(io, allocator, stream, keys, false);
    conn_owned = true;
    errdefer conn.deinit();

    var client_finished: [32]u8 = undefined;
    try Conn.readRawExact(stream, io, &client_finished);
    if (!crypto_mod.finishedMatches(crypto_mod.finishedMac(keys, false, transcript), client_finished)) {
        return error.HandshakeFailed;
    }
    const server_finished = crypto_mod.finishedMac(keys, true, transcript);
    try Conn.writeRaw(stream, io, &server_finished);
    return conn;
}
