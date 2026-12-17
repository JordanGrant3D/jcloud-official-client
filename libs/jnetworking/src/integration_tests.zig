//! End-to-end tests over real loopback TCP sockets.
//!
//! These exercise the public API exactly as application code would, plus
//! raw-socket impostor/MITM servers that try to break the handshake.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const testing = std.testing;

const conn_mod = @import("conn.zig");
const crypto_mod = @import("crypto.zig");
const identity_mod = @import("identity.zig");

const Conn = conn_mod.Conn;
const Identity = identity_mod.Identity;
const PublicKey = identity_mod.PublicKey;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn listenEphemeral(io: Io) !net.Server {
    const loopback = try net.IpAddress.parse("127.0.0.1", 0);
    return loopback.listen(io, .{});
}

fn tcpConnect(io: Io, address: net.IpAddress) !net.Stream {
    return address.connect(io, .{ .mode = .stream });
}

fn writeRaw(stream: net.Stream, io: Io, bytes: []const u8) !void {
    var buf: [8192]u8 = undefined;
    var w = stream.writer(io, &buf);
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

const OneShotServer = struct {
    listener: *net.Server,
    io: Io,
    alloc: std.mem.Allocator,
    identity: Identity,
    conn: ?Conn = null,
    err: ?anyerror = null,

    fn run(self: *OneShotServer) void {
        const stream = self.listener.accept(self.io) catch |e| {
            self.err = e;
            return;
        };
        self.conn = conn_mod.serverHandshake(self.io, self.alloc, stream, self.identity) catch |e| {
            self.err = e;
            return;
        };
    }
};

const Pair = struct { client: Conn, server: Conn };

/// Connect a client (pinning `expected`) to a one-shot real server with the
/// given identity. Returns the client error if the handshake fails on the
/// client side (after joining the server thread).
fn connectPair(io: Io, alloc: std.mem.Allocator, identity: Identity, expected: PublicKey) !Pair {
    var listener = try listenEphemeral(io);
    defer listener.deinit(io);
    const bound = listener.socket.address;

    var ctx = OneShotServer{ .listener = &listener, .io = io, .alloc = alloc, .identity = identity };
    const thread = try std.Thread.spawn(.{}, OneShotServer.run, .{&ctx});

    var client = clientHandshakeAttempt(io, alloc, bound, expected) catch |err| {
        thread.join();
        return err;
    };
    thread.join();
    if (ctx.err) |e| {
        client.deinit();
        return e;
    }
    return .{ .client = client, .server = ctx.conn.? };
}

fn clientHandshakeAttempt(io: Io, alloc: std.mem.Allocator, address: net.IpAddress, expected: PublicKey) !Conn {
    const stream = try tcpConnect(io, address);
    return conn_mod.clientHandshake(io, alloc, stream, expected);
}

fn patternedByte(i: usize) u8 {
    return @truncate(i * 31 + 7);
}

// ---------------------------------------------------------------------------
// Handshake tests
// ---------------------------------------------------------------------------

test "integration: correct pin connects and both sides can talk" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);

    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    try pair.client.sendMessage("ping from client");
    const got_by_server = try pair.server.recvMessage(alloc);
    defer alloc.free(got_by_server);
    try testing.expectEqualStrings("ping from client", got_by_server);

    try pair.server.sendMessage("pong from server");
    const got_by_client = try pair.client.recvMessage(alloc);
    defer alloc.free(got_by_client);
    try testing.expectEqualStrings("pong from server", got_by_client);
}

test "integration: client rejects server when pinned key is wrong" {
    const io = testing.io;
    const alloc = testing.allocator;
    const real = Identity.generate(io);
    const wrong_pin = Identity.generate(io);

    try testing.expectError(error.ServerIdentityMismatch, connectPair(io, alloc, real, wrong_pin.public_key));
}

test "integration: impostor server with its own keypair is rejected" {
    const io = testing.io;
    const alloc = testing.allocator;
    const real_pub = (try Identity.fromSeed(@splat(0x11))).public_key;
    const impostor = try Identity.fromSeed(@splat(0x22));

    // Server is the impostor (valid handshake with its own key), but the
    // client pins the real server's key.
    try testing.expectError(error.ServerIdentityMismatch, connectPair(io, alloc, impostor, real_pub));
}

// -- Raw fake-server tests ---------------------------------------------------

const FakeConfig = struct {
    present_pub: PublicKey,
    signer: ?Identity = null,
    corrupt_signature: bool = false,
    swap_ephemeral: bool = false,
    garbage_hello: bool = false,
};

const FakeServer = struct {
    listener: *net.Server,
    io: Io,
    config: FakeConfig,

    fn run(self: *FakeServer) void {
        const stream = self.listener.accept(self.io) catch return;
        // Read ClientHello.
        var hello: [crypto_mod.client_hello_len]u8 = undefined;
        readRawExact(stream, self.io, &hello) catch {
            stream.close(self.io);
            return;
        };
        defer stream.close(self.io);

        if (self.config.garbage_hello) {
            var junk: [crypto_mod.server_hello_len]u8 = undefined;
            @memset(&junk, 0xAB);
            writeRaw(stream, self.io, &junk) catch {};
            return;
        }

        var client_random: [32]u8 = undefined;
        var client_eph: [32]u8 = undefined;
        @memcpy(&client_random, hello[5..37]);
        @memcpy(&client_eph, hello[37..69]);

        const signer = self.config.signer.?;
        const real_eph = std.crypto.dh.X25519.KeyPair.generate(self.io);
        const sent_eph = if (self.config.swap_ephemeral)
            std.crypto.dh.X25519.KeyPair.generate(self.io)
        else
            real_eph;
        var server_random: [32]u8 = undefined;
        self.io.random(&server_random);

        const signed = crypto_mod.ServerSignatureMessage.build(client_random, server_random, client_eph, real_eph.public_key, self.config.present_pub);
        var signature = signer.sign(self.io, &signed) catch return;
        if (self.config.corrupt_signature) signature[0] ^= 0xff;

        var server_hello: [crypto_mod.server_hello_len]u8 = undefined;
        @memcpy(server_hello[0..4], crypto_mod.magic);
        server_hello[4] = crypto_mod.protocol_version;
        @memcpy(server_hello[5..37], &server_random);
        @memcpy(server_hello[37..69], &sent_eph.public_key);
        @memcpy(server_hello[69..101], &self.config.present_pub);
        @memcpy(server_hello[101..165], &signature);
        writeRaw(stream, self.io, &server_hello) catch {};

        // Drain whatever the client sends next (usually just a close).
        var drain_buf: [64]u8 = undefined;
        _ = readRawExact(stream, self.io, &drain_buf) catch {};
    }
};

fn expectFakeRejected(io: Io, alloc: std.mem.Allocator, config: FakeConfig, expected: PublicKey, expected_err: anyerror) !void {
    var listener = try listenEphemeral(io);
    defer listener.deinit(io);
    var fake = FakeServer{ .listener = &listener, .io = io, .config = config };
    const thread = try std.Thread.spawn(.{}, FakeServer.run, .{&fake});
    defer thread.join();

    const stream = try tcpConnect(io, listener.socket.address);
    var conn = conn_mod.clientHandshake(io, alloc, stream, expected) catch |e| {
        try testing.expectEqual(expected_err, e);
        return;
    };
    conn.deinit();
    return error.TestUnexpectedResult;
}

test "integration: fake server presenting pinned key but signing with wrong key is rejected" {
    const io = testing.io;
    const alloc = testing.allocator;
    const real = try Identity.fromSeed(@splat(0x33));
    const attacker = try Identity.fromSeed(@splat(0x44));

    try expectFakeRejected(io, alloc, .{
        .present_pub = real.public_key, // claims to be the real server
        .signer = attacker, // but signs with the attacker's key
    }, real.public_key, error.InvalidServerSignature);
}

test "integration: fake server that swaps ephemeral key after signing is rejected" {
    const io = testing.io;
    const alloc = testing.allocator;
    const real = try Identity.fromSeed(@splat(0x55));

    // Signs its own ephemeral key, then sends a different one (classic MITM
    // key substitution). The signature no longer matches the transcript.
    try expectFakeRejected(io, alloc, .{
        .present_pub = real.public_key,
        .signer = real,
        .swap_ephemeral = true,
    }, real.public_key, error.InvalidServerSignature);
}

test "integration: fake server with corrupted signature is rejected" {
    const io = testing.io;
    const alloc = testing.allocator;
    const real = try Identity.fromSeed(@splat(0x66));

    try expectFakeRejected(io, alloc, .{
        .present_pub = real.public_key,
        .signer = real,
        .corrupt_signature = true,
    }, real.public_key, error.InvalidServerSignature);
}

test "integration: garbage handshake bytes are rejected" {
    const io = testing.io;
    const alloc = testing.allocator;
    const real = Identity.generate(io);

    try expectFakeRejected(io, alloc, .{
        .present_pub = real.public_key,
        .garbage_hello = true,
    }, real.public_key, error.HandshakeFailed);
}

// ---------------------------------------------------------------------------
// Message & stream tests
// ---------------------------------------------------------------------------

test "integration: empty and binary messages round-trip" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    try pair.client.sendMessage("");
    const empty = try pair.server.recvMessage(alloc);
    defer alloc.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);

    var binary: [1024]u8 = undefined;
    for (&binary, 0..) |*b, i| b.* = @truncate(i);
    try pair.server.sendMessage(&binary);
    const got = try pair.client.recvMessage(alloc);
    defer alloc.free(got);
    try testing.expectEqualSlices(u8, &binary, got);
}

test "integration: large 2 MiB message round-trips byte-exact" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    const payload = try alloc.alloc(u8, 2 * 1024 * 1024);
    defer alloc.free(payload);
    for (payload, 0..) |*b, i| b.* = patternedByte(i);

    try pair.client.sendMessage(payload);
    const got = try pair.server.recvMessage(alloc);
    defer alloc.free(got);
    try testing.expectEqualSlices(u8, payload, got);
}

test "integration: many messages arrive strictly in order, pings interleaved" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    const sender = try std.Thread.spawn(.{}, struct {
        fn run(conn: *Conn) void {
            var i: usize = 0;
            while (i < 300) : (i += 1) {
                if (i % 100 == 0 and i != 0) conn.ping() catch return;
                var buf: [32]u8 = undefined;
                const text = std.fmt.bufPrint(&buf, "msg-{d}", .{i}) catch return;
                conn.sendMessage(text) catch return;
            }
        }
    }.run, .{&pair.client});

    var i: usize = 0;
    while (i < 300) : (i += 1) {
        const msg = try pair.server.recvMessage(alloc);
        defer alloc.free(msg);
        var buf: [32]u8 = undefined;
        const expected = try std.fmt.bufPrint(&buf, "msg-{d}", .{i});
        try testing.expectEqualStrings(expected, msg);
    }
    sender.join();
}

test "integration: ping from either side does not disturb the stream" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    try pair.client.ping();
    try pair.server.ping();
    try pair.client.sendMessage("still in sync");
    const got = try pair.server.recvMessage(alloc);
    defer alloc.free(got);
    try testing.expectEqualStrings("still in sync", got);
}

test "integration: stream writeAll/readExact moves megabytes and tolerates tiny reads" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    const total = 3 * 1024 * 1024 + 12345;
    const payload = try alloc.alloc(u8, total);
    defer alloc.free(payload);
    for (payload, 0..) |*b, i| b.* = patternedByte(i);

    const writer_ctx = struct { conn: *Conn, data: []const u8 };
    const writer = try std.Thread.spawn(.{}, struct {
        fn run(ctx: writer_ctx) void {
            // Irregular chunk sizes on purpose.
            var off: usize = 0;
            const sizes = [_]usize{ 1, 7, 4096, 65536, 100000, 3 };
            var k: usize = 0;
            while (off < ctx.data.len) {
                const n = @min(sizes[k % sizes.len], ctx.data.len - off);
                ctx.conn.writeAll(ctx.data[off..][0..n]) catch return;
                off += n;
                k += 1;
            }
        }
    }.run, .{writer_ctx{ .conn = &pair.client, .data = payload }});

    // Read the first 700 bytes seven-at-a-time, the rest in one exact read.
    var tiny: [7]u8 = undefined;
    var got_count: usize = 0;
    while (got_count < 700) {
        const n = try pair.server.read(&tiny);
        try testing.expect(n > 0 and n <= 7);
        try testing.expectEqualSlices(u8, payload[got_count..][0..n], tiny[0..n]);
        got_count += n;
    }
    const rest = try alloc.alloc(u8, total - got_count);
    defer alloc.free(rest);
    try pair.server.readExact(rest);
    try testing.expectEqualSlices(u8, payload[got_count..], rest);
    writer.join();
}

test "integration: oversized outgoing message is rejected and connection stays usable" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    const too_big = try alloc.alloc(u8, conn_mod.max_message_bytes + 1);
    defer alloc.free(too_big);
    try testing.expectError(error.MessageTooLarge, pair.client.sendMessage(too_big));

    try pair.client.sendMessage("after rejection");
    const got = try pair.server.recvMessage(alloc);
    defer alloc.free(got);
    try testing.expectEqualStrings("after rejection", got);
}

test "integration: oversized incoming message header breaks the connection safely" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    // Lie about the message length (write stream bytes directly).
    try pair.client.writeAll(&.{ 0xff, 0xff, 0xff, 0xff });
    try testing.expectError(error.MessageTooLarge, pair.server.recvMessage(alloc));
    // And the connection refuses further work instead of desynchronising.
    try testing.expectError(error.ConnectionBroken, pair.server.recvMessage(alloc));
}

test "integration: call() request/response works both ways" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    const responder = try std.Thread.spawn(.{}, struct {
        fn run(conn: *Conn) void {
            const req = conn.recvMessage(conn.allocator) catch return;
            defer conn.allocator.free(req);
            const reply = std.fmt.allocPrint(conn.allocator, "answer to {s}", .{req}) catch return;
            defer conn.allocator.free(reply);
            conn.sendMessage(reply) catch return;
        }
    }.run, .{&pair.server});

    const reply = try pair.client.call(alloc, "the question");
    defer alloc.free(reply);
    try testing.expectEqualStrings("answer to the question", reply);
    responder.join();
}

test "integration: concurrent senders cannot interleave message bytes" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    const thread_count = 4;
    const per_thread = 50;
    var threads: [thread_count]std.Thread = undefined;
    for (&threads, 0..) |*t, tid| {
        t.* = try std.Thread.spawn(.{}, struct {
            fn run(conn: *Conn, id: usize, a: std.mem.Allocator) void {
                _ = a;
                var seq: usize = 0;
                while (seq < 50) : (seq += 1) {
                    var buf: [32]u8 = undefined;
                    const text = std.fmt.bufPrint(&buf, "t{d}-{d}", .{ id, seq }) catch return;
                    conn.sendMessage(text) catch return;
                }
            }
        }.run, .{ &pair.client, tid, alloc });
    }

    var next_expected: [thread_count]usize = @splat(0);
    var received: usize = 0;
    while (received < thread_count * per_thread) : (received += 1) {
        const msg = try pair.server.recvMessage(alloc);
        defer alloc.free(msg);
        try testing.expect(msg.len >= 3 and msg[0] == 't');
        const tid = msg[1] - '0';
        const seq = try std.fmt.parseInt(usize, msg[3..], 10);
        try testing.expectEqual(next_expected[tid], seq);
        next_expected[tid] += 1;
    }
    for (&threads) |*t| t.join();
}

// ---------------------------------------------------------------------------
// Close semantics
// ---------------------------------------------------------------------------

test "integration: graceful close is seen as clean end-of-stream by the peer" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    pair.client.close();
    try testing.expectError(error.EndOfStream, pair.server.recvMessage(alloc));
}

test "integration: server-initiated close is seen by the client" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    pair.server.close();
    try testing.expectError(error.EndOfStream, pair.client.recvMessage(alloc));
}

test "integration: abrupt socket close (no close_notify) fails receives, never hangs" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.server.deinit();

    pair.client.deinit(); // socket closed without close_notify
    const result = pair.server.recvMessage(alloc);
    try testing.expectError(error.EndOfStream, result);
}

test "integration: truncated record from peer is rejected" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);

    var listener = try listenEphemeral(io);
    defer listener.deinit(io);

    const ServerCtx = struct {
        listener: *net.Server,
        io: Io,
        alloc: std.mem.Allocator,
        identity: Identity,
        fn run(self: *@This()) void {
            var conn = self_listenerHandshake(self) catch return;
            // Send half a record header, then slam the socket shut.
            var w = conn.stream.writer(self.io, conn.write_buf);
            w.interface.writeAll(&.{ 0x00, 0x05 }) catch {};
            w.interface.flush() catch {};
            conn.deinit(); // closes the socket mid-record
        }
        fn self_listenerHandshake(self: *@This()) !Conn {
            const stream = try self.listener.accept(self.io);
            return conn_mod.serverHandshake(self.io, self.alloc, stream, self.identity);
        }
    };
    var sctx = ServerCtx{ .listener = &listener, .io = io, .alloc = alloc, .identity = identity };
    const thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});

    var client = try clientHandshakeAttempt(io, alloc, listener.socket.address, identity.public_key);
    defer client.deinit();
    const result = client.recvMessage(alloc);
    if (result) |msg| {
        alloc.free(msg);
        return error.TestUnexpectedResult;
    } else |_| {}
    thread.join();
}

// ---------------------------------------------------------------------------
// File transfer tests
// ---------------------------------------------------------------------------

fn fileHeaderBytes(allocator: std.mem.Allocator, name: []const u8, size: u64) ![]u8 {
    const out = try allocator.alloc(u8, 6 + 8 + 2 + name.len);
    @memcpy(out[0..6], "JFILE1");
    std.mem.writeInt(u64, out[6..14], size, .big);
    std.mem.writeInt(u16, out[14..16], @intCast(name.len), .big);
    @memcpy(out[16..], name);
    return out;
}

test "integration: binary file transfer is byte-exact and hash-verified" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    const contents = try alloc.alloc(u8, 300 * 1024 + 17);
    defer alloc.free(contents);
    for (contents, 0..) |*b, i| b.* = patternedByte(i);
    try src_tmp.dir.writeFile(io, .{ .sub_path = "payload.bin", .data = contents });

    const sent = try pair.client.sendFile(io, src_tmp.dir, "payload.bin");
    try testing.expectEqual(@as(u64, contents.len), sent.size);

    const received = try pair.server.recvFile(io, dst_tmp.dir);
    defer alloc.free(received.name);
    try testing.expectEqualStrings("payload.bin", received.name);
    try testing.expectEqual(sent.sha256, received.sha256);

    const on_disk = try dst_tmp.dir.readFileAlloc(io, "payload.bin", alloc, .limited(1024 * 1024));
    defer alloc.free(on_disk);
    try testing.expectEqualSlices(u8, contents, on_disk);
}

test "integration: empty file transfers cleanly" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    try src_tmp.dir.writeFile(io, .{ .sub_path = "empty.txt", .data = "" });
    _ = try pair.client.sendFile(io, src_tmp.dir, "empty.txt");
    const received = try pair.server.recvFile(io, dst_tmp.dir);
    defer alloc.free(received.name);
    try testing.expectEqual(@as(u64, 0), received.size);
    const on_disk = try dst_tmp.dir.readFileAlloc(io, "empty.txt", alloc, .limited(16));
    defer alloc.free(on_disk);
    try testing.expectEqual(@as(usize, 0), on_disk.len);
}

test "integration: forged path-traversal file name is rejected and writes nothing" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    const header = try fileHeaderBytes(alloc, "../evil.txt", 3);
    defer alloc.free(header);
    try pair.client.sendMessage(header);
    try pair.client.writeAll("abc");
    try pair.client.sendMessage(&@as([32]u8, @splat(0)));

    try testing.expectError(error.InvalidFileName, pair.server.recvFile(io, dst_tmp.dir));

    // Nothing was written inside the destination directory.
    var f = dst_tmp.dir.openFile(io, "evil.txt", .{}) catch |e| blk: {
        try testing.expectEqual(error.FileNotFound, e);
        break :blk null;
    };
    if (f) |*file| {
        file.close(io);
        return error.TestUnexpectedResult;
    }
}

test "integration: file with wrong SHA-256 trailer is rejected and deleted" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    const header = try fileHeaderBytes(alloc, "x.bin", 3);
    defer alloc.free(header);
    try pair.client.sendMessage(header);
    try pair.client.writeAll("abc");
    try pair.client.sendMessage(&@as([32]u8, @splat(0xEE)));

    try testing.expectError(error.FileHashMismatch, pair.server.recvFile(io, dst_tmp.dir));
    try testing.expectError(error.FileNotFound, dst_tmp.dir.openFile(io, "x.bin", .{}));
}

test "integration: sendFileBytes and recvFileTo with explicit destination" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);
    var pair = try connectPair(io, alloc, identity, identity.public_key);
    defer pair.client.deinit();
    defer pair.server.deinit();

    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    _ = try pair.client.sendFileBytes("report.txt", "quarterly numbers go here");
    const received = try pair.server.recvFileTo(io, dst_tmp.dir, "renamed.txt");
    defer alloc.free(received.name);
    try testing.expectEqualStrings("report.txt", received.name);
    const on_disk = try dst_tmp.dir.readFileAlloc(io, "renamed.txt", alloc, .limited(1024));
    defer alloc.free(on_disk);
    try testing.expectEqualStrings("quarterly numbers go here", on_disk);
}

// ---------------------------------------------------------------------------
// MITM proxy: flip one ciphertext byte in transit
// ---------------------------------------------------------------------------

const Pump = struct {
    src: net.Stream,
    dst: net.Stream,
    io: Io,
    flip_at: ?usize,
    fn run(self: *Pump) void {
        var buf: [4096]u8 = undefined;
        var seen: usize = 0;
        while (true) {
            var iovecs = [_][]u8{&buf};
            const n = self.src.read(self.io, &iovecs) catch break;
            if (n == 0) break;
            if (self.flip_at) |at| {
                if (seen <= at and at < seen + n) {
                    buf[at - seen] ^= 0xff;
                    self.flip_at = null;
                }
            }
            seen += n;
            writeRaw(self.dst, self.io, buf[0..n]) catch break;
        }
        self.dst.shutdown(self.io, .send) catch {};
    }
};

test "integration: MITM flipping a ciphertext byte makes records fail authentication" {
    const io = testing.io;
    const alloc = testing.allocator;
    const identity = Identity.generate(io);

    // Real server: handshake, then expect one message to fail authentication.
    var real_listener = try listenEphemeral(io);
    defer real_listener.deinit(io);
    var srv_ctx = OneShotServer{ .listener = &real_listener, .io = io, .alloc = alloc, .identity = identity };
    const srv_thread = try std.Thread.spawn(.{}, OneShotServer.run, .{&srv_ctx});

    // Proxy listener.
    var proxy_listener = try listenEphemeral(io);
    defer proxy_listener.deinit(io);

    const proxy_thread = try std.Thread.spawn(.{}, struct {
        fn run(client_listener: *net.Server, real_address: net.IpAddress, io_: Io, alloc_: std.mem.Allocator) void {
            _ = alloc_;
            const client_stream = client_listener.accept(io_) catch return;
            const real_stream = real_address.connect(io_, .{ .mode = .stream }) catch return;
            var c2s = Pump{ .src = client_stream, .dst = real_stream, .io = io_, .flip_at = 250 };
            var s2c = Pump{ .src = real_stream, .dst = client_stream, .io = io_, .flip_at = null };
            const t1 = std.Thread.spawn(.{}, Pump.run, .{&c2s}) catch return;
            const t2 = std.Thread.spawn(.{}, Pump.run, .{&s2c}) catch return;
            t1.join();
            t2.join();
            client_stream.close(io_);
            real_stream.close(io_);
        }
    }.run, .{ &proxy_listener, real_listener.socket.address, io, alloc });

    var client = try clientHandshakeAttempt(io, alloc, proxy_listener.socket.address, identity.public_key);
    defer client.deinit();

    // ~1000-byte message: its record ciphertext spans the flip offset (250).
    const payload: [1000]u8 = @splat('A');
    try client.sendMessage(&payload);
    client.close();

    srv_thread.join();
    if (srv_ctx.conn) |*server_conn| {
        const result = server_conn.recvMessage(alloc);
        if (result) |msg| {
            alloc.free(msg);
            server_conn.deinit();
            return error.TestUnexpectedResult;
        } else |err| {
            try testing.expectEqual(error.AuthenticationFailed, err);
        }
        server_conn.deinit();
    } else {
        return error.TestUnexpectedResult;
    }
    proxy_thread.join();
}
