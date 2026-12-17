//! TCP listener plus the authenticated-handshake accept loop.
//!
//! Typical server:
//! ```zig
//! var server = try jnet.Server.listen(io, alloc, "127.0.0.1:9000", identity);
//! defer server.deinit();
//! var dummy: u8 = 0;
//! try server.serve(&dummy, echoHandler); // handles connections forever
//! ```
//!
//! `serve` handles one connection at a time; `serveThreaded` spawns a thread
//! per connection (the handler context must then be thread-safe). Both skip
//! connections whose handshake fails (wrong peer, garbage traffic, port
//! scans) without disturbing the listener, and both stop cleanly when
//! `stop()` is called from another thread.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const Allocator = std.mem.Allocator;

const conn_mod = @import("conn.zig");
const addr_mod = @import("addr.zig");
const identity_mod = @import("identity.zig");

pub const Conn = conn_mod.Conn;
pub const Identity = identity_mod.Identity;
pub const Handler = *const fn (ctx: *anyopaque, conn: *Conn) anyerror!void;

pub const Server = struct {
    net_server: net.Server,
    io: Io,
    allocator: Allocator,
    identity: Identity,
    stopped: std.atomic.Value(bool) = .init(false),
    closed: std.atomic.Value(bool) = .init(false),

    /// Listen on an already-resolved IP address. Port 0 picks an ephemeral
    /// port (read it back with `port()`).
    pub fn listen(io: Io, allocator: Allocator, bind_address: net.IpAddress, identity: Identity) !Server {
        const net_server = try bind_address.listen(io, .{ .reuse_address = true });
        return .{
            .net_server = net_server,
            .io = io,
            .allocator = allocator,
            .identity = identity,
        };
    }

    /// Listen by address text such as `"127.0.0.1:9000"`, `"0.0.0.0:9000"`,
    /// `"localhost:0"` or `":9000"`.
    pub fn listenOn(io: Io, allocator: Allocator, address_text: []const u8, identity: Identity) !Server {
        const bind_address = try addr_mod.parse(address_text);
        return listen(io, allocator, bind_address, identity);
    }

    /// The local address the listener is bound to.
    pub fn address(self: *Server) net.IpAddress {
        return self.net_server.socket.address;
    }

    /// The bound port (meaningful when listening on port 0).
    pub fn port(self: *Server) u16 {
        return self.address().getPort();
    }

    pub fn deinit(self: *Server) void {
        if (!self.closed.swap(true, .seq_cst)) {
            self.net_server.deinit(self.io);
        }
    }

    /// Ask a running `serve`/`serveThreaded` loop to stop. Wakes a blocked
    /// `accept` with a throwaway self-connection, which is detected via the
    /// stop flag. Safe to call from a handler or another thread.
    pub fn stop(self: *Server) void {
        self.stopped.store(true, .seq_cst);
        var wake = self.address();
        switch (wake) {
            .ip4 => |*a| {
                if (std.mem.eql(u8, &a.bytes, &.{ 0, 0, 0, 0 })) a.* = .loopback(a.port);
            },
            .ip6 => |*a| {
                if (std.mem.eql(u8, &a.bytes, &@as([16]u8, @splat(0)))) a.* = .loopback(a.port);
            },
        }
        if (wake.connect(self.io, .{ .mode = .stream })) |stream| {
            stream.close(self.io);
        } else |_| {}
    }

    pub fn isStopped(self: *Server) bool {
        return self.stopped.load(.seq_cst);
    }

    /// Accept one TCP connection and run the server handshake on it.
    /// Returns a ready `Conn`, or `error.ServerStopped` when `stop()` was
    /// called while waiting.
    pub fn accept(self: *Server) !Conn {
        const stream = try self.net_server.accept(self.io);
        if (self.isStopped()) {
            stream.close(self.io);
            return error.ServerStopped;
        }
        return conn_mod.serverHandshake(self.io, self.allocator, stream, self.identity);
    }

    fn isHandshakeFailure(err: anyerror) bool {
        return switch (err) {
            error.HandshakeFailed,
            error.EndOfStream,
            error.AuthenticationFailed,
            error.TruncatedStream,
            error.TruncatedMessage,
            error.ConnectionResetByPeer,
            => true,
            else => false,
        };
    }

    /// Accept-and-handle loop, one connection at a time. Failed handshakes
    /// are logged and skipped. The loop returns when `stop()` is called,
    /// the listener fails, or the handler returns an error (which is
    /// propagated after that connection is cleaned up) — so a handler that
    /// wants "serve until told to stop" should return `void` on normal
    /// disconnects, as `echoHandler` does.
    pub fn serve(self: *Server, ctx: *anyopaque, handler: Handler) !void {
        while (!self.isStopped()) {
            var conn = self.accept() catch |err| {
                if (err == error.ServerStopped or self.isStopped()) break;
                if (isHandshakeFailure(err)) {
                    std.log.info("jnet: handshake failed ({s}); continuing", .{@errorName(err)});
                    continue;
                }
                return err;
            };
            defer conn.deinit();
            try handler(ctx, &conn);
            conn.close();
        }
    }

    const ThreadJob = struct {
        server: *Server,
        ctx: *anyopaque,
        handler: Handler,
        conn: Conn,
    };

    fn threadedWorker(job: *ThreadJob) void {
        var conn = job.conn;
        const server = job.server;
        const ctx = job.ctx;
        const handler = job.handler;
        server.allocator.destroy(job);
        defer conn.deinit();
        handler(ctx, &conn) catch |err| {
            if (err != error.EndOfStream) {
                std.log.warn("jnet: handler failed ({s})", .{@errorName(err)});
            }
        };
        conn.close();
    }

    /// Like `serve`, but each connection is handled on its own thread.
    /// The handler context must be thread-safe.
    pub fn serveThreaded(self: *Server, ctx: *anyopaque, handler: Handler) !void {
        while (!self.isStopped()) {
            var conn = self.accept() catch |err| {
                if (err == error.ServerStopped or self.isStopped()) break;
                if (isHandshakeFailure(err)) {
                    std.log.info("jnet: handshake failed ({s}); continuing", .{@errorName(err)});
                    continue;
                }
                return err;
            };
            const job = self.allocator.create(ThreadJob) catch {
                conn.deinit();
                continue;
            };
            job.* = .{ .server = self, .ctx = ctx, .handler = handler, .conn = conn };
            if (std.Thread.spawn(.{}, threadedWorker, .{job})) |thread| {
                thread.detach();
            } else |_| {
                // Fall back to handling inline rather than dropping the peer.
                threadedWorker(job);
            }
        }
    }
};

/// Ready-made handler: echoes every received message back verbatim until
/// the peer closes. Ignores its context.
pub fn echoHandler(ctx: *anyopaque, conn: *Conn) anyerror!void {
    _ = ctx;
    while (true) {
        const msg = conn.recvMessage(conn.allocator) catch |err| {
            if (err == error.EndOfStream) return;
            return err;
        };
        defer conn.allocator.free(msg);
        try conn.sendMessage(msg);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const client_mod_test = @import("client.zig");
const testing = std.testing;
const PublicKey = identity_mod.PublicKey;

fn echoUntilQuit(ctx: *anyopaque, conn: *Conn) anyerror!void {
    _ = ctx;
    while (true) {
        const msg = conn.recvMessage(conn.allocator) catch |err| {
            if (err == error.EndOfStream) return;
            return err;
        };
        defer conn.allocator.free(msg);
        if (std.mem.eql(u8, msg, "quit")) return error.TestServerShutdown;
        try conn.sendMessage(msg);
    }
}

const CountingCtx = struct {
    finished: std.atomic.Value(usize) = .init(0),
};

fn countingEchoHandler(ctx_ptr: *anyopaque, conn: *Conn) anyerror!void {
    const ctx: *CountingCtx = @ptrCast(@alignCast(ctx_ptr));
    defer _ = ctx.finished.fetchAdd(1, .seq_cst);
    try echoHandler(ctx_ptr, conn);
}

fn waitForHandled(ctx: *CountingCtx, want: usize) !void {
    var spins: usize = 0;
    while (ctx.finished.load(.seq_cst) < want) {
        if (spins > 20_000_000) return error.TestUnexpectedResult;
        spins += 1;
        std.atomic.spinLoopHint();
    }
}

test "server: serve() echoes sequentially and stops on handler error" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const identity = Identity.generate(io);

    var server = try Server.listenOn(io, alloc, "127.0.0.1:0", identity);
    defer server.deinit();
    var addr_buf: [64]u8 = undefined;
    const addr_text = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{server.port()});

    const ServeResult = struct { err: ?anyerror = null };
    var result = ServeResult{};
    const ServeCtx = struct {
        server: *Server,
        result: *ServeResult,
        fn run(c: *@This()) void {
            var dummy: u8 = 0;
            c.server.serve(&dummy, echoUntilQuit) catch |e| {
                c.result.err = e;
            };
        }
    };
    var serve_ctx = ServeCtx{ .server = &server, .result = &result };
    const thread = try std.Thread.spawn(.{}, ServeCtx.run, .{&serve_ctx});

    const r1 = try client_mod_test.request(io, alloc, addr_text, identity.public_key, "one");
    defer alloc.free(r1);
    try std.testing.expectEqualStrings("one", r1);
    const r2 = try client_mod_test.request(io, alloc, addr_text, identity.public_key, "two");
    defer alloc.free(r2);
    try std.testing.expectEqualStrings("two", r2);

    // "quit" makes the handler return; serve() then returns that error.
    var conn = try client_mod_test.connect(io, alloc, addr_text, identity.public_key);
    try conn.sendMessage("quit");
    conn.close();
    conn.deinit();

    thread.join();
    try std.testing.expectEqual(error.TestServerShutdown, result.err.?);
}

test "server: serveThreaded handles parallel clients and stop() ends the loop" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const identity = Identity.generate(io);

    var server = try Server.listenOn(io, alloc, "127.0.0.1:0", identity);
    defer server.deinit();
    var addr_buf: [64]u8 = undefined;
    const addr_text = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{server.port()});

    var count_ctx = CountingCtx{};
    const ServeResult = struct { err: ?anyerror = null };
    var result = ServeResult{};
    const ServeCtx = struct {
        server: *Server,
        ctx: *CountingCtx,
        result: *ServeResult,
        fn run(c: *@This()) void {
            c.server.serveThreaded(c.ctx, countingEchoHandler) catch |e| {
                c.result.err = e;
            };
        }
    };
    var serve_ctx = ServeCtx{ .server = &server, .ctx = &count_ctx, .result = &result };
    const serve_thread = try std.Thread.spawn(.{}, ServeCtx.run, .{&serve_ctx});

    const ClientJob = struct {
        io: Io,
        alloc: std.mem.Allocator,
        addr_text: []const u8,
        pub_key: PublicKey,
        index: usize,
        ok: *std.atomic.Value(bool),
        fn run(job: *@This()) void {
            var buf: [64]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "client-{d} hello", .{job.index}) catch return;
            const reply = client_mod_test.request(job.io, job.alloc, job.addr_text, job.pub_key, msg) catch return;
            defer job.alloc.free(reply);
            if (std.mem.eql(u8, reply, msg)) job.ok.store(true, .seq_cst);
        }
    };
    var oks: [8]std.atomic.Value(bool) = undefined;
    for (&oks) |*ok| ok.* = .init(false);
    var threads: [8]std.Thread = undefined;
    var jobs: [8]ClientJob = undefined;
    for (&jobs, &threads, 0..) |*job, *t, i| {
        job.* = .{ .io = io, .alloc = alloc, .addr_text = addr_text, .pub_key = identity.public_key, .index = i, .ok = &oks[i] };
        t.* = try std.Thread.spawn(.{}, ClientJob.run, .{job});
    }
    for (&threads) |*t| t.join();
    for (&oks) |*ok| try std.testing.expect(ok.load(.seq_cst));

    // All handlers saw their clients disconnect cleanly...
    try waitForHandled(&count_ctx, 8);

    // ...and stop() wakes the blocked accept so serveThreaded returns.
    server.stop();
    serve_thread.join();
    try std.testing.expect(result.err == null);
}

test "server: garbage traffic and wrong-key probes do not kill the server" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const identity = Identity.generate(io);

    var server = try Server.listenOn(io, alloc, "127.0.0.1:0", identity);
    defer server.deinit();
    var addr_buf: [64]u8 = undefined;
    const addr_text = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{server.port()});
    const bound = server.address();

    var count_ctx = CountingCtx{};
    const ServeCtx = struct {
        server: *Server,
        ctx: *CountingCtx,
        fn run(c: *@This()) void {
            c.server.serveThreaded(c.ctx, countingEchoHandler) catch {};
        }
    };
    var serve_ctx = ServeCtx{ .server = &server, .ctx = &count_ctx };
    const serve_thread = try std.Thread.spawn(.{}, ServeCtx.run, .{&serve_ctx});

    // 1) Raw garbage bytes, then hang up.
    {
        var stream = try bound.connect(io, .{ .mode = .stream });
        var buf: [16]u8 = undefined;
        var writer = stream.writer(io, &buf);
        try writer.interface.writeAll("GET / HTTP/1.1\r\n\r\n");
        try writer.interface.flush();
        stream.close(io);
    }
    // 2) Correct TCP, plausible handshake, wrong pinned key.
    const wrong = Identity.generate(io);
    try testing.expectError(error.ServerIdentityMismatch, client_mod_test.connect(io, alloc, addr_text, wrong.public_key));

    // 3) A well-behaved client still gets served afterwards.
    const reply = try client_mod_test.request(io, alloc, addr_text, identity.public_key, "still alive");
    defer alloc.free(reply);
    try testing.expectEqualStrings("still alive", reply);

    try waitForHandled(&count_ctx, 1);
    server.stop();
    serve_thread.join();
}
