//! `zig build run` — a self-contained loopback demo of the whole API:
//! identity generation, pinned handshake, message echo, and a verified
//! file transfer. No other process is needed.

const std = @import("std");
const Io = std.Io;
const jnet = @import("jnet");

const DemoCtx = struct {
    dest_dir: Io.Dir,
    file_result: ?jnet.Conn.ReceivedFile = null,
    serve_err: ?anyerror = null,
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();

    var stdout_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &stdout_buf);
    const out = &stdout.interface;
    defer out.flush() catch {};

    const identity = jnet.Identity.generate(io);
    try out.print("server public key (pin this in clients): {s}\n", .{identity.publicKeyHex()});
    try out.print("server fingerprint:                  {s}\n", .{jnet.Identity.fingerprintHex(identity.public_key)});

    var server = try jnet.Server.listenOn(io, alloc, "127.0.0.1:0", identity);
    defer server.deinit();
    const port = server.port();
    try out.print("listening on 127.0.0.1:{d}\n", .{port});
    try out.flush();

    var inbox = try Io.Dir.cwd().createDirPathOpen(io, "zig-out/demo-inbox", .{});
    defer inbox.close(io);

    var ctx = DemoCtx{ .dest_dir = inbox };
    const serve_thread = try std.Thread.spawn(.{}, serveMain, .{ &server, &ctx });
    defer {
        server.stop();
        serve_thread.join();
    }

    var addr_buf: [64]u8 = undefined;
    const addr_text = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{port});

    // Wrong key must be rejected before we do anything real:
    const wrong = jnet.Identity.generate(io);
    if (jnet.connect(io, alloc, addr_text, wrong.public_key)) |bad_conn| {
        var c = bad_conn;
        c.deinit();
        try out.print("ERROR: connection with wrong pinned key was accepted!\n", .{});
        return error.DemoFailed;
    } else |err| {
        try out.print("wrong-key connection correctly rejected: {s}\n", .{@errorName(err)});
        try out.flush();
    }

    var conn = try jnet.connect(io, alloc, addr_text, identity.public_key);
    defer conn.deinit();

    try conn.sendMessage("hello jnet");
    const reply = try conn.recvMessage(alloc);
    defer alloc.free(reply);
    try out.print("[client] reply: {s}\n", .{reply});

    // File transfer: create a local file, send it, expect the server's ack.
    const cwd = Io.Dir.cwd();
    try cwd.writeFile(io, .{ .sub_path = "zig-out/demo-demo.txt", .data = "file contents sent over the encrypted channel\n" });
    try conn.sendMessage("SEND_FILE");
    const sent = try conn.sendFile(io, cwd, "zig-out/demo-demo.txt");
    try out.print("[client] sent file {s} ({d} bytes)\n", .{ sent.name, sent.size });

    const ack = try conn.recvMessage(alloc);
    defer alloc.free(ack);
    try out.print("[client] server ack: {s}\n", .{ack});

    conn.close();
    try out.print("demo OK\n", .{});
}

// The demo handler is defined as a function below because it needs the
// file-receiving step between the echo and the acknowledgement.
fn serveMain(server: *jnet.Server, ctx: *DemoCtx) void {
    server.serveThreaded(ctx, demoHandler) catch |err| {
        ctx.serve_err = err;
    };
}

fn demoHandler(ctx_ptr: *anyopaque, conn: *jnet.Conn) anyerror!void {
    const ctx: *DemoCtx = @ptrCast(@alignCast(ctx_ptr));
    const first = try conn.recvMessage(conn.allocator);
    defer conn.allocator.free(first);
    std.debug.print("[server] received message: {s}\n", .{first});
    const echo = try std.fmt.allocPrint(conn.allocator, "echo: {s}", .{first});
    defer conn.allocator.free(echo);
    try conn.sendMessage(echo);

    const cmd = try conn.recvMessage(conn.allocator);
    defer conn.allocator.free(cmd);
    if (!std.mem.eql(u8, cmd, "SEND_FILE")) return error.UnexpectedCommand;

    const received = try conn.recvFile(conn.io, ctx.dest_dir);
    ctx.file_result = received;
    var hex_buf: [64]u8 = undefined;
    hex_buf = jnet.hexEncode32(received.sha256);
    std.debug.print("[server] received file {s} ({d} bytes) sha256={s}\n", .{ received.name, received.size, hex_buf });
    try conn.sendMessage("file received and verified");
}
