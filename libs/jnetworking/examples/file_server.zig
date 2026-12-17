//! File-receiving server. Clients send a "FILE" marker message followed by
//! a file transfer; the server saves each file into the inbox directory
//! (verifying its SHA-256) and replies with a confirmation.
//!
//! Usage: file-server [address] [seed-file] [inbox-dir]
//!   defaults: "127.0.0.1:9000", ephemeral identity, "zig-out/file-inbox"

const std = @import("std");
const Io = std.Io;
const jnet = @import("jnet");

const Ctx = struct { inbox: Io.Dir };

fn handler(ctx_ptr: *anyopaque, conn: *jnet.Conn) anyerror!void {
    const ctx: *Ctx = @ptrCast(@alignCast(ctx_ptr));
    while (true) {
        const cmd = conn.recvMessage(conn.allocator) catch |err| {
            if (err == error.EndOfStream) return;
            return err;
        };
        defer conn.allocator.free(cmd);
        if (!std.mem.eql(u8, cmd, "FILE")) {
            try conn.sendMessage("expected FILE command");
            continue;
        }
        const received = try conn.recvFile(conn.io, ctx.inbox);
        defer conn.allocator.free(received.name);
        var hex_buf: [64]u8 = undefined;
        hex_buf = jnet.hexEncode32(received.sha256);
        std.debug.print("[file-server] saved {s} ({d} bytes) sha256={s}\n", .{ received.name, received.size, hex_buf });
        const reply = try std.fmt.allocPrint(conn.allocator, "saved {s} ({d} bytes)", .{ received.name, received.size });
        defer conn.allocator.free(reply);
        try conn.sendMessage(reply);
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();
    const args = try init.minimal.args.toSlice(alloc);

    const address = if (args.len > 1) args[1] else "127.0.0.1:9000";
    const inbox_path = if (args.len > 3) args[3] else "zig-out/file-inbox";

    const identity = blk: {
        if (args.len > 2) {
            break :blk try jnet.Identity.loadOrCreate(io, alloc, Io.Dir.cwd(), args[2]);
        }
        break :blk jnet.Identity.generate(io);
    };

    var inbox = try Io.Dir.cwd().createDirPathOpen(io, inbox_path, .{});
    defer inbox.close(io);
    var ctx = Ctx{ .inbox = inbox };

    var server = try jnet.Server.listenOn(io, alloc, address, identity);
    defer server.deinit();

    var stdout_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &stdout_buf);
    try stdout.interface.print("file-server listening on {f}, inbox: {s}\n", .{ server.address(), inbox_path });
    try stdout.interface.print("PUBLIC_KEY={s}\n", .{identity.publicKeyHex()});
    try stdout.interface.flush();

    try server.serveThreaded(&ctx, handler);
}
