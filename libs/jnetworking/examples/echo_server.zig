//! Echo server: every message a client sends is echoed straight back.
//!
//! Usage: echo-server [address] [seed-file]
//!   address    default "127.0.0.1:9000"
//!   seed-file  if given, the server identity is loaded from (or saved
//!              to) this file so clients can pin a stable public key.
//!
//! The server prints its public key on startup; give that key to every
//! client. Clients refuse to talk to any server presenting a different key.

const std = @import("std");
const Io = std.Io;
const jnet = @import("jnet");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();
    const args = try init.minimal.args.toSlice(alloc);

    const address = if (args.len > 1) args[1] else "127.0.0.1:9000";

    const identity = blk: {
        if (args.len > 2) {
            break :blk try jnet.Identity.loadOrCreate(io, alloc, Io.Dir.cwd(), args[2]);
        }
        break :blk jnet.Identity.generate(io);
    };

    var stdout_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &stdout_buf);
    const out = &stdout.interface;

    var server = try jnet.Server.listenOn(io, alloc, address, identity);
    defer server.deinit();
    try out.print("echo-server listening on {f}\n", .{server.address()});
    try out.print("PUBLIC_KEY={s}\n", .{identity.publicKeyHex()});
    try out.flush();

    var dummy: u8 = 0;
    try server.serveThreaded(&dummy, jnet.echoHandler);
}
