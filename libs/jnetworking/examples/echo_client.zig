//! Echo client: sends one message to an echo-server and prints the reply.
//!
//! Usage: echo-client <address> <server-public-key-hex> <message...>
//! Example:
//!   echo-client 127.0.0.1:9000 <64 hex chars> hello there

const std = @import("std");
const Io = std.Io;
const jnet = @import("jnet");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();
    const args = try init.minimal.args.toSlice(alloc);
    if (args.len < 4) {
        std.debug.print("usage: echo-client <address> <server-public-key-hex> <message...>\n", .{});
        return error.InvalidArguments;
    }

    const expected_pub = try jnet.parsePublicKeyHex(args[2]);
    const message = try std.mem.join(alloc, " ", args[3..]);
    defer alloc.free(message);

    const reply = try jnet.request(io, alloc, args[1], expected_pub, message);
    defer alloc.free(reply);

    var stdout_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &stdout_buf);
    try stdout.interface.print("{s}\n", .{reply});
    try stdout.interface.flush();
}
