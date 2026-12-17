//! File-sending client for file-server.
//!
//! Usage: file-client <address> <server-public-key-hex> <local-path> [remote-name]
//! The remote name defaults to the local file's base name.

const std = @import("std");
const Io = std.Io;
const jnet = @import("jnet");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();
    const args = try init.minimal.args.toSlice(alloc);
    if (args.len < 4) {
        std.debug.print("usage: file-client <address> <server-public-key-hex> <local-path> [remote-name]\n", .{});
        return error.InvalidArguments;
    }

    const expected_pub = try jnet.parsePublicKeyHex(args[2]);
    var conn = try jnet.connect(io, alloc, args[1], expected_pub);
    defer conn.deinit();
    defer conn.close();

    try conn.sendMessage("FILE");

    const cwd = Io.Dir.cwd();
    const sent = blk: {
        if (args.len > 4) {
            var file = try cwd.openFile(io, args[3], .{});
            defer file.close(io);
            break :blk try conn.sendFileFrom(io, file, args[4]);
        }
        break :blk try conn.sendFile(io, cwd, args[3]);
    };

    var hex_buf: [64]u8 = undefined;
    hex_buf = jnet.hexEncode32(sent.sha256);
    std.debug.print("sent {s} ({d} bytes) sha256={s}\n", .{ sent.name, sent.size, hex_buf });

    const reply = try conn.recvMessage(alloc);
    defer alloc.free(reply);
    std.debug.print("server: {s}\n", .{reply});
}
