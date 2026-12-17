//! Client entry points: connect (with pinned server identity) and a
//! one-shot request/response helper.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const Allocator = std.mem.Allocator;

const conn_mod = @import("conn.zig");
const addr_mod = @import("addr.zig");
const identity_mod = @import("identity.zig");

pub const Conn = conn_mod.Conn;
pub const PublicKey = identity_mod.PublicKey;

/// Connect to a server at an already-resolved IP address, verifying it
/// presents exactly `expected_server_public_key`. The connection is only
/// returned after the cryptographic handshake has fully succeeded.
pub fn connectTo(io: Io, allocator: Allocator, address: net.IpAddress, expected_server_public_key: PublicKey) conn_mod.HandshakeError!Conn {
    const stream = try address.connect(io, .{ .mode = .stream });
    return conn_mod.clientHandshake(io, allocator, stream, expected_server_public_key);
}

/// Connect by address text such as `"127.0.0.1:9000"`, `"[::1]:9000"` or
/// `"localhost:9000"`, verifying the pinned server public key.
pub fn connect(io: Io, allocator: Allocator, address_text: []const u8, expected_server_public_key: PublicKey) !Conn {
    const address = try addr_mod.parse(address_text);
    return connectTo(io, allocator, address, expected_server_public_key);
}

/// One-shot request/response: connect, send one message, wait for one
/// reply message, close cleanly, and return the reply (caller frees).
/// This is the shortest possible client program:
///
/// ```zig
/// const reply = try jnet.request(io, alloc, "127.0.0.1:9000", server_pub, "ping");
/// defer alloc.free(reply);
/// ```
pub fn request(io: Io, allocator: Allocator, address_text: []const u8, expected_server_public_key: PublicKey, payload: []const u8) ![]u8 {
    var conn = try connect(io, allocator, address_text, expected_server_public_key);
    defer conn.deinit();
    const reply = try conn.call(allocator, payload);
    conn.close();
    return reply;
}
