//! jnet — high-level authenticated/encrypted TCP networking for Zig.
//!
//! Quick start (server):
//! ```zig
//! const identity = jnet.Identity.generate(io); // share identity.public_key with clients
//! var server = try jnet.Server.listenOn(io, alloc, "127.0.0.1:9000", identity);
//! defer server.deinit();
//! var dummy: u8 = 0;
//! try server.serve(&dummy, jnet.echoHandler);
//! ```
//!
//! Quick start (client):
//! ```zig
//! var conn = try jnet.connect(io, alloc, "127.0.0.1:9000", identity.public_key);
//! defer conn.deinit();
//! try conn.sendMessage("hello");
//! const reply = try conn.recvMessage(alloc);
//! ```
//!
//! The transport is TCP, and every connection is protected by a
//! TLS-style handshake: the client pins the server's Ed25519 public key,
//! the server proves possession of the private key by signing the
//! handshake transcript, both sides agree forward-secret X25519 session
//! keys (HKDF-SHA256), and all application data travels in
//! ChaCha20-Poly1305 records with replay protection. See README.md for
//! the full protocol description and security notes.

const std = @import("std");

pub const identity = @import("identity.zig");
pub const crypto = @import("crypto.zig");
pub const conn_mod = @import("conn.zig");
pub const server_mod = @import("server.zig");
pub const client_mod = @import("client.zig");
pub const addr = @import("addr.zig");

// Identity & keys.
pub const Identity = identity.Identity;
pub const PublicKey = identity.PublicKey;
pub const parsePublicKeyHex = identity.parsePublicKeyHex;
pub const hexEncodePublicKey = identity.hexEncodePublicKey;
pub const hexEncode32 = identity.hexEncode32;

// Connection + handshake.
pub const Conn = conn_mod.Conn;
pub const HandshakeError = conn_mod.HandshakeError;
pub const max_message_bytes = conn_mod.max_message_bytes;
pub const clientHandshake = conn_mod.clientHandshake;
pub const serverHandshake = conn_mod.serverHandshake;

// Client entry points.
pub const connect = client_mod.connect;
pub const connectTo = client_mod.connectTo;
pub const request = client_mod.request;

// Server entry points.
pub const Server = server_mod.Server;
pub const Handler = server_mod.Handler;
pub const echoHandler = server_mod.echoHandler;

test {
    std.testing.refAllDecls(@This());
    _ = identity;
    _ = crypto;
    _ = conn_mod;
    _ = server_mod;
    _ = client_mod;
    _ = addr;
    _ = @import("integration_tests.zig");
}
