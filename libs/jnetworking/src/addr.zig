//! Address parsing for the high-level client/server entry points.
//!
//! Accepted forms:
//! * `"127.0.0.1:9000"`       — IPv4 literal
//! * `"0.0.0.0:9000"`         — IPv4 unspecified (listen on all interfaces)
//! * `"[::1]:9000"`           — IPv6 literal
//! * `"localhost:9000"`       — loopback by name
//! * `":9000"`                — unspecified (listen only)
//!
//! Other host names are rejected with `error.UnsupportedHostName` rather
//! than silently doing a DNS lookup: resolve the name yourself and use the
//! `IpAddress` overloads (`connectTo` / `Server.listen`) when you need DNS.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;

pub const ParseAddressError = error{
    InvalidAddress,
    UnsupportedHostName,
} || net.IpAddress.ParseLiteralError;

pub fn parse(text_in: []const u8) ParseAddressError!net.IpAddress {
    const text = std.mem.trim(u8, text_in, " \t\r\n");
    if (text.len == 0) return error.InvalidAddress;

    // Full literal, possibly "[v6]:port".
    if (net.IpAddress.parseLiteral(text)) |addr| return addr else |_| {}

    // host:port split (last colon; bare IPv6 without brackets is rejected
    // because it is ambiguous with the port separator).
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidAddress;
    const host = text[0..colon];
    const port_text = text[colon + 1 ..];
    if (port_text.len == 0) return error.InvalidAddress;
    const port = std.fmt.parseInt(u16, port_text, 10) catch return error.InvalidAddress;

    if (host.len == 0) {
        return .{ .ip4 = .unspecified(port) };
    }
    if (std.mem.eql(u8, host, "localhost")) {
        return .{ .ip4 = .loopback(port) };
    }
    if (net.IpAddress.parseIp4(host, port)) |ip4| return ip4 else |_| {}
    if (net.IpAddress.parseIp6(host, port)) |ip6| return ip6 else |_| {}

    // Bracketed IPv6 without port: "[::1]" — treat as port 0 via literal
    // parser failure above, so report unsupported rather than guessing.
    return error.UnsupportedHostName;
}

test "addr: parses supported forms" {
    const a1 = try parse("127.0.0.1:9000");
    try std.testing.expectEqual(@as(u16, 9000), a1.getPort());

    const a2 = try parse("localhost:0");
    try std.testing.expectEqual(@as(u16, 0), a2.getPort());

    const a3 = try parse(":8080");
    try std.testing.expectEqual(@as(u16, 8080), a3.getPort());

    const a4 = try parse("[::1]:443");
    try std.testing.expectEqual(@as(u16, 443), a4.getPort());

    try std.testing.expectError(error.InvalidAddress, parse("no-port-here"));
    try std.testing.expectError(error.InvalidAddress, parse("127.0.0.1:notaport"));
    try std.testing.expectError(error.UnsupportedHostName, parse("example.com:9000"));
    try std.testing.expectError(error.InvalidAddress, parse(""));
}
