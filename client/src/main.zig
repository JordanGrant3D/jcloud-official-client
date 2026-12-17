//! jcloud TUI client executable — the client core is `client.zig`
//! and the full-screen interface is `client_tui.zig`.
const std = @import("std");
const client = @import("client.zig");

pub fn main(init: std.process.Init) void {
    client.main(init);
}
