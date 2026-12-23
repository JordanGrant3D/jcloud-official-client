//! jcloud full-screen TUI client entry point (all platforms).
//!
//! All application logic lives in `core.zig`; `client_tui.zig` only draws
//! screens and translates input events into calls on the core API.

const std = @import("std");
const core = @import("core.zig");
const tui_client = @import("client_tui.zig");

pub fn main(init: std.process.Init) void {
    run(init) catch |e| {
        if (!core.alreadyReported(e)) {
            var buf: [512]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "error: {s}\n", .{core.friendlyErrorName(e)}) catch "error\n";
            std.Io.File.stderr().writeStreamingAll(init.io, msg) catch {};
        }
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.arena.allocator();
    core.setupRuntime(init.environ_map);

    const args = try init.minimal.args.toSlice(allocator);
    const opts = try core.parseCliOptions(args);
    if (opts.show_version) {
        core.printVersion(io);
        return;
    }
    if (opts.show_help) {
        core.printCliHelp(io, core.programName("tui"), "jcloud full-screen terminal UI");
        return;
    }
    try core.applyCliOptions(io, allocator, opts);

    if (!opts.headless) {
        const tty_in = std.Io.File.stdin().isTty(io) catch false;
        const tty_out = std.Io.File.stdout().isTty(io) catch false;
        if (!tty_in or !tty_out) {
            std.Io.File.stderr().writeStreamingAll(io, "error: the TUI needs an interactive terminal (stdin and stdout must be a TTY).\n") catch {};
            return error.InvalidArgs;
        }
    }
    core.logEvent(io, "event: startup mode=tui version={s}", .{core.VERSION});
    try tui_client.run(init, opts.headless);
}
