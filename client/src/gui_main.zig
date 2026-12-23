//! jcloud GUI client entry point (Linux and macOS).
//!
//! All application logic lives in `core.zig`; `client_tui.zig` holds the
//! shared screens and `client_gui.zig` implements the Ultralight rendering
//! backend. This file only wires argument parsing, startup and shutdown.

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
        core.printCliHelp(io, core.programName("gui"), "jcloud desktop GUI");
        return;
    }
    try core.applyCliOptions(io, allocator, opts);
    core.logEvent(io, "event: startup mode=gui version={s}", .{core.VERSION});
    try tui_client.run(init, opts.headless);
}
