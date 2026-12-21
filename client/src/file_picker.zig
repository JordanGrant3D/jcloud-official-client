//! Native operating-system file picker used by the upload and download screens.
//!
//! The client has no cross-platform dialog toolkit, so each supported desktop
//! platform is backed by the tool its OS ships with:
//!   * macOS: `osascript` (`choose file` / `choose file name`)
//!   * Windows: PowerShell + `System.Windows.Forms` OpenFileDialog/SaveFileDialog
//!   * Linux/BSD: `zenity`, `kdialog`, `yad`, or `qarma` when present and a
//!     graphical session is available
//!
//! When no picker can be detected (or the OS is unknown to this module),
//! `detect` returns `.none` and the screens fall back to their absolute-path
//! text fields.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const Mode = enum { open_file, save_file };

pub const Backend = enum {
    none,
    zenity,
    kdialog,
    yad,
    qarma,
    macos_osascript,
    windows_powershell,
};

pub const Options = struct {
    title: []const u8 = "",
    /// Existing directory to start browsing in, if known.
    initial_dir: ?[]const u8 = null,
    /// Suggested file name for save dialogs.
    default_name: ?[]const u8 = null,
};

pub const PickResult = union(enum) {
    /// A path selected by the user; owned by the caller.
    selected: []u8,
    /// The user closed/cancelled the dialog.
    cancelled,
    /// The picker could not be launched (missing helper, no display, etc.).
    unavailable,
};

const Command = struct {
    argv: []const []const u8,
};

fn hasNonEmpty(env: *const std.process.Environ.Map, key: []const u8) bool {
    const value = env.get(key) orelse return false;
    return value.len > 0;
}

fn executableExists(io: Io, candidate: []const u8) bool {
    if (std.fs.path.isAbsolute(candidate)) {
        Io.Dir.accessAbsolute(io, candidate, .{ .execute = true, .read = true }) catch return false;
        return true;
    }
    Io.Dir.cwd().access(io, candidate, .{ .execute = true, .read = true }) catch return false;
    return true;
}

fn findInPath(io: Io, path_env: []const u8, name: []const u8) bool {
    const sep: u8 = if (builtin.os.tag == .windows) ';' else ':';
    var it = std.mem.splitScalar(u8, path_env, sep);
    while (it.next()) |raw_dir| {
        const dir = if (raw_dir.len == 0) "." else raw_dir;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const candidate = std.fmt.bufPrint(&buf, "{s}{c}{s}", .{
            dir,
            std.fs.path.sep,
            name,
        }) catch continue;
        if (executableExists(io, candidate)) return true;
    }
    return false;
}

fn linuxBackend(io: Io, env: *const std.process.Environ.Map) Backend {
    // A picker needs a graphical session; in a pure TUI/SSH session there is
    // nothing to show, so let the screen use its path field instead.
    if (!hasNonEmpty(env, "DISPLAY") and !hasNonEmpty(env, "WAYLAND_DISPLAY")) return .none;
    const path_env = env.get("PATH") orelse return .none;

    var prefer_kde = false;
    if (env.get("XDG_CURRENT_DESKTOP")) |desktop| {
        prefer_kde = std.ascii.findIgnoreCasePos(desktop, 0, "kde") != null or
            std.ascii.findIgnoreCasePos(desktop, 0, "plasma") != null;
    }

    const candidates = [_]struct { name: []const u8, backend: Backend }{
        .{ .name = "zenity", .backend = .zenity },
        .{ .name = "kdialog", .backend = .kdialog },
        .{ .name = "yad", .backend = .yad },
        .{ .name = "qarma", .backend = .qarma },
    };
    if (prefer_kde) {
        if (findInPath(io, path_env, "kdialog")) return .kdialog;
    }
    for (candidates) |cand| {
        if (findInPath(io, path_env, cand.name)) return cand.backend;
    }
    return .none;
}

/// Pick the best available native file-picker backend for this machine.
/// `env` carries the process environment (PATH and display variables) so
/// detection stays deterministic in tests.
pub fn detect(io: Io, env: ?*const std.process.Environ.Map) Backend {
    if (env == null) return .none;
    return switch (builtin.os.tag) {
        .macos => .macos_osascript,
        .windows => .windows_powershell,
        .linux, .freebsd, .netbsd, .openbsd, .dragonfly => linuxBackend(io, env.?),
        else => .none,
    };
}

fn appleScriptString(alloc: std.mem.Allocator, text: []const u8) ![]u8 {
    const escaped_slash = try std.mem.replaceOwned(u8, alloc, text, "\\", "\\\\");
    const escaped_quote = try std.mem.replaceOwned(u8, alloc, escaped_slash, "\"", "\\\"");
    const no_cr = try std.mem.replaceOwned(u8, alloc, escaped_quote, "\r", " ");
    return std.mem.replaceOwned(u8, alloc, no_cr, "\n", " ");
}

fn powerShellString(alloc: std.mem.Allocator, text: []const u8) ![]u8 {
    const escaped_quote = try std.mem.replaceOwned(u8, alloc, text, "'", "''");
    const no_cr = try std.mem.replaceOwned(u8, alloc, escaped_quote, "\r", " ");
    return std.mem.replaceOwned(u8, alloc, no_cr, "\n", " ");
}

fn zenitySelection(alloc: std.mem.Allocator, mode: Mode, opts: Options) !?[]u8 {
    if (opts.initial_dir) |dir| {
        if (mode == .save_file) {
            if (opts.default_name) |name| {
                if (name.len > 0) {
                    return try std.fs.path.join(alloc, &.{ dir, std.fs.path.basename(name) });
                }
            }
        }
        if (dir.len > 0 and dir[dir.len - 1] == std.fs.path.sep) {
            return try alloc.dupe(u8, dir);
        }
        return try std.fmt.allocPrint(alloc, "{s}{c}", .{ dir, std.fs.path.sep });
    }
    if (mode == .save_file) {
        if (opts.default_name) |name| {
            if (name.len > 0) return try alloc.dupe(u8, std.fs.path.basename(name));
        }
    }
    return null;
}

fn buildCommand(
    alloc: std.mem.Allocator,
    backend: Backend,
    mode: Mode,
    opts: Options,
) !Command {
    switch (backend) {
        .none => return error.Unsupported,
        .zenity, .yad, .qarma => {
            var args = std.ArrayList([]const u8).empty;
            try args.append(alloc, @tagName(backend));
            try args.append(alloc, "--file-selection");
            if (opts.title.len > 0) {
                try args.append(alloc, try std.fmt.allocPrint(alloc, "--title={s}", .{opts.title}));
            }
            if (mode == .save_file) {
                try args.append(alloc, "--save");
                try args.append(alloc, "--confirm-overwrite");
            }
            if (try zenitySelection(alloc, mode, opts)) |selection| {
                try args.append(alloc, try std.fmt.allocPrint(alloc, "--filename={s}", .{selection}));
            }
            return .{ .argv = try args.toOwnedSlice(alloc) };
        },
        .kdialog => {
            var args = std.ArrayList([]const u8).empty;
            try args.append(alloc, "kdialog");
            if (opts.title.len > 0) {
                try args.append(alloc, "--title");
                try args.append(alloc, opts.title);
            }
            try args.append(alloc, if (mode == .save_file) "--getsavefilename" else "--getopenfilename");
            try args.append(alloc, opts.initial_dir orelse ".");
            return .{ .argv = try args.toOwnedSlice(alloc) };
        },
        .macos_osascript => {
            const title = try appleScriptString(alloc, if (opts.title.len > 0) opts.title else "Choose a file");
            var script: []const u8 = undefined;
            if (mode == .save_file) {
                const default_name = try appleScriptString(alloc, opts.default_name orelse "");
                const location = if (opts.initial_dir) |dir| blk: {
                    const escaped_dir = try appleScriptString(alloc, dir);
                    break :blk try std.fmt.allocPrint(alloc, " default location (POSIX file \"{s}\")", .{escaped_dir});
                } else "";
                if (default_name.len > 0) {
                    script = try std.fmt.allocPrint(
                        alloc,
                        "POSIX path of (choose file name with prompt \"{s}\"{s} default name \"{s}\")",
                        .{ title, location, default_name },
                    );
                } else {
                    script = try std.fmt.allocPrint(
                        alloc,
                        "POSIX path of (choose file name with prompt \"{s}\"{s})",
                        .{ title, location },
                    );
                }
            } else {
                const location = if (opts.initial_dir) |dir| blk: {
                    const escaped_dir = try appleScriptString(alloc, dir);
                    break :blk try std.fmt.allocPrint(alloc, " default location (POSIX file \"{s}\")", .{escaped_dir});
                } else "";
                script = try std.fmt.allocPrint(
                    alloc,
                    "POSIX path of (choose file with prompt \"{s}\"{s})",
                    .{ title, location },
                );
            }
            const argv = try alloc.alloc([]const u8, 3);
            argv[0] = "osascript";
            argv[1] = "-e";
            argv[2] = script;
            return .{ .argv = argv };
        },
        .windows_powershell => {
            const title = try powerShellString(alloc, if (opts.title.len > 0) opts.title else "Choose a file");
            const initial = if (opts.initial_dir) |dir| blk: {
                const escaped = try powerShellString(alloc, dir);
                break :blk try std.fmt.allocPrint(alloc, "$d.InitialDirectory = '{s}'\n", .{escaped});
            } else "";
            var script: []const u8 = undefined;
            if (mode == .save_file) {
                const default_name = try powerShellString(alloc, std.fs.path.basename(opts.default_name orelse ""));
                const file_name_line = if (default_name.len > 0)
                    try std.fmt.allocPrint(alloc, "$d.FileName = '{s}'\n", .{default_name})
                else
                    "";
                script = try std.fmt.allocPrint(
                    alloc,
                    "Add-Type -AssemblyName System.Windows.Forms | Out-Null\n" ++
                        "$d = New-Object System.Windows.Forms.SaveFileDialog\n" ++
                        "$d.Title = '{s}'\n" ++
                        "{s}{s}" ++
                        "$d.OverwritePrompt = $true\n" ++
                        "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.FileName) }}\n",
                    .{ title, initial, file_name_line },
                );
            } else {
                script = try std.fmt.allocPrint(
                    alloc,
                    "Add-Type -AssemblyName System.Windows.Forms | Out-Null\n" ++
                        "$d = New-Object System.Windows.Forms.OpenFileDialog\n" ++
                        "$d.Title = '{s}'\n" ++
                        "{s}" ++
                        "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.FileName) }}\n",
                    .{ title, initial },
                );
            }
            const argv = try alloc.alloc([]const u8, 5);
            argv[0] = "powershell.exe";
            argv[1] = "-NoProfile";
            argv[2] = "-STA";
            argv[3] = "-Command";
            argv[4] = script;
            return .{ .argv = argv };
        },
    }
}

/// Parse stdout from a picker command. Trims the trailing line ending only;
/// path bytes (including spaces) are otherwise preserved.
fn parseSelection(alloc: std.mem.Allocator, stdout: []const u8) !?[]u8 {
    const trimmed = std.mem.trimEnd(u8, stdout, "\r\n");
    if (trimmed.len == 0) return null;
    if (std.mem.indexOfScalar(u8, trimmed, 0) != null) return null;
    return try alloc.dupe(u8, trimmed);
}

/// Open the OS file browser and wait for the user to pick a path.
pub fn pick(
    allocator: std.mem.Allocator,
    io: Io,
    backend: Backend,
    mode: Mode,
    opts: Options,
) !PickResult {
    if (backend == .none) return .unavailable;

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temp = arena.allocator();
    const command = buildCommand(temp, backend, mode, opts) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .unavailable,
    };

    const result = std.process.run(allocator, io, .{
        .argv = command.argv,
        .stdout_limit = Io.Limit.limited(64 * 1024),
        .stderr_limit = Io.Limit.limited(64 * 1024),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .unavailable,
    };
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (!result.term.success()) return .cancelled;
    if (try parseSelection(allocator, result.stdout)) |selected| {
        return .{ .selected = selected };
    }
    return .cancelled;
}

test "detect without an environment is unavailable" {
    try std.testing.expectEqual(Backend.none, detect(std.testing.io, null));
}

test "detect on Linux needs a display and PATH" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    try env.put("DISPLAY", ":0");
    try env.put("PATH", "");
    try std.testing.expectEqual(Backend.none, detect(std.testing.io, &env));
    try env.put("PATH", "/definitely/no/such/path");
    try std.testing.expectEqual(Backend.none, detect(std.testing.io, &env));
}

test "parseSelection trims only the trailing newline" {
    const alloc = std.testing.allocator;
    const selected = (try parseSelection(alloc, "/tmp/a file \r\n")).?;
    defer alloc.free(selected);
    try std.testing.expectEqualStrings("/tmp/a file ", selected);
    try std.testing.expect((try parseSelection(alloc, "\r\n")) == null);
    try std.testing.expect((try parseSelection(alloc, "/tmp/a\x00b\n")) == null);
}

test "buildCommand covers each backend and mode" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const open_opts = Options{
        .title = "Choose a file",
        .initial_dir = "/tmp",
        .default_name = "report.pdf",
    };
    const zenity_open = try buildCommand(alloc, .zenity, .open_file, open_opts);
    try std.testing.expectEqualStrings("zenity", zenity_open.argv[0]);
    try std.testing.expectEqualStrings("--file-selection", zenity_open.argv[1]);
    try std.testing.expectEqualStrings("--filename=/tmp/", zenity_open.argv[zenity_open.argv.len - 1]);

    const zenity_save = try buildCommand(alloc, .yad, .save_file, open_opts);
    var saw_save = false;
    var saw_filename = false;
    for (zenity_save.argv) |arg| {
        if (std.mem.eql(u8, arg, "--save")) saw_save = true;
        if (std.mem.eql(u8, arg, "--filename=/tmp/report.pdf")) saw_filename = true;
    }
    try std.testing.expect(saw_save);
    try std.testing.expect(saw_filename);

    const kdialog = try buildCommand(alloc, .kdialog, .save_file, open_opts);
    try std.testing.expectEqualStrings("kdialog", kdialog.argv[0]);
    try std.testing.expectEqualStrings("--getsavefilename", kdialog.argv[3]);
    try std.testing.expectEqualStrings("/tmp", kdialog.argv[4]);

    const mac_open = try buildCommand(alloc, .macos_osascript, .open_file, .{
        .title = "Pick \"it\"",
    });
    try std.testing.expectEqualStrings("osascript", mac_open.argv[0]);
    try std.testing.expect(std.mem.indexOf(u8, mac_open.argv[2], "choose file") != null);
    try std.testing.expect(std.mem.indexOf(u8, mac_open.argv[2], "Pick \\\"it\\\"") != null);

    const mac_save = try buildCommand(alloc, .macos_osascript, .save_file, .{
        .title = "Save",
        .default_name = "a'b.txt",
    });
    try std.testing.expect(std.mem.indexOf(u8, mac_save.argv[2], "choose file name") != null);
    try std.testing.expect(std.mem.indexOf(u8, mac_save.argv[2], "default name \"a'b.txt\"") != null);

    const win_save = try buildCommand(alloc, .windows_powershell, .save_file, .{
        .title = "Save",
        .default_name = "a'b.txt",
    });
    try std.testing.expectEqualStrings("powershell.exe", win_save.argv[0]);
    try std.testing.expect(std.mem.indexOf(u8, win_save.argv[4], "SaveFileDialog") != null);
    try std.testing.expect(std.mem.indexOf(u8, win_save.argv[4], "a''b.txt") != null);
}
