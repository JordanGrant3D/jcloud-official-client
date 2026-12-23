//! jcloud line-oriented terminal-only client (all platforms).
//!
//! This front end uses only standard input/output (no full-screen terminal
//! or GUI toolkit) and calls the shared application logic in `core.zig` for
//! every operation. It contains no protocol, crypto or file-transfer logic
//! of its own.

const std = @import("std");
const Io = std.Io;
const core = @import("core.zig");

pub fn main(init: std.process.Init) void {
    run(init) catch |e| {
        if (!core.alreadyReported(e)) {
            var buf: [512]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "error: {s}\n", .{core.friendlyErrorName(e)}) catch "error\n";
            Io.File.stderr().writeStreamingAll(init.io, msg) catch {};
        }
        std.process.exit(1);
    };
}

const App = struct {
    alloc: std.mem.Allocator,
    io: Io,
    ctx: core.JobContext,
    input: *Io.Reader,
    files: []core.FileEntry = &.{},
    quit: bool = false,

    fn deinit(self: *App) void {
        core.freeFiles(self.alloc, self.files);
        self.files = &.{};
    }

    fn say(self: *App, comptime fmt: []const u8, args: anytype) void {
        sayTo(self.io, fmt, args);
    }

    fn ask(self: *App, label: []const u8) !?[]u8 {
        self.say("{s}", .{label});
        const line = self.input.takeDelimiter('\n') catch return error.LineTooLong;
        const raw = line orelse return null;
        const trimmed = std.mem.trim(u8, raw, " \t\r");
        return try self.alloc.dupe(u8, trimmed);
    }

    fn clearFiles(self: *App) void {
        core.freeFiles(self.alloc, self.files);
        self.files = &.{};
    }

    fn printFiles(self: *App) void {
        if (self.files.len == 0) {
            self.say("  (no files)\n", .{});
            return;
        }
        for (self.files, 0..) |f, i| {
            const clean_plain = core.sanitize(self.alloc, f.plain) catch null;
            defer if (clean_plain) |p| self.alloc.free(p);
            const plain = clean_plain orelse f.plain;
            var size_buf: [48]u8 = undefined;
            const size_text = if (f.size) |sz|
                std.fmt.bufPrint(&size_buf, "{d} bytes", .{sz}) catch "?"
            else
                "?";
            if (f.shared) {
                const clean_owner = core.sanitize(self.alloc, f.owner) catch null;
                defer if (clean_owner) |o| self.alloc.free(o);
                const owner = clean_owner orelse f.owner;
                self.say("  [{d}] {s}  ({s}, shared by {s}{s})\n", .{
                    i + 1,
                    plain,
                    size_text,
                    owner,
                    if (f.grant_write_access) ", read+write" else ", read-only",
                });
            } else {
                self.say("  [{d}] {s}  ({s})\n", .{ i + 1, plain, size_text });
            }
        }
    }

    fn refreshFiles(self: *App, manual: bool) bool {
        var res = core.refreshFiles(&self.ctx, manual);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Error: {s}\n", .{res.message});
            return false;
        }
        self.clearFiles();
        self.files = res.files;
        res.files = &.{};
        var used_buf: [48]u8 = undefined;
        var limit_buf: [48]u8 = undefined;
        self.say(
            "Account: {s}  tier: {d}  storage: {s} / {s}  files: {d}\n",
            .{
                core.currentUsername(),
                res.tier,
                formatBytes(&used_buf, res.usage),
                formatBytes(&limit_buf, res.limit),
                self.files.len,
            },
        );
        self.printFiles();
        return true;
    }

    fn chooseFile(self: *App, what: []const u8) !?usize {
        if (self.files.len == 0) {
            self.say("No files available. Refresh first.\n", .{});
            return null;
        }
        self.printFiles();
        const raw = try self.ask(what) orelse return null;
        defer self.alloc.free(raw);
        if (raw.len == 0) return null;
        const n = std.fmt.parseInt(usize, raw, 10) catch {
            self.say("Enter a file number.\n", .{});
            return null;
        };
        if (n == 0 or n > self.files.len) {
            self.say("No such file number.\n", .{});
            return null;
        }
        return n - 1;
    }

    fn loginFlow(self: *App) !void {
        const username = try self.ask("Username: ") orelse return;
        defer self.alloc.free(username);
        if (!core.validUsername(username)) {
            self.say("Invalid username.\n", .{});
            return;
        }
        const otp_raw = try self.ask("OTP code (6 digits): ") orelse return;
        defer self.alloc.free(otp_raw);
        const otp = core.normalizeOtp(self.alloc, otp_raw) catch {
            self.say("OTP code must be exactly 6 digits.\n", .{});
            return;
        };
        defer self.alloc.free(otp);

        if (!core.hasLocalMasterKey(self.io, self.alloc)) {
            const master = try self.ask("New device: master key (base58): ") orelse return;
            defer self.alloc.free(master);
            core.acceptMasterKeyText(self.io, self.alloc, master) catch {
                self.say("That master key is not valid base58 for a 256-bit key.\n", .{});
                return;
            };
        }

        var res = core.login(&self.ctx, username, otp);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Login failed: {s}\n", .{res.message});
            return;
        }
        self.say("Logged in as {s}.\n", .{res.username});
        _ = self.refreshFiles(false);
    }

    fn createFlow(self: *App) !void {
        const username = try self.ask("Choose a username: ") orelse return;
        defer self.alloc.free(username);
        if (!core.validUsername(username)) {
            self.say("Invalid username.\n", .{});
            return;
        }

        var first = core.createAccountStart(&self.ctx, username);
        defer core.freeResult(self.alloc, &first);
        if (!first.ok) {
            self.say("Create account failed: {s}\n", .{first.message});
            return;
        }

        if (core.buildOtpSetup(self.alloc, first.otp_secret_b58, first.username)) |maybe_setup| {
            if (maybe_setup) |setup_value| {
                var setup = setup_value;
                defer setup.deinit(self.alloc);
                self.say(
                    "Save this OTP secret in your authenticator app (shown once):\n\n  Secret (base32): {s}\n  otpauth URI: {s}\n\n",
                    .{ setup.base32, setup.uri },
                );
            } else {
                self.say("OTP secret (base58): {s}\n", .{first.otp_secret_b58});
            }
        } else |_| {
            self.say("Could not display OTP setup details; raw secret: {s}\n", .{first.otp_secret_b58});
        }

        const otp_raw = try self.ask("Enter the 6-digit code from your authenticator: ") orelse return;
        defer self.alloc.free(otp_raw);
        const otp = core.normalizeOtp(self.alloc, otp_raw) catch {
            self.say("OTP code must be exactly 6 digits.\n", .{});
            return;
        };
        defer self.alloc.free(otp);

        var second = core.createAccountVerify(
            &self.ctx,
            username,
            otp,
            first.pending_master,
            first.has_pending_master,
        );
        defer core.freeResult(self.alloc, &second);
        if (!second.ok) {
            self.say("Verification failed: {s}\n", .{second.message});
            return;
        }
        self.say(
            "Account created for {s} — you are logged in.\n\nYour 256-bit master key (base58). WRITE IT DOWN; it is shown only once:\n\n  {s}\n\n",
            .{ second.username, second.master_b58 },
        );
        _ = self.refreshFiles(false);
    }

    fn uploadFlow(self: *App) !void {
        const raw_path = try self.ask("Local file path: ") orelse return;
        defer self.alloc.free(raw_path);
        if (raw_path.len == 0) return;
        const path = core.expandHome(self.alloc, raw_path) catch return;
        defer self.alloc.free(path);
        const remote = try self.ask("Remote name (blank = file basename): ") orelse return;
        defer self.alloc.free(remote);
        if (remote.len > 0 and !core.validBlobName(remote)) {
            self.say("Invalid remote file name.\n", .{});
            return;
        }
        var res = core.uploadFile(&self.ctx, path, remote);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Upload failed: {s}\n", .{res.message});
            return;
        }
        self.say("Uploaded '{s}' ({d} bytes).\n", .{ res.uploaded_remote, res.uploaded_size });
        _ = self.refreshFiles(false);
    }

    fn downloadFlow(self: *App) !void {
        const idx = try self.chooseFile("File number to download: ") orelse return;
        const f = self.files[idx];
        const default_dest: ?[]u8 = blk: {
            const home = core.homeDir(self.alloc) orelse break :blk null;
            defer self.alloc.free(home);
            break :blk std.fs.path.join(self.alloc, &.{ home, "Downloads", f.plain }) catch null;
        };
        defer if (default_dest) |d| self.alloc.free(d);

        const raw_dest = try self.ask(if (default_dest != null)
            "Destination path (blank for ~/Downloads/<name>): "
        else
            "Destination path: ") orelse return;
        defer self.alloc.free(raw_dest);
        const chosen = if (raw_dest.len > 0) raw_dest else (default_dest orelse "");
        if (chosen.len == 0) {
            self.say("Enter a destination path.\n", .{});
            return;
        }
        const dest = core.expandHome(self.alloc, chosen) catch return;
        defer self.alloc.free(dest);

        var res = core.downloadFile(&self.ctx, f.server_name, dest, f.plain);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Download failed: {s}\n", .{res.message});
            return;
        }
        self.say("Downloaded to {s}\n", .{res.downloaded_path});
    }

    fn deleteFlow(self: *App) !void {
        const idx = try self.chooseFile("File number to delete: ") orelse return;
        const f = self.files[idx];
        if (f.shared) {
            self.say("Shared files can only be deleted by their owner.\n", .{});
            return;
        }
        const answer = try self.ask("Type 'yes' to delete it permanently: ") orelse return;
        defer self.alloc.free(answer);
        if (!std.mem.eql(u8, answer, "yes")) {
            self.say("Cancelled.\n", .{});
            return;
        }
        var res = core.deleteFile(&self.ctx, f.server_name, f.plain);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Delete failed: {s}\n", .{res.message});
            return;
        }
        self.say("Deleted '{s}'.\n", .{res.plain_name});
        _ = self.refreshFiles(false);
    }

    fn shareFlow(self: *App) !void {
        if (!core.serverSupportsSharing()) {
            self.say("This server does not support file sharing.\n", .{});
            return;
        }
        const idx = try self.chooseFile("File number to share: ") orelse return;
        const f = self.files[idx];
        if (f.shared) {
            self.say("Only the owner can share this file.\n", .{});
            return;
        }
        const account = try self.ask("Share with account: ") orelse return;
        defer self.alloc.free(account);
        if (!core.validUsername(account)) {
            self.say("Invalid account name.\n", .{});
            return;
        }
        if (std.mem.eql(u8, account, core.currentUsername())) {
            self.say("You cannot share a file with yourself.\n", .{});
            return;
        }
        const access = try self.ask("Allow write access? [y/N]: ") orelse return;
        defer self.alloc.free(access);
        const write_access = access.len > 0 and (access[0] == 'y' or access[0] == 'Y');
        const expiry_text = try self.ask("Expiry (30m, 24h, 7d, never) [7d]: ") orelse return;
        defer self.alloc.free(expiry_text);
        const expiry = if (expiry_text.len == 0) "7d" else expiry_text;
        const expires_secs = core.parseShareDuration(expiry) catch {
            self.say("Invalid expiry.\n", .{});
            return;
        };
        const expires_at_s: i64 = if (expires_secs == 0) 0 else core.nowSeconds(self.io) + expires_secs;
        const confirm = try self.ask("Sharing stores this file UNENCRYPTED on the server. Type 'yes' to continue: ") orelse return;
        defer self.alloc.free(confirm);
        if (!std.mem.eql(u8, confirm, "yes")) {
            self.say("Cancelled.\n", .{});
            return;
        }
        var res = core.shareFile(&self.ctx, f.server_name, f.plain, account, write_access, expires_at_s);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Share failed: {s}\n", .{res.message});
            return;
        }
        self.say("Shared '{s}' with {s}.\n", .{ res.plain_name, res.username });
        _ = self.refreshFiles(false);
    }

    fn sharesFlow(self: *App) !void {
        const idx = try self.chooseFile("File number whose shares to inspect: ") orelse return;
        const f = self.files[idx];
        if (f.shared) {
            self.say("Only the owner can view shares for this file.\n", .{});
            return;
        }
        var list = core.listShares(&self.ctx, f.server_name);
        defer core.freeResult(self.alloc, &list);
        if (!list.ok) {
            self.say("Could not load shares: {s}\n", .{list.message});
            return;
        }
        if (list.shares.len == 0) {
            self.say("No active shares for '{s}'.\n", .{f.plain});
            return;
        }
        self.say("Shares for '{s}':\n", .{f.plain});
        for (list.shares, 0..) |entry, i| {
            const clean = core.sanitize(self.alloc, entry.other) catch null;
            defer if (clean) |c| self.alloc.free(c);
            self.say("  {d}. {s}  {s}  expires={d}\n", .{
                i + 1,
                clean orelse entry.other,
                if (entry.grant.write_access) "read+write" else "read-only",
                entry.grant.expires_at_s,
            });
        }
        const account = try self.ask("Account to revoke (blank to cancel): ") orelse return;
        defer self.alloc.free(account);
        if (account.len == 0) return;
        var res = core.revokeShare(&self.ctx, f.server_name, account);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Revoke failed: {s}\n", .{res.message});
            return;
        }
        if (res.message.len > 0) {
            self.say("{s}\n", .{res.message});
        } else {
            self.say("Revoked the share to {s}.\n", .{res.username});
        }
    }

    fn deleteAccountFlow(self: *App) !void {
        const current = core.currentUsername();
        const typed = try self.ask("Type your exact username to confirm: ") orelse return;
        defer self.alloc.free(typed);
        if (!std.mem.eql(u8, typed, current)) {
            self.say("Username did not match. Nothing was sent.\n", .{});
            return;
        }
        const otp_raw = try self.ask("Current OTP code (6 digits): ") orelse return;
        defer self.alloc.free(otp_raw);
        const otp = core.normalizeOtp(self.alloc, otp_raw) catch {
            self.say("OTP code must be exactly 6 digits.\n", .{});
            return;
        };
        defer self.alloc.free(otp);
        var res = core.deleteAccount(&self.ctx, otp);
        defer core.freeResult(self.alloc, &res);
        if (!res.ok) {
            self.say("Delete account failed: {s}\n", .{res.message});
            return;
        }
        self.clearFiles();
        self.say("Account deleted.\n", .{});
    }

    fn updateFlow(self: *App) !void {
        self.say("Checking GitHub Releases for a newer version (current v{s})...\n", .{core.VERSION});
        const maybe_release = core.checkLatestFor(self.io, self.alloc, core.VERSION, .terminal) catch {
            self.say("Could not check for updates.\n", .{});
            return;
        };
        if (maybe_release) |release_value| {
            var release = release_value;
            defer release.deinit(self.alloc);
            self.say("Update {s} is available ({s}).\n", .{ release.tag, release.asset_name });
            const answer = try self.ask("Download and install it now? [y/N]: ") orelse return;
            defer self.alloc.free(answer);
            if (answer.len == 0 or (answer[0] != 'y' and answer[0] != 'Y')) {
                self.say("Skipped.\n", .{});
                return;
            }
            core.installUpdateFor(self.io, self.alloc, release, .{}, .terminal) catch |e| {
                self.say("Update failed: {s}\n", .{core.friendlyErrorName(e)});
                return;
            };
            self.say("Update installed. Restart the client to use the new version.\n", .{});
            self.quit = true;
        } else {
            self.say("You are already running the latest version.\n", .{});
        }
    }

    fn loggedOutLoop(self: *App) !void {
        while (!self.quit) {
            self.say("\n=== jcloud terminal client (not logged in) ===\n", .{});
            self.say("  login | create | show-master | wipe-master | update | quit\n", .{});
            const line = try self.ask("> ") orelse return;
            defer self.alloc.free(line);
            if (line.len == 0) continue;
            core.logEvent(self.io, "event: command name={s}", .{line});
            if (std.mem.eql(u8, line, "quit") or std.mem.eql(u8, line, "q") or std.mem.eql(u8, line, "exit")) {
                self.quit = true;
            } else if (std.mem.eql(u8, line, "login") or std.mem.eql(u8, line, "l")) {
                try self.loginFlow();
            } else if (std.mem.eql(u8, line, "create") or std.mem.eql(u8, line, "c")) {
                try self.createFlow();
            } else if (std.mem.eql(u8, line, "show-master") or std.mem.eql(u8, line, "show")) {
                if (core.hasLocalMasterKey(self.io, self.alloc)) {
                    const key = core.localMasterKeyBase58(self.io, self.alloc) catch {
                        self.say("Could not read stored master key.\n", .{});
                        continue;
                    };
                    defer {
                        std.crypto.secureZero(u8, @volatileCast(key));
                        self.alloc.free(key);
                    }
                    self.say("Master key (base58): {s}\n", .{key});
                } else {
                    self.say("No master key is stored on this device.\n", .{});
                }
            } else if (std.mem.eql(u8, line, "wipe-master") or std.mem.eql(u8, line, "wipe")) {
                core.wipeLocalMasterKey(self.io, self.alloc);
                self.say("Master key wiped from this device.\n", .{});
            } else if (std.mem.eql(u8, line, "update")) {
                try self.updateFlow();
            } else {
                self.say("Unknown command. Try: login, create, show-master, wipe-master, update, quit.\n", .{});
            }
        }
    }

    fn loggedInLoop(self: *App) !void {
        while (!self.quit and core.session_logged_in and core.session_mfa) {
            self.say("\n=== jcloud terminal client: {s} ===\n", .{core.currentUsername()});
            self.say("  files | upload | download | delete | share | shares | delete-account | logout | update | quit\n", .{});
            const line = try self.ask("> ") orelse return;
            defer self.alloc.free(line);
            if (line.len == 0) continue;
            core.logEvent(self.io, "event: command name={s}", .{line});
            if (std.mem.eql(u8, line, "files") or std.mem.eql(u8, line, "ls") or std.mem.eql(u8, line, "refresh") or std.mem.eql(u8, line, "r")) {
                _ = self.refreshFiles(true);
            } else if (std.mem.eql(u8, line, "upload") or std.mem.eql(u8, line, "u")) {
                try self.uploadFlow();
            } else if (std.mem.eql(u8, line, "download") or std.mem.eql(u8, line, "d")) {
                try self.downloadFlow();
            } else if (std.mem.eql(u8, line, "delete") or std.mem.eql(u8, line, "rm")) {
                try self.deleteFlow();
            } else if (std.mem.eql(u8, line, "share") or std.mem.eql(u8, line, "s")) {
                try self.shareFlow();
            } else if (std.mem.eql(u8, line, "shares") or std.mem.eql(u8, line, "revoke")) {
                try self.sharesFlow();
            } else if (std.mem.eql(u8, line, "delete-account") or std.mem.eql(u8, line, "D")) {
                try self.deleteAccountFlow();
            } else if (std.mem.eql(u8, line, "logout") or std.mem.eql(u8, line, "l")) {
                core.logEvent(self.io, "event: logout user={s}", .{core.currentUsername()});
                core.dropConnection();
                self.clearFiles();
                self.say("Logged out.\n", .{});
            } else if (std.mem.eql(u8, line, "update")) {
                core.logEvent(self.io, "event: command name=update", .{});
                try self.updateFlow();
            } else if (std.mem.eql(u8, line, "quit") or std.mem.eql(u8, line, "q") or std.mem.eql(u8, line, "exit")) {
                core.logEvent(self.io, "event: command name=quit", .{});
                self.quit = true;
            } else {
                self.say("Unknown command. Try: files, upload, download, delete, share, shares, delete-account, logout, update, quit.\n", .{});
            }
        }
    }
};

fn formatBytes(buf: []u8, bytes: u64) []const u8 {
    const units = [_][]const u8{ "B", "KiB", "MiB", "GiB", "TiB" };
    var value: f64 = @floatFromInt(bytes);
    var unit: usize = 0;
    while (unit < units.len - 1 and value >= 1024.0) : (unit += 1) value /= 1024.0;
    if (unit == 0) return std.fmt.bufPrint(buf, "{d} B", .{bytes}) catch "?";
    return std.fmt.bufPrint(buf, "{d:.2} {s}", .{ value, units[unit] }) catch "?";
}

fn sayTo(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [4096]u8 = undefined;
    var writer = Io.File.stdout().writer(io, &buf);
    writer.interface.print(fmt, args) catch {};
    writer.interface.flush() catch {};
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
        core.printCliHelp(io, core.programName("terminal"), "jcloud line-oriented terminal client");
        return;
    }
    try core.applyCliOptions(io, allocator, opts);

    var prog_done = std.atomic.Value(u64).init(0);
    var prog_total = std.atomic.Value(u64).init(0);
    var input_buf: [16 * 1024]u8 = undefined;
    var input_file = Io.File.stdin().readerStreaming(io, &input_buf);

    var app = App{
        .alloc = allocator,
        .io = io,
        .ctx = .{
            .alloc = allocator,
            .io = io,
            .prog_done = &prog_done,
            .prog_total = &prog_total,
        },
        .input = &input_file.interface,
    };
    defer app.deinit();

    sayTo(io, "jcloud client v{s} (terminal) — server {s}:{d}\n", .{
        core.VERSION,
        core.g_host,
        core.g_port,
    });
    core.logEvent(io, "event: startup mode=terminal version={s} host={s} port={d}", .{ core.VERSION, core.g_host, core.g_port });
    while (!app.quit) {
        if (core.session_logged_in and core.session_mfa) {
            try app.loggedInLoop();
        } else {
            try app.loggedOutLoop();
        }
    }
    core.logEvent(io, "event: exit mode=terminal", .{});
}

test "formatBytes" {
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("512 B", formatBytes(&buf, 512));
    try std.testing.expectEqualStrings("1.50 KiB", formatBytes(&buf, 1536));
}
