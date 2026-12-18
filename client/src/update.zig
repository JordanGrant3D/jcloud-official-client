//! Self-update support for the jcloud client.
//!
//! Checks the latest GitHub release, selects the asset that matches the
//! running platform, downloads and extracts it, replaces the running
//! executable, and restarts the client. Nothing here prints to stdout/stderr;
//! the TUI drives these functions from a background thread and reports
//! progress/errors through its own screen.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const repository = "JordanGrant3D/jcloud-official-client";
pub const latest_release_url = "https://api.github.com/repos/" ++ repository ++ "/releases/latest";
pub const user_agent = "jcloud-client";

pub const AssetKind = enum {
    tar_gz,
    zip,
};

pub const Platform = struct {
    /// Release asset file name, e.g. `jcloud-client-linux-arm64.tar.gz`.
    asset_name: []const u8,
    /// Executable file name inside the archive.
    binary_name: []const u8,
    kind: AssetKind,
};

pub fn platformFor(comptime os_tag: std.Target.Os.Tag, comptime arch: std.Target.Cpu.Arch) ?Platform {
    const os_name = switch (os_tag) {
        .linux => "linux",
        .macos => "macos",
        .windows => "windows",
        else => return null,
    };
    const arch_name = switch (arch) {
        .x86_64 => "x86_64",
        .aarch64 => "arm64",
        else => return null,
    };

    if (os_tag == .windows) {
        return .{
            .asset_name = std.fmt.comptimePrint("jcloud-client-{s}-{s}.zip", .{ os_name, arch_name }),
            .binary_name = std.fmt.comptimePrint("jcloud-client-{s}-{s}.exe", .{ os_name, arch_name }),
            .kind = .zip,
        };
    }
    return .{
        .asset_name = std.fmt.comptimePrint("jcloud-client-{s}-{s}.tar.gz", .{ os_name, arch_name }),
        .binary_name = std.fmt.comptimePrint("jcloud-client-{s}-{s}", .{ os_name, arch_name }),
        .kind = .tar_gz,
    };
}

pub fn currentPlatform() ?Platform {
    return platformFor(builtin.os.tag, builtin.cpu.arch);
}

pub const Release = struct {
    tag: []const u8,
    asset_name: []const u8,
    asset_url: []const u8,
    html_url: []const u8,

    pub fn deinit(self: *Release, allocator: std.mem.Allocator) void {
        allocator.free(self.tag);
        allocator.free(self.asset_name);
        allocator.free(self.asset_url);
        allocator.free(self.html_url);
        self.* = undefined;
    }
};

pub const Progress = struct {
    ctx: ?*anyopaque = null,
    callback: ?*const fn (ctx: ?*anyopaque, done: u64, total: u64) void = null,
};

fn reportProgress(progress: Progress, done: u64, total: u64) void {
    if (progress.callback) |callback| callback(progress.ctx, done, total);
}

/// Parse the numeric components of a version/tag. Accepts an optional
/// leading `v`/`V` and ignores pre-release/build suffixes.
pub fn parseVersion(text: []const u8) [3]u64 {
    var s = std.mem.trim(u8, text, " \t\r\n");
    if (s.len > 0 and (s[0] == 'v' or s[0] == 'V')) s = s[1..];
    if (std.mem.indexOfScalar(u8, s, '-')) |idx| s = s[0..idx];
    if (std.mem.indexOfScalar(u8, s, '+')) |idx| s = s[0..idx];

    var out = [3]u64{ 0, 0, 0 };
    var it = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= out.len) break;
        out[i] = std.fmt.parseInt(u64, part, 10) catch 0;
    }
    return out;
}

pub fn compareVersions(a: []const u8, b: []const u8) std.math.Order {
    const av = parseVersion(a);
    const bv = parseVersion(b);
    for (av, bv) |x, y| {
        if (x < y) return .lt;
        if (x > y) return .gt;
    }
    return .eq;
}

pub fn isNewer(candidate: []const u8, current: []const u8) bool {
    return compareVersions(candidate, current) == .gt;
}

const AssetJson = struct {
    name: []const u8,
    browser_download_url: []const u8,
};

const ReleaseJson = struct {
    tag_name: []const u8,
    html_url: []const u8 = "",
    assets: []const AssetJson = &.{},
};

fn selectAsset(assets: []const AssetJson, asset_name: []const u8) ?AssetJson {
    for (assets) |asset| {
        if (std.mem.eql(u8, asset.name, asset_name)) return asset;
    }
    return null;
}

pub fn parseReleaseJson(
    allocator: std.mem.Allocator,
    body: []const u8,
    platform: Platform,
) !Release {
    var parsed = try std.json.parseFromSlice(ReleaseJson, allocator, body, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    const root = parsed.value;
    const asset = selectAsset(root.assets, platform.asset_name) orelse return error.NoMatchingAsset;

    const tag = try allocator.dupe(u8, root.tag_name);
    errdefer allocator.free(tag);
    const asset_name = try allocator.dupe(u8, asset.name);
    errdefer allocator.free(asset_name);
    const asset_url = try allocator.dupe(u8, asset.browser_download_url);
    errdefer allocator.free(asset_url);
    const html_url = try allocator.dupe(u8, root.html_url);
    errdefer allocator.free(html_url);

    return .{
        .tag = tag,
        .asset_name = asset_name,
        .asset_url = asset_url,
        .html_url = html_url,
    };
}

/// Query GitHub for the latest release. Returns null when the latest release
/// is not newer than `current_version` or when no asset matches the platform.
pub fn checkLatest(
    io: Io,
    allocator: std.mem.Allocator,
    current_version: []const u8,
) !?Release {
    const platform = currentPlatform() orelse return null;

    var http_client = std.http.Client{ .io = io, .allocator = allocator };
    defer http_client.deinit();

    const uri = try std.Uri.parse(latest_release_url);
    var request = try http_client.request(.GET, uri, .{
        .redirect_behavior = .init(16),
        .headers = .{
            .user_agent = .{ .override = user_agent },
            .accept_encoding = .{ .override = "identity" },
        },
    });
    defer request.deinit();

    try request.sendBodiless();
    var redirect_buf: [16 * 1024]u8 = undefined;
    var response = try request.receiveHead(&redirect_buf);
    if (response.head.status != .ok) return error.BadResponse;

    var transfer_buf: [8 * 1024]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const decompress_buf = try allocator.alloc(u8, @max(
        std.compress.flate.max_window_len,
        std.compress.zstd.default_window_len,
    ));
    defer allocator.free(decompress_buf);
    const body = try response
        .readerDecompressing(&transfer_buf, &decompress, decompress_buf)
        .allocRemaining(allocator, .limited(1024 * 1024));
    defer allocator.free(body);

    var release = try parseReleaseJson(allocator, body, platform);
    if (!isNewer(release.tag, current_version)) {
        release.deinit(allocator);
        return null;
    }
    return release;
}

fn downloadToFile(
    io: Io,
    allocator: std.mem.Allocator,
    url: []const u8,
    dest_path: []const u8,
    progress: Progress,
) !void {
    var http_client = std.http.Client{ .io = io, .allocator = allocator };
    defer http_client.deinit();

    const uri = try std.Uri.parse(url);
    var request = try http_client.request(.GET, uri, .{
        .redirect_behavior = .init(16),
        .headers = .{
            .user_agent = .{ .override = user_agent },
            .accept_encoding = .{ .override = "identity" },
        },
    });
    defer request.deinit();

    try request.sendBodiless();
    var redirect_buf: [16 * 1024]u8 = undefined;
    var response = try request.receiveHead(&redirect_buf);
    if (response.head.status != .ok) return error.BadResponse;

    const total: u64 = response.head.content_length orelse 0;
    var transfer_buf: [16 * 1024]u8 = undefined;
    const reader = response.reader(&transfer_buf);

    const file = try std.Io.Dir.createFileAbsolute(io, dest_path, .{ .truncate = true });
    defer file.close(io);

    reportProgress(progress, 0, total);
    var buf: [64 * 1024]u8 = undefined;
    var done: u64 = 0;
    while (true) {
        const n = reader.readSliceShort(&buf) catch return error.DownloadFailed;
        if (n == 0) break;
        file.writeStreamingAll(io, buf[0..n]) catch return error.DownloadFailed;
        done += n;
        reportProgress(progress, done, total);
    }
}

fn extractArchive(
    io: Io,
    platform: Platform,
    archive_path: []const u8,
    dest_path: []const u8,
) !void {
    var archive = try std.Io.Dir.openFileAbsolute(io, archive_path, .{});
    defer archive.close(io);
    var dest = try std.Io.Dir.openDirAbsolute(io, dest_path, .{ .iterate = true });
    defer dest.close(io);

    switch (platform.kind) {
        .tar_gz => {
            var file_buf: [16 * 1024]u8 = undefined;
            var file_reader = archive.reader(io, &file_buf);
            var gzip_buf: [std.compress.flate.max_window_len]u8 = undefined;
            var gzip = std.compress.flate.Decompress.init(&file_reader.interface, .gzip, &gzip_buf);
            try std.tar.extract(io, dest, &gzip.reader, .{});
        },
        .zip => {
            var file_buf: [16 * 1024]u8 = undefined;
            var file_reader = archive.reader(io, &file_buf);
            try std.zip.extract(dest, &file_reader, .{});
        },
    }
}

const fs_retry_timeout_seconds = 30;
const fs_retry_interval_ms = 100;

fn retryDeadline(io: Io) Io.Timestamp {
    return Io.Timestamp.now(io, .awake).addDuration(Io.Duration.fromSeconds(fs_retry_timeout_seconds));
}

fn isRetryableFsError(err: anyerror) bool {
    return switch (err) {
        error.FileNotFound, error.FileBusy, error.AntivirusInterference => true,
        else => false,
    };
}

fn retryFsAfterError(io: Io, deadline: Io.Timestamp, err: anyerror) bool {
    if (!isRetryableFsError(err)) return false;
    if (Io.Timestamp.now(io, .awake).compare(.gte, deadline)) return false;
    io.sleep(Io.Duration.fromMilliseconds(fs_retry_interval_ms), .awake) catch {};
    return true;
}

fn envTempDir(name: [*:0]const u8) ?[]const u8 {
    const raw = std.c.getenv(name) orelse return null;
    const value = std.mem.span(raw);
    if (value.len == 0 or !std.fs.path.isAbsolute(value)) return null;
    return value;
}

const deleted_marker = " (deleted)";

/// Linux appends ` (deleted)` to `/proc/self/exe` once the running
/// executable's path has been replaced on disk (for example by
/// `installUpdate`). The real path still exists and now holds the new
/// binary, so strip the marker to get the path to launch.
fn stripDeletedMarker(path: []const u8) []const u8 {
    if (std.mem.endsWith(u8, path, deleted_marker)) return path[0 .. path.len - deleted_marker.len];
    return path;
}

/// Path of the running executable, without Linux's trailing ` (deleted)`
/// marker after a self-replacement.
pub fn executablePathAlloc(io: Io, allocator: std.mem.Allocator) ![]u8 {
    const raw = try std.process.executablePathAlloc(io, allocator);
    const clean = stripDeletedMarker(raw);
    if (clean.len == raw.len) return raw;
    const trimmed = allocator.dupe(u8, clean) catch |err| {
        allocator.free(raw);
        return err;
    };
    allocator.free(raw);
    return trimmed;
}

fn tempBaseDir(io: Io, allocator: std.mem.Allocator) ![]u8 {
    const candidates: []const [*:0]const u8 = if (builtin.os.tag == .windows)
        &.{ "TEMP", "TMP" }
    else
        &.{ "TMPDIR", "TMP", "TEMP" };
    for (candidates) |name| {
        if (envTempDir(name)) |base| return allocator.dupe(u8, base);
    }
    if (builtin.os.tag == .windows) {
        const cwd = try std.process.currentPathAlloc(io, allocator);
        defer allocator.free(cwd);
        return allocator.dupe(u8, cwd);
    }
    return allocator.dupe(u8, "/tmp");
}

fn openExtractedExecutable(io: Io, path: []const u8) !std.Io.File {
    const deadline = retryDeadline(io);
    while (true) {
        const file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return error.InvalidArchive;
        };
        const st = file.stat(io) catch |err| {
            file.close(io);
            if (retryFsAfterError(io, deadline, err)) continue;
            return error.InvalidArchive;
        };
        if (st.kind != .file) {
            file.close(io);
            return error.InvalidArchive;
        }
        return file;
    }
}

fn waitForExecutable(io: Io, path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        const file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        const st = file.stat(io) catch |err| {
            file.close(io);
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        file.close(io);
        if (st.kind != .file) return error.InvalidArchive;
        return;
    }
}

fn setPermissionsWithRetry(io: Io, file: std.Io.File, permissions: std.Io.File.Permissions) !void {
    const deadline = retryDeadline(io);
    while (true) {
        file.setPermissions(io, permissions) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

fn renameWithRetry(io: Io, old_path: []const u8, new_path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        std.Io.Dir.renameAbsolute(old_path, new_path, io) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

fn copyFileWithRetry(io: Io, src_path: []const u8, dest_path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        std.Io.Dir.copyFileAbsolute(src_path, dest_path, io, .{ .replace = true }) catch |err| {
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

/// Move `src_path` to `dest_path`, falling back to an atomic copy when the
/// temp directory and the executable live on different filesystems.
fn moveFileWithRetry(io: Io, src_path: []const u8, dest_path: []const u8) !void {
    const deadline = retryDeadline(io);
    while (true) {
        std.Io.Dir.renameAbsolute(src_path, dest_path, io) catch |err| {
            if (err == error.CrossDevice) return copyFileWithRetry(io, src_path, dest_path);
            if (retryFsAfterError(io, deadline, err)) continue;
            return err;
        };
        return;
    }
}

/// Download, extract, and replace the running executable. The archive lives in
/// a temporary directory, and the extracted binary is renamed to match the
/// currently running executable before installation. On POSIX the running
/// executable is replaced atomically (the running process keeps its old inode
/// until it restarts). On Windows the old executable is renamed aside first.
pub fn installUpdate(
    io: Io,
    allocator: std.mem.Allocator,
    release: Release,
    progress: Progress,
) !void {
    const platform = currentPlatform() orelse return error.UnsupportedPlatform;
    if (!std.mem.eql(u8, release.asset_name, platform.asset_name)) return error.NoMatchingAsset;

    const exe_path_owned = try executablePathAlloc(io, allocator);
    defer allocator.free(exe_path_owned);
    const exe_path: []const u8 = exe_path_owned;
    if (std.fs.path.dirname(exe_path) == null) return error.InvalidExePath;
    const exe_name = std.fs.path.basename(exe_path);

    const temp_base = try tempBaseDir(io, allocator);
    defer allocator.free(temp_base);
    var temp_parent = try std.Io.Dir.openDirAbsolute(io, temp_base, .{ .iterate = true });
    defer temp_parent.close(io);

    const stamp = std.Io.Timestamp.now(io, .real).toNanoseconds();
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const tmp_name = try std.fmt.allocPrint(allocator, ".jcloud-update-{d}-{x}", .{ stamp, nonce });
    defer allocator.free(tmp_name);
    temp_parent.createDir(io, tmp_name, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    defer temp_parent.deleteTree(io, tmp_name) catch {};

    const tmp_dir = try std.fs.path.join(allocator, &.{ temp_base, tmp_name });
    defer allocator.free(tmp_dir);

    const archive_path = try std.fs.path.join(allocator, &.{ tmp_dir, platform.asset_name });
    defer allocator.free(archive_path);
    try downloadToFile(io, allocator, release.asset_url, archive_path, progress);

    const extract_dir = try std.fs.path.join(allocator, &.{ tmp_dir, "extract" });
    defer allocator.free(extract_dir);
    try std.Io.Dir.createDirAbsolute(io, extract_dir, .default_dir);
    try extractArchive(io, platform, archive_path, extract_dir);

    const extracted_path = try std.fs.path.join(allocator, &.{ extract_dir, platform.binary_name });
    defer allocator.free(extracted_path);
    const named_path = try std.fs.path.join(allocator, &.{ extract_dir, exe_name });
    defer allocator.free(named_path);

    {
        const extracted = try openExtractedExecutable(io, extracted_path);
        defer extracted.close(io);
        if (comptime builtin.os.tag != .windows) {
            try setPermissionsWithRetry(io, extracted, @fromBackingInt(@intCast(@as(std.posix.mode_t, 0o755))));
        }
    }

    // Keep the running executable's file name, even if the user renamed it.
    if (!std.mem.eql(u8, platform.binary_name, exe_name)) {
        try renameWithRetry(io, extracted_path, named_path);
    }
    try waitForExecutable(io, named_path);

    if (comptime builtin.os.tag == .windows) {
        const staging_path = try std.fmt.allocPrint(allocator, "{s}.new", .{exe_path});
        defer allocator.free(staging_path);
        defer std.Io.Dir.deleteFileAbsolute(io, staging_path) catch {};
        std.Io.Dir.deleteFileAbsolute(io, staging_path) catch {};
        try moveFileWithRetry(io, named_path, staging_path);

        const old_path = try std.fmt.allocPrint(allocator, "{s}.old", .{exe_path});
        defer allocator.free(old_path);
        std.Io.Dir.deleteFileAbsolute(io, old_path) catch {};
        try renameWithRetry(io, exe_path, old_path);
        renameWithRetry(io, staging_path, exe_path) catch |err| {
            std.Io.Dir.renameAbsolute(old_path, exe_path, io) catch {};
            return err;
        };
    } else {
        try moveFileWithRetry(io, named_path, exe_path);
    }
    try waitForExecutable(io, exe_path);
    reportProgress(progress, 0, 0);
}

/// Replace the current process with the executable at `exe_path` (POSIX), or
/// spawn it and exit the current process (Windows). Must be called after the
/// terminal has been restored. Retries transient filesystem errors (such as
/// the new binary not being visible yet) for up to 30 seconds.
pub fn restart(io: Io, exe_path: []const u8, argv: []const []const u8) !void {
    const exe = stripDeletedMarker(exe_path);
    const deadline = retryDeadline(io);
    if (comptime builtin.os.tag == .windows) {
        while (true) {
            var child = std.process.spawn(io, .{
                .exe = .{ .explicit = .{ .dir = .cwd(), .path = exe } },
                .argv = argv,
                .stdin = .inherit,
                .stdout = .inherit,
                .stderr = .inherit,
            }) catch |err| {
                if (retryFsAfterError(io, deadline, err)) continue;
                return err;
            };
            _ = &child;
            std.process.exit(0);
        }
    } else {
        while (true) {
            replaceProcess(io, .{
                .exe = .{ .explicit = .{ .dir = .cwd(), .path = exe } },
                .argv = argv,
            }) catch |err| {
                if (retryFsAfterError(io, deadline, err)) continue;
                return err;
            };
            return;
        }
    }
}

fn replaceProcess(io: Io, options: std.process.ReplaceOptions) !void {
    return std.process.replace(io, options);
}

test "strip Linux deleted marker from executable path" {
    try std.testing.expectEqualStrings("/home/user/bin/client", stripDeletedMarker("/home/user/bin/client (deleted)"));
    try std.testing.expectEqualStrings("/home/user/bin/client", stripDeletedMarker("/home/user/bin/client"));
    try std.testing.expectEqualStrings("", stripDeletedMarker(" (deleted)"));
}

test "version comparison" {
    try std.testing.expect(isNewer("v1.0.1", "1.0.0"));
    try std.testing.expect(isNewer("1.1.0", "1.0.9"));
    try std.testing.expect(isNewer("v2", "1.99.99"));
    try std.testing.expect(isNewer("v1.0.0", "0.9.9"));
    try std.testing.expect(!isNewer("v1.0.0", "1.0.0"));
    try std.testing.expect(!isNewer("v0.0.0", "1.0.0"));
    try std.testing.expect(!isNewer("1.0", "1.0.0"));
    try std.testing.expectEqual(std.math.Order.eq, compareVersions(" v1.2.3 ", "1.2.3"));
    try std.testing.expectEqual(std.math.Order.gt, compareVersions("v1.2.3-beta", "1.2.2"));
}

test "platform asset names" {
    const linux_arm = platformFor(.linux, .aarch64).?;
    try std.testing.expectEqualStrings("jcloud-client-linux-arm64.tar.gz", linux_arm.asset_name);
    try std.testing.expectEqualStrings("jcloud-client-linux-arm64", linux_arm.binary_name);
    try std.testing.expectEqual(AssetKind.tar_gz, linux_arm.kind);

    const mac_x64 = platformFor(.macos, .x86_64).?;
    try std.testing.expectEqualStrings("jcloud-client-macos-x86_64.tar.gz", mac_x64.asset_name);
    try std.testing.expectEqualStrings("jcloud-client-macos-x86_64", mac_x64.binary_name);

    const win_arm = platformFor(.windows, .aarch64).?;
    try std.testing.expectEqualStrings("jcloud-client-windows-arm64.zip", win_arm.asset_name);
    try std.testing.expectEqualStrings("jcloud-client-windows-arm64.exe", win_arm.binary_name);
    try std.testing.expectEqual(AssetKind.zip, win_arm.kind);

    try std.testing.expect(platformFor(.linux, .riscv64) == null);
    try std.testing.expect(platformFor(.freebsd, .x86_64) == null);
}

test "parse release JSON selects platform asset" {
    const alloc = std.testing.allocator;
    const body =
        \\{
        \\  "tag_name": "v2.3.4",
        \\  "html_url": "https://github.com/JordanGrant3D/jcloud-official-client/releases/tag/v2.3.4",
        \\  "assets": [
        \\    { "name": "SHA256SUMS.txt", "browser_download_url": "https://example.com/SHA256SUMS.txt" },
        \\    { "name": "jcloud-client-linux-arm64.tar.gz", "browser_download_url": "https://example.com/a.tar.gz" },
        \\    { "name": "jcloud-client-linux-x86_64.tar.gz", "browser_download_url": "https://example.com/b.tar.gz" }
        \\  ]
        \\}
    ;
    var rel = try parseReleaseJson(alloc, body, platformFor(.linux, .aarch64).?);
    defer rel.deinit(alloc);
    try std.testing.expectEqualStrings("v2.3.4", rel.tag);
    try std.testing.expectEqualStrings("jcloud-client-linux-arm64.tar.gz", rel.asset_name);
    try std.testing.expectEqualStrings("https://example.com/a.tar.gz", rel.asset_url);

    try std.testing.expectError(error.NoMatchingAsset, parseReleaseJson(alloc, body, platformFor(.windows, .x86_64).?));
}
