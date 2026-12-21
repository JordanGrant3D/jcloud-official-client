//! Full-screen TUI for the jcloud client.
//!
//! Every network/file operation reuses the silent core of `client.zig`
//! (pinned `jnet` connection, deterministic encrypted blob names,
//! streaming AEGIS-256 push/pull) on a background worker thread, so
//! nothing ever prints over the interface.
//!
//! Screens: a boot-time server-address prompt (skipped when a host
//! was given on the command line), login (with a masked master-key
//! field on a new device), create account (OTP secret shown once,
//! then master key shown once), file list with account/storage
//! pane, upload (absolute path with the OS file browser when available),
//! download, delete.
//!
//! Built on the `tui` library; its POSIX backend covers Linux and
//! macOS.

const std = @import("std");
const Io = std.Io;
const client = @import("client.zig");
const qr = @import("qr.zig");
const jp = @import("jprotocol");
const jvalidate = @import("jvalidate");
const jtotp = @import("jtotp");
const tui = @import("tui");
const update_mod = @import("update.zig");
const file_picker = @import("file_picker.zig");
const build_options = @import("build_options");

// ===========================================================================
// Small helpers
// ===========================================================================

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r");
}

fn bytesString(alloc: std.mem.Allocator, bytes: u64) ![]u8 {
    const units = [_][]const u8{ "B", "KiB", "MiB", "GiB", "TiB", "PiB" };
    var val: f64 = @floatFromInt(bytes);
    var u: usize = 0;
    while (u < units.len - 1 and val >= 1024.0) : (u += 1) val /= 1024.0;
    if (u == 0) return std.fmt.allocPrint(alloc, "{d} {s}", .{ bytes, units[0] });
    return std.fmt.allocPrint(alloc, "{d:.2} {s}", .{ val, units[u] });
}

/// Expand a leading `~` (or `~/…`) using `home`; anything else, and
/// a missing home, is returned unchanged (owned copy).
fn expandHomeWith(alloc: std.mem.Allocator, home: ?[]const u8, text: []const u8) ![]u8 {
    const h = home orelse return alloc.dupe(u8, text);
    if (std.mem.eql(u8, text, "~")) return alloc.dupe(u8, h);
    if (std.mem.startsWith(u8, text, "~/")) {
        return std.fs.path.join(alloc, &.{ h, text[2..] });
    }
    return alloc.dupe(u8, text);
}

fn expandHome(alloc: std.mem.Allocator, text: []const u8) ![]u8 {
    const home = client.homeDir(alloc);
    defer if (home) |h| alloc.free(h);
    return expandHomeWith(alloc, home, text);
}

const PathKind = enum { file, dir, missing, other };

fn pathKind(io: Io, path: []const u8) PathKind {
    if (std.Io.Dir.openDirAbsolute(io, path, .{})) |d| {
        var dir = d;
        dir.close(io);
        return .dir;
    } else |_| {}
    if (std.Io.Dir.openFileAbsolute(io, path, .{})) |f| {
        var file = f;
        defer file.close(io);
        const st = file.stat(io) catch return .other;
        return if (st.kind == .file) .file else .other;
    } else |_| {}
    return .missing;
}

fn tierName(tier: u32) []const u8 {
    return switch (tier) {
        0 => "free",
        1 => "paid",
        2 => "super",
        else => "custom",
    };
}

fn secureWipeInput(input: *tui.TextInputState) void {
    if (input.buffer.items.len > 0) {
        std.crypto.secureZero(u8, @volatileCast(input.buffer.items));
    }
    input.clear();
}

/// Render `uri` as a terminal QR code with the built-in encoder.
/// Returns owned text (no trailing newline), or null on allocation
/// failure; the plain-text secret + URI on the create screen remain
/// the source of truth either way.
fn captureQr(alloc: std.mem.Allocator, uri: []const u8) ?[]u8 {
    return qr.render(alloc, uri) catch null;
}

/// Display width (in terminal cells) of the widest line of QR text.
/// The renderer's UTF8 output uses single-cell codepoints (█, ▄, ▀,
/// spaces), so counting non-continuation bytes is exact here.
fn qrDisplayWidth(text: []const u8) u16 {
    var best: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        var w: usize = 0;
        for (line) |b| {
            if (b & 0xC0 != 0x80) w += 1;
        }
        best = @max(best, w);
    }
    return @intCast(@min(best, std.math.maxInt(u16)));
}

// ===========================================================================
// Jobs: silent background operations
// ===========================================================================

const JobKind = enum { login, create1, create2, refresh, upload, download, delete, delete_account, share, share_list, share_revoke };

fn jobLabel(kind: JobKind) []const u8 {
    return switch (kind) {
        .login => "Logging in",
        .create1 => "Creating account",
        .create2 => "Verifying OTP",
        .refresh => "Refreshing files",
        .upload => "Uploading",
        .download => "Downloading",
        .delete => "Deleting",
        .delete_account => "Deleting account",
        .share => "Sharing",
        .share_list => "Loading shares",
        .share_revoke => "Revoking share",
    };
}

/// Errors with phrasing better than the generic friendly names.
const OpError = error{
    DuplicateOrStorage,
    ServerRejected,
    NoSuchFile,
    AccountDeleted,
    SharedReadOnly,
    LegacySharedFile,
};

fn opErrorText(e: anyerror) ?[]const u8 {
    if (e == error.DuplicateOrStorage) {
        return "Server rejected the upload (not enough storage space, or a file with that name already exists on the server).";
    }
    if (e == error.ServerRejected) return "Server rejected the request.";
    if (e == error.NoSuchFile) return "The server has no file with that name.";
    if (e == error.AccountDeleted) {
        return "OTP verification failed. No account was created; start again with a new signup.";
    }
    if (e == error.SharedReadOnly) {
        return "That file is shared with you read-only; only its owner can change its contents.";
    }
    if (e == error.LegacySharedFile) {
        return "That file was uploaded by an older jcloud client and cannot be safely overwritten. Ask its owner to delete and re-upload it before writing.";
    }
    return null;
}

const FileEntry = struct {
    /// Decrypted (plaintext) name, or the encrypted name when it
    /// could not be decrypted (e.g. wrong master key). For shared
    /// files this is the name sealed for us by the owner.
    plain: []const u8,
    /// Encrypted server-side blob name.
    server_name: []const u8,
    size: ?u64 = null,
    /// Owning account's username for a file shared TO us; empty
    /// (static) for our own files.
    owner: []const u8 = &.{},
    /// True when this file belongs to another account.
    shared: bool = false,
    /// The grant TO us (meaningful only when `shared`).
    grant_write_access: bool = false,
    grant_expires_at_s: i64 = 0,
};

fn freeFiles(alloc: std.mem.Allocator, files: []FileEntry) void {
    for (files) |*f| {
        alloc.free(f.plain);
        alloc.free(f.server_name);
        if (f.owner.len > 0) alloc.free(f.owner);
    }
    alloc.free(files);
}

const JobParams = struct {
    kind: JobKind,
    username: []const u8 = "",
    otp: []const u8 = "",
    /// Upload: expanded absolute local path. Download: expanded
    /// absolute destination path.
    local_path: []const u8 = "",
    /// Upload: remote name ("" = use the local basename).
    remote_name: []const u8 = "",
    /// Download/delete: encrypted server-side name.
    server_name: []const u8 = "",
    /// Download/delete: plaintext name, for messages.
    plain_name: []const u8 = "",
    pending_master: [client.MasterKey]u8 = undefined,
    has_pending_master: bool = false,
    manual: bool = false,
    /// Share jobs: the recipient (share) / grantee (revoke) account.
    share_account: []const u8 = "",
    share_write_access: bool = false,
    share_expires_at_s: i64 = 0,
};

fn freeParams(alloc: std.mem.Allocator, p: JobParams) void {
    alloc.free(p.username);
    alloc.free(p.otp);
    alloc.free(p.local_path);
    alloc.free(p.remote_name);
    alloc.free(p.server_name);
    alloc.free(p.plain_name);
    alloc.free(p.share_account);
    if (p.has_pending_master) {
        var copy = p;
        std.crypto.secureZero(u8, @volatileCast(copy.pending_master[0..]));
    }
}

const JobResult = struct {
    kind: JobKind,
    ok: bool = false,
    err: ?anyerror = null,
    message: []const u8 = "",
    username: []const u8 = "",
    tier: u32 = 0,
    usage: u64 = 0,
    limit: u64 = 0,
    files: []FileEntry = &.{},
    /// create1: freshly generated master key (kept in memory only
    /// until the OTP check passes).
    pending_master: [client.MasterKey]u8 = undefined,
    has_pending_master: bool = false,
    create_account_deleted: bool = false,
    otp_secret_b58: []const u8 = "",
    otp_id: []const u8 = "",
    master_b58: []const u8 = "",
    uploaded_remote: []const u8 = "",
    uploaded_size: u64 = 0,
    downloaded_path: []const u8 = "",
    plain_name: []const u8 = "",
    /// refresh: the user pressed 'r' (show a confirmation message).
    manual: bool = false,
    /// share_list: grants for the file on the share screen.
    shares: []client.ShareEntry = &.{},
};

fn freeResult(alloc: std.mem.Allocator, r: *JobResult) void {
    alloc.free(r.message);
    alloc.free(r.username);
    freeFiles(alloc, r.files);
    alloc.free(r.otp_secret_b58);
    alloc.free(r.otp_id);
    alloc.free(r.master_b58);
    alloc.free(r.uploaded_remote);
    alloc.free(r.downloaded_path);
    alloc.free(r.plain_name);
    client.freeShareEntries(alloc, r.shares);
    const had_pending = r.has_pending_master;
    const kind = r.kind;
    if (had_pending) {
        std.crypto.secureZero(u8, @volatileCast(r.pending_master[0..]));
    }
    r.* = .{ .kind = kind };
}

fn freeUpdateOutcome(alloc: std.mem.Allocator, out: *UpdateOutcome) void {
    if (out.release) |*r| r.deinit(alloc);
    if (out.err_msg) |m| alloc.free(m);
    const kind = out.kind;
    out.* = .{ .kind = kind };
}

fn errResult(alloc: std.mem.Allocator, kind: JobKind, ctx: []const u8, e: anyerror) JobResult {
    const msg: []const u8 = if (opErrorText(e)) |t|
        (alloc.dupe(u8, t) catch "")
    else
        (std.fmt.allocPrint(alloc, "{s}: {s}", .{ ctx, client.friendlyErrorName(e) }) catch "");
    return .{ .kind = kind, .ok = false, .err = e, .message = msg };
}

// -- queued-at-capacity handling (core request helper) --------------

fn waitForSlot(state: *State, conn: *client.ClientConn) !void {
    var waited: u32 = 0;
    while (waited < 120) : (waited += 1) {
        state.prog_total.store(120, .release);
        state.prog_done.store(waited, .release);
        state.io.sleep(.fromMilliseconds(500), .awake) catch {};
        try client.sendPacket(conn, state.alloc, .queue_ping, &.{});
        const resp = try client.recvPacket(conn, state.alloc, state.io, client.READ_TIMEOUT_MS);
        defer state.alloc.free(resp.rawData);
        if (resp.kind == .success) return;
        if (resp.kind == .queued) continue;
        return error.Protocol;
    }
    return error.ReadTimeout;
}

/// Send a one-shot request and read its response, transparently
/// waiting out a `queued` (at-capacity) reply and re-sending, exactly
/// like the core request helper.
fn requestResponse(state: *State, conn: *client.ClientConn, kind: jp.Kind, payload: []const u8) !jp.Packet {
    try client.sendPacket(conn, state.alloc, kind, payload);
    var resp = try client.recvPacket(conn, state.alloc, state.io, client.READ_TIMEOUT_MS);
    while (resp.kind == .queued) {
        state.alloc.free(resp.rawData);
        try waitForSlot(state, conn);
        try client.sendPacket(conn, state.alloc, kind, payload);
        resp = try client.recvPacket(conn, state.alloc, state.io, client.READ_TIMEOUT_MS);
    }
    return resp;
}

// -- individual operations (all silent; progress via state atomics) -

fn doLogin(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const io = state.io;
    const conn = client.ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .login, "Could not connect to the server", e);
    };
    const payload = std.fmt.allocPrint(alloc, "{s}\n{s}", .{ p.username, p.otp }) catch |e| {
        return errResult(alloc, .login, "Login failed", e);
    };
    defer alloc.free(payload);
    client.sendPacket(conn, alloc, .login, payload) catch |e| {
        return errResult(alloc, .login, "Login failed", e);
    };
    const resp = client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS) catch |e| {
        return errResult(alloc, .login, "Login failed", e);
    };
    defer alloc.free(resp.rawData);
    switch (resp.kind) {
        .success => {
            const tier = client.applyAuthSuccessPayload(resp.rawData);
            // Publish the share public key derived from the master
            // key so other accounts can share files TO this one
            // (best-effort: login success does not depend on it, and
            // it is skipped on legacy servers without sharing).
            client.publishShareKeyBestEffort(conn, alloc, io);
            return .{
                .kind = .login,
                .ok = true,
                .tier = tier,
                .username = alloc.dupe(u8, p.username) catch "",
            };
        },
        .failure => {
            return .{
                .kind = .login,
                .ok = false,
                .message = alloc.dupe(u8, "Login failed: incorrect username or OTP code.") catch "",
            };
        },
        .account_locked => {
            return .{
                .kind = .login,
                .ok = false,
                .message = alloc.dupe(u8, "This account is locked by admin. Contact the administrator.") catch "",
            };
        },
        .otp_timeout => {
            var mins: u64 = 0;
            if (resp.rawData.len >= 8) {
                const rem_ms = std.mem.readInt(u64, resp.rawData[0..8], .little);
                mins = (rem_ms + 59_999) / 60_000;
            }
            return .{
                .kind = .login,
                .ok = false,
                .message = std.fmt.allocPrint(alloc, "Login refused: too many failed OTP attempts. Try again in ~{d} min.", .{mins}) catch "",
            };
        },
        else => return errResult(alloc, .login, "Login failed", error.Protocol),
    }
}

fn doCreate1(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const io = state.io;
    const conn = client.ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .create1, "Could not connect to the server", e);
    };

    var master_key: [client.MasterKey]u8 = undefined;
    io.randomSecure(&master_key) catch |e| {
        return errResult(alloc, .create1, "Create account failed", e);
    };
    defer std.crypto.secureZero(u8, @volatileCast(master_key[0..]));

    // Pre-flight: is the username free? If not, stop here — no
    // secret is issued and the user does not continue.
    {
        const resp = requestResponse(state, conn, .username_check, p.username) catch |e| {
            return errResult(alloc, .create1, "Create account failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind == .failure) {
            return .{
                .kind = .create1,
                .ok = false,
                .message = std.fmt.allocPrint(alloc, "Username '{s}' is already taken. Pick another name.", .{p.username}) catch "",
            };
        }
        if (resp.kind != .success) return errResult(alloc, .create1, "Create account failed", error.Protocol);
    }

    // Ask the server to issue the OTP secret. Still no account:
    // the server remembers it on this connection; create_account
    // is only sent after the code is filled in.
    client.sendPacket(conn, alloc, .signup_secret, p.username) catch |e| {
        return errResult(alloc, .create1, "Create account failed", e);
    };

    var secret_b58: []const u8 = "";
    {
        var resp = client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS) catch |e| {
            return errResult(alloc, .create1, "Create account failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind == .failure) {
            return .{
                .kind = .create1,
                .ok = false,
                .message = alloc.dupe(u8, "Create account failed: that username may have just been taken, or the server rejected it.") catch "",
            };
        }
        if (resp.kind != .totp_secret) return errResult(alloc, .create1, "Create account failed", error.Protocol);
        // Base58 secret (a trailing `\nid` is tolerated for shape
        // compatibility, but the deferred secret has no account yet).
        var shown = resp.rawData;
        if (std.mem.lastIndexOfScalar(u8, resp.rawData, '\n')) |nl| {
            shown = resp.rawData[0..nl];
        }
        secret_b58 = alloc.dupe(u8, shown) catch "";
    }

    return .{
        .kind = .create1,
        .ok = true,
        .username = alloc.dupe(u8, p.username) catch "",
        .pending_master = master_key,
        .has_pending_master = true,
        .otp_secret_b58 = secret_b58,
    };
}

fn doCreate2(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const io = state.io;
    var res: JobResult = .{ .kind = .create2 };
    res.pending_master = p.pending_master;
    res.has_pending_master = p.has_pending_master;
    res.username = alloc.dupe(u8, p.username) catch "";

    const conn = client.ensureConnectedSilent(io, alloc) catch |e| {
        res.err = e;
        res.message = std.fmt.allocPrint(alloc, "Verification failed: {s}", .{client.friendlyErrorName(e)}) catch "";
        return res;
    };
    // The create_account command is sent only now that the OTP code
    // has been filled in: payload `username\n<code>`. The server
    // verifies the code against the in-memory signup secret and only
    // persists the account if it matches.
    const payload = std.fmt.allocPrint(alloc, "{s}\n{s}", .{ p.username, p.otp }) catch |e| {
        res.err = e;
        res.message = std.fmt.allocPrint(alloc, "Verification failed: {s}", .{client.friendlyErrorName(e)}) catch "";
        return res;
    };
    defer alloc.free(payload);
    client.sendPacket(conn, alloc, .create_account, payload) catch |e| {
        res.err = e;
        res.message = std.fmt.allocPrint(alloc, "Verification failed: {s}", .{client.friendlyErrorName(e)}) catch "";
        return res;
    };
    const resp = client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS) catch |e| {
        res.err = e;
        res.message = std.fmt.allocPrint(alloc, "Verification failed: {s}", .{client.friendlyErrorName(e)}) catch "";
        return res;
    };
    defer alloc.free(resp.rawData);

    switch (resp.kind) {
        .success => {
            res.tier = client.applyAuthSuccessPayload(resp.rawData);
            client.persistMasterKey(io, alloc, p.pending_master) catch |e| {
                res.err = e;
                res.message = std.fmt.allocPrint(alloc, "Account created, but saving the master key on this device failed: {s}", .{client.friendlyErrorName(e)}) catch "";
                return res;
            };
            // Publish the new account's share public key (best-effort,
            // skipped on legacy servers without sharing).
            client.publishShareKeyBestEffort(conn, alloc, io);
            res.ok = true;
            res.has_pending_master = false;
            std.crypto.secureZero(u8, @volatileCast(res.pending_master[0..]));
            res.master_b58 = jp.base58Encode(alloc, &p.pending_master) catch "";
            return res;
        },
        .failure, .otp_timeout => {
            // Wrong code (or no signup secret): no account was
            // created and nothing was written to the server DB.
            // Nothing was saved on this device either (the in-memory
            // master key was never persisted).
            res.err = error.AccountDeleted;
            res.create_account_deleted = true;
            res.has_pending_master = false;
            std.crypto.secureZero(u8, @volatileCast(res.pending_master[0..]));
            res.message = alloc.dupe(u8, "OTP verification failed. No account was created — sign up again to retry.") catch "";
            return res;
        },
        else => {
            res.err = error.Protocol;
            res.message = alloc.dupe(u8, "Verification failed: unexpected server response.") catch "";
            return res;
        },
    }
}

fn fileLessThan(_: void, a: FileEntry, b: FileEntry) bool {
    const ord = std.mem.order(u8, a.plain, b.plain);
    if (ord != .eq) return ord == .lt;
    return std.mem.order(u8, a.server_name, b.server_name) == .lt;
}

fn doRefresh(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const io = state.io;
    const conn = client.ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .refresh, "Refresh failed", e);
    };
    const master_key = client.masterKey() catch |e| {
        return errResult(alloc, .refresh, "Refresh failed", e);
    };

    var res: JobResult = .{ .kind = .refresh, .ok = true, .manual = p.manual };

    // Tier / usage / limit.
    {
        var resp = requestResponse(state, conn, .tier_info, &.{}) catch |e| {
            return errResult(alloc, .refresh, "Refresh failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind != .success) return errResult(alloc, .refresh, "Refresh failed", error.Protocol);
        if (resp.rawData.len < 20) return errResult(alloc, .refresh, "Refresh failed", error.Protocol);
        res.tier = std.mem.readInt(u32, resp.rawData[0..4], .little);
        res.usage = std.mem.readInt(u64, resp.rawData[4..12], .little);
        res.limit = std.mem.readInt(u64, resp.rawData[12..20], .little);
    }

    // File list (encrypted names -> decrypted locally).
    var entries = std.ArrayList(FileEntry).empty;
    // Frees whatever is still in the list at exit; after
    // toOwnedSlice below the list is empty (ownership moved out).
    defer {
        for (entries.items) |f| {
            alloc.free(f.plain);
            alloc.free(f.server_name);
        }
        entries.deinit(alloc);
    }
    {
        const resp = requestResponse(state, conn, .list, &.{}) catch |e| {
            return errResult(alloc, .refresh, "Refresh failed", e);
        };
        defer alloc.free(resp.rawData);
        if (resp.kind != .list_response) return errResult(alloc, .refresh, "Refresh failed", error.Protocol);
        var it = std.mem.splitScalar(u8, resp.rawData, '\n');
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const parsed = jp.ListEntry.parse(line) orelse continue;
            const server_owned = alloc.dupe(u8, parsed.server_name) catch continue;
            // Encrypted names are stored in the global names map; a
            // shared placeholder has none (its plaintext name is
            // filled in from share_shared_list below), and legacy
            // single-field lines fall back to the raw line.
            const enc_name = if (parsed.encrypted_name.len > 0)
                parsed.encrypted_name
            else
                parsed.server_name;
            const plain_owned: []const u8 = blk: {
                if (client.Blob.getBlobName(alloc, master_key, enc_name)) |pt| {
                    break :blk pt;
                } else |_| {
                    break :blk alloc.dupe(u8, enc_name) catch {
                        alloc.free(server_owned);
                        continue;
                    };
                }
            };
            entries.append(alloc, .{ .plain = plain_owned, .server_name = server_owned }) catch {
                alloc.free(plain_owned);
                alloc.free(server_owned);
                continue;
            };
        }
    }
    // Files shared TO me: unwrap the plaintext name sealed for my
    // share key so shared files list under their real names.
    {
        const shared_entries: []client.ShareEntry = client.fetchSharedList(conn, alloc, io) catch &.{};
        defer client.freeShareEntries(alloc, shared_entries);
        for (shared_entries) |se| {
            // Shared files also appear in `list` under their opaque
            // server names, so the `list` pass above has already
            // added a placeholder row for them. Replace that row
            // once the sealed plaintext name unwraps instead of
            // skipping it (which left the long server id showing).
            var plain_owned: []u8 = alloc.dupe(u8, se.server_name) catch continue;
            var owner_owned: []const u8 = &.{};
            if (client.materialFromEntry(conn, alloc, io, se)) |mat| {
                var m = mat;
                alloc.free(plain_owned);
                plain_owned = m.plain_name;
                m.plain_name = &.{};
                owner_owned = alloc.dupe(u8, se.other) catch &.{};
                client.freeSharedMaterial(alloc, &m);
            }
            var existing_idx: ?usize = null;
            for (entries.items, 0..) |own, i| {
                if (std.mem.eql(u8, own.server_name, se.server_name)) {
                    existing_idx = i;
                    break;
                }
            }
            if (existing_idx) |idx| {
                const own = &entries.items[idx];
                alloc.free(own.plain);
                if (own.owner.len > 0) alloc.free(own.owner);
                own.plain = plain_owned;
                own.owner = owner_owned;
                own.shared = true;
                own.grant_write_access = se.grant.write_access;
                own.grant_expires_at_s = se.grant.expires_at_s;
                continue;
            }
            const server_owned = alloc.dupe(u8, se.server_name) catch {
                alloc.free(plain_owned);
                if (owner_owned.len > 0) alloc.free(owner_owned);
                continue;
            };
            entries.append(alloc, .{
                .plain = plain_owned,
                .server_name = server_owned,
                .owner = owner_owned,
                .shared = true,
                .grant_write_access = se.grant.write_access,
                .grant_expires_at_s = se.grant.expires_at_s,
            }) catch {
                alloc.free(plain_owned);
                alloc.free(server_owned);
                if (owner_owned.len > 0) alloc.free(owner_owned);
                continue;
            };
        }
    }
    const owned = entries.toOwnedSlice(alloc) catch |e| {
        return errResult(alloc, .refresh, "Refresh failed", e);
    };
    std.mem.sort(FileEntry, owned, {}, fileLessThan);
    res.files = owned;

    // Sizes (best effort per file; a refusal just leaves "…").
    state.prog_total.store(@intCast(owned.len), .release);
    state.prog_done.store(0, .release);
    for (owned, 0..) |*entry, i| {
        if (requestResponse(state, conn, .get_size, entry.server_name)) |resp| {
            defer alloc.free(resp.rawData);
            if (resp.kind == .get_size_response and resp.rawData.len == 8) {
                entry.size = std.mem.readInt(u64, resp.rawData[0..8], .little);
            }
        } else |e| {
            if (client.isConnectionError(e)) {
                var bad = errResult(alloc, .refresh, "Refresh failed", e);
                freeFiles(alloc, res.files);
                bad.files = &.{};
                return bad;
            }
        }
        state.prog_done.store(@intCast(i + 1), .release);
    }
    state.prog_total.store(0, .release);
    state.prog_done.store(0, .release);
    return res;
}

fn uploadInner(state: *State, p: JobParams) !struct { remote: []const u8, size: u64 } {
    const alloc = state.alloc;
    const io = state.io;

    if (!client.session_mfa) return error.NotAuthed;

    var file = try std.Io.Dir.openFileAbsolute(io, p.local_path, .{});
    defer file.close(io);
    const plain_size: u64 = (try file.stat(io)).size;
    if (plain_size > std.math.maxInt(u64) - jp.FILE_OVERHEAD) return error.FileTooLarge;

    const master_key = try client.masterKey();
    const data_name: []const u8 = if (p.remote_name.len > 0)
        p.remote_name
    else
        std.fs.path.basename(p.local_path);
    if (!jvalidate.blobName(data_name)) return error.InvalidName;

    // Shared-write replace (see the upload path): a writable share is
    // plaintext on the server, so upload the new bytes as-is to the
    // owner's manifest entry. The free-tier check applies only to
    // own uploads.
    const conn = try client.ensureConnectedSilent(io, alloc);
    var shared_mat: ?client.SharedMaterial = client.findSharedByPlainName(conn, alloc, io, data_name) catch null;
    defer if (shared_mat) |*m| client.freeSharedMaterial(alloc, m);
    if (shared_mat) |*m| {
        if (!m.grant.allowsWrite(client.nowSeconds(io))) return error.SharedReadOnly;
        state.prog_total.store(plain_size, .release);
        state.prog_done.store(0, .release);
        client.uploadPlainFileToServer(conn, alloc, io, p.local_path, plain_size, m.server_name) catch |e| {
            state.prog_total.store(0, .release);
            state.prog_done.store(0, .release);
            return e;
        };
        state.prog_total.store(0, .release);
        state.prog_done.store(0, .release);
        const shared_sidecar = try std.mem.concat(alloc, u8, &.{ p.local_path, ".jcloud-name" });
        defer alloc.free(shared_sidecar);
        client.Blob.writeFileAbsolute(io, shared_sidecar, m.server_name) catch {};
        return .{ .remote = try alloc.dupe(u8, data_name), .size = plain_size };
    }
    if (client.user_tier == 0) return error.ServerRejected;

    var file_id: [jp.FILE_KEY_LEN]u8 = undefined;
    try io.randomSecure(&file_id);
    defer std.crypto.secureZero(u8, @volatileCast(file_id[0..]));
    var file_nonce: [jp.FILE_NONCE_LEN]u8 = undefined;
    try io.randomSecure(&file_nonce);
    defer std.crypto.secureZero(u8, @volatileCast(file_nonce[0..]));

    const encrypted_name = try client.Blob.makeEncryptedName(alloc, master_key, data_name);
    defer alloc.free(encrypted_name);

    // Match an existing own file by its deterministic encrypted name
    // (the visible server name is a random id now). This finds an own
    // plaintext file to replace in place without duplicating, and
    // reproduces the old duplicate-name rejection for encrypted files.
    var existing_server_name: ?[]u8 = null;
    defer if (existing_server_name) |s| alloc.free(s);
    {
        const listed = try client.fetchFileList(conn, alloc, io);
        defer client.freeListedFiles(alloc, listed);
        for (listed) |entry| {
            if (entry.encrypted_name.len == 0) continue;
            if (std.mem.eql(u8, entry.encrypted_name, encrypted_name)) {
                existing_server_name = try alloc.dupe(u8, entry.server_name);
                break;
            }
        }
    }
    // Owner updating a currently shared (or plaintext) file: replace
    // its bytes in place, preserving every live grant.
    if (existing_server_name) |sid| {
        if (!(try client.isOwnPlaintextFile(conn, alloc, io, sid))) {
            return error.DuplicateOrStorage;
        }
        state.prog_total.store(plain_size, .release);
        state.prog_done.store(0, .release);
        client.uploadPlainFileToServer(conn, alloc, io, p.local_path, plain_size, sid) catch |e| {
            state.prog_total.store(0, .release);
            state.prog_done.store(0, .release);
            return e;
        };
        state.prog_total.store(0, .release);
        state.prog_done.store(0, .release);
        const own_sidecar = try std.mem.concat(alloc, u8, &.{ p.local_path, ".jcloud-name" });
        defer alloc.free(own_sidecar);
        client.Blob.writeFileAbsolute(io, own_sidecar, sid) catch {};
        return .{ .remote = try alloc.dupe(u8, data_name), .size = plain_size };
    }

    var encryptor = jp.FileEncryptor.init(master_key, file_id, file_nonce);
    const encrypted_len: u64 = plain_size + jp.FILE_OVERHEAD;
    const packet_size = try client.Blob.optimalPacketSize(alloc, @intCast(encrypted_len));

    const server_name = try client.Blob.makeServerName(alloc, io);
    defer alloc.free(server_name);
    const header = try jp.encodeUploadHeader(alloc, encrypted_len, @intCast(packet_size), server_name, encrypted_name);
    defer alloc.free(header);

    // Phase 1: storage/duplicate check before any data is sent.
    try client.sendPacket(conn, alloc, .send_data, header);
    var resp = try client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS);
    while (resp.kind == .queued) {
        alloc.free(resp.rawData);
        try waitForSlot(state, conn);
        try client.sendPacket(conn, alloc, .send_data, header);
        resp = try client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS);
    }
    defer alloc.free(resp.rawData);
    if (resp.kind == .failure) return error.DuplicateOrStorage;
    if (resp.kind != .success) return error.Protocol;

    // Phase 2: stream header || ciphertext || tag, packet by packet.
    const plain_buf = try alloc.alloc(u8, packet_size);
    defer {
        std.crypto.secureZero(u8, @volatileCast(plain_buf));
        alloc.free(plain_buf);
    }
    const ct_buf = try alloc.alloc(u8, packet_size + 16);
    defer {
        std.crypto.secureZero(u8, @volatileCast(ct_buf));
        alloc.free(ct_buf);
    }
    const pkt_buf = try alloc.alloc(u8, packet_size);
    defer alloc.free(pkt_buf);
    var packetizer = client.Packetizer{ .buf = pkt_buf };
    try packetizer.push(conn, alloc, &encryptor.header);

    state.prog_total.store(plain_size, .release);
    state.prog_done.store(0, .release);
    var offset: u64 = 0;
    while (offset < plain_size) {
        const want: usize = @intCast(@min(@as(u64, @intCast(packet_size)), plain_size - offset));
        const n = try file.readPositionalAll(io, plain_buf[0..want], offset);
        if (n == 0) return error.FileChangedDuringTransfer;
        const ct_n = encryptor.encrypt(ct_buf, plain_buf[0..n]);
        try packetizer.push(conn, alloc, ct_buf[0..ct_n]);
        offset += n;
        state.prog_done.store(offset, .release);
    }
    var tag: [jp.FILE_TAG_LEN]u8 = undefined;
    var tail_buf: [jp.FILE_TAG_LEN]u8 = undefined;
    const tail_n = encryptor.finish(&tail_buf, &tag);
    try packetizer.push(conn, alloc, tail_buf[0..tail_n]);
    try packetizer.push(conn, alloc, &tag);
    try packetizer.flush(conn, alloc);
    state.prog_total.store(0, .release);
    state.prog_done.store(0, .release);

    const done = try client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS);
    defer alloc.free(done.rawData);
    if (done.kind == .failure) return error.ServerRejected;
    if (done.kind != .success) return error.Protocol;

    // Sidecar: remember the server id.
    const sidecar = try std.mem.concat(alloc, u8, &.{ p.local_path, ".jcloud-name" });
    defer alloc.free(sidecar);
    client.Blob.writeFileAbsolute(io, sidecar, server_name) catch {};

    return .{ .remote = try alloc.dupe(u8, data_name), .size = plain_size };
}

fn doUpload(state: *State, p: JobParams) JobResult {
    const up = uploadInner(state, p) catch |e| {
        return errResult(state.alloc, .upload, "Upload failed", e);
    };
    return .{
        .kind = .upload,
        .ok = true,
        .uploaded_remote = up.remote,
        .uploaded_size = up.size,
    };
}

fn downloadInner(state: *State, p: JobParams) !void {
    const alloc = state.alloc;
    const io = state.io;

    if (!client.session_mfa) return error.NotAuthed;

    const master_key = try client.masterKey();
    const packet_size = try client.Blob.optimalPacketSize(alloc, std.math.maxInt(u32));

    const req = try alloc.alloc(u8, 4 + 1 + p.server_name.len);
    defer alloc.free(req);
    std.mem.writeInt(u32, req[0..4], @intCast(packet_size), .little);
    req[4] = '\n';
    @memcpy(req[5..], p.server_name);

    const conn = try client.ensureConnectedSilent(io, alloc);

    try client.sendPacket(conn, alloc, .req_data, req);
    var first = try client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS);
    while (first.kind == .queued) {
        alloc.free(first.rawData);
        try waitForSlot(state, conn);
        try client.sendPacket(conn, alloc, .req_data, req);
        first = try client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS);
    }
    defer alloc.free(first.rawData);
    // `first` may already be data_plain/data_size/data/success/failure;
    // hand it to the receive loop by processing it as the first chunk.
    if (first.kind == .failure) return error.NoSuchFile;
    if (first.kind != .data_plain and first.kind != .data_size and
        first.kind != .data and first.kind != .success)
    {
        return error.Protocol;
    }

    // Create the destination directory if needed (friendly default
    // is ~/Downloads/<name>), then stream to a temp file next to it.
    if (std.fs.path.dirname(p.local_path)) |parent| {
        std.Io.Dir.cwd().createDirPath(io, parent) catch {};
    }
    var rnd: [8]u8 = undefined;
    try io.randomSecure(&rnd);
    const tmp_path = try std.fmt.allocPrint(alloc, "{s}.jcloud-part-{x}", .{ p.local_path, rnd });
    defer alloc.free(tmp_path);

    var tmp_file = try std.Io.Dir.createFileAbsolute(io, tmp_path, .{ .truncate = true });
    var tmp_open = true;
    errdefer {
        if (tmp_open) tmp_file.close(io);
        std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
    }
    const wbuf = try alloc.alloc(u8, 32 * 1024);
    defer alloc.free(wbuf);
    var writer = tmp_file.writer(io, wbuf);

    var dec_out = try alloc.alloc(u8, packet_size + 64);
    defer {
        std.crypto.secureZero(u8, @volatileCast(dec_out));
        alloc.free(dec_out);
    }

    var header_buf: [jp.FILE_HEADER_LEN]u8 = undefined;
    var header_len: usize = 0;
    var decryptor: ?jp.FileDecryptor = null;
    var plain = false;
    var announced_total: ?u64 = null;
    var received_bytes: u64 = 0;

    var resp = first;
    var first_pending = true;
    while (true) {
        // `first`'s buffer is freed by the defer above; buffers from
        // later recvs are freed explicitly at the end of their
        // iteration (a defer inside this loop would only run once,
        // at function exit, with the last packet's buffer).
        var owned_by_loop = false;
        if (!first_pending) {
            resp = try client.recvPacket(conn, alloc, io, client.READ_TIMEOUT_MS);
            owned_by_loop = true;
        }
        first_pending = false;
        if (resp.kind == .success) {
            if (owned_by_loop) alloc.free(resp.rawData);
            break;
        }
        if (resp.kind == .failure) {
            if (owned_by_loop) alloc.free(resp.rawData);
            return error.NoSuchFile;
        }
        if (resp.kind == .data_plain) {
            if (plain or received_bytes > 0 or announced_total != null) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            plain = true;
            if (owned_by_loop) alloc.free(resp.rawData);
            continue;
        }
        if (resp.kind == .data_size) {
            if (announced_total != null or received_bytes > 0) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            if (resp.rawData.len != 8) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            announced_total = std.mem.readInt(u64, resp.rawData[0..8], .little);
            state.prog_total.store(announced_total.?, .release);
            state.prog_done.store(0, .release);
            if (owned_by_loop) alloc.free(resp.rawData);
            continue;
        }
        if (resp.kind != .data) {
            if (owned_by_loop) alloc.free(resp.rawData);
            return error.Protocol;
        }
        received_bytes += resp.rawData.len;
        if (announced_total) |total| {
            if (received_bytes > total) {
                if (owned_by_loop) alloc.free(resp.rawData);
                return error.Protocol;
            }
            state.prog_done.store(received_bytes, .release);
        }

        if (plain) {
            // Shared plaintext blob: write bytes exactly as stored.
            try writer.interface.writeAll(resp.rawData);
        } else {
            var chunk: []const u8 = resp.rawData;
            while (chunk.len > 0) {
                if (decryptor == null) {
                    const take = @min(jp.FILE_HEADER_LEN - header_len, chunk.len);
                    @memcpy(header_buf[header_len..][0..take], chunk[0..take]);
                    header_len += take;
                    chunk = chunk[take..];
                    if (header_len == jp.FILE_HEADER_LEN) {
                        decryptor = try jp.FileDecryptor.init(master_key, &header_buf);
                    }
                } else {
                    if (chunk.len + 16 > dec_out.len) {
                        const bigger = try alloc.alloc(u8, chunk.len + 16);
                        std.crypto.secureZero(u8, @volatileCast(dec_out));
                        alloc.free(dec_out);
                        dec_out = bigger;
                    }
                    const n = decryptor.?.decrypt(dec_out, chunk);
                    try writer.interface.writeAll(dec_out[0..n]);
                    chunk = &.{};
                }
            }
        }
        if (owned_by_loop) alloc.free(resp.rawData);
    }

    if (announced_total) |total| {
        if (received_bytes != total) return error.Protocol;
    }
    state.prog_total.store(0, .release);
    state.prog_done.store(0, .release);

    if (!plain) {
        var dec = decryptor orelse return error.InvalidCiphertext;
        const fin_n = try dec.finish(dec_out);
        try writer.interface.writeAll(dec_out[0..fin_n]);
    }

    try writer.interface.flush();
    try tmp_file.sync(io);
    tmp_file.close(io);
    tmp_open = false;
    try std.Io.Dir.renameAbsolute(tmp_path, p.local_path, io);
}

fn doDownload(state: *State, p: JobParams) JobResult {
    downloadInner(state, p) catch |e| {
        return errResult(state.alloc, .download, "Download failed", e);
    };
    return .{
        .kind = .download,
        .ok = true,
        .downloaded_path = state.alloc.dupe(u8, p.local_path) catch "",
        .plain_name = state.alloc.dupe(u8, p.plain_name) catch "",
    };
}

fn doDelete(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const conn = client.ensureConnectedSilent(state.io, alloc) catch |e| {
        return errResult(alloc, .delete, "Delete failed", e);
    };
    const resp = requestResponse(state, conn, .rm, p.server_name) catch |e| {
        return errResult(alloc, .delete, "Delete failed", e);
    };
    defer alloc.free(resp.rawData);
    if (resp.kind == .success) {
        return .{
            .kind = .delete,
            .ok = true,
            .plain_name = alloc.dupe(u8, p.plain_name) catch "",
        };
    }
    if (resp.kind == .failure) return errResult(alloc, .delete, "Delete failed", error.NoSuchFile);
    return errResult(alloc, .delete, "Delete failed", error.Protocol);
}

/// Delete the logged-in account itself. The OTP in `p.otp` is
/// checked server-side against this account's secrets; the
/// exact-username typing check happens client-side before this
/// job is even started. On success the server deletes everything
/// and closes the connection right after replying.
fn doDeleteAccount(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const conn = client.ensureConnectedSilent(state.io, alloc) catch |e| {
        return errResult(alloc, .delete_account, "Delete account failed", e);
    };
    const resp = requestResponse(state, conn, .delete_account, p.otp) catch |e| {
        return errResult(alloc, .delete_account, "Delete account failed", e);
    };
    defer alloc.free(resp.rawData);
    switch (resp.kind) {
        .success => return .{ .kind = .delete_account, .ok = true },
        .failure => {
            return .{
                .kind = .delete_account,
                .ok = false,
                .message = alloc.dupe(u8, "OTP code incorrect; account not deleted.") catch "",
            };
        },
        .otp_timeout => {
            var mins: u64 = 0;
            if (resp.rawData.len >= 8) {
                const rem_ms = std.mem.readInt(u64, resp.rawData[0..8], .little);
                mins = (rem_ms + 59_999) / 60_000;
            }
            return .{
                .kind = .delete_account,
                .ok = false,
                .message = std.fmt.allocPrint(alloc, "Too many failed OTP attempts: try again in ~{d} min. Account not deleted.", .{mins}) catch "",
            };
        },
        else => return errResult(alloc, .delete_account, "Delete account failed", error.Protocol),
    }
}

/// Share the selected file (JobParams carries the validated
/// dialog values): look the recipient up on the server (their
/// published share key proves the account exists), convert the
/// file to plaintext if it is still encrypted, seal its plaintext
/// name for the recipient, and send the grant. If the grant cannot
/// be created after conversion, the file is re-encrypted again.
fn doShare(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const io = state.io;
    const conn = client.ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const master_key = client.masterKey() catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const recip_opt = client.fetchSharePublicKey(conn, alloc, io, p.share_account) catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const recip_key = recip_opt orelse {
        return .{
            .kind = .share,
            .ok = false,
            .message = std.fmt.allocPrint(alloc, "No account named '{s}' (or it has no share key yet — ask them to log in with an updated client). Nothing was shared.", .{p.share_account}) catch "",
            .username = alloc.dupe(u8, p.share_account) catch "",
            .plain_name = alloc.dupe(u8, p.plain_name) catch "",
        };
    };

    const file_state = client.fetchFileState(conn, alloc, io, p.server_name) catch |e| {
        return errResult(alloc, .share, "Share failed", e);
    };
    const already_plain = switch (file_state) {
        .owned_plaintext => true,
        .owned_encrypted => false,
        else => {
            return .{
                .kind = .share,
                .ok = false,
                .message = alloc.dupe(u8, "That file is not yours, so it cannot be shared by you.") catch "",
                .username = alloc.dupe(u8, p.share_account) catch "",
                .plain_name = alloc.dupe(u8, p.plain_name) catch "",
            };
        },
    };

    var converted = false;
    if (!already_plain) {
        client.convertFileToPlaintext(conn, alloc, io, master_key, p.server_name) catch |e| {
            return errResult(alloc, .share, "Share failed", e);
        };
        converted = true;
    }

    const wrapped = jp.wrapPlainNameFor(alloc, io, recip_key, p.plain_name) catch |e| {
        if (converted) client.reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", e);
    };
    defer alloc.free(wrapped);
    const grant = jp.ShareGrant{
        .write_access = p.share_write_access,
        .expires_at_s = p.share_expires_at_s,
        .wrapped = wrapped,
    };
    const payload = jp.encodeShareAdd(alloc, grant, p.share_account, p.server_name) catch |e| {
        if (converted) client.reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", e);
    };
    defer alloc.free(payload);
    const resp = client.shareRequest(conn, alloc, io, .share_add, payload) catch |e| {
        if (converted) client.reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", e);
    };
    defer alloc.free(resp.rawData);
    if (resp.kind == .failure) {
        if (converted) client.reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return .{
            .kind = .share,
            .ok = false,
            .message = alloc.dupe(u8, "The server refused the share (invalid account, or the file is not yours). Nothing was shared.") catch "",
            .username = alloc.dupe(u8, p.share_account) catch "",
            .plain_name = alloc.dupe(u8, p.plain_name) catch "",
        };
    }
    if (resp.kind != .success) {
        if (converted) client.reencryptFile(conn, alloc, io, master_key, p.server_name) catch {};
        return errResult(alloc, .share, "Share failed", error.Protocol);
    }
    return .{
        .kind = .share,
        .ok = true,
        .username = alloc.dupe(u8, p.share_account) catch "",
        .plain_name = alloc.dupe(u8, p.plain_name) catch "",
    };
}

fn doShareList(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const io = state.io;
    const conn = client.ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .share_list, "Could not load shares", e);
    };
    const entries = client.fetchShareList(conn, alloc, io, p.server_name) catch |e| {
        return errResult(alloc, .share_list, "Could not load shares", e);
    };
    return .{ .kind = .share_list, .ok = true, .shares = entries };
}

fn doShareRevoke(state: *State, p: JobParams) JobResult {
    const alloc = state.alloc;
    const io = state.io;
    const conn = client.ensureConnectedSilent(io, alloc) catch |e| {
        return errResult(alloc, .share_revoke, "Revoke failed", e);
    };
    const payload = std.fmt.allocPrint(alloc, "{s}\n{s}", .{ p.share_account, p.server_name }) catch |e| {
        return errResult(alloc, .share_revoke, "Revoke failed", e);
    };
    defer alloc.free(payload);
    const resp = client.shareRequest(conn, alloc, io, .share_revoke, payload) catch |e| {
        return errResult(alloc, .share_revoke, "Revoke failed", e);
    };
    defer alloc.free(resp.rawData);
    if (resp.kind == .failure) {
        return .{
            .kind = .share_revoke,
            .ok = false,
            .message = std.fmt.allocPrint(alloc, "No share of this file to '{s}' exists.", .{p.share_account}) catch "",
            .username = alloc.dupe(u8, p.share_account) catch "",
        };
    }
    if (resp.kind != .success) return errResult(alloc, .share_revoke, "Revoke failed", error.Protocol);

    // If that was the last live grant, re-encrypt the file in place
    // (same manifest name) so it is end-to-end encrypted again.
    var message: []const u8 = "";
    if (client.fetchShareList(conn, alloc, io, p.server_name)) |entries| {
        defer client.freeShareEntries(alloc, entries);
        var live = false;
        for (entries) |entry| {
            if (!entry.grant.expired(client.nowSeconds(io))) {
                live = true;
                break;
            }
        }
        if (!live) {
            if (client.masterKey()) |master_key| {
                client.reencryptFile(conn, alloc, io, master_key, p.server_name) catch |e| {
                    message = std.fmt.allocPrint(alloc, "Revoked the share to {s}, but re-encrypting the file failed ({s}); it is still plaintext on the server.", .{ p.share_account, client.friendlyErrorName(e) }) catch "";
                };
                if (message.len == 0) {
                    message = std.fmt.allocPrint(alloc, "Revoked the share to {s}; the file is encrypted end-to-end again.", .{p.share_account}) catch "";
                }
            } else |_| {}
        }
    } else |_| {
        message = std.fmt.allocPrint(alloc, "Revoked the share to {s}, but the remaining shares could not be checked; the file may still be plaintext.", .{p.share_account}) catch "";
    }
    return .{
        .kind = .share_revoke,
        .ok = true,
        .username = alloc.dupe(u8, p.share_account) catch "",
        .message = message,
    };
}

fn runJob(state: *State, p: JobParams) JobResult {
    return switch (p.kind) {
        .login => doLogin(state, p),
        .create1 => doCreate1(state, p),
        .create2 => doCreate2(state, p),
        .refresh => doRefresh(state, p),
        .upload => doUpload(state, p),
        .download => doDownload(state, p),
        .delete => doDelete(state, p),
        .delete_account => doDeleteAccount(state, p),
        .share => doShare(state, p),
        .share_list => doShareList(state, p),
        .share_revoke => doShareRevoke(state, p),
    };
}

// ===========================================================================
// State
// ===========================================================================

const Mode = enum { update, login, create, files, upload, download, delete_account, share };
const UpdatePhase = enum { checking, available, downloading, ready, failed };
const UpdateFocus = enum { update, skip };
const UpdateOutcomeKind = enum { check, install_ok, install_failed };
const UpdateOutcome = struct {
    kind: UpdateOutcomeKind,
    release: ?update_mod.Release = null,
    err_msg: ?[]u8 = null,
};
const LoginFocus = enum { username, otp, master, show_key, wipe_key };
const DeleteFocus = enum { user, otp };
const ShareFocus = enum { account, write_bool, expiry, confirm, shares };
const UploadFocus = enum { path, remote_name, browse };
const DownloadFocus = enum { path, browse };
const CreatePhase = enum { username, code, done };

const State = struct {
    alloc: std.mem.Allocator,
    io: Io,

    mode: Mode = .login,
    create_phase: CreatePhase = .username,
    login_focus: LoginFocus = .username,
    upload_focus: UploadFocus = .path,
    download_focus: DownloadFocus = .path,
    /// OS file picker detected for this session (see `file_picker.zig`).
    env: ?*const std.process.Environ.Map = null,
    picker_backend: file_picker.Backend = .none,
    picker_detected: bool = false,

    /// No usable master key on this device yet: show the masked
    /// master-key field on the login screen.
    needs_master: bool = false,
    /// Base58 form of the locally stored master key while the user has
    /// chosen to reveal it on the login screen. Owned; zeroed before freeing.
    master_key_revealed: ?[]u8 = null,
    login_show_key_btn_rect: tui.Rect = tui.Rect.zero,
    login_wipe_key_btn_rect: tui.Rect = tui.Rect.zero,
    login_submit_btn_rect: tui.Rect = tui.Rect.zero,
    login_create_btn_rect: tui.Rect = tui.Rect.zero,

    create_primary_btn_rect: tui.Rect = tui.Rect.zero,
    create_secondary_btn_rect: tui.Rect = tui.Rect.zero,

    upload_submit_btn_rect: tui.Rect = tui.Rect.zero,
    upload_browse_btn_rect: tui.Rect = tui.Rect.zero,
    upload_back_btn_rect: tui.Rect = tui.Rect.zero,
    download_submit_btn_rect: tui.Rect = tui.Rect.zero,
    download_browse_btn_rect: tui.Rect = tui.Rect.zero,
    download_back_btn_rect: tui.Rect = tui.Rect.zero,
    delete_submit_btn_rect: tui.Rect = tui.Rect.zero,
    delete_back_btn_rect: tui.Rect = tui.Rect.zero,
    share_submit_btn_rect: tui.Rect = tui.Rect.zero,
    share_revoke_btn_rect: tui.Rect = tui.Rect.zero,
    share_back_btn_rect: tui.Rect = tui.Rect.zero,

    files_refresh_btn_rect: tui.Rect = tui.Rect.zero,
    files_upload_btn_rect: tui.Rect = tui.Rect.zero,
    files_download_btn_rect: tui.Rect = tui.Rect.zero,
    files_share_btn_rect: tui.Rect = tui.Rect.zero,
    files_delete_btn_rect: tui.Rect = tui.Rect.zero,
    files_delete_account_btn_rect: tui.Rect = tui.Rect.zero,
    files_logout_btn_rect: tui.Rect = tui.Rect.zero,
    files_quit_btn_rect: tui.Rect = tui.Rect.zero,

    user_input: tui.TextInputState,
    otp_input: tui.TextInputState,
    master_input: tui.TextInputState,
    create_user_input: tui.TextInputState,
    create_code_input: tui.TextInputState,
    up_path_input: tui.TextInputState,
    up_name_input: tui.TextInputState,
    down_path_input: tui.TextInputState,
    del_user_input: tui.TextInputState,
    del_otp_input: tui.TextInputState,
    delete_focus: DeleteFocus = .user,

    // Share screen.
    share_acct_input: tui.TextInputState,
    share_expiry_input: tui.TextInputState,
    share_focus: ShareFocus = .account,
    share_write_access: bool = false,
    /// The user acknowledged that sharing stores the file unencrypted.
    share_confirm: bool = false,
    /// Share screen context: the file being shared (owned copies).
    share_ctx_plain: ?[]u8 = null,
    share_ctx_server: ?[]u8 = null,
    share_entries: []client.ShareEntry = &.{},
    share_list: tui.ListState = .{},
    share_list_inner: tui.Rect = tui.Rect.zero,
    share_list_visible_rows: u16 = 10,
    /// Hit rects recorded during rendering (mouse support).
    share_btn_rect: tui.Rect = tui.Rect.zero,
    /// Hit rect for the read-only checkbox.
    share_access_btn_rect: tui.Rect = tui.Rect.zero,
    share_confirm_btn_rect: tui.Rect = tui.Rect.zero,

    files: []FileEntry = &.{},
    files_list: tui.ListState = .{},
    files_inner: tui.Rect = .{},
    files_visible_rows: u16 = 10,

    /// Download screen context (owned copies).
    dl_plain: ?[]u8 = null,
    dl_server: ?[]u8 = null,
    dl_size: ?u64 = null,

    acct_tier: u32 = 0,
    acct_usage: u64 = 0,
    acct_limit: u64 = 0,
    has_acct: bool = false,

    message: ?[]u8 = null,
    message_error: bool = false,
    notice: ?[]u8 = null,
    /// QR code (UTF-8 half-blocks from the built-in encoder) for the
    /// create-account screen; null = text-only fallback.
    qr_text: ?[]u8 = null,
    qr_width: u16 = 0,

    pending_delete: bool = false,
    pending_master: [client.MasterKey]u8 = undefined,
    has_pending_master: bool = false,

    // Startup update flow. The worker writes `update_outcome` before the
    // release store to `update_done`; the main thread reads it after the
    // acquire load.
    update_phase: UpdatePhase = .checking,
    update_focus: UpdateFocus = .skip,
    update_release: ?update_mod.Release = null,
    update_error: ?[]u8 = null,
    update_worker: ?std.Thread = null,
    update_done: std.atomic.Value(bool) = .init(false),
    update_outcome: ?UpdateOutcome = null,
    update_btn_rect: tui.Rect = tui.Rect.zero,
    update_skip_btn_rect: tui.Rect = tui.Rect.zero,

    // Worker bookkeeping: `busy`/`params`/`worker` are main-thread
    // only; `result` is written by the worker before the release
    // store to `job_done` and read after the acquire load.
    busy: bool = false,
    job_kind: JobKind = .login,
    worker: ?std.Thread = null,
    params: JobParams = .{ .kind = .login },
    result: ?JobResult = null,
    job_done: std.atomic.Value(bool) = .init(false),
    prog_done: std.atomic.Value(u64) = .init(0),
    prog_total: std.atomic.Value(u64) = .init(0),
    last_drain_ms: i64 = -1000,
    tick_count: u64 = 0,

    fn deinit(self: *State) void {
        self.user_input.deinit();
        self.otp_input.deinit();
        self.master_input.deinit();
        self.create_user_input.deinit();
        self.create_code_input.deinit();
        self.up_path_input.deinit();
        self.up_name_input.deinit();
        self.down_path_input.deinit();
        self.del_user_input.deinit();
        self.del_otp_input.deinit();
        self.share_acct_input.deinit();
        self.share_expiry_input.deinit();
        self.clearShareContext();
        freeFiles(self.alloc, self.files);
        if (self.dl_plain) |s| self.alloc.free(s);
        if (self.dl_server) |s| self.alloc.free(s);
        if (self.message) |m| self.alloc.free(m);
        if (self.notice) |n| self.alloc.free(n);
        if (self.qr_text) |q| self.alloc.free(q);
        if (self.master_key_revealed) |text| {
            std.crypto.secureZero(u8, @volatileCast(text));
            self.alloc.free(text);
        }
        if (self.update_release) |*r| r.deinit(self.alloc);
        if (self.update_error) |e| self.alloc.free(e);
        if (self.update_outcome) |*out| freeUpdateOutcome(self.alloc, out);
        if (self.has_pending_master) {
            std.crypto.secureZero(u8, @volatileCast(self.pending_master[0..]));
        }
    }

    fn setMessage(self: *State, is_error: bool, comptime fmt: []const u8, args: anytype) void {
        if (self.message) |m| self.alloc.free(m);
        self.message = std.fmt.allocPrint(self.alloc, fmt, args) catch null;
        self.message_error = is_error and self.message != null;
    }

    fn setMessageOwned(self: *State, is_error: bool, msg: []const u8) void {
        if (self.message) |m| self.alloc.free(m);
        self.message = self.alloc.dupe(u8, msg) catch null;
        self.message_error = is_error and self.message != null;
    }

    fn clearMessage(self: *State) void {
        if (self.message) |m| self.alloc.free(m);
        self.message = null;
        self.message_error = false;
    }

    fn setNotice(self: *State, text: []const u8) void {
        if (self.notice) |n| self.alloc.free(n);
        self.notice = self.alloc.dupe(u8, text) catch null;
    }

    fn clearNotice(self: *State) void {
        if (self.notice) |n| self.alloc.free(n);
        self.notice = null;
    }

    fn clearQr(self: *State) void {
        if (self.qr_text) |q| self.alloc.free(q);
        self.qr_text = null;
        self.qr_width = 0;
    }

    fn selectedFileIndex(self: *State) ?usize {
        const sel = self.files_list.selected orelse return null;
        if (sel >= self.files.len) return null;
        return sel;
    }

    fn selectedFile(self: *State) ?FileEntry {
        const i = self.selectedFileIndex() orelse return null;
        return self.files[i];
    }

    fn clearFiles(self: *State) void {
        freeFiles(self.alloc, self.files);
        self.files = &.{};
        self.files_list.select(null);
        self.pending_delete = false;
    }

    fn clearDownloadContext(self: *State) void {
        if (self.dl_plain) |s| self.alloc.free(s);
        if (self.dl_server) |s| self.alloc.free(s);
        self.dl_plain = null;
        self.dl_server = null;
        self.dl_size = null;
    }

    fn clearShareContext(self: *State) void {
        if (self.share_ctx_plain) |s| self.alloc.free(s);
        if (self.share_ctx_server) |s| self.alloc.free(s);
        self.share_ctx_plain = null;
        self.share_ctx_server = null;
        client.freeShareEntries(self.alloc, self.share_entries);
        self.share_entries = &.{};
        self.share_list.select(null);
        self.share_focus = .account;
        self.share_write_access = false;
        self.share_confirm = false;
    }
};

fn workerMain(state: *State) void {
    const res = runJob(state, state.params);
    state.result = res;
    state.job_done.store(true, .release);
}

fn startJob(state: *State, params: JobParams) !void {
    state.params = params;
    state.result = null;
    state.job_done.store(false, .release);
    state.prog_done.store(0, .release);
    state.prog_total.store(0, .release);
    state.busy = true;
    state.job_kind = params.kind;
    state.worker = std.Thread.spawn(.{}, workerMain, .{state}) catch |e| {
        const p = state.params;
        state.params = .{ .kind = .login };
        state.busy = false;
        freeParams(state.alloc, p);
        return e;
    };
}

fn startRefresh(state: *State, manual: bool) void {
    startJob(state, .{ .kind = .refresh, .manual = manual }) catch |e| {
        state.setMessage(true, "Could not start refresh: {s}", .{@errorName(e)});
    };
}

fn joinUpdateWorker(state: *State) void {
    if (state.update_worker) |t| {
        t.join();
        state.update_worker = null;
    }
}

fn updateCheckWorker(state: *State) void {
    var out = UpdateOutcome{ .kind = .check };
    if (update_mod.checkLatest(state.io, state.alloc, client.VERSION)) |maybe_release| {
        out.release = maybe_release;
    } else |_| {}
    state.update_outcome = out;
    state.update_done.store(true, .release);
}

fn updateProgressCallback(ctx: ?*anyopaque, done: u64, total: u64) void {
    const state: *State = @ptrCast(@alignCast(ctx.?));
    state.prog_total.store(total, .release);
    state.prog_done.store(done, .release);
}

fn updateInstallWorker(state: *State, release: update_mod.Release) void {
    var out = UpdateOutcome{ .kind = .install_ok };
    const progress = update_mod.Progress{
        .ctx = state,
        .callback = updateProgressCallback,
    };
    update_mod.installUpdate(state.io, state.alloc, release, progress) catch |e| {
        const msg = std.fmt.allocPrint(state.alloc, "{s}", .{updateErrorText(e)}) catch null;
        out = .{ .kind = .install_failed, .err_msg = msg };
    };
    state.update_outcome = out;
    state.update_done.store(true, .release);
}

fn updateErrorText(e: anyerror) []const u8 {
    return switch (e) {
        error.BadResponse, error.DownloadFailed, error.ReadFailed => "Could not download the update. Check your internet connection and try again.",
        error.NoMatchingAsset => "The latest release does not have a build for this computer.",
        error.UnsupportedPlatform, error.InvalidExePath => "Automatic updates are not supported on this platform.",
        error.InvalidArchive, error.TarComponentsOutsideStrippedPrefix => "The downloaded update archive could not be extracted.",
        error.AccessDenied, error.PermissionDenied, error.ReadOnlyFileSystem, error.FileNotFound => "Could not replace the running client binary (permission denied). Move it to a writable folder or reinstall manually.",
        else => @errorName(e),
    };
}

fn clearUpdateError(state: *State) void {
    if (state.update_error) |e| state.alloc.free(e);
    state.update_error = null;
}

fn setUpdateError(state: *State, text: []const u8) void {
    clearUpdateError(state);
    state.update_error = state.alloc.dupe(u8, text) catch null;
}

fn setUpdateErrorFmt(state: *State, comptime fmt: []const u8, args: anytype) void {
    clearUpdateError(state);
    state.update_error = std.fmt.allocPrint(state.alloc, fmt, args) catch null;
}

fn clearUpdateRelease(state: *State) void {
    if (state.update_release) |*r| {
        r.deinit(state.alloc);
        state.update_release = null;
    }
}

fn startUpdateCheck(state: *State) void {
    state.mode = .update;
    state.update_phase = .checking;
    state.update_focus = .skip;
    clearUpdateError(state);
    clearUpdateRelease(state);
    state.update_done.store(false, .release);
    state.update_outcome = null;
    state.prog_done.store(0, .release);
    state.prog_total.store(0, .release);
    state.update_worker = std.Thread.spawn(.{}, updateCheckWorker, .{state}) catch {
        state.mode = .login;
        return;
    };
}

fn skipUpdate(state: *State) void {
    if (state.update_phase == .downloading or state.update_phase == .ready) return;
    state.mode = .login;
    clearUpdateError(state);
    clearUpdateRelease(state);
    state.update_phase = .checking;
    state.update_focus = .skip;
}

fn startUpdateInstall(state: *State) void {
    if (state.update_phase == .checking or state.update_phase == .downloading or state.update_phase == .ready) return;
    if (state.update_worker != null) return;
    const release = state.update_release orelse return;
    if (update_mod.currentPlatform() == null) {
        state.update_phase = .failed;
        setUpdateError(state, "Automatic updates are not supported on this platform.");
        return;
    }
    clearUpdateError(state);
    state.update_phase = .downloading;
    state.update_focus = .update;
    state.update_done.store(false, .release);
    state.update_outcome = null;
    state.prog_done.store(0, .release);
    state.prog_total.store(0, .release);
    state.update_worker = std.Thread.spawn(.{}, updateInstallWorker, .{ state, release }) catch |e| {
        state.update_phase = .failed;
        setUpdateErrorFmt(state, "Could not start the update: {s}", .{@errorName(e)});
        return;
    };
}

fn pollUpdate(state: *State, app: *tui.App) void {
    if (!state.update_done.load(.acquire)) return;
    joinUpdateWorker(state);
    state.update_done.store(false, .release);
    var out = state.update_outcome orelse return;
    state.update_outcome = null;
    defer freeUpdateOutcome(state.alloc, &out);

    switch (out.kind) {
        .check => {
            if (state.mode != .update or state.update_phase != .checking) return;
            if (out.release) |rel| {
                clearUpdateRelease(state);
                clearUpdateError(state);
                state.update_release = rel;
                out.release = null;
                state.update_phase = .available;
                state.update_focus = .update;
            } else {
                state.mode = .login;
            }
        },
        .install_ok => {
            state.prog_done.store(0, .release);
            state.prog_total.store(0, .release);
            if (state.mode == .update and state.update_phase == .downloading) {
                state.update_phase = .ready;
                app.quit();
            }
        },
        .install_failed => {
            state.prog_done.store(0, .release);
            state.prog_total.store(0, .release);
            if (state.mode == .update and state.update_phase == .downloading) {
                state.update_phase = .failed;
                clearUpdateError(state);
                state.update_error = out.err_msg;
                out.err_msg = null;
            }
        },
    }
}

fn checkJobDone(state: *State) void {
    if (!state.busy) return;
    if (!state.job_done.load(.acquire)) return;
    if (state.worker) |t| {
        t.join();
        state.worker = null;
    }
    var res = state.result orelse {
        state.busy = false;
        return;
    };
    state.result = null;
    const old_params = state.params;
    state.params = .{ .kind = .login };
    state.busy = false;
    state.job_kind = .login;

    // Takes ownership: fields moved into the state are reset to
    // ""/&.{ } there, and whatever remains is freed below.
    applyResult(state, &res);
    freeResult(state.alloc, &res);
    freeParams(state.alloc, old_params);
}

fn applyResult(state: *State, res: *JobResult) void {
    if (!res.ok) {
        if (res.err) |e| {
            if (client.isConnectionError(e)) {
                client.dropConnection();
                if (state.mode == .files or state.mode == .upload or state.mode == .download or state.mode == .delete_account or state.mode == .share) {
                    state.mode = .login;
                    state.clearFiles();
                    state.has_acct = false;
                    if (!state.needs_master) state.needs_master = !client.hasLocalMasterKey(state.io, state.alloc);
                }
            }
        }
    }

    switch (res.kind) {
        .login => {
            if (res.ok) {
                client.session_logged_in = true;
                client.session_mfa = true;
                client.user_tier = res.tier;
                client.rememberSessionUser(res.username);
                state.clearFiles();
                state.has_acct = false;
                clearMasterKeyReveal(state);
                secureWipeInput(&state.otp_input);
                state.mode = .files;
                state.setMessage(false, "Logged in as {s}.", .{res.username});
                startRefresh(state, false);
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .create1 => {
            if (res.ok) {
                state.pending_master = res.pending_master;
                state.has_pending_master = res.has_pending_master;
                state.clearQr();
                // Build the "save your OTP secret" notice.
                if (client.decodeOtpSecret(state.alloc, res.otp_secret_b58)) |raw| {
                    const b32 = jtotp.base32Encode(state.alloc, &raw) catch "";
                    defer if (b32.len > 0) state.alloc.free(b32);
                    const label = std.fmt.allocPrint(state.alloc, "jcloud:{s}", .{res.username}) catch "";
                    defer if (label.len > 0) state.alloc.free(label);
                    const uri = jtotp.otpauthUri(state.alloc, .{ .secret = &raw }, label, "jcloud") catch "";
                    defer if (uri.len > 0) state.alloc.free(uri);
                    // Scannable QR beside the text, rendered by the
                    // built-in encoder (no external tool needed); the
                    // secret/URI text always stays.
                    const qr_art = if (uri.len > 0) captureQr(state.alloc, uri) else null;
                    if (qr_art) |q| {
                        state.qr_text = q;
                        state.qr_width = qrDisplayWidth(q);
                    }
                    const qr_hint: []const u8 = if (qr_art != null)
                        "Scan the QR code with your authenticator app, or copy the secret manually."
                    else
                        "Add the secret or otpauth URI above to your authenticator app manually.";
                    const notice = std.fmt.allocPrint(state.alloc, "Save this OTP secret in your authenticator app (shown once):\n\n{s}\n\notpauth URI:\n{s}\n\n{s}\n\nThen enter the 6-digit code below when you're ready. One chance only: a wrong code creates nothing — sign up again to retry.", .{ b32, uri, qr_hint }) catch "";
                    defer if (notice.len > 0) state.alloc.free(notice);
                    state.setNotice(notice);
                } else {
                    state.setNotice("Your OTP secret arrived in an unexpected format. Cancel and start signup again.");
                }
                state.mode = .create;
                state.create_phase = .code;
                secureWipeInput(&state.create_code_input);
                state.clearMessage();
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .create2 => {
            if (res.ok) {
                client.session_logged_in = true;
                client.session_mfa = true;
                client.user_tier = res.tier;
                client.rememberSessionUser(res.username);
                std.crypto.secureZero(u8, @volatileCast(state.pending_master[0..]));
                state.has_pending_master = false;
                state.clearQr();
                state.clearFiles();
                state.has_acct = false;
                const notice = std.fmt.allocPrint(state.alloc, "Account created for {s} — you are logged in.\n\nYour 256-bit master key (base58). WRITE IT DOWN; it is shown only once here:\n\n{s}\n\nYou need it to decrypt your files and on any new device. It is stored encrypted on this device and never sent to the server.\n\nPress Enter to continue to your files.", .{ res.username, res.master_b58 }) catch "";
                defer if (notice.len > 0) state.alloc.free(notice);
                state.setNotice(notice);
                state.create_phase = .done;
                secureWipeInput(&state.create_code_input);
                state.clearMessage();
            } else if (res.create_account_deleted) {
                std.crypto.secureZero(u8, @volatileCast(state.pending_master[0..]));
                state.has_pending_master = false;
                state.clearQr();
                state.create_phase = .username;
                state.clearNotice();
                state.setMessageOwned(true, res.message);
            } else {
                if (res.has_pending_master) {
                    state.pending_master = res.pending_master;
                    state.has_pending_master = true;
                }
                state.setMessageOwned(true, res.message);
            }
        },
        .refresh => {
            if (res.ok) {
                const sel_server: ?[]u8 = blk: {
                    const f = state.selectedFile() orelse break :blk null;
                    break :blk state.alloc.dupe(u8, f.server_name) catch null;
                };
                defer if (sel_server) |s| state.alloc.free(s);

                freeFiles(state.alloc, state.files);
                state.files = res.files;
                res.files = &.{};
                state.acct_tier = res.tier;
                state.acct_usage = res.usage;
                state.acct_limit = res.limit;
                state.has_acct = true;
                client.user_tier = res.tier;
                client.storage_usage = res.usage;
                client.storage_limit = res.limit;
                state.pending_delete = false;

                if (state.files.len == 0) {
                    state.files_list.select(null);
                } else if (sel_server) |ss| {
                    var restored = false;
                    for (state.files, 0..) |f, i| {
                        if (std.mem.eql(u8, f.server_name, ss)) {
                            state.files_list.select(i);
                            restored = true;
                            break;
                        }
                    }
                    if (!restored) {
                        const cur = state.files_list.selected orelse 0;
                        state.files_list.select(@min(cur, state.files.len - 1));
                    }
                } else {
                    state.files_list.selectFirst(state.files.len);
                }
                // Manual refreshes confirm; automatic ones (after
                // login/upload/download/delete) keep the preceding
                // message ("Logged in as …", "Uploaded …", …).
                if (res.manual) {
                    state.setMessage(false, "Refreshed — {d} file(s).", .{state.files.len});
                }
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .upload => {
            if (res.ok) {
                const size_s = bytesString(state.alloc, res.uploaded_size) catch "0 B";
                defer state.alloc.free(size_s);
                state.setMessage(false, "Uploaded '{s}' ({s}).", .{ res.uploaded_remote, size_s });
                state.mode = .files;
                state.clearDownloadContext();
                startRefresh(state, false);
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .download => {
            if (res.ok) {
                state.setMessage(false, "Downloaded to {s}", .{res.downloaded_path});
                state.mode = .files;
                state.clearDownloadContext();
                startRefresh(state, false);
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .delete => {
            if (res.ok) {
                state.setMessage(false, "Deleted '{s}'.", .{res.plain_name});
                state.pending_delete = false;
                startRefresh(state, false);
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .share => {
            if (res.ok) {
                state.setMessage(false, "Shared '{s}' with {s}.", .{ res.plain_name, res.username });
                state.mode = .files;
                state.clearShareContext();
                startRefresh(state, false);
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .share_list => {
            if (res.ok) {
                client.freeShareEntries(state.alloc, state.share_entries);
                state.share_entries = res.shares;
                res.shares = &.{};
                if (state.share_entries.len > 0) {
                    state.share_list.select(0);
                } else {
                    state.share_list.select(null);
                }
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .share_revoke => {
            if (res.ok) {
                if (res.message.len > 0) {
                    state.setMessage(false, "{s}", .{res.message});
                } else {
                    state.setMessage(false, "Revoked the share to {s}.", .{res.username});
                }
                if (state.share_ctx_server) |cs| {
                    const server_copy = state.alloc.dupe(u8, cs) catch null;
                    if (server_copy) |sc| {
                        startJob(state, .{ .kind = .share_list, .server_name = sc }) catch |e| {
                            state.alloc.free(sc);
                            state.setMessage(true, "Could not reload shares: {s}", .{@errorName(e)});
                        };
                    }
                }
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
        .delete_account => {
            if (res.ok) {
                // Server deleted the account and closed the
                // connection: mirror that locally, back to login.
                client.dropConnection();
                state.clearFiles();
                state.clearDownloadContext();
                state.has_acct = false;
                secureWipeInput(&state.del_user_input);
                secureWipeInput(&state.del_otp_input);
                secureWipeInput(&state.otp_input);
                state.mode = .login;
                state.login_focus = .otp;
                state.setMessage(false, "Account deleted.", .{});
            } else {
                state.setMessageOwned(true, res.message);
            }
        },
    }
}

// ===========================================================================
// Key helpers
// ===========================================================================

fn isTabPress(event: tui.Event) bool {
    return switch (event) {
        .key => |k| k.kind != .release and k.code == .tab,
        else => false,
    };
}

fn isBackTabPress(event: tui.Event) bool {
    return switch (event) {
        .key => |k| k.kind != .release and k.code == .back_tab,
        else => false,
    };
}

fn isF2Press(event: tui.Event) bool {
    return switch (event) {
        .key => |k| switch (k.code) {
            .f => |n| k.kind != .release and n == 2,
            else => false,
        },
        else => false,
    };
}

fn isEnterPress(event: tui.Event) bool {
    return switch (event) {
        .key => |k| k.kind != .release and k.code == .enter,
        else => false,
    };
}

fn isLeftClick(event: tui.Event, rect: tui.Rect) bool {
    return switch (event) {
        .mouse => |m| m.isLeftClickInside(rect),
        else => false,
    };
}

fn feedInput(state: *State, input: *tui.TextInputState, event: tui.Event) tui.InputAction {
    const act = input.handleEvent(event, true) catch return .none;
    if (act == .changed) state.clearMessage();
    return act;
}

// ===========================================================================
// Screen actions
// ===========================================================================

fn clearMasterKeyReveal(state: *State) void {
    if (state.master_key_revealed) |text| {
        std.crypto.secureZero(u8, @volatileCast(text));
        state.alloc.free(text);
    }
    state.master_key_revealed = null;
}

fn refreshMasterPresence(state: *State) void {
    state.needs_master = !client.hasLocalMasterKey(state.io, state.alloc);
    if (state.needs_master) {
        clearMasterKeyReveal(state);
        if (state.login_focus == .show_key or state.login_focus == .wipe_key) {
            state.login_focus = .master;
        }
    } else if (state.login_focus == .master) {
        state.login_focus = .otp;
    }
}

fn toggleMasterKeyReveal(state: *State) void {
    if (state.master_key_revealed != null) {
        clearMasterKeyReveal(state);
        state.clearMessage();
        return;
    }
    if (state.needs_master) return;
    const text = client.localMasterKeyBase58(state.io, state.alloc) catch {
        state.setMessage(true, "Could not read the stored master key. Enter it manually or wipe it.", .{});
        return;
    };
    state.master_key_revealed = text;
    state.clearMessage();
}

fn wipeMasterKeyFromLogin(state: *State) void {
    clearMasterKeyReveal(state);
    client.wipeLocalMasterKey(state.io, state.alloc);
    secureWipeInput(&state.master_input);
    state.needs_master = true;
    state.login_focus = .master;
    state.setMessage(false, "Master key wiped from this device. Enter it again (base58) before logging in.", .{});
}

fn submitLogin(state: *State) void {
    const username = trim(state.user_input.text());
    if (!jvalidate.username(username)) {
        state.setMessage(true, "Invalid username (1-{d} chars: letters, digits, '_' or '-').", .{jvalidate.MAX_USERNAME_LEN});
        state.login_focus = .username;
        return;
    }
    const otp_code = client.parseTotpCode(trim(state.otp_input.text())) catch {
        state.setMessage(true, "OTP code must be exactly 6 digits.", .{});
        state.login_focus = .otp;
        return;
    };

    if (!client.hasLocalMasterKey(state.io, state.alloc)) {
        // New device: the master key must be entered (masked) and
        // is stored encrypted on this device — never sent anywhere.
        state.needs_master = true;
        const master_text = trim(state.master_input.text());
        if (master_text.len == 0) {
            state.setMessage(true, "New device: enter your 256-bit master key (base58) to continue.", .{});
            state.login_focus = .master;
            return;
        }
        client.acceptMasterKeyText(state.io, state.alloc, master_text) catch {
            state.setMessage(true, "That master key is not valid base58 for a 256-bit key. Check it and try again.", .{});
            state.login_focus = .master;
            return;
        };
        secureWipeInput(&state.master_input);
        state.needs_master = false;
        if (state.login_focus == .master) state.login_focus = .otp;
    }

    const otp_buf = std.fmt.allocPrint(state.alloc, "{d:0>6}", .{otp_code}) catch {
        state.setMessage(true, "Internal error formatting OTP.", .{});
        return;
    };
    const user_copy = state.alloc.dupe(u8, username) catch {
        state.alloc.free(otp_buf);
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    startJob(state, .{ .kind = .login, .username = user_copy, .otp = otp_buf }) catch |e| {
        // startJob freed the params (incl. both copies) on failure.
        state.setMessage(true, "Could not start login: {s}", .{@errorName(e)});
        return;
    };
    secureWipeInput(&state.otp_input);
}

fn openCreate(state: *State) void {
    state.mode = .create;
    state.create_phase = .username;
    clearMasterKeyReveal(state);
    state.clearNotice();
    state.clearQr();
    state.clearMessage();
    if (state.create_user_input.text().len == 0) {
        const cur = client.currentUsername();
        if (cur.len > 0) state.create_user_input.setText(cur) catch {};
    }
}

fn createBackToLogin(state: *State) void {
    if (state.has_pending_master) {
        std.crypto.secureZero(u8, @volatileCast(state.pending_master[0..]));
        state.has_pending_master = false;
    }
    state.mode = .login;
    state.create_phase = .username;
    state.clearNotice();
    state.clearQr();
    state.clearMessage();
}

fn finishCreate(state: *State) void {
    state.mode = .files;
    state.clearNotice();
    state.clearQr();
    state.clearMessage();
    startRefresh(state, false);
}

fn submitCreate1(state: *State) void {
    const username = trim(state.create_user_input.text());
    if (!jvalidate.username(username)) {
        state.setMessage(true, "Invalid username (1-{d} chars: letters, digits, '_' or '-').", .{jvalidate.MAX_USERNAME_LEN});
        return;
    }
    const user_copy = state.alloc.dupe(u8, username) catch {
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    startJob(state, .{ .kind = .create1, .username = user_copy }) catch |e| {
        state.setMessage(true, "Could not start signup: {s}", .{@errorName(e)});
    };
}

fn submitCreate2(state: *State) void {
    if (!state.has_pending_master) {
        state.setMessage(true, "No signup in progress. Start again from the username step.", .{});
        state.create_phase = .username;
        return;
    }
    const otp_code = client.parseTotpCode(trim(state.create_code_input.text())) catch {
        state.setMessage(true, "That code must be exactly 6 digits — try again (nothing was sent yet).", .{});
        return;
    };
    const otp_buf = std.fmt.allocPrint(state.alloc, "{d:0>6}", .{otp_code}) catch {
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    const username = trim(state.create_user_input.text());
    const user_copy = state.alloc.dupe(u8, username) catch {
        state.alloc.free(otp_buf);
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    var params: JobParams = .{
        .kind = .create2,
        .username = user_copy,
        .otp = otp_buf,
        .pending_master = state.pending_master,
        .has_pending_master = true,
    };
    startJob(state, params) catch |e| {
        params = .{ .kind = .login };
        state.setMessage(true, "Could not verify OTP: {s}", .{@errorName(e)});
        return;
    };
    // The job owns a copy now; keep ours for the timeout-retry path
    // (the worker hands it back in the result when appropriate).
    secureWipeInput(&state.create_code_input);
}

fn refreshPickerState(state: *State) void {
    state.picker_backend = file_picker.detect(state.io, state.env);
    state.picker_detected = true;
}

fn pickerAvailable(state: *State) bool {
    if (!state.picker_detected) refreshPickerState(state);
    return state.picker_backend != .none;
}

/// Directory to start a native picker in, derived from the current path
/// field when possible, otherwise the user's home directory. Owned.
fn pickerInitialDir(state: *State, text: []const u8) ?[]u8 {
    const trimmed = trim(text);
    if (trimmed.len > 0) {
        if (expandHome(state.alloc, trimmed)) |expanded| {
            defer state.alloc.free(expanded);
            switch (pathKind(state.io, expanded)) {
                .dir => return state.alloc.dupe(u8, expanded) catch null,
                else => {
                    if (std.fs.path.dirname(expanded)) |parent| {
                        if (parent.len > 0 and pathKind(state.io, parent) == .dir) {
                            return state.alloc.dupe(u8, parent) catch null;
                        }
                    }
                },
            }
        } else |_| {}
    }
    const home = client.homeDir(state.alloc) orelse return null;
    defer state.alloc.free(home);
    if (pathKind(state.io, home) == .dir) return state.alloc.dupe(u8, home) catch null;
    return null;
}

fn browseUploadFile(state: *State) void {
    if (!pickerAvailable(state)) {
        state.upload_focus = .path;
        state.setMessage(false, "No system file browser was found. Type the absolute path above.", .{});
        return;
    }
    const initial_dir = pickerInitialDir(state, state.up_path_input.text());
    defer if (initial_dir) |dir| state.alloc.free(dir);
    const result = file_picker.pick(state.alloc, state.io, state.picker_backend, .open_file, .{
        .title = "Choose a file to upload",
        .initial_dir = initial_dir,
    }) catch {
        state.setMessage(true, "Could not open the system file browser. Type the absolute path above.", .{});
        return;
    };
    switch (result) {
        .selected => |path| {
            defer state.alloc.free(path);
            state.up_path_input.setText(path) catch {
                state.setMessage(true, "Out of memory.", .{});
                return;
            };
            if (state.up_name_input.text().len == 0) {
                const base = std.fs.path.basename(path);
                if (base.len > 0) state.up_name_input.setText(base) catch {};
            }
            state.upload_focus = .path;
            state.clearMessage();
        },
        .cancelled => {},
        .unavailable => {
            state.picker_backend = .none;
            state.picker_detected = true;
            state.upload_focus = .path;
            state.setMessage(true, "The system file browser is unavailable. Type the absolute path above.", .{});
        },
    }
}

fn defaultDownloadName(state: *State) []const u8 {
    const trimmed = trim(state.down_path_input.text());
    if (trimmed.len > 0) {
        const base = std.fs.path.basename(trimmed);
        if (base.len > 0) return base;
    }
    return state.dl_plain orelse "";
}

fn browseDownloadFile(state: *State) void {
    if (!pickerAvailable(state)) {
        state.download_focus = .path;
        state.setMessage(false, "No system file browser was found. Type the absolute destination path above.", .{});
        return;
    }
    const initial_dir = pickerInitialDir(state, state.down_path_input.text());
    defer if (initial_dir) |dir| state.alloc.free(dir);
    const result = file_picker.pick(state.alloc, state.io, state.picker_backend, .save_file, .{
        .title = "Save download as",
        .initial_dir = initial_dir,
        .default_name = defaultDownloadName(state),
    }) catch {
        state.setMessage(true, "Could not open the system file browser. Type the absolute destination path above.", .{});
        return;
    };
    switch (result) {
        .selected => |path| {
            defer state.alloc.free(path);
            state.down_path_input.setText(path) catch {
                state.setMessage(true, "Out of memory.", .{});
                return;
            };
            state.download_focus = .path;
            state.clearMessage();
        },
        .cancelled => {},
        .unavailable => {
            state.picker_backend = .none;
            state.picker_detected = true;
            state.download_focus = .path;
            state.setMessage(true, "The system file browser is unavailable. Type the absolute destination path above.", .{});
        },
    }
}

fn openUpload(state: *State) void {
    if (state.has_acct and state.acct_tier == 0) {
        state.setMessage(true, "Free tier accounts cannot store files. Ask an admin for a paid tier to upload.", .{});
        return;
    }
    refreshPickerState(state);
    state.mode = .upload;
    state.upload_focus = .path;
    state.pending_delete = false;
    state.clearMessage();

    const home_owned = client.homeDir(state.alloc);
    defer if (home_owned) |h| state.alloc.free(h);
    const home: []const u8 = home_owned orelse "/";
    const home_slash = std.fmt.allocPrint(state.alloc, "{s}/", .{home}) catch "";
    defer if (home_slash.len > 0) state.alloc.free(home_slash);
    state.up_path_input.setText(home_slash) catch {};
    state.up_name_input.setText("") catch {};
}

fn submitUpload(state: *State) void {
    const expanded = expandHome(state.alloc, trim(state.up_path_input.text())) catch {
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    if (expanded.len == 0) {
        state.alloc.free(expanded);
        state.setMessage(true, "Enter the local file's full absolute path.", .{});
        state.upload_focus = .path;
        return;
    }
    if (pathKind(state.io, expanded) != .file) {
        state.setMessage(true, "'{s}' is not a readable file. Fix the path.", .{expanded});
        state.alloc.free(expanded);
        return;
    }
    const remote = trim(state.up_name_input.text());
    if (remote.len > 0 and !jvalidate.blobName(remote)) {
        state.alloc.free(expanded);
        state.setMessage(true, "Invalid remote name (empty, or contains NUL/CR/LF).", .{});
        state.upload_focus = .remote_name;
        return;
    }
    const remote_copy = state.alloc.dupe(u8, remote) catch {
        state.alloc.free(expanded);
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    startJob(state, .{ .kind = .upload, .local_path = expanded, .remote_name = remote_copy }) catch |e| {
        state.setMessage(true, "Could not start upload: {s}", .{@errorName(e)});
        return;
    };
}

fn openDownload(state: *State) void {
    const f = state.selectedFile() orelse {
        state.setMessage(true, "No file selected to download.", .{});
        return;
    };
    refreshPickerState(state);
    state.clearDownloadContext();
    state.dl_plain = state.alloc.dupe(u8, f.plain) catch null;
    state.dl_server = state.alloc.dupe(u8, f.server_name) catch null;
    state.dl_size = f.size;

    const home_owned = client.homeDir(state.alloc);
    if (home_owned == null) {
        state.clearDownloadContext();
        state.setMessage(true, "No HOME directory found; type a full destination path instead.", .{});
        return;
    }
    const home = home_owned.?;
    defer state.alloc.free(home);
    const dest = std.fs.path.join(state.alloc, &.{ home, "Downloads", f.plain }) catch return;
    defer state.alloc.free(dest);
    state.down_path_input.setText(dest) catch {};
    state.mode = .download;
    state.download_focus = .path;
    state.clearMessage();
}

fn startDownloadFromSelection(state: *State) void {
    if (state.selectedFile() != null) {
        openDownload(state);
    } else {
        state.setMessage(true, "No file selected to download. Press 'r' to refresh the list.", .{});
    }
}

fn submitDownload(state: *State) void {
    const server = state.dl_server orelse {
        state.mode = .files;
        return;
    };
    const expanded = expandHome(state.alloc, trim(state.down_path_input.text())) catch {
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    if (expanded.len == 0) {
        state.alloc.free(expanded);
        state.setMessage(true, "Enter the destination file path.", .{});
        return;
    }
    if (pathKind(state.io, expanded) == .dir) {
        state.setMessage(true, "'{s}' is a folder. Enter a full file path (including the file name).", .{expanded});
        state.alloc.free(expanded);
        return;
    }
    const server_copy = state.alloc.dupe(u8, server) catch {
        state.alloc.free(expanded);
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    const plain_copy = state.alloc.dupe(u8, state.dl_plain orelse "") catch {
        state.alloc.free(expanded);
        state.alloc.free(server_copy);
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    startJob(state, .{
        .kind = .download,
        .local_path = expanded,
        .server_name = server_copy,
        .plain_name = plain_copy,
    }) catch |e| {
        state.setMessage(true, "Could not start download: {s}", .{@errorName(e)});
        return;
    };
}

fn submitDelete(state: *State) void {
    const f = state.selectedFile() orelse return;
    if (!state.pending_delete) {
        state.pending_delete = true;
        state.setMessage(false, "Press 'x' again to delete '{s}' from the server. (Any other key cancels.)", .{f.plain});
        return;
    }
    state.pending_delete = false;
    const server_copy = state.alloc.dupe(u8, f.server_name) catch return;
    const plain_copy = state.alloc.dupe(u8, f.plain) catch {
        state.alloc.free(server_copy);
        return;
    };
    startJob(state, .{
        .kind = .delete,
        .server_name = server_copy,
        .plain_name = plain_copy,
    }) catch |e| {
        state.setMessage(true, "Could not start delete: {s}", .{@errorName(e)});
    };
}

fn openDeleteAccount(state: *State) void {
    state.mode = .delete_account;
    state.delete_focus = .user;
    state.pending_delete = false;
    secureWipeInput(&state.del_user_input);
    secureWipeInput(&state.del_otp_input);
    state.clearMessage();
}

/// Submit account deletion. Client-side enforcement first: the
/// typed username must match the logged-in username EXACTLY
/// (nothing is sent otherwise). The OTP itself is then checked
/// server-side against this account's secrets.
fn submitDeleteAccount(state: *State) void {
    const typed = trim(state.del_user_input.text());
    const current = client.currentUsername();
    if (!std.mem.eql(u8, typed, current)) {
        state.setMessage(true, "Type your exact username ('{s}') to delete this account. Nothing was sent.", .{current});
        state.delete_focus = .user;
        return;
    }
    const otp_code = client.parseTotpCode(trim(state.del_otp_input.text())) catch {
        state.setMessage(true, "OTP code must be exactly 6 digits.", .{});
        state.delete_focus = .otp;
        return;
    };
    const otp_buf = std.fmt.allocPrint(state.alloc, "{d:0>6}", .{otp_code}) catch {
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    startJob(state, .{ .kind = .delete_account, .otp = otp_buf }) catch |e| {
        state.setMessage(true, "Could not start account deletion: {s}", .{@errorName(e)});
        return;
    };
    secureWipeInput(&state.del_otp_input);
}

/// Open the share screen for the selected own file ('s' key /
/// Share button). Shared files cannot be re-shared: only the
/// owner can create further grants.
fn openShare(state: *State) void {
    if (!client.serverSupportsSharing()) {
        state.setMessage(true, "This server is an older build and does not support file sharing. Ask the server admin to upgrade it.", .{});
        return;
    }
    const f = state.selectedFile() orelse {
        state.setMessage(true, "No file selected to share. Press 'r' to refresh the list.", .{});
        return;
    };
    if (f.shared) {
        state.setMessage(true, "'{s}' is shared with you by {s}; only its owner can share it further.", .{ f.plain, f.owner });
        return;
    }
    state.clearShareContext();
    state.share_ctx_plain = state.alloc.dupe(u8, f.plain) catch null;
    state.share_ctx_server = state.alloc.dupe(u8, f.server_name) catch null;
    if (state.share_ctx_plain == null or state.share_ctx_server == null) {
        state.clearShareContext();
        state.setMessage(true, "Out of memory.", .{});
        return;
    }
    state.share_write_access = false;
    state.share_confirm = false;
    state.share_focus = .account;
    state.pending_delete = false;
    state.clearMessage();
    state.share_acct_input.setText("") catch {};
    state.share_expiry_input.setText("7d") catch {};
    state.mode = .share;
    const server_copy = state.alloc.dupe(u8, state.share_ctx_server.?) catch return;
    startJob(state, .{ .kind = .share_list, .server_name = server_copy }) catch |e| {
        state.alloc.free(server_copy);
        state.setMessage(true, "Could not load existing shares: {s}", .{@errorName(e)});
    };
}

/// Validate the share dialog and start the share job. Client-side
/// checks first (account shape, expiry, explicit plaintext warning
/// acknowledgement); the account's existence is then verified
/// against the server's published share keys inside the job (and
/// authoritatively by the server's `share_add`).
fn submitShare(state: *State) void {
    const server_ctx = state.share_ctx_server orelse {
        state.mode = .files;
        return;
    };
    const plain_ctx = state.share_ctx_plain orelse {
        state.mode = .files;
        return;
    };
    const account = trim(state.share_acct_input.text());
    if (!jvalidate.username(account)) {
        state.setMessage(true, "Invalid account name (1-{d} chars: letters, digits, '_' or '-').", .{jvalidate.MAX_USERNAME_LEN});
        state.share_focus = .account;
        return;
    }
    if (std.mem.eql(u8, account, client.currentUsername())) {
        state.setMessage(true, "You cannot share a file with yourself.", .{});
        state.share_focus = .account;
        return;
    }
    if (!state.share_confirm) {
        state.setMessage(true, "Confirm that sharing stores this file unencrypted on the server before sending the share.", .{});
        state.share_focus = .confirm;
        return;
    }
    const expiry_text = trim(state.share_expiry_input.text());
    const expires_secs = client.parseShareDuration(expiry_text) catch {
        state.setMessage(true, "Invalid expiry '{s}' (try 30m, 24h, 7d, or never).", .{expiry_text});
        state.share_focus = .expiry;
        return;
    };
    const expires_at_s: i64 = if (expires_secs == 0) 0 else client.nowSeconds(state.io) + expires_secs;
    const account_copy = state.alloc.dupe(u8, account) catch {
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    const server_copy = state.alloc.dupe(u8, server_ctx) catch {
        state.alloc.free(account_copy);
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    const plain_copy = state.alloc.dupe(u8, plain_ctx) catch {
        state.alloc.free(account_copy);
        state.alloc.free(server_copy);
        state.setMessage(true, "Out of memory.", .{});
        return;
    };
    startJob(state, .{
        .kind = .share,
        .share_account = account_copy,
        .server_name = server_copy,
        .plain_name = plain_copy,
        .share_write_access = state.share_write_access,
        .share_expires_at_s = expires_at_s,
    }) catch |e| {
        state.setMessage(true, "Could not start share: {s}", .{@errorName(e)});
    };
}

fn revokeSelectedShare(state: *State) void {
    const sel = state.share_list.selected orelse return;
    if (sel >= state.share_entries.len or state.share_ctx_server == null) return;
    const entry = state.share_entries[sel];
    const acct_copy = state.alloc.dupe(u8, entry.other) catch return;
    const server_copy = state.alloc.dupe(u8, state.share_ctx_server.?) catch {
        state.alloc.free(acct_copy);
        return;
    };
    startJob(state, .{
        .kind = .share_revoke,
        .share_account = acct_copy,
        .server_name = server_copy,
    }) catch |e| {
        state.alloc.free(acct_copy);
        state.alloc.free(server_copy);
        state.setMessage(true, "Could not revoke share: {s}", .{@errorName(e)});
    };
}

fn doLogout(state: *State) void {
    const cur = state.alloc.dupe(u8, client.currentUsername()) catch null;
    defer if (cur) |c| state.alloc.free(c);
    client.dropConnection();
    state.clearFiles();
    state.clearShareContext();
    state.has_acct = false;
    state.clearDownloadContext();
    clearMasterKeyReveal(state);
    secureWipeInput(&state.otp_input);
    secureWipeInput(&state.master_input);
    if (cur) |c| {
        if (c.len > 0) state.user_input.setText(c) catch {};
    }
    state.mode = .login;
    state.login_focus = .otp;
    refreshMasterPresence(state);
    state.setMessage(false, "Logged out.", .{});
}

// ===========================================================================
// Events
// ===========================================================================

fn onEvent(state: *State, event: tui.Event, app: *tui.App) !bool {
    if (event.isCtrlC()) {
        // Once an update download is in progress, let it finish and shut
        // down instead of exiting in the middle of replacing the binary.
        if (state.mode == .update and (state.update_phase == .downloading or state.update_phase == .ready)) {
            return true;
        }
        app.quit();
        return false;
    }

    if (event == .tick) {
        state.tick_count += 1;
        pollUpdate(state, app);
        checkJobDone(state);
        if (!state.busy and state.mode == .files and client.isConnected()) {
            const now_ms: i64 = @intCast(app.elapsedMs());
            if (now_ms - state.last_drain_ms >= 1000) {
                state.last_drain_ms = now_ms;
                switch (client.drainPushes(state.io, state.alloc)) {
                    .none => {},
                    .settings => {
                        state.acct_tier = client.user_tier;
                        state.acct_usage = client.storage_usage;
                        state.acct_limit = client.storage_limit;
                        state.has_acct = true;
                    },
                    .fatal => {
                        state.mode = .login;
                        state.clearFiles();
                        state.has_acct = false;
                        refreshMasterPresence(state);
                        state.setMessage(true, "Connection to the server was lost. Log in again.", .{});
                    },
                    .locked => {
                        state.mode = .login;
                        state.clearFiles();
                        state.clearShareContext();
                        state.has_acct = false;
                        refreshMasterPresence(state);
                        state.setMessage(true, "This account is locked by admin. Contact the administrator.", .{});
                    },
                }
            }
        }
        return true;
    }

    if (state.busy) return true; // keys ignored while a job runs

    return switch (state.mode) {
        .update => onUpdateEvent(state, event, app),
        .login => onLoginEvent(state, event, app),
        .create => onCreateEvent(state, event),
        .files => onFilesEvent(state, event, app),
        .upload => onUploadEvent(state, event),
        .download => onDownloadEvent(state, event),
        .delete_account => onDeleteAccountEvent(state, event),
        .share => onShareEvent(state, event),
    };
}

const login_fields_new_device = [_]LoginFocus{ .username, .otp, .master };
const login_fields_saved_key = [_]LoginFocus{ .username, .otp, .show_key, .wipe_key };

fn loginFields(state: *State) []const LoginFocus {
    // New devices enter the master key; devices with a saved key get
    // buttons to reveal or wipe it.
    return if (state.needs_master) &login_fields_new_device else &login_fields_saved_key;
}

fn cycleLoginFocus(state: *State, forward: bool) void {
    const fields = loginFields(state);
    var idx: usize = 0;
    for (fields, 0..) |f, i| {
        if (f == state.login_focus) idx = i;
    }
    const next = if (forward)
        fields[(idx + 1) % fields.len]
    else
        fields[(idx + fields.len - 1) % fields.len];
    state.login_focus = next;
}

fn onUpdateEvent(state: *State, event: tui.Event, app: *tui.App) !bool {
    _ = app;
    switch (state.update_phase) {
        .checking => {
            if (event.isEscape() or event.isChar('n') or event.isChar('N') or event.isChar('q')) {
                skipUpdate(state);
                return true;
            }
            const skip_btn = tui.Button{ .label = "Skip", .focused = true };
            if (skip_btn.handleEvent(event, state.update_skip_btn_rect)) {
                skipUpdate(state);
            }
            return true;
        },
        .downloading, .ready => return true,
        .available, .failed => {},
    }

    if (event.isEscape() or event.isChar('n') or event.isChar('N') or event.isChar('q')) {
        skipUpdate(state);
        return true;
    }
    if (event.isChar('y') or event.isChar('Y')) {
        startUpdateInstall(state);
        return true;
    }
    if (isTabPress(event) or isBackTabPress(event)) {
        state.update_focus = if (state.update_focus == .update) .skip else .update;
        return true;
    }
    if (event == .mouse and event.mouse.kind == .down and event.mouse.button == .left) {
        if (event.mouse.isInside(state.update_btn_rect)) {
            state.update_focus = .update;
            startUpdateInstall(state);
            return true;
        }
        if (event.mouse.isInside(state.update_skip_btn_rect)) {
            state.update_focus = .skip;
            skipUpdate(state);
            return true;
        }
    }
    const update_btn = tui.Button{ .label = "Yes — Update", .focused = state.update_focus == .update };
    if (update_btn.handleEvent(event, state.update_btn_rect)) {
        startUpdateInstall(state);
        return true;
    }
    const skip_btn = tui.Button{ .label = "Skip", .focused = state.update_focus == .skip };
    if (skip_btn.handleEvent(event, state.update_skip_btn_rect)) {
        skipUpdate(state);
        return true;
    }
    return true;
}

fn onLoginEvent(state: *State, event: tui.Event, app: *tui.App) !bool {
    _ = app;
    if (event.isEscape()) {
        // Escape never quits the program; use q or Ctrl+C for that.
        state.clearMessage();
        return true;
    }
    if (isF2Press(event)) {
        openCreate(state);
        return true;
    }
    if (isTabPress(event)) {
        cycleLoginFocus(state, true);
        return true;
    }
    if (isBackTabPress(event)) {
        cycleLoginFocus(state, false);
        return true;
    }
    if (isLeftClick(event, state.login_submit_btn_rect)) {
        submitLogin(state);
        return true;
    }
    if (isLeftClick(event, state.login_create_btn_rect)) {
        openCreate(state);
        return true;
    }
    if (!state.needs_master) {
        const show_label: []const u8 = if (state.master_key_revealed != null) "Hide master key" else "Show master key";
        const show_btn = tui.Button{
            .label = show_label,
            .focused = state.login_focus == .show_key,
            .compact = true,
        };
        if (show_btn.handleEvent(event, state.login_show_key_btn_rect)) {
            toggleMasterKeyReveal(state);
            return true;
        }
        const wipe_btn = tui.Button{
            .label = "Wipe master key",
            .focused = state.login_focus == .wipe_key,
            .compact = true,
            .variant = .danger,
        };
        if (wipe_btn.handleEvent(event, state.login_wipe_key_btn_rect)) {
            wipeMasterKeyFromLogin(state);
            return true;
        }
    }
    const input = switch (state.login_focus) {
        .username => &state.user_input,
        .otp => &state.otp_input,
        .master => &state.master_input,
        .show_key, .wipe_key => return true,
    };
    const act = feedInput(state, input, event);
    if (act == .submitted) submitLogin(state);
    return true;
}

fn onCreateEvent(state: *State, event: tui.Event) !bool {
    if (event.isEscape()) {
        if (state.create_phase == .done) {
            finishCreate(state);
            return true;
        }
        createBackToLogin(state);
        return true;
    }
    if (isF2Press(event)) {
        state.mode = .login;
        state.create_phase = .username;
        state.clearQr();
        state.clearMessage();
        return true;
    }
    if (isTabPress(event) or isBackTabPress(event)) return true;

    if (isLeftClick(event, state.create_secondary_btn_rect)) {
        createBackToLogin(state);
        return true;
    }
    if (isLeftClick(event, state.create_primary_btn_rect)) {
        switch (state.create_phase) {
            .username => submitCreate1(state),
            .code => submitCreate2(state),
            .done => finishCreate(state),
        }
        return true;
    }

    switch (state.create_phase) {
        .username => {
            const act = feedInput(state, &state.create_user_input, event);
            if (act == .submitted) submitCreate1(state);
        },
        .code => {
            const act = feedInput(state, &state.create_code_input, event);
            if (act == .submitted) submitCreate2(state);
        },
        .done => {
            if (isEnterPress(event)) {
                finishCreate(state);
            }
        },
    }
    return true;
}

fn onFilesEvent(state: *State, event: tui.Event, app: *tui.App) !bool {
    if (event.isChar('q')) {
        app.quit();
        return false;
    }
    if (event.isEscape()) {
        // Escape never quits the program; q or Ctrl+C still do.
        state.clearMessage();
        return true;
    }
    if (isLeftClick(event, state.files_refresh_btn_rect)) {
        startRefresh(state, true);
        return true;
    }
    if (isLeftClick(event, state.files_upload_btn_rect)) {
        openUpload(state);
        return true;
    }
    if (isLeftClick(event, state.files_download_btn_rect)) {
        startDownloadFromSelection(state);
        return true;
    }
    if (isLeftClick(event, state.files_share_btn_rect)) {
        openShare(state);
        return true;
    }
    if (isLeftClick(event, state.files_delete_btn_rect)) {
        submitDelete(state);
        return true;
    }
    if (isLeftClick(event, state.files_delete_account_btn_rect)) {
        openDeleteAccount(state);
        return true;
    }
    if (isLeftClick(event, state.files_logout_btn_rect)) {
        doLogout(state);
        return true;
    }
    if (isLeftClick(event, state.files_quit_btn_rect)) {
        app.quit();
        return false;
    }
    if (event.isChar('r')) {
        startRefresh(state, true);
        return true;
    }
    if (event.isChar('u')) {
        openUpload(state);
        return true;
    }
    if (event.isChar('d')) {
        startDownloadFromSelection(state);
        return true;
    }
    if (event.isChar('x')) {
        submitDelete(state);
        return true;
    }
    if (event.isChar('s')) {
        openShare(state);
        return true;
    }
    // The [ Share ] button in the selected-file pane (mouse).
    if ((tui.Button{ .label = "Share" }).handleEvent(event, state.share_btn_rect)) {
        openShare(state);
        return true;
    }
    if (event.isChar('D')) {
        openDeleteAccount(state);
        return true;
    }
    if (event.isChar('l')) {
        doLogout(state);
        return true;
    }
    if (state.files_list.handleEvent(event, state.files.len, @max(@as(u16, 1), state.files_visible_rows), state.files_inner, true)) {
        state.pending_delete = false;
    }
    return true;
}

fn cycleUploadFocus(state: *State, forward: bool) void {
    const fields: []const UploadFocus = if (pickerAvailable(state))
        &[_]UploadFocus{ .path, .remote_name, .browse }
    else
        &[_]UploadFocus{ .path, .remote_name };
    var idx: ?usize = null;
    for (fields, 0..) |f, i| {
        if (f == state.upload_focus) idx = i;
    }
    if (idx == null) {
        state.upload_focus = .path;
        return;
    }
    const cur = idx.?;
    state.upload_focus = if (forward)
        fields[(cur + 1) % fields.len]
    else
        fields[(cur + fields.len - 1) % fields.len];
}

fn onUploadEvent(state: *State, event: tui.Event) !bool {
    if (event.isEscape()) {
        state.mode = .files;
        state.clearMessage();
        return true;
    }
    if (isTabPress(event)) {
        cycleUploadFocus(state, true);
        return true;
    }
    if (isBackTabPress(event)) {
        cycleUploadFocus(state, false);
        return true;
    }
    if (isLeftClick(event, state.upload_submit_btn_rect)) {
        submitUpload(state);
        return true;
    }
    if (isLeftClick(event, state.upload_browse_btn_rect)) {
        browseUploadFile(state);
        return true;
    }
    if (isLeftClick(event, state.upload_back_btn_rect)) {
        state.mode = .files;
        state.clearMessage();
        return true;
    }
    if (!pickerAvailable(state) and state.upload_focus == .browse) {
        state.upload_focus = .path;
    }
    switch (state.upload_focus) {
        .path => {
            const act = feedInput(state, &state.up_path_input, event);
            if (act == .submitted) submitUpload(state);
        },
        .remote_name => {
            const act = feedInput(state, &state.up_name_input, event);
            if (act == .submitted) submitUpload(state);
        },
        .browse => {
            if (isEnterPress(event) or event.isChar(' ')) browseUploadFile(state);
        },
    }
    return true;
}

fn onDownloadEvent(state: *State, event: tui.Event) !bool {
    if (event.isEscape() or isLeftClick(event, state.download_back_btn_rect)) {
        state.mode = .files;
        state.download_focus = .path;
        state.clearDownloadContext();
        state.clearMessage();
        return true;
    }
    if (isLeftClick(event, state.download_submit_btn_rect)) {
        submitDownload(state);
        return true;
    }
    if (isLeftClick(event, state.download_browse_btn_rect)) {
        browseDownloadFile(state);
        return true;
    }
    if (isTabPress(event) or isBackTabPress(event)) {
        if (pickerAvailable(state)) {
            state.download_focus = if (state.download_focus == .path) .browse else .path;
        } else {
            state.download_focus = .path;
        }
        return true;
    }
    if (state.download_focus == .browse) {
        if (isEnterPress(event) or event.isChar(' ')) browseDownloadFile(state);
        return true;
    }
    const act = feedInput(state, &state.down_path_input, event);
    if (act == .submitted) submitDownload(state);
    return true;
}

const share_focus_order = [_]ShareFocus{ .account, .write_bool, .expiry, .confirm, .shares };

fn cycleShareFocus(state: *State, forward: bool) void {
    var idx: usize = 0;
    for (share_focus_order, 0..) |f, i| {
        if (f == state.share_focus) idx = i;
    }
    state.share_focus = if (forward)
        share_focus_order[(idx + 1) % share_focus_order.len]
    else
        share_focus_order[(idx + share_focus_order.len - 1) % share_focus_order.len];
}

fn onShareEvent(state: *State, event: tui.Event) !bool {
    if (event.isEscape() or isLeftClick(event, state.share_back_btn_rect)) {
        state.mode = .files;
        state.clearShareContext();
        state.clearMessage();
        return true;
    }
    if (isLeftClick(event, state.share_submit_btn_rect)) {
        submitShare(state);
        return true;
    }
    if (isLeftClick(event, state.share_revoke_btn_rect)) {
        revokeSelectedShare(state);
        return true;
    }
    // Mouse: access-mode and plaintext-confirmation buttons.
    if (event == .mouse and event.mouse.kind == .down and event.mouse.button == .left) {
        if (event.mouse.isInside(state.share_access_btn_rect)) {
            state.share_write_access = !state.share_write_access;
            state.share_focus = .write_bool;
            return true;
        }
        if (event.mouse.isInside(state.share_confirm_btn_rect)) {
            state.share_confirm = !state.share_confirm;
            state.share_focus = .confirm;
            return true;
        }
    }
    if (isTabPress(event)) {
        cycleShareFocus(state, true);
        return true;
    }
    if (isBackTabPress(event)) {
        cycleShareFocus(state, false);
        return true;
    }
    switch (state.share_focus) {
        .write_bool => {
            if (isEnterPress(event) or event.isChar(' ')) {
                state.share_write_access = !state.share_write_access;
            }
        },
        .confirm => {
            if (isEnterPress(event) or event.isChar(' ')) {
                state.share_confirm = !state.share_confirm;
            }
        },
        .shares => {
            if (event.isChar('x')) {
                revokeSelectedShare(state);
                return true;
            }
            _ = state.share_list.handleEvent(event, state.share_entries.len, @max(@as(u16, 1), state.share_list_visible_rows), state.share_list_inner, true);
        },
        else => {
            const input = switch (state.share_focus) {
                .account => &state.share_acct_input,
                .expiry => &state.share_expiry_input,
                else => unreachable,
            };
            const act = feedInput(state, input, event);
            if (act == .submitted) submitShare(state);
        },
    }
    return true;
}

fn onDeleteAccountEvent(state: *State, event: tui.Event) !bool {
    if (event.isEscape() or isLeftClick(event, state.delete_back_btn_rect)) {
        state.mode = .files;
        secureWipeInput(&state.del_otp_input);
        state.clearMessage();
        return true;
    }
    if (isLeftClick(event, state.delete_submit_btn_rect)) {
        submitDeleteAccount(state);
        return true;
    }
    if (isTabPress(event) or isBackTabPress(event)) {
        state.delete_focus = if (state.delete_focus == .user) .otp else .user;
        return true;
    }
    const input = if (state.delete_focus == .user) &state.del_user_input else &state.del_otp_input;
    const act = feedInput(state, input, event);
    if (act == .submitted) submitDeleteAccount(state);
    return true;
}

// ===========================================================================
// Rendering
// ===========================================================================

fn busyText(scratch: std.mem.Allocator, state: *State) []const u8 {
    const label = jobLabel(state.job_kind);
    const total = state.prog_total.load(.monotonic);
    const done = state.prog_done.load(.monotonic);
    if (total > 0) {
        const pct: u64 = @min(100, @as(u64, @intFromFloat(@as(f64, @floatFromInt(done)) * 100.0 / @as(f64, @floatFromInt(total)))));
        const done_s = bytesString(scratch, done) catch "?";
        const total_s = bytesString(scratch, total) catch "?";
        return std.fmt.allocPrint(scratch, "{s}… {d}% ({s} / {s})", .{ label, pct, done_s, total_s }) catch label;
    }
    const dots = [_][]const u8{ "", ".", "..", "..." };
    const d = dots[(state.tick_count / 4) % dots.len];
    return std.fmt.allocPrint(scratch, "{s}{s}", .{ label, d }) catch label;
}

fn connSegment(ui: *tui.Ui, scratch: std.mem.Allocator) tui.StatusSegment {
    if (client.isConnected()) {
        const text = std.fmt.allocPrint(scratch, "● {s}:{d}", .{ client.g_host, client.g_port }) catch "● connected";
        return .{ .text = text, .style = ui.theme.success };
    }
    return .{ .text = "● not connected", .style = ui.theme.err };
}

fn renderFooter(state: *State, ui: *tui.Ui, badge: []const u8, right: []const u8) void {
    const scratch = ui.scratchAllocator();
    const left_text: []const u8 = blk: {
        if (state.busy) break :blk busyText(scratch, state);
        if (state.message) |m| break :blk m;
        break :blk "";
    };
    ui.statusBar(.{
        .left = &.{
            .{ .text = badge, .badge = true },
            connSegment(ui, scratch),
            .{ .text = left_text, .style = if (state.message_error and !state.busy) ui.theme.err else null },
        },
        .right = &.{.{ .text = right }},
    }, ui.area);
}

fn validation(state: *State) tui.ValidationStatus {
    if (state.message_error) return .invalid;
    if (state.message != null) return .valid;
    return .none;
}

fn errMessage(state: *State) ?[]const u8 {
    return if (state.message_error) state.message else null;
}

fn renderUpdate(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const scratch = ui.scratchAllocator();
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    hdr.header(.{
        .title = switch (state.update_phase) {
            .checking => "Checking for updates",
            .available, .failed => "Update available",
            .downloading, .ready => "Updating jcloud client",
        },
        .right = "GitHub Releases",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));
    var parts = body.rows(3, .{ .{ .fill = 1 }, .{ .length = 3 }, .{ .length = 3 } }, .{ .spacing = .{ .space = 1 } });

    const info_text: []const u8 = blk: {
        switch (state.update_phase) {
            .checking => {
                const dots = [_][]const u8{ "", ".", "..", "..." };
                const d = dots[(state.tick_count / 4) % dots.len];
                break :blk std.fmt.allocPrint(scratch, "Checking GitHub Releases for a newer version of the jcloud client{s}\n\nCurrent version: v{s}", .{ d, client.VERSION }) catch "";
            },
            else => {
                if (state.update_release) |rel| {
                    const platform_name: []const u8 = if (update_mod.currentPlatform()) |p| p.asset_name else "unknown";
                    break :blk std.fmt.allocPrint(scratch, "A new version of the jcloud client is available!\n\n" ++
                        "Current version: v{s}\n" ++
                        "Latest version: {s}\n\n" ++
                        "Click Yes to download the update for this computer ({s}) and replace the running client. The client will close when the update is installed; start it again to use the new version. Your files, login and master key are not affected.\n\n" ++
                        "Click Skip to keep using version v{s}.", .{ client.VERSION, rel.tag, platform_name, client.VERSION }) catch "";
                }
                break :blk "A new version of the jcloud client is available.";
            },
        }
    };
    var info_ui = parts[0];
    try info_ui.paragraph(.{
        .raw = info_text,
        .wrap = .word,
        .block = .{ .title = "Update", .border_type = .rounded },
    }, info_ui.area);

    const downloading = state.update_phase == .downloading or state.update_phase == .ready;
    const checking = state.update_phase == .checking;
    const btn_cols = parts[1].cols(3, .{ .{ .length = 22 }, .{ .length = 14 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
    state.update_btn_rect = btn_cols[0].area;
    state.update_skip_btn_rect = btn_cols[1].area;
    const update_label: []const u8 = switch (state.update_phase) {
        .failed => "Retry update",
        else => "Yes — Update",
    };
    var btn_update = btn_cols[0];
    try btn_update.button(.{
        .label = update_label,
        .variant = .primary,
        .focused = state.update_focus == .update and !downloading and !checking,
        .disabled = downloading or checking,
    }, btn_update.area);
    var btn_skip = btn_cols[1];
    try btn_skip.button(.{
        .label = "Skip",
        .variant = .secondary,
        .focused = state.update_focus == .skip and !downloading,
        .disabled = downloading,
    }, btn_skip.area);

    const status_text: []const u8 = switch (state.update_phase) {
        .checking => "You can press Skip to go straight to the login screen while the check finishes.",
        .available => "Tab switch · Enter select · y update · n skip · Esc skip",
        .failed => state.update_error orelse "Update failed.",
        .downloading => blk: {
            const done = state.prog_done.load(.monotonic);
            const total = state.prog_total.load(.monotonic);
            const done_s = bytesString(scratch, done) catch "?";
            if (total > 0) {
                const pct: u64 = @min(100, @as(u64, @intFromFloat(@as(f64, @floatFromInt(done)) * 100.0 / @as(f64, @floatFromInt(total)))));
                const total_s = bytesString(scratch, total) catch "?";
                break :blk std.fmt.allocPrint(scratch, "Downloading update… {d}% ({s} / {s})", .{ pct, done_s, total_s }) catch "Downloading update…";
            }
            break :blk std.fmt.allocPrint(scratch, "Downloading update… {s}", .{done_s}) catch "Downloading update…";
        },
        .ready => "Update installed — closing…",
    };
    try parts[2].paragraph(.{
        .raw = status_text,
        .wrap = .word,
        .style = if (state.update_phase == .failed) ui.theme.err else null,
    }, parts[2].area);

    var ft = layout[2];
    renderFooter(state, &ft, "UPDATE", "Yes updates and closes · Esc skip");
}

fn renderLogin(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const scratch = ui.scratchAllocator();
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    hdr.header(.{
        .title = "JCloud client",
        .right = std.fmt.allocPrint(scratch, "{s}:{d} · {s}", .{ client.g_host, client.g_port, if (build_options.gui) "GUI" else "TUI" }) catch "",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));

    const fields = struct {
        fn render(s: *State, parent: *tui.Ui) !void {
            if (s.needs_master) {
                s.login_show_key_btn_rect = tui.Rect.zero;
                s.login_wipe_key_btn_rect = tui.Rect.zero;
                var parts = parent.rows(4, .{ .{ .length = 3 }, .{ .length = 3 }, .{ .length = 3 }, .{ .length = 1 } }, .{ .spacing = .{ .space = 1 } });
                try parts[0].textInput(.{
                    .label = "Username",
                    .placeholder = "your username",
                    .focused = !s.busy and s.login_focus == .username,
                }, &s.user_input, parts[0].area);
                try parts[1].textInput(.{
                    .label = "OTP code (6 digits, from your authenticator app)",
                    .placeholder = "123456",
                    .focused = !s.busy and s.login_focus == .otp,
                    .validation = if (s.message_error) .invalid else .none,
                    .error_message = if (s.login_focus == .otp) errMessage(s) else null,
                }, &s.otp_input, parts[1].area);
                try parts[2].textInput(.{
                    .label = "Master key (base58) — new device",
                    .placeholder = "paste your 256-bit master key",
                    .password = true,
                    .focused = !s.busy and s.login_focus == .master,
                    .validation = if (s.message_error) .invalid else .none,
                    .error_message = if (s.login_focus == .master) errMessage(s) else null,
                }, &s.master_input, parts[2].area);
                const actions = parts[3].cols(3, .{ .{ .length = 18 }, .{ .length = 24 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
                s.login_submit_btn_rect = actions[0].area;
                s.login_create_btn_rect = actions[1].area;
                var login_ui = actions[0];
                try login_ui.button(.{ .label = "Log in", .variant = .primary, .shortcut = "Enter", .compact = true }, login_ui.area);
                var create_ui = actions[1];
                try create_ui.button(.{ .label = "Create account", .variant = .secondary, .shortcut = "F2", .compact = true }, create_ui.area);
                return;
            }

            const field_scratch = parent.scratchAllocator();
            const reveal_h: u16 = if (s.master_key_revealed != null) 5 else 3;
            var parts = parent.rows(5, .{
                .{ .length = 3 },
                .{ .length = 3 },
                .{ .length = reveal_h },
                .{ .length = 3 },
                .{ .length = 1 },
            }, .{ .spacing = .{ .space = 1 } });
            try parts[0].textInput(.{
                .label = "Username",
                .placeholder = "your username",
                .focused = !s.busy and s.login_focus == .username,
            }, &s.user_input, parts[0].area);
            try parts[1].textInput(.{
                .label = "OTP code (6 digits, from your authenticator app)",
                .placeholder = "123456",
                .focused = !s.busy and s.login_focus == .otp,
                .validation = if (s.message_error) .invalid else .none,
                .error_message = if (s.login_focus == .otp) errMessage(s) else null,
            }, &s.otp_input, parts[1].area);
            if (s.master_key_revealed) |key| {
                const reveal_text = std.fmt.allocPrint(field_scratch, "{s}\n\nKeep it secret — anyone with it can decrypt your files.", .{key}) catch key;
                try parts[2].paragraph(.{
                    .raw = reveal_text,
                    .wrap = .char,
                    .block = .{ .title = "Master key (base58) — keep secret", .border_type = .rounded },
                }, parts[2].area);
            } else {
                try parts[2].paragraph(.{
                    .raw = "Master key: saved encrypted on this device ✓",
                    .block = .{ .title = "Master key", .border_type = .plain },
                }, parts[2].area);
            }

            const btn_cols = parts[3].cols(3, .{ .{ .length = 21 }, .{ .length = 21 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
            s.login_show_key_btn_rect = btn_cols[0].area;
            s.login_wipe_key_btn_rect = btn_cols[1].area;
            var show_ui = btn_cols[0];
            try show_ui.button(.{
                .label = if (s.master_key_revealed != null) "Hide master key" else "Show master key",
                .variant = .primary,
                .focused = !s.busy and s.login_focus == .show_key,
            }, show_ui.area);
            var wipe_ui = btn_cols[1];
            try wipe_ui.button(.{
                .label = "Wipe master key",
                .variant = .danger,
                .focused = !s.busy and s.login_focus == .wipe_key,
            }, wipe_ui.area);

            const actions = parts[4].cols(3, .{ .{ .length = 18 }, .{ .length = 24 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
            s.login_submit_btn_rect = actions[0].area;
            s.login_create_btn_rect = actions[1].area;
            var login_ui = actions[0];
            try login_ui.button(.{ .label = "Log in", .variant = .primary, .shortcut = "Enter", .compact = true }, login_ui.area);
            var create_ui = actions[1];
            try create_ui.button(.{ .label = "Create account", .variant = .secondary, .shortcut = "F2", .compact = true }, create_ui.area);
        }
    }.render;

    const help_text: []const u8 = if (state.needs_master)
        "New device?\n\n" ++
            "This device has no master key yet, so pasting yours (base58) is " ++
            "required to log in. It is stored encrypted on this device only " ++
            "and is never sent to the server — it only decrypts your file " ++
            "names and file keys locally.\n\n" ++
            "Never used jcloud before? Press F2 to create an account instead " ++
            "of logging in.\n\n" ++
            "Tip: paste (\u{2318}V / Ctrl+Shift+V) works in the fields."
    else if (state.master_key_revealed != null)
        "Master key revealed.\n\n" ++
            "Write it down somewhere safe and keep it secret: anyone with it can " ++
            "decrypt your files. Click Hide master key (or press Tab to reach it) " ++
            "when you are done.\n\n" ++
            "It is stored encrypted on this device and is never sent to the server."
    else
        "Welcome back.\n\n" ++
            "Enter your username and a fresh 6-digit code from your " ++
            "authenticator app. Any of your OTP secrets works.\n\n" ++
            "Your master key is already saved encrypted on this device. Use " ++
            "Show master key to view it or Wipe master key to remove it from " ++
            "this device.\n\n" ++
            "New here? Press F2 to create an account.";

    if (body.isCompact(100)) {
        if (!state.needs_master and state.master_key_revealed != null) {
            try fields(state, &body);
        } else {
            const fields_h: u16 = if (state.needs_master) 13 else 17;
            var parts = body.rows(2, .{ .{ .length = fields_h }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
            try fields(state, &parts[0]);
            var help_ui = parts[1];
            try help_ui.paragraph(.{ .raw = help_text, .wrap = .word, .block = .{ .title = "Help", .border_type = .rounded } }, help_ui.area);
        }
    } else {
        var cols = body.cols(2, .{ .{ .fill = 1 }, .{ .length = 46 } }, .{ .spacing = .{ .space = 1 } });
        try fields(state, &cols[0]);
        var help_ui = cols[1];
        try help_ui.paragraph(.{ .raw = help_text, .wrap = .word, .block = .{ .title = "Help", .border_type = .rounded } }, help_ui.area);
    }

    var ft = layout[2];
    renderFooter(state, &ft, "LOGIN", "Tab next · Enter log in/select · F2 create account");
}

fn fileRows(scratch: std.mem.Allocator, state: *State) []const []const u8 {
    var rows = std.ArrayList([]const u8).empty;
    for (state.files) |f| {
        const clean = client.sanitize(scratch, f.plain) catch f.plain;
        const size_s = if (f.size) |sz| bytesString(scratch, sz) catch "?" else "?";
        const row = if (f.shared) blk: {
            const owner_clean = client.sanitize(scratch, f.owner) catch f.owner;
            break :blk std.fmt.allocPrint(scratch, "{s}  [{s}]  [shared by {s}]", .{ clean, size_s, owner_clean }) catch clean;
        } else blk: {
            break :blk std.fmt.allocPrint(scratch, "{s}  [{s}]  [Share]", .{ clean, size_s }) catch clean;
        };
        rows.append(scratch, row) catch continue;
    }
    return rows.toOwnedSlice(scratch) catch &.{};
}

fn appendFmt(alloc: std.mem.Allocator, out: *std.ArrayList(u8), comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(alloc, fmt, args) catch return;
    defer alloc.free(s);
    out.appendSlice(alloc, s) catch {};
}

fn accountText(scratch: std.mem.Allocator, state: *State) []const u8 {
    var out = std.ArrayList(u8).empty;
    const user = client.currentUsername();
    appendFmt(scratch, &out, "User: {s}\n", .{user});
    appendFmt(scratch, &out, "Server: {s}:{d}\n", .{ client.g_host, client.g_port });
    if (state.has_acct) {
        const used = bytesString(scratch, state.acct_usage) catch "?";
        const limit = bytesString(scratch, state.acct_limit) catch "?";
        appendFmt(scratch, &out, "Tier: {d} ({s})\nStorage: {s} used of {s}\nFiles: {d}", .{
            state.acct_tier, tierName(state.acct_tier), used, limit, state.files.len,
        });
        if (state.acct_tier == 0) {
            appendFmt(scratch, &out, "\nNote: free tier cannot store files (uploads disabled).", .{});
        }
    } else {
        appendFmt(scratch, &out, "Storage: …\nFiles: {d}", .{state.files.len});
    }
    return out.toOwnedSlice(scratch) catch " ";
}

fn renderFiles(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    const user = if (client.currentUsername().len > 0) client.currentUsername() else "(not logged in)";
    hdr.header(.{
        .title = "My files",
        .subtitle = user,
        .right = "u upload · d download · s share · x delete · D delete account · r refresh · l logout · q quit",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));

    const page = body.rows(2, .{ .{ .length = 3 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
    {
        var toolbar = page[0];
        var bar_rows = toolbar.rows(2, .{ .{ .length = 1 }, .{ .length = 1 } }, .{ .spacing = .{ .space = 1 } });
        {
            const row1 = bar_rows[0].cols(4, .{ .{ .fill = 1 }, .{ .fill = 1 }, .{ .fill = 1 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
            state.files_refresh_btn_rect = row1[0].area;
            state.files_upload_btn_rect = row1[1].area;
            state.files_download_btn_rect = row1[2].area;
            state.files_share_btn_rect = row1[3].area;
            var refresh_ui = row1[0];
            try refresh_ui.button(.{ .label = "Refresh", .variant = .secondary, .shortcut = "r", .compact = true }, refresh_ui.area);
            var upload_ui = row1[1];
            try upload_ui.button(.{ .label = "Upload", .variant = .primary, .shortcut = "u", .compact = true }, upload_ui.area);
            var download_ui = row1[2];
            try download_ui.button(.{ .label = "Download", .variant = .secondary, .shortcut = "d", .compact = true }, download_ui.area);
            var share_ui = row1[3];
            try share_ui.button(.{ .label = "Share", .variant = .secondary, .shortcut = "s", .compact = true }, share_ui.area);
        }
        {
            const row2 = bar_rows[1].cols(4, .{ .{ .fill = 1 }, .{ .fill = 1 }, .{ .fill = 1 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
            state.files_delete_btn_rect = row2[0].area;
            state.files_delete_account_btn_rect = row2[1].area;
            state.files_logout_btn_rect = row2[2].area;
            state.files_quit_btn_rect = row2[3].area;
            var delete_ui = row2[0];
            try delete_ui.button(.{ .label = "Delete", .variant = .danger, .shortcut = "x", .compact = true }, delete_ui.area);
            var delete_acct_ui = row2[1];
            try delete_acct_ui.button(.{ .label = "Delete account", .variant = .danger, .shortcut = "D", .compact = true }, delete_acct_ui.area);
            var logout_ui = row2[2];
            try logout_ui.button(.{ .label = "Log out", .variant = .secondary, .shortcut = "l", .compact = true }, logout_ui.area);
            var quit_ui = row2[3];
            try quit_ui.button(.{ .label = "Quit", .variant = .secondary, .shortcut = "q", .compact = true }, quit_ui.area);
        }
    }
    var content = page[1];

    const renderAccount = struct {
        fn f(s: *State, parent: *tui.Ui) !void {
            const scr = parent.scratchAllocator();
            const rows = parent.rows(2, .{ .{ .fill = 1 }, .{ .length = 1 } }, .{ .spacing = .{ .space = 1 } });
            var para = rows[0];
            try para.paragraph(.{
                .raw = accountText(scr, s),
                .wrap = .word,
                .block = .{ .title = "Account", .border_type = .rounded },
            }, para.area);
            var gauge_ui = rows[1];
            if (s.has_acct and s.acct_limit > 0) {
                const ratio = std.math.clamp(
                    @as(f64, @floatFromInt(s.acct_usage)) / @as(f64, @floatFromInt(s.acct_limit)),
                    0.0,
                    1.0,
                );
                try gauge_ui.gauge(.{ .ratio = ratio }, gauge_ui.area);
            } else {
                try gauge_ui.gauge(.{ .ratio = 0, .label = if (s.acct_tier == 0) "free tier: no storage" else "unknown" }, gauge_ui.area);
            }
        }
    }.f;

    const renderListPane = struct {
        fn f(s: *State, parent: *tui.Ui) !void {
            const scr = parent.scratchAllocator();
            const rows = parent.rows(2, .{ .{ .fill = 1 }, .{ .length = 9 } }, .{ .spacing = .{ .space = 1 } });
            if (s.files.len == 0) {
                var top = rows[0];
                try top.paragraph(.{
                    .raw = if (s.busy) "Loading your files…" else "No files yet.\n\nPress 'u' to upload your first file.\nDownloads land in ~/Downloads by default.",
                    .wrap = .word,
                    .block = .{ .title = "Files", .border_type = .rounded },
                }, top.area);
            } else {
                var list_ui = rows[0];
                var blk = tui.Block{ .title = "Files", .focused = true, .padding = tui.Padding.symmetric(1, 0) };
                s.files_inner = blk.inner(list_ui.area);
                s.files_visible_rows = s.files_inner.height;
                try list_ui.list(.{
                    .raw_items = fileRows(scr, s),
                    .block = blk,
                    .highlight_symbol = "> ",
                }, &s.files_list, list_ui.area);
            }
            // Selected-file details + the [ Share ] button.
            var det = rows[1];
            const det_parts = det.rows(2, .{ .{ .length = 7 }, .{ .length = 1 } }, .{ .spacing = .{ .space = 1 } });
            var detail_text: []const u8 = "No file selected.";
            var shareable = false;
            if (s.selectedFile()) |entry| {
                const clean = client.sanitize(scr, entry.plain) catch entry.plain;
                const size_s = if (entry.size) |sz| bytesString(scr, sz) catch "?" else "?";
                if (entry.shared) {
                    var rem_buf: [32]u8 = undefined;
                    const rem = client.formatShareRemaining(client.nowSeconds(s.io), entry.grant_expires_at_s, &rem_buf);
                    const access: []const u8 = std.fmt.allocPrint(scr, "{s}, expires {s}", .{
                        if (entry.grant_write_access) "read + write" else "read-only",
                        rem,
                    }) catch "";
                    const owner_clean = client.sanitize(scr, entry.owner) catch entry.owner;
                    detail_text = std.fmt.allocPrint(scr, "Name: {s}\nSize: {s}\nShared by: {s} ({s})\nServer name: {s}", .{ clean, size_s, owner_clean, access, entry.server_name }) catch detail_text;
                } else {
                    shareable = true;
                    detail_text = std.fmt.allocPrint(scr, "Name: {s}\nSize: {s}\nServer name: {s}\nSharing stores this file unencrypted on the server while shared.", .{ clean, size_s, entry.server_name }) catch detail_text;
                }
            }
            var det_top = det_parts[0];
            try det_top.paragraph(.{
                .raw = detail_text,
                .wrap = .char,
                .block = .{ .title = "Selected file", .border_type = .plain },
            }, det_top.area);
            var det_btn = det_parts[1];
            if (shareable) {
                const btn_cols = det_btn.cols(2, .{ .{ .length = 11 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
                var btn_ui = btn_cols[0];
                s.share_btn_rect = btn_ui.area;
                try btn_ui.button(.{ .label = "Share", .variant = .primary, .compact = true, .shortcut = "s" }, btn_ui.area);
                var hint_ui = btn_cols[1];
                try hint_ui.paragraph(.{
                    .raw = "Share this file with another account (or press 's')",
                    .wrap = .char,
                }, hint_ui.area);
            } else {
                s.share_btn_rect = tui.Rect.zero;
                try det_btn.paragraph(.{
                    .raw = if (s.selectedFile()) |entry| blk: {
                        _ = entry;
                        break :blk "Only the owner can share this file.";
                    } else "",
                    .wrap = .char,
                }, det_btn.area);
            }
        }
    }.f;

    if (content.isCompact(100)) {
        var parts = content.rows(2, .{ .{ .fill = 1 }, .{ .length = 8 } }, .{ .spacing = .{ .space = 1 } });
        try renderListPane(state, &parts[0]);
        try renderAccount(state, &parts[1]);
    } else {
        var cols = content.cols(2, .{ .{ .fill = 1 }, .{ .length = 38 } }, .{ .spacing = .{ .space = 1 } });
        try renderListPane(state, &cols[0]);
        try renderAccount(state, &cols[1]);
    }

    var ft = layout[2];
    renderFooter(state, &ft, "FILES", "↑↓ browse · u Upload · d Download · s Share · x Delete · D Delete account · r Refresh · l Logout");
}

fn renderUpload(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const picker = pickerAvailable(state);
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    hdr.header(.{
        .title = "Upload a file",
        .right = "Tab switch field · Enter upload · Esc back",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));
    var parts = body.rows(4, .{ .{ .length = 3 }, .{ .length = 3 }, .{ .fill = 1 }, .{ .length = 1 } }, .{ .spacing = .{ .space = 1 } });

    try parts[0].textInput(.{
        .label = "Local file (absolute path, ~ works)",
        .placeholder = "/home/you/Documents/report.pdf",
        .focused = !state.busy and state.upload_focus == .path,
        .validation = if (state.message_error) .invalid else .none,
        .error_message = if (state.upload_focus == .path) errMessage(state) else null,
    }, &state.up_path_input, parts[0].area);
    try parts[1].textInput(.{
        .label = "Name on the server (optional — defaults to the file name)",
        .placeholder = "report.pdf",
        .focused = !state.busy and state.upload_focus == .remote_name,
    }, &state.up_name_input, parts[1].area);

    if (picker) {
        var info_ui = parts[2];
        try info_ui.paragraph(.{
            .raw = "Use Browse... to choose a file with your operating system's file browser. You can also type or edit the absolute path above.",
            .wrap = .word,
            .block = .{ .title = "System file browser", .border_type = .plain },
        }, info_ui.area);
    } else {
        var info_ui = parts[2];
        try info_ui.paragraph(.{
            .raw = "No system file browser was found on this system. Type the absolute path to the file above (a leading ~ expands to your home directory), optionally enter a server name, then press Enter or Upload.",
            .wrap = .word,
            .block = .{ .title = "Absolute path", .border_type = .plain },
        }, info_ui.area);
    }

    const actions = parts[3].cols(4, .{ .{ .length = 18 }, .{ .length = 16 }, .{ .length = 16 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
    state.upload_submit_btn_rect = actions[0].area;
    state.upload_browse_btn_rect = if (picker) actions[1].area else tui.Rect.zero;
    state.upload_back_btn_rect = actions[2].area;
    var upload_btn = actions[0];
    try upload_btn.button(.{ .label = "Upload", .variant = .primary, .shortcut = "Enter", .compact = true }, upload_btn.area);
    if (picker) {
        var browse_btn = actions[1];
        try browse_btn.button(.{
            .label = "Browse...",
            .variant = .secondary,
            .focused = !state.busy and state.upload_focus == .browse,
            .compact = true,
        }, browse_btn.area);
    }
    var back_btn = actions[2];
    try back_btn.button(.{ .label = "Back", .variant = .secondary, .shortcut = "Esc", .compact = true }, back_btn.area);

    var ft = layout[2];
    const right: []const u8 = switch (state.upload_focus) {
        .path => if (picker)
            "Type a path (~ ok) · Tab name · Tab Browse... · Enter upload"
        else
            "Type an absolute path (~ ok) · Tab name · Enter upload",
        .remote_name => if (picker)
            "Optional server name · Tab Browse... · Enter upload · Esc back"
        else
            "Optional server name · Enter upload · Esc back",
        .browse => "Enter/Space opens system file browser · Tab top field",
    };
    renderFooter(state, &ft, "UPLOAD", right);
}

fn renderDownload(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const scratch = ui.scratchAllocator();
    const picker = pickerAvailable(state);
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    hdr.header(.{
        .title = "Download file",
        .subtitle = state.dl_plain orelse "",
        .right = "Enter download · Esc back",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));
    var parts = body.rows(4, .{ .{ .length = 5 }, .{ .length = 3 }, .{ .length = 1 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });

    const size_s = if (state.dl_size) |sz| bytesString(scratch, sz) catch "?" else "?";
    const info = std.fmt.allocPrint(scratch, "File: {s}\nSize: {s}\nEncrypted on the server; decrypted locally with your master key.", .{
        state.dl_plain orelse "(unknown)", size_s,
    }) catch "";
    var info_ui = parts[0];
    try info_ui.paragraph(.{ .raw = info, .wrap = .word, .block = .{ .title = "File", .border_type = .rounded } }, info_ui.area);

    try parts[1].textInput(.{
        .label = "Save to (absolute path, ~ works; folder is created if needed)",
        .placeholder = "~/Downloads/file",
        .focused = !state.busy and state.download_focus == .path,
        .validation = if (state.message_error) .invalid else .none,
        .error_message = errMessage(state),
    }, &state.down_path_input, parts[1].area);

    const actions = parts[2].cols(4, .{ .{ .length = 20 }, .{ .length = 16 }, .{ .length = 16 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
    state.download_submit_btn_rect = actions[0].area;
    state.download_browse_btn_rect = if (picker) actions[1].area else tui.Rect.zero;
    state.download_back_btn_rect = actions[2].area;
    var submit_btn = actions[0];
    try submit_btn.button(.{ .label = "Download", .variant = .primary, .shortcut = "Enter", .compact = true }, submit_btn.area);
    if (picker) {
        var browse_btn = actions[1];
        try browse_btn.button(.{
            .label = "Browse...",
            .variant = .secondary,
            .focused = !state.busy and state.download_focus == .browse,
            .compact = true,
        }, browse_btn.area);
    }
    var back_btn = actions[2];
    try back_btn.button(.{ .label = "Back", .variant = .secondary, .shortcut = "Esc", .compact = true }, back_btn.area);

    var help_ui = parts[3];
    const help_text: []const u8 = if (picker)
        "Browse... opens your operating system's save dialog (you can also edit the absolute path above).\n\nThe file is written to a temporary name first and only moved into place after its encryption tag verifies, so a failed download never leaves a corrupt file behind."
    else
        "No system file browser was found on this system; type the absolute destination path above (a leading ~ expands to your home directory).\n\nThe file is written to a temporary name first and only moved into place after its encryption tag verifies, so a failed download never leaves a corrupt file behind.";
    try help_ui.paragraph(.{
        .raw = help_text,
        .wrap = .word,
        .block = .{ .title = "Help", .border_type = .plain },
    }, help_ui.area);

    var ft = layout[2];
    const right: []const u8 = if (!picker)
        "Enter Download · Esc back"
    else if (state.download_focus == .browse)
        "Enter/Space opens system file browser · Tab path"
    else
        "Enter Download · Tab Browse... · Esc back";
    renderFooter(state, &ft, "DOWNLOAD", right);
}

fn renderCreate(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const scratch = ui.scratchAllocator();
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    hdr.header(.{
        .title = "Create account",
        .right = "Enter continue · F2 log in · Esc back",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));

    const renderActions = struct {
        fn f(s: *State, parent: *tui.Ui) !void {
            const primary_label: []const u8 = switch (s.create_phase) {
                .username => "Continue",
                .code => "Verify code",
                .done => "Continue to files",
            };
            const actions = parent.cols(3, .{ .{ .length = 31 }, .{ .length = 26 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
            s.create_primary_btn_rect = actions[0].area;
            s.create_secondary_btn_rect = actions[1].area;
            var primary = actions[0];
            try primary.button(.{ .label = primary_label, .variant = .primary, .shortcut = "Enter", .compact = true }, primary.area);
            var secondary = actions[1];
            try secondary.button(.{ .label = "Back to log in", .variant = .secondary, .shortcut = "Esc", .compact = true }, secondary.area);
        }
    }.f;

    if (state.create_phase == .username) {
        var parts = body.rows(3, .{ .{ .length = 3 }, .{ .length = 1 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
        try parts[0].textInput(.{
            .label = "Username (1-64 chars: letters, digits, '_' or '-')",
            .placeholder = "choose a username",
            .focused = !state.busy,
            .validation = if (state.message_error) .invalid else .none,
            .error_message = errMessage(state),
        }, &state.create_user_input, parts[0].area);
        try renderActions(state, &parts[1]);
        var help_ui = parts[2];
        try help_ui.paragraph(.{
            .raw = "No password — jcloud logs in with one-time codes only.\n\n" ++
                "Press Enter and your username is checked first — if it is taken, signup stops there. Otherwise the server issues you a fresh OTP secret (shown once, to save in your authenticator app) and remembers it on this connection: scan the QR code unhurried, then submit the code — the account is only created if that code verifies. This device also generates your 256-bit master key; it is shown once after signup succeeds, and kept encrypted on this device. The master key is never sent to the server.\n\n" ++
                "Write both secrets down somewhere safe: without the master key your files cannot be decrypted, on any device.",
            .wrap = .word,
            .block = .{ .title = "How signup works", .border_type = .rounded },
        }, help_ui.area);
    } else {
        var parts = body.rows(3, .{ .{ .fill = 1 }, .{ .length = 3 }, .{ .length = 1 } }, .{ .spacing = .{ .space = 1 } });
        var notice_ui = parts[0];
        const notice_text = state.notice orelse "";
        const notice_title: []const u8 = if (state.create_phase == .done) "Write down your master key" else "Save your OTP secret";
        if (state.create_phase == .code and state.qr_text != null and !notice_ui.isCompact(100)) {
            // Wide enough: secret text on the left, scannable QR on
            // the right (no wrapping — wrapped QR lines would not
            // scan; narrow terminals fall back to the text stack).
            const qr_cols: u16 = @intCast(@min(@as(u32, state.qr_width) + 2, std.math.maxInt(u16)));
            const cols = notice_ui.cols(2, .{ .{ .fill = 1 }, .{ .length = qr_cols } }, .{ .spacing = .{ .space = 1 } });
            var txt_ui = cols[0];
            try txt_ui.paragraph(.{
                .raw = notice_text,
                .wrap = .char,
                .block = .{ .title = notice_title, .border_type = .rounded },
            }, txt_ui.area);
            var qr_ui = cols[1];
            try qr_ui.paragraph(.{
                .raw = state.qr_text.?,
                .wrap = .none,
                .block = .{ .title = "Scan with authenticator app", .border_type = .rounded },
            }, qr_ui.area);
        } else {
            try notice_ui.paragraph(.{
                .raw = notice_text,
                .wrap = .char,
                .block = .{ .title = notice_title, .border_type = .rounded },
            }, notice_ui.area);
        }
        if (state.create_phase == .code) {
            try parts[1].textInput(.{
                .label = "OTP code from your authenticator app (6 digits)",
                .placeholder = "123456",
                .focused = !state.busy,
                .validation = if (state.message_error) .invalid else .none,
                .error_message = errMessage(state),
            }, &state.create_code_input, parts[1].area);
        } else {
            var done_ui = parts[1];
            try done_ui.paragraph(.{
                .raw = "Press Enter to continue to your files.",
                .block = .{ .title = "Done", .border_type = .plain },
            }, done_ui.area);
        }
        try renderActions(state, &parts[2]);
    }
    _ = scratch;
    var ft = layout[2];
    const right: []const u8 = switch (state.create_phase) {
        .username => "Enter check username + create · F2 log in instead",
        .code => "Enter verify code",
        .done => "Enter continue to your files",
    };
    renderFooter(state, &ft, "SIGNUP", right);
}

fn renderDeleteAccount(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const scratch = ui.scratchAllocator();
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    hdr.header(.{
        .title = "Delete account",
        .subtitle = client.currentUsername(),
        .right = "Enter delete · Esc back",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));
    var parts = body.rows(5, .{ .{ .length = 4 }, .{ .length = 3 }, .{ .length = 3 }, .{ .length = 1 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });

    var warn_ui = parts[0];
    const warn_text = std.fmt.allocPrint(scratch, "This permanently deletes account '{s}' and ALL its files. There is no undo. Type your exact username and enter a current OTP code to confirm.", .{client.currentUsername()}) catch "This permanently deletes your account and all its files.";
    try warn_ui.paragraph(.{
        .raw = warn_text,
        .wrap = .word,
        .block = .{ .title = "Warning", .border_type = .rounded },
    }, warn_ui.area);

    try parts[1].textInput(.{
        .label = "Type your exact username",
        .placeholder = "your exact username",
        .focused = !state.busy and state.delete_focus == .user,
        .validation = if (state.message_error) .invalid else .none,
        .error_message = if (state.delete_focus == .user) errMessage(state) else null,
    }, &state.del_user_input, parts[1].area);
    try parts[2].textInput(.{
        .label = "OTP code (6 digits, checked by the server)",
        .placeholder = "123456",
        .focused = !state.busy and state.delete_focus == .otp,
        .validation = if (state.message_error) .invalid else .none,
        .error_message = if (state.delete_focus == .otp) errMessage(state) else null,
    }, &state.del_otp_input, parts[2].area);

    const actions = parts[3].cols(3, .{ .{ .length = 28 }, .{ .length = 16 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
    state.delete_submit_btn_rect = actions[0].area;
    state.delete_back_btn_rect = actions[1].area;
    var delete_btn = actions[0];
    try delete_btn.button(.{ .label = "Delete account", .variant = .danger, .shortcut = "Enter", .compact = true }, delete_btn.area);
    var back_btn = actions[1];
    try back_btn.button(.{ .label = "Back", .variant = .secondary, .shortcut = "Esc", .compact = true }, back_btn.area);

    var help_ui = parts[4];
    try help_ui.paragraph(.{
        .raw = "Nothing is sent until the username you typed matches your logged-in username exactly. The OTP code itself is verified by the server — a wrong code deletes nothing. On success the account and all its files are gone and you return to the login screen.",
        .wrap = .word,
        .block = .{ .title = "Help", .border_type = .plain },
    }, help_ui.area);

    var ft = layout[2];
    renderFooter(state, &ft, "DELETE", "Tab switch field · Enter delete account · Esc back");
}

fn shareEntryRows(scratch: std.mem.Allocator, state: *State) []const []const u8 {
    var rows = std.ArrayList([]const u8).empty;
    for (state.share_entries) |e| {
        const clean = client.sanitize(scratch, e.other) catch e.other;
        var rem_buf: [32]u8 = undefined;
        const rem = client.formatShareRemaining(client.nowSeconds(state.io), e.grant.expires_at_s, &rem_buf);
        const row = std.fmt.allocPrint(scratch, "{s} — {s}, expires {s} [x revoke]", .{
            clean,
            if (e.grant.write_access) "read + write" else "read-only",
            rem,
        }) catch clean;
        rows.append(scratch, row) catch continue;
    }
    return rows.toOwnedSlice(scratch) catch &.{};
}

fn renderShare(state: *State, ui: *tui.Ui) !void {
    ui.fillThemeSurface();
    const scratch = ui.scratchAllocator();
    const layout = ui.rows(3, .{ .{ .length = 1 }, .{ .fill = 1 }, .{ .length = 1 } }, .{});
    var hdr = layout[0];
    hdr.header(.{
        .title = "Share file",
        .subtitle = state.share_ctx_plain orelse "",
        .right = "Tab switch field · Enter share · Esc back",
    }, hdr.area);

    var body = layout[1].margin(tui.Margin.uniform(1));
    var parts = body.rows(7, .{
        .{ .length = 8 },
        .{ .length = 3 },
        .{ .length = 1 },
        .{ .length = 3 },
        .{ .length = 1 },
        .{ .fill = 1 },
        .{ .length = 1 },
    }, .{ .spacing = .{ .space = 1 } });

    const plain_clean = client.sanitize(scratch, state.share_ctx_plain orelse "") catch "";
    const info = std.fmt.allocPrint(scratch, "File: {s}\nServer name: {s}\n\n" ++
        "WARNING: sharing stores this file UNENCRYPTED on the server. Server admins, backups, and anyone with server storage access can read it while it is shared. Unshared files stay end-to-end encrypted; revoking the last share re-encrypts this file.\n\n" ++
        "A share lets another account read this file, or (with read + write) replace its contents until it expires. Write access never allows deleting the file.", .{ plain_clean, state.share_ctx_server orelse "" }) catch "";
    var info_ui = parts[0];
    try info_ui.paragraph(.{ .raw = info, .wrap = .word, .block = .{ .title = "Unencrypted-on-server warning", .border_type = .rounded } }, info_ui.area);

    try parts[1].textInput(.{
        .label = "Account name (must be a valid jcloud account)",
        .placeholder = "bob",
        .focused = !state.busy and state.share_focus == .account,
        .validation = if (state.message_error) .invalid else .none,
        .error_message = if (state.share_focus == .account) errMessage(state) else null,
    }, &state.share_acct_input, parts[1].area);

    // Access mode: one checkbox-style bool. Checked = read-only.
    {
        state.share_access_btn_rect = parts[2].area;
        const lbl: []const u8 = if (state.share_write_access)
            "[ ] Read-only — off: the other account can replace the file"
        else
            "[x] Read-only — the other account cannot change the file";
        var access_btn = parts[2];
        try access_btn.button(.{
            .label = lbl,
            .variant = if (state.share_write_access) .secondary else .success,
            .focused = !state.busy and state.share_focus == .write_bool,
        }, access_btn.area);
    }

    try parts[3].textInput(.{
        .label = "Expires in (30m, 24h, 7d, never)",
        .placeholder = "7d",
        .focused = !state.busy and state.share_focus == .expiry,
        .validation = if (state.message_error) .invalid else .none,
        .error_message = if (state.share_focus == .expiry) errMessage(state) else null,
    }, &state.share_expiry_input, parts[3].area);

    // Explicit confirmation: the file will be plaintext on the server.
    {
        state.share_confirm_btn_rect = parts[4].area;
        const lbl: []const u8 = if (state.share_confirm)
            "[x] I understand this file will be stored UNENCRYPTED on the server while shared"
        else
            "[ ] I understand this file will be stored UNENCRYPTED on the server while shared (required)";
        var confirm_btn = parts[4];
        try confirm_btn.button(.{
            .label = lbl,
            .variant = if (state.share_confirm) .success else .secondary,
            .focused = !state.busy and state.share_focus == .confirm,
        }, confirm_btn.area);
    }

    if (state.share_entries.len == 0) {
        var p = parts[5];
        try p.paragraph(.{
            .raw = if (state.busy) "Loading existing shares…" else "This file is not shared with anyone yet.",
            .wrap = .word,
            .block = .{ .title = "Shared with", .border_type = .plain },
        }, p.area);
    } else {
        var blk = tui.Block{ .title = "Shared with", .focused = state.share_focus == .shares, .padding = tui.Padding.symmetric(1, 0) };
        state.share_list_inner = blk.inner(parts[5].area);
        state.share_list_visible_rows = state.share_list_inner.height;
        try parts[5].list(.{
            .raw_items = shareEntryRows(scratch, state),
            .block = blk,
            .highlight_symbol = "> ",
        }, &state.share_list, parts[5].area);
    }

    const actions = parts[6].cols(4, .{ .{ .length = 18 }, .{ .length = 24 }, .{ .length = 16 }, .{ .fill = 1 } }, .{ .spacing = .{ .space = 1 } });
    state.share_submit_btn_rect = actions[0].area;
    state.share_revoke_btn_rect = actions[1].area;
    state.share_back_btn_rect = actions[2].area;
    var share_btn = actions[0];
    try share_btn.button(.{ .label = "Share", .variant = .primary, .shortcut = "Enter", .compact = true }, share_btn.area);
    var revoke_btn = actions[1];
    const can_revoke = state.share_entries.len > 0 and state.share_list.selected != null;
    try revoke_btn.button(.{
        .label = "Revoke selected",
        .variant = .danger,
        .shortcut = "x",
        .compact = true,
        .disabled = !can_revoke,
    }, revoke_btn.area);
    var back_btn = actions[2];
    try back_btn.button(.{ .label = "Back", .variant = .secondary, .shortcut = "Esc", .compact = true }, back_btn.area);

    var ft = layout[2];
    const right: []const u8 = switch (state.share_focus) {
        .write_bool => "Space/Enter toggle · Tab next · Esc back",
        .shares => "↑↓ browse shares · x revoke selected · Esc back",
        else => "Tab next field · Enter share file · Esc back",
    };
    renderFooter(state, &ft, "SHARE", right);
}

fn render(state: *State, ui: *tui.Ui) !void {
    // Hit rects are recomputed every frame; clear them first so a button
    // that disappears with its screen or phase cannot keep a stale hitbox.
    state.login_show_key_btn_rect = tui.Rect.zero;
    state.login_wipe_key_btn_rect = tui.Rect.zero;
    state.login_submit_btn_rect = tui.Rect.zero;
    state.login_create_btn_rect = tui.Rect.zero;
    state.create_primary_btn_rect = tui.Rect.zero;
    state.create_secondary_btn_rect = tui.Rect.zero;
    state.upload_submit_btn_rect = tui.Rect.zero;
    state.upload_browse_btn_rect = tui.Rect.zero;
    state.upload_back_btn_rect = tui.Rect.zero;
    state.download_submit_btn_rect = tui.Rect.zero;
    state.download_browse_btn_rect = tui.Rect.zero;
    state.download_back_btn_rect = tui.Rect.zero;
    state.delete_submit_btn_rect = tui.Rect.zero;
    state.delete_back_btn_rect = tui.Rect.zero;
    state.share_submit_btn_rect = tui.Rect.zero;
    state.share_revoke_btn_rect = tui.Rect.zero;
    state.share_back_btn_rect = tui.Rect.zero;
    state.files_refresh_btn_rect = tui.Rect.zero;
    state.files_upload_btn_rect = tui.Rect.zero;
    state.files_download_btn_rect = tui.Rect.zero;
    state.files_share_btn_rect = tui.Rect.zero;
    state.files_delete_btn_rect = tui.Rect.zero;
    state.files_delete_account_btn_rect = tui.Rect.zero;
    state.files_logout_btn_rect = tui.Rect.zero;
    state.files_quit_btn_rect = tui.Rect.zero;
    state.share_btn_rect = tui.Rect.zero;
    state.share_access_btn_rect = tui.Rect.zero;
    state.share_confirm_btn_rect = tui.Rect.zero;
    state.update_btn_rect = tui.Rect.zero;
    state.update_skip_btn_rect = tui.Rect.zero;
    switch (state.mode) {
        .update => try renderUpdate(state, ui),
        .login => try renderLogin(state, ui),
        .create => try renderCreate(state, ui),
        .files => try renderFiles(state, ui),
        .upload => try renderUpload(state, ui),
        .download => try renderDownload(state, ui),
        .delete_account => try renderDeleteAccount(state, ui),
        .share => try renderShare(state, ui),
    }
}

// ===========================================================================
// Entry
// ===========================================================================

fn printOut(io: Io, text: []const u8) void {
    Io.File.stdout().writeStreamingAll(io, text) catch {};
    Io.File.stdout().writeStreamingAll(io, "\n") catch {};
}

pub fn run(init: std.process.Init, headless: bool) !void {
    const io = init.io;
    const alloc = init.gpa;

    var state = State{
        .alloc = alloc,
        .io = io,
        .env = init.environ_map,
        .user_input = tui.TextInputState.init(alloc),
        .otp_input = tui.TextInputState.init(alloc),
        .master_input = tui.TextInputState.init(alloc),
        .create_user_input = tui.TextInputState.init(alloc),
        .create_code_input = tui.TextInputState.init(alloc),
        .up_path_input = tui.TextInputState.init(alloc),
        .up_name_input = tui.TextInputState.init(alloc),
        .down_path_input = tui.TextInputState.init(alloc),
        .del_user_input = tui.TextInputState.init(alloc),
        .del_otp_input = tui.TextInputState.init(alloc),
        .share_acct_input = tui.TextInputState.init(alloc),
        .share_expiry_input = tui.TextInputState.init(alloc),
    };
    defer state.deinit();
    defer joinUpdateWorker(&state);

    refreshMasterPresence(&state);
    if (state.needs_master) {
        state.login_focus = .master;
    }

    {
        var app = try tui.init(alloc, .{
            .app = .{ .name = "jcloud client", .version = client.VERSION },
            .io = io,
            .backend = if (headless) .{ .memory = .{ .width = 110, .height = 38 } } else .auto,
            .settings = .{ .mouse = true },
        });
        defer app.deinit();

        if (headless) {
            // Smoke test: render the login, create and files screens
            // (no network) and verify key content is on screen.
            state.mode = .login;
            try app.draw(&state, render);
            const snap_login = try app.snapshot();
            printOut(io, snap_login);
            if (std.mem.indexOf(u8, snap_login, "OTP code") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_login, "JCloud client") == null) return error.HeadlessCheckFailed;

            state.mode = .create;
            state.create_phase = .username;
            try app.draw(&state, render);
            const snap_create = try app.snapshot();
            printOut(io, snap_create);
            if (std.mem.indexOf(u8, snap_create, "Create account") == null) return error.HeadlessCheckFailed;

            // Code phase with a (fake) QR beside the secret text.
            state.create_phase = .code;
            state.setNotice("Save this OTP secret in your authenticator app (shown once):\n\nFAKESECRET234567\n\nThen enter the 6-digit code below to finish.");
            state.qr_text = try alloc.dupe(u8, "████████████████████████████████████████\n██▄▄▄▄▄▄██▀▀██▄▄██\n████████████████████████████████████████");
            state.qr_width = qrDisplayWidth(state.qr_text.?);
            try app.draw(&state, render);
            const snap_code = try app.snapshot();
            printOut(io, snap_code);
            if (std.mem.indexOf(u8, snap_code, "Scan with authenticator app") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_code, "████") == null) return error.HeadlessCheckFailed;
            state.clearQr();
            state.clearNotice();

            state.mode = .files;
            state.has_acct = true;
            state.acct_tier = 1;
            state.acct_usage = 3;
            state.acct_limit = 100 * 1024 * 1024;
            const fake = try alloc.alloc(FileEntry, 1);
            fake[0] = .{
                .plain = try alloc.dupe(u8, "headless-check.txt"),
                .server_name = try alloc.dupe(u8, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
                .size = 3,
            };
            state.files = fake;
            state.files_list.selectFirst(1);
            try app.draw(&state, render);
            const snap_files = try app.snapshot();
            printOut(io, snap_files);
            if (std.mem.indexOf(u8, snap_files, "headless-check.txt") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_files, "Storage") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_files, "[Share]") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_files, "Share") == null) return error.HeadlessCheckFailed;

            // Share screen for the fake file above.
            state.mode = .share;
            state.share_ctx_plain = try alloc.dupe(u8, "headless-check.txt");
            state.share_ctx_server = try alloc.dupe(u8, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            try app.draw(&state, render);
            const snap_share = try app.snapshot();
            printOut(io, snap_share);
            if (std.mem.indexOf(u8, snap_share, "Share file") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_share, "Account name") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_share, "Read-only") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_share, "Expires in") == null) return error.HeadlessCheckFailed;
            if (std.mem.indexOf(u8, snap_share, "UNENCRYPTED") == null) return error.HeadlessCheckFailed;
            return;
        }

        startUpdateCheck(&state);
        try app.run(&state, .{ .onEvent = onEvent, .render = render });
    }

    // The terminal is restored by now. If the user quit mid-job,
    // join the workers before anything they touch is freed.
    joinUpdateWorker(&state);
    if (state.update_outcome) |*out| {
        freeUpdateOutcome(alloc, out);
        state.update_outcome = null;
    }
    if (state.worker) |t| {
        t.join();
        state.worker = null;
    }
    if (state.result) |*res| {
        freeResult(alloc, res);
        state.result = null;
    }
    freeParams(alloc, state.params);
}

test "expandHomeWith: ~ expansion" {
    const alloc = std.testing.allocator;
    const home: ?[]const u8 = "/home/test";

    const a = try expandHomeWith(alloc, home, "~");
    defer alloc.free(a);
    try std.testing.expectEqualStrings("/home/test", a);

    const b = try expandHomeWith(alloc, home, "~/Downloads/x.bin");
    defer alloc.free(b);
    try std.testing.expectEqualStrings("/home/test/Downloads/x.bin", b);

    const c = try expandHomeWith(alloc, home, "/abs/path");
    defer alloc.free(c);
    try std.testing.expectEqualStrings("/abs/path", c);

    const d = try expandHomeWith(alloc, home, "relative/path");
    defer alloc.free(d);
    try std.testing.expectEqualStrings("relative/path", d);

    const e = try expandHomeWith(alloc, null, "~/Downloads/x.bin");
    defer alloc.free(e);
    try std.testing.expectEqualStrings("~/Downloads/x.bin", e);
}

test "qrDisplayWidth: counts cells, not bytes" {
    // █ is 3 bytes in UTF-8 but one terminal cell wide.
    try std.testing.expectEqual(@as(u16, 4), qrDisplayWidth("████\n█▄▄█\n████"));
    try std.testing.expectEqual(@as(u16, 2), qrDisplayWidth("ab\ncd"));
    try std.testing.expectEqual(@as(u16, 0), qrDisplayWidth(""));
    try std.testing.expectEqual(@as(u16, 3), qrDisplayWidth("x\n███"));
}

test "bytesString + jobLabel" {
    const alloc = std.testing.allocator;
    const a = try bytesString(alloc, 512);
    defer alloc.free(a);
    try std.testing.expectEqualStrings("512 B", a);
    const b = try bytesString(alloc, 1536);
    defer alloc.free(b);
    try std.testing.expectEqualStrings("1.50 KiB", b);
    try std.testing.expectEqualStrings("Logging in", jobLabel(.login));
    try std.testing.expectEqualStrings("Uploading", jobLabel(.upload));
    try std.testing.expectEqualStrings("Sharing", jobLabel(.share));
    try std.testing.expectEqualStrings("Revoking share", jobLabel(.share_revoke));
}

test "update screen offers a Yes/Update button" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var state = State{
        .alloc = alloc,
        .io = io,
        .user_input = tui.TextInputState.init(alloc),
        .otp_input = tui.TextInputState.init(alloc),
        .master_input = tui.TextInputState.init(alloc),
        .create_user_input = tui.TextInputState.init(alloc),
        .create_code_input = tui.TextInputState.init(alloc),
        .up_path_input = tui.TextInputState.init(alloc),
        .up_name_input = tui.TextInputState.init(alloc),
        .down_path_input = tui.TextInputState.init(alloc),
        .del_user_input = tui.TextInputState.init(alloc),
        .del_otp_input = tui.TextInputState.init(alloc),
        .share_acct_input = tui.TextInputState.init(alloc),
        .share_expiry_input = tui.TextInputState.init(alloc),
    };
    defer state.deinit();

    state.mode = .update;
    state.update_phase = .available;
    state.update_focus = .update;
    state.update_release = .{
        .tag = try alloc.dupe(u8, "v2.0.0"),
        .asset_name = try alloc.dupe(u8, "jcloud-client-linux-x86_64.tar.gz"),
        .asset_url = try alloc.dupe(u8, "https://example.com/jcloud-client-linux-x86_64.tar.gz"),
        .html_url = try alloc.dupe(u8, "https://example.com/releases/v2.0.0"),
    };

    var app = try tui.init(alloc, .{
        .app = .{ .name = "jcloud client", .version = client.VERSION },
        .io = io,
        .backend = .{ .memory = .{ .width = 110, .height = 38 } },
    });
    defer app.deinit();
    try app.draw(&state, render);
    const snap = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap, "Update available") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap, "Yes — Update") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap, "v2.0.0") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap, "jcloud-client-linux-x86_64.tar.gz") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap, "Skip") != null);
}

test "login screen offers show and wipe master key buttons" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var state = State{
        .alloc = alloc,
        .io = io,
        .user_input = tui.TextInputState.init(alloc),
        .otp_input = tui.TextInputState.init(alloc),
        .master_input = tui.TextInputState.init(alloc),
        .create_user_input = tui.TextInputState.init(alloc),
        .create_code_input = tui.TextInputState.init(alloc),
        .up_path_input = tui.TextInputState.init(alloc),
        .up_name_input = tui.TextInputState.init(alloc),
        .down_path_input = tui.TextInputState.init(alloc),
        .del_user_input = tui.TextInputState.init(alloc),
        .del_otp_input = tui.TextInputState.init(alloc),
        .share_acct_input = tui.TextInputState.init(alloc),
        .share_expiry_input = tui.TextInputState.init(alloc),
    };
    defer state.deinit();
    state.mode = .login;
    state.needs_master = false;

    var app = try tui.init(alloc, .{
        .app = .{ .name = "jcloud client", .version = client.VERSION },
        .io = io,
        .backend = .{ .memory = .{ .width = 110, .height = 38 } },
    });
    defer app.deinit();

    try app.draw(&state, render);
    const snap = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap, "Show master key") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap, "Wipe master key") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap, "saved encrypted on this device") != null);

    const fake_key = "11111111111111111111111111111111111111111111";
    state.master_key_revealed = try alloc.dupe(u8, fake_key);
    try app.draw(&state, render);
    const snap_revealed = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_revealed, "Hide master key") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_revealed, fake_key) != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_revealed, "keep secret") != null);
}

test "action buttons render on every screen and back/create buttons work" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var state = State{
        .alloc = alloc,
        .io = io,
        .user_input = tui.TextInputState.init(alloc),
        .otp_input = tui.TextInputState.init(alloc),
        .master_input = tui.TextInputState.init(alloc),
        .create_user_input = tui.TextInputState.init(alloc),
        .create_code_input = tui.TextInputState.init(alloc),
        .up_path_input = tui.TextInputState.init(alloc),
        .up_name_input = tui.TextInputState.init(alloc),
        .down_path_input = tui.TextInputState.init(alloc),
        .del_user_input = tui.TextInputState.init(alloc),
        .del_otp_input = tui.TextInputState.init(alloc),
        .share_acct_input = tui.TextInputState.init(alloc),
        .share_expiry_input = tui.TextInputState.init(alloc),
    };
    defer state.deinit();

    var app = try tui.init(alloc, .{
        .app = .{ .name = "jcloud client", .version = client.VERSION },
        .io = io,
        .backend = .{ .memory = .{ .width = 110, .height = 38 } },
    });
    defer app.deinit();

    const clickAt = struct {
        fn ev(rect: tui.Rect) tui.Event {
            return .{ .mouse = .{
                .kind = .down,
                .button = .left,
                .x = rect.x + rect.width / 2,
                .y = rect.y + rect.height / 2,
            } };
        }
    }.ev;

    // Login screen: Log in / Create account, and clicking Create account
    // enters the signup screen just like F2.
    state.mode = .login;
    state.needs_master = false;
    try app.draw(&state, render);
    const snap_login = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_login, "Log in (Enter)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_login, "Create account (F2)") != null);
    try std.testing.expect(state.login_submit_btn_rect.width > 0);
    _ = try onLoginEvent(&state, clickAt(state.login_create_btn_rect), &app);
    try std.testing.expectEqual(Mode.create, state.mode);

    // Create screen phases.
    state.create_phase = .username;
    try app.draw(&state, render);
    try std.testing.expect(std.mem.indexOf(u8, try app.snapshot(), "Continue (Enter)") != null);
    try std.testing.expect(state.create_secondary_btn_rect.width > 0);
    state.create_phase = .code;
    try app.draw(&state, render);
    try std.testing.expect(std.mem.indexOf(u8, try app.snapshot(), "Verify code (Enter)") != null);
    state.create_phase = .done;
    try app.draw(&state, render);
    try std.testing.expect(std.mem.indexOf(u8, try app.snapshot(), "Continue to files (Enter)") != null);

    // Upload screen and its Back button (no OS picker in the test
    // environment, so the absolute-path fallback is shown).
    state.mode = .upload;
    state.upload_focus = .path;
    state.picker_detected = true;
    state.picker_backend = .none;
    try app.draw(&state, render);
    const snap_upload = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_upload, "Upload (Enter)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_upload, "No system file browser") != null);
    try std.testing.expect(state.upload_browse_btn_rect.width == 0);
    try std.testing.expect(state.upload_back_btn_rect.width > 0);
    // Tab skips Browse... and cycles the two text fields when there is no
    // OS file browser.
    _ = try onUploadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(UploadFocus.remote_name, state.upload_focus);
    _ = try onUploadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(UploadFocus.path, state.upload_focus);
    _ = try onUploadEvent(&state, clickAt(state.upload_back_btn_rect));
    try std.testing.expectEqual(Mode.files, state.mode);

    // Download screen and its Back button.
    state.mode = .download;
    state.download_focus = .path;
    try app.draw(&state, render);
    const snap_download = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_download, "Download (Enter)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_download, "No system file browser") != null);
    try std.testing.expect(state.download_browse_btn_rect.width == 0);
    try std.testing.expect(state.download_back_btn_rect.width > 0);
    // With no picker, Tab stays on the absolute-path field.
    state.download_focus = .browse;
    _ = try onDownloadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(DownloadFocus.path, state.download_focus);
    _ = try onDownloadEvent(&state, clickAt(state.download_back_btn_rect));
    try std.testing.expectEqual(Mode.files, state.mode);

    // With an OS picker available, both screens expose a Browse... button
    // and Tab can focus it.
    state.picker_backend = .zenity;
    state.mode = .upload;
    state.upload_focus = .path;
    try app.draw(&state, render);
    const snap_upload_picker = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_upload_picker, "Browse...") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_upload_picker, "System file browser") != null);
    try std.testing.expect(state.upload_browse_btn_rect.width > 0);
    _ = try onUploadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(UploadFocus.remote_name, state.upload_focus);
    _ = try onUploadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(UploadFocus.browse, state.upload_focus);
    _ = try onUploadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(UploadFocus.path, state.upload_focus);

    state.mode = .download;
    state.download_focus = .path;
    try app.draw(&state, render);
    const snap_download_picker = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_download_picker, "Browse...") != null);
    try std.testing.expect(state.download_browse_btn_rect.width > 0);
    _ = try onDownloadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(DownloadFocus.browse, state.download_focus);
    _ = try onDownloadEvent(&state, .{ .key = .{ .code = .tab } });
    try std.testing.expectEqual(DownloadFocus.path, state.download_focus);

    // Delete-account screen and its Back button.
    state.mode = .delete_account;
    try app.draw(&state, render);
    const snap_delete = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_delete, "Delete account (Enter)") != null);
    try std.testing.expect(state.delete_back_btn_rect.width > 0);
    _ = try onDeleteAccountEvent(&state, clickAt(state.delete_back_btn_rect));
    try std.testing.expectEqual(Mode.files, state.mode);

    // Share screen and its Back button.
    state.mode = .share;
    try app.draw(&state, render);
    const snap_share = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_share, "Share (Enter)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_share, "Revoke selected (x)") != null);
    try std.testing.expect(state.share_back_btn_rect.width > 0);
    _ = try onShareEvent(&state, clickAt(state.share_back_btn_rect));
    try std.testing.expectEqual(Mode.files, state.mode);

    // Files toolbar buttons.
    state.mode = .files;
    try app.draw(&state, render);
    const snap_files = try app.snapshot();
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Refresh (r)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Upload (u)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Download (d)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Share (s)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Delete (x)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Delete account (D)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Log out (l)") != null);
    try std.testing.expect(std.mem.indexOf(u8, snap_files, "Quit (q)") != null);
    // Download with no selection reports the same message as the 'd' key.
    _ = try onFilesEvent(&state, clickAt(state.files_download_btn_rect), &app);
    try std.testing.expect(state.message != null);
    try std.testing.expect(std.mem.indexOf(u8, state.message.?, "No file selected") != null);
}
