//! Minimal QR Code encoder (byte mode, error-correction level L) and
//! terminal renderer — no external tools or libraries.
//!
//! The client only needs to encode short otpauth URIs for display in
//! the terminal, so this implements versions 1 through 10 (up to 274
//! data bytes). The output matches the shape of `qrencode -t UTF8`:
//! a four-module quiet zone and two module rows per text line using
//! the half-block characters ▀ ▄ █ and a space.

const std = @import("std");

pub const Error = error{ DataTooLong, OutOfMemory };

const max_version = 10;
const max_size = 17 + 4 * max_version; // 57 modules for version 10
const quiet_zone = 4;

/// Total codewords (data + error correction) per version.
const total_codewords = [_]u16{
    0,   26,  44,  70,  100, 134,
    172, 196, 242, 292, 346,
};

/// Error-correction codewords per block, level L.
const ec_codewords = [_]u8{
    0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18,
};

/// Number of error-correction blocks, level L.
const block_count = [_]u8{
    0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4,
};

/// Alignment-pattern centre coordinates per version (empty for v1).
const alignment = [max_version + 1][]const u8{
    &.{},        &.{},            &.{ 6, 18 },     &.{ 6, 22 },     &.{ 6, 26 },     &.{ 6, 30 },
    &.{ 6, 34 }, &.{ 6, 22, 38 }, &.{ 6, 24, 42 }, &.{ 6, 26, 46 }, &.{ 6, 28, 50 },
};

fn dataCodewords(version: usize) usize {
    return total_codewords[version] - @as(usize, ec_codewords[version]) * block_count[version];
}

const Matrix = struct {
    version: usize,
    size: usize,
    modules: [max_size][max_size]bool = undefined,
    is_function: [max_size][max_size]bool = undefined,

    fn init(version: usize) Matrix {
        var q: Matrix = .{
            .version = version,
            .size = 17 + 4 * version,
        };
        @memset(std.mem.asBytes(&q.modules), 0);
        @memset(std.mem.asBytes(&q.is_function), 0);
        return q;
    }

    fn setFunction(self: *Matrix, x: usize, y: usize, dark: bool) void {
        self.modules[y][x] = dark;
        self.is_function[y][x] = true;
    }

    fn drawFunctionPatterns(self: *Matrix) void {
        // Timing patterns.
        for (0..self.size) |i| {
            self.setFunction(6, i, i % 2 == 0);
            self.setFunction(i, 6, i % 2 == 0);
        }

        // Finder patterns plus their light separators.
        self.drawFinder(3, 3);
        self.drawFinder(self.size - 4, 3);
        self.drawFinder(3, self.size - 4);

        // Alignment patterns, skipping the three finder corners.
        const centres = alignment[self.version];
        for (centres, 0..) |cy, i| {
            for (centres, 0..) |cx, j| {
                if ((i == 0 and j == 0) or
                    (i == 0 and j == centres.len - 1) or
                    (i == centres.len - 1 and j == 0)) continue;
                self.drawAlignment(cx, cy);
            }
        }

        // Reserve the format/version areas (real bits are drawn after
        // masking) and the always-dark module.
        self.drawFormatBits(0);
        self.drawVersion();
    }

    fn drawFinder(self: *Matrix, cx: usize, cy: usize) void {
        var dy: isize = -4;
        while (dy <= 4) : (dy += 1) {
            var dx: isize = -4;
            while (dx <= 4) : (dx += 1) {
                const x = @as(isize, @intCast(cx)) + dx;
                const y = @as(isize, @intCast(cy)) + dy;
                if (x < 0 or y < 0 or x >= self.size or y >= self.size) continue;
                const dist = @max(@abs(dx), @abs(dy));
                self.setFunction(@intCast(x), @intCast(y), dist != 2 and dist != 4);
            }
        }
    }

    fn drawAlignment(self: *Matrix, cx: usize, cy: usize) void {
        var dy: isize = -2;
        while (dy <= 2) : (dy += 1) {
            var dx: isize = -2;
            while (dx <= 2) : (dx += 1) {
                const dist = @max(@abs(dx), @abs(dy));
                self.setFunction(
                    @intCast(@as(isize, @intCast(cx)) + dx),
                    @intCast(@as(isize, @intCast(cy)) + dy),
                    dist != 1,
                );
            }
        }
    }

    fn drawFormatBits(self: *Matrix, mask: u3) void {
        // Level L is 01; the 15-bit word is BCH(15,5) XOR 0x5412.
        const data: u32 = (@as(u32, 1) << 3) | mask;
        var rem: u32 = data;
        for (0..10) |_| rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        const bits: u32 = ((data << 10) | rem) ^ 0x5412;

        const size = self.size;
        for (0..6) |i| self.setFunction(8, i, bitAt(bits, i));
        self.setFunction(8, 7, bitAt(bits, 6));
        self.setFunction(8, 8, bitAt(bits, 7));
        self.setFunction(7, 8, bitAt(bits, 8));
        for (9..15) |i| self.setFunction(14 - i, 8, bitAt(bits, i));

        for (0..8) |i| self.setFunction(size - 1 - i, 8, bitAt(bits, i));
        for (8..15) |i| self.setFunction(8, size - 15 + i, bitAt(bits, i));

        // Dark module, always set.
        self.setFunction(8, size - 8, true);
    }

    fn drawVersion(self: *Matrix) void {
        if (self.version < 7) return;
        var rem: u32 = @intCast(self.version);
        for (0..12) |_| rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        const bits: u32 = (@as(u32, @intCast(self.version)) << 12) | rem;
        for (0..18) |i| {
            const dark = bitAt(bits, i);
            const a = self.size - 11 + i % 3;
            const b = i / 3;
            self.setFunction(a, b, dark);
            self.setFunction(b, a, dark);
        }
    }

    fn drawCodewords(self: *Matrix, data: []const u8) void {
        var i: usize = 0;
        var right: isize = @intCast(self.size - 1);
        while (right >= 1) : (right -= 2) {
            if (right == 6) right = 5;
            var vert: usize = 0;
            while (vert < self.size) : (vert += 1) {
                var j: usize = 0;
                while (j < 2) : (j += 1) {
                    const x: usize = @intCast(right - @as(isize, @intCast(j)));
                    const upward = ((@as(usize, @intCast(right)) + 1) & 2) == 0;
                    const y = if (upward) self.size - 1 - vert else vert;
                    if (!self.is_function[y][x] and i < data.len * 8) {
                        const bit = (data[i >> 3] >> @intCast(7 - (i & 7))) & 1;
                        self.modules[y][x] = bit != 0;
                        i += 1;
                    }
                }
            }
        }
    }

    fn applyMask(self: *Matrix, mask: u3) void {
        for (0..self.size) |y| {
            for (0..self.size) |x| {
                if (self.is_function[y][x]) continue;
                const invert = switch (mask) {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => (x * y) % 2 + (x * y) % 3 == 0,
                    6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
                    7 => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
                };
                if (invert) self.modules[y][x] = !self.modules[y][x];
            }
        }
    }

    fn penalty(self: *const Matrix) usize {
        var score: usize = 0;
        const size = self.size;

        // Rule 1: runs of five or more equal modules in a row/column.
        for (0..size) |a| {
            var run_row: usize = 1;
            var run_col: usize = 1;
            for (1..size) |b| {
                if (self.modules[a][b] == self.modules[a][b - 1]) {
                    run_row += 1;
                } else {
                    if (run_row >= 5) score += 3 + (run_row - 5);
                    run_row = 1;
                }
                if (self.modules[b][a] == self.modules[b - 1][a]) {
                    run_col += 1;
                } else {
                    if (run_col >= 5) score += 3 + (run_col - 5);
                    run_col = 1;
                }
            }
            if (run_row >= 5) score += 3 + (run_row - 5);
            if (run_col >= 5) score += 3 + (run_col - 5);
        }

        // Rule 2: 2x2 blocks of one colour.
        for (0..size - 1) |y| {
            for (0..size - 1) |x| {
                const c = self.modules[y][x];
                if (c == self.modules[y][x + 1] and
                    c == self.modules[y + 1][x] and
                    c == self.modules[y + 1][x + 1]) score += 3;
            }
        }

        // Rule 3: finder-like 1011101 with four light modules on a side.
        for (0..size) |a| {
            for (0..size - 6) |b| {
                if (self.isFinderLikeRow(a, b)) score += 40;
                if (self.isFinderLikeCol(a, b)) score += 40;
            }
        }

        // Rule 4: deviation from 50% dark modules, in 5% steps.
        var dark: usize = 0;
        for (0..size) |y| {
            for (0..size) |x| dark += @intFromBool(self.modules[y][x]);
        }
        const total = size * size;
        const dark_i: i64 = @intCast(dark);
        const total_i: i64 = @intCast(total);
        const diff: u64 = @abs(dark_i * 20 - total_i * 10);
        const total_u: u64 = @intCast(total);
        const k = @divTrunc(diff + total_u - 1, total_u) - 1;
        if (k > 0) score += @as(usize, @intCast(k)) * 10;

        return score;
    }

    fn isFinderLikeRow(self: *const Matrix, y: usize, x: usize) bool {
        if (!self.modules[y][x] or self.modules[y][x + 1] or
            !self.modules[y][x + 2] or !self.modules[y][x + 3] or
            !self.modules[y][x + 4] or self.modules[y][x + 5] or
            !self.modules[y][x + 6]) return false;
        const before_ok = x < 4 or self.rowLight(y, x - 4, x);
        const after_ok = x + 11 > self.size or self.rowLight(y, x + 7, x + 11);
        return before_ok or after_ok;
    }

    fn isFinderLikeCol(self: *const Matrix, x: usize, y: usize) bool {
        if (!self.modules[y][x] or self.modules[y + 1][x] or
            !self.modules[y + 2][x] or !self.modules[y + 3][x] or
            !self.modules[y + 4][x] or self.modules[y + 5][x] or
            !self.modules[y + 6][x]) return false;
        const before_ok = y < 4 or self.colLight(x, y - 4, y);
        const after_ok = y + 11 > self.size or self.colLight(x, y + 7, y + 11);
        return before_ok or after_ok;
    }

    fn rowLight(self: *const Matrix, y: usize, from: usize, to: usize) bool {
        for (from..to) |x| {
            if (self.modules[y][x]) return false;
        }
        return true;
    }

    fn colLight(self: *const Matrix, x: usize, from: usize, to: usize) bool {
        for (from..to) |y| {
            if (self.modules[y][x]) return false;
        }
        return true;
    }
};

fn bitAt(bits: u32, i: usize) bool {
    return (bits >> @intCast(i)) & 1 != 0;
}

const BitWriter = struct {
    data: []u8,
    bitpos: usize = 0,

    fn append(self: *BitWriter, value: u32, count: u6) void {
        var i: u6 = count;
        while (i > 0) {
            i -= 1;
            const bit = (value >> @as(u5, @intCast(i))) & 1;
            if (bit != 0) {
                self.data[self.bitpos >> 3] |= @as(u8, 1) << @intCast(7 - (self.bitpos & 7));
            }
            self.bitpos += 1;
        }
    }
};

/// Reed-Solomon multiply in GF(2^8) with the QR polynomial 0x11D.
fn gfMul(x: u8, y: u8) u8 {
    var z: u16 = 0;
    var i: u4 = 8;
    while (i > 0) {
        i -= 1;
        z = ((z << 1) ^ ((z >> 7) * 0x11D)) & 0xFF;
        z ^= @as(u16, (y >> @intCast(i)) & 1) * x;
    }
    return @intCast(z);
}

/// Remainder of `data` divided by the generator polynomial of degree
/// `ec_len`, written into `out` (which must be exactly `ec_len`).
fn rsRemainder(data: []const u8, out: []u8) void {
    const ec_len = out.len;
    var divisor: [68]u8 = @splat(0);
    divisor[ec_len - 1] = 1;
    var root: u8 = 1;
    for (0..ec_len) |_| {
        for (0..ec_len) |j| {
            divisor[j] = gfMul(divisor[j], root);
            if (j + 1 < ec_len) divisor[j] ^= divisor[j + 1];
        }
        root = gfMul(root, 2);
    }

    @memset(out, 0);
    for (data) |b| {
        const factor = b ^ out[0];
        std.mem.copyForwards(u8, out[0 .. ec_len - 1], out[1..ec_len]);
        out[ec_len - 1] = 0;
        for (0..ec_len) |i| out[i] ^= gfMul(divisor[i], factor);
    }
}

fn buildCodewords(allocator: std.mem.Allocator, version: usize, text: []const u8) ![]u8 {
    const data_len = dataCodewords(version);
    const data = try allocator.alloc(u8, data_len);
    defer allocator.free(data);
    @memset(data, 0);

    var bw: BitWriter = .{ .data = data };
    const count_bits: u6 = if (version <= 9) 8 else 16;
    bw.append(0b0100, 4); // byte mode
    bw.append(@intCast(text.len), count_bits);
    for (text) |byte| bw.append(byte, 8);

    // Terminator (up to four zero bits), then byte alignment.
    const terminator = @min(@as(usize, 4), data.len * 8 - bw.bitpos);
    bw.bitpos += terminator;
    bw.bitpos = (bw.bitpos + 7) & ~@as(usize, 7);

    // Pad with alternating 0xEC/0x11 codewords.
    var pad_byte: u8 = 0xEC;
    while (bw.bitpos < data.len * 8) : (bw.bitpos += 8) {
        data[bw.bitpos >> 3] = pad_byte;
        pad_byte = if (pad_byte == 0xEC) 0x11 else 0xEC;
    }

    // Split into blocks, compute parity, then interleave.
    var blocks_data: [4][128]u8 = undefined;
    var blocks_ec: [4][36]u8 = undefined;
    var block_data_len: [4]usize = undefined;

    const blocks = @as(usize, block_count[version]);
    const ec_len = @as(usize, ec_codewords[version]);
    const raw = @as(usize, total_codewords[version]);
    const short_blocks = blocks - raw % blocks;
    const short_len = raw / blocks;

    var src: usize = 0;
    var b: usize = 0;
    while (b < blocks) : (b += 1) {
        const len = short_len - ec_len + @intFromBool(b >= short_blocks);
        block_data_len[b] = len;
        @memcpy(blocks_data[b][0..len], data[src .. src + len]);
        src += len;
        rsRemainder(blocks_data[b][0..len], blocks_ec[b][0..ec_len]);
    }

    const result = try allocator.alloc(u8, raw);
    errdefer allocator.free(result);
    var out: usize = 0;
    const max_data_len = short_len - ec_len + 1;
    for (0..max_data_len) |i| {
        b = 0;
        while (b < blocks) : (b += 1) {
            if (i < block_data_len[b]) {
                result[out] = blocks_data[b][i];
                out += 1;
            }
        }
    }
    for (0..ec_len) |i| {
        b = 0;
        while (b < blocks) : (b += 1) {
            result[out] = blocks_ec[b][i];
            out += 1;
        }
    }
    std.debug.assert(out == raw);
    return result;
}

fn chooseVersion(text: []const u8) ?usize {
    for (1..max_version + 1) |version| {
        const count_bits: usize = if (version <= 9) 8 else 16;
        const needed = 4 + count_bits + 8 * text.len;
        if (needed <= dataCodewords(version) * 8) return version;
    }
    return null;
}

const Encoded = struct {
    version: usize,
    size: usize,
    modules: [max_size][max_size]bool,
};

/// Encode `text` (byte mode) and pick the lowest-penalty mask.
pub fn encode(text: []const u8) Error!Encoded {
    const version = chooseVersion(text) orelse return error.DataTooLong;
    const codewords = try buildCodewords(std.heap.page_allocator, version, text);
    defer std.heap.page_allocator.free(codewords);

    var best: ?Matrix = null;
    var best_penalty: usize = std.math.maxInt(usize);
    for (0..8) |m| {
        var q = Matrix.init(version);
        q.drawFunctionPatterns();
        q.drawCodewords(codewords);
        q.applyMask(@intCast(m));
        q.drawFormatBits(@intCast(m));
        q.drawVersion();
        const p = q.penalty();
        if (p < best_penalty) {
            best_penalty = p;
            best = q;
        }
    }

    const q = best orelse unreachable;
    return .{ .version = version, .size = q.size, .modules = q.modules };
}

/// Render `text` as terminal QR text: one UTF-8 half-block line per
/// two module rows, with a four-module quiet zone. The returned
/// buffer has no trailing newline.
pub fn render(allocator: std.mem.Allocator, text: []const u8) Error![]u8 {
    const encoded = try encode(text);
    const size = encoded.size;
    const width = size + 2 * quiet_zone;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var y: usize = 0;
    while (y < width) : (y += 2) {
        for (0..width) |x| {
            const top = module(encoded, x, y);
            const bottom = if (y + 1 < width) module(encoded, x, y + 1) else false;
            const glyph: []const u8 = if (top and bottom)
                "█"
            else if (top)
                "▀"
            else if (bottom)
                "▄"
            else
                " ";
            try out.appendSlice(allocator, glyph);
        }
        if (y + 2 < width) try out.append(allocator, '\n');
    }

    return out.toOwnedSlice(allocator);
}

fn module(encoded: Encoded, x: usize, y: usize) bool {
    if (x < quiet_zone or y < quiet_zone) return false;
    const mx = x - quiet_zone;
    const my = y - quiet_zone;
    if (mx >= encoded.size or my >= encoded.size) return false;
    return encoded.modules[my][mx];
}

test "renders a known payload with a quiet zone" {
    const alloc = std.testing.allocator;
    const text = try render(alloc, "HELLO WORLD");
    defer alloc.free(text);
    // Version 1 (21 modules) plus 4 on each side = 29 cells wide.
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        lines += 1;
        // Every line is 29 codepoints (29 ASCII spaces or 3-byte
        // block characters).
        var width: usize = 0;
        var i: usize = 0;
        while (i < line.len) : (width += 1) {
            const len = std.unicode.utf8ByteSequenceLength(line[i]) catch return error.TestUnexpectedResult;
            i += len;
        }
        try std.testing.expectEqual(@as(usize, 29), width);
    }
    try std.testing.expectEqual(@as(usize, 15), lines);
}

test "longer payload upgrades the version" {
    const alloc = std.testing.allocator;
    const uri = "otpauth://totp/jcloud:some-user-name?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=jcloud&algorithm=SHA1&digits=6&period=30";
    const text = try render(alloc, uri);
    defer alloc.free(text);
    try std.testing.expect(text.len > 0);
    // Must be scannable width for version >= 3.
    var width: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    const line = it.next().?;
    var i: usize = 0;
    while (i < line.len) : (width += 1) {
        const len = std.unicode.utf8ByteSequenceLength(line[i]) catch return error.TestUnexpectedResult;
        i += len;
    }
    try std.testing.expect(width > 29);
}

test "payload too long is refused" {
    const alloc = std.testing.allocator;
    var long: [300]u8 = @splat('x');
    try std.testing.expectError(error.DataTooLong, render(alloc, &long));
}

test "GF multiplication matches known values" {
    try std.testing.expectEqual(@as(u8, 1), gfMul(1, 1));
    try std.testing.expectEqual(@as(u8, 0x02), gfMul(0x02, 1));
    try std.testing.expectEqual(@as(u8, 0x04), gfMul(0x02, 0x02));
    try std.testing.expectEqual(@as(u8, 0x10), gfMul(0x10, 1));
    try std.testing.expectEqual(@as(u8, 0), gfMul(0, 0xAB));
    // 0x80 * 2 overflows the byte; QR's 0x11D reduces it to 0x1D.
    try std.testing.expectEqual(@as(u8, 0x1D), gfMul(0x80, 0x02));
    try std.testing.expectEqual(@as(u8, 0x1D), gfMul(0x02, 0x80));
}
