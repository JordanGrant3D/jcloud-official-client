//! jqueue — a bounded, blocking, thread-safe queue for any item type.
//!
//! The motivating shape: a reader thread owns a blocking receive
//! (e.g. a socket) and hands complete items to a consumer thread
//! whose logic is not blocking — it interleaves several sources and
//! enforces deadlines with timed pops. `Queue(T, capacity)` is that
//! hand-off: producers block in `put` while the queue is full,
//! consumers wait in `popWait` up to a timeout, and `finish`/`close`
//! shut the queue down cleanly.
//!
//! Ownership: items are caller-owned. `put` takes ownership only on
//! success — when it returns false (queue closed) the caller still
//! owns the item. A successful `popWait` transfers ownership to the
//! consumer. `drainFree` disposes of whatever is still queued at
//! teardown; for `[]u8` items it frees them with the allocator you
//! pass (other item types cannot be freed generically and are left
//! to the caller).
//!
//! `PacketQueue` is the `Queue([]u8, 8)` specialisation the jcloud
//! client and server use for whole packets.

const std = @import("std");

/// A bounded blocking queue of `T` with room for `capacity` items.
pub fn Queue(comptime T: type, comptime capacity: usize) type {
    if (capacity == 0) @compileError("jqueue.Queue capacity must be at least 1");
    return struct {
        const Self = @This();

        mutex: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        slots: [capacity]?T = @splat(null),
        head: usize = 0,
        count: usize = 0,
        producer_done: bool = false,
        closed: bool = false,

        pub const PopResult = union(enum) { item: T, timeout, eof };

        /// Block until there is room (or the queue is closed).
        /// Returns false when closed — the caller still owns `item`.
        pub fn put(self: *Self, io: std.Io, item: T) bool {
            self.mutex.lock(io) catch {};
            defer self.mutex.unlock(io);
            while (self.count == capacity and !self.closed) {
                self.cond.waitUncancelable(io, &self.mutex);
            }
            if (self.closed) return false;
            self.slots[(self.head + self.count) % capacity] = item;
            self.count += 1;
            self.cond.signal(io);
            return true;
        }

        /// Mark end-of-stream: no more items will arrive; consumers
        /// see `.eof` once the queue has drained.
        pub fn finish(self: *Self, io: std.Io) void {
            self.mutex.lock(io) catch {};
            defer self.mutex.unlock(io);
            self.producer_done = true;
            self.cond.broadcast(io);
        }

        /// Tear down: wake a blocked producer (its `put` returns
        /// false) and any waiting consumer.
        pub fn close(self: *Self, io: std.Io) void {
            self.mutex.lock(io) catch {};
            defer self.mutex.unlock(io);
            self.closed = true;
            self.cond.broadcast(io);
        }

        pub fn hasData(self: *Self, io: std.Io) bool {
            self.mutex.lock(io) catch return false;
            defer self.mutex.unlock(io);
            return self.count > 0;
        }

        /// Pop one item, waiting at most `timeout_ms` (0 = try once).
        pub fn popWait(self: *Self, io: std.Io, timeout_ms: i64) PopResult {
            self.mutex.lock(io) catch return .eof;
            defer self.mutex.unlock(io);
            const start_ms = std.Io.Clock.real.now(io).toMilliseconds();
            while (self.count == 0 and !self.producer_done and !self.closed) {
                if (timeout_ms <= 0) return .timeout;
                const remaining: i64 = timeout_ms - (std.Io.Clock.real.now(io).toMilliseconds() - start_ms);
                if (remaining <= 0) return .timeout;
                const dur: std.Io.Clock.Duration = .{
                    .raw = .{ .nanoseconds = @intCast(remaining * 1_000_000) },
                    .clock = .awake,
                };
                self.cond.waitTimeout(io, &self.mutex, .{ .duration = dur }) catch |e| {
                    if (e == error.Canceled) continue;
                    // error.Timeout: the loop re-checks the deadline above.
                };
            }
            if (self.count == 0) return .eof;
            const item = self.slots[self.head].?;
            self.slots[self.head] = null;
            self.head = (self.head + 1) % capacity;
            self.count -= 1;
            self.cond.signal(io);
            return .{ .item = item };
        }

        /// Dispose of every queued item (teardown path; producers
        /// already gone). For `[]u8` items, frees each with
        /// `allocator`; other types are simply dropped.
        pub fn drainFree(self: *Self, io: std.Io, allocator: std.mem.Allocator) void {
            self.mutex.lock(io) catch {};
            defer self.mutex.unlock(io);
            while (self.count > 0) {
                const item = self.slots[self.head].?;
                self.slots[self.head] = null;
                self.head = (self.head + 1) % capacity;
                self.count -= 1;
                if (comptime @TypeOf(item) == []u8) {
                    allocator.free(item);
                }
            }
        }
    };
}

/// The whole-packet queue the jcloud client/server use: bounded
/// blocking queue of owned `[]u8` packets, capacity 8.
pub const PacketQueue = Queue([]u8, 8);

test {
    std.testing.refAllDecls(@This());
}

test "packet queue: put/pop roundtrip, timeout, eof, close" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var q = PacketQueue{};

    // Empty + no wait -> timeout; finished -> eof.
    try std.testing.expect(q.popWait(io, 0) == .timeout);
    q.finish(io);
    try std.testing.expect(q.popWait(io, 0) == .eof);

    var q2 = PacketQueue{};
    const pkt = try alloc.dupe(u8, "hello");
    try std.testing.expect(q2.put(io, pkt));
    switch (q2.popWait(io, 0)) {
        .item => |p| {
            try std.testing.expectEqualStrings("hello", p);
            alloc.free(p);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!q2.hasData(io));

    // Closed queue rejects puts (caller keeps ownership).
    q2.close(io);
    const pkt2 = try alloc.dupe(u8, "late");
    try std.testing.expect(!q2.put(io, pkt2));
    alloc.free(pkt2);
}

test "generic queue: non-packet items, FIFO order, drainFree" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var q = Queue(u32, 2){};

    try std.testing.expect(q.put(io, 10));
    try std.testing.expect(q.put(io, 20));
    try std.testing.expect(q.hasData(io));
    switch (q.popWait(io, 0)) {
        .item => |v| try std.testing.expectEqual(@as(u32, 10), v),
        else => return error.TestUnexpectedResult,
    }
    switch (q.popWait(io, 0)) {
        .item => |v| try std.testing.expectEqual(@as(u32, 20), v),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!q.hasData(io));

    // drainFree drops queued non-slice items without touching the
    // allocator, and frees queued []u8 items with the given one.
    try std.testing.expect(q.put(io, 99));
    q.drainFree(io, alloc);
    try std.testing.expect(!q.hasData(io));

    var pq = PacketQueue{};
    try std.testing.expect(pq.put(io, try alloc.dupe(u8, "leftover")));
    pq.drainFree(io, alloc); // frees "leftover"; leaks would fail the test allocator
    try std.testing.expect(!pq.hasData(io));
}
