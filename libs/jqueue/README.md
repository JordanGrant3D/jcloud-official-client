# jqueue — bounded blocking queue for Zig

A thread-safe bounded queue of any item type, for the classic
hand-off where a reader thread owns a blocking receive (socket,
pipe, stdin) and a consumer thread must interleave sources and
enforce deadlines with timed pops.

* `Queue(T, capacity)` — producers block in `put` while full;
  consumers wait in `popWait` up to a timeout.
* `PacketQueue` — the `Queue([]u8, 8)` specialisation for whole
  packets (what the jcloud client/server use).
* `finish` signals end-of-stream (consumers see `.eof` once
  drained); `close` tears down (blocked producers wake and their
  `put` returns false — the caller still owns the item).
* `drainFree(io, allocator)` disposes of queued items at teardown
  (frees `[]u8` items with your allocator).

Items are always caller-owned: `put` takes ownership only on
success, a successful `popWait` transfers it to the consumer.

Requires Zig 0.17.1. No dependencies, no libc needed.

## Adding jqueue to your project

```zig
// build.zig.zon
.dependencies = .{ .jqueue = .{ .path = "../jqueue" } },
// build.zig
const dep = b.dependency("jqueue", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("jqueue", dep.module("jqueue"));
```

(Inside the jcloud repo the path is `../libs/jqueue`.)

## Usage

```zig
const std = @import("std");
const jqueue = @import("jqueue");

var q = jqueue.Queue(u32, 4){};

// Producer thread:
if (!q.put(io, 42)) { /* queue closed; caller still owns the item */ }
q.finish(io); // no more items; consumers see .eof after draining

// Consumer:
switch (q.popWait(io, 1000)) { // wait at most 1s
    .item => |v| std.debug.print("got {d}\n", .{v}),
    .timeout => {},            // deadline reached, queue still open
    .eof => {},                // finished and drained
}
```

## Tests

```
zig build test
```

## License

MIT (see LICENSE).
