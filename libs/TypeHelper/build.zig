const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Two separate packages (modules) from this one library:
    //
    //   "IsItA"       — boolean validators: `IsItA.emailAddr(s)`, …
    //   "DecodeType"  — splitters: `DecodeType.emailAddr(s)` returns a
    //                   struct with the local part, domain, and so on.
    //
    // Consumers wire both into their executable (see README.md), or
    // either one on its own. DecodeType validates with IsItA, so its
    // module is wired to depend on the IsItA module here — that is
    // carried along automatically when a consumer takes the
    // "DecodeType" module from this package.
    const mod = b.addModule("IsItA", .{
        .root_source_file = b.path("src/IsItA.zig"),
        .target = target,
    });
    const decode_mod = b.addModule("DecodeType", .{
        .root_source_file = b.path("src/DecodeType.zig"),
        .target = target,
    });
    decode_mod.addImport("IsItA", mod);

    // `zig build test` — runs the test blocks in both modules.
    const test_step = b.step("test", "Run tests");

    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    test_step.dependOn(&b.addRunArtifact(mod_tests).step);

    const decode_tests = b.addTest(.{
        .root_module = decode_mod,
    });
    test_step.dependOn(&b.addRunArtifact(decode_tests).step);

    // `zig build example` — builds and runs the demo program in
    // examples/main.zig. It is not installed by the default step.
    const example = b.addExecutable(.{
        .name = "isita-example",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "IsItA", .module = mod },
                .{ .name = "DecodeType", .module = decode_mod },
            },
        }),
    });
    const run_example = b.addRunArtifact(example);
    const example_step = b.step("example", "Run the example program");
    example_step.dependOn(&run_example.step);
}
