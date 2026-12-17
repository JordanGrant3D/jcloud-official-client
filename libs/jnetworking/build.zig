const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Library module: consumers do `@import("jnet")`.
    const mod = b.addModule("jnet", .{
        .root_source_file = b.path("src/jnet.zig"),
        .target = target,
    });

    // Demo executable (`zig build run`): self-contained loopback demo.
    const demo = b.addExecutable(.{
        .name = "jnet-demo",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "jnet", .module = mod }},
        }),
    });
    b.installArtifact(demo);
    const run_step = b.step("run", "Run the loopback demo");
    const run_demo = b.addRunArtifact(demo);
    run_step.dependOn(&run_demo.step);
    run_demo.step.dependOn(b.getInstallStep());
    run_demo.addPassthruArgs();

    // Examples.
    const example_names = [_]struct { name: []const u8, file: []const u8 }{
        .{ .name = "echo-server", .file = "examples/echo_server.zig" },
        .{ .name = "echo-client", .file = "examples/echo_client.zig" },
        .{ .name = "file-server", .file = "examples/file_server.zig" },
        .{ .name = "file-client", .file = "examples/file_client.zig" },
    };
    var example_exes: [example_names.len]*std.Build.Step.Compile = undefined;
    for (example_names, &example_exes) |ex, *slot| {
        const exe = b.addExecutable(.{
            .name = ex.name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(ex.file),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "jnet", .module = mod }},
            }),
        });
        b.installArtifact(exe);
        slot.* = exe;
        const run_ex = b.addRunArtifact(exe);
        const step_name = b.fmt("run-{s}", .{ex.name});
        const step = b.step(step_name, b.fmt("Run {s}", .{ex.name}));
        step.dependOn(&run_ex.step);
        run_ex.step.dependOn(b.getInstallStep());
        run_ex.addPassthruArgs();
    }

    // Tests: library + demo + examples all compile and run.
    const test_step = b.step("test", "Run all tests");
    const lib_tests = b.addTest(.{ .root_module = mod });
    test_step.dependOn(&b.addRunArtifact(lib_tests).step);
    const demo_tests = b.addTest(.{ .root_module = demo.root_module });
    test_step.dependOn(&b.addRunArtifact(demo_tests).step);
    for (example_exes) |exe| {
        const t = b.addTest(.{ .root_module = exe.root_module });
        test_step.dependOn(&b.addRunArtifact(t).step);
    }
}
