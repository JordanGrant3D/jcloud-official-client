const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const dep_th = b.dependency("IsItA", .{
        .target = target,
        .optimize = optimize,
    });

    const mod = b.addModule("jvalidate", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "IsItA", .module = dep_th.module("IsItA") },
            .{ .name = "DecodeType", .module = dep_th.module("DecodeType") },
        },
    });

    const test_step = b.step("test", "Run unit tests");
    const unit = b.addTest(.{ .root_module = mod });
    test_step.dependOn(&b.addRunArtifact(unit).step);
}
