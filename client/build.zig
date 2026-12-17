const std = @import("std");

fn createImports(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) []const std.Build.Module.Import {
    const dep_jn = b.dependency("jnetworking", .{
        .target = target,
        .optimize = optimize,
    });
    const dep_jp = b.dependency("jprotocol", .{
        .target = target,
        .optimize = optimize,
    });
    const dep_jqueue = b.dependency("jqueue", .{
        .target = target,
        .optimize = optimize,
    });
    const dep_jvalidate = b.dependency("jvalidate", .{
        .target = target,
        .optimize = optimize,
    });
    const dep_typehelper = b.dependency("IsItA", .{
        .target = target,
        .optimize = optimize,
    });
    const dep_jtotp = b.dependency("jtotp", .{
        .target = target,
        .optimize = optimize,
    });
    const dep_tui = b.dependency("tui", .{
        .target = target,
        .optimize = optimize,
    });

    const imports = b.allocator.alloc(std.Build.Module.Import, 7) catch @panic("OOM");

    imports[0] = .{ .name = "jnet", .module = dep_jn.module("jnet") };
    imports[1] = .{ .name = "jprotocol", .module = dep_jp.module("jprotocol") };
    imports[2] = .{ .name = "jqueue", .module = dep_jqueue.module("jqueue") };
    imports[3] = .{ .name = "jvalidate", .module = dep_jvalidate.module("jvalidate") };
    imports[4] = .{ .name = "IsItA", .module = dep_typehelper.module("IsItA") };
    imports[5] = .{ .name = "jtotp", .module = dep_jtotp.module("jtotp") };
    imports[6] = .{ .name = "tui", .module = dep_tui.module("tui") };

    return imports;
}

fn createClientModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = createImports(b, target, optimize),
        .link_libc = true,
    });
}

fn createClient(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    return b.addExecutable(.{
        .name = name,
        .root_module = createClientModule(b, target, optimize),
    });
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // ---------------------------------------------------------
    // Normal build (current host / selected target)
    // ---------------------------------------------------------

    const exe = createClient(b, "client", target, optimize);
    b.installArtifact(exe);

    // ---------------------------------------------------------
    // Run
    // ---------------------------------------------------------

    const run_step = b.step("run", "Run the client");
    const run_cmd = b.addRunArtifact(exe);

    run_step.dependOn(&run_cmd.step);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    // ---------------------------------------------------------
    // Release builds
    // ---------------------------------------------------------

    const release_step = b.step(
        "release",
        "Build all supported release binaries",
    );

    // macOS Intel
    const macos_intel_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .macos,
    });

    const macos_intel = createClient(
        b,
        "client-macos-intel",
        macos_intel_target,
        optimize,
    );

    const install_macos_intel = b.addInstallArtifact(
        macos_intel,
        .{},
    );

    release_step.dependOn(&install_macos_intel.step);

    // macOS Apple Silicon
    const macos_arm_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .macos,
    });

    const macos_arm = createClient(
        b,
        "client-macos-arm64",
        macos_arm_target,
        optimize,
    );

    const install_macos_arm = b.addInstallArtifact(
        macos_arm,
        .{},
    );

    release_step.dependOn(&install_macos_arm.step);

    // Linux Intel / AMD64
    const linux_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .linux,
        .abi = .musl,
    });

    const linux = createClient(
        b,
        "client-linux-x86_64",
        linux_target,
        optimize,
    );

    const install_linux = b.addInstallArtifact(
        linux,
        .{},
    );

    release_step.dependOn(&install_linux.step);

    // ---------------------------------------------------------
    // Unit tests (current host / selected target)
    // ---------------------------------------------------------

    const test_step = b.step("test", "Run unit tests");

    const imports = createImports(b, target, optimize);

    const unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = imports,
            .link_libc = true,
        }),
    });

    test_step.dependOn(&b.addRunArtifact(unit).step);

    const core_unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/client.zig"),
            .target = target,
            .optimize = optimize,
            .imports = imports,
            .link_libc = true,
        }),
    });

    test_step.dependOn(&b.addRunArtifact(core_unit).step);

    const tui_unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/client_tui.zig"),
            .target = target,
            .optimize = optimize,
            .imports = imports,
            .link_libc = true,
        }),
    });

    test_step.dependOn(&b.addRunArtifact(tui_unit).step);
}
