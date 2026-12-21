const std = @import("std");

const Deps = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    jnetworking: *std.Build.Module,
    jprotocol: *std.Build.Module,
    jqueue: *std.Build.Module,
    jvalidate: *std.Build.Module,
    IsItA: *std.Build.Module,
    jtotp: *std.Build.Module,
    tui: *std.Build.Module,
};

fn createDeps(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) Deps {
    const opts = .{ .target = target, .optimize = optimize };
    return .{
        .target = target,
        .optimize = optimize,
        .jnetworking = b.dependency("jnetworking", opts).module("jnet"),
        .jprotocol = b.dependency("jprotocol", opts).module("jprotocol"),
        .jqueue = b.dependency("jqueue", opts).module("jqueue"),
        .jvalidate = b.dependency("jvalidate", opts).module("jvalidate"),
        .IsItA = b.dependency("IsItA", opts).module("IsItA"),
        .jtotp = b.dependency("jtotp", opts).module("jtotp"),
        .tui = b.dependency("tui", opts).module("tui"),
    };
}

/// Ultralight C API binding (`src/ul.zig`). The headers come from the
/// vendored SDK under `libs/ultralight-sdk/include` and are translated
/// to Zig by the build system.
fn createUlModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("src/ul_wrapper.h"),
        .target = target,
        .optimize = optimize,
    });
    translate_c.addIncludePath(b.path("../libs/ultralight-sdk/include"));

    return b.createModule(.{
        .root_source_file = b.path("src/ul.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "ul_c", .module = translate_c.createModule() },
        },
        .link_libc = true,
    });
}

/// HTML/Ultralight implementation of the `tui` surface used by the
/// client screens (`src/client_gui.zig`).
fn createGuiModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: Deps,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("src/client_gui.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "tui_core", .module = deps.tui },
            .{ .name = "ul", .module = createUlModule(b, target, optimize) },
        },
    });
}

fn createImports(
    b: *std.Build,
    deps: Deps,
    tui_module: *std.Build.Module,
    gui: bool,
) []const std.Build.Module.Import {
    const options = b.addOptions();
    options.addOption(bool, "gui", gui);

    const imports = b.allocator.alloc(std.Build.Module.Import, 9) catch @panic("OOM");
    imports[0] = .{ .name = "jnet", .module = deps.jnetworking };
    imports[1] = .{ .name = "jprotocol", .module = deps.jprotocol };
    imports[2] = .{ .name = "jqueue", .module = deps.jqueue };
    imports[3] = .{ .name = "jvalidate", .module = deps.jvalidate };
    imports[4] = .{ .name = "IsItA", .module = deps.IsItA };
    imports[5] = .{ .name = "jtotp", .module = deps.jtotp };
    imports[6] = .{ .name = "tui", .module = tui_module };
    imports[7] = .{ .name = "build_options", .module = options.createModule() };
    imports[8] = .{ .name = "ul", .module = createUlModule(b, deps.target, deps.optimize) };

    return imports;
}

fn createClientModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: Deps,
    tui_module: *std.Build.Module,
    gui: bool,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = createImports(b, deps, tui_module, gui),
        .link_libc = true,
    });
}

fn createClient(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: Deps,
    tui_module: *std.Build.Module,
    gui: bool,
) *std.Build.Step.Compile {
    return b.addExecutable(.{
        .name = name,
        .root_module = createClientModule(b, target, optimize, deps, tui_module, gui),
    });
}

/// Link the Ultralight/AppCore engine into `exe` and install its
/// runtime libraries + resources next to the executable.
fn linkUltralight(
    b: *std.Build,
    exe: *std.Build.Step.Compile,
    target: std.Build.ResolvedTarget,
) void {
    const os = target.result.os.tag;
    const arch = target.result.cpu.arch;
    const platform = switch (os) {
        .linux => "linux-x64",
        .macos => "mac-x64",
        .windows => "win-x64",
        else => @panic("Ultralight is only available for Linux, macOS and Windows"),
    };
    _ = arch;

    const lib_dir = if (os == .windows)
        b.path(b.fmt("../libs/ultralight-sdk/{s}/bin", .{platform}))
    else
        b.path(b.fmt("../libs/ultralight-sdk/{s}/lib", .{platform}));

    exe.root_module.addLibraryPath(lib_dir);
    exe.root_module.linkSystemLibrary("AppCore", .{});
    exe.root_module.linkSystemLibrary("Ultralight", .{});
    exe.root_module.linkSystemLibrary("UltralightCore", .{});
    exe.root_module.linkSystemLibrary("WebCore", .{});
    if (os == .linux) {
        exe.root_module.linkSystemLibrary("X11", .{});
        exe.root_module.linkSystemLibrary("xcb", .{});
    }

    // The engine libraries are installed next to the executable.
    // ELF resolves "$ORIGIN", Mach-O needs "@loader_path" for the same.
    exe.root_module.addRPathSpecial(if (os == .macos) "@loader_path" else "$ORIGIN");

    const suffix = switch (os) {
        .macos => ".dylib",
        else => if (os == .windows) ".dll" else ".so",
    };
    const names = [_][]const u8{ "AppCore", "Ultralight", "UltralightCore", "WebCore" };
    for (names) |name| {
        const src = b.path(b.fmt(
            "../libs/ultralight-sdk/{s}/{s}/{s}{s}",
            .{ platform, if (os == .windows) "bin" else "lib", if (os == .windows) name else b.fmt("lib{s}", .{name}), suffix },
        ));
        const install = b.addInstallFileWithDir(src, .bin, b.fmt(
            "{s}{s}",
            .{ if (os == .windows) name else b.fmt("lib{s}", .{name}), suffix },
        ));
        b.getInstallStep().dependOn(&install.step);
    }

    const resources = [_][]const u8{ "icudt67l.dat", "cacert.pem" };
    for (resources) |name| {
        const src = b.path(b.fmt("../libs/ultralight-sdk/{s}/resources/{s}", .{ platform, name }));
        const install = b.addInstallFileWithDir(src, .{ .custom = "bin/resources" }, name);
        b.getInstallStep().dependOn(&install.step);
    }
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const deps = createDeps(b, target, optimize);

    // The Ultralight engine is distributed as prebuilt SDK binaries for
    // the host, so the web UI is only built for the machine running the
    // build; other targets get the terminal client. The ABI must match
    // too: the SDK and X11 libraries are glibc-only, so a musl target
    // (e.g. -Dtarget=x86_64-linux-musl on a glibc host) cannot link them.
    // `-Dgui=true|false` overrides this (the release pipeline
    // cross-compiles the GUI for Windows and macOS too).
    const host = b.graph.host;
    const native_gui = target.result.os.tag == host.result.os.tag and
        target.result.cpu.arch == host.result.cpu.arch and
        target.result.abi == host.result.abi;
    const can_gui = b.option(bool, "gui", "Build the Ultralight HTML GUI (default: only when the target matches the host)") orelse native_gui;

    // ---------------------------------------------------------
    // Normal build (current host / selected target)
    // ---------------------------------------------------------

    if (can_gui) {
        // The website-style client: Ultralight renders the HTML front end.
        const gui_tui = createGuiModule(b, target, optimize, deps);
        const exe = createClient(b, "client", target, optimize, deps, gui_tui, true);
        linkUltralight(b, exe, target);
        b.installArtifact(exe);

        const run_step = b.step("run", "Run the client");
        const run_cmd = b.addRunArtifact(exe);
        run_step.dependOn(&run_cmd.step);
        run_cmd.step.dependOn(b.getInstallStep());
        run_cmd.addPassthruArgs();
    }

    // The terminal client stays available as a fallback (and is what
    // cross-target `zig build -Dtarget=...` produces).
    const exe_tui = createClient(b, if (can_gui) "client-tui" else "client", target, optimize, deps, deps.tui, false);
    b.installArtifact(exe_tui);

    const run_tui_step = b.step("run-tui", "Run the terminal client");
    const run_tui_cmd = b.addRunArtifact(exe_tui);
    run_tui_step.dependOn(&run_tui_cmd.step);
    run_tui_cmd.step.dependOn(b.getInstallStep());
    run_tui_cmd.addPassthruArgs();

    // ---------------------------------------------------------
    // Release builds
    // ---------------------------------------------------------

    const release_step = b.step(
        "release",
        "Build all supported release binaries",
    );

    // Every supported release target. The binaries are cross-compiled
    // from any host with Zig 0.17.1; `.exe` is appended automatically
    // for the Windows targets.
    const release_targets = [_]struct {
        name: []const u8,
        cpu_arch: std.Target.Cpu.Arch,
        os_tag: std.Target.Os.Tag,
        abi: ?std.Target.Abi = null,
    }{
        .{ .name = "client-macos-x86_64", .cpu_arch = .x86_64, .os_tag = .macos },
        .{ .name = "client-macos-arm64", .cpu_arch = .aarch64, .os_tag = .macos },
        .{ .name = "client-linux-x86_64", .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl },
        .{ .name = "client-linux-arm64", .cpu_arch = .aarch64, .os_tag = .linux, .abi = .musl },
        .{ .name = "client-windows-x86_64", .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu },
        .{ .name = "client-windows-arm64", .cpu_arch = .aarch64, .os_tag = .windows, .abi = .gnu },
    };

    for (release_targets) |release_target| {
        const resolved = b.resolveTargetQuery(.{
            .cpu_arch = release_target.cpu_arch,
            .os_tag = release_target.os_tag,
            .abi = release_target.abi,
        });
        const release_deps = createDeps(b, resolved, optimize);
        const exe_for_target = createClient(
            b,
            release_target.name,
            resolved,
            optimize,
            release_deps,
            release_deps.tui,
            false,
        );
        const install = b.addInstallArtifact(exe_for_target, .{});
        release_step.dependOn(&install.step);
    }

    // ---------------------------------------------------------
    // Unit tests (current host / selected target)
    // ---------------------------------------------------------

    const test_step = b.step("test", "Run unit tests");

    const test_imports = createImports(b, deps, deps.tui, false);

    const unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = test_imports,
            .link_libc = true,
        }),
    });

    test_step.dependOn(&b.addRunArtifact(unit).step);

    const core_unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/client.zig"),
            .target = target,
            .optimize = optimize,
            .imports = test_imports,
            .link_libc = true,
        }),
    });

    test_step.dependOn(&b.addRunArtifact(core_unit).step);

    const tui_unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/client_tui.zig"),
            .target = target,
            .optimize = optimize,
            .imports = test_imports,
            .link_libc = true,
        }),
    });

    test_step.dependOn(&b.addRunArtifact(tui_unit).step);
}
