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
    tui_module: ?*std.Build.Module,
    gui: bool,
) []const std.Build.Module.Import {
    const options = b.addOptions();
    options.addOption(bool, "gui", gui);

    const count: usize = if (tui_module == null) 7 else 8;
    const imports = b.allocator.alloc(std.Build.Module.Import, count) catch @panic("OOM");
    imports[0] = .{ .name = "jnet", .module = deps.jnetworking };
    imports[1] = .{ .name = "jprotocol", .module = deps.jprotocol };
    imports[2] = .{ .name = "jqueue", .module = deps.jqueue };
    imports[3] = .{ .name = "jvalidate", .module = deps.jvalidate };
    imports[4] = .{ .name = "IsItA", .module = deps.IsItA };
    imports[5] = .{ .name = "jtotp", .module = deps.jtotp };
    imports[6] = .{ .name = "build_options", .module = options.createModule() };
    if (tui_module) |m| {
        imports[7] = .{ .name = "tui", .module = m };
    }
    return imports;
}

const Frontend = enum { gui, tui, terminal };

fn osLabel(os: std.Target.Os.Tag) []const u8 {
    return switch (os) {
        .linux => "linux",
        .macos => "macOS",
        .windows => "windows",
        else => @tagName(os),
    };
}

fn archLabel(arch: std.Target.Cpu.Arch) []const u8 {
    return switch (arch) {
        .x86_64 => "x86_64",
        .aarch64 => "arm64",
        else => @tagName(arch),
    };
}

fn frontendLabel(frontend: Frontend) []const u8 {
    return switch (frontend) {
        .gui => "gui",
        .tui => "tui",
        .terminal => "terminal",
    };
}

/// Canonical artifact name: `jcloud_<os>_<arch>_<frontend>`.
/// For example `jcloud_linux_x86_64_gui`, `jcloud_macOS_arm64_tui` and
/// `jcloud_windows_x86_64_terminal` (with `.exe` added by Zig on Windows).
fn appName(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    frontend: Frontend,
) []const u8 {
    return b.fmt("jcloud_{s}_{s}_{s}", .{
        osLabel(target.result.os.tag),
        archLabel(target.result.cpu.arch),
        frontendLabel(frontend),
    });
}

fn createAppModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: Deps,
    frontend: Frontend,
) *std.Build.Module {
    const tui_module: ?*std.Build.Module = switch (frontend) {
        .gui => createGuiModule(b, target, optimize, deps),
        .tui => deps.tui,
        .terminal => null,
    };
    const root_source_file = switch (frontend) {
        .gui => "src/gui_main.zig",
        .tui => "src/tui_main.zig",
        .terminal => "src/terminal_main.zig",
    };
    return b.createModule(.{
        .root_source_file = b.path(root_source_file),
        .target = target,
        .optimize = optimize,
        .imports = createImports(b, deps, tui_module, frontend == .gui),
        .link_libc = true,
    });
}

fn createApp(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: Deps,
    frontend: Frontend,
) *std.Build.Step.Compile {
    return b.addExecutable(.{
        .name = name,
        .root_module = createAppModule(b, target, optimize, deps, frontend),
    });
}

/// Vendored Ultralight 1.4 SDK platform directory for a target, or null
/// when the target is not supported by the GUI client. The SDK ships
/// glibc-based Linux x86_64/arm64 and macOS x86_64/arm64 runtimes.
fn ultralightPlatform(target: std.Build.ResolvedTarget) ?[]const u8 {
    const os = target.result.os.tag;
    const arch = target.result.cpu.arch;
    if (os == .linux) {
        // The prebuilt SDK links against glibc; `aarch64-linux` without an
        // explicit ABI resolves to musl in Zig, so require `gnu` explicitly.
        if (target.result.abi != .gnu) return null;
        return switch (arch) {
            .x86_64 => "linux-x64",
            .aarch64 => "linux-arm64",
            else => null,
        };
    }
    if (os == .macos) {
        return switch (arch) {
            .x86_64 => "macos-x64",
            .aarch64 => "macos-arm64",
            else => null,
        };
    }
    return null;
}

/// Link the Ultralight/AppCore engine into `exe` and install its
/// runtime libraries + resources next to the executable.
fn linkUltralight(
    b: *std.Build,
    exe: *std.Build.Step.Compile,
    target: std.Build.ResolvedTarget,
) void {
    const platform = ultralightPlatform(target) orelse
        @panic("the GUI client requires Linux (glibc) or macOS on x86_64 or arm64");
    const os = target.result.os.tag;
    const lib_ext = if (os == .macos) ".dylib" else ".so";

    const lib_dir = b.path(b.fmt("../libs/ultralight-sdk/{s}/bin", .{platform}));
    exe.root_module.addLibraryPath(lib_dir);
    exe.root_module.linkSystemLibrary("AppCore", .{});
    exe.root_module.linkSystemLibrary("Ultralight", .{});
    exe.root_module.linkSystemLibrary("UltralightCore", .{});
    exe.root_module.linkSystemLibrary("WebCore", .{});

    // The engine libraries are installed next to the executable.
    exe.root_module.addRPathSpecial(if (os == .macos) "@executable_path" else "$ORIGIN");

    const names = [_][]const u8{ "AppCore", "Ultralight", "UltralightCore", "WebCore" };
    for (names) |name| {
        const src = b.path(b.fmt(
            "../libs/ultralight-sdk/{s}/bin/lib{s}{s}",
            .{ platform, name, lib_ext },
        ));
        const install = b.addInstallFileWithDir(src, .bin, b.fmt("lib{s}{s}", .{ name, lib_ext }));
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

    // The Ultralight 1.4 SDK ships prebuilt Linux x86_64/arm64 (glibc)
    // and macOS x86_64/arm64 runtimes, so the GUI is built automatically
    // for those targets. The TUI and terminal-only clients remain
    // portable to all platforms. `-Dgui=true|false` overrides the
    // automatic choice; requesting the GUI for any unsupported target is
    // a hard error.
    const gui_target = ultralightPlatform(target) != null;
    const build_gui = b.option(bool, "gui", "Build the Ultralight HTML GUI (Linux glibc / macOS, x86_64 or arm64; default: when targeting a supported platform)") orelse gui_target;
    if (build_gui and !gui_target) {
        @panic("the GUI client supports Linux (glibc) and macOS on x86_64/arm64 only; build the TUI or terminal client instead");
    }

    // ---------------------------------------------------------
    // Normal build (current host / selected target)
    // ---------------------------------------------------------

    if (build_gui) {
        // The website-style client: Ultralight renders the HTML front end.
        const exe = createApp(b, appName(b, target, .gui), target, optimize, deps, .gui);
        linkUltralight(b, exe, target);
        b.installArtifact(exe);

        const run_step = b.step("run", "Run the GUI client");
        const run_cmd = b.addRunArtifact(exe);
        run_step.dependOn(&run_cmd.step);
        run_cmd.step.dependOn(b.getInstallStep());
        run_cmd.addPassthruArgs();

        // Package the GUI for the selected desktop platform.
        if (target.result.os.tag == .linux) {
            // appimagetool can be supplied with APPIMAGETOOL=/path/to/appimagetool
            // or from PATH; arm64 builds can point APPIMAGE_RUNTIME_FILE at the
            // matching AppImage runtime.
            const appimage_step = b.step("appimage", "Package the Linux GUI as an AppImage");
            const appimage_cmd = b.addSystemCommand(&.{"bash"});
            appimage_cmd.addFileArg(b.path("packaging/build-appimage.sh"));
            appimage_cmd.addArg(archLabel(target.result.cpu.arch));
            appimage_cmd.step.dependOn(b.getInstallStep());
            appimage_step.dependOn(&appimage_cmd.step);
        } else if (target.result.os.tag == .macos) {
            const macos_app_step = b.step("macos-app", "Package the macOS GUI as a .app bundle (.zip)");
            const macos_app_cmd = b.addSystemCommand(&.{"bash"});
            macos_app_cmd.addFileArg(b.path("packaging/build-macos-app.sh"));
            macos_app_cmd.addArg(archLabel(target.result.cpu.arch));
            macos_app_cmd.step.dependOn(b.getInstallStep());
            macos_app_step.dependOn(&macos_app_cmd.step);
        }
    }

    // The full-screen TUI is available on every platform.
    const exe_tui = createApp(b, appName(b, target, .tui), target, optimize, deps, .tui);
    b.installArtifact(exe_tui);

    const run_tui_step = b.step("run-tui", "Run the TUI client");
    const run_tui_cmd = b.addRunArtifact(exe_tui);
    run_tui_step.dependOn(&run_tui_cmd.step);
    run_tui_cmd.step.dependOn(b.getInstallStep());
    run_tui_cmd.addPassthruArgs();

    if (!build_gui) {
        const run_step = b.step("run", "Run the TUI client");
        const run_cmd = b.addRunArtifact(exe_tui);
        run_step.dependOn(&run_cmd.step);
        run_cmd.step.dependOn(b.getInstallStep());
        run_cmd.addPassthruArgs();
    }

    // The line-oriented terminal-only client is also portable everywhere.
    const exe_terminal = createApp(b, appName(b, target, .terminal), target, optimize, deps, .terminal);
    b.installArtifact(exe_terminal);

    const run_terminal_step = b.step("run-terminal", "Run the terminal-only client");
    const run_terminal_cmd = b.addRunArtifact(exe_terminal);
    run_terminal_step.dependOn(&run_terminal_cmd.step);
    run_terminal_cmd.step.dependOn(b.getInstallStep());
    run_terminal_cmd.addPassthruArgs();

    // ---------------------------------------------------------
    // Release builds
    // ---------------------------------------------------------

    const release_step = b.step(
        "release",
        "Build all supported release binaries",
    );

    // Every supported release target. The binaries are cross-compiled
    // from any host with Zig 0.17.1; `.exe` is appended automatically
    // for the Windows targets. Artifact names follow
    // `jcloud_<os>_<arch>_<frontend>` (for example
    // `jcloud_linux_x86_64_tui` or `jcloud_macOS_arm64_terminal`).
    const release_targets = [_]struct {
        cpu_arch: std.Target.Cpu.Arch,
        os_tag: std.Target.Os.Tag,
        abi: ?std.Target.Abi = null,
    }{
        .{ .cpu_arch = .x86_64, .os_tag = .macos },
        .{ .cpu_arch = .aarch64, .os_tag = .macos },
        .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl },
        .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .musl },
        .{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu },
        .{ .cpu_arch = .aarch64, .os_tag = .windows, .abi = .gnu },
    };

    for (release_targets) |release_target| {
        const resolved = b.resolveTargetQuery(.{
            .cpu_arch = release_target.cpu_arch,
            .os_tag = release_target.os_tag,
            .abi = release_target.abi,
        });
        const release_deps = createDeps(b, resolved, optimize);
        const exe_tui_release = createApp(
            b,
            appName(b, resolved, .tui),
            resolved,
            optimize,
            release_deps,
            .tui,
        );
        release_step.dependOn(&b.addInstallArtifact(exe_tui_release, .{}).step);

        const exe_terminal_release = createApp(
            b,
            appName(b, resolved, .terminal),
            resolved,
            optimize,
            release_deps,
            .terminal,
        );
        release_step.dependOn(&b.addInstallArtifact(exe_terminal_release, .{}).step);
    }

    // ---------------------------------------------------------
    // Unit tests (current host / selected target)
    // ---------------------------------------------------------

    const test_step = b.step("test", "Run unit tests");

    const core_unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/core.zig"),
            .target = target,
            .optimize = optimize,
            .imports = createImports(b, deps, null, false),
            .link_libc = true,
        }),
    });
    test_step.dependOn(&b.addRunArtifact(core_unit).step);

    const tui_unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/client_tui.zig"),
            .target = target,
            .optimize = optimize,
            .imports = createImports(b, deps, deps.tui, false),
            .link_libc = true,
        }),
    });
    test_step.dependOn(&b.addRunArtifact(tui_unit).step);

    const terminal_unit = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/terminal_main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = createImports(b, deps, null, false),
            .link_libc = true,
        }),
    });
    test_step.dependOn(&b.addRunArtifact(terminal_unit).step);
}
