//! Ultralight-backed GUI frontend for the jcloud client.
//!
//! The screen code is written against the small `tui` API surface this module
//! implements. Instead of drawing terminal cells, every widget is recorded as a
//! node in a component tree, serialized to JSON, and rendered as real HTML by
//! Ultralight. Input from the page comes back as JSON actions which are turned
//! into the same `tui` events the screens already understand.
//!
//! The front end itself is ordinary web code in `src/web/` (`index.html`,
//! `app.css`, `app.js`), embedded into the executable at compile time.

const std = @import("std");
const tui_core = @import("tui_core");
const ul = @import("ul");

const c = ul.c;

// The front end lives as ordinary web assets next to this file and is
// embedded into the executable at compile time (`client/src/web/`).
const page_html = @embedFile("web/index.html");
const page_css = @embedFile("web/app.css");
const page_js = @embedFile("web/app.js");

/// Assemble the single-file page Ultralight loads: inline the CSS and
/// JS into the HTML shell. Owned by `allocator`.
fn composePage(allocator: std.mem.Allocator) ![]u8 {
    const with_css = try std.mem.replaceOwned(u8, allocator, page_html, "/*__CSS__*/", page_css);
    defer allocator.free(with_css);
    return std.mem.replaceOwned(u8, allocator, with_css, "//__JS__", page_js);
}

// ---------------------------------------------------------------------------
// Re-exports of the tui surface used by the client screens.
// ---------------------------------------------------------------------------

pub const Event = tui_core.Event;
pub const Rect = tui_core.Rect;
pub const Margin = tui_core.Margin;
pub const Padding = tui_core.Padding;
pub const Block = tui_core.Block;
pub const Button = tui_core.Button;
pub const InputAction = tui_core.InputAction;
pub const ListState = tui_core.ListState;
pub const StatusSegment = tui_core.StatusSegment;
pub const TextInputState = tui_core.TextInputState;
pub const ValidationStatus = tui_core.ValidationStatus;

pub const backend_name = "GUI";
pub const needs_tty = false;

// ---------------------------------------------------------------------------
// Component tree
// ---------------------------------------------------------------------------

const NodeKind = enum {
    root,
    rows,
    cols,
    cell,
    header,
    paragraph,
    input,
    button,
    list,
    gauge,
    status,
};

const Row = struct {
    id: u32,
    text: []const u8,
    selected: bool,
};

const Segment = struct {
    text: []const u8,
    badge: bool,
};

const Node = struct {
    kind: NodeKind,
    id: u32 = 0,
    title: []const u8 = "",
    subtitle: []const u8 = "",
    right: []const u8 = "",
    text: []const u8 = "",
    label: []const u8 = "",
    value: []const u8 = "",
    placeholder: []const u8 = "",
    error_message: []const u8 = "",
    variant: []const u8 = "",
    shortcut: []const u8 = "",
    ratio: f32 = 0,
    focused: bool = false,
    invalid: bool = false,
    password: bool = false,
    compact: bool = false,
    disabled: bool = false,
    grow: bool = false,
    selected: i32 = -1,
    highlight: []const u8 = "",
    children: std.ArrayListUnmanaged(u32) = .empty,
    rows: std.ArrayListUnmanaged(Row) = .empty,
    left: std.ArrayListUnmanaged(Segment) = .empty,
    right_segments: std.ArrayListUnmanaged(Segment) = .empty,
};

const Tree = struct {
    allocator: std.mem.Allocator,
    nodes: std.ArrayListUnmanaged(Node) = .empty,

    fn init(allocator: std.mem.Allocator) Tree {
        return .{ .allocator = allocator };
    }

    fn add(self: *Tree, node: Node) !u32 {
        const idx: u32 = @intCast(self.nodes.items.len);
        try self.nodes.append(self.allocator, node);
        return idx;
    }

    fn addChild(self: *Tree, parent: u32, child: u32) !void {
        try self.nodes.items[parent].children.append(self.allocator, child);
    }

    fn writeJson(self: *const Tree, writer: *std.Io.Writer) !void {
        try writer.writeByte('[');
        for (self.nodes.items, 0..) |node, i| {
            if (i > 0) try writer.writeByte(',');
            try self.writeNode(writer, node);
        }
        try writer.writeByte(']');
    }

    fn writeNode(self: *const Tree, writer: *std.Io.Writer, node: Node) !void {
        _ = self;
        try writer.print("{{\"kind\":\"{s}\",\"id\":{d}", .{ @tagName(node.kind), node.id });
        try writeJsonField(writer, "title", node.title);
        try writeJsonField(writer, "subtitle", node.subtitle);
        try writeJsonField(writer, "right", node.right);
        try writeJsonField(writer, "text", node.text);
        try writeJsonField(writer, "label", node.label);
        try writeJsonField(writer, "value", node.value);
        try writeJsonField(writer, "placeholder", node.placeholder);
        try writeJsonField(writer, "error_message", node.error_message);
        try writeJsonField(writer, "variant", node.variant);
        try writeJsonField(writer, "shortcut", node.shortcut);
        try writeJsonField(writer, "highlight", node.highlight);
        try writer.print(
            ",\"ratio\":{d},\"focused\":{},\"invalid\":{},\"password\":{},\"compact\":{},\"disabled\":{},\"grow\":{},\"selected\":{d}",
            .{
                node.ratio,
                node.focused,
                node.invalid,
                node.password,
                node.compact,
                node.disabled,
                node.grow,
                node.selected,
            },
        );

        try writer.writeAll(",\"children\":[");
        for (node.children.items, 0..) |child, i| {
            if (i > 0) try writer.writeByte(',');
            try writer.print("{d}", .{child});
        }
        try writer.writeAll("],\"rows\":[");
        for (node.rows.items, 0..) |row, i| {
            if (i > 0) try writer.writeByte(',');
            try writer.print("{{\"id\":{d},\"text\":", .{row.id});
            try writeJsonString(writer, row.text);
            try writer.print(",\"selected\":{}}}", .{row.selected});
        }
        try writer.writeAll("],\"left\":[");
        for (node.left.items, 0..) |seg, i| {
            if (i > 0) try writer.writeByte(',');
            try writer.writeAll("{\"text\":");
            try writeJsonString(writer, seg.text);
            try writer.print(",\"badge\":{}}}", .{seg.badge});
        }
        try writer.writeAll("],\"right_segments\":[");
        for (node.right_segments.items, 0..) |seg, i| {
            if (i > 0) try writer.writeByte(',');
            try writer.writeAll("{\"text\":");
            try writeJsonString(writer, seg.text);
            try writer.print(",\"badge\":{}}}", .{seg.badge});
        }
        try writer.writeAll("]}");
    }

    fn writePlainText(self: *const Tree, writer: *std.Io.Writer) !void {
        try self.writeNodeText(writer, 0);
    }

    fn writeNodeText(self: *const Tree, writer: *std.Io.Writer, index: u32) !void {
        const node = self.nodes.items[index];
        switch (node.kind) {
            .header => {
                try writer.print("{s}", .{node.title});
                if (node.subtitle.len > 0) try writer.print(" - {s}", .{node.subtitle});
                if (node.right.len > 0) try writer.print("  {s}", .{node.right});
                try writer.writeByte('\n');
            },
            .paragraph => {
                if (node.title.len > 0) try writer.print("[{s}]\n", .{node.title});
                try writer.print("{s}\n", .{node.text});
            },
            .input => {
                try writer.print("{s}: {s}\n", .{ node.label, node.value });
                if (node.error_message.len > 0) try writer.print("  ! {s}\n", .{node.error_message});
            },
            .button => try writer.print("[{s}]\n", .{node.label}),
            .gauge => try writer.print("{s}\n", .{node.label}),
            .list => {
                if (node.title.len > 0) try writer.print("[{s}]\n", .{node.title});
                for (node.rows.items) |row| {
                    try writer.print("  {s}{s}\n", .{ if (row.selected) "> " else "  ", row.text });
                }
            },
            .status => {
                for (node.left.items) |seg| try writer.print("{s} ", .{seg.text});
                for (node.right_segments.items) |seg| try writer.print("{s} ", .{seg.text});
                try writer.writeByte('\n');
            },
            else => {},
        }
        for (node.children.items) |child| try self.writeNodeText(writer, child);
    }
};

fn writeJsonField(writer: *std.Io.Writer, name: []const u8, value: []const u8) !void {
    try writer.print(",\"{s}\":", .{name});
    try writeJsonString(writer, value);
}

fn writeJsonString(writer: *std.Io.Writer, value: []const u8) !void {
    try writer.writeByte('"');
    for (value) |ch| {
        switch (ch) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            0...7, 11, 12, 14...31 => try writer.print("\\u{x:0>4}", .{ch}),
            else => try writer.writeByte(ch),
        }
    }
    try writer.writeByte('"');
}

// ---------------------------------------------------------------------------
// Registry: maps ids in the rendered page back to live app state.
// ---------------------------------------------------------------------------

/// Maps page elements back to live app state. Ids are stable across
/// frames (keyed by widget identity) so an action queued from the page
/// still refers to the same widget after the tree is re-rendered.
const Registry = struct {
    allocator: std.mem.Allocator,
    inputs: std.AutoHashMapUnmanaged(u32, *TextInputState) = .empty,
    rects: std.AutoHashMapUnmanaged(u32, Rect) = .empty,
    stable: std.StringHashMapUnmanaged(u32) = .empty,
    button_ordinals: std.StringHashMapUnmanaged(u32) = .empty,
    next_id: u32 = 1,

    fn init(allocator: std.mem.Allocator) Registry {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *Registry) void {
        var it = self.stable.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.stable.deinit(self.allocator);
        self.button_ordinals.deinit(self.allocator);
        self.inputs.deinit(self.allocator);
        self.rects.deinit(self.allocator);
    }

    fn reset(self: *Registry) void {
        self.inputs.clearRetainingCapacity();
        self.rects.clearRetainingCapacity();
        // Button labels are only borrowed for the duration of one frame.
        self.button_ordinals.clearRetainingCapacity();
    }

    /// Id for `key`, created once and reused for the rest of the session.
    fn newId(self: *Registry, key: []const u8) u32 {
        if (self.stable.get(key)) |id| return id;
        const id = self.next_id;
        self.next_id += 1;
        const owned = self.allocator.dupe(u8, key) catch return id;
        self.stable.put(self.allocator, owned, id) catch {
            self.allocator.free(owned);
        };
        return id;
    }
};

// ---------------------------------------------------------------------------
// Ui: the subset of the tui widget API used by the client screens.
// ---------------------------------------------------------------------------

pub const Ui = struct {
    tree: *Tree,
    registry: *Registry,
    parent: u32,
    area: Rect,
    theme: tui_core.Theme,
    scratch: std.mem.Allocator,

    fn withArea(self: Ui, area: Rect, parent: u32) Ui {
        var out = self;
        out.area = area;
        out.parent = parent;
        return out;
    }

    pub fn scratchAllocator(self: *Ui) std.mem.Allocator {
        return self.scratch;
    }

    pub fn margin(self: *const Ui, m: Margin) Ui {
        var out = self.*;
        out.area = self.area.inner(m);
        return out;
    }

    pub fn isCompact(self: *const Ui, threshold: u16) bool {
        return self.area.width < threshold;
    }

    pub fn rows(
        self: *const Ui,
        comptime N: usize,
        constraints: [N]tui_core.Constraint,
        options: tui_core.LayoutOptions,
    ) [N]Ui {
        var opts = options;
        opts.direction = .vertical;
        const rects = tui_core.core.layout.splitFixed(N, self.area, constraints, opts);
        const container = self.tree.add(.{
            .kind = .rows,
        }) catch @panic("OOM");
        self.tree.addChild(self.parent, container) catch @panic("OOM");

        var out: [N]Ui = undefined;
        for (rects, 0..) |rect, i| {
            const grow = switch (constraints[i]) {
                .fill => true,
                else => false,
            };
            const cell = self.tree.add(.{ .kind = .cell, .grow = grow }) catch @panic("OOM");
            self.tree.addChild(container, cell) catch @panic("OOM");
            out[i] = self.withArea(rect, cell);
        }
        return out;
    }

    pub fn cols(
        self: *const Ui,
        comptime N: usize,
        constraints: [N]tui_core.Constraint,
        options: tui_core.LayoutOptions,
    ) [N]Ui {
        var opts = options;
        opts.direction = .horizontal;
        const rects = tui_core.core.layout.splitFixed(N, self.area, constraints, opts);
        const container = self.tree.add(.{
            .kind = .cols,
        }) catch @panic("OOM");
        self.tree.addChild(self.parent, container) catch @panic("OOM");

        var out: [N]Ui = undefined;
        for (rects, 0..) |rect, i| {
            const grow = switch (constraints[i]) {
                .fill => true,
                else => false,
            };
            const cell = self.tree.add(.{ .kind = .cell, .grow = grow }) catch @panic("OOM");
            self.tree.addChild(container, cell) catch @panic("OOM");
            out[i] = self.withArea(rect, cell);
        }
        return out;
    }

    pub fn fillThemeSurface(self: *Ui) void {
        _ = self;
    }

    pub fn paragraph(self: *Ui, opts: tui_core.Paragraph, target_area: ?Rect) !void {
        const area = target_area orelse self.area;
        var node = Node{
            .kind = .paragraph,
            .text = opts.raw orelse "",
        };
        if (opts.block) |block| {
            node.title = block.title orelse "";
            node.subtitle = block.title_bottom orelse "";
        }
        const idx = try self.tree.add(node);
        try self.tree.addChild(self.parent, idx);
        _ = area;
    }

    pub fn button(self: *Ui, opts: tui_core.Button, target_area: ?Rect) !void {
        const area = target_area orelse self.area;
        // Two buttons on the same screen may share a label (for instance the
        // file toolbar's Share button and the selected-file pane's Share
        // button). Give each occurrence its own stable id.
        const ordinal = self.registry.button_ordinals.get(opts.label) orelse 0;
        self.registry.button_ordinals.put(self.registry.allocator, opts.label, ordinal +| 1) catch {};
        const id = self.registry.newId(try std.fmt.allocPrint(
            self.scratch,
            "button:{s}#{d}",
            .{ opts.label, ordinal },
        ));
        try self.registry.rects.put(self.registry.allocator, id, area);

        const idx = try self.tree.add(.{
            .kind = .button,
            .id = id,
            .label = opts.label,
            .variant = @tagName(opts.variant),
            .shortcut = opts.shortcut orelse "",
            .focused = opts.focused,
            .compact = opts.compact,
            .disabled = opts.disabled,
        });
        try self.tree.addChild(self.parent, idx);
    }

    pub fn textInput(
        self: *Ui,
        opts: tui_core.widgets.TextInput,
        state: *TextInputState,
        target_area: ?Rect,
    ) !void {
        const area = target_area orelse self.area;
        const id = self.registry.newId(try std.fmt.allocPrint(
            self.scratch,
            "input:{s}|{s}",
            .{ opts.label orelse "", opts.placeholder },
        ));
        try self.registry.inputs.put(self.registry.allocator, id, state);
        try self.registry.rects.put(self.registry.allocator, id, area);

        const idx = try self.tree.add(.{
            .kind = .input,
            .id = id,
            .label = opts.label orelse "",
            .value = state.text(),
            .placeholder = opts.placeholder,
            .focused = opts.focused,
            .password = opts.password,
            .invalid = opts.validation == .invalid,
            .error_message = opts.error_message orelse "",
        });
        try self.tree.addChild(self.parent, idx);
    }

    pub fn gauge(self: *Ui, opts: tui_core.Gauge, target_area: ?Rect) !void {
        const area = target_area orelse self.area;
        const idx = try self.tree.add(.{
            .kind = .gauge,
            .ratio = @floatCast(opts.normalizedRatio()),
            .label = opts.label orelse "",
        });
        try self.tree.addChild(self.parent, idx);
        _ = area;
    }

    pub fn list(
        self: *Ui,
        opts: tui_core.List,
        state: *ListState,
        target_area: ?Rect,
    ) !void {
        const area = target_area orelse self.area;
        const inner = if (opts.block) |block| block.inner(area) else area;

        var node = Node{
            .kind = .list,
            .title = if (opts.block) |block| block.title orelse "" else "",
            .highlight = opts.highlight_symbol orelse "",
            .selected = if (state.selected) |sel| @intCast(sel) else -1,
        };

        const start = state.offset;
        const height: usize = @max(inner.height, 1);
        const end = @min(opts.raw_items.len, start + height);
        const list_title = node.title;
        var i = start;
        while (i < end) : (i += 1) {
            const row_id = self.registry.newId(try std.fmt.allocPrint(
                self.scratch,
                "row:{s}:{d}:{s}",
                .{ list_title, i, opts.raw_items[i] },
            ));
            const row_y: u16 = inner.y + @as(u16, @intCast(i - start));
            try self.registry.rects.put(
                self.registry.allocator,
                row_id,
                Rect.init(inner.x, row_y, inner.width, 1),
            );
            try node.rows.append(self.tree.allocator, .{
                .id = row_id,
                .text = opts.raw_items[i],
                .selected = state.selected == i,
            });
        }

        const idx = try self.tree.add(node);
        try self.tree.addChild(self.parent, idx);
    }

    pub fn header(self: *Ui, opts: tui_core.Header, target_area: ?Rect) void {
        const idx = self.tree.add(.{
            .kind = .header,
            .title = opts.title,
            .subtitle = opts.subtitle orelse "",
            .right = opts.right orelse "",
        }) catch @panic("OOM");
        self.tree.addChild(self.parent, idx) catch @panic("OOM");
        _ = target_area;
    }

    pub fn statusBar(self: *Ui, opts: tui_core.StatusBar, target_area: ?Rect) void {
        var node = Node{ .kind = .status };
        for (opts.left) |seg| {
            node.left.append(self.tree.allocator, .{
                .text = seg.text,
                .badge = seg.badge,
            }) catch @panic("OOM");
        }
        for (opts.right) |seg| {
            node.right_segments.append(self.tree.allocator, .{
                .text = seg.text,
                .badge = seg.badge,
            }) catch @panic("OOM");
        }
        const idx = self.tree.add(node) catch @panic("OOM");
        self.tree.addChild(self.parent, idx) catch @panic("OOM");
        _ = target_area;
    }
};

// ---------------------------------------------------------------------------
// Actions coming back from the page
// ---------------------------------------------------------------------------

const Action = struct {
    type: []const u8,
    id: ?u32 = null,
    value: ?[]const u8 = null,
    code: ?[]const u8 = null,
    char: ?[]const u8 = null,
    ctrl: bool = false,
    shift: bool = false,
    alt: bool = false,
};

fn keyEventFromAction(action: Action) ?Event {
    var mods: tui_core.KeyModifiers = .{};
    mods.ctrl = action.ctrl;
    mods.shift = action.shift;
    mods.alt = action.alt;

    const code = action.code orelse return null;
    const key_code: tui_core.KeyCode = if (std.mem.eql(u8, code, "tab"))
        .tab
    else if (std.mem.eql(u8, code, "back_tab"))
        .back_tab
    else if (std.mem.eql(u8, code, "enter"))
        .enter
    else if (std.mem.eql(u8, code, "escape"))
        .escape
    else if (std.mem.eql(u8, code, "up"))
        .up
    else if (std.mem.eql(u8, code, "down"))
        .down
    else if (std.mem.eql(u8, code, "left"))
        .left
    else if (std.mem.eql(u8, code, "right"))
        .right
    else if (std.mem.eql(u8, code, "home"))
        .home
    else if (std.mem.eql(u8, code, "end"))
        .end
    else if (std.mem.eql(u8, code, "page_up"))
        .page_up
    else if (std.mem.eql(u8, code, "page_down"))
        .page_down
    else if (std.mem.eql(u8, code, "delete"))
        .delete
    else if (std.mem.eql(u8, code, "backspace"))
        .backspace
    else if (std.mem.eql(u8, code, "f2"))
        .{ .f = 2 }
    else if (std.mem.eql(u8, code, "char")) blk: {
        const ch = action.char orelse return null;
        if (ch.len == 0) return null;
        break :blk .{ .char = @intCast(ch[0]) };
    } else return null;

    return .{ .key = .{ .code = key_code, .modifiers = mods } };
}

// ---------------------------------------------------------------------------
// Ultralight platform state
// ---------------------------------------------------------------------------

const Mode = enum { gui, headless };

const RenderThunk = *const fn (*anyopaque, *Ui) anyerror!void;
const EventThunk = *const fn (*anyopaque, Event, *App) anyerror!bool;

const Thunks = struct {
    state: *anyopaque,
    render: RenderThunk,
    event: EventThunk,
};

var g_app: ?*App = null;

const Gui = struct {
    ul_app: c.ULApp,
    window: c.ULWindow,
    overlay: c.ULOverlay,
    view: c.ULView,
    dom_ready: bool = false,
    last_json: std.ArrayListUnmanaged(u8) = .empty,
    json_allocator: std.mem.Allocator,
    /// Current window size in pixels; drives the responsive layout.
    width: u32 = 1280,
    height: u32 = 800,

    fn init(allocator: std.mem.Allocator, io: std.Io) !Gui {
        const settings = c.ulCreateSettings();
        defer c.ulDestroySettings(settings);
        c.ulSettingsSetForceCPURenderer(settings, true);
        const developer_name = ul.string("JordanGrant3D");
        defer c.ulDestroyString(developer_name);
        c.ulSettingsSetDeveloperName(settings, developer_name);
        const app_name = ul.string("jcloud");
        defer c.ulDestroyString(app_name);
        c.ulSettingsSetAppName(settings, app_name);
        // Use the executable directory as the file-system base so
        // Ultralight can find `resources/` next to the binary on Linux
        // and inside `Contents/MacOS/` in a macOS .app bundle.
        var exe_dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        const exe_dir_len = std.process.executableDirPath(io, &exe_dir_buf) catch 0;
        const exe_dir: []const u8 = if (exe_dir_len == 0) "." else exe_dir_buf[0..exe_dir_len];
        const path_string = ul.string(exe_dir);
        defer c.ulDestroyString(path_string);
        c.ulSettingsSetFileSystemPath(settings, path_string);

        const config = c.ulCreateConfig();
        defer c.ulDestroyConfig(config);

        const app = c.ulCreateApp(settings, config);
        errdefer c.ulDestroyApp(app);

        const monitor = c.ulAppGetMainMonitor(app);
        const window = c.ulCreateWindow(
            monitor,
            1280,
            800,
            false,
            @intCast(c.kWindowFlags_Titled | c.kWindowFlags_Resizable),
        );
        errdefer c.ulDestroyWindow(window);
        c.ulWindowSetTitle(window, "jcloud client");

        const overlay = c.ulCreateOverlay(
            window,
            c.ulWindowGetWidth(window),
            c.ulWindowGetHeight(window),
            0,
            0,
        );
        errdefer c.ulDestroyOverlay(overlay);

        const view = c.ulOverlayGetView(overlay);
        c.ulViewSetDOMReadyCallback(view, onDomReady, null);
        c.ulViewSetAddConsoleMessageCallback(view, onConsoleMessage, null);
        c.ulWindowSetCloseCallback(window, onWindowClose, null);
        c.ulWindowSetResizeCallback(window, onWindowResize, null);

        const html = try composePage(allocator);
        defer allocator.free(html);
        const html_string = ul.string(html);
        defer c.ulDestroyString(html_string);
        c.ulViewLoadHTML(view, html_string);
        c.ulOverlayFocus(overlay);

        return .{
            .ul_app = app,
            .window = window,
            .overlay = overlay,
            .view = view,
            .json_allocator = allocator,
            .width = c.ulWindowGetWidth(window),
            .height = c.ulWindowGetHeight(window),
        };
    }

    fn deinit(self: *Gui) void {
        self.last_json.deinit(self.json_allocator);
        c.ulDestroyOverlay(self.overlay);
        c.ulDestroyWindow(self.window);
        c.ulDestroyApp(self.ul_app);
    }

    fn pushTree(self: *Gui, json: []const u8) !void {
        if (!self.dom_ready) return;
        if (std.mem.eql(u8, self.last_json.items, json)) return;

        self.last_json.clearRetainingCapacity();
        try self.last_json.appendSlice(self.json_allocator, json);

        const script = try std.fmt.allocPrint(
            self.json_allocator,
            "window.jcloudRender({s});",
            .{json},
        );
        defer self.json_allocator.free(script);

        const script_string = ul.string(script);
        defer c.ulDestroyString(script_string);
        var exception: c.ULString = null;
        _ = c.ulViewEvaluateScript(self.view, script_string, &exception);
        logException(exception);
    }

    fn pollActions(self: *Gui, allocator: std.mem.Allocator) ![]Action {
        if (!self.dom_ready) return &.{};

        const poll_script = "JSON.stringify(window.__jcloudQueue || [])";
        const poll_string = ul.string(poll_script);
        defer c.ulDestroyString(poll_string);
        var exception: c.ULString = null;
        const result = c.ulViewEvaluateScript(self.view, poll_string, &exception);
        if (result == null) return &.{};

        const data = c.ulStringGetData(result);
        const len = c.ulStringGetLength(result);
        if (data == null or len == 0) return &.{};

        const json = try allocator.dupe(u8, data[0..len]);

        const clear_string = ul.string("window.__jcloudQueue = [];");
        defer c.ulDestroyString(clear_string);
        _ = c.ulViewEvaluateScript(self.view, clear_string, &exception);

        if (std.mem.eql(u8, json, "[]")) return &.{};

        const parsed = std.json.parseFromSlice(
            []Action,
            allocator,
            json,
            .{ .ignore_unknown_fields = true },
        ) catch return &.{};
        return parsed.value;
    }
};

fn logException(exception: c.ULString) void {
    if (exception == null) return;
    const data = c.ulStringGetData(exception);
    const len = c.ulStringGetLength(exception);
    if (data == null or len == 0) return;
    std.debug.print("GUI JS exception: {s}\n", .{data[0..len]});
}

fn onDomReady(
    user_data: ?*anyopaque,
    caller: c.ULView,
    frame_id: c_ulonglong,
    is_main_frame: bool,
    url: c.ULString,
) callconv(.c) void {
    _ = user_data;
    _ = caller;
    _ = frame_id;
    _ = is_main_frame;
    _ = url;
    if (g_app) |app| {
        if (app.gui) |*gui| {
            gui.dom_ready = true;
            c.ulOverlayFocus(gui.overlay);
        }
    }
}

fn onConsoleMessage(
    user_data: ?*anyopaque,
    caller: c.ULView,
    source: c.ULMessageSource,
    level: c.ULMessageLevel,
    message: c.ULString,
    line_number: c_uint,
    column_number: c_uint,
    source_id: c.ULString,
) callconv(.c) void {
    _ = user_data;
    _ = caller;
    _ = source;
    _ = level;
    _ = source_id;
    if (message == null) return;
    const data = c.ulStringGetData(message);
    const len = c.ulStringGetLength(message);
    if (data == null) return;
    std.debug.print("GUI console ({d}:{d}): {s}\n", .{ line_number, column_number, data[0..len] });
}

fn onWindowClose(user_data: ?*anyopaque, window: c.ULWindow) callconv(.c) void {
    _ = user_data;
    _ = window;
    if (g_app) |app| app.quit();
}

fn onWindowResize(
    user_data: ?*anyopaque,
    window: c.ULWindow,
    width: c_uint,
    height: c_uint,
) callconv(.c) void {
    _ = user_data;
    _ = window;
    if (g_app) |app| {
        if (app.gui) |*gui| {
            gui.width = width;
            gui.height = height;
            c.ulOverlayResize(gui.overlay, width, height);
        }
    }
}

fn onAppUpdate(user_data: ?*anyopaque) callconv(.c) void {
    _ = user_data;
    if (g_app) |app| app.updateFrame();
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

pub const App = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    mode: Mode,
    gui: ?Gui,
    registry: Registry,
    arena: std.heap.ArenaAllocator,
    tree: Tree,
    snapshot_buf: std.ArrayListUnmanaged(u8) = .empty,
    thunks: ?Thunks = null,
    should_quit: bool = false,
    elapsed_ms: u64 = 0,
    last_clock_ns: ?i96 = null,

    pub fn deinit(self: *App) void {
        if (self.gui) |*gui| gui.deinit();
        self.registry.deinit();
        self.arena.deinit();
        self.snapshot_buf.deinit(self.allocator);
    }

    pub fn quit(self: *App) void {
        self.should_quit = true;
        if (self.gui) |*gui| c.ulAppQuit(gui.ul_app);
    }

    pub fn isRunning(self: *const App) bool {
        return !self.should_quit;
    }

    pub fn elapsedMs(self: *const App) u64 {
        return self.elapsed_ms;
    }

    fn tick(self: *App) void {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.last_clock_ns) |last| {
            const diff = @max(@as(i96, 0), now - last);
            self.elapsed_ms += @intCast(@divTrunc(diff, std.time.ns_per_ms));
        }
        self.last_clock_ns = now;
    }

    fn beginFrame(self: *App) !Ui {
        self.registry.reset();
        _ = self.arena.reset(.retain_capacity);
        self.tree = Tree.init(self.arena.allocator());

        // The terminal screens lay themselves out in character cells;
        // map the real window size onto that grid so the layout stays
        // responsive (narrow windows switch to the compact screens).
        var width: u16 = 120;
        var height: u16 = 40;
        if (self.gui) |gui| {
            width = @intCast(@max(40, @min(400, (gui.width -| 32) / 8)));
            height = @intCast(@max(20, @min(300, (gui.height -| 32) / 20)));
        }

        const root = try self.tree.add(.{ .kind = .root });
        return .{
            .tree = &self.tree,
            .registry = &self.registry,
            .parent = root,
            .area = Rect.init(0, 0, width, height),
            .theme = tui_core.Theme.dark,
            .scratch = self.arena.allocator(),
        };
    }

    pub fn draw(self: *App, ctx: anytype, comptime render_fn: anytype) !void {
        self.tick();
        var ui = try self.beginFrame();
        const fn_info = @typeInfo(@TypeOf(render_fn)).@"fn";
        if (@typeInfo(fn_info.return_type.?) == .error_union) {
            try render_fn(ctx, &ui);
        } else {
            render_fn(ctx, &ui);
        }
        try self.endFrame();
    }

    fn endFrame(self: *App) !void {
        switch (self.mode) {
            .headless => {
                self.snapshot_buf.clearRetainingCapacity();
                var aw = std.Io.Writer.Allocating.fromArrayList(
                    self.allocator,
                    &self.snapshot_buf,
                );
                defer self.snapshot_buf = aw.toArrayList();
                try self.tree.writePlainText(&aw.writer);
            },
            .gui => {
                var aw = std.Io.Writer.Allocating.init(self.arena.allocator());
                try self.tree.writeJson(&aw.writer);
                const json = aw.writer.buffered();
                if (self.gui) |*gui| try gui.pushTree(json);
            },
        }
    }

    pub fn snapshot(self: *App) ![]const u8 {
        return self.snapshot_buf.items;
    }

    fn dispatch(self: *App, ev: Event) !void {
        const thunks = self.thunks orelse return;
        const keep_going = try thunks.event(thunks.state, ev, self);
        if (!keep_going) self.quit();
    }

    fn handleActions(self: *App) !void {
        const gui = if (self.gui) |*gui| gui else return;
        const actions = try gui.pollActions(self.arena.allocator());
        for (actions) |action| {
            if (self.should_quit) break;
            if (std.mem.eql(u8, action.type, "input")) {
                const id = action.id orelse continue;
                const value = action.value orelse continue;
                if (self.registry.inputs.get(id)) |input| {
                    input.setText(value) catch {};
                }
            } else if (std.mem.eql(u8, action.type, "click")) {
                const id = action.id orelse continue;
                const rect = self.registry.rects.get(id) orelse continue;
                const ev: Event = .{ .mouse = .{
                    .kind = .down,
                    .button = .left,
                    .x = rect.x +| (rect.width / 2),
                    .y = rect.y +| (rect.height / 2),
                    .modifiers = .{},
                } };
                try self.dispatch(ev);
            } else if (std.mem.eql(u8, action.type, "key")) {
                if (keyEventFromAction(action)) |ev| try self.dispatch(ev);
            }
        }
    }

    fn updateFrame(self: *App) void {
        const thunks = self.thunks orelse return;
        self.tick();

        // The terminal backend emits periodic `.tick` events from its run
        // loop; the Ultralight update callback is our frame clock, so
        // deliver one here to drive background-job polling and drains.
        self.dispatch(.tick) catch {};

        var ui = self.beginFrame() catch return;
        thunks.render(thunks.state, &ui) catch |err| {
            std.log.err("GUI render failed: {s}", .{@errorName(err)});
            return;
        };
        self.endFrame() catch |err| {
            std.log.err("GUI frame failed: {s}", .{@errorName(err)});
            return;
        };
        self.handleActions() catch |err| {
            std.log.err("GUI action failed: {s}", .{@errorName(err)});
        };
    }

    pub fn run(self: *App, state: anytype, comptime callbacks: anytype) !void {
        const S = @TypeOf(state);
        const Render = struct {
            fn call(ptr: *anyopaque, ui: *Ui) anyerror!void {
                const s: S = @ptrCast(@alignCast(ptr));
                try callbacks.render(s, ui);
            }
        };
        const EventFn = struct {
            fn call(ptr: *anyopaque, ev: Event, app: *App) anyerror!bool {
                const s: S = @ptrCast(@alignCast(ptr));
                return callbacks.onEvent(s, ev, app);
            }
        };
        self.thunks = .{
            .state = @ptrCast(state),
            .render = Render.call,
            .event = EventFn.call,
        };

        switch (self.mode) {
            .gui => {
                g_app = self;
                defer g_app = null;
                if (self.gui) |*gui| {
                    c.ulAppSetUpdateCallback(gui.ul_app, onAppUpdate, null);
                    c.ulAppRun(gui.ul_app);
                }
            },
            .headless => {
                while (!self.should_quit) {
                    self.updateFrame();
                    std.Io.sleep(
                        self.io,
                        std.Io.Duration.fromMilliseconds(16),
                        .awake,
                    ) catch {};
                }
            },
        }
    }
};

pub fn init(allocator: std.mem.Allocator, options: tui_core.AppOptions) !App {
    const io = options.io orelse std.Options.debug_io;
    var app = App{
        .allocator = allocator,
        .io = io,
        .mode = .headless,
        .gui = null,
        .registry = Registry.init(allocator),
        .arena = std.heap.ArenaAllocator.init(allocator),
        .tree = undefined,
    };
    app.tree = Tree.init(app.arena.allocator());

    switch (options.backend) {
        .memory => return app,
        else => {},
    }

    const gui = try Gui.init(allocator, io);
    app.gui = gui;
    app.mode = .gui;
    return app;
}
