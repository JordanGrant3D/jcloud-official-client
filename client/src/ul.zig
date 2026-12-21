//! Thin Zig binding over the Ultralight + AppCore C API.
//!
//! The C headers are vendored in `libs/ultralight-sdk/include` and the
//! prebuilt shared libraries in `libs/ultralight-sdk/<platform>/lib`
//! (the Ultralight source in `libs/Ultralight` is the upstream renderer
//! repository; the engine itself is distributed as the SDK binaries).
//!
//! Everything from the C API is reachable through `ul.c`; this file
//! only adds small Zig-friendly helpers so call sites don't deal with
//! pointer/length pairs or manual string lifetime.

const std = @import("std");

pub const c = @import("ul_c");

/// An Ultralight string built from UTF-8 bytes. The result is owned by
/// Ultralight and must be released with `c.ulDestroyString`.
pub fn string(text: []const u8) c.ULString {
    return c.ulCreateStringUTF8(text.ptr, text.len);
}

/// Borrow an Ultralight string as a Zig slice. The slice is only valid
/// while `str` is alive and unmodified.
pub fn slice(str: c.ULString) []const u8 {
    if (str == null) return "";
    const data = c.ulStringGetData(str);
    if (data == null) return "";
    return data[0..c.ulStringGetLength(str)];
}
