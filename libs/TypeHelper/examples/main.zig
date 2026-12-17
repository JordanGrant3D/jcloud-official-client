const std = @import("std");
const IsItA = @import("IsItA");
const DecodeType = @import("DecodeType");

pub fn main() void {
    // IsItA — just answer the question: "is it a …?"
    const checks = [_]struct { label: []const u8, input: []const u8, ok: bool }{
        .{ .label = "emailAddr", .input = "user@example.com", .ok = IsItA.emailAddr("user@example.com") },
        .{ .label = "emailAddr", .input = "not-an-email", .ok = IsItA.emailAddr("not-an-email") },
        .{ .label = "username", .input = "john_doe-1", .ok = IsItA.username("john_doe-1") },
        .{ .label = "username", .input = "john.doe", .ok = IsItA.username("john.doe") },
        .{ .label = "ipv4", .input = "192.168.0.1", .ok = IsItA.ipv4("192.168.0.1") },
        .{ .label = "ipv6", .input = "2001:db8::1", .ok = IsItA.ipv6("2001:db8::1") },
        .{ .label = "uuidV4", .input = "550e8400-e29b-41d4-a716-446655440000", .ok = IsItA.uuidV4("550e8400-e29b-41d4-a716-446655440000") },
        .{ .label = "creditCard", .input = "4111 1111 1111 1111", .ok = IsItA.creditCard("4111 1111 1111 1111") },
        .{ .label = "semver", .input = "1.2.3-beta.1", .ok = IsItA.semver("1.2.3-beta.1") },
        .{ .label = "date", .input = "2024-02-29", .ok = IsItA.date("2024-02-29") },
        .{ .label = "json", .input = "{\"a\": [1, 2, 3]}", .ok = IsItA.json("{\"a\": [1, 2, 3]}") },
        .{ .label = "url", .input = "https://example.com/path?q=1", .ok = IsItA.url("https://example.com/path?q=1") },
        // The old is* spellings still work as aliases:
        .{ .label = "isEmail", .input = "user@example.com", .ok = IsItA.isEmail("user@example.com") },
    };
    for (checks) |check| {
        std.debug.print("{s:12} {s:45} -> {}\n", .{ check.label, check.input, check.ok });
    }

    std.debug.print("\nDecodeType — break a valid value into its parts:\n", .{});

    if (DecodeType.emailAddr("first.last+tag@sub.example.co.uk")) |mail| {
        std.debug.print("email    local={s} domain={s} tld={s}\n", .{ mail.local, mail.domain, mail.tld.? });
    }
    if (DecodeType.website("https://user@example.com:8080/a/b?x=1#top")) |site| {
        std.debug.print("website  scheme={s} host={s} port={d} path={s} query={s}\n", .{ site.scheme, site.host, site.port.?, site.path, site.query.? });
    }
    if (DecodeType.domain("www.example.com")) |dom| {
        std.debug.print("domain   subdomain={s} domain={s} tld={s}\n", .{ dom.subdomain.?, dom.domain, dom.tld });
    }
    if (DecodeType.ipv6("2001:db8::1")) |addr| {
        std.debug.print("ipv6     groups={x:0>4} ... last={x:0>4}\n", .{ addr.groups[0], addr.groups[7] });
    }
    if (DecodeType.dateTime("2024-02-29T12:34:56Z")) |dt| {
        std.debug.print("dateTime {d}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} zone={s}\n", .{ dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second, dt.zone.? });
    }
    if (DecodeType.emailAddr("not-an-email")) |_| {
        std.debug.print("unreachable\n", .{});
    } else {
        std.debug.print("invalid email correctly decoded to null\n", .{});
    }
}
