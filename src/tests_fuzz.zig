// Feeds random and almost-valid messages to every public parser of the
// library. The kernel is trusted, but its messages grow with every release
// and a parser must not read out of bounds, overflow or leak on any input.
const std = @import("std");
const testing = std.testing;
const nl = @import("nl.zig");

const modules = .{
    @import("addr.zig"),        @import("bridge.zig"),       @import("conntrack.zig"),
    @import("devlink.zig"),     @import("ethtool.zig"),      @import("filter.zig"),
    @import("fou.zig"),         @import("genl.zig"),         @import("gtp.zig"),
    @import("ipset.zig"),       @import("link.zig"),         @import("link_set.zig"),
    @import("neigh.zig"),       @import("netdev.zig"),       @import("netns.zig"),
    @import("nexthop.zig"),     @import("proc_event.zig"),   @import("qdisc.zig"),
    @import("rdma.zig"),        @import("route.zig"),        @import("route_encap.zig"),
    @import("rule.zig"),        @import("sock_diag.zig"),    @import("sockopt.zig"),
    @import("types.zig"),       @import("vdpa.zig"),         @import("xfrm_state.zig"),
    @import("xfrm_policy.zig"), @import("xfrm_monitor.zig"), @import("subscribe.zig"),
};

const iterations = 300;

fn isParser(comptime name: []const u8) bool {
    return std.mem.startsWith(u8, name, "parse") or std.mem.startsWith(u8, name, "decode");
}

// Release what a parser returned, if it owns anything.
fn release(value: anytype, allocator: std.mem.Allocator) void {
    const T = @TypeOf(value);
    switch (@typeInfo(T)) {
        .optional => if (value) |v| release(v, allocator),
        .pointer => |p| if (p.size == .slice and !p.attrs.@"const") {
            for (value) |*item| release(item.*, allocator);
            allocator.free(value);
        },
        .@"struct" => if (@hasDecl(T, "deinit")) {
            var v = value;
            if (@typeInfo(@TypeOf(T.deinit)).@"fn".param_types.len == 1) v.deinit() else v.deinit(allocator);
        },
        else => {},
    }
}

fn callParser(comptime func: anytype, random: std.Random, data: []const u8) !bool {
    const info = @typeInfo(@TypeOf(func)).@"fn";
    if (info.is_generic) return false;
    var args: std.meta.ArgsTuple(@TypeOf(func)) = undefined;
    comptime var has_bytes = false;
    inline for (info.param_types, 0..) |param, i| {
        const P = param.?;
        if (P == []const u8) {
            args[i] = data;
            has_bytes = true;
        } else if (P == std.mem.Allocator) {
            args[i] = testing.allocator;
        } else if (@typeInfo(P) == .int) {
            args[i] = random.int(P);
        } else {
            return false;
        }
    }
    if (!has_bytes) return false;
    const result = @call(.auto, func, args);
    if (@typeInfo(@TypeOf(result)) == .error_union) {
        const value = result catch |err| {
            if (err == error.OutOfMemory) return err;
            return true;
        };
        release(value, testing.allocator);
    } else {
        release(result, testing.allocator);
    }
    return true;
}

// Fill `buf` with attributes of small types, sizes the parsers look for and
// some nesting, occasionally with a corrupt length.
fn putAttrs(random: std.Random, buf: []u8, depth: u8) usize {
    var at: usize = 0;
    while (at + 4 <= buf.len and random.uintLessThan(u8, 12) != 0) {
        const room = buf.len - at - 4;
        const sizes = [_]usize{ 0, 1, 2, 3, 4, 6, 8, 12, 16, 20, 24, 32, 64 };
        var len = @min(room, sizes[random.uintLessThan(usize, sizes.len)]);
        random.bytes(buf[at + 4 ..][0..len]);
        if (random.boolean()) {
            // Small integers reach more branches than random ones.
            @memset(buf[at + 4 ..][0..len], 0);
            if (len > 0) buf[at + 4] = random.uintLessThan(u8, 40);
        }
        var flags: u16 = 0;
        if (depth > 0 and random.uintLessThan(u8, 3) == 0) {
            len = putAttrs(random, buf[at + 4 ..][0..@min(room, 512)], depth - 1);
            if (random.boolean()) flags = nl.NLA_F_NESTED;
        } else if (len >= 4 and random.uintLessThan(u8, 6) == 0) {
            const kinds = [_][]const u8{ "vlan", "bond", "vxlan", "htb", "tbf", "u32", "gre", "tun", "fq", "bpf" };
            const kind = kinds[random.uintLessThan(usize, kinds.len)];
            const n = @min(kind.len, len);
            @memcpy(buf[at + 4 ..][0..n], kind[0..n]);
        }
        var claimed: u16 = @intCast(4 + len);
        if (random.uintLessThan(u8, 30) == 0) claimed = random.int(u16);
        std.mem.writeInt(u16, buf[at..][0..2], claimed, .native);
        std.mem.writeInt(u16, buf[at + 2 ..][0..2], random.uintLessThan(u16, 64) | flags, .native);
        at += @min(4 + std.mem.alignForward(usize, len, 4), buf.len - at);
    }
    return at;
}

fn makeInput(random: std.Random, buf: []u8) []const u8 {
    // Fixed headers of the message families, then attributes.
    const headers = [_]usize{ 0, 1, 4, 8, 12, 16, 20, 24, 28, 32, 48, 56, 64, 72, 88, 104, 168, 224, 280 };
    switch (random.uintLessThan(u8, 8)) {
        0 => {
            const n = random.uintLessThan(usize, 96);
            random.bytes(buf[0..n]);
            return buf[0..n];
        },
        else => {
            const h = headers[random.uintLessThan(usize, headers.len)];
            if (random.boolean()) random.bytes(buf[0..h]) else @memset(buf[0..h], 0);
            if (h > 0 and random.boolean()) buf[0] = if (random.boolean()) 2 else 10;
            const n = h + putAttrs(random, buf[h..], 4);
            return buf[0 .. n - @min(n, random.uintLessThan(usize, 4))];
        },
    }
}

test "parsers survive arbitrary input" {
    @setEvalBranchQuota(200_000);
    var prng = std.Random.DefaultPrng.init(0x6e65746c);
    const random = prng.random();
    var buf: [4096]u8 = undefined;
    var called: usize = 0;

    inline for (modules) |module| {
        inline for (comptime std.meta.declarations(module)) |name| {
            if (comptime !isParser(name)) continue;
            const func = @field(module, name);
            if (@typeInfo(@TypeOf(func)) != .@"fn") continue;
            var ran = false;
            for (0..iterations) |_| {
                const input = makeInput(random, &buf);
                // An exact-size copy lets the allocator catch over-reads that
                // stay inside `buf`.
                const exact = try testing.allocator.dupe(u8, input);
                defer testing.allocator.free(exact);
                ran = try callParser(func, random, exact);
                if (!ran) break;
            }
            if (ran) called += 1;
        }
    }
    // Guards against the reflection silently matching nothing.
    try testing.expect(called > 50);
}
