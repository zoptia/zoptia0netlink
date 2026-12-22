const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const types = @import("types.zig");
const nexthop = @import("nexthop.zig");
const addr = @import("addr.zig");
const neigh = @import("neigh.zig");
const link = @import("link.zig");
const Addr = types.Addr;
const Neigh = types.Neigh;

const native_endian = @import("builtin").target.cpu.arch.endian();

// --- Helpers ----------------------------------------------------------------

const RawAttr = struct { type_: u16, data: []const u8 };

// Asserts that `bytes` is exactly the given attributes, in order, each with
// zeroed padding. Attribute types are compared with their flag bits.
fn expectAttrs(bytes: []const u8, expected: []const RawAttr) !void {
    var off: usize = 0;
    for (expected) |e| {
        try testing.expect(off + 4 <= bytes.len);
        const len = std.mem.readInt(u16, bytes[off..][0..2], native_endian);
        const type_ = std.mem.readInt(u16, bytes[off + 2 ..][0..2], native_endian);
        try testing.expectEqual(e.type_, type_);
        try testing.expectEqual(e.data.len + 4, @as(usize, len));
        try testing.expectEqualSlices(u8, e.data, bytes[off + 4 .. off + len]);
        const end = off + nl.rtaAlign(len);
        try testing.expect(end <= bytes.len);
        for (bytes[off + len .. end]) |pad| try testing.expectEqual(@as(u8, 0), pad);
        off = end;
    }
    try testing.expectEqual(bytes.len, off);
}

// Builds a message the way the kernel lays it out: a fixed header followed
// by attributes.
const MsgBuilder = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn header(self: *MsgBuilder, value: anytype) void {
        const raw = std.mem.asBytes(&value);
        @memcpy(self.buf[self.len..][0..raw.len], raw);
        self.len += raw.len;
    }

    fn attr(self: *MsgBuilder, type_: u16, data: []const u8) void {
        const len = 4 + data.len;
        const end = self.len + nl.rtaAlign(len);
        @memset(self.buf[self.len..end], 0);
        std.mem.writeInt(u16, self.buf[self.len..][0..2], @intCast(len), native_endian);
        std.mem.writeInt(u16, self.buf[self.len + 2 ..][0..2], type_, native_endian);
        @memcpy(self.buf[self.len + 4 ..][0..data.len], data);
        self.len = end;
    }

    fn bytes(self: *const MsgBuilder) []const u8 {
        return self.buf[0..self.len];
    }
};

fn buildAddr(link_index: i32, a: *const Addr) nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWADDR, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    addr.buildAddrRequest(&req, link_index, a);
    return req;
}

fn addrHeader(req: *const nl.NetlinkRequest) nl.IfAddrMsg {
    return nl.bytesAsValue(nl.IfAddrMsg, &req.data_buf);
}

fn addrAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.IfAddrMsg)..req.data_len];
}

fn buildNeigh(n: *const Neigh) nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWNEIGH, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    neigh.buildNeighRequest(&req, n);
    return req;
}

fn neighHeader(req: *const nl.NetlinkRequest) nl.NdMsg {
    return nl.bytesAsValue(nl.NdMsg, &req.data_buf);
}

fn neighAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.NdMsg)..req.data_len];
}

fn v4(a: u8, b: u8, c: u8, d: u8) nl.Address {
    return .{ .v4 = .{ a, b, c, d } };
}

fn v6(last: u8) nl.Address {
    var bytes: [16]u8 = @splat(0);
    bytes[0] = 0xfd;
    bytes[15] = last;
    return .{ .v6 = bytes };
}

// --- Address requests -------------------------------------------------------

test "address request is exactly the header, local, address and broadcast" {
    const a = Addr{ .ip = v4(10, 1, 2, 3), .prefix_len = 24, .scope = nl.RT_SCOPE_LINK };
    var req = buildAddr(7, &a);

    const expected = [_]u8{
        nl.FAMILY_V4, 24, 0, nl.RT_SCOPE_LINK, // family, prefixlen, flags, scope
    } ++ nl.uint32Attr(7) ++ // index
        [_]u8{ 8, 0, 2, 0, 10, 1, 2, 3 } ++ // IFA_LOCAL
        [_]u8{ 8, 0, 1, 0, 10, 1, 2, 3 } ++ // IFA_ADDRESS
        [_]u8{ 8, 0, 4, 0, 10, 1, 2, 255 }; // IFA_BROADCAST
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
    }
    try testing.expect(!req.overflowed);
    try testing.expectEqual(nl.RTM_NEWADDR, req.hdr.type_);
}

test "address request falls back to the address's own link index" {
    const a = Addr{ .ip = v4(10, 1, 2, 3), .prefix_len = 32, .link_index = 9 };
    var own = buildAddr(0, &a);
    try testing.expectEqual(@as(u32, 9), addrHeader(&own).index);
    var explicit = buildAddr(4, &a);
    try testing.expectEqual(@as(u32, 4), addrHeader(&explicit).index);
}

test "a peer supplies the address attribute and the prefix length" {
    const a = Addr{
        .ip = v4(127, 0, 0, 2),
        .prefix_len = 32,
        .peer = .{ .ip = v4(127, 0, 0, 3), .prefix_len = 24 },
    };
    var req = buildAddr(1, &a);
    try testing.expectEqual(@as(u8, 24), addrHeader(&req).prefixlen);
    try expectAttrs(addrAttrs(&req), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 127, 0, 0, 2 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 127, 0, 0, 3 } },
        // The broadcast address is that of the peer's network.
        .{ .type_ = nl.IFA_BROADCAST, .data = &.{ 127, 0, 0, 255 } },
    });
}

test "a peer of the other family is ignored" {
    const a = Addr{
        .ip = v4(10, 0, 0, 1),
        .prefix_len = 30,
        .peer = .{ .ip = v6(2), .prefix_len = 64 },
    };
    var req = buildAddr(1, &a);
    try testing.expectEqual(@as(u8, 30), addrHeader(&req).prefixlen);
    try expectAttrs(addrAttrs(&req), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_BROADCAST, .data = &.{ 10, 0, 0, 3 } },
    });
}

test "broadcast is computed below /31, taken when given and dropped when zero" {
    // /31 and /32 have no broadcast address.
    for ([_]u8{ 31, 32 }) |prefix_len| {
        var req = buildAddr(1, &.{ .ip = v4(10, 0, 0, 1), .prefix_len = prefix_len });
        try expectAttrs(addrAttrs(&req), &.{
            .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
            .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        });
    }

    var computed = buildAddr(1, &.{ .ip = v4(10, 0, 0, 1), .prefix_len = 30 });
    try expectAttrs(addrAttrs(&computed), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_BROADCAST, .data = &.{ 10, 0, 0, 3 } },
    });

    // A given broadcast address wins, even where none would be computed.
    var given = buildAddr(1, &.{ .ip = v4(10, 0, 0, 1), .prefix_len = 32, .broadcast = v4(10, 9, 9, 9) });
    try expectAttrs(addrAttrs(&given), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_BROADCAST, .data = &.{ 10, 9, 9, 9 } },
    });

    var none = buildAddr(1, &.{ .ip = v4(10, 0, 0, 1), .prefix_len = 24, .broadcast = v4(0, 0, 0, 0) });
    try expectAttrs(addrAttrs(&none), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
    });
}

test "IPv6 address request has neither broadcast nor label" {
    var a = Addr{ .ip = v6(1), .prefix_len = 64, .broadcast = v4(1, 2, 3, 4) };
    a.setLabel("ignored");
    var req = buildAddr(3, &a);
    try testing.expectEqual(nl.FAMILY_V6, addrHeader(&req).family);
    try expectAttrs(addrAttrs(&req), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = a.ip.toBytes() },
        .{ .type_ = nl.IFA_ADDRESS, .data = a.ip.toBytes() },
    });
}

test "IPv6 peer is sent as the address" {
    const a = Addr{ .ip = v6(1), .prefix_len = 128, .peer = .{ .ip = v6(2), .prefix_len = 64 } };
    var req = buildAddr(3, &a);
    try testing.expectEqual(@as(u8, 64), addrHeader(&req).prefixlen);
    try expectAttrs(addrAttrs(&req), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = v6(1).toBytes() },
        .{ .type_ = nl.IFA_ADDRESS, .data = v6(2).toBytes() },
    });
}

test "flags fit the header up to 0xff and move to IFA_FLAGS above" {
    var narrow = buildAddr(1, &.{ .ip = v4(10, 0, 0, 1), .prefix_len = 32, .flags = addr.IFA_F_NODAD | addr.IFA_F_PERMANENT });
    try testing.expectEqual(@as(u8, 0x82), addrHeader(&narrow).flags);
    try expectAttrs(addrAttrs(&narrow), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
    });

    const wide_flags = addr.IFA_F_NOPREFIXROUTE | addr.IFA_F_NODAD;
    var wide = buildAddr(1, &.{ .ip = v4(10, 0, 0, 1), .prefix_len = 32, .flags = wide_flags });
    try testing.expectEqual(@as(u8, 0), addrHeader(&wide).flags);
    try expectAttrs(addrAttrs(&wide), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_FLAGS, .data = &nl.uint32Attr(0x202) },
    });
}

test "label, lifetimes, metric and protocol attributes" {
    var a = Addr{
        .ip = v4(10, 0, 0, 1),
        .prefix_len = 32,
        .preferred_lft = 1800,
        .valid_lft = 3600,
        .metric = 99,
        .protocol = addr.IFAPROT_KERNEL_RA,
    };
    a.setLabel("eth0:1");
    var req = buildAddr(1, &a);

    const cache = nl.IfaCacheInfo{ .prefered = 1800, .valid = 3600 };
    try expectAttrs(addrAttrs(&req), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_LABEL, .data = "eth0:1\x00" },
        .{ .type_ = nl.IFA_CACHEINFO, .data = std.mem.asBytes(&cache) },
        .{ .type_ = addr.IFA_RT_PRIORITY, .data = &nl.uint32Attr(99) },
        .{ .type_ = nl.IFA_PROTO, .data = &.{2} },
    });

    // One lifetime alone is enough to send both.
    var valid_only = buildAddr(1, &.{ .ip = v4(10, 0, 0, 1), .prefix_len = 32, .valid_lft = 60 });
    const valid_cache = nl.IfaCacheInfo{ .valid = 60 };
    try expectAttrs(addrAttrs(&valid_only), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_CACHEINFO, .data = std.mem.asBytes(&valid_cache) },
    });
}

test "a label of the maximum length keeps its terminator" {
    var a = Addr{ .ip = v4(10, 0, 0, 1), .prefix_len = 32 };
    a.setLabel("123456789012345678");
    try testing.expectEqualStrings("123456789012345", a.getLabel());
    var req = buildAddr(1, &a);
    try expectAttrs(addrAttrs(&req), &.{
        .{ .type_ = nl.IFA_LOCAL, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_ADDRESS, .data = &.{ 10, 0, 0, 1 } },
        .{ .type_ = nl.IFA_LABEL, .data = "123456789012345\x00" },
    });
}

test "address dump request" {
    var plain = nl.NetlinkRequest.init(nl.RTM_GETADDR, nl.NLM_F_DUMP);
    addr.buildAddrListRequest(&plain, .{});
    try testing.expectEqualSlices(u8, &@as([8]u8, @splat(0)), plain.data_buf[0..plain.data_len]);

    var filtered = nl.NetlinkRequest.init(nl.RTM_GETADDR, nl.NLM_F_DUMP);
    addr.buildAddrListRequest(&filtered, .{ .link_index = 5, .family = nl.FAMILY_V6, .target_netnsid = 3 });
    const hdr = addrHeader(&filtered);
    try testing.expectEqual(nl.FAMILY_V6, hdr.family);
    try testing.expectEqual(@as(u32, 5), hdr.index);
    try testing.expectEqual(@as(u8, 0), hdr.prefixlen);
    try expectAttrs(addrAttrs(&filtered), &.{
        .{ .type_ = addr.IFA_TARGET_NETNSID, .data = &nl.uint32Attr(3) },
    });
}

// --- Address messages -------------------------------------------------------

test "parseAddrMsg decodes an IPv4 address as the kernel reports it" {
    var m = MsgBuilder{};
    m.header(nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 24, .flags = 0x80, .scope = nl.RT_SCOPE_HOST, .index = 2 });
    m.attr(nl.IFA_ADDRESS, &.{ 192, 168, 1, 10 });
    m.attr(nl.IFA_LOCAL, &.{ 192, 168, 1, 10 });
    m.attr(nl.IFA_BROADCAST, &.{ 192, 168, 1, 255 });
    m.attr(nl.IFA_LABEL, "eth0:web\x00");
    m.attr(nl.IFA_FLAGS, &nl.uint32Attr(0x280));
    m.attr(nl.IFA_CACHEINFO, std.mem.asBytes(&nl.IfaCacheInfo{ .prefered = 100, .valid = 200, .cstamp = 1, .tstamp = 2 }));
    m.attr(addr.IFA_RT_PRIORITY, &nl.uint32Attr(1024));
    m.attr(nl.IFA_PROTO, &.{addr.IFAPROT_KERNEL_LL});

    const a = addr.parseAddrMsg(m.bytes()).?;
    try testing.expect(a.ip.eql(v4(192, 168, 1, 10)));
    try testing.expectEqual(@as(u8, 24), a.prefix_len);
    try testing.expect(a.peer == null);
    try testing.expect(a.broadcast.?.eql(v4(192, 168, 1, 255)));
    try testing.expectEqualStrings("eth0:web", a.getLabel());
    // IFA_FLAGS replaces the header's flag byte.
    try testing.expectEqual(@as(u32, 0x280), a.flags);
    try testing.expectEqual(nl.RT_SCOPE_HOST, a.scope);
    try testing.expectEqual(@as(i32, 2), a.link_index);
    try testing.expectEqual(@as(u32, 100), a.preferred_lft);
    try testing.expectEqual(@as(u32, 200), a.valid_lft);
    try testing.expectEqual(@as(u32, 1024), a.metric);
    try testing.expectEqual(addr.IFAPROT_KERNEL_LL, a.protocol);
}

test "parseAddrMsg reports a differing address as the peer" {
    var m = MsgBuilder{};
    m.header(nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 24, .index = 1 });
    m.attr(nl.IFA_ADDRESS, &.{ 127, 0, 0, 3 });
    m.attr(nl.IFA_LOCAL, &.{ 127, 0, 0, 2 });

    const a = addr.parseAddrMsg(m.bytes()).?;
    try testing.expect(a.ip.eql(v4(127, 0, 0, 2)));
    try testing.expectEqual(@as(u8, 32), a.prefix_len);
    try testing.expect(a.peer.?.ip.eql(v4(127, 0, 0, 3)));
    try testing.expectEqual(@as(u8, 24), a.peer.?.prefix_len);

    // The order of the two attributes does not matter.
    var swapped = MsgBuilder{};
    swapped.header(nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 24, .index = 1 });
    swapped.attr(nl.IFA_LOCAL, &.{ 127, 0, 0, 2 });
    swapped.attr(nl.IFA_ADDRESS, &.{ 127, 0, 0, 3 });
    const b = addr.parseAddrMsg(swapped.bytes()).?;
    try testing.expect(b.ip.eql(a.ip));
    try testing.expect(b.peerEql(&a));
}

test "parseAddrMsg decodes IPv6 addresses with and without a peer" {
    var plain = MsgBuilder{};
    plain.header(nl.IfAddrMsg{ .family = nl.FAMILY_V6, .prefixlen = 64, .index = 4 });
    plain.attr(nl.IFA_ADDRESS, v6(1).toBytes());
    const a = addr.parseAddrMsg(plain.bytes()).?;
    try testing.expect(a.ip.eql(v6(1)));
    try testing.expectEqual(@as(u8, 64), a.prefix_len);
    try testing.expect(a.peer == null);
    try testing.expectEqual(@as(u32, 0), a.flags);

    var with_peer = MsgBuilder{};
    with_peer.header(nl.IfAddrMsg{ .family = nl.FAMILY_V6, .prefixlen = 127, .index = 4 });
    with_peer.attr(nl.IFA_ADDRESS, v6(2).toBytes());
    with_peer.attr(nl.IFA_LOCAL, v6(1).toBytes());
    const b = addr.parseAddrMsg(with_peer.bytes()).?;
    try testing.expect(b.ip.eql(v6(1)));
    try testing.expectEqual(@as(u8, 128), b.prefix_len);
    try testing.expect(b.peer.?.ip.eql(v6(2)));
    try testing.expectEqual(@as(u8, 127), b.peer.?.prefix_len);
}

test "parseAddrMsg rejects truncated and address-less messages" {
    try testing.expect(addr.parseAddrMsg(&.{}) == null);
    try testing.expect(addr.parseAddrMsg(&.{ 2, 24, 0, 0, 1, 0, 0 }) == null);

    // A header alone names no address.
    var bare = MsgBuilder{};
    bare.header(nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 24, .index = 1 });
    try testing.expect(addr.parseAddrMsg(bare.bytes()) == null);

    // An address of a length that is no IP address does not count.
    var odd = MsgBuilder{};
    odd.header(nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 24, .index = 1 });
    odd.attr(nl.IFA_ADDRESS, &.{ 1, 2, 3 });
    try testing.expect(addr.parseAddrMsg(odd.bytes()) == null);
}

test "parseAddrMsg ignores malformed attributes" {
    var m = MsgBuilder{};
    m.header(nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 8, .flags = 0x80, .index = 1 });
    m.attr(nl.IFA_LOCAL, &.{ 10, 0, 0, 1 });
    m.attr(nl.IFA_FLAGS, &.{ 1, 2 });
    m.attr(nl.IFA_CACHEINFO, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    m.attr(nl.IFA_BROADCAST, &.{ 1, 2, 3, 4, 5 });
    m.attr(addr.IFA_RT_PRIORITY, &.{9});
    m.attr(nl.IFA_PROTO, &.{});
    m.attr(nl.IFA_LABEL, "nozero");
    const a = addr.parseAddrMsg(m.bytes()).?;
    try testing.expect(a.ip.eql(v4(10, 0, 0, 1)));
    try testing.expectEqual(@as(u32, 0x80), a.flags);
    try testing.expectEqual(@as(u32, 0), a.valid_lft);
    try testing.expect(a.broadcast == null);
    try testing.expectEqual(@as(u32, 0), a.metric);
    try testing.expectEqual(@as(u8, 0), a.protocol);
    try testing.expectEqualStrings("nozero", a.getLabel());

    // An attribute claiming more bytes than the message holds ends parsing;
    // what came before it stands.
    var cut = MsgBuilder{};
    cut.header(nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 8, .index = 1 });
    cut.attr(nl.IFA_ADDRESS, &.{ 10, 0, 0, 1 });
    cut.attr(nl.IFA_BROADCAST, &.{ 10, 255, 255, 255 });
    const whole = cut.bytes();
    const b = addr.parseAddrMsg(whole[0 .. whole.len - 2]).?;
    try testing.expect(b.ip.eql(v4(10, 0, 0, 1)));
    try testing.expect(b.broadcast == null);
}

test "address request round-trips through parseAddrMsg" {
    var a = Addr{
        .ip = v4(172, 16, 0, 1),
        .prefix_len = 32,
        .peer = .{ .ip = v4(172, 16, 0, 2), .prefix_len = 30 },
        .flags = addr.IFA_F_NOPREFIXROUTE,
        .scope = nl.RT_SCOPE_LINK,
        .preferred_lft = 10,
        .valid_lft = 20,
        .metric = 5,
        .protocol = 3,
    };
    a.setLabel("lbl");
    var req = buildAddr(12, &a);
    const parsed = addr.parseAddrMsg(req.data_buf[0..req.data_len]).?;
    try testing.expect(parsed.eql(&a));
    try testing.expect(parsed.peerEql(&a));
    try testing.expectEqual(a.flags, parsed.flags);
    try testing.expectEqual(a.scope, parsed.scope);
    try testing.expectEqual(@as(i32, 12), parsed.link_index);
    try testing.expectEqual(a.preferred_lft, parsed.preferred_lft);
    try testing.expectEqual(a.valid_lft, parsed.valid_lft);
    try testing.expectEqual(a.metric, parsed.metric);
    try testing.expectEqual(a.protocol, parsed.protocol);
    try testing.expectEqualStrings("lbl", parsed.getLabel());
    try testing.expect(parsed.broadcast.?.eql(v4(172, 16, 0, 3)));
}

test "Addr prints and parses as address, prefix length and label" {
    var buf: [96]u8 = undefined;
    var a = Addr{ .ip = v4(10, 0, 0, 1), .prefix_len = 24 };
    try testing.expectEqualStrings("10.0.0.1/24", try std.fmt.bufPrint(&buf, "{f}", .{a}));
    a.setLabel("eth0:1");
    try testing.expectEqualStrings("10.0.0.1/24 eth0:1", try std.fmt.bufPrint(&buf, "{f}", .{a}));

    const parsed = try addr.parseAddr("10.0.0.1/24 eth0:1");
    try testing.expect(parsed.eql(&a));
    try testing.expectEqualStrings("eth0:1", parsed.getLabel());

    const bare = try addr.parseAddr("fd00::1/64");
    try testing.expectEqual(nl.FAMILY_V6, bare.family());
    try testing.expectEqual(@as(u8, 64), bare.prefix_len);
    try testing.expectEqualStrings("", bare.getLabel());

    try testing.expectError(error.LabelTooLong, addr.parseAddr("10.0.0.1/24 1234567890123456"));
    try testing.expect(std.meta.isError(addr.parseAddr("10.0.0.1")));
    try testing.expect(std.meta.isError(addr.parseAddr("")));
}

test "peerEql compares the peer's address and prefix length" {
    const base = Addr{ .ip = v4(10, 0, 0, 1), .prefix_len = 32 };
    var a = base;
    var b = base;
    try testing.expect(a.peerEql(&b));
    a.peer = .{ .ip = v4(10, 0, 0, 2), .prefix_len = 24 };
    try testing.expect(!a.peerEql(&b));
    try testing.expect(!b.peerEql(&a));
    b.peer = .{ .ip = v4(10, 0, 0, 2), .prefix_len = 24 };
    try testing.expect(a.peerEql(&b));
    b.peer.?.prefix_len = 25;
    try testing.expect(!a.peerEql(&b));
    b.peer = .{ .ip = v4(10, 0, 0, 3), .prefix_len = 24 };
    try testing.expect(!a.peerEql(&b));
}

// --- Neighbor requests ------------------------------------------------------

test "neighbor request is exactly the header, destination and hardware address" {
    const n = Neigh{
        .link_index = 3,
        .state = nl.NUD_PERMANENT,
        .ip = v4(10, 50, 0, 2),
        .hardware_addr = .{ 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x01 },
    };
    var req = buildNeigh(&n);
    const expected = [_]u8{ nl.FAMILY_V4, 0, 0, 0 } ++ nl.uint32Attr(3) ++ // family, padding, ifindex
        [_]u8{ 0x80, 0, 0, 0 } ++ // state, flags, type
        [_]u8{ 8, 0, 1, 0, 10, 50, 0, 2 } ++ // NDA_DST
        [_]u8{ 10, 0, 2, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x01, 0, 0 }; // NDA_LLADDR
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
    }
    try testing.expect(!req.overflowed);
}

test "neighbor request takes the family from the address unless given" {
    var from_v6 = buildNeigh(&.{ .ip = v6(9) });
    try testing.expectEqual(nl.FAMILY_V6, neighHeader(&from_v6).family);
    try expectAttrs(neighAttrs(&from_v6), &.{.{ .type_ = nl.NDA_DST, .data = v6(9).toBytes() }});

    var given = buildNeigh(&.{ .family = neigh.AF_BRIDGE, .ip = v4(10, 0, 0, 1) });
    try testing.expectEqual(neigh.AF_BRIDGE, neighHeader(&given).family);
}

test "bridge FDB request without an address has no destination" {
    const n = Neigh{
        .family = neigh.AF_BRIDGE,
        .link_index = 5,
        .state = nl.NUD_PERMANENT | nl.NUD_NOARP,
        .flags = nl.NTF_MASTER,
        .type_ = 1,
        .hardware_addr = .{ 2, 0, 0, 0, 0, 9 },
        .vlan = 100,
        .master_index = 4,
    };
    var req = buildNeigh(&n);
    const hdr = neighHeader(&req);
    try testing.expectEqual(@as(u16, 0xc0), hdr.state);
    try testing.expectEqual(nl.NTF_MASTER, hdr.flags);
    try testing.expectEqual(@as(u8, 1), hdr.type_);
    try testing.expectEqual(@as(i32, 5), hdr.ifindex);
    try expectAttrs(neighAttrs(&req), &.{
        .{ .type_ = nl.NDA_LLADDR, .data = &.{ 2, 0, 0, 0, 0, 9 } },
        .{ .type_ = nl.NDA_VLAN, .data = &nl.uint16Attr(100) },
        .{ .type_ = nl.NDA_MASTER, .data = &nl.uint32Attr(4) },
    });

    // Outside the bridge family a zero address is still a destination.
    var arp = buildNeigh(&.{ .link_index = 5 });
    try expectAttrs(neighAttrs(&arp), &.{.{ .type_ = nl.NDA_DST, .data = &.{ 0, 0, 0, 0 } }});
}

test "VXLAN FDB request carries remote, VNIs, port, device and nexthop" {
    const n = Neigh{
        .family = neigh.AF_BRIDGE,
        .link_index = 8,
        .state = nl.NUD_PERMANENT,
        .flags = nl.NTF_SELF,
        .flags_ext = neigh.NTF_EXT_LOCKED,
        .ip = v4(192, 0, 2, 1),
        .hardware_addr = @splat(0),
        .vni = 0x010203,
        .port = 4789,
        .via_index = 2,
        .src_vni = 77,
        .nh_id = 12,
        .protocol = 4,
    };
    var req = buildNeigh(&n);
    try expectAttrs(neighAttrs(&req), &.{
        .{ .type_ = nl.NDA_DST, .data = &.{ 192, 0, 2, 1 } },
        .{ .type_ = nl.NDA_LLADDR, .data = &.{ 0, 0, 0, 0, 0, 0 } },
        .{ .type_ = nl.NDA_FLAGS_EXT, .data = &nl.uint32Attr(2) },
        .{ .type_ = nl.NDA_VNI, .data = &nl.uint32Attr(0x010203) },
        // 4789 in network byte order.
        .{ .type_ = nl.NDA_PORT, .data = &.{ 0x12, 0xb5 } },
        .{ .type_ = nl.NDA_IFINDEX, .data = &nl.uint32Attr(2) },
        .{ .type_ = neigh.NDA_SRC_VNI, .data = &nl.uint32Attr(77) },
        .{ .type_ = neigh.NDA_NH_ID, .data = &nl.uint32Attr(12) },
        .{ .type_ = neigh.NDA_PROTOCOL, .data = &.{4} },
    });
}

test "an IP link-layer address takes precedence over a hardware address" {
    var req = buildNeigh(&.{
        .link_index = 2,
        .ip = v4(198, 51, 100, 2),
        .ll_ip_addr = v4(198, 51, 100, 1),
        .hardware_addr = .{ 1, 2, 3, 4, 5, 6 },
    });
    try expectAttrs(neighAttrs(&req), &.{
        .{ .type_ = nl.NDA_DST, .data = &.{ 198, 51, 100, 2 } },
        .{ .type_ = nl.NDA_LLADDR, .data = &.{ 198, 51, 100, 1 } },
    });
}

test "neighbor dump request sends only what strict checking accepts" {
    var all = nl.NetlinkRequest.init(nl.RTM_GETNEIGH, nl.NLM_F_DUMP);
    neigh.buildNeighListRequest(&all, .{});
    try testing.expectEqualSlices(u8, &@as([12]u8, @splat(0)), all.data_buf[0..all.data_len]);

    // Link and master travel as attributes; state, type and flags other than
    // the proxy flag stay out of the header.
    var filtered = nl.NetlinkRequest.init(nl.RTM_GETNEIGH, nl.NLM_F_DUMP);
    neigh.buildNeighListRequest(&filtered, .{
        .family = nl.FAMILY_V4,
        .link_index = 6,
        .state = nl.NUD_REACHABLE,
        .type_ = 1,
        .flags = nl.NTF_PROXY | neigh.NTF_ROUTER,
        .master_index = 9,
        .vlan = 5,
        .vni = 6,
    });
    const hdr = neighHeader(&filtered);
    try testing.expectEqual(nl.FAMILY_V4, hdr.family);
    try testing.expectEqual(@as(i32, 0), hdr.ifindex);
    try testing.expectEqual(@as(u16, 0), hdr.state);
    try testing.expectEqual(@as(u8, 0), hdr.type_);
    try testing.expectEqual(nl.NTF_PROXY, hdr.flags);
    try expectAttrs(neighAttrs(&filtered), &.{
        .{ .type_ = nl.NDA_IFINDEX, .data = &nl.uint32Attr(6) },
        .{ .type_ = nl.NDA_MASTER, .data = &nl.uint32Attr(9) },
    });
}

test "FDB dump request names the port in the header" {
    var req = nl.NetlinkRequest.init(nl.RTM_GETNEIGH, nl.NLM_F_DUMP);
    neigh.buildNeighListRequest(&req, .{
        .family = neigh.AF_BRIDGE,
        .link_index = 6,
        .flags = nl.NTF_PROXY | nl.NTF_SELF,
        .state = nl.NUD_PERMANENT,
    });
    const hdr = neighHeader(&req);
    try testing.expectEqual(neigh.AF_BRIDGE, hdr.family);
    try testing.expectEqual(@as(i32, 6), hdr.ifindex);
    try testing.expectEqual(@as(u8, 0), hdr.flags);
    try testing.expectEqual(@as(u16, 0), hdr.state);
    try testing.expectEqual(@as(usize, 0), neighAttrs(&req).len);

    var with_master = nl.NetlinkRequest.init(nl.RTM_GETNEIGH, nl.NLM_F_DUMP);
    neigh.buildNeighListRequest(&with_master, .{ .family = neigh.AF_BRIDGE, .master_index = 3 });
    try expectAttrs(neighAttrs(&with_master), &.{
        .{ .type_ = nl.NDA_MASTER, .data = &nl.uint32Attr(3) },
    });
}

// --- Neighbor messages ------------------------------------------------------

test "parseNeighMsg decodes a neighbor with cache information" {
    var m = MsgBuilder{};
    m.header(nl.NdMsg{ .family = nl.FAMILY_V4, .ifindex = 4, .state = nl.NUD_STALE, .flags = neigh.NTF_ROUTER, .type_ = 1 });
    m.attr(nl.NDA_DST, &.{ 10, 0, 0, 7 });
    m.attr(nl.NDA_LLADDR, &.{ 0x52, 0x54, 0, 1, 2, 3 });
    m.attr(nl.NDA_PROBES, &nl.uint32Attr(1));
    m.attr(nl.NDA_CACHEINFO, std.mem.asBytes(&neigh.NdaCacheInfo{ .confirmed = 11, .used = 22, .updated = 33, .refcnt = 1 }));
    m.attr(nl.NDA_FLAGS_EXT, &nl.uint32Attr(neigh.NTF_EXT_MANAGED));
    m.attr(neigh.NDA_PROTOCOL, &.{3});

    const n = neigh.parseNeighMsg(m.bytes());
    try testing.expectEqual(nl.FAMILY_V4, n.family);
    try testing.expectEqual(@as(i32, 4), n.link_index);
    try testing.expectEqual(nl.NUD_STALE, n.state);
    try testing.expectEqual(neigh.NTF_ROUTER, n.flags);
    try testing.expectEqual(@as(u8, 1), n.type_);
    try testing.expect(n.ip.eql(v4(10, 0, 0, 7)));
    try testing.expectEqual([6]u8{ 0x52, 0x54, 0, 1, 2, 3 }, n.hardware_addr.?);
    try testing.expect(n.ll_ip_addr == null);
    try testing.expectEqual(@as(u32, 11), n.confirmed);
    try testing.expectEqual(@as(u32, 22), n.used);
    try testing.expectEqual(@as(u32, 33), n.updated);
    try testing.expectEqual(neigh.NTF_EXT_MANAGED, n.flags_ext);
    try testing.expectEqual(@as(u8, 3), n.protocol);
}

test "parseNeighMsg decodes a VXLAN FDB entry" {
    var m = MsgBuilder{};
    m.header(nl.NdMsg{ .family = neigh.AF_BRIDGE, .ifindex = 9, .state = nl.NUD_PERMANENT | nl.NUD_NOARP, .flags = nl.NTF_SELF });
    m.attr(nl.NDA_LLADDR, &.{ 0, 0, 0, 0, 0, 0 });
    m.attr(nl.NDA_DST, &.{ 192, 0, 2, 9 });
    m.attr(nl.NDA_PORT, &.{ 0x12, 0xb6 });
    m.attr(nl.NDA_VNI, &nl.uint32Attr(1000));
    m.attr(nl.NDA_IFINDEX, &nl.uint32Attr(2));
    m.attr(nl.NDA_MASTER, &nl.uint32Attr(3));
    m.attr(nl.NDA_VLAN, &nl.uint16Attr(42));
    m.attr(neigh.NDA_SRC_VNI, &nl.uint32Attr(2000));
    m.attr(neigh.NDA_NH_ID, &nl.uint32Attr(15));

    const n = neigh.parseNeighMsg(m.bytes());
    try testing.expectEqual(neigh.AF_BRIDGE, n.family);
    try testing.expectEqual([6]u8{ 0, 0, 0, 0, 0, 0 }, n.hardware_addr.?);
    try testing.expect(n.ip.eql(v4(192, 0, 2, 9)));
    try testing.expectEqual(@as(u16, 4790), n.port);
    try testing.expectEqual(@as(u32, 1000), n.vni);
    try testing.expectEqual(@as(i32, 2), n.via_index);
    try testing.expectEqual(@as(i32, 3), n.master_index);
    try testing.expectEqual(@as(u16, 42), n.vlan);
    try testing.expectEqual(@as(u32, 2000), n.src_vni);
    try testing.expectEqual(@as(u32, 15), n.nh_id);
}

test "parseNeighMsg tells hardware and IP link-layer addresses apart by length" {
    var ll4 = MsgBuilder{};
    ll4.header(nl.NdMsg{ .family = nl.FAMILY_V4, .ifindex = 4 });
    ll4.attr(nl.NDA_DST, &.{ 198, 51, 100, 2 });
    ll4.attr(nl.NDA_LLADDR, &.{ 198, 51, 100, 1 });
    const a = neigh.parseNeighMsg(ll4.bytes());
    try testing.expect(a.hardware_addr == null);
    try testing.expect(a.ll_ip_addr.?.eql(v4(198, 51, 100, 1)));
    try testing.expect(a.ip.eql(v4(198, 51, 100, 2)));

    var ll6 = MsgBuilder{};
    ll6.header(nl.NdMsg{ .family = nl.FAMILY_V6, .ifindex = 4 });
    ll6.attr(nl.NDA_LLADDR, v6(5).toBytes());
    const b = neigh.parseNeighMsg(ll6.bytes());
    try testing.expect(b.ll_ip_addr.?.eql(v6(5)));
    // Without a destination the address stays all zeros.
    try testing.expect(b.ip.isZero());

    // A 20-byte InfiniBand address fits neither.
    var ib = MsgBuilder{};
    ib.header(nl.NdMsg{ .family = nl.FAMILY_V4, .ifindex = 4 });
    ib.attr(nl.NDA_LLADDR, &@as([20]u8, @splat(7)));
    const c = neigh.parseNeighMsg(ib.bytes());
    try testing.expect(c.hardware_addr == null);
    try testing.expect(c.ll_ip_addr == null);
}

test "parseNeighMsg survives truncated and malformed input" {
    const empty = neigh.parseNeighMsg(&.{ 2, 0, 0 });
    try testing.expectEqual(@as(u8, 0), empty.family);
    try testing.expect(empty.ip.isZero());

    var m = MsgBuilder{};
    m.header(nl.NdMsg{ .family = nl.FAMILY_V4, .ifindex = 4, .state = nl.NUD_REACHABLE });
    m.attr(nl.NDA_DST, &.{ 10, 0, 0 });
    m.attr(nl.NDA_VLAN, &.{1});
    m.attr(nl.NDA_PORT, &.{1});
    m.attr(nl.NDA_VNI, &.{ 1, 2, 3 });
    m.attr(nl.NDA_IFINDEX, &.{ 1, 2, 3 });
    m.attr(nl.NDA_MASTER, &.{});
    m.attr(nl.NDA_CACHEINFO, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 });
    m.attr(nl.NDA_FLAGS_EXT, &.{ 1, 2 });
    m.attr(neigh.NDA_SRC_VNI, &.{1});
    m.attr(neigh.NDA_NH_ID, &.{1});
    m.attr(neigh.NDA_PROTOCOL, &.{});
    const n = neigh.parseNeighMsg(m.bytes());
    try testing.expectEqual(nl.NUD_REACHABLE, n.state);
    try testing.expect(n.ip.isZero());
    try testing.expectEqual(@as(u16, 0), n.vlan);
    try testing.expectEqual(@as(u16, 0), n.port);
    try testing.expectEqual(@as(u32, 0), n.vni);
    try testing.expectEqual(@as(i32, 0), n.via_index);
    try testing.expectEqual(@as(i32, 0), n.master_index);
    try testing.expectEqual(@as(u32, 0), n.confirmed);
    try testing.expectEqual(@as(u32, 0), n.flags_ext);
    try testing.expectEqual(@as(u32, 0), n.src_vni);
    try testing.expectEqual(@as(u32, 0), n.nh_id);
    try testing.expectEqual(@as(u8, 0), n.protocol);

    // An attribute running past the end of the message ends parsing.
    var cut = MsgBuilder{};
    cut.header(nl.NdMsg{ .family = nl.FAMILY_V4, .ifindex = 4 });
    cut.attr(nl.NDA_DST, &.{ 10, 0, 0, 1 });
    cut.attr(nl.NDA_LLADDR, &.{ 1, 2, 3, 4, 5, 6 });
    const whole = cut.bytes();
    const partial = neigh.parseNeighMsg(whole[0 .. whole.len - 4]);
    try testing.expect(partial.ip.eql(v4(10, 0, 0, 1)));
    try testing.expect(partial.hardware_addr == null);
}

test "neighbor request round-trips through parseNeighMsg" {
    const n = Neigh{
        .family = neigh.AF_BRIDGE,
        .link_index = 8,
        .state = nl.NUD_PERMANENT,
        .flags = nl.NTF_SELF,
        .flags_ext = neigh.NTF_EXT_LOCKED,
        .ip = v6(3),
        .hardware_addr = .{ 1, 2, 3, 4, 5, 6 },
        .vlan = 7,
        .vni = 8,
        .master_index = 9,
        .port = 10,
        .via_index = 11,
        .src_vni = 12,
        .nh_id = 13,
        .protocol = 14,
    };
    var req = buildNeigh(&n);
    const parsed = neigh.parseNeighMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqualDeep(n, parsed);
}

test "NeighFilter matches on every field it names" {
    const n = Neigh{
        .family = nl.FAMILY_V4,
        .link_index = 3,
        .state = nl.NUD_REACHABLE,
        .type_ = 1,
        .flags = nl.NTF_PROXY | neigh.NTF_ROUTER,
        .master_index = 5,
        .vlan = 10,
        .vni = 20,
    };
    const Filter = neigh.NeighFilter;
    try testing.expect((Filter{}).matches(&n));
    try testing.expect((Filter{ .family = nl.FAMILY_V4 }).matches(&n));
    try testing.expect(!(Filter{ .family = nl.FAMILY_V6 }).matches(&n));
    try testing.expect((Filter{ .link_index = 3 }).matches(&n));
    try testing.expect(!(Filter{ .link_index = 4 }).matches(&n));
    // Any of the named states.
    try testing.expect((Filter{ .state = nl.NUD_REACHABLE | nl.NUD_STALE }).matches(&n));
    try testing.expect(!(Filter{ .state = nl.NUD_STALE | nl.NUD_PERMANENT }).matches(&n));
    try testing.expect((Filter{ .type_ = 1 }).matches(&n));
    try testing.expect(!(Filter{ .type_ = 2 }).matches(&n));
    // All of the named flags.
    try testing.expect((Filter{ .flags = nl.NTF_PROXY }).matches(&n));
    try testing.expect((Filter{ .flags = nl.NTF_PROXY | neigh.NTF_ROUTER }).matches(&n));
    try testing.expect(!(Filter{ .flags = nl.NTF_PROXY | nl.NTF_SELF }).matches(&n));
    try testing.expect((Filter{ .master_index = 5 }).matches(&n));
    try testing.expect(!(Filter{ .master_index = 6 }).matches(&n));
    try testing.expect((Filter{ .vlan = 10 }).matches(&n));
    try testing.expect(!(Filter{ .vlan = 11 }).matches(&n));
    try testing.expect((Filter{ .vni = 20 }).matches(&n));
    try testing.expect(!(Filter{ .vni = 21 }).matches(&n));
}

test "Neigh prints as address and hardware address" {
    var buf: [96]u8 = undefined;
    const n = Neigh{ .ip = v4(10, 0, 0, 2), .hardware_addr = .{ 0xaa, 0xbb, 0x0c, 0xdd, 0, 1 } };
    try testing.expectEqualStrings("10.0.0.2 aa:bb:0c:dd:00:01", try std.fmt.bufPrint(&buf, "{f}", .{n}));
    const bare = Neigh{ .ip = v4(10, 0, 0, 2) };
    try testing.expectEqualStrings("10.0.0.2", try std.fmt.bufPrint(&buf, "{f}", .{bare}));
}

test "Nexthop prints its identifying fields" {
    var buf: [128]u8 = undefined;
    const nh = types.Nexthop{ .id = 7, .oif = 2, .gateway = v4(10, 0, 0, 1), .protocol = .static_ };
    try testing.expectEqualStrings(
        "{ID: 7 Blackhole: false OIF: 2 Gateway: 10.0.0.1 Protocol: 4}",
        try std.fmt.bufPrint(&buf, "{f}", .{nh}),
    );
    const hole = types.Nexthop{ .id = 8, .blackhole = true };
    try testing.expectEqualStrings(
        "{ID: 8 Blackhole: true OIF: 0 Gateway: <nil> Protocol: 0}",
        try std.fmt.bufPrint(&buf, "{f}", .{hole}),
    );
}

// --- Kernel-backed tests ----------------------------------------------------

const EEXIST = 17;
const EINVAL = 22;
const ENOENT = 2;
const EOPNOTSUPP = 95;

// Creates a link of the given kind with raw IFLA_INFO_DATA. Skips the test
// when the kernel does not know the kind.
fn addLink(sock: *nl.NetlinkSocket, name: []const u8, kind: []const u8, info_data: []const u8) !i32 {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    var msg = nl.IfInfoMsg{ .family = 0 };
    req.addData(std.mem.asBytes(&msg));

    var name_buf: [nl.IFNAMSIZ]u8 = @splat(0);
    @memcpy(name_buf[0..name.len], name);
    var name_attr = nl.RtAttr.init(testing.allocator, nl.IFLA_IFNAME, name_buf[0 .. name.len + 1]);
    defer name_attr.deinit();
    req.addRtAttr(&name_attr);

    var info = nl.RtAttr.init(testing.allocator, nl.IFLA_LINKINFO, null);
    defer info.deinit();
    _ = try info.addChild(nl.IFLA_INFO_KIND, kind);
    if (info_data.len > 0) _ = try info.addChild(nl.IFLA_INFO_DATA, info_data);
    req.addRtAttr(&info);

    const result = req.executeAlloc(sock, testing.allocator) catch |err| {
        if (sock.last_errno == EOPNOTSUPP or sock.last_errno == ENOENT) return error.SkipZigTest;
        return err;
    };
    for (result) |item| testing.allocator.free(item);
    testing.allocator.free(result);

    return (try link.linkByName(sock, name)).index;
}

fn delLink(sock: *nl.NetlinkSocket, index: i32) void {
    link.linkDel(sock, index) catch {};
}

fn listAddrs(sock: *nl.NetlinkSocket, index: i32, family: u8) ![]Addr {
    return addr.addrList(sock, index, family, testing.allocator);
}

fn expectAddrCount(sock: *nl.NetlinkSocket, index: i32, family: u8, count: usize) !void {
    const addrs = try listAddrs(sock, index, family);
    defer testing.allocator.free(addrs);
    try testing.expectEqual(count, addrs.len);
}

const AddrCase = struct {
    addr: Addr,
    label: ?[]const u8 = null,
    // Flags the kernel is expected to report.
    flags: u32 = addr.IFA_F_PERMANENT,
};

const AddrOp = *const fn (*nl.NetlinkSocket, i32, *const Addr) addr.AddrError!void;

// Adds each address with `op`, checks how the kernel lists it, and deletes
// it again. The link stays down so that it has no other address.
fn checkAddrCases(op: AddrOp) !void {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_addr0", "dummy", &.{});
    defer delLink(&sock, index);

    const address = v4(127, 0, 0, 2);
    const cases = [_]AddrCase{
        .{ .addr = .{ .ip = address, .prefix_len = 32 } },
        .{ .addr = .{ .ip = address, .prefix_len = 32 }, .label = "zt_addr0:x" },
        .{ .addr = .{ .ip = address, .prefix_len = 32, .scope = nl.RT_SCOPE_NOWHERE } },
        .{ .addr = .{ .ip = address, .prefix_len = 32, .peer = .{ .ip = v4(127, 0, 0, 3), .prefix_len = 24 } } },
        .{ .addr = .{ .ip = address, .prefix_len = 24, .scope = nl.RT_SCOPE_LINK } },
    };

    for (cases) |case| {
        var wanted = case.addr;
        if (case.label) |label| wanted.setLabel(label);

        try op(&sock, index, &wanted);

        const addrs = try listAddrs(&sock, index, nl.FAMILY_ALL);
        defer testing.allocator.free(addrs);
        try testing.expectEqual(@as(usize, 1), addrs.len);
        const got = addrs[0];

        try testing.expect(got.eql(&wanted));
        try testing.expect(got.peerEql(&wanted));
        // Without a label the kernel uses the name of the link.
        try testing.expectEqualStrings(case.label orelse "zt_addr0", got.getLabel());
        try testing.expectEqual(case.flags, got.flags);
        try testing.expectEqual(wanted.scope, got.scope);
        try testing.expectEqual(index, got.link_index);

        // Asking for IPv4 gives the same answer; a family the kernel does
        // not know gives none.
        try expectAddrCount(&sock, index, nl.FAMILY_V4, 1);
        try expectAddrCount(&sock, index, nl.FAMILY_V6, 0);
        try expectAddrCount(&sock, index, 0x8, 0);

        // What was listed is enough to delete the address.
        try addr.addrDel(&sock, index, &got);
        try expectAddrCount(&sock, index, nl.FAMILY_ALL, 0);
    }
}

test "addrAdd: plain, labelled, scoped and peer addresses" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try checkAddrCases(addr.addrAdd);
}

test "addrReplace: plain, labelled, scoped and peer addresses" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try checkAddrCases(addr.addrReplace);
}

test "addrAdd refuses a duplicate that addrReplace accepts" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_addr1", "dummy", &.{});
    defer delLink(&sock, index);

    // Once with the link passed in, once with the link taken from the address.
    for ([_]i32{ index, 0 }) |link_arg| {
        const a = Addr{ .ip = v4(127, 0, 0, 2), .prefix_len = 24, .link_index = index };

        try addr.addrAdd(&sock, link_arg, &a);
        try expectAddrCount(&sock, index, nl.FAMILY_ALL, 1);

        try testing.expectError(error.NetlinkError, addr.addrAdd(&sock, link_arg, &a));
        try testing.expectEqual(@as(u32, EEXIST), sock.last_errno);

        try addr.addrReplace(&sock, link_arg, &a);
        try expectAddrCount(&sock, index, nl.FAMILY_ALL, 1);

        try addr.addrDel(&sock, link_arg, &a);
        try expectAddrCount(&sock, index, nl.FAMILY_ALL, 0);
    }
}

test "address broadcast: computed, given and suppressed" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_addr2", "dummy", &.{});
    defer delLink(&sock, index);

    const Case = struct { given: ?nl.Address, listed: ?nl.Address };
    const cases = [_]Case{
        .{ .given = null, .listed = v4(10, 77, 0, 255) },
        .{ .given = v4(10, 77, 0, 99), .listed = v4(10, 77, 0, 99) },
        .{ .given = v4(0, 0, 0, 0), .listed = null },
    };
    for (cases) |case| {
        const a = Addr{ .ip = v4(10, 77, 0, 1), .prefix_len = 24, .broadcast = case.given };
        try addr.addrAdd(&sock, index, &a);
        {
            const addrs = try listAddrs(&sock, index, nl.FAMILY_V4);
            defer testing.allocator.free(addrs);
            try testing.expectEqual(@as(usize, 1), addrs.len);
            if (case.listed) |want| {
                try testing.expect(addrs[0].broadcast.?.eql(want));
            } else {
                try testing.expect(addrs[0].broadcast == null);
            }
        }
        try addr.addrDel(&sock, index, &a);
    }
}

test "address lifetimes, wide flags, metric and protocol" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_addr3", "dummy", &.{});
    defer delLink(&sock, index);

    // Lifetimes make the address non-permanent and count down from there.
    const timed = Addr{ .ip = v4(10, 78, 0, 1), .prefix_len = 24, .preferred_lft = 1800, .valid_lft = 3600 };
    try addr.addrAdd(&sock, index, &timed);
    {
        const addrs = try listAddrs(&sock, index, nl.FAMILY_V4);
        defer testing.allocator.free(addrs);
        try testing.expectEqual(@as(usize, 1), addrs.len);
        try testing.expectEqual(@as(u32, 0), addrs[0].flags & addr.IFA_F_PERMANENT);
        try testing.expect(addrs[0].valid_lft <= 3600 and addrs[0].valid_lft > 3500);
        try testing.expect(addrs[0].preferred_lft <= 1800 and addrs[0].preferred_lft > 1700);
    }
    try addr.addrDel(&sock, index, &timed);

    // A permanent address reports infinite lifetimes.
    const forever = Addr{ .ip = v4(10, 78, 0, 1), .prefix_len = 24 };
    try addr.addrAdd(&sock, index, &forever);
    {
        const addrs = try listAddrs(&sock, index, nl.FAMILY_V4);
        defer testing.allocator.free(addrs);
        try testing.expectEqual(addr.INFINITY_LIFE_TIME, addrs[0].valid_lft);
        try testing.expectEqual(addr.INFINITY_LIFE_TIME, addrs[0].preferred_lft);
        try testing.expectEqual(@as(u32, 0), addrs[0].metric);
    }
    try addr.addrDel(&sock, index, &forever);

    // A flag above 0xff, a route metric and an origin.
    const fancy = Addr{
        .ip = v4(10, 78, 0, 1),
        .prefix_len = 24,
        .flags = addr.IFA_F_NOPREFIXROUTE,
        .metric = 99,
        .protocol = 42,
    };
    try addr.addrAdd(&sock, index, &fancy);
    {
        const addrs = try listAddrs(&sock, index, nl.FAMILY_V4);
        defer testing.allocator.free(addrs);
        try testing.expectEqual(@as(usize, 1), addrs.len);
        try testing.expectEqual(addr.IFA_F_NOPREFIXROUTE | addr.IFA_F_PERMANENT, addrs[0].flags);
        try testing.expectEqual(@as(u32, 99), addrs[0].metric);
        // IFA_PROTO needs Linux 5.18; older kernels ignore it.
        if (addrs[0].protocol != 0) try testing.expectEqual(@as(u8, 42), addrs[0].protocol);
    }
    try addr.addrDel(&sock, index, &fancy);
}

test "IPv6 address with and without a peer" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_addr4", "dummy", &.{});
    defer delLink(&sock, index);

    const plain = Addr{ .ip = v6(1), .prefix_len = 64, .flags = addr.IFA_F_NODAD };
    addr.addrAdd(&sock, index, &plain) catch |err| {
        // IPv6 may be disabled.
        if (sock.last_errno == EOPNOTSUPP) return error.SkipZigTest;
        return err;
    };
    {
        const addrs = try listAddrs(&sock, index, nl.FAMILY_V6);
        defer testing.allocator.free(addrs);
        try testing.expectEqual(@as(usize, 1), addrs.len);
        try testing.expect(addrs[0].eql(&plain));
        try testing.expect(addrs[0].peer == null);
        try testing.expect(addrs[0].flags & addr.IFA_F_NODAD != 0);
        try testing.expectEqual(@as(usize, 0), addrs[0].getLabel().len);
    }
    try expectAddrCount(&sock, index, nl.FAMILY_V4, 0);
    try addr.addrDel(&sock, index, &plain);

    const pointopoint = Addr{
        .ip = v6(1),
        .prefix_len = 128,
        .peer = .{ .ip = v6(2), .prefix_len = 128 },
        .flags = addr.IFA_F_NODAD,
    };
    try addr.addrAdd(&sock, index, &pointopoint);
    {
        const addrs = try listAddrs(&sock, index, nl.FAMILY_V6);
        defer testing.allocator.free(addrs);
        try testing.expectEqual(@as(usize, 1), addrs.len);
        try testing.expect(addrs[0].eql(&pointopoint));
        try testing.expect(addrs[0].peerEql(&pointopoint));
        try addr.addrDel(&sock, index, &addrs[0]);
    }
    try expectAddrCount(&sock, index, nl.FAMILY_ALL, 0);
}

test "addrListWithOptions filters by link" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const first = try addLink(&sock, "zt_addr5", "dummy", &.{});
    defer delLink(&sock, first);
    const second = try addLink(&sock, "zt_addr6", "dummy", &.{});
    defer delLink(&sock, second);

    try addr.addrAdd(&sock, first, &.{ .ip = v4(10, 79, 0, 1), .prefix_len = 24 });
    try addr.addrAdd(&sock, second, &.{ .ip = v4(10, 79, 1, 1), .prefix_len = 24 });
    try addr.addrAdd(&sock, second, &.{ .ip = v4(10, 79, 2, 1), .prefix_len = 24 });

    const of_second = try addr.addrListWithOptions(&sock, .{ .link_index = second }, testing.allocator);
    defer testing.allocator.free(of_second);
    try testing.expectEqual(@as(usize, 2), of_second.len);
    for (of_second) |a| try testing.expectEqual(second, a.link_index);

    // Every link: both of ours are in there.
    const all = try addr.addrListWithOptions(&sock, .{ .family = nl.FAMILY_V4 }, testing.allocator);
    defer testing.allocator.free(all);
    var ours: usize = 0;
    for (all) |a| {
        if (a.link_index == first or a.link_index == second) ours += 1;
    }
    try testing.expectEqual(@as(usize, 3), ours);
}

fn openNetns() !linux.fd_t {
    const rc = linux.open("/proc/self/ns/net", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    return @intCast(rc);
}

test "addrListWithOptions lists the addresses of another network namespace" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    // Step into a fresh namespace just long enough to keep a handle on it
    // and a socket in it.
    const home = try openNetns();
    defer _ = linux.close(home);
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.SkipZigTest;
    const away_or_err = openNetns();
    const inner_or_err = nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    if (linux.errno(linux.setns(home, linux.CLONE.NEWNET)) != .SUCCESS) @panic("cannot return to the original network namespace");
    const away = try away_or_err;
    defer _ = linux.close(away);
    var inner = try inner_or_err;
    defer inner.close();

    // The loopback device of the new namespace gets an address of its own.
    const marker = Addr{ .ip = v4(10, 81, 0, 1), .prefix_len = 32 };
    try addr.addrAdd(&inner, 1, &marker);

    // RTM_NEWNSID (88) gives the namespace an id as seen from here:
    // NETNSA_NSID = 1, NETNSA_FD = 3.
    const nsid: i32 = 4711;
    var req = nl.NetlinkRequest.init(88, nl.NLM_F_CREATE | nl.NLM_F_ACK);
    req.addData(&.{ 0, 0, 0, 0 });
    var ids = MsgBuilder{};
    ids.attr(3, &nl.uint32Attr(@intCast(away)));
    ids.attr(1, &nl.uint32Attr(@bitCast(nsid)));
    req.addData(ids.bytes());
    const ack = try req.executeAlloc(&sock, testing.allocator);
    for (ack) |item| testing.allocator.free(item);
    testing.allocator.free(ack);

    const there = try addr.addrListWithOptions(&sock, .{ .family = nl.FAMILY_V4, .target_netnsid = nsid }, testing.allocator);
    defer testing.allocator.free(there);
    try testing.expectEqual(@as(usize, 1), there.len);
    try testing.expect(there[0].eql(&marker));
    try testing.expectEqual(@as(i32, 1), there[0].link_index);

    // Filtered by link, and absent from this namespace.
    const there_lo = try addr.addrListWithOptions(&sock, .{ .link_index = 1, .target_netnsid = nsid }, testing.allocator);
    defer testing.allocator.free(there_lo);
    try testing.expectEqual(@as(usize, 1), there_lo.len);

    const here = try addr.addrList(&sock, 0, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(here);
    for (here) |a| try testing.expect(!a.eql(&marker));

    // A namespace id that is not assigned makes the dump itself fail.
    try testing.expectError(error.NetlinkError, addr.addrListWithOptions(&sock, .{ .family = nl.FAMILY_V4, .target_netnsid = 0x7ffffff0 }, testing.allocator));
    try testing.expect(sock.last_errno != 0);
}

const ArpEntry = struct { ip: nl.Address, mac: [6]u8 };

fn findNeigh(list: []const Neigh, ip: nl.Address) ?Neigh {
    for (list) |n| {
        if (n.ip.eql(ip)) return n;
    }
    return null;
}

test "neighAdd, neighList and neighDel on a dummy link" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_neigh0", "dummy", &.{});
    defer delLink(&sock, index);

    var table: [5]ArpEntry = undefined;
    for (&table, 1..) |*entry, i| {
        entry.* = .{ .ip = v4(10, 99, 0, @intCast(i)), .mac = .{ 0xaa, 0xbb, 0xcc, 0xdd, 0, @intCast(i) } };
    }

    for (table) |entry| {
        try neigh.neighAdd(&sock, &.{
            .link_index = index,
            .state = nl.NUD_REACHABLE,
            .ip = entry.ip,
            .hardware_addr = entry.mac,
        });
    }

    {
        const dump = try neigh.neighList(&sock, index, 0, testing.allocator);
        defer testing.allocator.free(dump);
        for (table) |entry| {
            const n = findNeigh(dump, entry.ip) orelse return error.TestExpectedNeighbor;
            try testing.expectEqual(entry.mac, n.hardware_addr.?);
            try testing.expectEqual(index, n.link_index);
            try testing.expectEqual(nl.FAMILY_V4, n.family);
        }
        for (dump) |n| try testing.expectEqual(index, n.link_index);
    }

    // Adding again fails, replacing changes the hardware address.
    try testing.expectError(error.NetlinkError, neigh.neighAdd(&sock, &.{
        .link_index = index,
        .state = nl.NUD_REACHABLE,
        .ip = table[0].ip,
        .hardware_addr = table[0].mac,
    }));
    try testing.expectEqual(@as(u32, EEXIST), sock.last_errno);
    try neigh.neighSet(&sock, &.{
        .link_index = index,
        .state = nl.NUD_PERMANENT,
        .ip = table[0].ip,
        .hardware_addr = .{ 2, 2, 2, 2, 2, 2 },
    });
    {
        const dump = try neigh.neighList(&sock, index, nl.FAMILY_V4, testing.allocator);
        defer testing.allocator.free(dump);
        const n = findNeigh(dump, table[0].ip).?;
        try testing.expectEqual([6]u8{ 2, 2, 2, 2, 2, 2 }, n.hardware_addr.?);
        try testing.expectEqual(nl.NUD_PERMANENT, n.state);
    }

    for (table) |entry| {
        try neigh.neighDel(&sock, &.{ .link_index = index, .ip = entry.ip, .hardware_addr = entry.mac });
    }
    // The permanent entry is gone at once; the others may linger as failed
    // entries until the cache drops them.
    {
        const dump = try neigh.neighListExecute(&sock, .{ .link_index = index, .state = nl.NUD_PERMANENT }, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expectEqual(@as(usize, 0), dump.len);
    }
}

test "neighbor proxies: add, neighProxyList and delete" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_neigh1", "dummy", &.{});
    defer delLink(&sock, index);

    var proxies: [5]nl.Address = undefined;
    for (&proxies, 1..) |*ip, i| ip.* = v4(10, 99, 0, @intCast(i));

    for (proxies) |ip| {
        try neigh.neighAdd(&sock, &.{ .link_index = index, .flags = nl.NTF_PROXY, .ip = ip });
    }

    // Listed by link for every family, and for IPv4 alone.
    for ([_]u8{ 0, nl.FAMILY_V4 }) |family| {
        const dump = try neigh.neighProxyList(&sock, index, family, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expectEqual(proxies.len, dump.len);
        for (proxies) |ip| {
            const n = findNeigh(dump, ip) orelse return error.TestExpectedProxy;
            try testing.expectEqual(index, n.link_index);
            try testing.expect(n.flags & nl.NTF_PROXY != 0);
        }
    }

    // Proxies are not neighbors.
    {
        const dump = try neigh.neighList(&sock, index, nl.FAMILY_V4, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expectEqual(@as(usize, 0), dump.len);
    }

    for (proxies) |ip| {
        try neigh.neighDel(&sock, &.{ .link_index = index, .flags = nl.NTF_PROXY, .ip = ip });
    }
    const dump = try neigh.neighProxyList(&sock, index, 0, testing.allocator);
    defer testing.allocator.free(dump);
    try testing.expectEqual(@as(usize, 0), dump.len);
}

test "neighListExecute filters by state" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_neigh2", "dummy", &.{});
    defer delLink(&sock, index);

    var db8: [16]u8 = @splat(0);
    db8[0..4].* = .{ 0x20, 0x01, 0x0d, 0xb8 };
    db8[15] = 1;
    const reach_v6: nl.Address = .{ .v6 = db8 };
    db8[15] = 0x10;
    const stale_v6: nl.Address = .{ .v6 = db8 };

    const reachable = [_]ArpEntry{
        .{ .ip = v4(198, 51, 100, 1), .mac = .{ 0x44, 0xbb, 0xcc, 0xdd, 0, 1 } },
        .{ .ip = reach_v6, .mac = .{ 0x66, 0xbb, 0xcc, 0xdd, 0, 2 } },
    };
    const stale = [_]ArpEntry{
        .{ .ip = v4(198, 51, 100, 10), .mac = .{ 0x44, 0xbb, 0xcc, 0xdd, 0, 0x10 } },
        .{ .ip = stale_v6, .mac = .{ 0x66, 0xbb, 0xcc, 0xdd, 0, 0x10 } },
    };

    for (reachable) |e| {
        neigh.neighAdd(&sock, &.{ .link_index = index, .state = nl.NUD_REACHABLE, .ip = e.ip, .hardware_addr = e.mac }) catch |err| {
            // IPv6 may be disabled.
            if (sock.last_errno == EOPNOTSUPP or sock.last_errno == 97) return error.SkipZigTest;
            return err;
        };
    }
    for (stale) |e| {
        try neigh.neighAdd(&sock, &.{ .link_index = index, .state = nl.NUD_STALE, .ip = e.ip, .hardware_addr = e.mac });
    }

    {
        const dump = try neigh.neighListExecute(&sock, .{ .link_index = index, .state = nl.NUD_REACHABLE }, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expectEqual(reachable.len, dump.len);
        for (reachable) |e| {
            const n = findNeigh(dump, e.ip) orelse return error.TestExpectedNeighbor;
            try testing.expectEqual(nl.NUD_REACHABLE, n.state);
            try testing.expectEqual(e.mac, n.hardware_addr.?);
        }
        for (stale) |e| try testing.expect(findNeigh(dump, e.ip) == null);
    }
    {
        // Either state, IPv6 only.
        const dump = try neigh.neighListExecute(&sock, .{
            .link_index = index,
            .family = nl.FAMILY_V6,
            .state = nl.NUD_REACHABLE | nl.NUD_STALE,
        }, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expectEqual(@as(usize, 2), dump.len);
        try testing.expect(findNeigh(dump, reach_v6) != null);
        try testing.expect(findNeigh(dump, stale_v6) != null);
    }

    for (reachable ++ stale) |e| {
        try neigh.neighDel(&sock, &.{ .link_index = index, .ip = e.ip, .hardware_addr = e.mac });
    }
}

test "neighbor with an IP link-layer address on a GRE tunnel" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    // IFLA_GRE_LOCAL = 6: a tunnel with a local address and no fixed remote.
    var data = MsgBuilder{};
    data.attr(6, &.{ 127, 0, 0, 1 });
    const index = try addLink(&sock, "zt_neigh3", "gre", data.bytes());
    defer delLink(&sock, index);

    const entry = Neigh{
        .link_index = index,
        .state = nl.NUD_PERMANENT,
        .ip = v4(198, 51, 100, 2),
        .ll_ip_addr = v4(198, 51, 100, 1),
    };
    try neigh.neighAdd(&sock, &entry);

    {
        const dump = try neigh.neighList(&sock, index, 0, testing.allocator);
        defer testing.allocator.free(dump);
        const n = findNeigh(dump, entry.ip) orelse return error.TestExpectedNeighbor;
        try testing.expect(n.ll_ip_addr.?.eql(entry.ll_ip_addr.?));
        try testing.expect(n.hardware_addr == null);
        try testing.expectEqual(nl.NUD_PERMANENT, n.state);
    }

    try neigh.neighDel(&sock, &entry);
    const dump = try neigh.neighList(&sock, index, 0, testing.allocator);
    defer testing.allocator.free(dump);
    try testing.expect(findNeigh(dump, entry.ip) == null);
}

fn findFdb(list: []const Neigh, mac: [6]u8, ip: ?nl.Address) ?Neigh {
    for (list) |n| {
        const hw = n.hardware_addr orelse continue;
        if (!std.mem.eql(u8, &hw, &mac)) continue;
        if (ip) |want| {
            if (!n.ip.eql(want)) continue;
        }
        return n;
    }
    return null;
}

test "bridge FDB entries on a bridge port" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const bridge = try addLink(&sock, "zt_fdbbr", "bridge", &.{});
    defer delLink(&sock, bridge);
    const port = try addLink(&sock, "zt_fdbp0", "dummy", &.{});
    defer delLink(&sock, port);
    const other = try addLink(&sock, "zt_fdbp1", "dummy", &.{});
    defer delLink(&sock, other);
    try link.linkSetMaster(&sock, port, bridge);
    try link.linkSetMaster(&sock, other, bridge);

    const mac = [6]u8{ 0x02, 0xfd, 0xb0, 0, 0, 1 };
    const entry = Neigh{
        .family = neigh.AF_BRIDGE,
        .link_index = port,
        .state = nl.NUD_PERMANENT,
        .flags = nl.NTF_MASTER,
        .hardware_addr = mac,
    };
    try neigh.neighAdd(&sock, &entry);
    try testing.expectError(error.NetlinkError, neigh.neighAdd(&sock, &entry));
    try testing.expectEqual(@as(u32, EEXIST), sock.last_errno);

    {
        // By port.
        const dump = try neigh.neighListExecute(&sock, .{ .family = neigh.AF_BRIDGE, .link_index = port }, testing.allocator);
        defer testing.allocator.free(dump);
        const n = findFdb(dump, mac, null) orelse return error.TestExpectedFdbEntry;
        try testing.expectEqual(neigh.AF_BRIDGE, n.family);
        try testing.expectEqual(port, n.link_index);
        try testing.expectEqual(bridge, n.master_index);
        try testing.expect(n.state & nl.NUD_PERMANENT != 0);
        try testing.expect(n.ip.isZero());
        for (dump) |e| try testing.expectEqual(port, e.link_index);
    }
    {
        // By bridge: entries of both ports, ours among them.
        const dump = try neigh.neighListExecute(&sock, .{ .family = neigh.AF_BRIDGE, .master_index = bridge }, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expect(findFdb(dump, mac, null) != null);
        var saw_other = false;
        for (dump) |e| {
            try testing.expectEqual(bridge, e.master_index);
            if (e.link_index == other) saw_other = true;
        }
        try testing.expect(saw_other);
    }
    {
        // The other port does not have it.
        const dump = try neigh.neighListExecute(&sock, .{ .family = neigh.AF_BRIDGE, .link_index = other }, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expect(findFdb(dump, mac, null) == null);
    }

    try neigh.neighDel(&sock, &entry);
    const dump = try neigh.neighListExecute(&sock, .{ .family = neigh.AF_BRIDGE, .link_index = port }, testing.allocator);
    defer testing.allocator.free(dump);
    try testing.expect(findFdb(dump, mac, null) == null);
}

test "VXLAN FDB entries: add, append, list and delete" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    // IFLA_VXLAN_ID = 1, IFLA_VXLAN_PORT = 15 (network byte order).
    var data = MsgBuilder{};
    data.attr(1, &nl.uint32Attr(4242));
    data.attr(15, &nl.uint16AttrBE(4789));
    const vxlan = try addLink(&sock, "zt_fdbvx", "vxlan", data.bytes());
    defer delLink(&sock, vxlan);

    const zero_mac: [6]u8 = @splat(0);
    const first = Neigh{
        .family = neigh.AF_BRIDGE,
        .link_index = vxlan,
        .state = nl.NUD_PERMANENT | nl.NUD_NOARP,
        .flags = nl.NTF_SELF,
        .ip = v4(192, 0, 2, 1),
        .hardware_addr = zero_mac,
    };
    // A second remote for the same address, with its own port and VNI.
    var second = first;
    second.ip = v4(192, 0, 2, 2);
    second.port = 4790;
    second.vni = 77;

    try neigh.neighAppend(&sock, &first);
    try neigh.neighAppend(&sock, &second);

    {
        const dump = try neigh.neighListExecute(&sock, .{ .family = neigh.AF_BRIDGE, .link_index = vxlan }, testing.allocator);
        defer testing.allocator.free(dump);

        const a = findFdb(dump, zero_mac, first.ip) orelse return error.TestExpectedFdbEntry;
        try testing.expect(a.flags & nl.NTF_SELF != 0);
        // The device's own port and VNI are not repeated in its entries.
        try testing.expectEqual(@as(u16, 0), a.port);
        try testing.expectEqual(@as(u32, 0), a.vni);

        const b = findFdb(dump, zero_mac, second.ip) orelse return error.TestExpectedFdbEntry;
        try testing.expectEqual(@as(u16, 4790), b.port);
        try testing.expectEqual(@as(u32, 77), b.vni);

        // The VNI filter picks the second remote only.
        var with_vni: usize = 0;
        for (dump) |n| {
            if ((neigh.NeighFilter{ .vni = 77 }).matches(&n)) with_vni += 1;
        }
        try testing.expectEqual(@as(usize, 1), with_vni);
    }
    {
        const dump = try neigh.neighListExecute(&sock, .{ .family = neigh.AF_BRIDGE, .link_index = vxlan, .vni = 77 }, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expectEqual(@as(usize, 1), dump.len);
        try testing.expect(dump[0].ip.eql(second.ip));
    }

    try neigh.neighDel(&sock, &second);
    {
        const dump = try neigh.neighListExecute(&sock, .{ .family = neigh.AF_BRIDGE, .link_index = vxlan }, testing.allocator);
        defer testing.allocator.free(dump);
        try testing.expect(findFdb(dump, zero_mac, second.ip) == null);
        try testing.expect(findFdb(dump, zero_mac, first.ip) != null);
    }
    try neigh.neighDel(&sock, &first);
}

test "managed neighbor reports its extended flag" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const index = try addLink(&sock, "zt_neigh4", "dummy", &.{});
    defer delLink(&sock, index);
    try link.linkSetUp(&sock, index);

    const entry = Neigh{
        .link_index = index,
        .state = nl.NUD_NONE,
        .flags_ext = neigh.NTF_EXT_MANAGED,
        .ip = v4(10, 98, 0, 2),
    };
    neigh.neighAdd(&sock, &entry) catch |err| {
        // Managed neighbors need Linux 5.16.
        if (sock.last_errno == EINVAL or sock.last_errno == EOPNOTSUPP) return error.SkipZigTest;
        return err;
    };
    defer neigh.neighDel(&sock, &entry) catch {};

    const dump = try neigh.neighList(&sock, index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(dump);
    const n = findNeigh(dump, entry.ip) orelse return error.TestExpectedNeighbor;
    try testing.expect(n.flags_ext & neigh.NTF_EXT_MANAGED != 0);
}

test "a master filter accepts neighbors, which do not name their master" {
    const filter = neigh.NeighFilter{ .master_index = 5 };
    try testing.expect(filter.matches(&.{ .family = nl.FAMILY_V4, .link_index = 3 }));
    try testing.expect(filter.matches(&.{ .family = neigh.AF_BRIDGE, .link_index = 3, .master_index = 5 }));
    try testing.expect(!filter.matches(&.{ .family = neigh.AF_BRIDGE, .link_index = 3, .master_index = 6 }));
    try testing.expect(!filter.matches(&.{ .family = neigh.AF_BRIDGE, .link_index = 3 }));
}

test "neighListExecute filters neighbors by master" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const bridge = try addLink(&sock, "zt_nmbr", "bridge", &.{});
    defer delLink(&sock, bridge);
    const port = try addLink(&sock, "zt_nmp0", "dummy", &.{});
    defer delLink(&sock, port);
    const other = try addLink(&sock, "zt_nmp1", "dummy", &.{});
    defer delLink(&sock, other);
    try link.linkSetMaster(&sock, port, bridge);

    const inside = v4(198, 51, 100, 21);
    const outside = v4(198, 51, 100, 22);
    const mac = [6]u8{ 0x02, 0xfd, 0xb0, 0, 0, 2 };
    try neigh.neighAdd(&sock, &.{ .link_index = port, .state = nl.NUD_PERMANENT, .ip = inside, .hardware_addr = mac });
    try neigh.neighAdd(&sock, &.{ .link_index = other, .state = nl.NUD_PERMANENT, .ip = outside, .hardware_addr = mac });

    const dump = try neigh.neighListExecute(&sock, .{ .family = nl.FAMILY_V4, .master_index = bridge }, testing.allocator);
    defer testing.allocator.free(dump);
    try testing.expect(findNeigh(dump, inside) != null);
    for (dump) |n| try testing.expectEqual(port, n.link_index);
}

test "nexthop weights above 256 are read in full" {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWNEXTHOP, 0);
    req.addData(std.mem.asBytes(&nl.NhMsg{}));
    const entries = [_]nl.NexthopGrp{
        .{ .id = 1, .weight = 43, .weight_high = 1 },
        .{ .id = 2, .weight = 255, .weight_high = 255 },
    };
    var attr = nl.RtAttr.init(testing.allocator, nl.NHA_GROUP, std.mem.sliceAsBytes(&entries));
    defer attr.deinit();
    req.addRtAttr(&attr);
    const group = nexthop.parseNexthopMsg(req.data_buf[0..req.data_len]).?;
    try testing.expectEqual(@as(u16, 300), group.getGroup()[0].weight);
    try testing.expectEqual(@as(u16, 65535), group.getGroup()[1].weight);
}

test "a nexthop without a gateway carries its own family" {
    const nh = types.Nexthop{ .id = 9, .oif = 2, .family = nl.FAMILY_V6 };
    var req = nl.NetlinkRequest.init(nl.RTM_NEWNEXTHOP, nl.NLM_F_CREATE);
    try nexthop.buildNewNexthopRequest(&req, &nh);
    try testing.expectEqual(nl.FAMILY_V6, req.data_buf[0]);
    try testing.expectEqual(nl.FAMILY_V6, nexthop.parseNexthopMsg(req.data_buf[0..req.data_len]).?.family);
}
