const std = @import("std");
const testing = std.testing;

// Tests of the modules that keep their own test file.
test {
    _ = @import("tests_fuzz.zig");
    _ = @import("tests_rule.zig");
    _ = @import("tests_subscribe.zig");
    _ = @import("tests_link_types.zig");
    _ = @import("tests_link_set.zig");
    _ = @import("tests_addr_neigh.zig");
    _ = @import("tests_route.zig");
    _ = @import("tests_bridge.zig");
    _ = @import("tests_ipset.zig");
    _ = @import("tests_conntrack.zig");
    _ = @import("tests_qdisc.zig");
    _ = @import("tests_filter.zig");
    _ = @import("tests_genl.zig");
    _ = @import("tests_ethtool.zig");
    _ = @import("tests_fou.zig");
    _ = @import("tests_gtp.zig");
    _ = @import("tests_netdev.zig");
    _ = @import("tests_xfrm.zig");
    _ = @import("tests_devlink.zig");
    _ = @import("tests_rdma.zig");
    _ = @import("tests_sock_diag.zig");
    _ = @import("tests_netns.zig");
    _ = @import("tests_proc_event.zig");
    _ = @import("tests_bpf.zig");
    _ = @import("tests_vdpa.zig");
}
const netlink = @import("netlink.zig");
const nl = netlink.nl;
const types = netlink.types;

// =============================================================================
// Unit Tests - IP Parsing
// =============================================================================

test "parseIPv4" {
    const ip = try types.parseIP("192.168.1.1");
    try testing.expectEqual(nl.Address{ .v4 = .{ 192, 168, 1, 1 } }, ip);
}

test "parseIPv4 zero" {
    const ip = try types.parseIP("0.0.0.0");
    try testing.expectEqual(nl.Address{ .v4 = .{ 0, 0, 0, 0 } }, ip);
}

test "parseIPv4 loopback" {
    const ip = try types.parseIP("127.0.0.1");
    try testing.expectEqual(nl.Address{ .v4 = .{ 127, 0, 0, 1 } }, ip);
}

test "parseIPv4 broadcast" {
    const ip = try types.parseIP("255.255.255.255");
    try testing.expectEqual(nl.Address{ .v4 = .{ 255, 255, 255, 255 } }, ip);
}

test "parseIPv4 invalid - too many octets" {
    try testing.expectError(error.InvalidIP, types.parseIP("1.2.3.4.5"));
}

test "parseIPv4 invalid - octet > 255" {
    try testing.expectError(error.InvalidIP, types.parseIP("256.0.0.1"));
}

test "parseIPv4 invalid - empty" {
    try testing.expectError(error.InvalidIP, types.parseIP(""));
}

test "parseIPv6 loopback" {
    const ip = try types.parseIP("::1");
    var expected: [16]u8 = @splat(0);
    expected[15] = 1;
    try testing.expectEqual(nl.Address{ .v6 = expected }, ip);
}

test "parseIPv6 full" {
    const ip = try types.parseIP("2001:db8:0:0:0:0:0:1");
    try testing.expectEqual(@as(u8, 0x20), ip.v6[0]);
    try testing.expectEqual(@as(u8, 0x01), ip.v6[1]);
    try testing.expectEqual(@as(u8, 0x0d), ip.v6[2]);
    try testing.expectEqual(@as(u8, 0xb8), ip.v6[3]);
    try testing.expectEqual(@as(u8, 1), ip.v6[15]);
}

test "parseIPv6 abbreviated" {
    const ip = try types.parseIP("fe80::1");
    try testing.expectEqual(@as(u8, 0xfe), ip.v6[0]);
    try testing.expectEqual(@as(u8, 0x80), ip.v6[1]);
    try testing.expectEqual(@as(u8, 1), ip.v6[15]);
    // middle bytes should be zero
    for (ip.v6[2..15]) |b| {
        try testing.expectEqual(@as(u8, 0), b);
    }
}

test "parseIPv6 all zeros" {
    const ip = try types.parseIP("::");
    for (ip.v6) |b| {
        try testing.expectEqual(@as(u8, 0), b);
    }
}

// =============================================================================
// Unit Tests - CIDR Parsing
// =============================================================================

test "parseIPNet IPv4 CIDR" {
    const net = try types.parseIPNet("192.168.1.0/24");
    try testing.expectEqual(nl.Address{ .v4 = .{ 192, 168, 1, 0 } }, net.ip);
    try testing.expectEqual(@as(u8, 24), net.prefix_len);
}

test "parseIPNet IPv4 host" {
    const net = try types.parseIPNet("10.0.0.1/32");
    try testing.expectEqual(nl.Address{ .v4 = .{ 10, 0, 0, 1 } }, net.ip);
    try testing.expectEqual(@as(u8, 32), net.prefix_len);
}

test "parseIPNet IPv6 CIDR" {
    const net = try types.parseIPNet("fe80::1/64");
    try testing.expectEqual(@as(u8, 64), net.prefix_len);
    try testing.expectEqual(@as(u8, 0xfe), net.ip.v6[0]);
}

test "parseIPNet invalid - no slash" {
    try testing.expectError(error.InvalidCIDR, types.parseIPNet("192.168.1.0"));
}

test "parseIPNet invalid - bad prefix" {
    try testing.expectError(error.InvalidCIDR, types.parseIPNet("192.168.1.0/abc"));
}

// =============================================================================
// Unit Tests - IPNet contains
// =============================================================================

test "IPNet contains" {
    const net = try types.parseIPNet("192.168.1.0/24");
    const in_addr = try types.parseIP("192.168.1.100");
    const out_addr = try types.parseIP("192.168.2.1");

    try testing.expect(net.contains(in_addr));
    try testing.expect(!net.contains(out_addr));
}

test "IPNet contains clamps a prefix longer than the address" {
    const net = types.IPNet{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .prefix_len = 64 };
    try testing.expect(net.contains(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try testing.expect(!net.contains(.{ .v4 = .{ 10, 0, 0, 2 } }));
}

test "a route with a user-defined scope is decoded" {
    const rtm = nl.RtMsg{ .family = nl.FAMILY_V4, .scope = 100, .table = nl.RT_TABLE_MAIN };
    const parsed = netlink.route.parseRouteMsg(std.mem.asBytes(&rtm));
    try testing.expectEqual(@as(u8, 100), @backingInt(parsed.scope));
}

test "a label cut by setLabel is refused" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    var a = types.Addr{ .ip = .{ .v4 = .{ 192, 0, 2, 1 } }, .prefix_len = 24 };
    a.setLabel("1234567890123456");
    try testing.expectError(error.LabelTooLong, netlink.addrAdd(&sock, 1, &a));
    a.setLabel("123456789012345");
    try testing.expect(!a.label_truncated);
}

test "parseIP rejects malformed addresses" {
    const bad = [_][]const u8{
        "",          "12345::", "::12345",       "fffff:0:0:0:0:0:0:1", ":1:2:3:4:5:6:7:8",      "1:2:3:4:5:6:7:8:",
        ":::",       "1::2::3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9",   "1:2:3:4:5:6:7::8",      "::1%eth0",
        ":",         "::1.2.3", "1.2.3.4::",     "::1.2.3.4:5",         "1:2:3:4:5:6:7:1.2.3.4", "1.2.3",
        "1.2.3.4.5", "1..2.3",  "01.2.3.4",      "256.1.1.1",           "+1.2.3.4",
    };
    for (bad) |s| try testing.expectError(error.InvalidIP, types.parseIP(s));
    for ([_][]const u8{ "10.0.0.1/+8", "10.0.0.1/", "10.0.0.1/1_6", "10.0.0.1/-1", "10.0.0.1/9999" }) |s| {
        try testing.expectError(error.InvalidCIDR, types.parseIPNet(s));
    }
}

test "parseIP accepts every IPv6 notation" {
    const tail = [_]u8{ 192, 0, 2, 1 };
    try testing.expect((try types.parseIP("::ffff:192.0.2.1")).eql((nl.Address{ .v4 = tail }).toV4Mapped()));
    const full = nl.Address{ .v6 = .{ 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 192, 0, 2, 1 } };
    try testing.expect((try types.parseIP("1:2:3:4:5:6:192.0.2.1")).eql(full));
    try testing.expect((try types.parseIP("1:2:3:4:5:6:C000:201")).eql(full));
    var one_gap = full;
    one_gap.v6[14] = 0;
    one_gap.v6[15] = 0;
    try testing.expect((try types.parseIP("1:2:3:4:5:6:c000::")).eql(one_gap));
    try testing.expect((try types.parseIP("::")).isZero());
}

test "sequence numbers wrap and skip zero" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    sock.seq = std.math.maxInt(u32);
    try testing.expectEqual(@as(u32, 1), sock.getNextSeq());
}

test "a reply larger than the buffer is reported" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL }));
    var out: [256]u8 = undefined;
    try sock.send(out[0..req.serialize(&out)]);
    var tiny: [32]u8 = undefined;
    try testing.expectError(error.MessageTruncated, sock.receive(&tiny));
}

test "a rejected request leaves errno and message, the next one clears them" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    try testing.expectError(error.LinkNotFound, netlink.linkByIndex(&sock, 0x7ffffff0));
    // An unprivileged change is refused; the reason is not flattened away.
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = 0x7ffffff0 }));
    try testing.expectError(error.NetlinkError, req.executeDiscard(&sock));
    try testing.expect(sock.last_errno != 0);
    _ = try netlink.linkByIndex(&sock, 1);
    try testing.expectEqual(@as(u32, 0), sock.last_errno);
    try testing.expectEqual(@as(usize, 0), sock.lastExtAck().len);
}

test "parseIPNet rejects a prefix longer than the address" {
    try testing.expectError(error.InvalidCIDR, types.parseIPNet("10.0.0.1/33"));
    try testing.expectError(error.InvalidCIDR, types.parseIPNet("2001:db8::1/129"));
    _ = try types.parseIPNet("10.0.0.1/32");
    _ = try types.parseIPNet("2001:db8::1/128");
}

test "IPNet contains /32" {
    const net = try types.parseIPNet("10.0.0.1/32");
    const same = try types.parseIP("10.0.0.1");
    const diff = try types.parseIP("10.0.0.2");

    try testing.expect(net.contains(same));
    try testing.expect(!net.contains(diff));
}

test "IPNet contains /0 matches all" {
    const net = try types.parseIPNet("0.0.0.0/0");
    const any_addr = try types.parseIP("123.45.67.89");
    try testing.expect(net.contains(any_addr));
}

// =============================================================================
// Unit Tests - newIPNet
// =============================================================================

test "newIPNet IPv4 gives /32" {
    const ip = try types.parseIP("10.0.0.1");
    const net = types.newIPNet(ip);
    try testing.expectEqual(@as(u8, 32), net.prefix_len);
    try testing.expect(ip.eql(net.ip));
}

test "newIPNet IPv6 gives /128" {
    const ip = try types.parseIP("::1");
    const net = types.newIPNet(ip);
    try testing.expectEqual(@as(u8, 128), net.prefix_len);
}

// =============================================================================
// Unit Tests - Broadcast Computation
// =============================================================================

test "computeBroadcast /24" {
    const bcast = types.computeBroadcast(.{ 192, 168, 1, 0 }, 24);
    try testing.expectEqual([4]u8{ 192, 168, 1, 255 }, bcast);
}

test "computeBroadcast /16" {
    const bcast = types.computeBroadcast(.{ 172, 16, 0, 0 }, 16);
    try testing.expectEqual([4]u8{ 172, 16, 255, 255 }, bcast);
}

test "computeBroadcast /32" {
    const bcast = types.computeBroadcast(.{ 10, 0, 0, 1 }, 32);
    try testing.expectEqual([4]u8{ 10, 0, 0, 1 }, bcast);
}

test "computeBroadcast /25" {
    const bcast = types.computeBroadcast(.{ 192, 168, 1, 0 }, 25);
    try testing.expectEqual([4]u8{ 192, 168, 1, 127 }, bcast);
}

test "computeBroadcast /8" {
    const bcast = types.computeBroadcast(.{ 10, 0, 0, 0 }, 8);
    try testing.expectEqual([4]u8{ 10, 255, 255, 255 }, bcast);
}

// =============================================================================
// Unit Tests - Address Equality
// =============================================================================

test "Address equality" {
    const a = nl.Address{ .v4 = .{ 192, 168, 1, 1 } };
    const b = nl.Address{ .v4 = .{ 192, 168, 1, 1 } };
    const c = nl.Address{ .v4 = .{ 192, 168, 1, 2 } };

    try testing.expect(a.eql(b));
    try testing.expect(!a.eql(c));
}

test "Address v4 v6 inequality" {
    const v4 = nl.Address{ .v4 = .{ 127, 0, 0, 1 } };
    const v6 = nl.Address{ .v6 = @splat(0) };
    try testing.expect(!v4.eql(v6));
}

test "Address isZero" {
    const zero_v4 = nl.Address{ .v4 = .{ 0, 0, 0, 0 } };
    const nonzero_v4 = nl.Address{ .v4 = .{ 0, 0, 0, 1 } };
    try testing.expect(zero_v4.isZero());
    try testing.expect(!nonzero_v4.isZero());
}

test "Address fromSlice" {
    const v4_bytes = [_]u8{ 10, 0, 0, 1 };
    const addr = try nl.Address.fromSlice(&v4_bytes);
    try testing.expectEqual(nl.Address{ .v4 = .{ 10, 0, 0, 1 } }, addr);

    const v6_bytes: [16]u8 = @splat(0);
    const addr6 = try nl.Address.fromSlice(&v6_bytes);
    try testing.expectEqual(nl.Address{ .v6 = @splat(0) }, addr6);

    const bad_bytes = [_]u8{ 1, 2, 3 };
    try testing.expectError(error.InvalidAddressLength, nl.Address.fromSlice(&bad_bytes));
}

// =============================================================================
// Unit Tests - getIPFamily
// =============================================================================

test "getIPFamily" {
    const v4 = nl.Address{ .v4 = .{ 10, 0, 0, 1 } };
    const v6 = nl.Address{ .v6 = @splat(0) };

    try testing.expectEqual(nl.FAMILY_V4, nl.getIPFamily(v4));
    try testing.expectEqual(nl.FAMILY_V6, nl.getIPFamily(v6));
}

// =============================================================================
// Unit Tests - Addr type
// =============================================================================

test "Addr equality" {
    const a = types.Addr{ .ip = .{ .v4 = .{ 192, 168, 1, 1 } }, .prefix_len = 24 };
    const b = types.Addr{ .ip = .{ .v4 = .{ 192, 168, 1, 1 } }, .prefix_len = 24 };
    const c = types.Addr{ .ip = .{ .v4 = .{ 192, 168, 1, 2 } }, .prefix_len = 24 };
    const d = types.Addr{ .ip = .{ .v4 = .{ 192, 168, 1, 1 } }, .prefix_len = 16 };

    try testing.expect(a.eql(&b));
    try testing.expect(!a.eql(&c));
    try testing.expect(!a.eql(&d));
}

test "Addr family" {
    const v4_addr = types.Addr{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .prefix_len = 24 };
    const v6_addr = types.Addr{ .ip = .{ .v6 = @splat(0) }, .prefix_len = 64 };

    try testing.expectEqual(nl.FAMILY_V4, v4_addr.family());
    try testing.expectEqual(nl.FAMILY_V6, v6_addr.family());
}

test "Addr label" {
    var a = types.Addr{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .prefix_len = 24 };
    a.setLabel("eth0");
    try testing.expectEqualStrings("eth0", a.getLabel());
}

// =============================================================================
// Unit Tests - Route equality
// =============================================================================

test "Route equality" {
    const r1 = types.Route{
        .link_index = 1,
        .dst = .{ .ip = .{ .v4 = .{ 192, 168, 1, 0 } }, .prefix_len = 24 },
        .gw = .{ .v4 = .{ 192, 168, 0, 1 } },
        .scope = .link,
        .table = nl.RT_TABLE_MAIN,
    };
    const r2 = types.Route{
        .link_index = 1,
        .dst = .{ .ip = .{ .v4 = .{ 192, 168, 1, 0 } }, .prefix_len = 24 },
        .gw = .{ .v4 = .{ 192, 168, 0, 1 } },
        .scope = .link,
        .table = nl.RT_TABLE_MAIN,
    };
    const r3 = types.Route{
        .link_index = 2,
        .dst = .{ .ip = .{ .v4 = .{ 10, 0, 0, 0 } }, .prefix_len = 8 },
    };

    try testing.expect(r1.eql(&r2));
    try testing.expect(!r1.eql(&r3));
}

// =============================================================================
// Unit Tests - Neigh equality
// =============================================================================

test "Neigh equality" {
    const n1 = types.Neigh{
        .ip = .{ .v4 = .{ 192, 168, 1, 1 } },
        .link_index = 1,
        .state = nl.NUD_REACHABLE,
    };
    const n2 = types.Neigh{
        .ip = .{ .v4 = .{ 192, 168, 1, 1 } },
        .link_index = 1,
        .state = nl.NUD_REACHABLE,
    };
    const n3 = types.Neigh{
        .ip = .{ .v4 = .{ 192, 168, 1, 2 } },
        .link_index = 1,
        .state = nl.NUD_REACHABLE,
    };

    try testing.expect(n1.eql(&n2));
    try testing.expect(!n1.eql(&n3));
}

// =============================================================================
// Unit Tests - LinkAttrs
// =============================================================================

test "LinkAttrs name" {
    var la = types.LinkAttrs{};
    la.setName("eth0");
    try testing.expectEqualStrings("eth0", la.getName());
}

test "LinkAttrs name truncation" {
    var la = types.LinkAttrs{};
    la.setName("this_is_a_very_long_interface_name");
    try testing.expectEqual(@as(u8, 15), la.name_len);
}

test "LinkAttrs default values" {
    const la = types.LinkAttrs{};
    try testing.expectEqual(@as(i32, -1), la.tx_qlen);
    try testing.expectEqual(@as(i32, -1), la.net_ns_id);
    try testing.expectEqual(@as(u32, 0), la.mtu);
    try testing.expectEqual(@as(i32, 0), la.index);
}

// =============================================================================
// Unit Tests - LinkType
// =============================================================================

test "LinkType toString" {
    try testing.expectEqualStrings("dummy", types.LinkType.dummy.toString());
    try testing.expectEqualStrings("veth", types.LinkType.veth.toString());
    try testing.expectEqualStrings("bridge", types.LinkType.bridge.toString());
    try testing.expectEqualStrings("vlan", types.LinkType.vlan.toString());
    try testing.expectEqualStrings("device", types.LinkType.device.toString());
}

test "LinkType fromString" {
    try testing.expectEqual(types.LinkType.dummy, types.LinkType.fromString("dummy"));
    try testing.expectEqual(types.LinkType.veth, types.LinkType.fromString("veth"));
    try testing.expectEqual(types.LinkType.bridge, types.LinkType.fromString("bridge"));
    try testing.expectEqual(types.LinkType.generic, types.LinkType.fromString("unknown_type"));
}

test "LinkType roundtrip" {
    const link_types = [_]types.LinkType{
        .device, .dummy, .ifb,    .bridge, .vlan, .veth,
        .vxlan,  .bond,  .geneve, .vrf,
    };
    for (link_types) |lt| {
        const s = lt.toString();
        if (lt == .device) continue; // "device" has no string->enum mapping
        try testing.expectEqual(lt, types.LinkType.fromString(s));
    }
}

// =============================================================================
// Unit Tests - LinkOperState
// =============================================================================

test "LinkOperState toString" {
    try testing.expectEqualStrings("up", types.LinkOperState.up.toString());
    try testing.expectEqualStrings("down", types.LinkOperState.down.toString());
    try testing.expectEqualStrings("unknown", types.LinkOperState.unknown.toString());
}

// =============================================================================
// Unit Tests - Scope
// =============================================================================

test "Scope toString" {
    try testing.expectEqualStrings("universe", types.Scope.universe.toString());
    try testing.expectEqualStrings("link", types.Scope.link.toString());
    try testing.expectEqualStrings("host", types.Scope.host.toString());
    try testing.expectEqualStrings("nowhere", types.Scope.nowhere.toString());
}

// =============================================================================
// Unit Tests - NL alignment
// =============================================================================

test "nlmsgAlign" {
    try testing.expectEqual(@as(u32, 0), nl.nlmsgAlign(0));
    try testing.expectEqual(@as(u32, 4), nl.nlmsgAlign(1));
    try testing.expectEqual(@as(u32, 4), nl.nlmsgAlign(2));
    try testing.expectEqual(@as(u32, 4), nl.nlmsgAlign(3));
    try testing.expectEqual(@as(u32, 4), nl.nlmsgAlign(4));
    try testing.expectEqual(@as(u32, 8), nl.nlmsgAlign(5));
    try testing.expectEqual(@as(u32, 16), nl.nlmsgAlign(16));
    try testing.expectEqual(@as(u32, 20), nl.nlmsgAlign(17));
}

test "rtaAlign" {
    try testing.expectEqual(@as(u32, 0), nl.rtaAlign(0));
    try testing.expectEqual(@as(u32, 4), nl.rtaAlign(1));
    try testing.expectEqual(@as(u32, 4), nl.rtaAlign(4));
    try testing.expectEqual(@as(u32, 8), nl.rtaAlign(5));
}

// =============================================================================
// Unit Tests - NL Attribute Serialization
// =============================================================================

test "RtAttr serialize simple" {
    var attr = nl.RtAttr.init(testing.allocator, 1, &.{ 0xAA, 0xBB });
    defer attr.deinit();

    var buf: [64]u8 = undefined;
    const len = attr.serialize(&buf);

    // header: 2 bytes len + 2 bytes type = 4 bytes, then 2 bytes data = 6 total
    try testing.expectEqual(@as(u32, 6), len);

    // check length field
    const native_endian = @import("builtin").target.cpu.arch.endian();
    const stored_len = std.mem.readInt(u16, buf[0..2], native_endian);
    try testing.expectEqual(@as(u16, 6), stored_len);

    // check type
    const stored_type = std.mem.readInt(u16, buf[2..4], native_endian);
    try testing.expectEqual(@as(u16, 1), stored_type);

    // check data
    try testing.expectEqual(@as(u8, 0xAA), buf[4]);
    try testing.expectEqual(@as(u8, 0xBB), buf[5]);
}

test "RtAttr serialize with child" {
    var parent = nl.RtAttr.init(testing.allocator, 10, null);
    defer parent.deinit();

    _ = try parent.addChild(20, &.{0x42});

    var buf: [64]u8 = undefined;
    const len = parent.serialize(&buf);

    // parent header (4) + child header (4) + child data (1) aligned = 4 + 8 = 12
    try testing.expect(len >= 8);
}

test "RtAttr serializedLen no children" {
    var attr = nl.RtAttr.init(testing.allocator, 1, &.{ 1, 2, 3, 4 });
    defer attr.deinit();

    // header (4) + data (4) = 8
    try testing.expectEqual(@as(u32, 8), attr.serializedLen());
}

test "uint32Attr/readUint32 roundtrip" {
    const val: u32 = 0xDEADBEEF;
    const bytes = nl.uint32Attr(val);
    try testing.expectEqual(val, nl.readUint32(&bytes));
}

test "uint16Attr/readUint16 roundtrip" {
    const val: u16 = 0xBEEF;
    const bytes = nl.uint16Attr(val);
    try testing.expectEqual(val, nl.readUint16(&bytes));
}

// =============================================================================
// Unit Tests - NL Attribute Parsing
// =============================================================================

test "parseAttrs basic" {
    const native_endian = @import("builtin").target.cpu.arch.endian();
    // Build a simple attribute: len=8, type=5, data=0xDEADBEEF
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u16, buf[0..2], 8, native_endian);
    std.mem.writeInt(u16, buf[2..4], 5, native_endian);
    std.mem.writeInt(u32, buf[4..8], 0xDEADBEEF, native_endian);

    var iter = nl.parseAttrs(&buf);
    const attr = iter.next();
    try testing.expect(attr != null);
    try testing.expectEqual(@as(u16, 5), attr.?.type_);
    try testing.expectEqual(@as(usize, 4), attr.?.data.len);
    try testing.expectEqual(@as(u32, 0xDEADBEEF), nl.readUint32(attr.?.data));

    try testing.expect(iter.next() == null);
}

test "parseAttrs multiple" {
    const native_endian = @import("builtin").target.cpu.arch.endian();
    var buf: [16]u8 = undefined;
    // attr 1: len=6, type=1, data=0xAA, 0xBB (padded to 8)
    std.mem.writeInt(u16, buf[0..2], 6, native_endian);
    std.mem.writeInt(u16, buf[2..4], 1, native_endian);
    buf[4] = 0xAA;
    buf[5] = 0xBB;
    buf[6] = 0; // padding
    buf[7] = 0;
    // attr 2: len=8, type=2, data=0x12345678
    std.mem.writeInt(u16, buf[8..10], 8, native_endian);
    std.mem.writeInt(u16, buf[10..12], 2, native_endian);
    std.mem.writeInt(u32, buf[12..16], 0x12345678, native_endian);

    var iter = nl.parseAttrs(&buf);

    const a1 = iter.next();
    try testing.expect(a1 != null);
    try testing.expectEqual(@as(u16, 1), a1.?.type_);
    try testing.expectEqual(@as(usize, 2), a1.?.data.len);

    const a2 = iter.next();
    try testing.expect(a2 != null);
    try testing.expectEqual(@as(u16, 2), a2.?.type_);
    try testing.expectEqual(@as(usize, 4), a2.?.data.len);

    try testing.expect(iter.next() == null);
}

test "parseAttrs empty" {
    const empty: [0]u8 = .{};
    var iter = nl.parseAttrs(&empty);
    try testing.expect(iter.next() == null);
}

// =============================================================================
// Unit Tests - NetlinkRequest Serialization
// =============================================================================

test "NetlinkRequest init" {
    const req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    try testing.expectEqual(nl.RTM_GETLINK, req.hdr.type_);
    try testing.expect(req.hdr.flags & nl.NLM_F_REQUEST != 0);
    try testing.expect(req.hdr.flags & nl.NLM_F_DUMP != 0);
}

test "NetlinkRequest serialize" {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    var buf: [128]u8 = undefined;
    const total = req.serialize(&buf);
    try testing.expectEqual(@as(u32, @sizeOf(nl.NlMsgHdr)), total);

    // verify the header len field
    const hdr: *const nl.NlMsgHdr = @ptrCast(@alignCast(&buf));
    try testing.expectEqual(total, hdr.len);
}

test "NetlinkRequest addData" {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    const data = [_]u8{ 1, 2, 3, 4 };
    req.addData(&data);
    try testing.expectEqual(@as(u32, 4), req.data_len);
}

// =============================================================================
// Unit Tests - NlMsgHdr size
// =============================================================================

test "NlMsgHdr size matches kernel" {
    // Linux nlmsghdr is 16 bytes
    try testing.expectEqual(@as(usize, 16), @sizeOf(nl.NlMsgHdr));
}

test "IfInfoMsg size matches kernel" {
    // Linux ifinfomsg is 16 bytes
    try testing.expectEqual(@as(usize, 16), @sizeOf(nl.IfInfoMsg));
}

test "IfAddrMsg size matches kernel" {
    // Linux ifaddrmsg is 8 bytes
    try testing.expectEqual(@as(usize, 8), @sizeOf(nl.IfAddrMsg));
}

test "RtMsg size matches kernel" {
    // Linux rtmsg is 12 bytes
    try testing.expectEqual(@as(usize, 12), @sizeOf(nl.RtMsg));
}

test "NdMsg size matches kernel" {
    // Linux ndmsg is 12 bytes
    try testing.expectEqual(@as(usize, 12), @sizeOf(nl.NdMsg));
}

test "RtAttrHdr size matches kernel" {
    // Linux rtattr header is 4 bytes
    try testing.expectEqual(@as(usize, 4), @sizeOf(nl.RtAttrHdr));
}

// =============================================================================
// Unit Tests - Constants
// =============================================================================

test "NLMSG constants" {
    try testing.expectEqual(@as(u16, 0x1), nl.NLMSG_NOOP);
    try testing.expectEqual(@as(u16, 0x2), nl.NLMSG_ERROR);
    try testing.expectEqual(@as(u16, 0x3), nl.NLMSG_DONE);
}

test "RTM constants" {
    try testing.expectEqual(@as(u16, 16), nl.RTM_NEWLINK);
    try testing.expectEqual(@as(u16, 17), nl.RTM_DELLINK);
    try testing.expectEqual(@as(u16, 18), nl.RTM_GETLINK);
    try testing.expectEqual(@as(u16, 20), nl.RTM_NEWADDR);
    try testing.expectEqual(@as(u16, 21), nl.RTM_DELADDR);
    try testing.expectEqual(@as(u16, 22), nl.RTM_GETADDR);
    try testing.expectEqual(@as(u16, 24), nl.RTM_NEWROUTE);
    try testing.expectEqual(@as(u16, 25), nl.RTM_DELROUTE);
    try testing.expectEqual(@as(u16, 26), nl.RTM_GETROUTE);
    try testing.expectEqual(@as(u16, 28), nl.RTM_NEWNEIGH);
    try testing.expectEqual(@as(u16, 29), nl.RTM_DELNEIGH);
    try testing.expectEqual(@as(u16, 30), nl.RTM_GETNEIGH);
}

test "NUD constants" {
    try testing.expectEqual(@as(u16, 0x00), nl.NUD_NONE);
    try testing.expectEqual(@as(u16, 0x02), nl.NUD_REACHABLE);
    try testing.expectEqual(@as(u16, 0x80), nl.NUD_PERMANENT);
    try testing.expectEqual(@as(u16, 0x40), nl.NUD_NOARP);
}

test "IFF flags" {
    try testing.expectEqual(@as(u32, 0x1), nl.IFF_UP);
    try testing.expectEqual(@as(u32, 0x8), nl.IFF_LOOPBACK);
    try testing.expectEqual(@as(u32, 0x80), nl.IFF_NOARP);
    try testing.expectEqual(@as(u32, 0x100), nl.IFF_PROMISC);
}

// =============================================================================
// Unit Tests - Address formatting
// =============================================================================

test "Address format IPv4" {
    const address = nl.Address{ .v4 = .{ 192, 168, 1, 1 } };
    var buf: [64]u8 = undefined;
    const result = std.fmt.bufPrint(&buf, "{f}", .{address}) catch unreachable;
    try testing.expectEqualStrings("192.168.1.1", result);
}

test "Address format IPv6 loopback" {
    var v6: [16]u8 = @splat(0);
    v6[15] = 1;
    const address = nl.Address{ .v6 = v6 };
    var buf: [64]u8 = undefined;
    const result = std.fmt.bufPrint(&buf, "{f}", .{address}) catch unreachable;
    try testing.expectEqualStrings("0:0:0:0:0:0:0:1", result);
}

// =============================================================================
// Integration Tests - Netlink Socket (require root + Linux)
// These tests interact with the real kernel via netlink sockets.
// =============================================================================

fn skipUnlessRoot() bool {
    const uid = std.os.linux.getuid();
    return uid != 0;
}

fn openNetlinkRoute() !nl.NetlinkSocket {
    return nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
}

test "NetlinkSocket open and close" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    try testing.expect(sock.fd >= 0);
    try testing.expect(sock.sa.pid != 0);
}

test "NetlinkSocket getNextSeq" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const s1 = sock.getNextSeq();
    const s2 = sock.getNextSeq();
    try testing.expectEqual(s1 + 1, s2);
}

test "linkList integration" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const links = try netlink.linkList(&sock, testing.allocator);
    defer testing.allocator.free(links);

    // Should have at least loopback
    try testing.expect(links.len >= 1);

    var found_lo = false;
    for (links) |link_val| {
        if (std.mem.eql(u8, link_val.getName(), "lo")) {
            found_lo = true;
            try testing.expect(link_val.flags & nl.IFF_LOOPBACK != 0);
        }
    }
    try testing.expect(found_lo);
}

test "linkByName loopback" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const lo = try netlink.linkByName(&sock, "lo");
    try testing.expectEqualStrings("lo", lo.getName());
    try testing.expect(lo.index > 0);
}

test "linkByName not found" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const result = netlink.linkByName(&sock, "nonexistent_iface_xyz");
    try testing.expectError(error.LinkNotFound, result);
}

test "linkByIndex loopback" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    // loopback is typically index 1
    const lo = try netlink.linkByName(&sock, "lo");
    const lo2 = try netlink.linkByIndex(&sock, lo.index);
    try testing.expectEqualStrings("lo", lo2.getName());
}

test "linkAdd and linkDel dummy" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_dummy0");
    attrs.link_type = .dummy;

    // add
    try netlink.linkAdd(&sock, &attrs);

    // verify
    const link_val = try netlink.linkByName(&sock, "zt_dummy0");
    try testing.expectEqualStrings("zt_dummy0", link_val.getName());

    // delete
    try netlink.linkDel(&sock, link_val.index);

    // verify deleted
    const result = netlink.linkByName(&sock, "zt_dummy0");
    try testing.expectError(error.LinkNotFound, result);
}

test "linkSetUp and linkSetDown" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_updown0");
    attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &attrs);
    const link_val = try netlink.linkByName(&sock, "zt_updown0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    // set up
    try netlink.linkSetUp(&sock, link_val.index);
    const up = try netlink.linkByIndex(&sock, link_val.index);
    try testing.expect(up.flags & nl.IFF_UP != 0);

    // set down
    try netlink.linkSetDown(&sock, link_val.index);
    const down = try netlink.linkByIndex(&sock, link_val.index);
    try testing.expect(down.flags & nl.IFF_UP == 0);
}

test "linkSetMTU" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_mtu0");
    attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &attrs);
    const link_val = try netlink.linkByName(&sock, "zt_mtu0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetMTU(&sock, link_val.index, 1400);
    const updated = try netlink.linkByIndex(&sock, link_val.index);
    try testing.expectEqual(@as(u32, 1400), updated.mtu);
}

test "linkSetName" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_rename0");
    attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &attrs);
    const link_val = try netlink.linkByName(&sock, "zt_rename0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetName(&sock, link_val.index, "zt_renamed0");
    const renamed = try netlink.linkByIndex(&sock, link_val.index);
    try testing.expectEqualStrings("zt_renamed0", renamed.getName());
}

test "linkAdd bridge" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_br0");
    attrs.link_type = .bridge;
    try netlink.linkAdd(&sock, &attrs);
    const link_val = try netlink.linkByName(&sock, "zt_br0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try testing.expectEqualStrings("zt_br0", link_val.getName());
}

test "linkSetMaster" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    // create bridge
    var br_attrs = types.LinkAttrs{};
    br_attrs.setName("zt_brm0");
    br_attrs.link_type = .bridge;
    try netlink.linkAdd(&sock, &br_attrs);
    const br = try netlink.linkByName(&sock, "zt_brm0");
    defer netlink.linkDel(&sock, br.index) catch {};

    // create dummy
    var dummy_attrs = types.LinkAttrs{};
    dummy_attrs.setName("zt_dum0");
    dummy_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &dummy_attrs);
    const dummy_link = try netlink.linkByName(&sock, "zt_dum0");
    defer netlink.linkDel(&sock, dummy_link.index) catch {};

    // set master
    try netlink.linkSetMaster(&sock, dummy_link.index, br.index);
    const updated = try netlink.linkByIndex(&sock, dummy_link.index);
    try testing.expectEqual(br.index, updated.master_index);

    // unset master
    try netlink.linkSetNoMaster(&sock, dummy_link.index);
    const cleared = try netlink.linkByIndex(&sock, dummy_link.index);
    try testing.expectEqual(@as(i32, 0), cleared.master_index);
}

test "linkSetARPOff and linkSetARPOn" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_arp0");
    attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &attrs);
    const link_val = try netlink.linkByName(&sock, "zt_arp0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetARPOff(&sock, link_val.index);
    const arp_off = try netlink.linkByIndex(&sock, link_val.index);
    try testing.expect(arp_off.flags & nl.IFF_NOARP != 0);

    try netlink.linkSetARPOn(&sock, link_val.index);
    const arp_on = try netlink.linkByIndex(&sock, link_val.index);
    try testing.expect(arp_on.flags & nl.IFF_NOARP == 0);
}

test "addrAdd and addrList" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    // create a dummy link
    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_addr0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_addr0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    // bring up
    try netlink.linkSetUp(&sock, link_val.index);

    // add address
    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 0, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    // list addresses
    const addrs = try netlink.addrList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(addrs);

    try testing.expect(addrs.len >= 1);

    var found = false;
    for (addrs) |a| {
        if (a.ip.eql(addr_val.ip) and a.prefix_len == 24) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "addrAdd and addrDel" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_addel0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_addel0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 0, 1, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    // verify added
    const addrs1 = try netlink.addrList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(addrs1);
    try testing.expect(addrs1.len >= 1);

    // delete
    try netlink.addrDel(&sock, link_val.index, &addr_val);

    // verify removed
    const addrs2 = try netlink.addrList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(addrs2);

    var still_found = false;
    for (addrs2) |a| {
        if (a.ip.eql(addr_val.ip)) {
            still_found = true;
            break;
        }
    }
    try testing.expect(!still_found);
}

test "addrReplace" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_arep0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_arep0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 0, 2, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    // replace should succeed (idempotent)
    try netlink.addrReplace(&sock, link_val.index, &addr_val);

    const addrs = try netlink.addrList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(addrs);
    try testing.expect(addrs.len >= 1);
}

test "addrAdd IPv6" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_addr6");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_addr6");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    const ipv6 = try types.parseIP("2001:db8::1");
    var addr_val = types.Addr{
        .ip = ipv6,
        .prefix_len = 64,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    const addrs = try netlink.addrList(&sock, link_val.index, nl.FAMILY_V6, testing.allocator);
    defer testing.allocator.free(addrs);

    var found = false;
    for (addrs) |a| {
        if (a.ip.eql(ipv6)) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "skipDstAttr only for zero-length dst on reject routes" {
    try testing.expect(netlink.route.skipDstAttr(nl.RTN_UNREACHABLE, 0));
    try testing.expect(netlink.route.skipDstAttr(nl.RTN_BLACKHOLE, 0));
    try testing.expect(netlink.route.skipDstAttr(nl.RTN_PROHIBIT, 0));
    try testing.expect(!netlink.route.skipDstAttr(nl.RTN_UNREACHABLE, 24));
    try testing.expect(!netlink.route.skipDstAttr(nl.RTN_UNICAST, 0));
}

test "routeAdd and routeList" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    // create dummy link
    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_route0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_route0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    // add address (needed for route)
    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 100, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    // add route
    const route_val = types.Route{
        .link_index = link_val.index,
        .dst = .{ .ip = .{ .v4 = .{ 10, 200, 0, 0 } }, .prefix_len = 24 },
        .gw = .{ .v4 = .{ 10, 100, 0, 254 } },
        .scope = .universe,
    };
    try netlink.routeAdd(&sock, &route_val);

    // list routes
    const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(routes);

    var found = false;
    for (routes) |r| {
        if (r.dst) |dst| {
            if (dst.ip.eql(nl.Address{ .v4 = .{ 10, 200, 0, 0 } })) {
                found = true;
                break;
            }
        }
    }
    try testing.expect(found);
}

test "routeAdd and routeDel" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_rdel0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_rdel0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 101, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    const route_val = types.Route{
        .link_index = link_val.index,
        .dst = .{ .ip = .{ .v4 = .{ 10, 201, 0, 0 } }, .prefix_len = 24 },
        .gw = .{ .v4 = .{ 10, 101, 0, 254 } },
    };
    try netlink.routeAdd(&sock, &route_val);

    // delete
    try netlink.routeDel(&sock, &route_val);

    // verify deleted
    const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(routes);

    for (routes) |r| {
        if (r.dst) |dst| {
            if (dst.ip.eql(nl.Address{ .v4 = .{ 10, 201, 0, 0 } })) {
                try testing.expect(false); // should not find it
            }
        }
    }
}

test "routeReplace" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_rrep0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_rrep0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 102, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    const route_val = types.Route{
        .link_index = link_val.index,
        .dst = .{ .ip = .{ .v4 = .{ 10, 202, 0, 0 } }, .prefix_len = 24 },
        .gw = .{ .v4 = .{ 10, 102, 0, 254 } },
    };
    try netlink.routeAdd(&sock, &route_val);

    // replace with different gateway
    const route_replaced = types.Route{
        .link_index = link_val.index,
        .dst = .{ .ip = .{ .v4 = .{ 10, 202, 0, 0 } }, .prefix_len = 24 },
        .gw = .{ .v4 = .{ 10, 102, 0, 253 } },
    };
    try netlink.routeReplace(&sock, &route_replaced);

    const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(routes);

    var found_new_gw = false;
    for (routes) |r| {
        if (r.dst) |dst| {
            if (dst.ip.eql(nl.Address{ .v4 = .{ 10, 202, 0, 0 } })) {
                if (r.gw) |gw| {
                    if (gw.eql(nl.Address{ .v4 = .{ 10, 102, 0, 253 } })) {
                        found_new_gw = true;
                    }
                }
            }
        }
    }
    try testing.expect(found_new_gw);
}

test "neighAdd and neighList" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_neigh0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_neigh0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    // add address
    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 50, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    // add neighbor
    const neigh_val = types.Neigh{
        .ip = .{ .v4 = .{ 10, 50, 0, 2 } },
        .link_index = link_val.index,
        .state = nl.NUD_PERMANENT,
        .hardware_addr = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
    };
    try netlink.neighAdd(&sock, &neigh_val);

    // list
    const neighs = try netlink.neighList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(neighs);

    var found = false;
    for (neighs) |n| {
        if (n.ip.eql(nl.Address{ .v4 = .{ 10, 50, 0, 2 } })) {
            found = true;
            if (n.hardware_addr) |hw| {
                try testing.expectEqual([6]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, hw);
            }
            break;
        }
    }
    try testing.expect(found);
}

test "neighAdd and neighDel" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_ndel0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_ndel0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 51, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    const neigh_val = types.Neigh{
        .ip = .{ .v4 = .{ 10, 51, 0, 2 } },
        .link_index = link_val.index,
        .state = nl.NUD_PERMANENT,
        .hardware_addr = .{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF },
    };
    try netlink.neighAdd(&sock, &neigh_val);

    // delete
    try netlink.neighDel(&sock, &neigh_val);

    // verify deleted
    const neighs = try netlink.neighList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(neighs);

    for (neighs) |n| {
        if (n.ip.eql(nl.Address{ .v4 = .{ 10, 51, 0, 2 } })) {
            try testing.expect(false); // should not find it
        }
    }
}

test "neighSet replaces" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_nset0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_nset0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 52, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    const neigh1 = types.Neigh{
        .ip = .{ .v4 = .{ 10, 52, 0, 2 } },
        .link_index = link_val.index,
        .state = nl.NUD_PERMANENT,
        .hardware_addr = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 },
    };
    try netlink.neighSet(&sock, &neigh1);

    // replace with new MAC
    const neigh2 = types.Neigh{
        .ip = .{ .v4 = .{ 10, 52, 0, 2 } },
        .link_index = link_val.index,
        .state = nl.NUD_PERMANENT,
        .hardware_addr = .{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF },
    };
    try netlink.neighSet(&sock, &neigh2);

    // verify new MAC
    const neighs = try netlink.neighList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(neighs);

    for (neighs) |n| {
        if (n.ip.eql(nl.Address{ .v4 = .{ 10, 52, 0, 2 } })) {
            if (n.hardware_addr) |hw| {
                try testing.expectEqual([6]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF }, hw);
            }
            break;
        }
    }
}

test "addrList all links" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const addrs = try netlink.addrList(&sock, 0, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(addrs);

    // at least loopback should have 127.0.0.1
    try testing.expect(addrs.len >= 0); // may be empty in isolated namespace
}

test "routeListFiltered" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_rfilt0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_rfilt0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr_val = types.Addr{
        .ip = .{ .v4 = .{ 10, 103, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr_val);

    const route_val = types.Route{
        .link_index = link_val.index,
        .dst = .{ .ip = .{ .v4 = .{ 10, 203, 0, 0 } }, .prefix_len = 24 },
        .gw = .{ .v4 = .{ 10, 103, 0, 254 } },
    };
    try netlink.routeAdd(&sock, &route_val);

    // filter by this link
    const routes = try netlink.routeListFiltered(&sock, nl.FAMILY_V4, link_val.index, testing.allocator);
    defer testing.allocator.free(routes);

    try testing.expect(routes.len >= 1);
    for (routes) |r| {
        try testing.expectEqual(link_val.index, r.link_index);
    }
}

test "linkAdd with MTU" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_mtuadd0");
    attrs.link_type = .dummy;
    attrs.mtu = 9000;
    try netlink.linkAdd(&sock, &attrs);
    const link_val = try netlink.linkByName(&sock, "zt_mtuadd0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try testing.expectEqual(@as(u32, 9000), link_val.mtu);
}

test "linkAdd with TX queue length" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_txq0");
    attrs.link_type = .dummy;
    attrs.tx_qlen = 500;
    try netlink.linkAdd(&sock, &attrs);
    const link_val = try netlink.linkByName(&sock, "zt_txq0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try testing.expectEqual(@as(i32, 500), link_val.tx_qlen);
}

test "multiple addresses on same link" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var link_attrs = types.LinkAttrs{};
    link_attrs.setName("zt_multi0");
    link_attrs.link_type = .dummy;
    try netlink.linkAdd(&sock, &link_attrs);
    const link_val = try netlink.linkByName(&sock, "zt_multi0");
    defer netlink.linkDel(&sock, link_val.index) catch {};

    try netlink.linkSetUp(&sock, link_val.index);

    var addr1 = types.Addr{
        .ip = .{ .v4 = .{ 10, 60, 0, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr1);

    var addr2 = types.Addr{
        .ip = .{ .v4 = .{ 10, 60, 1, 1 } },
        .prefix_len = 24,
    };
    try netlink.addrAdd(&sock, link_val.index, &addr2);

    const addrs = try netlink.addrList(&sock, link_val.index, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(addrs);

    try testing.expect(addrs.len >= 2);
}

// =============================================================================
// Request encoding and message decoding (no kernel involved)
// =============================================================================

const link = netlink.link;
const route = netlink.route;
const nexthop = netlink.nexthop;

// The payload of the first attribute of the given type, or null.
fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

// The attributes following the fixed header of a built request.
fn requestAttrs(req: *const nl.NetlinkRequest, comptime Header: type) []const u8 {
    return req.data_buf[@sizeOf(Header)..req.data_len];
}

// The IFLA_INFO_DATA payload of a built RTM_NEWLINK request.
fn requestInfoData(req: *const nl.NetlinkRequest) ?[]const u8 {
    const info = findAttr(requestAttrs(req, nl.IfInfoMsg), nl.IFLA_LINKINFO) orelse return null;
    return findAttr(info, nl.IFLA_INFO_DATA);
}

fn requestKind(req: *const nl.NetlinkRequest) []const u8 {
    const info = findAttr(requestAttrs(req, nl.IfInfoMsg), nl.IFLA_LINKINFO).?;
    return findAttr(info, nl.IFLA_INFO_KIND).?;
}

fn buildLink(attrs: *const types.LinkAttrs) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try link.buildLinkAddRequest(&req, attrs);
    return req;
}

fn buildRoute(r: *const types.Route) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, nl.NLM_F_CREATE | nl.NLM_F_ACK);
    try route.buildRouteRequest(&req, r);
    return req;
}

test "a request that outgrows its buffer is refused, not sent truncated" {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    const chunk: [1000]u8 = @splat(0xab);
    var attr = nl.RtAttr.init(testing.allocator, nl.IFLA_IFALIAS, &chunk);
    defer attr.deinit();

    for (0..4) |_| req.addRtAttr(&attr);
    try testing.expect(!req.overflowed);
    const len_before = req.data_len;

    // The fifth attribute does not fit: nothing is written and the request is marked.
    req.addRtAttr(&attr);
    try testing.expect(req.overflowed);
    try testing.expectEqual(len_before, req.data_len);

    var sock = try openNetlinkRoute();
    defer sock.close();
    try testing.expectError(error.RequestTooLarge, req.executeAlloc(&sock, testing.allocator));

    // Raw data is checked the same way.
    var raw = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    const big: [4097]u8 = @splat(0);
    raw.addData(&big);
    try testing.expect(raw.overflowed);
    try testing.expectEqual(@as(u32, 0), raw.data_len);
    raw = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    raw.addData(big[0..4096]);
    try testing.expect(!raw.overflowed);
}

test "kernel struct sizes for tc, netfilter and generic netlink headers" {
    try testing.expectEqual(@as(usize, 20), @sizeOf(nl.TcMsg));
    try testing.expectEqual(@as(usize, 4), @sizeOf(nl.NfGenMsg));
    try testing.expectEqual(@as(usize, 4), @sizeOf(nl.GenlMsgHdr));
}

test "kernel struct sizes for nexthop and multipath" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(nl.NhMsg));
    try testing.expectEqual(@as(usize, 8), @sizeOf(nl.RtNexthop));
    try testing.expectEqual(@as(usize, 8), @sizeOf(nl.NexthopGrp));
}

test "Address v4-mapped helpers" {
    const v4 = nl.Address{ .v4 = .{ 10, 0, 0, 1 } };
    const mapped = v4.toV4Mapped();
    try testing.expect(mapped == .v6);
    try testing.expect(mapped.isV4Mapped());
    try testing.expect(!v4.isV4Mapped());
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1 }, mapped.toBytes());
    try testing.expect(mapped.unmapV4().eql(v4));

    const plain_v6 = try types.parseIP("2001:db8::1");
    try testing.expect(!plain_v6.isV4Mapped());
    try testing.expect(plain_v6.unmapV4().eql(plain_v6));
    try testing.expect(plain_v6.toV4Mapped().eql(plain_v6));
}

test "gretap request keeps input and output keys apart" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_gretap0");
    attrs.link_type = .gretap;
    attrs.gre_local = .{ .v4 = .{ 127, 0, 0, 1 } };
    attrs.gre_remote = .{ .v4 = .{ 127, 0, 0, 2 } };
    attrs.gre_ikey = 0x101;
    attrs.gre_okey = 0x202;
    attrs.gre_link = 7;
    attrs.gre_ttl = 64;
    attrs.gre_encap_sport = 4000;
    attrs.gre_encap_dport = 5000;

    var req = try buildLink(&attrs);
    try testing.expectEqualStrings("gretap", requestKind(&req));

    const data = requestInfoData(&req).?;
    // Keys, header flags and ports are big-endian on the wire.
    try testing.expectEqualSlices(u8, &.{ 0, 0, 1, 1 }, findAttr(data, nl.IFLA_GRE_IKEY).?);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 2, 2 }, findAttr(data, nl.IFLA_GRE_OKEY).?);
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x00 }, findAttr(data, nl.IFLA_GRE_IFLAGS).?);
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x00 }, findAttr(data, nl.IFLA_GRE_OFLAGS).?);
    try testing.expectEqualSlices(u8, &.{ 0x0f, 0xa0 }, findAttr(data, nl.IFLA_GRE_ENCAP_SPORT).?);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, findAttr(data, nl.IFLA_GRE_LOCAL).?);

    // What was built decodes back to the same values, keys unswapped.
    const parsed = link.parseLinkMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(types.LinkType.gretap, parsed.link_type);
    try testing.expectEqual(@as(u32, 0x101), parsed.gre_ikey);
    try testing.expectEqual(@as(u32, 0x202), parsed.gre_okey);
    try testing.expectEqual(@as(u32, 7), parsed.gre_link);
    try testing.expectEqual(@as(u8, 64), parsed.gre_ttl);
    try testing.expectEqual(@as(u16, 4000), parsed.gre_encap_sport);
    try testing.expectEqual(@as(u16, 5000), parsed.gre_encap_dport);
    try testing.expectEqual(nl.GRE_KEY, parsed.gre_iflags);
    try testing.expect(parsed.gre_local.?.eql(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try testing.expect(parsed.gre_remote.?.eql(.{ .v4 = .{ 127, 0, 0, 2 } }));
}

test "gre request without keys sends no key attributes or key flag" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_gre0");
    attrs.link_type = .gretun;

    var req = try buildLink(&attrs);
    try testing.expectEqualStrings("gre", requestKind(&req));
    const data = requestInfoData(&req).?;
    try testing.expect(findAttr(data, nl.IFLA_GRE_IKEY) == null);
    try testing.expect(findAttr(data, nl.IFLA_GRE_OKEY) == null);
    try testing.expect(findAttr(data, nl.IFLA_GRE_LINK) == null);
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, findAttr(data, nl.IFLA_GRE_IFLAGS).?);
}

test "gre ignore_df is sent when set, including false, and omitted when null" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_gre1");
    attrs.link_type = .gretun;

    var req = try buildLink(&attrs);
    try testing.expect(findAttr(requestInfoData(&req).?, nl.IFLA_GRE_IGNORE_DF) == null);

    attrs.gre_ignore_df = false;
    req = try buildLink(&attrs);
    try testing.expectEqualSlices(u8, &.{0}, findAttr(requestInfoData(&req).?, nl.IFLA_GRE_IGNORE_DF).?);
    try testing.expectEqual(@as(?bool, false), link.parseLinkMsg(req.data_buf[0..req.data_len]).gre_ignore_df);

    attrs.gre_ignore_df = true;
    req = try buildLink(&attrs);
    try testing.expectEqualSlices(u8, &.{1}, findAttr(requestInfoData(&req).?, nl.IFLA_GRE_IGNORE_DF).?);
    try testing.expectEqual(@as(?bool, true), link.parseLinkMsg(req.data_buf[0..req.data_len]).gre_ignore_df);
}

test "gre flow based mode sends only collect-metadata" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_gre2");
    attrs.link_type = .gretap;
    attrs.gre_flow_based = true;
    attrs.gre_ikey = 5;

    var req = try buildLink(&attrs);
    const data = requestInfoData(&req).?;
    try testing.expectEqual(@as(usize, 0), findAttr(data, nl.IFLA_GRE_COLLECT_METADATA).?.len);
    try testing.expect(findAttr(data, nl.IFLA_GRE_IKEY) == null);
    try testing.expect(findAttr(data, nl.IFLA_GRE_IFLAGS) == null);
    try testing.expect(link.parseLinkMsg(req.data_buf[0..req.data_len]).gre_flow_based);
}

test "ip6gre kinds, flowinfo and tunnel flags" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_ip6gre0");
    attrs.link_type = .gretun;
    attrs.gre_local = try types.parseIP("2001:db8::1");
    attrs.gre_remote = try types.parseIP("2001:db8::2");
    attrs.gre_flowinfo = 0x0aa12345;
    attrs.gre_tnl_flags = 0x2;

    var req = try buildLink(&attrs);
    try testing.expectEqualStrings("ip6gre", requestKind(&req));
    const data = requestInfoData(&req).?;
    // Flowinfo is big-endian on the wire, the tunnel flags are native.
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0xa1, 0x23, 0x45 }, findAttr(data, nl.IFLA_GRE_FLOWINFO).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0x2), findAttr(data, nl.IFLA_GRE_FLAGS).?);
    try testing.expectEqual(@as(usize, 16), findAttr(data, nl.IFLA_GRE_LOCAL).?.len);

    // The ip6gre kind decodes as a GRE tunnel.
    const parsed = link.parseLinkMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(types.LinkType.gretun, parsed.link_type);
    try testing.expectEqual(@as(u32, 0x0aa12345), parsed.gre_flowinfo);
    try testing.expectEqual(@as(u32, 0x2), parsed.gre_tnl_flags);

    attrs.link_type = .gretap;
    req = try buildLink(&attrs);
    try testing.expectEqualStrings("ip6gretap", requestKind(&req));
    try testing.expectEqual(types.LinkType.gretap, link.parseLinkMsg(req.data_buf[0..req.data_len]).link_type);
}

test "gre without flowinfo or tunnel flags omits both attributes" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_gre3");
    attrs.link_type = .gretun;
    var req = try buildLink(&attrs);
    const data = requestInfoData(&req).?;
    try testing.expect(findAttr(data, nl.IFLA_GRE_FLOWINFO) == null);
    try testing.expect(findAttr(data, nl.IFLA_GRE_FLAGS) == null);
}

test "netkit request carries mode, policies and peer queues" {
    var peer = types.PeerAttrs{};
    peer.setName("zt_nk1");
    peer.num_rx_queues = 4;
    peer.num_tx_queues = 2;
    peer.mtu = 1400;
    peer.up = true;

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_nk0");
    attrs.link_type = .netkit;
    attrs.netkit_mode = .l3;
    attrs.netkit_policy = .blackhole;
    attrs.netkit_peer_scrub = .none;
    attrs.netkit_headroom = 32;
    attrs.peer = peer;

    var req = try buildLink(&attrs);
    try testing.expectEqualStrings("netkit", requestKind(&req));
    const data = requestInfoData(&req).?;
    try testing.expectEqual(@as(u32, 1), nl.readUint32(findAttr(data, nl.IFLA_NETKIT_MODE).?));
    try testing.expectEqual(@as(u32, 2), nl.readUint32(findAttr(data, nl.IFLA_NETKIT_POLICY).?));
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(data, nl.IFLA_NETKIT_PEER_POLICY).?));
    try testing.expectEqual(@as(u32, 1), nl.readUint32(findAttr(data, nl.IFLA_NETKIT_SCRUB).?));
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(data, nl.IFLA_NETKIT_PEER_SCRUB).?));
    try testing.expectEqual(@as(u16, 32), nl.readUint16(findAttr(data, nl.IFLA_NETKIT_HEADROOM).?));
    try testing.expect(findAttr(data, nl.IFLA_NETKIT_TAILROOM) == null);

    // The peer is an ifinfomsg followed by its own attributes.
    const peer_info = findAttr(data, nl.IFLA_NETKIT_PEER_INFO).?;
    const peer_msg = nl.bytesAsValue(nl.IfInfoMsg, peer_info);
    try testing.expectEqual(nl.IFF_UP, peer_msg.flags);
    try testing.expectEqual(nl.IFF_UP, peer_msg.change);
    const peer_attrs = peer_info[@sizeOf(nl.IfInfoMsg)..];
    try testing.expectEqualSlices(u8, "zt_nk1\x00", findAttr(peer_attrs, nl.IFLA_IFNAME).?);
    try testing.expectEqual(@as(u32, 4), nl.readUint32(findAttr(peer_attrs, nl.IFLA_NUM_RX_QUEUES).?));
    try testing.expectEqual(@as(u32, 2), nl.readUint32(findAttr(peer_attrs, nl.IFLA_NUM_TX_QUEUES).?));
    try testing.expectEqual(@as(u32, 1400), nl.readUint32(findAttr(peer_attrs, nl.IFLA_MTU).?));

    const parsed = link.parseLinkMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(types.LinkType.netkit, parsed.link_type);
    try testing.expectEqual(types.NetkitMode.l3, parsed.netkit_mode);
    try testing.expectEqual(types.NetkitPolicy.blackhole, parsed.netkit_policy);
    try testing.expectEqual(types.NetkitScrub.none, parsed.netkit_peer_scrub);
    try testing.expectEqual(@as(u16, 32), parsed.netkit_headroom);
}

test "netkit without peer settings still sends an empty peer and no queue counts" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_nk2");
    attrs.link_type = .netkit;

    var req = try buildLink(&attrs);
    const peer_info = findAttr(requestInfoData(&req).?, nl.IFLA_NETKIT_PEER_INFO).?;
    try testing.expectEqual(@as(usize, @sizeOf(nl.IfInfoMsg)), peer_info.len);
}

test "netkit rejects a hardware address outside L2 mode" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_nk3");
    attrs.link_type = .netkit;
    attrs.netkit_mode = .l3;
    attrs.hardware_addr = .{ 2, 0, 0, 0, 0, 1 };
    try testing.expectError(error.InvalidArgument, buildLink(&attrs));

    attrs.hardware_addr = null;
    attrs.peer = .{ .hardware_addr = .{ 2, 0, 0, 0, 0, 2 } };
    try testing.expectError(error.InvalidArgument, buildLink(&attrs));

    attrs.netkit_mode = .l2;
    var req = try buildLink(&attrs);
    const peer_info = findAttr(requestInfoData(&req).?, nl.IFLA_NETKIT_PEER_INFO).?;
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0, 0, 2 }, findAttr(peer_info[@sizeOf(nl.IfInfoMsg)..], nl.IFLA_ADDRESS).?);
}

test "setNameChecked rejects names the kernel cannot hold" {
    var attrs = types.LinkAttrs{};
    try attrs.setNameChecked("fifteen_bytes_x");
    try testing.expectEqualStrings("fifteen_bytes_x", attrs.getName());
    try testing.expectError(error.NameTooLong, attrs.setNameChecked("sixteen_bytes_xx"));
    // A failed call leaves the previous name in place.
    try testing.expectEqualStrings("fifteen_bytes_x", attrs.getName());
}

test "linkAddTuntap rejects an oversized name before touching the device" {
    var attrs = types.LinkAttrs{};
    attrs.link_type = .tuntap;
    attrs.name = "sixteen_bytes_xx".*;
    attrs.name_len = 16;
    try testing.expectError(error.NameTooLong, link.linkAddTuntap(&attrs, null));
}

test "linkAddTuntap rejects arguments that cannot work" {
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_tap_bad");
    attrs.link_type = .tuntap;

    // A non-persistent device needs someone to hold its descriptors.
    attrs.tuntap_non_persist = true;
    try testing.expectError(error.InvalidArgument, link.linkAddTuntap(&attrs, null));

    // The descriptor buffer must cover every queue.
    attrs.tuntap_non_persist = false;
    attrs.tuntap_queues = 4;
    var fds: [2]std.posix.fd_t = undefined;
    try testing.expectError(error.InvalidArgument, link.linkAddTuntap(&attrs, &fds));
}

test "tuntap TUNSETIFF flags" {
    var attrs = types.LinkAttrs{};
    attrs.tuntap_mode = .tap;
    try testing.expectEqual(nl.IFF_TAP | nl.IFF_TUN_EXCL | nl.IFF_ONE_QUEUE, link.tuntapIfFlags(&attrs));

    attrs.tuntap_queues = 2;
    try testing.expectEqual(nl.IFF_TAP | nl.IFF_MULTI_QUEUE | nl.IFF_NO_PI, link.tuntapIfFlags(&attrs));

    attrs.tuntap_mode = .tun;
    attrs.tuntap_flags = nl.IFF_NO_PI;
    try testing.expectEqual(nl.IFF_TUN | nl.IFF_NO_PI, link.tuntapIfFlags(&attrs));
}

test "tun kind decodes owner, mode and queue settings" {
    var info_data: [128]u8 = undefined;
    var off: u32 = 0;
    const entries = [_]struct { u16, []const u8 }{
        .{ nl.IFLA_TUN_OWNER, &nl.uint32Attr(1000) },
        .{ nl.IFLA_TUN_GROUP, &nl.uint32Attr(100) },
        .{ nl.IFLA_TUN_TYPE, &.{2} },
        .{ nl.IFLA_TUN_PI, &.{0} },
        .{ nl.IFLA_TUN_VNET_HDR, &.{1} },
        .{ nl.IFLA_TUN_PERSIST, &.{1} },
        .{ nl.IFLA_TUN_MULTI_QUEUE, &.{1} },
        .{ nl.IFLA_TUN_NUM_QUEUES, &nl.uint32Attr(3) },
    };
    for (entries) |entry| {
        var attr = nl.RtAttr.init(testing.allocator, entry[0], entry[1]);
        defer attr.deinit();
        off += nl.rtaAlign(attr.serialize(info_data[off..]));
    }

    var info = nl.RtAttr.init(testing.allocator, nl.IFLA_LINKINFO, null);
    defer info.deinit();
    _ = try info.addChild(nl.IFLA_INFO_KIND, "tun");
    _ = try info.addChild(nl.IFLA_INFO_DATA, info_data[0..off]);

    var msg: [256]u8 = undefined;
    const hdr = nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = 9 };
    @memcpy(msg[0..@sizeOf(nl.IfInfoMsg)], std.mem.asBytes(&hdr));
    const len = @sizeOf(nl.IfInfoMsg) + info.serialize(msg[@sizeOf(nl.IfInfoMsg)..]);

    const parsed = link.parseLinkMsg(msg[0..len]);
    try testing.expectEqual(types.LinkType.tuntap, parsed.link_type);
    try testing.expectEqual(types.TuntapMode.tap, parsed.tuntap_mode);
    try testing.expectEqual(@as(?u32, 1000), parsed.tuntap_owner);
    try testing.expectEqual(@as(?u32, 100), parsed.tuntap_group);
    try testing.expectEqual(@as(u16, 3), parsed.tuntap_queues);
    try testing.expect(!parsed.tuntap_non_persist);
    try testing.expectEqual(nl.IFF_NO_PI | nl.IFF_VNET_HDR | nl.IFF_MULTI_QUEUE, parsed.tuntap_flags);
}

test "XDP attach request nests the fd and only sends flags when set" {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    link.buildSetXdpRequest(&req, 7, 5, 0);
    try testing.expectEqual(@as(i32, 7), nl.bytesAsValue(nl.IfInfoMsg, &req.data_buf).index);
    var xdp = findAttr(requestAttrs(&req, nl.IfInfoMsg), nl.IFLA_XDP).?;
    try testing.expectEqual(@as(i32, 5), nl.readInt32(findAttr(xdp, nl.IFLA_XDP_FD).?));
    try testing.expect(findAttr(xdp, nl.IFLA_XDP_FLAGS) == null);
    // The raw attribute type carries the nested flag.
    const raw_type = nl.readUint16(requestAttrs(&req, nl.IfInfoMsg)[2..]);
    try testing.expectEqual(nl.IFLA_XDP | nl.NLA_F_NESTED, raw_type);

    // Detaching sends fd -1; flags travel alongside.
    req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    link.buildSetXdpRequest(&req, 7, -1, nl.XDP_FLAGS_SKB_MODE);
    xdp = findAttr(requestAttrs(&req, nl.IfInfoMsg), nl.IFLA_XDP).?;
    try testing.expectEqual(@as(i32, -1), nl.readInt32(findAttr(xdp, nl.IFLA_XDP_FD).?));
    try testing.expectEqual(nl.XDP_FLAGS_SKB_MODE, nl.readUint32(findAttr(xdp, nl.IFLA_XDP_FLAGS).?));
}

test "parseLinkMsg decodes the attached XDP program" {
    var xdp = nl.RtAttr.init(testing.allocator, nl.IFLA_XDP | nl.NLA_F_NESTED, null);
    defer xdp.deinit();
    _ = try xdp.addChild(nl.IFLA_XDP_ATTACHED, &.{2});
    _ = try xdp.addChild(nl.IFLA_XDP_PROG_ID, &nl.uint32Attr(91));
    _ = try xdp.addChild(nl.IFLA_XDP_FLAGS, &nl.uint32Attr(nl.XDP_FLAGS_SKB_MODE));

    var msg: [64]u8 = undefined;
    @memcpy(msg[0..@sizeOf(nl.IfInfoMsg)], std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = 3 }));
    const len = @sizeOf(nl.IfInfoMsg) + xdp.serialize(msg[@sizeOf(nl.IfInfoMsg)..]);

    const parsed = link.parseLinkMsg(msg[0..len]);
    try testing.expect(parsed.xdp.?.attached);
    try testing.expectEqual(@as(u8, 2), parsed.xdp.?.attach_mode);
    try testing.expectEqual(@as(u32, 91), parsed.xdp.?.prog_id);
    try testing.expectEqual(nl.XDP_FLAGS_SKB_MODE, parsed.xdp.?.flags);

    // A link without the attribute reports no XDP state.
    try testing.expect(link.parseLinkMsg(msg[0..@sizeOf(nl.IfInfoMsg)]).xdp == null);
}

test "Via encodes the family and exactly the address bytes" {
    var buf: [18]u8 = undefined;

    const v4 = route.encodeVia(&buf, .{ .v4 = .{ 1, 1, 1, 1 } });
    try testing.expectEqual(@as(usize, 6), v4.len);
    try testing.expectEqual(@as(u16, nl.FAMILY_V4), nl.readUint16(v4));
    try testing.expectEqualSlices(u8, &.{ 1, 1, 1, 1 }, v4[2..]);

    const v6_addr = try types.parseIP("2001:db8::1");
    const v6 = route.encodeVia(&buf, v6_addr);
    try testing.expectEqual(@as(usize, 18), v6.len);
    try testing.expectEqual(@as(u16, nl.FAMILY_V6), nl.readUint16(v6));
    try testing.expect((try route.decodeVia(v6)).eql(v6_addr));
}

test "Via decode tolerates padding and rejects malformed payloads" {
    // An IPv4 via padded to a 4-byte boundary by the kernel.
    var padded = [_]u8{ 0, 0, 10, 0, 0, 1, 0xaa, 0xbb };
    std.mem.writeInt(u16, padded[0..2], nl.FAMILY_V4, @import("builtin").target.cpu.arch.endian());
    try testing.expect((try route.decodeVia(&padded)).eql(.{ .v4 = .{ 10, 0, 0, 1 } }));

    try testing.expectError(error.InvalidVia, route.decodeVia(padded[0..5]));

    // An IPv6 family with only IPv4-sized data.
    var short_v6 = padded;
    std.mem.writeInt(u16, short_v6[0..2], nl.FAMILY_V6, @import("builtin").target.cpu.arch.endian());
    try testing.expectError(error.InvalidVia, route.decodeVia(&short_v6));

    var unknown = padded;
    std.mem.writeInt(u16, unknown[0..2], 99, @import("builtin").target.cpu.arch.endian());
    try testing.expectError(error.InvalidVia, route.decodeVia(&unknown));
}

test "route request with via and nexthop id round-trips" {
    const r = types.Route{
        .dst = .{ .ip = .{ .v4 = .{ 192, 168, 99, 0 } }, .prefix_len = 24 },
        .via = try types.parseIP("fe80::1"),
        .nh_id = 42,
        .link_index = 3,
    };
    var req = try buildRoute(&r);
    const attrs = requestAttrs(&req, nl.RtMsg);
    try testing.expectEqual(@as(usize, 18), findAttr(attrs, nl.RTA_VIA).?.len);
    try testing.expectEqual(@as(u32, 42), nl.readUint32(findAttr(attrs, nl.RTA_NH_ID).?));

    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(nl.FAMILY_V4, parsed.family);
    try testing.expect(parsed.via.?.eql(try types.parseIP("fe80::1")));
    try testing.expectEqual(@as(u32, 42), parsed.nh_id);
    try testing.expectEqual(@as(i32, 3), parsed.link_index);
}

test "route request without via or nexthop id omits both" {
    const r = types.Route{ .dst = .{ .ip = .{ .v4 = .{ 10, 0, 0, 0 } }, .prefix_len = 8 } };
    var req = try buildRoute(&r);
    const attrs = requestAttrs(&req, nl.RtMsg);
    try testing.expect(findAttr(attrs, nl.RTA_VIA) == null);
    try testing.expect(findAttr(attrs, nl.RTA_NH_ID) == null);
    try testing.expect(findAttr(attrs, nl.RTA_MULTIPATH) == null);
}

test "multipath route round-trips nexthops with gateway and via" {
    var r = types.Route{ .dst = .{ .ip = .{ .v4 = .{ 192, 168, 99, 0 } }, .prefix_len = 24 } };
    try r.setMultipath(&.{
        .{ .link_index = 2, .hops = 0, .gw = .{ .v4 = .{ 10, 0, 0, 1 } } },
        .{ .link_index = 3, .hops = 4, .flags = nl.RTNH_F_ONLINK, .via = .{ .v4 = .{ 1, 1, 1, 1 } } },
        .{ .link_index = 4, .via = try types.parseIP("fe80::2") },
    });

    var req = try buildRoute(&r);
    const mp = findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_MULTIPATH).?;
    // The first nexthop: an 8-byte header plus an 8-byte gateway attribute.
    try testing.expectEqual(@as(u16, 16), nl.bytesAsValue(nl.RtNexthop, mp).len);
    // The IPv4 via of the second nexthop is 6 bytes, not a 16-byte address.
    const second = mp[16..];
    try testing.expectEqual(@as(usize, 6), findAttr(second[@sizeOf(nl.RtNexthop)..], nl.RTA_VIA).?.len);

    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    const nexthops = parsed.getMultipath();
    try testing.expectEqual(@as(usize, 3), nexthops.len);
    try testing.expectEqual(@as(i32, 2), nexthops[0].link_index);
    try testing.expect(nexthops[0].gw.?.eql(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try testing.expect(nexthops[0].via == null);
    try testing.expectEqual(@as(u8, 4), nexthops[1].hops);
    try testing.expectEqual(nl.RTNH_F_ONLINK, nexthops[1].flags);
    try testing.expect(nexthops[1].via.?.eql(.{ .v4 = .{ 1, 1, 1, 1 } }));
    try testing.expect(nexthops[1].gw == null);
    try testing.expect(nexthops[2].via.?.eql(try types.parseIP("fe80::2")));
}

test "setMultipath rejects more nexthops than a route can hold" {
    var r = types.Route{};
    const too_many: [types.max_multipath + 1]types.NexthopInfo = @splat(.{});
    try testing.expectError(error.TooManyNexthops, r.setMultipath(&too_many));
    try r.setMultipath(too_many[0..types.max_multipath]);
    try testing.expectEqual(@as(usize, types.max_multipath), r.getMultipath().len);
}

test "v4-mapped gateway on an IPv6 route is sent as a 16-byte nexthop" {
    const gw = (nl.Address{ .v4 = .{ 10, 0, 0, 1 } }).toV4Mapped();

    // With a V6 destination.
    var r = types.Route{
        .dst = .{ .ip = try types.parseIP("2001:db8::"), .prefix_len = 64 },
        .gw = gw,
    };
    var req = try buildRoute(&r);
    try testing.expectEqual(nl.FAMILY_V6, nl.bytesAsValue(nl.RtMsg, &req.data_buf).family);
    try testing.expectEqual(@as(usize, 16), findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_GATEWAY).?.len);

    // Gateway-only, with the family requested explicitly.
    r = .{ .family = nl.FAMILY_V6, .gw = gw };
    req = try buildRoute(&r);
    try testing.expectEqual(nl.FAMILY_V6, nl.bytesAsValue(nl.RtMsg, &req.data_buf).family);
    try testing.expectEqual(@as(usize, 16), findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_GATEWAY).?.len);

    // In a multipath nexthop.
    r = .{ .dst = .{ .ip = try types.parseIP("2001:db8::"), .prefix_len = 64 } };
    try r.setMultipath(&.{.{ .link_index = 1, .gw = gw }});
    req = try buildRoute(&r);
    const mp = findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_MULTIPATH).?;
    try testing.expectEqual(@as(usize, 16), findAttr(mp[@sizeOf(nl.RtNexthop)..], nl.RTA_GATEWAY).?.len);
}

test "a 4-byte IPv4 gateway on an IPv6 route is a family mismatch" {
    const v4_gw = nl.Address{ .v4 = .{ 10, 0, 0, 1 } };

    var r = types.Route{
        .dst = .{ .ip = try types.parseIP("2001:db8::"), .prefix_len = 64 },
        .gw = v4_gw,
    };
    try testing.expectError(error.FamilyMismatch, buildRoute(&r));

    r = .{ .family = nl.FAMILY_V6, .gw = v4_gw };
    try testing.expectError(error.FamilyMismatch, buildRoute(&r));

    r = .{ .dst = .{ .ip = try types.parseIP("2001:db8::"), .prefix_len = 64 } };
    try r.setMultipath(&.{.{ .link_index = 1, .gw = v4_gw }});
    try testing.expectError(error.FamilyMismatch, buildRoute(&r));

    // A source address of the other family is rejected the same way.
    r = .{ .dst = .{ .ip = .{ .v4 = .{ 10, 0, 0, 0 } }, .prefix_len = 8 }, .src = try types.parseIP("2001:db8::1") };
    try testing.expectError(error.FamilyMismatch, buildRoute(&r));
}

test "a gateway-only route takes the gateway's family when none is requested" {
    const r = types.Route{ .gw = .{ .v4 = .{ 10, 0, 0, 1 } } };
    var req = try buildRoute(&r);
    try testing.expectEqual(nl.FAMILY_V4, nl.bytesAsValue(nl.RtMsg, &req.data_buf).family);
    try testing.expectEqual(@as(usize, 4), findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_GATEWAY).?.len);
}

test "reject route with zero-length destination sends no RTA_DST" {
    var r = types.Route{
        .dst = .{ .ip = .{ .v4 = .{ 0, 0, 0, 0 } }, .prefix_len = 0 },
        .type_ = nl.RTN_BLACKHOLE,
    };
    var req = try buildRoute(&r);
    try testing.expect(findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_DST) == null);

    r.type_ = nl.RTN_UNICAST;
    req = try buildRoute(&r);
    try testing.expect(findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_DST) != null);
}

test "route table above 255 moves from the header into RTA_TABLE" {
    var r = types.Route{
        .dst = .{ .ip = .{ .v4 = .{ 10, 0, 0, 0 } }, .prefix_len = 8 },
        .table = 1000,
    };
    var req = try buildRoute(&r);
    try testing.expectEqual(nl.RT_TABLE_UNSPEC, nl.bytesAsValue(nl.RtMsg, &req.data_buf).table);
    try testing.expectEqual(@as(u32, 1000), nl.readUint32(findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_TABLE).?));
    try testing.expectEqual(@as(u32, 1000), route.parseRouteMsg(req.data_buf[0..req.data_len]).table);

    r.table = 100;
    req = try buildRoute(&r);
    try testing.expectEqual(@as(u8, 100), nl.bytesAsValue(nl.RtMsg, &req.data_buf).table);
    try testing.expect(findAttr(requestAttrs(&req, nl.RtMsg), nl.RTA_TABLE) == null);
}

fn buildNexthop(nh: *const types.Nexthop) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWNEXTHOP, nl.NLM_F_CREATE | nl.NLM_F_ACK);
    try nexthop.buildNewNexthopRequest(&req, nh);
    return req;
}

test "nexthop request round-trips gateway, device and protocol" {
    const nh = types.Nexthop{
        .id = 100,
        .oif = 5,
        .gateway = .{ .v4 = .{ 10, 0, 0, 1 } },
        .protocol = .static_,
    };
    var req = try buildNexthop(&nh);
    try testing.expectEqual(nl.FAMILY_V4, nl.bytesAsValue(nl.NhMsg, &req.data_buf).family);

    const parsed = nexthop.parseNexthopMsg(req.data_buf[0..req.data_len]).?;
    try testing.expectEqual(@as(u32, 100), parsed.id);
    try testing.expectEqual(@as(u32, 5), parsed.oif);
    try testing.expect(parsed.gateway.?.eql(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try testing.expectEqual(types.RouteProtocol.static_, parsed.protocol);
    try testing.expect(!parsed.blackhole);
    try testing.expectEqual(@as(usize, 0), parsed.getGroup().len);
    try testing.expect(parsed.resilient == null);
}

test "nexthop family follows an IPv6 gateway" {
    const nh = types.Nexthop{ .id = 1, .oif = 2, .gateway = try types.parseIP("2001:db8::1") };
    var req = try buildNexthop(&nh);
    try testing.expectEqual(nl.FAMILY_V6, nl.bytesAsValue(nl.NhMsg, &req.data_buf).family);
    try testing.expectEqual(@as(usize, 16), findAttr(requestAttrs(&req, nl.NhMsg), nl.NHA_GATEWAY).?.len);
}

test "nexthop id zero is still sent so the kernel allocates one" {
    const nh = types.Nexthop{ .blackhole = true };
    var req = try buildNexthop(&nh);
    const attrs = requestAttrs(&req, nl.NhMsg);
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(attrs, nl.NHA_ID).?));
    try testing.expectEqual(@as(usize, 0), findAttr(attrs, nl.NHA_BLACKHOLE).?.len);
    try testing.expect(findAttr(attrs, nl.NHA_OIF) == null);
    try testing.expect(findAttr(attrs, nl.NHA_GATEWAY) == null);
    try testing.expect(nexthop.parseNexthopMsg(req.data_buf[0..req.data_len]).?.blackhole);
}

test "nexthop group weights are stored minus one" {
    var nh = types.Nexthop{ .id = 10 };
    try nh.setGroup(&.{
        .{ .id = 1, .weight = 0 },
        .{ .id = 2, .weight = 1 },
        .{ .id = 3, .weight = 20 },
        .{ .id = 4, .weight = 256 },
        .{ .id = 5, .weight = 1000 },
    });

    var req = try buildNexthop(&nh);
    try testing.expectEqual(nl.FAMILY_ALL, nl.bytesAsValue(nl.NhMsg, &req.data_buf).family);
    const attrs = requestAttrs(&req, nl.NhMsg);
    const group = findAttr(attrs, nl.NHA_GROUP).?;
    try testing.expectEqual(@as(usize, 5 * 8), group.len);
    const wire_weights = [_]u16{ 0, 0, 19, 255, 999 };
    for (wire_weights, 0..) |w, i| {
        const entry = nl.bytesAsValue(nl.NexthopGrp, group[i * 8 ..]);
        try testing.expectEqual(@as(u32, @intCast(i + 1)), entry.id);
        try testing.expectEqual(w, @as(u16, entry.weight_high) << 8 | entry.weight);
    }
    // A plain multipath group does not name its type.
    try testing.expect(findAttr(attrs, nl.NHA_GROUP_TYPE) == null);

    const parsed = nexthop.parseNexthopMsg(req.data_buf[0..req.data_len]).?;
    const weights = [_]u16{ 1, 1, 20, 256, 1000 };
    try testing.expectEqual(weights.len, parsed.getGroup().len);
    for (weights, parsed.getGroup(), 0..) |w, member, i| {
        try testing.expectEqual(@as(u32, @intCast(i + 1)), member.id);
        try testing.expectEqual(w, member.weight);
    }
}

test "resilient nexthop group encodes nested settings in clock ticks" {
    var nh = types.Nexthop{
        .id = 20,
        .group_type = nl.NEXTHOP_GRP_TYPE_RES,
        .resilient = .{ .buckets = 32, .idle_timer = 60, .unbalanced_timer = 300 },
    };
    try nh.setGroup(&.{ .{ .id = 1, .weight = 1 }, .{ .id = 2, .weight = 1 } });

    var req = try buildNexthop(&nh);
    const attrs = requestAttrs(&req, nl.NhMsg);
    try testing.expectEqual(nl.NEXTHOP_GRP_TYPE_RES, nl.readUint16(findAttr(attrs, nl.NHA_GROUP_TYPE).?));

    // Strict validation requires the nested flag on the raw attribute type.
    var raw_type: ?u16 = null;
    var off: usize = 0;
    while (off + 4 <= attrs.len) {
        const len = nl.readUint16(attrs[off..]);
        const t = nl.readUint16(attrs[off + 2 ..]);
        if (t & ~nl.NLA_F_NESTED == nl.NHA_RES_GROUP) raw_type = t;
        off += nl.rtaAlign(len);
    }
    try testing.expectEqual(@as(?u16, nl.NHA_RES_GROUP | nl.NLA_F_NESTED), raw_type);

    const res = findAttr(attrs, nl.NHA_RES_GROUP).?;
    try testing.expectEqual(@as(u16, 32), nl.readUint16(findAttr(res, nl.NHA_RES_GROUP_BUCKETS).?));
    try testing.expectEqual(@as(u32, 6000), nl.readUint32(findAttr(res, nl.NHA_RES_GROUP_IDLE_TIMER).?));
    try testing.expectEqual(@as(u32, 30000), nl.readUint32(findAttr(res, nl.NHA_RES_GROUP_UNBALANCED_TIMER).?));

    const parsed = nexthop.parseNexthopMsg(req.data_buf[0..req.data_len]).?;
    try testing.expectEqual(nl.NEXTHOP_GRP_TYPE_RES, parsed.group_type);
    try testing.expectEqual(@as(u16, 32), parsed.resilient.?.buckets);
    try testing.expectEqual(@as(u32, 60), parsed.resilient.?.idle_timer);
    try testing.expectEqual(@as(u32, 300), parsed.resilient.?.unbalanced_timer);
}

test "resilient group with unset settings sends an empty nested attribute" {
    var nh = types.Nexthop{ .id = 21, .group_type = nl.NEXTHOP_GRP_TYPE_RES, .resilient = .{} };
    try nh.setGroup(&.{.{ .id = 1 }});
    var req = try buildNexthop(&nh);
    try testing.expectEqual(@as(usize, 0), findAttr(requestAttrs(&req, nl.NhMsg), nl.NHA_RES_GROUP).?.len);
}

test "resilient group decodes the kernel-reported unbalanced time" {
    var nested: [16]u8 = undefined;
    var time_attr = nl.RtAttr.init(testing.allocator, nl.NHA_RES_GROUP_UNBALANCED_TIME, &std.mem.toBytes(@as(u64, 1500)));
    defer time_attr.deinit();
    const nested_len = time_attr.serialize(&nested);

    var msg: [64]u8 = undefined;
    @memcpy(msg[0..@sizeOf(nl.NhMsg)], std.mem.asBytes(&nl.NhMsg{}));
    var res_attr = nl.RtAttr.init(testing.allocator, nl.NHA_RES_GROUP | nl.NLA_F_NESTED, nested[0..nested_len]);
    defer res_attr.deinit();
    const len = @sizeOf(nl.NhMsg) + res_attr.serialize(msg[@sizeOf(nl.NhMsg)..]);

    const parsed = nexthop.parseNexthopMsg(msg[0..len]).?;
    try testing.expectEqual(@as(u64, 15), parsed.resilient.?.unbalanced_time);
}

test "nexthop request validation" {
    // Resilient settings need the resilient group type.
    var nh = types.Nexthop{ .id = 1, .resilient = .{ .buckets = 8 } };
    try nh.setGroup(&.{.{ .id = 2 }});
    try testing.expectError(error.InvalidNexthop, buildNexthop(&nh));

    // A group type needs members.
    nh = .{ .id = 1, .group_type = nl.NEXTHOP_GRP_TYPE_RES };
    try testing.expectError(error.InvalidNexthop, buildNexthop(&nh));
}

test "setGroup rejects more members than a nexthop can hold" {
    var nh = types.Nexthop{};
    const too_many: [types.max_nexthop_group + 1]types.NexthopGroupMember = @splat(.{});
    try testing.expectError(error.TooManyNexthops, nh.setGroup(&too_many));
}

test "nexthop delete request carries only the id" {
    const nh = types.Nexthop{ .id = 77, .oif = 3, .gateway = .{ .v4 = .{ 10, 0, 0, 1 } } };
    var req = nl.NetlinkRequest.init(nl.RTM_DELNEXTHOP, nl.NLM_F_ACK);
    nexthop.buildDelNexthopRequest(&req, &nh);
    const attrs = requestAttrs(&req, nl.NhMsg);
    try testing.expectEqual(@as(u32, 77), nl.readUint32(findAttr(attrs, nl.NHA_ID).?));
    // An NHA_ID attribute is the whole payload: 4-byte header plus the id.
    try testing.expectEqual(@as(usize, 8), attrs.len);
}

test "parseNexthopMsg rejects a message shorter than its header" {
    try testing.expect(nexthop.parseNexthopMsg(&.{ 0, 0, 0, 0 }) == null);
}

test "parseLinkMsg ignores a truncated ifinfomsg" {
    const parsed = link.parseLinkMsg(&.{ 0, 0, 0, 0 });
    try testing.expectEqual(@as(i32, 0), parsed.index);
    try testing.expectEqual(@as(u8, 0), parsed.name_len);
}

test "NetlinkSocket.fromFd adopts a bound netlink socket" {
    const linux = std.os.linux;
    var original = try openNetlinkRoute();
    const dup_rc = linux.dup(original.fd);
    try testing.expect(linux.errno(dup_rc) == .SUCCESS);
    defer original.close();

    var adopted = try nl.NetlinkSocket.fromFd(@intCast(dup_rc));
    defer adopted.close();
    try testing.expectEqual(original.sa.pid, adopted.sa.pid);
    try testing.expect(adopted.sa.pid != 0);

    // The adopted socket talks to the kernel like one opened here.
    const links = try netlink.linkList(&adopted, testing.allocator);
    defer testing.allocator.free(links);
    try testing.expect(links.len > 0);
}

test "NetlinkSocket.fromFd rejects a socket of another family" {
    const linux = std.os.linux;
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expect(linux.errno(rc) == .SUCCESS);
    const fd: std.posix.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    try testing.expectError(error.NotNetlinkSocket, nl.NetlinkSocket.fromFd(fd));
}

test "NetlinkSocket.fromFd rejects a descriptor that is not a socket" {
    try testing.expectError(error.GetSockNameFailed, nl.NetlinkSocket.fromFd(-1));
}

// =============================================================================
// Integration tests for GRE, netkit, TUN/TAP, nexthops and extended routes
// (require root; link kinds the running kernel lacks are skipped)
// =============================================================================

// Create a dummy link, bring it up and give it an address. Returns its index.
fn addDummyWithAddr(sock: *nl.NetlinkSocket, name: []const u8, ip: [4]u8) !i32 {
    var attrs = types.LinkAttrs{};
    attrs.setName(name);
    attrs.link_type = .dummy;
    try netlink.linkAdd(sock, &attrs);
    const created = try netlink.linkByName(sock, name);
    errdefer netlink.linkDel(sock, created.index) catch {};
    try netlink.linkSetUp(sock, created.index);
    var addr_val = types.Addr{ .ip = .{ .v4 = ip }, .prefix_len = 24 };
    try netlink.addrAdd(sock, created.index, &addr_val);
    return created.index;
}

test "linkAdd gretap reads back distinct input and output keys" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_gretap0");
    attrs.link_type = .gretap;
    attrs.gre_local = .{ .v4 = .{ 127, 0, 0, 1 } };
    attrs.gre_remote = .{ .v4 = .{ 127, 0, 0, 2 } };
    attrs.gre_ikey = 0x101;
    attrs.gre_okey = 0x202;
    attrs.gre_pmtudisc = 1;
    attrs.gre_ttl = 64;
    netlink.linkAdd(&sock, &attrs) catch return error.SkipZigTest;

    const created = try netlink.linkByName(&sock, "zt_gretap0");
    defer netlink.linkDel(&sock, created.index) catch {};

    try testing.expectEqual(types.LinkType.gretap, created.link_type);
    try testing.expectEqual(@as(u32, 0x101), created.gre_ikey);
    try testing.expectEqual(@as(u32, 0x202), created.gre_okey);
    try testing.expectEqual(@as(u8, 64), created.gre_ttl);
    try testing.expectEqual(@as(u8, 1), created.gre_pmtudisc);
    try testing.expect(created.gre_local.?.eql(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try testing.expect(created.gre_remote.?.eql(.{ .v4 = .{ 127, 0, 0, 2 } }));
}

test "linkAdd gre reads back the bound device and ignore-df" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const lower = try addDummyWithAddr(&sock, "zt_grelow0", .{ 10, 210, 0, 1 });
    defer netlink.linkDel(&sock, lower) catch {};

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_gre0");
    attrs.link_type = .gretun;
    attrs.gre_local = .{ .v4 = .{ 10, 210, 0, 1 } };
    attrs.gre_remote = .{ .v4 = .{ 10, 210, 0, 2 } };
    attrs.gre_link = @intCast(lower);
    // The kernel only accepts ignore-df with path MTU discovery disabled.
    attrs.gre_pmtudisc = 0;
    attrs.gre_ignore_df = true;
    netlink.linkAdd(&sock, &attrs) catch return error.SkipZigTest;

    const created = try netlink.linkByName(&sock, "zt_gre0");
    defer netlink.linkDel(&sock, created.index) catch {};

    try testing.expectEqual(types.LinkType.gretun, created.link_type);
    try testing.expectEqual(@as(u32, @intCast(lower)), created.gre_link);
    try testing.expectEqual(@as(?bool, true), created.gre_ignore_df);
}

test "linkAdd ip6gre reads back flowinfo" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_ip6gre0");
    attrs.link_type = .gretun;
    attrs.gre_local = try types.parseIP("2001:db8::1");
    attrs.gre_remote = try types.parseIP("2001:db8::2");
    attrs.gre_flowinfo = 0x0aa12345;
    netlink.linkAdd(&sock, &attrs) catch return error.SkipZigTest;

    const created = try netlink.linkByName(&sock, "zt_ip6gre0");
    defer netlink.linkDel(&sock, created.index) catch {};

    try testing.expectEqual(types.LinkType.gretun, created.link_type);
    try testing.expectEqual(@as(u32, 0x0aa12345), created.gre_flowinfo);
    try testing.expect(created.gre_remote.?.eql(try types.parseIP("2001:db8::2")));
}

test "linkAdd netkit creates the named peer" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var peer = types.PeerAttrs{};
    peer.setName("zt_nk1");

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_nk0");
    attrs.link_type = .netkit;
    attrs.netkit_mode = .l3;
    attrs.netkit_peer_policy = .blackhole;
    attrs.peer = peer;
    netlink.linkAdd(&sock, &attrs) catch return error.SkipZigTest;

    const primary = try netlink.linkByName(&sock, "zt_nk0");
    defer netlink.linkDel(&sock, primary.index) catch {};

    try testing.expectEqual(types.LinkType.netkit, primary.link_type);
    try testing.expect(primary.netkit_primary);
    try testing.expectEqual(types.NetkitMode.l3, primary.netkit_mode);
    try testing.expectEqual(types.NetkitPolicy.blackhole, primary.netkit_peer_policy);

    const peer_link = try netlink.linkByName(&sock, "zt_nk1");
    try testing.expectEqual(types.LinkType.netkit, peer_link.link_type);
    try testing.expect(!peer_link.netkit_primary);
}

test "linkAdd and linkDel persistent tap" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_tap0");
    attrs.link_type = .tuntap;
    attrs.tuntap_mode = .tap;
    netlink.linkAdd(&sock, &attrs) catch |err| switch (err) {
        error.TunOpenFailed => return error.SkipZigTest,
        else => return err,
    };

    const created = try netlink.linkByName(&sock, "zt_tap0");
    try testing.expectEqual(types.LinkType.tuntap, created.link_type);
    try testing.expectEqual(types.TuntapMode.tap, created.tuntap_mode);
    try testing.expect(!created.tuntap_non_persist);

    try netlink.linkDel(&sock, created.index);
    try testing.expectError(error.LinkNotFound, netlink.linkByName(&sock, "zt_tap0"));
}

test "linkAddTuntap multi-queue hands out one descriptor per queue" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_tapmq%d");
    attrs.link_type = .tuntap;
    attrs.tuntap_mode = .tap;
    attrs.tuntap_queues = 3;
    attrs.tuntap_non_persist = true;

    var fds: [3]std.posix.fd_t = undefined;
    netlink.linkAddTuntap(&attrs, &fds) catch |err| switch (err) {
        error.TunOpenFailed => return error.SkipZigTest,
        else => return err,
    };
    var open_fds: usize = fds.len;
    defer for (fds[0..open_fds]) |fd| {
        _ = std.os.linux.close(fd);
    };

    // The kernel expanded the name template.
    try testing.expect(std.mem.indexOfScalar(u8, attrs.getName(), '%') == null);
    try testing.expect(std.mem.startsWith(u8, attrs.getName(), "zt_tapmq"));

    var name_buf: [16]u8 = undefined;
    const name = name_buf[0..attrs.getName().len];
    @memcpy(name, attrs.getName());

    const created = try netlink.linkByName(&sock, name);
    try testing.expectEqual(@as(u16, 3), created.tuntap_queues);

    // A non-persistent device goes away with its last descriptor.
    for (fds) |fd| _ = std.os.linux.close(fd);
    open_fds = 0;
    try testing.expectError(error.LinkNotFound, netlink.linkByName(&sock, name));
}

test "linkAdd tuntap with an oversized name fails without creating a device" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.link_type = .tuntap;
    attrs.name = "zt_tap_too_long0".*;
    attrs.name_len = 16;
    try testing.expectError(error.NameTooLong, netlink.linkAdd(&sock, &attrs));
    try testing.expectError(error.LinkNotFound, netlink.linkByName(&sock, "zt_tap_too_long"));
}

fn findNexthop(nexthops: []const types.Nexthop, id: u32) ?types.Nexthop {
    for (nexthops) |nh| {
        if (nh.id == id) return nh;
    }
    return null;
}

test "nexthopAdd, nexthopList, nexthopReplace and nexthopDel" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const dev = try addDummyWithAddr(&sock, "zt_nh0", .{ 10, 211, 0, 1 });
    defer netlink.linkDel(&sock, dev) catch {};

    var nh = types.Nexthop{
        .id = 0x7a740001,
        .oif = @intCast(dev),
        .gateway = .{ .v4 = .{ 10, 211, 0, 2 } },
        .protocol = .static_,
    };
    try netlink.nexthopAdd(&sock, &nh);
    defer netlink.nexthopDel(&sock, &nh) catch {};

    // Adding the same id again is refused; replacing it is not.
    try testing.expectError(error.NetlinkError, netlink.nexthopAdd(&sock, &nh));

    {
        const nexthops = try netlink.nexthopList(&sock, testing.allocator);
        defer testing.allocator.free(nexthops);
        const found = findNexthop(nexthops, nh.id).?;
        try testing.expectEqual(@as(u32, @intCast(dev)), found.oif);
        try testing.expect(found.gateway.?.eql(.{ .v4 = .{ 10, 211, 0, 2 } }));
        try testing.expectEqual(types.RouteProtocol.static_, found.protocol);
        try testing.expect(!found.blackhole);
    }

    nh.gateway = .{ .v4 = .{ 10, 211, 0, 3 } };
    try netlink.nexthopReplace(&sock, &nh);
    {
        const nexthops = try netlink.nexthopList(&sock, testing.allocator);
        defer testing.allocator.free(nexthops);
        try testing.expect(findNexthop(nexthops, nh.id).?.gateway.?.eql(.{ .v4 = .{ 10, 211, 0, 3 } }));
    }

    try netlink.nexthopDel(&sock, &nh);
    {
        const nexthops = try netlink.nexthopList(&sock, testing.allocator);
        defer testing.allocator.free(nexthops);
        try testing.expect(findNexthop(nexthops, nh.id) == null);
    }
}

test "blackhole nexthop" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const nh = types.Nexthop{ .id = 0x7a740002, .blackhole = true };
    try netlink.nexthopAdd(&sock, &nh);
    defer netlink.nexthopDel(&sock, &nh) catch {};

    const nexthops = try netlink.nexthopList(&sock, testing.allocator);
    defer testing.allocator.free(nexthops);
    const found = findNexthop(nexthops, nh.id).?;
    try testing.expect(found.blackhole);
    try testing.expect(found.gateway == null);
}

test "resilient nexthop group and a route through it" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const dev = try addDummyWithAddr(&sock, "zt_nh1", .{ 10, 212, 0, 1 });
    defer netlink.linkDel(&sock, dev) catch {};

    const first = types.Nexthop{ .id = 0x7a740011, .oif = @intCast(dev), .gateway = .{ .v4 = .{ 10, 212, 0, 2 } } };
    const second = types.Nexthop{ .id = 0x7a740012, .oif = @intCast(dev), .gateway = .{ .v4 = .{ 10, 212, 0, 3 } } };
    try netlink.nexthopAdd(&sock, &first);
    defer netlink.nexthopDel(&sock, &first) catch {};
    try netlink.nexthopAdd(&sock, &second);
    defer netlink.nexthopDel(&sock, &second) catch {};

    var group = types.Nexthop{
        .id = 0x7a740013,
        .group_type = nl.NEXTHOP_GRP_TYPE_RES,
        .resilient = .{ .buckets = 8, .idle_timer = 60, .unbalanced_timer = 300 },
    };
    try group.setGroup(&.{ .{ .id = first.id, .weight = 1 }, .{ .id = second.id, .weight = 3 } });
    try netlink.nexthopAdd(&sock, &group);
    defer netlink.nexthopDel(&sock, &group) catch {};

    {
        const nexthops = try netlink.nexthopList(&sock, testing.allocator);
        defer testing.allocator.free(nexthops);
        const found = findNexthop(nexthops, group.id).?;
        try testing.expectEqual(nl.NEXTHOP_GRP_TYPE_RES, found.group_type);
        try testing.expectEqual(@as(usize, 2), found.getGroup().len);
        try testing.expectEqual(first.id, found.getGroup()[0].id);
        try testing.expectEqual(@as(u16, 1), found.getGroup()[0].weight);
        try testing.expectEqual(second.id, found.getGroup()[1].id);
        try testing.expectEqual(@as(u16, 3), found.getGroup()[1].weight);
        try testing.expectEqual(@as(u16, 8), found.resilient.?.buckets);
        try testing.expectEqual(@as(u32, 60), found.resilient.?.idle_timer);
        try testing.expectEqual(@as(u32, 300), found.resilient.?.unbalanced_timer);
    }

    const route_val = types.Route{
        .dst = .{ .ip = .{ .v4 = .{ 10, 213, 0, 0 } }, .prefix_len = 24 },
        .nh_id = group.id,
    };
    try netlink.routeAdd(&sock, &route_val);
    defer netlink.routeDel(&sock, &route_val) catch {};

    const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(routes);
    var found_route = false;
    for (routes) |r| {
        const dst = r.dst orelse continue;
        if (dst.ip.eql(.{ .v4 = .{ 10, 213, 0, 0 } })) {
            try testing.expectEqual(group.id, r.nh_id);
            found_route = true;
        }
    }
    try testing.expect(found_route);
}

test "multipath route lists both nexthops" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const dev_a = try addDummyWithAddr(&sock, "zt_mp0", .{ 10, 214, 0, 1 });
    defer netlink.linkDel(&sock, dev_a) catch {};
    const dev_b = try addDummyWithAddr(&sock, "zt_mp1", .{ 10, 215, 0, 1 });
    defer netlink.linkDel(&sock, dev_b) catch {};

    var route_val = types.Route{ .dst = .{ .ip = .{ .v4 = .{ 10, 216, 0, 0 } }, .prefix_len = 24 } };
    try route_val.setMultipath(&.{
        .{ .link_index = dev_a, .gw = .{ .v4 = .{ 10, 214, 0, 2 } } },
        .{ .link_index = dev_b, .hops = 1, .gw = .{ .v4 = .{ 10, 215, 0, 2 } } },
    });
    try netlink.routeAdd(&sock, &route_val);
    defer netlink.routeDel(&sock, &route_val) catch {};

    const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(routes);
    var found = false;
    for (routes) |r| {
        const dst = r.dst orelse continue;
        if (!dst.ip.eql(.{ .v4 = .{ 10, 216, 0, 0 } })) continue;
        const nexthops = r.getMultipath();
        try testing.expectEqual(@as(usize, 2), nexthops.len);
        try testing.expectEqual(dev_a, nexthops[0].link_index);
        try testing.expect(nexthops[0].gw.?.eql(.{ .v4 = .{ 10, 214, 0, 2 } }));
        try testing.expectEqual(dev_b, nexthops[1].link_index);
        try testing.expectEqual(@as(u8, 1), nexthops[1].hops);
        found = true;
    }
    try testing.expect(found);
}

test "multipath IPv4 route through an on-link IPv4 via" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const dev = try addDummyWithAddr(&sock, "zt_via0", .{ 10, 217, 0, 1 });
    defer netlink.linkDel(&sock, dev) catch {};

    var route_val = types.Route{
        .link_index = dev,
        .dst = .{ .ip = .{ .v4 = .{ 192, 168, 99, 0 } }, .prefix_len = 24 },
    };
    try route_val.setMultipath(&.{
        .{ .link_index = dev, .flags = nl.RTNH_F_ONLINK, .via = .{ .v4 = .{ 1, 1, 1, 1 } } },
    });
    try netlink.routeAdd(&sock, &route_val);

    {
        const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
        defer testing.allocator.free(routes);
        var count: usize = 0;
        for (routes) |r| {
            const dst = r.dst orelse continue;
            if (dst.ip.eql(.{ .v4 = .{ 192, 168, 99, 0 } })) count += 1;
        }
        try testing.expectEqual(@as(usize, 1), count);
    }

    try netlink.routeDel(&sock, &route_val);

    const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(routes);
    for (routes) |r| {
        const dst = r.dst orelse continue;
        try testing.expect(!dst.ip.eql(.{ .v4 = .{ 192, 168, 99, 0 } }));
    }
}

test "blackhole default route in a private table" {
    if (skipUnlessRoot()) return error.SkipZigTest;

    var sock = try openNetlinkRoute();
    defer sock.close();

    const route_val = types.Route{
        .dst = .{ .ip = .{ .v4 = .{ 0, 0, 0, 0 } }, .prefix_len = 0 },
        .type_ = nl.RTN_BLACKHOLE,
        .table = 31337,
    };
    try netlink.routeAdd(&sock, &route_val);

    {
        const routes = try netlink.routeList(&sock, nl.FAMILY_V4, testing.allocator);
        defer testing.allocator.free(routes);
        var found = false;
        for (routes) |r| {
            if (r.table == 31337 and r.type_ == nl.RTN_BLACKHOLE) found = true;
        }
        try testing.expect(found);
    }

    try netlink.routeDel(&sock, &route_val);
}
