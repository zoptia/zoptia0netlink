const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const types = @import("types.zig");
const link = @import("link.zig");
const LinkAttrs = types.LinkAttrs;
const native_endian = @import("builtin").target.cpu.arch.endian();

// =============================================================================
// Helpers
// =============================================================================

fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

fn countAttrs(data: []const u8) usize {
    var n: usize = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |_| n += 1;
    return n;
}

fn buildAdd(attrs: *const LinkAttrs) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try link.buildLinkAddRequest(&req, attrs);
    return req;
}

fn payload(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[0..req.data_len];
}

// The attributes following the ifinfomsg of a built request.
fn topAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.IfInfoMsg)..req.data_len];
}

fn requestKind(req: *const nl.NetlinkRequest) []const u8 {
    const info = findAttr(topAttrs(req), nl.IFLA_LINKINFO).?;
    return findAttr(info, nl.IFLA_INFO_KIND).?;
}

// The IFLA_INFO_DATA payload of a built RTM_NEWLINK request.
fn infoData(req: *const nl.NetlinkRequest) ?[]const u8 {
    const info = findAttr(topAttrs(req), nl.IFLA_LINKINFO) orelse return null;
    return findAttr(info, nl.IFLA_INFO_DATA);
}

fn named(name: []const u8, link_type: types.LinkType) LinkAttrs {
    var attrs = LinkAttrs{};
    attrs.setName(name);
    attrs.link_type = link_type;
    return attrs;
}

fn ip(s: []const u8) nl.Address {
    return types.parseIP(s) catch unreachable;
}

fn expectU8(data: []const u8, attr_type: u16, want: u8) !void {
    try testing.expectEqualSlices(u8, &.{want}, findAttr(data, attr_type) orelse return error.AttributeMissing);
}

fn expectU16(data: []const u8, attr_type: u16, want: u16) !void {
    try testing.expectEqualSlices(u8, &nl.uint16Attr(want), findAttr(data, attr_type) orelse return error.AttributeMissing);
}

fn expectU32(data: []const u8, attr_type: u16, want: u32) !void {
    try testing.expectEqualSlices(u8, &nl.uint32Attr(want), findAttr(data, attr_type) orelse return error.AttributeMissing);
}

fn expectU64(data: []const u8, attr_type: u16, want: u64) !void {
    try testing.expectEqualSlices(u8, std.mem.asBytes(&want), findAttr(data, attr_type) orelse return error.AttributeMissing);
}

fn expectBytes(data: []const u8, attr_type: u16, want: []const u8) !void {
    try testing.expectEqualSlices(u8, want, findAttr(data, attr_type) orelse return error.AttributeMissing);
}

fn expectAbsent(data: []const u8, attr_type: u16) !void {
    try testing.expect(findAttr(data, attr_type) == null);
}

// Compare every LinkAttrs field whose name starts with `prefix`.
fn expectFieldsEqual(comptime prefix: []const u8, want: *const LinkAttrs, got: *const LinkAttrs) !void {
    @setEvalBranchQuota(10_000);
    inline for (@typeInfo(LinkAttrs).@"struct".field_names) |name| {
        if (comptime std.mem.startsWith(u8, name, prefix)) {
            testing.expectEqual(@field(want, name), @field(got, name)) catch |err| {
                std.debug.print("field {s} differs\n", .{name});
                return err;
            };
        }
    }
}

// Builds kernel-style messages by hand, independently of the library's own
// encoder.
const Msg = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,

    fn init(info: nl.IfInfoMsg) Msg {
        var m = Msg{};
        m.raw(std.mem.asBytes(&info));
        return m;
    }

    fn raw(self: *Msg, data: []const u8) void {
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn attr(self: *Msg, attr_type: u16, data: []const u8) void {
        const total: u16 = @intCast(4 + data.len);
        self.raw(&nl.uint16Attr(total));
        self.raw(&nl.uint16Attr(attr_type));
        self.raw(data);
        while (self.len % 4 != 0) {
            self.buf[self.len] = 0;
            self.len += 1;
        }
    }

    fn begin(self: *Msg, attr_type: u16) usize {
        const start = self.len;
        self.raw(&nl.uint16Attr(0));
        self.raw(&nl.uint16Attr(attr_type));
        return start;
    }

    fn end(self: *Msg, start: usize) void {
        const total: u16 = @intCast(self.len - start);
        @memcpy(self.buf[start..][0..2], &nl.uint16Attr(total));
    }

    fn bytes(self: *const Msg) []const u8 {
        return self.buf[0..self.len];
    }
};

// A link message with IFLA_LINKINFO of `kind`; the caller fills INFO_DATA and
// closes both nests with finish().
const KindMsg = struct {
    msg: Msg,
    info: usize,
    data: usize,

    fn init(kind: []const u8) KindMsg {
        var msg = Msg.init(.{ .family = nl.FAMILY_ALL, .index = 7 });
        const info = msg.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
        var kind_z: [32]u8 = @splat(0);
        @memcpy(kind_z[0..kind.len], kind);
        msg.attr(nl.IFLA_INFO_KIND, kind_z[0 .. kind.len + 1]);
        const data = msg.begin(nl.IFLA_INFO_DATA | nl.NLA_F_NESTED);
        return .{ .msg = msg, .info = info, .data = data };
    }

    fn finish(self: *KindMsg) LinkAttrs {
        self.msg.end(self.data);
        self.msg.end(self.info);
        return link.parseLinkMsg(self.msg.bytes());
    }
};

// =============================================================================
// Unit tests - generic attributes
// =============================================================================

test "dummy request: exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;

    var attrs = named("zt_d0", .dummy);
    attrs.mtu = 1400;
    attrs.tx_qlen = 100;

    var req = try buildAdd(&attrs);
    const want = @as([16]u8, @splat(0)) ++
        [_]u8{ 0x0a, 0, 3, 0, 'z', 't', '_', 'd', '0', 0, 0, 0 } ++
        [_]u8{ 8, 0, 4, 0, 0x78, 0x05, 0, 0 } ++
        [_]u8{ 8, 0, 13, 0, 100, 0, 0, 0 } ++
        [_]u8{ 0x10, 0, 18, 0x80, 9, 0, 1, 0, 'd', 'u', 'm', 'm', 'y', 0, 0, 0 };
    try testing.expectEqualSlices(u8, &want, payload(&req));
}

test "generic attributes are sent only when set" {
    var bare = named("zt_d1", .dummy);
    var req = try buildAdd(&bare);
    const hdr = nl.bytesAsValue(nl.IfInfoMsg, payload(&req));
    try testing.expectEqual(@as(i32, 0), hdr.index);
    try testing.expectEqual(@as(u32, 0), hdr.flags);
    try testing.expectEqual(@as(u32, 0), hdr.change);
    // Only the name and the link info.
    try testing.expectEqual(@as(usize, 2), countAttrs(topAttrs(&req)));

    var attrs = named("zt_d1", .dummy);
    attrs.index = 4242;
    attrs.flags = nl.IFF_UP | nl.IFF_MULTICAST | nl.IFF_RUNNING | nl.IFF_LOWER_UP;
    attrs.parent_index = 3;
    attrs.master_index = 9;
    try attrs.setAlias("uplink to core");
    attrs.mtu = 9000;
    attrs.tx_qlen = 0;
    attrs.num_tx_queues = 4;
    attrs.num_rx_queues = 2;
    attrs.hardware_addr = .{ 2, 0, 0, 0, 0, 1 };
    attrs.gso_max_segs = 32;
    attrs.gso_max_size = 32768;
    attrs.gro_max_size = 16384;
    attrs.gso_ipv4_max_size = 30000;
    attrs.gro_ipv4_max_size = 20000;
    attrs.group = 77;
    attrs.namespace = .{ .pid = 4321 };

    req = try buildAdd(&attrs);
    const sent = nl.bytesAsValue(nl.IfInfoMsg, payload(&req));
    try testing.expectEqual(@as(i32, 4242), sent.index);
    // Only the flags a link can be created with are passed on.
    try testing.expectEqual(nl.IFF_UP | nl.IFF_MULTICAST, sent.flags);
    try testing.expectEqual(nl.IFF_UP | nl.IFF_MULTICAST, sent.change);

    const top = topAttrs(&req);
    try expectU32(top, nl.IFLA_LINK, 3);
    try expectU32(top, nl.IFLA_MASTER, 9);
    try expectBytes(top, nl.IFLA_IFNAME, "zt_d1\x00");
    try expectBytes(top, nl.IFLA_IFALIAS, "uplink to core");
    try expectU32(top, nl.IFLA_MTU, 9000);
    // A zero queue length is a setting, not "unset".
    try expectU32(top, nl.IFLA_TXQLEN, 0);
    try expectU32(top, nl.IFLA_NUM_TX_QUEUES, 4);
    try expectU32(top, nl.IFLA_NUM_RX_QUEUES, 2);
    try expectBytes(top, nl.IFLA_ADDRESS, &.{ 2, 0, 0, 0, 0, 1 });
    try expectU32(top, nl.IFLA_GSO_MAX_SEGS, 32);
    try expectU32(top, nl.IFLA_GSO_MAX_SIZE, 32768);
    try expectU32(top, nl.IFLA_GRO_MAX_SIZE, 16384);
    try expectU32(top, nl.IFLA_GSO_IPV4_MAX_SIZE, 30000);
    try expectU32(top, nl.IFLA_GRO_IPV4_MAX_SIZE, 20000);
    try expectU32(top, nl.IFLA_GROUP, 77);
    try expectU32(top, nl.IFLA_NET_NS_PID, 4321);
    try expectAbsent(top, nl.IFLA_NET_NS_FD);
    try expectAbsent(top, nl.IFLA_XDP);

    attrs.namespace = .{ .fd = 12 };
    req = try buildAdd(&attrs);
    try expectU32(topAttrs(&req), nl.IFLA_NET_NS_FD, 12);
    try expectAbsent(topAttrs(&req), nl.IFLA_NET_NS_PID);
}

test "a negative queue length and an empty name are not sent" {
    var attrs = LinkAttrs{ .link_type = .dummy, .index = 5 };
    var req = try buildAdd(&attrs);
    try expectAbsent(topAttrs(&req), nl.IFLA_IFNAME);
    try expectAbsent(topAttrs(&req), nl.IFLA_TXQLEN);
    try testing.expectEqual(@as(usize, 1), countAttrs(topAttrs(&req)));
}

test "an XDP program is attached on creation only when a descriptor is given" {
    var attrs = named("zt_x0", .dummy);
    // What a query reports: no descriptor.
    attrs.xdp = .{ .attached = true, .prog_id = 5 };
    var req = try buildAdd(&attrs);
    try expectAbsent(topAttrs(&req), nl.IFLA_XDP);

    attrs.xdp = .{ .fd = 9 };
    req = try buildAdd(&attrs);
    var xdp = findAttr(topAttrs(&req), nl.IFLA_XDP).?;
    try expectU32(xdp, nl.IFLA_XDP_FD, 9);
    try expectAbsent(xdp, nl.IFLA_XDP_FLAGS);

    attrs.xdp = .{ .fd = 9, .flags = nl.XDP_FLAGS_SKB_MODE };
    req = try buildAdd(&attrs);
    xdp = findAttr(topAttrs(&req), nl.IFLA_XDP).?;
    try expectU32(xdp, nl.IFLA_XDP_FLAGS, nl.XDP_FLAGS_SKB_MODE);
}

test "a device without a kind sends no link info" {
    var attrs = named("zt_dev", .device);
    var req = try buildAdd(&attrs);
    try expectAbsent(topAttrs(&req), nl.IFLA_LINKINFO);
}

test "a kind without attributes sends no IFLA_INFO_DATA" {
    for ([_]types.LinkType{ .dummy, .ifb, .bridge, .bond, .wireguard, .macvlan, .geneve, .vxlan, .vti, .hsr }) |t| {
        var attrs = named("zt_k", t);
        var req = try buildAdd(&attrs);
        try testing.expectEqualStrings(t.toString(), requestKind(&req));
        try testing.expect(infoData(&req) == null);
    }
}

test "a generic link is created with the kind it names" {
    var attrs = named("zt_gen", .generic);
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));

    try attrs.setKind("nlmon");
    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("nlmon", requestKind(&req));

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.generic, parsed.link_type);
    try testing.expectEqualStrings("nlmon", parsed.getKind());

    try testing.expectError(error.NameTooLong, attrs.setKind("a_kind_name_too_long"));
}

test "a request that does not fit its buffer is refused" {
    var attrs = named("zt_big", .bridge);
    attrs.bridge_hello_time = 200;

    // The request takes 56 bytes: header, name, and link info with one option.
    for ([_]usize{ 4096, 4080, 4060, 4044 }) |fill| {
        var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
        const filler: [4096]u8 = @splat(0);
        req.addData(filler[0..fill]);
        try testing.expectError(error.RequestTooLarge, link.buildLinkAddRequest(&req, &attrs));
        try testing.expect(req.overflowed);
        try testing.expect(req.data_len <= req.data_buf.len);
    }

    // It fits when exactly that much room is left.
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    const filler: [4040]u8 = @splat(0);
    req.addData(&filler);
    try link.buildLinkAddRequest(&req, &attrs);
    try testing.expect(!req.overflowed);
    try testing.expectEqual(@as(u32, 4096), req.data_len);
}

test "parseLinkMsg decodes the generic attributes" {
    var m = Msg.init(.{
        .family = nl.FAMILY_ALL,
        .type_ = nl.ARPHRD_ETHER,
        .index = 12,
        .flags = nl.IFF_UP | nl.IFF_ALLMULTI | nl.IFF_MULTICAST | nl.IFF_LOWER_UP,
    });
    m.attr(nl.IFLA_IFNAME, "eth7\x00");
    m.attr(nl.IFLA_MTU, &nl.uint32Attr(1500));
    m.attr(nl.IFLA_TXQLEN, &nl.uint32Attr(1000));
    m.attr(nl.IFLA_LINK, &nl.uint32Attr(3));
    m.attr(nl.IFLA_MASTER, &nl.uint32Attr(4));
    m.attr(nl.IFLA_LINK_NETNSID, &nl.uint32Attr(2));
    m.attr(nl.IFLA_OPERSTATE, &.{6});
    m.attr(nl.IFLA_ADDRESS, &.{ 2, 1, 2, 3, 4, 5 });
    m.attr(nl.IFLA_PERM_ADDRESS, &.{ 2, 9, 9, 9, 9, 9 });
    m.attr(nl.IFLA_GROUP, &nl.uint32Attr(5));
    m.attr(nl.IFLA_NUM_TX_QUEUES, &nl.uint32Attr(8));
    m.attr(nl.IFLA_NUM_RX_QUEUES, &nl.uint32Attr(6));
    m.attr(nl.IFLA_GSO_MAX_SEGS, &nl.uint32Attr(64));
    m.attr(nl.IFLA_GSO_MAX_SIZE, &nl.uint32Attr(65536));
    m.attr(nl.IFLA_GRO_MAX_SIZE, &nl.uint32Attr(65537));
    m.attr(nl.IFLA_TSO_MAX_SEGS, &nl.uint32Attr(65535));
    m.attr(nl.IFLA_TSO_MAX_SIZE, &nl.uint32Attr(524280));
    m.attr(nl.IFLA_GSO_IPV4_MAX_SIZE, &nl.uint32Attr(65538));
    m.attr(nl.IFLA_GRO_IPV4_MAX_SIZE, &nl.uint32Attr(65539));
    m.attr(nl.IFLA_PROMISCUITY, &nl.uint32Attr(2));
    m.attr(nl.IFLA_ALLMULTI, &nl.uint32Attr(3));
    m.attr(nl.IFLA_NUM_VF, &nl.uint32Attr(4));
    m.attr(nl.IFLA_IFALIAS, "core uplink\x00");
    m.attr(nl.IFLA_PARENT_DEV_NAME, "0000:00:03.0\x00");
    m.attr(nl.IFLA_PARENT_DEV_BUS_NAME, "pci\x00");
    m.attr(nl.IFLA_PHYS_SWITCH_ID, &.{ 0xde, 0xad, 0xbe, 0xef });
    m.attr(nl.IFLA_HEADROOM, &nl.uint16Attr(32));
    m.attr(nl.IFLA_TAILROOM, &nl.uint16Attr(16));
    const props = m.begin(link.IFLA_PROP_LIST | nl.NLA_F_NESTED);
    m.attr(nl.IFLA_ALT_IFNAME, "enp0s3\x00");
    m.attr(nl.IFLA_ALT_IFNAME, "a_rather_long_alternative_name\x00");
    m.end(props);

    const a = link.parseLinkMsg(m.bytes());
    try testing.expectEqual(@as(i32, 12), a.index);
    try testing.expectEqualStrings("eth7", a.getName());
    try testing.expectEqualStrings("ether", a.getEncapType());
    try testing.expect(a.isUp());
    try testing.expect(a.hasCarrier());
    try testing.expectEqual(@as(u32, 1500), a.mtu);
    try testing.expectEqual(@as(i32, 1000), a.tx_qlen);
    try testing.expectEqual(@as(i32, 3), a.parent_index);
    try testing.expectEqual(@as(i32, 4), a.master_index);
    try testing.expectEqual(@as(i32, 2), a.net_ns_id);
    try testing.expectEqual(types.LinkOperState.up, a.oper_state);
    try testing.expectEqual(@as(?[6]u8, .{ 2, 1, 2, 3, 4, 5 }), a.hardware_addr);
    try testing.expectEqual(@as(?[6]u8, .{ 2, 9, 9, 9, 9, 9 }), a.perm_hardware_addr);
    try testing.expectEqual(@as(u32, 5), a.group);
    try testing.expectEqual(@as(u32, 8), a.num_tx_queues);
    try testing.expectEqual(@as(u32, 6), a.num_rx_queues);
    try testing.expectEqual(@as(u32, 64), a.gso_max_segs);
    try testing.expectEqual(@as(u32, 65536), a.gso_max_size);
    try testing.expectEqual(@as(u32, 65537), a.gro_max_size);
    try testing.expectEqual(@as(u32, 65535), a.tso_max_segs);
    try testing.expectEqual(@as(u32, 524280), a.tso_max_size);
    try testing.expectEqual(@as(u32, 65538), a.gso_ipv4_max_size);
    try testing.expectEqual(@as(u32, 65539), a.gro_ipv4_max_size);
    try testing.expectEqual(@as(u32, 2), a.promisc);
    try testing.expectEqual(@as(u32, 3), a.allmulti);
    try testing.expectEqual(@as(u32, 1), a.multi);
    try testing.expectEqual(@as(u32, 4), a.num_vf);
    try testing.expectEqualStrings("core uplink", a.getAlias());
    try testing.expectEqualStrings("0000:00:03.0", a.getParentDev());
    try testing.expectEqualStrings("pci", a.getParentDevBus());
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, a.getPhysSwitchId());
    try testing.expectEqual(@as(u16, 32), a.headroom);
    try testing.expectEqual(@as(u16, 16), a.tailroom);
    try testing.expectEqual(@as(u8, 2), a.alt_names_len);
    try testing.expectEqualStrings("enp0s3", a.getAltName(0));
    try testing.expectEqualStrings("a_rather_long_alternative_name", a.getAltName(1));
    try testing.expect(a.hasAltName("enp0s3"));
    try testing.expect(!a.hasAltName("enp0s4"));
    try testing.expectEqual(types.LinkType.device, a.link_type);
    try testing.expectEqualStrings("", a.getKind());
    try testing.expect(a.statistics == null);
}

test "parseLinkMsg defaults for attributes the kernel did not send" {
    const m = Msg.init(.{ .family = nl.FAMILY_ALL, .type_ = nl.ARPHRD_LOOPBACK, .index = 1, .flags = nl.IFF_LOOPBACK });
    const a = link.parseLinkMsg(m.bytes());
    try testing.expectEqual(@as(i32, -1), a.net_ns_id);
    try testing.expectEqual(@as(i32, -1), a.tx_qlen);
    try testing.expectEqual(@as(u32, 0), a.allmulti);
    try testing.expectEqual(@as(u32, 0), a.multi);
    try testing.expectEqualStrings("loopback", a.getEncapType());
    try testing.expect(a.perm_hardware_addr == null);
    try testing.expect(a.bond_slave == null);
    try testing.expect(a.can == null);
    try testing.expectEqual(@as(u8, 0), a.alt_names_len);

    // The flag stands in for the all-multicast count on older kernels.
    const flagged = Msg.init(.{ .family = nl.FAMILY_ALL, .flags = nl.IFF_ALLMULTI });
    try testing.expectEqual(@as(u32, 1), link.parseLinkMsg(flagged.bytes()).allmulti);
}

test "a zero permanent address means there is none" {
    var m = Msg.init(.{ .family = nl.FAMILY_ALL });
    m.attr(nl.IFLA_PERM_ADDRESS, &.{ 0, 0, 0, 0, 0, 0 });
    try testing.expect(link.parseLinkMsg(m.bytes()).perm_hardware_addr == null);
}

test "alternative names beyond the capacity are dropped" {
    var m = Msg.init(.{ .family = nl.FAMILY_ALL });
    const props = m.begin(link.IFLA_PROP_LIST | nl.NLA_F_NESTED);
    for (0..types.max_alt_names + 3) |i| {
        var name: [8]u8 = "altnam0\x00".*;
        name[6] = '0' + @as(u8, @intCast(i));
        m.attr(nl.IFLA_ALT_IFNAME, &name);
    }
    // A name longer than the kernel allows is cut, not overrun.
    m.end(props);
    const a = link.parseLinkMsg(m.bytes());
    try testing.expectEqual(@as(u8, types.max_alt_names), a.alt_names_len);
    try testing.expectEqualStrings("altnam0", a.getAltName(0));
    try testing.expectEqualStrings("altnam3", a.getAltName(types.max_alt_names - 1));

    var long = Msg.init(.{ .family = nl.FAMILY_ALL });
    const nest = long.begin(link.IFLA_PROP_LIST | nl.NLA_F_NESTED);
    const big: [200]u8 = @splat('x');
    long.attr(nl.IFLA_ALT_IFNAME, &big);
    long.end(nest);
    const b = link.parseLinkMsg(long.bytes());
    try testing.expectEqual(@as(usize, types.alt_name_size - 1), b.getAltName(0).len);
}

test "oversized strings are cut to their buffers" {
    var m = Msg.init(.{ .family = nl.FAMILY_ALL });
    const big: [400]u8 = @splat('y');
    m.attr(nl.IFLA_IFNAME, &big);
    m.attr(nl.IFLA_IFALIAS, &big);
    m.attr(nl.IFLA_PARENT_DEV_NAME, &big);
    m.attr(nl.IFLA_PARENT_DEV_BUS_NAME, &big);
    m.attr(nl.IFLA_PHYS_SWITCH_ID, &big);
    const info = m.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
    m.attr(nl.IFLA_INFO_KIND, &big);
    m.attr(nl.IFLA_INFO_SLAVE_KIND, &big);
    m.end(info);

    const a = link.parseLinkMsg(m.bytes());
    try testing.expectEqual(@as(usize, 15), a.getName().len);
    try testing.expectEqual(@as(usize, 255), a.getAlias().len);
    try testing.expectEqual(@as(usize, 47), a.getParentDev().len);
    try testing.expectEqual(@as(usize, 15), a.getParentDevBus().len);
    try testing.expectEqual(@as(usize, 32), a.getPhysSwitchId().len);
    try testing.expectEqual(@as(usize, 15), a.getKind().len);
    try testing.expectEqual(@as(usize, 15), a.getSlaveKind().len);
}

test "32-bit statistics are widened, and 64-bit ones win" {
    var counters: [23]u32 = undefined;
    for (&counters, 0..) |*c, i| c.* = @intCast(1000 + i);

    var m = Msg.init(.{ .family = nl.FAMILY_ALL });
    m.attr(nl.IFLA_STATS, std.mem.asBytes(&counters));
    const a = link.parseLinkMsg(m.bytes());
    const s = a.statistics.?;
    try testing.expectEqual(@as(u64, 1000), s.rx_packets);
    try testing.expectEqual(@as(u64, 1001), s.tx_packets);
    try testing.expectEqual(@as(u64, 1003), s.tx_bytes);
    try testing.expectEqual(@as(u64, 1008), s.multicast);
    try testing.expectEqual(@as(u64, 1022), s.tx_compressed);

    var wide = types.LinkStatistics64{ .rx_packets = 1 << 40, .tx_compressed = 9 };
    // The order of the two attributes does not matter.
    var both = Msg.init(.{ .family = nl.FAMILY_ALL });
    both.attr(nl.IFLA_STATS64, std.mem.asBytes(&wide));
    both.attr(nl.IFLA_STATS, std.mem.asBytes(&counters));
    const b = link.parseLinkMsg(both.bytes());
    try testing.expectEqual(@as(u64, 1 << 40), b.statistics.?.rx_packets);
    try testing.expectEqual(@as(u64, 9), b.statistics.?.tx_compressed);

    // Truncated counters are ignored.
    var short = Msg.init(.{ .family = nl.FAMILY_ALL });
    short.attr(nl.IFLA_STATS, std.mem.asBytes(&counters)[0..88]);
    short.attr(nl.IFLA_STATS64, std.mem.asBytes(&wide)[0..100]);
    try testing.expect(link.parseLinkMsg(short.bytes()).statistics == null);
}

test "hardware type names" {
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("generic", link.encapTypeName(0, &buf));
    try testing.expectEqualStrings("ether", link.encapTypeName(1, &buf));
    try testing.expectEqualStrings("infiniband", link.encapTypeName(32, &buf));
    try testing.expectEqualStrings("ipip", link.encapTypeName(768, &buf));
    try testing.expectEqualStrings("tunnel6", link.encapTypeName(769, &buf));
    try testing.expectEqualStrings("loopback", link.encapTypeName(772, &buf));
    try testing.expectEqualStrings("sit", link.encapTypeName(776, &buf));
    try testing.expectEqualStrings("gre", link.encapTypeName(778, &buf));
    try testing.expectEqualStrings("fcfb0", link.encapTypeName(787, &buf));
    try testing.expectEqualStrings("fcfb12", link.encapTypeName(799, &buf));
    try testing.expectEqualStrings("ieee802.11/radiotap", link.encapTypeName(803, &buf));
    try testing.expectEqualStrings("none", link.encapTypeName(65534, &buf));
    try testing.expectEqualStrings("void", link.encapTypeName(65535, &buf));
    try testing.expectEqualStrings("unknown9999", link.encapTypeName(9999, &buf));
}

test "link lookup requests" {
    var by_index = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    link.buildLinkGetRequest(&by_index, 5, "ignored", 0);
    try testing.expectEqual(@as(i32, 5), nl.bytesAsValue(nl.IfInfoMsg, payload(&by_index)).index);
    try testing.expectEqual(@as(usize, 0), countAttrs(topAttrs(&by_index)));

    var by_name = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    link.buildLinkGetRequest(&by_name, 0, "zt_lookup", 0);
    try expectBytes(topAttrs(&by_name), nl.IFLA_IFNAME, "zt_lookup\x00");
    try expectAbsent(topAttrs(&by_name), nl.IFLA_ALT_IFNAME);
    try expectAbsent(topAttrs(&by_name), nl.IFLA_EXT_MASK);

    // 15 bytes is still an interface name, 16 can only be an alternative one.
    var longest = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    link.buildLinkGetRequest(&longest, 0, "zt_345678901234", 0);
    try expectBytes(topAttrs(&longest), nl.IFLA_IFNAME, "zt_345678901234\x00");

    var alt = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    link.buildLinkGetRequest(&alt, 0, "zt_3456789012345", link.RTEXT_FILTER_VF);
    try expectBytes(topAttrs(&alt), nl.IFLA_ALT_IFNAME, "zt_3456789012345\x00");
    try expectAbsent(topAttrs(&alt), nl.IFLA_IFNAME);
    try expectU32(topAttrs(&alt), nl.IFLA_EXT_MASK, 1);
}

test "LinkType maps the kinds of the added link types" {
    const T = types.LinkType;
    try testing.expectEqual(T.ipvtap, T.fromString("ipvtap"));
    try testing.expectEqual(T.vti, T.fromString("vti6"));
    try testing.expectEqual(T.erspan, T.fromString("erspan"));
    try testing.expectEqual(T.erspan, T.fromString("ip6erspan"));
    try testing.expectEqual(T.gtp, T.fromString("gtp"));
    try testing.expectEqual(T.xfrm, T.fromString("xfrm"));
    try testing.expectEqual(T.ipoib, T.fromString("ipoib"));
    try testing.expectEqual(T.can, T.fromString("can"));
    try testing.expectEqual(T.bareudp, T.fromString("bareudp"));
    try testing.expectEqual(T.hsr, T.fromString("hsr"));
    try testing.expectEqual(T.openvswitch, T.fromString("openvswitch"));
    try testing.expectEqual(T.generic, T.fromString("vcan"));
    for ([_]T{ .ipvtap, .erspan, .gtp, .xfrm, .ipoib, .can, .bareudp, .hsr, .openvswitch }) |t| {
        try testing.expectEqual(t, T.fromString(t.toString()));
    }
}

test "bond option names" {
    try testing.expectEqualStrings("802.3ad", types.BondMode.ieee802_3ad.toString());
    try testing.expectEqualStrings("balance-rr", types.BondMode.balance_rr.toString());
    try testing.expectEqualStrings("unknown", (@as(types.BondMode, @fromBackingInt(42))).toString());
    try testing.expectEqual(@as(?types.BondMode, .active_backup), types.BondMode.fromString("active-backup"));
    try testing.expectEqual(@as(?types.BondMode, .balance_alb), types.BondMode.fromString("balance-alb"));
    try testing.expectEqual(@as(?types.BondMode, null), types.BondMode.fromString("nonsense"));
    try testing.expectEqualStrings("layer3+4", types.BondXmitHashPolicy.layer3_4.toString());
    try testing.expectEqual(@as(?types.BondXmitHashPolicy, .vlan_srcmac), types.BondXmitHashPolicy.fromString("vlan+srcmac"));
    try testing.expectEqual(@as(?types.BondXmitHashPolicy, null), types.BondXmitHashPolicy.fromString("layer9"));
    try testing.expectEqualStrings("fast", types.BondLacpRate.fast.toString());
    try testing.expectEqual(@as(?types.BondLacpRate, .slow), types.BondLacpRate.fromString("slow"));
    try testing.expectEqual(@as(?types.BondLacpRate, null), types.BondLacpRate.fromString("medium"));
}

// =============================================================================
// Unit tests - link kinds
// =============================================================================

test "vlan request: exact info data with priority maps" {
    if (native_endian != .little) return error.SkipZigTest;

    var attrs = named("zt_vl", .vlan);
    attrs.parent_index = 2;
    attrs.vlan_id = 900;
    attrs.vlan_proto = 0x88a8;
    attrs.vlan_flags = types.VLAN_FLAG_LOOSE_BINDING;
    attrs.vlan_flags_mask = types.VLAN_FLAG_LOOSE_BINDING | types.VLAN_FLAG_REORDER_HDR;
    try attrs.setVlanIngressQos(&.{.{ .from = 1, .to = 3 }});
    try attrs.setVlanEgressQos(&.{ .{ .from = 3, .to = 1 }, .{ .from = 5, .to = 2 } });

    var req = try buildAdd(&attrs);
    const want = [_]u8{ 6, 0, 1, 0, 0x84, 0x03, 0, 0 } ++
        [_]u8{ 6, 0, 5, 0, 0x88, 0xa8, 0, 0 } ++
        [_]u8{ 12, 0, 2, 0, 4, 0, 0, 0, 5, 0, 0, 0 } ++
        [_]u8{ 16, 0, 4, 0x80, 12, 0, 1, 0, 1, 0, 0, 0, 3, 0, 0, 0 } ++
        [_]u8{ 28, 0, 3, 0x80, 12, 0, 1, 0, 3, 0, 0, 0, 1, 0, 0, 0, 12, 0, 1, 0, 5, 0, 0, 0, 2, 0, 0, 0 };
    try testing.expectEqualSlices(u8, &want, infoData(&req).?);
    try expectU32(topAttrs(&req), nl.IFLA_LINK, 2);

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.vlan, parsed.link_type);
    try testing.expectEqual(@as(i32, 2), parsed.parent_index);
    try expectFieldsEqual("vlan_", &attrs, &parsed);
}

test "vlan without priority maps sends neither nest" {
    var attrs = named("zt_vl", .vlan);
    attrs.vlan_id = 5;
    var req = try buildAdd(&attrs);
    try testing.expectEqual(@as(usize, 1), countAttrs(infoData(&req).?));
}

test "vlan priority maps are bounded" {
    var attrs = LinkAttrs{};
    const too_many: [types.max_vlan_qos + 1]types.VlanQosMapping = @splat(.{});
    try testing.expectError(error.TooManyEntries, attrs.setVlanIngressQos(&too_many));
    try testing.expectError(error.TooManyEntries, attrs.setVlanEgressQos(&too_many));
    try attrs.setVlanEgressQos(too_many[0..types.max_vlan_qos]);

    // A kernel map larger than the capacity is cut, and malformed entries
    // are skipped.
    var k = KindMsg.init("vlan");
    const nest = k.msg.begin(nl.IFLA_VLAN_EGRESS_QOS | nl.NLA_F_NESTED);
    k.msg.attr(link.IFLA_VLAN_QOS_MAPPING, &.{ 1, 2, 3, 4 });
    k.msg.attr(9, &@as([8]u8, @splat(0xff)));
    for (0..types.max_vlan_qos + 4) |i| {
        const entry = types.VlanQosMapping{ .from = @intCast(i + 10), .to = @intCast(i % 8) };
        k.msg.attr(link.IFLA_VLAN_QOS_MAPPING, std.mem.asBytes(&entry));
    }
    k.msg.end(nest);
    const parsed = k.finish();
    try testing.expectEqual(@as(usize, types.max_vlan_qos), parsed.getVlanEgressQos().len);
    try testing.expectEqual(@as(u32, 10), parsed.getVlanEgressQos()[0].from);
    try testing.expectEqual(@as(u32, 10 + types.max_vlan_qos - 1), parsed.getVlanEgressQos()[types.max_vlan_qos - 1].from);
    try testing.expectEqual(@as(usize, 0), parsed.getVlanIngressQos().len);
}

test "veth request: exact peer bytes" {
    if (native_endian != .little) return error.SkipZigTest;

    var peer = types.PeerAttrs{};
    peer.setName("zt_vp");
    peer.mtu = 1300;
    var attrs = named("zt_va", .veth);
    attrs.peer = peer;

    var req = try buildAdd(&attrs);
    // VETH_INFO_PEER: an ifinfomsg, then the peer's attributes.
    const want = [_]u8{ 40, 0, 1, 0 } ++ @as([16]u8, @splat(0)) ++
        [_]u8{ 10, 0, 3, 0, 'z', 't', '_', 'v', 'p', 0, 0, 0 } ++
        [_]u8{ 8, 0, 4, 0, 0x14, 0x05, 0, 0 };
    try testing.expectEqualSlices(u8, &want, infoData(&req).?);
}

test "veth peer attributes, with the primary's as defaults" {
    var peer = types.PeerAttrs{};
    peer.setName("zt_vp1");
    peer.hardware_addr = .{ 2, 0, 0, 0, 0, 2 };
    peer.tx_qlen = 0;
    peer.num_tx_queues = 3;
    peer.num_rx_queues = 5;
    peer.mtu = 1280;
    peer.gso_max_segs = 16;
    peer.gso_max_size = 4096;
    peer.up = true;
    peer.namespace = .{ .fd = 33 };

    var attrs = named("zt_va1", .veth);
    attrs.tx_qlen = 500;
    attrs.num_tx_queues = 8;
    attrs.num_rx_queues = 8;
    attrs.mtu = 1400;
    attrs.peer = peer;

    var req = try buildAdd(&attrs);
    var info = findAttr(infoData(&req).?, link.VETH_INFO_PEER).?;
    const msg = nl.bytesAsValue(nl.IfInfoMsg, info);
    // The peer is brought up after creation, not by the request.
    try testing.expectEqual(@as(u32, 0), msg.flags);
    try testing.expectEqual(@as(u32, 0), msg.change);
    var p = info[@sizeOf(nl.IfInfoMsg)..];
    try expectBytes(p, nl.IFLA_IFNAME, "zt_vp1\x00");
    try expectBytes(p, nl.IFLA_ADDRESS, &.{ 2, 0, 0, 0, 0, 2 });
    try expectU32(p, nl.IFLA_TXQLEN, 0);
    try expectU32(p, nl.IFLA_NUM_TX_QUEUES, 3);
    try expectU32(p, nl.IFLA_NUM_RX_QUEUES, 5);
    try expectU32(p, nl.IFLA_MTU, 1280);
    try expectU32(p, nl.IFLA_GSO_MAX_SEGS, 16);
    try expectU32(p, nl.IFLA_GSO_MAX_SIZE, 4096);
    try expectU32(p, nl.IFLA_NET_NS_FD, 33);
    try expectAbsent(p, nl.IFLA_NET_NS_PID);

    // Without peer settings the peer mirrors the primary device.
    attrs.peer = null;
    req = try buildAdd(&attrs);
    info = findAttr(infoData(&req).?, link.VETH_INFO_PEER).?;
    try testing.expectEqual(@as(u32, 0), nl.bytesAsValue(nl.IfInfoMsg, info).flags);
    p = info[@sizeOf(nl.IfInfoMsg)..];
    try expectAbsent(p, nl.IFLA_IFNAME);
    try expectAbsent(p, nl.IFLA_ADDRESS);
    try expectU32(p, nl.IFLA_TXQLEN, 500);
    try expectU32(p, nl.IFLA_NUM_TX_QUEUES, 8);
    try expectU32(p, nl.IFLA_NUM_RX_QUEUES, 8);
    try expectU32(p, nl.IFLA_MTU, 1400);
    try testing.expectEqual(@as(usize, 4), countAttrs(p));

    // The peer can enter the namespace of a process.
    attrs.peer = .{ .namespace = .{ .pid = 77 } };
    req = try buildAdd(&attrs);
    info = findAttr(infoData(&req).?, link.VETH_INFO_PEER).?;
    try expectU32(info[@sizeOf(nl.IfInfoMsg)..], nl.IFLA_NET_NS_PID, 77);
}

test "a bare veth still describes an empty peer" {
    var attrs = named("zt_va2", .veth);
    var req = try buildAdd(&attrs);
    const info = findAttr(infoData(&req).?, link.VETH_INFO_PEER).?;
    try testing.expectEqual(@as(usize, @sizeOf(nl.IfInfoMsg)), info.len);
}

fn fullBridge() LinkAttrs {
    var attrs = named("zt_br", .bridge);
    attrs.bridge_forward_delay = 1500;
    attrs.bridge_hello_time = 200;
    attrs.bridge_max_age = 2000;
    attrs.bridge_ageing_time = 30100;
    attrs.bridge_stp_state = 0;
    attrs.bridge_priority = 4096;
    attrs.bridge_vlan_filtering = true;
    attrs.bridge_vlan_protocol = 0x88a8;
    attrs.bridge_group_fwd_mask = 0x4008;
    attrs.bridge_vlan_default_pvid = 100;
    attrs.bridge_vlan_stats_enabled = true;
    attrs.bridge_mcast_router = 2;
    attrs.bridge_mcast_snooping = false;
    attrs.bridge_mcast_query_use_ifaddr = true;
    attrs.bridge_mcast_querier = true;
    attrs.bridge_mcast_hash_max = 1024;
    attrs.bridge_mcast_last_member_cnt = 3;
    attrs.bridge_mcast_startup_query_cnt = 4;
    attrs.bridge_mcast_last_member_intvl = 200;
    attrs.bridge_mcast_membership_intvl = 30000;
    attrs.bridge_mcast_querier_intvl = 31000;
    attrs.bridge_mcast_query_intvl = 15000;
    attrs.bridge_mcast_query_response_intvl = 1500;
    attrs.bridge_mcast_startup_query_intvl = 4000;
    attrs.bridge_mcast_stats_enabled = true;
    attrs.bridge_mcast_igmp_version = 3;
    attrs.bridge_mcast_mld_version = 2;
    attrs.bridge_nf_call_iptables = true;
    attrs.bridge_nf_call_ip6tables = false;
    attrs.bridge_nf_call_arptables = true;
    return attrs;
}

test "bridge options: attribute bytes and round trip" {
    var attrs = fullBridge();
    var req = try buildAdd(&attrs);
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 30), countAttrs(d));
    try expectU32(d, link.IFLA_BR_FORWARD_DELAY, 1500);
    try expectU32(d, link.IFLA_BR_HELLO_TIME, 200);
    try expectU32(d, link.IFLA_BR_MAX_AGE, 2000);
    try expectU32(d, link.IFLA_BR_AGEING_TIME, 30100);
    try expectU32(d, link.IFLA_BR_STP_STATE, 0);
    try expectU16(d, link.IFLA_BR_PRIORITY, 4096);
    try expectU8(d, link.IFLA_BR_VLAN_FILTERING, 1);
    // The VLAN protocol is the only big-endian bridge option.
    try expectBytes(d, link.IFLA_BR_VLAN_PROTOCOL, &.{ 0x88, 0xa8 });
    try expectU16(d, link.IFLA_BR_GROUP_FWD_MASK, 0x4008);
    try expectU16(d, link.IFLA_BR_VLAN_DEFAULT_PVID, 100);
    try expectU8(d, link.IFLA_BR_VLAN_STATS_ENABLED, 1);
    try expectU8(d, link.IFLA_BR_MCAST_ROUTER, 2);
    try expectU8(d, link.IFLA_BR_MCAST_SNOOPING, 0);
    try expectU8(d, link.IFLA_BR_MCAST_QUERY_USE_IFADDR, 1);
    try expectU8(d, link.IFLA_BR_MCAST_QUERIER, 1);
    try expectU32(d, link.IFLA_BR_MCAST_HASH_MAX, 1024);
    try expectU32(d, link.IFLA_BR_MCAST_LAST_MEMBER_CNT, 3);
    try expectU32(d, link.IFLA_BR_MCAST_STARTUP_QUERY_CNT, 4);
    try expectU64(d, link.IFLA_BR_MCAST_LAST_MEMBER_INTVL, 200);
    try expectU64(d, link.IFLA_BR_MCAST_MEMBERSHIP_INTVL, 30000);
    try expectU64(d, link.IFLA_BR_MCAST_QUERIER_INTVL, 31000);
    try expectU64(d, link.IFLA_BR_MCAST_QUERY_INTVL, 15000);
    try expectU64(d, link.IFLA_BR_MCAST_QUERY_RESPONSE_INTVL, 1500);
    try expectU64(d, link.IFLA_BR_MCAST_STARTUP_QUERY_INTVL, 4000);
    try expectU8(d, link.IFLA_BR_MCAST_STATS_ENABLED, 1);
    try expectU8(d, link.IFLA_BR_MCAST_IGMP_VERSION, 3);
    try expectU8(d, link.IFLA_BR_MCAST_MLD_VERSION, 2);
    try expectU8(d, link.IFLA_BR_NF_CALL_IPTABLES, 1);
    try expectU8(d, link.IFLA_BR_NF_CALL_IP6TABLES, 0);
    try expectU8(d, link.IFLA_BR_NF_CALL_ARPTABLES, 1);

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.bridge, parsed.link_type);
    try expectFieldsEqual("bridge_", &attrs, &parsed);
}

test "bridge options stay unset when the kernel does not report them" {
    var k = KindMsg.init("bridge");
    k.msg.attr(link.IFLA_BR_HELLO_TIME, &nl.uint32Attr(200));
    // Attributes too short for their type are ignored.
    k.msg.attr(link.IFLA_BR_AGEING_TIME, &.{ 1, 2, 3 });
    k.msg.attr(link.IFLA_BR_PRIORITY, &.{1});
    k.msg.attr(link.IFLA_BR_VLAN_FILTERING, &.{});
    k.msg.attr(link.IFLA_BR_MCAST_QUERY_INTVL, &.{ 1, 2, 3, 4, 5, 6, 7 });
    k.msg.attr(link.IFLA_BR_VLAN_PROTOCOL, &.{0x81});
    const parsed = k.finish();
    try testing.expectEqual(@as(?u32, 200), parsed.bridge_hello_time);
    try testing.expectEqual(@as(?u32, null), parsed.bridge_ageing_time);
    try testing.expectEqual(@as(?u16, null), parsed.bridge_priority);
    try testing.expectEqual(@as(?bool, null), parsed.bridge_vlan_filtering);
    try testing.expectEqual(@as(?u64, null), parsed.bridge_mcast_query_intvl);
    try testing.expectEqual(@as(?u16, null), parsed.bridge_vlan_protocol);
    try testing.expectEqual(@as(?bool, null), parsed.bridge_mcast_snooping);
}

fn fullBond() LinkAttrs {
    var attrs = named("zt_bond", .bond);
    attrs.bond_mode = .ieee802_3ad;
    attrs.bond_active_slave = 11;
    attrs.bond_miimon = 100;
    attrs.bond_up_delay = 200;
    attrs.bond_down_delay = 300;
    attrs.bond_use_carrier = 1;
    attrs.bond_arp_interval = 0;
    attrs.setBondArpIpTargets(&.{ .{ 10, 0, 0, 1 }, .{ 10, 0, 0, 2 } }) catch unreachable;
    attrs.bond_arp_validate = .filter_backup;
    attrs.bond_arp_all_targets = .all;
    attrs.bond_primary = 12;
    attrs.bond_primary_reselect = .failure;
    attrs.bond_fail_over_mac = .follow;
    attrs.bond_xmit_hash_policy = .encap3_4;
    attrs.bond_resend_igmp = 5;
    attrs.bond_num_peer_notif = 6;
    attrs.bond_all_slaves_active = 0;
    attrs.bond_min_links = 2;
    attrs.bond_lp_interval = 7;
    attrs.bond_packets_per_slave = 8;
    attrs.bond_lacp_rate = .fast;
    attrs.bond_ad_select = .count;
    attrs.bond_ad_actor_sys_prio = 0x1234;
    attrs.bond_ad_user_port_key = 0x0155;
    attrs.bond_ad_actor_system = .{ 2, 0, 0, 0, 0, 9 };
    attrs.bond_tlb_dynamic_lb = 0;
    attrs.bond_peer_notif_delay = 400;
    attrs.bond_ad_lacp_active = 1;
    attrs.bond_missed_max = 9;
    return attrs;
}

test "bond options: attribute bytes and round trip" {
    var attrs = fullBond();
    var req = try buildAdd(&attrs);
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 29), countAttrs(d));
    try expectU8(d, link.IFLA_BOND_MODE, 4);
    try expectU32(d, link.IFLA_BOND_ACTIVE_SLAVE, 11);
    try expectU32(d, link.IFLA_BOND_MIIMON, 100);
    try expectU32(d, link.IFLA_BOND_UPDELAY, 200);
    try expectU32(d, link.IFLA_BOND_DOWNDELAY, 300);
    try expectU8(d, link.IFLA_BOND_USE_CARRIER, 1);
    // A zero that was set explicitly is sent.
    try expectU32(d, link.IFLA_BOND_ARP_INTERVAL, 0);
    try expectU32(d, link.IFLA_BOND_ARP_VALIDATE, 6);
    try expectU32(d, link.IFLA_BOND_ARP_ALL_TARGETS, 1);
    try expectU32(d, link.IFLA_BOND_PRIMARY, 12);
    try expectU8(d, link.IFLA_BOND_PRIMARY_RESELECT, 2);
    try expectU8(d, link.IFLA_BOND_FAIL_OVER_MAC, 2);
    try expectU8(d, link.IFLA_BOND_XMIT_HASH_POLICY, 4);
    try expectU32(d, link.IFLA_BOND_RESEND_IGMP, 5);
    try expectU8(d, link.IFLA_BOND_NUM_PEER_NOTIF, 6);
    try expectU8(d, link.IFLA_BOND_ALL_SLAVES_ACTIVE, 0);
    try expectU32(d, link.IFLA_BOND_MIN_LINKS, 2);
    try expectU32(d, link.IFLA_BOND_LP_INTERVAL, 7);
    try expectU32(d, link.IFLA_BOND_PACKETS_PER_SLAVE, 8);
    try expectU8(d, link.IFLA_BOND_AD_LACP_RATE, 1);
    try expectU8(d, link.IFLA_BOND_AD_SELECT, 2);
    try expectU16(d, link.IFLA_BOND_AD_ACTOR_SYS_PRIO, 0x1234);
    try expectU16(d, link.IFLA_BOND_AD_USER_PORT_KEY, 0x0155);
    try expectBytes(d, link.IFLA_BOND_AD_ACTOR_SYSTEM, &.{ 2, 0, 0, 0, 0, 9 });
    try expectU8(d, link.IFLA_BOND_TLB_DYNAMIC_LB, 0);
    try expectU32(d, link.IFLA_BOND_PEER_NOTIF_DELAY, 400);
    try expectU8(d, link.IFLA_BOND_AD_LACP_ACTIVE, 1);
    try expectU8(d, link.IFLA_BOND_MISSED_MAX, 9);

    // The targets are numbered attributes holding one address each.
    const targets = findAttr(d, link.IFLA_BOND_ARP_IP_TARGET).?;
    try testing.expectEqual(@as(usize, 2), countAttrs(targets));
    try expectBytes(targets, 0, &.{ 10, 0, 0, 1 });
    try expectBytes(targets, 1, &.{ 10, 0, 0, 2 });

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.bond, parsed.link_type);
    try expectFieldsEqual("bond_", &attrs, &parsed);
}

test "bond request without ARP targets sends no target nest" {
    var attrs = named("zt_bond", .bond);
    attrs.bond_mode = .active_backup;
    var req = try buildAdd(&attrs);
    try testing.expectEqual(@as(usize, 1), countAttrs(infoData(&req).?));

    const too_many: [types.max_bond_arp_targets + 1][4]u8 = @splat(.{ 1, 1, 1, 1 });
    try testing.expectError(error.TooManyEntries, attrs.setBondArpIpTargets(&too_many));
}

test "bond: 802.3ad info, unknown enum values and oversized target lists" {
    var k = KindMsg.init("bond");
    k.msg.attr(link.IFLA_BOND_MODE, &.{99});
    const ad = k.msg.begin(link.IFLA_BOND_AD_INFO | nl.NLA_F_NESTED);
    k.msg.attr(link.IFLA_BOND_AD_INFO_AGGREGATOR, &nl.uint16Attr(3));
    k.msg.attr(link.IFLA_BOND_AD_INFO_NUM_PORTS, &nl.uint16Attr(2));
    k.msg.attr(link.IFLA_BOND_AD_INFO_ACTOR_KEY, &nl.uint16Attr(15));
    k.msg.attr(link.IFLA_BOND_AD_INFO_PARTNER_KEY, &nl.uint16Attr(16));
    k.msg.attr(link.IFLA_BOND_AD_INFO_PARTNER_MAC, &.{ 2, 0, 0, 0, 0, 7 });
    k.msg.end(ad);
    const targets = k.msg.begin(link.IFLA_BOND_ARP_IP_TARGET | nl.NLA_F_NESTED);
    k.msg.attr(0, &.{ 1, 2 });
    for (0..types.max_bond_arp_targets + 2) |i| k.msg.attr(@intCast(i), &.{ 10, 1, 1, @intCast(i) });
    k.msg.end(targets);

    const parsed = k.finish();
    try testing.expectEqual(@as(u8, 99), @backingInt(parsed.bond_mode.?));
    const info = parsed.bond_ad_info.?;
    try testing.expectEqual(@as(u16, 3), info.aggregator_id);
    try testing.expectEqual(@as(u16, 2), info.num_ports);
    try testing.expectEqual(@as(u16, 15), info.actor_key);
    try testing.expectEqual(@as(u16, 16), info.partner_key);
    try testing.expectEqual(@as(?[6]u8, .{ 2, 0, 0, 0, 0, 7 }), info.partner_mac);
    try testing.expectEqual(@as(usize, types.max_bond_arp_targets), parsed.getBondArpIpTargets().len);
    try testing.expectEqual([4]u8{ 10, 1, 1, 0 }, parsed.getBondArpIpTargets()[0]);

    // The aggregation state is never sent back.
    var again = parsed;
    again.setName("zt_bond");
    var req = try buildAdd(&again);
    try expectAbsent(infoData(&req).?, link.IFLA_BOND_AD_INFO);
}

test "slave info: bond and vrf" {
    var m = Msg.init(.{ .family = nl.FAMILY_ALL, .index = 3 });
    var info = m.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
    m.attr(nl.IFLA_INFO_KIND, "dummy\x00");
    m.attr(nl.IFLA_INFO_SLAVE_KIND, "bond\x00");
    var data = m.begin(nl.IFLA_INFO_SLAVE_DATA | nl.NLA_F_NESTED);
    m.attr(link.IFLA_BOND_SLAVE_STATE, &.{1});
    m.attr(link.IFLA_BOND_SLAVE_MII_STATUS, &.{2});
    m.attr(link.IFLA_BOND_SLAVE_LINK_FAILURE_COUNT, &nl.uint32Attr(4));
    m.attr(link.IFLA_BOND_SLAVE_PERM_HWADDR, &.{ 2, 0, 0, 0, 0, 5 });
    m.attr(link.IFLA_BOND_SLAVE_QUEUE_ID, &nl.uint16Attr(0x0106));
    m.attr(link.IFLA_BOND_SLAVE_AD_AGGREGATOR_ID, &nl.uint16Attr(0x0207));
    m.attr(link.IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE, &.{0x3d});
    m.attr(link.IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE, &nl.uint16Attr(0x013f));
    m.end(data);
    m.end(info);

    const a = link.parseLinkMsg(m.bytes());
    try testing.expectEqual(types.LinkType.dummy, a.link_type);
    try testing.expectEqualStrings("bond", a.getSlaveKind());
    const slave = a.bond_slave.?;
    try testing.expectEqual(types.BondSlaveState.backup, slave.state);
    try testing.expectEqual(types.BondSlaveMiiStatus.down, slave.mii_status);
    try testing.expectEqual(@as(u32, 4), slave.link_failure_count);
    try testing.expectEqual(@as(?[6]u8, .{ 2, 0, 0, 0, 0, 5 }), slave.perm_hardware_addr);
    try testing.expectEqual(@as(u16, 0x0106), slave.queue_id);
    try testing.expectEqual(@as(u16, 0x0207), slave.aggregator_id);
    try testing.expectEqual(@as(u8, 0x3d), slave.ad_actor_oper_port_state);
    try testing.expectEqual(@as(u16, 0x013f), slave.ad_partner_oper_port_state);
    try testing.expect(a.vrf_slave_table == null);

    // The slave data may come before the slave kind.
    m = Msg.init(.{ .family = nl.FAMILY_ALL, .index = 3 });
    info = m.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
    data = m.begin(nl.IFLA_INFO_SLAVE_DATA | nl.NLA_F_NESTED);
    m.attr(link.IFLA_VRF_PORT_TABLE, &nl.uint32Attr(1234));
    m.end(data);
    m.attr(nl.IFLA_INFO_SLAVE_KIND, "vrf\x00");
    m.end(info);
    const v = link.parseLinkMsg(m.bytes());
    try testing.expectEqualStrings("vrf", v.getSlaveKind());
    try testing.expectEqual(@as(?u32, 1234), v.vrf_slave_table);
    try testing.expect(v.bond_slave == null);

    // Other masters are named but carry nothing this library decodes.
    m = Msg.init(.{ .family = nl.FAMILY_ALL, .index = 3 });
    info = m.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
    m.attr(nl.IFLA_INFO_SLAVE_KIND, "bridge\x00");
    data = m.begin(nl.IFLA_INFO_SLAVE_DATA | nl.NLA_F_NESTED);
    m.attr(1, &.{3});
    m.end(data);
    m.end(info);
    const b = link.parseLinkMsg(m.bytes());
    try testing.expectEqualStrings("bridge", b.getSlaveKind());
    try testing.expect(b.bond_slave == null);
    try testing.expect(b.vrf_slave_table == null);
}

test "macvlan and macvtap: modes, queue length and source addresses" {
    var attrs = named("zt_mv", .macvlan);
    attrs.parent_index = 4;
    attrs.macvlan_mode = .bridge;
    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("macvlan", requestKind(&req));
    try expectU32(infoData(&req).?, link.IFLA_MACVLAN_MODE, 4);
    try testing.expectEqual(@as(usize, 1), countAttrs(infoData(&req).?));

    attrs.link_type = .macvtap;
    attrs.macvlan_mode = .source;
    attrs.macvlan_flags = types.MACVLAN_FLAG_NOPROMISC;
    attrs.macvlan_bc_queue_len = 5000;
    try attrs.setMacvlanMacAddrs(&.{ .{ 2, 0, 0, 0, 0, 1 }, .{ 2, 0, 0, 0, 0, 2 } });
    req = try buildAdd(&attrs);
    try testing.expectEqualStrings("macvtap", requestKind(&req));
    const d = infoData(&req).?;
    try expectU32(d, link.IFLA_MACVLAN_MODE, 16);
    try expectU16(d, link.IFLA_MACVLAN_FLAGS, 1);
    try expectU32(d, link.IFLA_MACVLAN_BC_QUEUE_LEN, 5000);
    try expectU32(d, link.IFLA_MACVLAN_MACADDR_MODE, link.MACVLAN_MACADDR_SET);
    const macs = findAttr(d, link.IFLA_MACVLAN_MACADDR_DATA).?;
    try testing.expectEqual(@as(usize, 2), countAttrs(macs));
    try expectBytes(macs, link.IFLA_MACVLAN_MACADDR, &.{ 2, 0, 0, 0, 0, 1 });
    // Read-only attributes are not sent.
    try expectAbsent(d, link.IFLA_MACVLAN_BC_QUEUE_LEN_USED);
    try expectAbsent(d, link.IFLA_MACVLAN_MACADDR_COUNT);

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.macvtap, parsed.link_type);
    try expectFieldsEqual("macvlan_", &attrs, &parsed);

    const too_many: [types.max_macvlan_mac_addrs + 1][6]u8 = @splat(@splat(2));
    try testing.expectError(error.TooManyEntries, attrs.setMacvlanMacAddrs(&too_many));
}

test "macvlan as the kernel reports it" {
    var k = KindMsg.init("macvlan");
    k.msg.attr(link.IFLA_MACVLAN_MODE, &nl.uint32Attr(8));
    k.msg.attr(link.IFLA_MACVLAN_FLAGS, &nl.uint16Attr(2));
    k.msg.attr(link.IFLA_MACVLAN_MACADDR_COUNT, &nl.uint32Attr(40));
    const macs = k.msg.begin(link.IFLA_MACVLAN_MACADDR_DATA | nl.NLA_F_NESTED);
    k.msg.attr(link.IFLA_MACVLAN_MACADDR, &.{ 1, 2, 3 });
    for (0..40) |i| k.msg.attr(link.IFLA_MACVLAN_MACADDR, &.{ 2, 0, 0, 0, 1, @intCast(i) });
    k.msg.end(macs);
    k.msg.attr(link.IFLA_MACVLAN_BC_QUEUE_LEN, &nl.uint32Attr(1000));
    k.msg.attr(link.IFLA_MACVLAN_BC_QUEUE_LEN_USED, &nl.uint32Attr(900));
    const parsed = k.finish();
    try testing.expectEqual(types.MacvlanMode.passthru, parsed.macvlan_mode);
    try testing.expectEqual(@as(?u16, types.MACVLAN_FLAG_NODST), parsed.macvlan_flags);
    try testing.expectEqual(@as(u32, 40), parsed.macvlan_mac_addr_count);
    try testing.expectEqual(@as(usize, types.max_macvlan_mac_addrs), parsed.getMacvlanMacAddrs().len);
    try testing.expectEqual([6]u8{ 2, 0, 0, 0, 1, 0 }, parsed.getMacvlanMacAddrs()[0]);
    try testing.expectEqual(@as(u32, 1000), parsed.macvlan_bc_queue_len);
    try testing.expectEqual(@as(u32, 900), parsed.macvlan_bc_queue_len_used);
}

test "ipvlan and ipvtap: mode and flag are 16-bit, and a parent is required" {
    var attrs = named("zt_ipv", .ipvlan);
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));
    attrs.link_type = .ipvtap;
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));

    attrs.parent_index = 6;
    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("ipvtap", requestKind(&req));
    // Nothing set: the kernel picks mode and flag.
    try testing.expect(infoData(&req) == null);

    attrs.link_type = .ipvlan;
    attrs.ipvlan_mode = .l2;
    attrs.ipvlan_flag = .vepa;
    req = try buildAdd(&attrs);
    const d = infoData(&req).?;
    try expectU16(d, link.IFLA_IPVLAN_MODE, 0);
    try expectU16(d, link.IFLA_IPVLAN_FLAGS, 2);

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.ipvlan, parsed.link_type);
    try testing.expectEqual(@as(?types.IpvlanMode, .l2), parsed.ipvlan_mode);
    try testing.expectEqual(@as(?types.IpvlanFlag, .vepa), parsed.ipvlan_flag);

    var k = KindMsg.init("ipvtap");
    k.msg.attr(link.IFLA_IPVLAN_MODE, &nl.uint16Attr(2));
    k.msg.attr(link.IFLA_IPVLAN_FLAGS, &.{1});
    const tap = k.finish();
    try testing.expectEqual(types.LinkType.ipvtap, tap.link_type);
    try testing.expectEqual(@as(?types.IpvlanMode, .l3s), tap.ipvlan_mode);
    try testing.expectEqual(@as(?types.IpvlanFlag, null), tap.ipvlan_flag);
}

test "vrf table" {
    var attrs = named("zt_vrf", .vrf);
    attrs.vrf_table = 1234;
    var req = try buildAdd(&attrs);
    try expectU32(infoData(&req).?, link.IFLA_VRF_TABLE, 1234);
    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.vrf, parsed.link_type);
    try testing.expectEqual(@as(u32, 1234), parsed.vrf_table);
}

fn fullVxlan() LinkAttrs {
    var attrs = named("zt_vx", .vxlan);
    attrs.vxlan_id = 0x0a0b0c;
    attrs.vxlan_link = 3;
    attrs.vxlan_local = ip("192.0.2.1");
    attrs.vxlan_group = ip("239.1.1.1");
    attrs.vxlan_ttl = 9;
    attrs.vxlan_tos = 0x10;
    attrs.vxlan_learning = false;
    attrs.vxlan_proxy = true;
    attrs.vxlan_rsc = true;
    attrs.vxlan_l2miss = true;
    attrs.vxlan_l3miss = false;
    attrs.vxlan_udp_csum = true;
    attrs.vxlan_udp6_zero_csum_tx = true;
    attrs.vxlan_udp6_zero_csum_rx = false;
    attrs.vxlan_gbp = true;
    attrs.vxlan_ageing = 0;
    attrs.vxlan_limit = 2000;
    attrs.vxlan_port = 4789;
    attrs.vxlan_port_low = 30000;
    attrs.vxlan_port_high = 40000;
    return attrs;
}

test "vxlan: attribute bytes and round trip" {
    var attrs = fullVxlan();
    var req = try buildAdd(&attrs);
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 19), countAttrs(d));
    try expectU32(d, nl.IFLA_VXLAN_ID, 0x0a0b0c);
    try expectU32(d, nl.IFLA_VXLAN_LINK, 3);
    try expectBytes(d, nl.IFLA_VXLAN_LOCAL, &.{ 192, 0, 2, 1 });
    try expectBytes(d, nl.IFLA_VXLAN_GROUP, &.{ 239, 1, 1, 1 });
    try expectAbsent(d, nl.IFLA_VXLAN_LOCAL6);
    try expectAbsent(d, nl.IFLA_VXLAN_GROUP6);
    try expectU8(d, nl.IFLA_VXLAN_TTL, 9);
    try expectU8(d, nl.IFLA_VXLAN_TOS, 0x10);
    try expectU8(d, nl.IFLA_VXLAN_LEARNING, 0);
    try expectU8(d, nl.IFLA_VXLAN_PROXY, 1);
    try expectU8(d, nl.IFLA_VXLAN_RSC, 1);
    try expectU8(d, nl.IFLA_VXLAN_L2MISS, 1);
    try expectU8(d, nl.IFLA_VXLAN_L3MISS, 0);
    try expectU8(d, nl.IFLA_VXLAN_UDP_CSUM, 1);
    try expectU8(d, nl.IFLA_VXLAN_UDP_ZERO_CSUM6_TX, 1);
    try expectU8(d, nl.IFLA_VXLAN_UDP_ZERO_CSUM6_RX, 0);
    try expectBytes(d, nl.IFLA_VXLAN_GBP, &.{});
    // An explicit zero is sent.
    try expectU32(d, nl.IFLA_VXLAN_AGEING, 0);
    try expectU32(d, nl.IFLA_VXLAN_LIMIT, 2000);
    // Ports are big-endian.
    try expectBytes(d, nl.IFLA_VXLAN_PORT, &.{ 0x12, 0xb5 });
    try expectBytes(d, nl.IFLA_VXLAN_PORT_RANGE, &.{ 0x75, 0x30, 0x9c, 0x40 });
    try expectAbsent(d, link.IFLA_VXLAN_COLLECT_METADATA);
    try expectAbsent(d, nl.IFLA_VXLAN_VNIFILTER);

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.vxlan, parsed.link_type);
    try expectFieldsEqual("vxlan_", &attrs, &parsed);
}

test "vxlan: IPv6 endpoints, collect metadata and the VNI filter" {
    var attrs = named("zt_vx6", .vxlan);
    attrs.vxlan_id = 77;
    attrs.vxlan_local = ip("2001:db8::1");
    attrs.vxlan_group = ip("ff05::100");
    var req = try buildAdd(&attrs);
    var d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 16), findAttr(d, nl.IFLA_VXLAN_LOCAL6).?.len);
    try testing.expectEqual(@as(u8, 0xff), findAttr(d, nl.IFLA_VXLAN_GROUP6).?[0]);
    try expectAbsent(d, nl.IFLA_VXLAN_LOCAL);
    try expectAbsent(d, nl.IFLA_VXLAN_GROUP);
    var parsed = link.parseLinkMsg(payload(&req));
    try expectFieldsEqual("vxlan_", &attrs, &parsed);

    // In collect-metadata mode the VNI is not sent.
    attrs = named("zt_vxm", .vxlan);
    attrs.vxlan_id = 77;
    attrs.vxlan_flow_based = true;
    attrs.vxlan_vni_filter = true;
    req = try buildAdd(&attrs);
    d = infoData(&req).?;
    try expectAbsent(d, nl.IFLA_VXLAN_ID);
    try expectU8(d, link.IFLA_VXLAN_COLLECT_METADATA, 1);
    try expectU8(d, nl.IFLA_VXLAN_VNIFILTER, 1);
    parsed = link.parseLinkMsg(payload(&req));
    try testing.expect(parsed.vxlan_flow_based);
    try testing.expectEqual(@as(?bool, true), parsed.vxlan_vni_filter);
    try testing.expectEqual(@as(u32, 0), parsed.vxlan_id);

    // A lone port range end is still sent.
    attrs = named("zt_vxp", .vxlan);
    attrs.vxlan_port_high = 100;
    req = try buildAdd(&attrs);
    try expectBytes(infoData(&req).?, nl.IFLA_VXLAN_PORT_RANGE, &.{ 0, 0, 0, 100 });
}

test "vxlan as the kernel reports it, with malformed attributes" {
    var k = KindMsg.init("vxlan");
    k.msg.attr(nl.IFLA_VXLAN_ID, &nl.uint32Attr(5));
    k.msg.attr(nl.IFLA_VXLAN_LEARNING, &.{1});
    k.msg.attr(nl.IFLA_VXLAN_AGEING, &nl.uint32Attr(300));
    k.msg.attr(nl.IFLA_VXLAN_PORT, &.{ 0x21, 0x18 });
    k.msg.attr(link.IFLA_VXLAN_COLLECT_METADATA, &.{0});
    // Too short to be an address, a port or a range.
    k.msg.attr(nl.IFLA_VXLAN_LOCAL, &.{ 1, 2, 3 });
    k.msg.attr(nl.IFLA_VXLAN_GROUP6, &.{ 1, 2, 3, 4, 5 });
    k.msg.attr(nl.IFLA_VXLAN_PORT_RANGE, &.{ 1, 2, 3 });
    k.msg.attr(nl.IFLA_VXLAN_TTL, &.{});
    k.msg.attr(nl.IFLA_VXLAN_LIMIT, &.{ 1, 2 });
    const parsed = k.finish();
    try testing.expectEqual(@as(u32, 5), parsed.vxlan_id);
    try testing.expectEqual(@as(?bool, true), parsed.vxlan_learning);
    try testing.expectEqual(@as(?u32, 300), parsed.vxlan_ageing);
    try testing.expectEqual(@as(u16, 8472), parsed.vxlan_port);
    try testing.expect(!parsed.vxlan_flow_based);
    try testing.expect(!parsed.vxlan_gbp);
    try testing.expect(parsed.vxlan_local == null);
    try testing.expect(parsed.vxlan_group == null);
    try testing.expectEqual(@as(u16, 0), parsed.vxlan_port_low);
    try testing.expectEqual(@as(u8, 0), parsed.vxlan_ttl);
    try testing.expectEqual(@as(u32, 0), parsed.vxlan_limit);
    try testing.expectEqual(@as(?bool, null), parsed.vxlan_proxy);
}

test "geneve: attribute bytes and round trip" {
    var attrs = named("zt_gnv", .geneve);
    attrs.geneve_id = 0x1000;
    attrs.geneve_remote = ip("192.0.2.9");
    attrs.geneve_ttl = 64;
    attrs.geneve_tos = 4;
    attrs.geneve_port = 6081;
    attrs.geneve_udp_csum = false;
    attrs.geneve_udp6_zero_csum_tx = true;
    attrs.geneve_udp6_zero_csum_rx = true;
    attrs.geneve_inner_proto_inherit = true;
    attrs.geneve_df = .inherit;
    attrs.geneve_port_low = 1000;
    attrs.geneve_port_high = 2000;

    var req = try buildAdd(&attrs);
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 11), countAttrs(d));
    try expectU32(d, link.IFLA_GENEVE_ID, 0x1000);
    try expectBytes(d, link.IFLA_GENEVE_REMOTE, &.{ 192, 0, 2, 9 });
    try expectU8(d, link.IFLA_GENEVE_TTL, 64);
    try expectU8(d, link.IFLA_GENEVE_TOS, 4);
    try expectBytes(d, link.IFLA_GENEVE_PORT, &.{ 0x17, 0xc1 });
    try expectU8(d, link.IFLA_GENEVE_UDP_CSUM, 0);
    try expectU8(d, link.IFLA_GENEVE_UDP_ZERO_CSUM6_TX, 1);
    try expectU8(d, link.IFLA_GENEVE_UDP_ZERO_CSUM6_RX, 1);
    try expectBytes(d, link.IFLA_GENEVE_INNER_PROTO_INHERIT, &.{});
    try expectU8(d, link.IFLA_GENEVE_DF, 2);
    try expectBytes(d, link.IFLA_GENEVE_PORT_RANGE, &.{ 0x03, 0xe8, 0x07, 0xd0 });
    try expectAbsent(d, link.IFLA_GENEVE_COLLECT_METADATA);

    var parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.geneve, parsed.link_type);
    try expectFieldsEqual("geneve_", &attrs, &parsed);

    // IPv6 remote, and collect-metadata mode without an id.
    attrs = named("zt_gnv6", .geneve);
    attrs.geneve_id = 5;
    attrs.geneve_remote = ip("2001:db8::2");
    attrs.geneve_flow_based = true;
    req = try buildAdd(&attrs);
    const d6 = infoData(&req).?;
    try expectAbsent(d6, link.IFLA_GENEVE_ID);
    try expectAbsent(d6, link.IFLA_GENEVE_REMOTE);
    try testing.expectEqual(@as(usize, 16), findAttr(d6, link.IFLA_GENEVE_REMOTE6).?.len);
    try expectBytes(d6, link.IFLA_GENEVE_COLLECT_METADATA, &.{});
    parsed = link.parseLinkMsg(payload(&req));
    try testing.expect(parsed.geneve_flow_based);
    try testing.expectEqual(attrs.geneve_remote, parsed.geneve_remote);
}

test "ipip: attribute bytes and round trip" {
    var attrs = named("zt_ipip", .iptun);
    attrs.iptun_link = 2;
    attrs.iptun_local = ip("192.0.2.1");
    attrs.iptun_remote = ip("192.0.2.2");
    attrs.iptun_ttl = 64;
    attrs.iptun_tos = 8;
    attrs.iptun_pmtudisc = 1;
    attrs.iptun_proto = 4;
    attrs.iptun_encap_type = link.TUNNEL_ENCAP_FOU;
    attrs.iptun_encap_flags = link.TUNNEL_ENCAP_FLAG_CSUM;
    attrs.iptun_encap_sport = 4000;
    attrs.iptun_encap_dport = 5555;
    // ip6tnl-only settings are not sent for ipip.
    attrs.iptun_flags = 1;
    attrs.iptun_flowinfo = 2;
    attrs.iptun_encap_limit = 3;

    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("ipip", requestKind(&req));
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 11), countAttrs(d));
    try expectU32(d, link.IFLA_IPTUN_LINK, 2);
    try expectBytes(d, link.IFLA_IPTUN_LOCAL, &.{ 192, 0, 2, 1 });
    try expectBytes(d, link.IFLA_IPTUN_REMOTE, &.{ 192, 0, 2, 2 });
    try expectU8(d, link.IFLA_IPTUN_TTL, 64);
    try expectU8(d, link.IFLA_IPTUN_TOS, 8);
    try expectU8(d, link.IFLA_IPTUN_PMTUDISC, 1);
    try expectU8(d, link.IFLA_IPTUN_PROTO, 4);
    try expectU16(d, link.IFLA_IPTUN_ENCAP_TYPE, 1);
    try expectU16(d, link.IFLA_IPTUN_ENCAP_FLAGS, 1);
    try expectBytes(d, link.IFLA_IPTUN_ENCAP_SPORT, &.{ 0x0f, 0xa0 });
    try expectBytes(d, link.IFLA_IPTUN_ENCAP_DPORT, &.{ 0x15, 0xb3 });

    attrs.iptun_flags = 0;
    attrs.iptun_flowinfo = 0;
    attrs.iptun_encap_limit = null;
    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.iptun, parsed.link_type);
    try expectFieldsEqual("iptun_", &attrs, &parsed);

    // A protocol of zero ("any") and disabled path MTU discovery are
    // settings of their own.
    var any = named("zt_ipip", .iptun);
    any.iptun_proto = 0;
    any.iptun_pmtudisc = 0;
    req = try buildAdd(&any);
    try expectU8(infoData(&req).?, link.IFLA_IPTUN_PROTO, 0);
    try expectU8(infoData(&req).?, link.IFLA_IPTUN_PMTUDISC, 0);
}

test "ip tunnels reject endpoints of the wrong family" {
    var attrs = named("zt_t", .iptun);
    attrs.iptun_local = ip("2001:db8::1");
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));
    attrs.link_type = .sit;
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));
    attrs.link_type = .ip6tnl;
    _ = try buildAdd(&attrs);

    attrs.iptun_remote = ip("192.0.2.1");
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));
    attrs.iptun_local = null;
    attrs.link_type = .sit;
    _ = try buildAdd(&attrs);
}

test "ip tunnels in collect-metadata mode send nothing else" {
    var attrs = named("zt_t", .iptun);
    attrs.iptun_flow_based = true;
    attrs.iptun_local = ip("192.0.2.1");
    attrs.iptun_ttl = 9;
    var req = try buildAdd(&attrs);
    try testing.expectEqual(@as(usize, 1), countAttrs(infoData(&req).?));
    try expectBytes(infoData(&req).?, link.IFLA_IPTUN_COLLECT_METADATA, &.{});
    try testing.expect(link.parseLinkMsg(payload(&req)).iptun_flow_based);

    attrs.link_type = .ip6tnl;
    attrs.iptun_local = null;
    req = try buildAdd(&attrs);
    try testing.expectEqual(@as(usize, 1), countAttrs(infoData(&req).?));

    // sit has no such mode.
    attrs.link_type = .sit;
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));
}

test "ip6tnl: attribute bytes and round trip" {
    var attrs = named("zt_6tnl", .ip6tnl);
    attrs.iptun_link = 3;
    attrs.iptun_local = ip("2001:db8::1");
    attrs.iptun_remote = ip("2001:db8::2");
    attrs.iptun_ttl = 32;
    attrs.iptun_proto = 41;
    attrs.iptun_flags = link.IP6_TNL_F_USE_ORIG_TCLASS | link.IP6_TNL_F_ALLOW_LOCAL_REMOTE;
    attrs.iptun_flowinfo = 0x00a12345;
    attrs.iptun_encap_limit = 0;
    // Path MTU discovery is not an ip6tnl attribute.
    attrs.iptun_pmtudisc = 1;

    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("ip6tnl", requestKind(&req));
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 8), countAttrs(d));
    try expectU32(d, link.IFLA_IPTUN_LINK, 3);
    try testing.expectEqual(@as(usize, 16), findAttr(d, link.IFLA_IPTUN_LOCAL).?.len);
    try testing.expectEqual(@as(u8, 2), findAttr(d, link.IFLA_IPTUN_REMOTE).?[15]);
    try expectU8(d, link.IFLA_IPTUN_TTL, 32);
    try expectU8(d, link.IFLA_IPTUN_PROTO, 41);
    try expectU32(d, link.IFLA_IPTUN_FLAGS, 0x42);
    // Flow info is big-endian.
    try expectBytes(d, link.IFLA_IPTUN_FLOWINFO, &.{ 0x00, 0xa1, 0x23, 0x45 });
    try expectU8(d, link.IFLA_IPTUN_ENCAP_LIMIT, 0);
    try expectAbsent(d, link.IFLA_IPTUN_PMTUDISC);

    attrs.iptun_pmtudisc = null;
    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.ip6tnl, parsed.link_type);
    try expectFieldsEqual("iptun_", &attrs, &parsed);
}

test "sit: attribute bytes and round trip" {
    var attrs = named("zt_sit", .sit);
    attrs.iptun_local = ip("192.0.2.1");
    attrs.iptun_remote = ip("192.0.2.2");
    attrs.iptun_ttl = 64;
    attrs.iptun_pmtudisc = 1;
    attrs.iptun_proto = 41;
    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("sit", requestKind(&req));
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 5), countAttrs(d));
    try expectU8(d, link.IFLA_IPTUN_PROTO, 41);
    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.sit, parsed.link_type);
    try expectFieldsEqual("iptun_", &attrs, &parsed);
}

test "vti and vti6: keys are big-endian and the family picks the kind" {
    var attrs = named("zt_vti", .vti);
    attrs.vti_link = 2;
    attrs.vti_ikey = 0x01020304;
    attrs.vti_okey = 0x0a0b0c0d;
    attrs.vti_local = ip("192.0.2.1");
    attrs.vti_remote = ip("192.0.2.2");
    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("vti", requestKind(&req));
    var d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 5), countAttrs(d));
    try expectU32(d, link.IFLA_VTI_LINK, 2);
    try expectBytes(d, link.IFLA_VTI_IKEY, &.{ 1, 2, 3, 4 });
    try expectBytes(d, link.IFLA_VTI_OKEY, &.{ 0x0a, 0x0b, 0x0c, 0x0d });
    try expectBytes(d, link.IFLA_VTI_LOCAL, &.{ 192, 0, 2, 1 });
    try expectBytes(d, link.IFLA_VTI_REMOTE, &.{ 192, 0, 2, 2 });
    var parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.vti, parsed.link_type);
    try expectFieldsEqual("vti_", &attrs, &parsed);

    attrs.vti_local = ip("2001:db8::1");
    attrs.vti_remote = ip("2001:db8::2");
    req = try buildAdd(&attrs);
    try testing.expectEqualStrings("vti6", requestKind(&req));
    d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 16), findAttr(d, link.IFLA_VTI_LOCAL).?.len);
    parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.vti, parsed.link_type);
    try testing.expectEqualStrings("vti6", parsed.getKind());
    try expectFieldsEqual("vti_", &attrs, &parsed);
}

test "erspan: GRE attributes plus version, index, direction and hardware id" {
    var attrs = named("zt_ersp", .erspan);
    attrs.gre_local = ip("192.0.2.1");
    attrs.gre_remote = ip("192.0.2.2");
    attrs.gre_ikey = 5;
    attrs.gre_okey = 5;
    attrs.gre_oflags = link.GRE_SEQ;
    attrs.gre_erspan_ver = 1;
    attrs.gre_erspan_index = 0x12345;

    var req = try buildAdd(&attrs);
    try testing.expectEqualStrings("erspan", requestKind(&req));
    var d = infoData(&req).?;
    try expectBytes(d, nl.IFLA_GRE_LOCAL, &.{ 192, 0, 2, 1 });
    try expectBytes(d, nl.IFLA_GRE_OFLAGS, &.{ 0x30, 0x00 });
    try expectU8(d, link.IFLA_GRE_ERSPAN_VER, 1);
    try expectU32(d, link.IFLA_GRE_ERSPAN_INDEX, 0x12345);
    try expectAbsent(d, link.IFLA_GRE_ERSPAN_DIR);
    try expectAbsent(d, link.IFLA_GRE_ERSPAN_HWID);

    var parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.erspan, parsed.link_type);
    try testing.expectEqual(@as(?u8, 1), parsed.gre_erspan_ver);
    try testing.expectEqual(@as(?u32, 0x12345), parsed.gre_erspan_index);
    try testing.expectEqual(@as(?u8, null), parsed.gre_erspan_dir);
    try testing.expectEqual(@as(u32, 5), parsed.gre_okey);
    try testing.expectEqual(attrs.gre_remote, parsed.gre_remote);

    // Version 2 over IPv6.
    attrs.gre_local = ip("2001:db8::1");
    attrs.gre_remote = ip("2001:db8::2");
    attrs.gre_erspan_ver = 2;
    attrs.gre_erspan_index = null;
    attrs.gre_erspan_dir = 1;
    attrs.gre_erspan_hwid = 0x2a;
    req = try buildAdd(&attrs);
    try testing.expectEqualStrings("ip6erspan", requestKind(&req));
    d = infoData(&req).?;
    try expectU8(d, link.IFLA_GRE_ERSPAN_VER, 2);
    try expectU8(d, link.IFLA_GRE_ERSPAN_DIR, 1);
    try expectU16(d, link.IFLA_GRE_ERSPAN_HWID, 0x2a);
    try expectAbsent(d, link.IFLA_GRE_ERSPAN_INDEX);
    parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.erspan, parsed.link_type);
    try testing.expectEqualStrings("ip6erspan", parsed.getKind());
    try testing.expectEqual(@as(?u16, 0x2a), parsed.gre_erspan_hwid);

    // The ERSPAN fields belong to ERSPAN links only.
    attrs.link_type = .gretap;
    req = try buildAdd(&attrs);
    try expectAbsent(infoData(&req).?, link.IFLA_GRE_ERSPAN_VER);

    // Collect-metadata mode sends nothing but its flag.
    attrs.link_type = .erspan;
    attrs.gre_flow_based = true;
    req = try buildAdd(&attrs);
    try testing.expectEqual(@as(usize, 1), countAttrs(infoData(&req).?));
}

test "gtp: sockets, role and hash size" {
    var attrs = named("zt_gtp", .gtp);
    attrs.gtp_fd0 = 7;
    attrs.gtp_fd1 = 8;
    var req = try buildAdd(&attrs);
    var d = infoData(&req).?;
    try expectU32(d, link.IFLA_GTP_FD0, 7);
    try expectU32(d, link.IFLA_GTP_FD1, 8);
    try expectU32(d, link.IFLA_GTP_PDP_HASHSIZE, 131072);
    // GGSN is the kernel's default role.
    try expectAbsent(d, link.IFLA_GTP_ROLE);

    attrs.gtp_role = link.GTP_ROLE_SGSN;
    attrs.gtp_pdp_hashsize = 2048;
    attrs.gtp_fd1 = null;
    req = try buildAdd(&attrs);
    d = infoData(&req).?;
    try expectAbsent(d, link.IFLA_GTP_FD1);
    try expectU32(d, link.IFLA_GTP_PDP_HASHSIZE, 2048);
    try expectU32(d, link.IFLA_GTP_ROLE, 1);

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.gtp, parsed.link_type);
    try expectFieldsEqual("gtp_", &attrs, &parsed);
}

test "xfrm interface: interface id and underlying device" {
    var attrs = named("zt_xfrm", .xfrm);
    attrs.xfrm_if_id = 42;
    var req = try buildAdd(&attrs);
    var d = infoData(&req).?;
    try expectU32(d, link.IFLA_XFRM_IF_ID, 42);
    try expectAbsent(d, link.IFLA_XFRM_LINK);

    attrs.parent_index = 6;
    req = try buildAdd(&attrs);
    d = infoData(&req).?;
    try expectU32(d, link.IFLA_XFRM_LINK, 6);
    try expectU32(topAttrs(&req), nl.IFLA_LINK, 6);

    // The kernel reports the device only inside the type's attributes.
    var k = KindMsg.init("xfrm");
    k.msg.attr(link.IFLA_XFRM_LINK, &nl.uint32Attr(9));
    k.msg.attr(link.IFLA_XFRM_IF_ID, &nl.uint32Attr(43));
    const parsed = k.finish();
    try testing.expectEqual(types.LinkType.xfrm, parsed.link_type);
    try testing.expectEqual(@as(i32, 9), parsed.parent_index);
    try testing.expectEqual(@as(u32, 43), parsed.xfrm_if_id);

    // Without an id only the kind is sent.
    var bare = named("zt_xfrm", .xfrm);
    req = try buildAdd(&bare);
    try testing.expect(infoData(&req) == null);
}

test "ipoib: all three attributes are always sent" {
    var attrs = named("zt_ib", .ipoib);
    try testing.expectError(error.InvalidArgument, buildAdd(&attrs));
    attrs.parent_index = 4;
    attrs.ipoib_pkey = 0x8001;
    attrs.ipoib_mode = .connected;
    attrs.ipoib_umcast = 1;
    var req = try buildAdd(&attrs);
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 3), countAttrs(d));
    try expectU16(d, link.IFLA_IPOIB_PKEY, 0x8001);
    try expectU16(d, link.IFLA_IPOIB_MODE, 1);
    try expectU16(d, link.IFLA_IPOIB_UMCAST, 1);
    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.ipoib, parsed.link_type);
    try expectFieldsEqual("ipoib_", &attrs, &parsed);

    var plain = named("zt_ib", .ipoib);
    plain.parent_index = 4;
    req = try buildAdd(&plain);
    try expectU16(infoData(&req).?, link.IFLA_IPOIB_MODE, 0);
}

test "bareudp: port and ethertype are big-endian, the source port is not" {
    var attrs = named("zt_bu", .bareudp);
    attrs.bareudp_port = 6635;
    attrs.bareudp_ethertype = 0x8847;
    var req = try buildAdd(&attrs);
    var d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 2), countAttrs(d));
    try expectBytes(d, link.IFLA_BAREUDP_PORT, &.{ 0x19, 0xeb });
    try expectBytes(d, link.IFLA_BAREUDP_ETHERTYPE, &.{ 0x88, 0x47 });

    attrs.bareudp_srcport_min = 1000;
    attrs.bareudp_multiproto = true;
    req = try buildAdd(&attrs);
    d = infoData(&req).?;
    try expectU16(d, link.IFLA_BAREUDP_SRCPORT_MIN, 1000);
    try expectBytes(d, link.IFLA_BAREUDP_MULTIPROTO_MODE, &.{});

    const parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.bareudp, parsed.link_type);
    try expectFieldsEqual("bareudp_", &attrs, &parsed);
}

test "hsr: slaves, interlink, version and protocol" {
    var attrs = named("zt_hsr", .hsr);
    attrs.hsr_slave1 = 4;
    attrs.hsr_slave2 = 5;
    attrs.hsr_interlink = 6;
    attrs.hsr_multicast_spec = 7;
    attrs.hsr_version = 1;
    attrs.hsr_protocol = .prp;
    var req = try buildAdd(&attrs);
    const d = infoData(&req).?;
    try testing.expectEqual(@as(usize, 6), countAttrs(d));
    try expectU32(d, link.IFLA_HSR_SLAVE1, 4);
    try expectU32(d, link.IFLA_HSR_SLAVE2, 5);
    try expectU32(d, link.IFLA_HSR_INTERLINK, 6);
    try expectU8(d, link.IFLA_HSR_MULTICAST_SPEC, 7);
    try expectU8(d, link.IFLA_HSR_VERSION, 1);
    try expectU8(d, link.IFLA_HSR_PROTOCOL, 1);

    var parsed = link.parseLinkMsg(payload(&req));
    try testing.expectEqual(types.LinkType.hsr, parsed.link_type);
    try expectFieldsEqual("hsr_", &attrs, &parsed);

    // What only the kernel reports.
    var k = KindMsg.init("hsr");
    k.msg.attr(link.IFLA_HSR_SUPERVISION_ADDR, &.{ 1, 0x15, 0x4e, 0, 1, 7 });
    k.msg.attr(link.IFLA_HSR_SEQ_NR, &nl.uint16Attr(900));
    parsed = k.finish();
    try testing.expectEqual(@as(?[6]u8, .{ 1, 0x15, 0x4e, 0, 1, 7 }), parsed.hsr_supervision_addr);
    try testing.expectEqual(@as(u16, 900), parsed.hsr_seq_nr);
    parsed.setName("zt_hsr");
    req = try buildAdd(&parsed);
    try testing.expect(infoData(&req) == null);
}

test "can: controller state" {
    var k = KindMsg.init("can");
    const bittiming = [8]u32{ 500000, 875, 125, 6, 7, 2, 1, 6 };
    k.msg.attr(link.IFLA_CAN_BITTIMING, std.mem.asBytes(&bittiming));
    var constants: [48]u8 = @splat(0);
    @memcpy(constants[0..7], "sja1000");
    const limits = [8]u32{ 1, 16, 1, 8, 4, 1, 64, 1 };
    @memcpy(constants[16..48], std.mem.asBytes(&limits));
    k.msg.attr(link.IFLA_CAN_BITTIMING_CONST, &constants);
    k.msg.attr(link.IFLA_CAN_CLOCK, &nl.uint32Attr(8000000));
    k.msg.attr(link.IFLA_CAN_STATE, &nl.uint32Attr(link.CAN_STATE_ERROR_PASSIVE));
    const mode = [2]u32{ 0xff, link.CAN_CTRLMODE_LISTENONLY | link.CAN_CTRLMODE_FD };
    k.msg.attr(link.IFLA_CAN_CTRLMODE, std.mem.asBytes(&mode));
    const berr = [2]u16{ 96, 130 };
    k.msg.attr(link.IFLA_CAN_BERR_COUNTER, std.mem.asBytes(&berr));
    k.msg.attr(link.IFLA_CAN_RESTART_MS, &nl.uint32Attr(100));
    const parsed = k.finish();

    try testing.expectEqual(types.LinkType.can, parsed.link_type);
    const can = parsed.can.?;
    try testing.expectEqual(@as(u32, 500000), can.bitrate);
    try testing.expectEqual(@as(u32, 875), can.sample_point);
    try testing.expectEqual(@as(u32, 125), can.time_quanta);
    try testing.expectEqual(@as(u32, 6), can.propagation_segment);
    try testing.expectEqual(@as(u32, 7), can.phase_segment1);
    try testing.expectEqual(@as(u32, 2), can.phase_segment2);
    try testing.expectEqual(@as(u32, 1), can.sync_jump_width);
    try testing.expectEqual(@as(u32, 6), can.bitrate_prescaler);
    try testing.expectEqualStrings("sja1000", can.getName());
    try testing.expectEqual(@as(u32, 1), can.time_segment1_min);
    try testing.expectEqual(@as(u32, 16), can.time_segment1_max);
    try testing.expectEqual(@as(u32, 1), can.time_segment2_min);
    try testing.expectEqual(@as(u32, 8), can.time_segment2_max);
    try testing.expectEqual(@as(u32, 4), can.sync_jump_width_max);
    try testing.expectEqual(@as(u32, 1), can.bitrate_prescaler_min);
    try testing.expectEqual(@as(u32, 64), can.bitrate_prescaler_max);
    try testing.expectEqual(@as(u32, 1), can.bitrate_prescaler_inc);
    try testing.expectEqual(@as(u32, 8000000), can.clock_frequency);
    try testing.expectEqual(@as(u32, 2), can.state);
    try testing.expectEqual(@as(u32, 0xff), can.mask);
    try testing.expectEqual(@as(u32, 0x22), can.flags);
    try testing.expectEqual(@as(u16, 96), can.tx_error);
    try testing.expectEqual(@as(u16, 130), can.rx_error);
    try testing.expectEqual(@as(u32, 100), can.restart_ms);

    // Truncated structures are ignored; a name filling its field is kept.
    var t = KindMsg.init("can");
    t.msg.attr(link.IFLA_CAN_BITTIMING, std.mem.asBytes(&bittiming)[0..31]);
    @memset(constants[0..16], 'n');
    t.msg.attr(link.IFLA_CAN_BITTIMING_CONST, &constants);
    t.msg.attr(link.IFLA_CAN_CTRLMODE, &.{ 1, 2, 3, 4 });
    t.msg.attr(link.IFLA_CAN_BERR_COUNTER, &.{ 1, 2, 3 });
    t.msg.attr(link.IFLA_CAN_CLOCK, &.{1});
    const cut = t.finish().can.?;
    try testing.expectEqual(@as(u32, 0), cut.bitrate);
    try testing.expectEqual(@as(usize, 16), cut.getName().len);
    try testing.expectEqual(@as(u32, 0), cut.mask);
    try testing.expectEqual(@as(u16, 0), cut.tx_error);
    try testing.expectEqual(@as(u32, 0), cut.clock_frequency);
}

test "tun kind reports disabled queues" {
    var k = KindMsg.init("tun");
    k.msg.attr(nl.IFLA_TUN_TYPE, &.{2});
    k.msg.attr(nl.IFLA_TUN_NUM_QUEUES, &nl.uint32Attr(3));
    k.msg.attr(nl.IFLA_TUN_NUM_DISABLED_QUEUES, &nl.uint32Attr(1));
    const parsed = k.finish();
    try testing.expectEqual(types.LinkType.tuntap, parsed.link_type);
    try testing.expectEqual(types.TuntapMode.tap, parsed.tuntap_mode);
    try testing.expectEqual(@as(u16, 3), parsed.tuntap_queues);
    try testing.expectEqual(@as(u32, 1), parsed.tuntap_disabled_queues);
}

test "linkTuntapAddQueues rejects arguments that cannot work" {
    var fds: [2]linux.fd_t = undefined;
    var attrs = LinkAttrs{ .link_type = .tuntap };
    try testing.expectError(error.InvalidArgument, link.linkTuntapAddQueues(&attrs, &fds));

    attrs.setName("zt_tapq");
    attrs.tuntap_flags = nl.IFF_MULTI_QUEUE | nl.IFF_NO_PI;
    try testing.expectError(error.InvalidArgument, link.linkTuntapAddQueues(&attrs, fds[0..0]));

    // A single-queue device cannot take more queues.
    attrs.tuntap_flags = nl.IFF_ONE_QUEUE;
    try testing.expectError(error.InvalidArgument, link.linkTuntapAddQueues(&attrs, &fds));
    attrs.tuntap_flags = 0;
    try testing.expectError(error.InvalidArgument, link.linkTuntapAddQueues(&attrs, &fds));
}

test "linkModify does not apply to TUN/TAP devices" {
    var sock: nl.NetlinkSocket = undefined;
    const attrs = named("zt_tap", .tuntap);
    try testing.expectError(error.InvalidArgument, link.linkModify(&sock, &attrs));
}

test "lookups reject names and indexes that cannot exist without asking the kernel" {
    var sock: nl.NetlinkSocket = undefined;
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, ""));
    const long: [types.alt_name_size]u8 = @splat('n');
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, &long));
    try testing.expectError(error.LinkNotFound, link.linkByIndex(&sock, 0));
    try testing.expectError(error.LinkNotFound, link.linkByIndex(&sock, -3));
}

// =============================================================================
// Unit tests - SR-IOV virtual functions
// =============================================================================

fn vfEntry(m: *Msg, vf: u32, with_stats: bool) void {
    const entry = m.begin(link.IFLA_VF_INFO | nl.NLA_F_NESTED);

    var mac: [36]u8 = @splat(0);
    @memcpy(mac[0..4], &nl.uint32Attr(vf));
    @memcpy(mac[4..10], &[6]u8{ 2, 0, 0, 0, 0x10, @intCast(vf) });
    m.attr(link.IFLA_VF_MAC, &mac);

    const vlan = [3]u32{ vf, 100 + vf, 3 };
    m.attr(link.IFLA_VF_VLAN, std.mem.asBytes(&vlan));
    const tx_rate = [2]u32{ vf, 1000 };
    m.attr(link.IFLA_VF_TX_RATE, std.mem.asBytes(&tx_rate));
    const spoofchk = [2]u32{ vf, 1 };
    m.attr(link.IFLA_VF_SPOOFCHK, std.mem.asBytes(&spoofchk));
    const state = [2]u32{ vf, link.IFLA_VF_LINK_STATE_ENABLE };
    m.attr(link.IFLA_VF_LINK_STATE, std.mem.asBytes(&state));
    // Minimum first, then maximum.
    const rate = [3]u32{ vf, 10, 900 };
    m.attr(link.IFLA_VF_RATE, std.mem.asBytes(&rate));
    const rss = [2]u32{ vf, 0xffffffff };
    m.attr(link.IFLA_VF_RSS_QUERY_EN, std.mem.asBytes(&rss));
    const trust = [2]u32{ vf, 1 };
    m.attr(link.IFLA_VF_TRUST, std.mem.asBytes(&trust));

    const list = m.begin(link.IFLA_VF_VLAN_LIST | nl.NLA_F_NESTED);
    var info: [16]u8 = @splat(0);
    @memcpy(info[0..12], std.mem.asBytes(&vlan));
    info[12] = 0x88;
    info[13] = 0xa8;
    m.attr(link.IFLA_VF_VLAN_INFO, &info);
    m.end(list);

    if (with_stats) {
        const stats = m.begin(link.IFLA_VF_STATS | nl.NLA_F_NESTED);
        const counters = [_]struct { u16, u64 }{
            .{ link.IFLA_VF_STATS_RX_PACKETS, 1 },
            .{ link.IFLA_VF_STATS_TX_PACKETS, 2 },
            .{ link.IFLA_VF_STATS_RX_BYTES, 3 },
            .{ link.IFLA_VF_STATS_TX_BYTES, 4 },
            .{ link.IFLA_VF_STATS_BROADCAST, 5 },
            .{ link.IFLA_VF_STATS_MULTICAST, 6 },
            .{ link.IFLA_VF_STATS_RX_DROPPED, 7 },
            .{ link.IFLA_VF_STATS_TX_DROPPED, 1 << 40 },
        };
        for (counters) |c| m.attr(c[0], std.mem.asBytes(&c[1]));
        m.end(stats);
    }
    m.end(entry);
}

test "virtual function list" {
    var m = Msg.init(.{ .family = nl.FAMILY_ALL, .index = 2 });
    m.attr(nl.IFLA_IFNAME, "eth0\x00");
    m.attr(nl.IFLA_NUM_VF, &nl.uint32Attr(3));
    const list = m.begin(nl.IFLA_VFINFO_LIST | nl.NLA_F_NESTED);
    vfEntry(&m, 0, true);
    vfEntry(&m, 1, false);
    vfEntry(&m, 2, true);
    m.end(list);

    try testing.expectEqual(@as(u32, 3), link.parseLinkMsg(m.bytes()).num_vf);

    var vfs: [4]types.VfInfo = undefined;
    try testing.expectEqual(@as(usize, 3), link.parseLinkVfs(m.bytes(), &vfs));

    const vf = vfs[2];
    try testing.expectEqual(@as(u32, 2), vf.id);
    try testing.expectEqual([6]u8{ 2, 0, 0, 0, 0x10, 2 }, vf.mac);
    try testing.expectEqual(@as(u32, 102), vf.vlan);
    try testing.expectEqual(@as(u32, 3), vf.qos);
    try testing.expectEqual(@as(u16, 0x88a8), vf.vlan_proto);
    try testing.expectEqual(@as(u32, 1000), vf.tx_rate);
    try testing.expect(vf.spoofchk);
    try testing.expectEqual(@as(u32, 1), vf.link_state);
    try testing.expectEqual(@as(u32, 10), vf.min_tx_rate);
    try testing.expectEqual(@as(u32, 900), vf.max_tx_rate);
    // "Unknown" (-1) is not "on".
    try testing.expect(!vf.rss_query);
    try testing.expect(vf.trust);
    try testing.expectEqual(@as(u64, 1), vf.rx_packets);
    try testing.expectEqual(@as(u64, 2), vf.tx_packets);
    try testing.expectEqual(@as(u64, 3), vf.rx_bytes);
    try testing.expectEqual(@as(u64, 4), vf.tx_bytes);
    try testing.expectEqual(@as(u64, 5), vf.broadcast);
    try testing.expectEqual(@as(u64, 6), vf.multicast);
    try testing.expectEqual(@as(u64, 7), vf.rx_dropped);
    try testing.expectEqual(@as(u64, 1 << 40), vf.tx_dropped);

    try testing.expectEqual(@as(u32, 1), vfs[1].id);
    try testing.expectEqual(@as(u64, 0), vfs[1].rx_packets);

    // A buffer that is too small still learns how many there are.
    var one: [1]types.VfInfo = undefined;
    try testing.expectEqual(@as(usize, 3), link.parseLinkVfs(m.bytes(), &one));
    try testing.expectEqual(@as(u32, 0), one[0].id);
    try testing.expectEqual(@as(usize, 3), link.parseLinkVfs(m.bytes(), &.{}));
}

test "virtual functions: missing list, foreign entries and truncated structures" {
    var none = Msg.init(.{ .family = nl.FAMILY_ALL });
    none.attr(nl.IFLA_IFNAME, "eth0\x00");
    var vfs: [2]types.VfInfo = undefined;
    try testing.expectEqual(@as(usize, 0), link.parseLinkVfs(none.bytes(), &vfs));
    try testing.expectEqual(@as(usize, 0), link.parseLinkVfs(&.{ 1, 2, 3 }, &vfs));

    var m = Msg.init(.{ .family = nl.FAMILY_ALL });
    const list = m.begin(nl.IFLA_VFINFO_LIST | nl.NLA_F_NESTED);
    // Not a VF entry.
    m.attr(9, &.{ 1, 2, 3, 4 });
    const entry = m.begin(link.IFLA_VF_INFO | nl.NLA_F_NESTED);
    m.attr(link.IFLA_VF_MAC, &.{ 1, 0, 0, 0, 2, 2, 2 });
    m.attr(link.IFLA_VF_VLAN, &.{ 1, 0, 0, 0, 5, 0, 0, 0 });
    m.attr(link.IFLA_VF_RATE, &.{ 1, 0, 0, 0 });
    m.attr(link.IFLA_VF_TRUST, &.{ 1, 0, 0, 0, 1 });
    const vlans = m.begin(link.IFLA_VF_VLAN_LIST | nl.NLA_F_NESTED);
    m.attr(link.IFLA_VF_VLAN_INFO, &.{ 1, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0x81 });
    m.end(vlans);
    const stats = m.begin(link.IFLA_VF_STATS | nl.NLA_F_NESTED);
    m.attr(link.IFLA_VF_STATS_RX_BYTES, &.{ 1, 2, 3, 4 });
    m.end(stats);
    m.end(entry);
    m.end(list);

    try testing.expectEqual(@as(usize, 1), link.parseLinkVfs(m.bytes(), &vfs));
    // Nothing usable was reported: the entry keeps its position and defaults.
    try testing.expectEqual(types.VfInfo{}, vfs[0]);
}

// =============================================================================
// Unit tests - robustness
// =============================================================================

// A message with every kind of attribute this library decodes for `kind`.
fn busyMessage(kind: []const u8, m: *Msg) void {
    m.* = Msg.init(.{ .family = nl.FAMILY_ALL, .type_ = nl.ARPHRD_ETHER, .index = 3, .flags = nl.IFF_UP });
    m.attr(nl.IFLA_IFNAME, "zt_busy\x00");
    m.attr(nl.IFLA_MTU, &nl.uint32Attr(1500));
    m.attr(nl.IFLA_ADDRESS, &.{ 2, 0, 0, 0, 0, 1 });
    const stats: [23]u64 = @splat(7);
    m.attr(nl.IFLA_STATS64, std.mem.asBytes(&stats));
    const props = m.begin(link.IFLA_PROP_LIST | nl.NLA_F_NESTED);
    m.attr(nl.IFLA_ALT_IFNAME, "zt_busy_alternative\x00");
    m.end(props);
    const vf_list = m.begin(nl.IFLA_VFINFO_LIST | nl.NLA_F_NESTED);
    vfEntry(m, 0, true);
    m.end(vf_list);

    const info = m.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
    var kind_z: [32]u8 = @splat(0);
    @memcpy(kind_z[0..kind.len], kind);
    m.attr(nl.IFLA_INFO_KIND, kind_z[0 .. kind.len + 1]);
    const data = m.begin(nl.IFLA_INFO_DATA | nl.NLA_F_NESTED);
    // Attribute types 1..40 with assorted payloads, some of them nested, so
    // every decoder sees both well-formed and odd input.
    var t: u16 = 1;
    while (t <= 40) : (t += 1) {
        switch (t % 5) {
            0 => m.attr(t, &.{}),
            1 => m.attr(t, &.{0x7f}),
            2 => m.attr(t, &.{ 1, 2, 3, 4 }),
            3 => m.attr(t, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }),
            else => {
                const nest = m.begin(t | nl.NLA_F_NESTED);
                m.attr(1, &.{ 9, 9, 9, 9, 9, 9, 9, 9 });
                m.attr(2, &.{ 1, 2, 3 });
                m.end(nest);
            },
        }
    }
    m.end(data);
    m.attr(nl.IFLA_INFO_SLAVE_KIND, "bond\x00");
    const slave = m.begin(nl.IFLA_INFO_SLAVE_DATA | nl.NLA_F_NESTED);
    m.attr(link.IFLA_BOND_SLAVE_STATE, &.{1});
    m.attr(link.IFLA_BOND_SLAVE_PERM_HWADDR, &.{ 2, 0, 0, 0, 0, 1 });
    m.end(slave);
    m.end(info);
}

const all_kinds = [_][]const u8{
    "dummy",   "bridge", "bond", "vlan",   "veth",   "macvlan", "macvtap", "ipvlan",  "ipvtap", "vxlan",
    "geneve",  "gretap", "gre",  "ip6gre", "erspan", "ipip",    "ip6tnl",  "sit",     "vti",    "vti6",
    "vrf",     "netkit", "tun",  "gtp",    "xfrm",   "ipoib",   "can",     "bareudp", "hsr",    "wireguard",
    "unknown",
};

test "truncating a message anywhere never breaks the decoders" {
    var m: Msg = undefined;
    for (all_kinds) |kind| {
        busyMessage(kind, &m);
        const full = m.bytes();
        var vfs: [2]types.VfInfo = undefined;
        for (0..full.len + 1) |len| {
            const a = link.parseLinkMsg(full[0..len]);
            try testing.expect(a.name_len < a.name.len);
            try testing.expect(a.alt_names_len <= types.max_alt_names);
            try testing.expect(a.vlan_egress_qos_len <= types.max_vlan_qos);
            try testing.expect(a.bond_arp_ip_targets_len <= types.max_bond_arp_targets);
            try testing.expect(a.macvlan_mac_addrs_len <= types.max_macvlan_mac_addrs);
            try testing.expect(link.parseLinkVfs(full[0..len], &vfs) <= 1);
        }
        // The complete message decodes its frame whatever the kind.
        const a = link.parseLinkMsg(full);
        try testing.expectEqualStrings("zt_busy", a.getName());
        try testing.expectEqualStrings("zt_busy_alternative", a.getAltName(0));
        try testing.expect(a.bond_slave != null);
        try testing.expectEqual(@as(u64, 7), a.statistics.?.rx_packets);
    }
}

test "corrupt attribute lengths stop the decoders cleanly" {
    var m: Msg = undefined;
    busyMessage("bond", &m);
    var copy: [4096]u8 = undefined;
    const full = m.bytes();
    // Overwrite every position an attribute header can start at, in turn,
    // with lengths that are too small or reach past the end of the message.
    var off: usize = @sizeOf(nl.IfInfoMsg);
    while (off + 4 <= full.len) : (off += 4) {
        for ([_]u16{ 0, 1, 3, 0xffff, @intCast(full.len) }) |bad| {
            @memcpy(copy[0..full.len], full);
            @memcpy(copy[off..][0..2], &nl.uint16Attr(bad));
            const a = link.parseLinkMsg(copy[0..full.len]);
            try testing.expect(a.name_len < a.name.len);
            var vfs: [2]types.VfInfo = undefined;
            _ = link.parseLinkVfs(copy[0..full.len], &vfs);
        }
    }
}

test "what the decoders report can be sent back unchanged" {
    // Decoded attributes are valid input for a request of the same kind.
    var bridge = fullBridge();
    var req = try buildAdd(&bridge);
    var parsed = link.parseLinkMsg(payload(&req));
    var again = try buildAdd(&parsed);
    try testing.expectEqualSlices(u8, payload(&req), payload(&again));

    var bond = fullBond();
    req = try buildAdd(&bond);
    parsed = link.parseLinkMsg(payload(&req));
    again = try buildAdd(&parsed);
    try testing.expectEqualSlices(u8, payload(&req), payload(&again));

    var vxlan = fullVxlan();
    req = try buildAdd(&vxlan);
    parsed = link.parseLinkMsg(payload(&req));
    again = try buildAdd(&parsed);
    try testing.expectEqualSlices(u8, payload(&req), payload(&again));
}

// =============================================================================
// Integration tests (require root; run in a throwaway VM or namespace)
// =============================================================================

const ENOENT = 2;
const EOPNOTSUPP = 95;

fn openRoute() !nl.NetlinkSocket {
    return nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
}

// Create a link; a kernel without the link type skips the test.
fn addOrSkip(sock: *nl.NetlinkSocket, attrs: *const LinkAttrs) !void {
    link.linkAdd(sock, attrs) catch |err| {
        if (err == error.NetlinkError and (sock.last_errno == ENOENT or sock.last_errno == EOPNOTSUPP)) {
            return error.SkipZigTest;
        }
        std.debug.print("adding {s} ({s}): {s}, errno {d}\n", .{ attrs.getName(), link.kindName(attrs), @errorName(err), sock.last_errno });
        return err;
    };
}

fn delByName(sock: *nl.NetlinkSocket, name: []const u8) void {
    const found = link.linkByName(sock, name) catch return;
    link.linkDel(sock, found.index) catch {};
}

fn addDummy(sock: *nl.NetlinkSocket, name: []const u8) !LinkAttrs {
    const attrs = named(name, .dummy);
    try addOrSkip(sock, &attrs);
    return link.linkByName(sock, name);
}

// Create `attrs`, read it back, and delete it when `keep` is false.
fn addAndGet(sock: *nl.NetlinkSocket, attrs: *const LinkAttrs) !LinkAttrs {
    try addOrSkip(sock, attrs);
    errdefer delByName(sock, attrs.getName());
    const got = try link.linkByName(sock, attrs.getName());
    try testing.expectEqualStrings(attrs.getName(), got.getName());
    try testing.expectEqual(attrs.link_type, got.link_type);
    try testing.expectEqualStrings(link.kindName(attrs), got.getKind());
    return got;
}

test "integration: dummy with generic attributes" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_gen0", .dummy);
    attrs.index = 4242;
    attrs.flags = nl.IFF_UP;
    attrs.mtu = 1400;
    attrs.tx_qlen = 100;
    attrs.hardware_addr = .{ 2, 0, 0, 0x7a, 0x74, 1 };
    attrs.gso_max_segs = 32;
    attrs.gso_max_size = 32768;
    attrs.gro_max_size = 16384;
    attrs.gso_ipv4_max_size = 30000;
    attrs.gro_ipv4_max_size = 20000;
    attrs.group = 77;
    try attrs.setAlias("zt alias one");
    defer delByName(&sock, "zt_gen0");
    const got = try addAndGet(&sock, &attrs);

    try testing.expectEqual(@as(i32, 4242), got.index);
    try testing.expect(got.isUp());
    try testing.expectEqual(@as(u32, 1400), got.mtu);
    try testing.expectEqual(@as(i32, 100), got.tx_qlen);
    try testing.expectEqual(attrs.hardware_addr, got.hardware_addr);
    try testing.expectEqual(@as(u32, 32), got.gso_max_segs);
    try testing.expectEqual(@as(u32, 32768), got.gso_max_size);
    try testing.expectEqual(@as(u32, 16384), got.gro_max_size);
    try testing.expectEqual(@as(u32, 30000), got.gso_ipv4_max_size);
    try testing.expectEqual(@as(u32, 20000), got.gro_ipv4_max_size);
    try testing.expectEqual(@as(u32, 77), got.group);
    try testing.expectEqualStrings("zt alias one", got.getAlias());
    try testing.expectEqualStrings("ether", got.getEncapType());
    try testing.expectEqual(@as(i32, 0), got.master_index);
    try testing.expect(got.tso_max_size > 0);
    try testing.expect(got.statistics != null);

    // The same link by its other handles.
    try testing.expectEqualStrings("zt_gen0", (try link.linkByIndex(&sock, 4242)).getName());
    try testing.expectEqual(@as(i32, 4242), (try link.linkByAlias(&sock, "zt alias one")).index);
    try testing.expectError(error.LinkNotFound, link.linkByAlias(&sock, "zt no such alias"));
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, "zt_missing"));
    try testing.expectError(error.LinkNotFound, link.linkByIndex(&sock, 2147480000));

    // A second link with the same name is refused.
    try testing.expectError(error.NetlinkError, link.linkAdd(&sock, &named("zt_gen0", .dummy)));
    try testing.expectEqual(@as(u32, 17), sock.last_errno);

    // It is part of the full list.
    const all = try link.linkList(&sock, testing.allocator);
    defer testing.allocator.free(all);
    var seen = false;
    for (all) |l| {
        if (l.index == 4242) {
            seen = true;
            try testing.expectEqualStrings("dummy", l.getKind());
        }
    }
    try testing.expect(seen);

    // A dummy has no virtual functions.
    const vfs = try link.linkVfList(&sock, testing.allocator, 4242);
    defer testing.allocator.free(vfs);
    try testing.expectEqual(@as(usize, 0), vfs.len);
}

test "integration: linkModify changes an existing link" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_mod0", .dummy);
    defer delByName(&sock, "zt_mod0");
    _ = try addAndGet(&sock, &attrs);

    attrs.mtu = 1300;
    attrs.tx_qlen = 55;
    attrs.group = 9;
    attrs.flags = nl.IFF_UP;
    try link.linkModify(&sock, &attrs);
    const got = try link.linkByName(&sock, "zt_mod0");
    try testing.expectEqual(@as(u32, 1300), got.mtu);
    try testing.expectEqual(@as(i32, 55), got.tx_qlen);
    try testing.expectEqual(@as(u32, 9), got.group);
    try testing.expect(got.isUp());

    // Modifying does not create.
    const missing = named("zt_mod_none", .dummy);
    try testing.expectError(error.NetlinkError, link.linkModify(&sock, &missing));
    try testing.expectEqual(@as(u32, 19), sock.last_errno);
}

test "integration: lookup by alternative name" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_alt0");
    const dev = try addDummy(&sock, "zt_alt0");

    const alt_name = "zt_an_alternative_name_longer_than_ifnamsiz";
    const RTM_NEWLINKPROP = 108;
    var req = nl.NetlinkRequest.init(RTM_NEWLINKPROP, nl.NLM_F_ACK | nl.NLM_F_CREATE | nl.NLM_F_EXCL);
    var m = Msg.init(.{ .family = nl.FAMILY_ALL, .index = dev.index });
    const props = m.begin(link.IFLA_PROP_LIST | nl.NLA_F_NESTED);
    m.attr(nl.IFLA_ALT_IFNAME, alt_name ++ "\x00");
    m.attr(nl.IFLA_ALT_IFNAME, "zt_alt0_b\x00");
    m.end(props);
    req.addData(m.bytes());
    const res = try req.executeAlloc(&sock, testing.allocator);
    for (res) |item| testing.allocator.free(item);
    testing.allocator.free(res);

    const by_long = try link.linkByName(&sock, alt_name);
    try testing.expectEqual(dev.index, by_long.index);
    try testing.expectEqualStrings("zt_alt0", by_long.getName());
    try testing.expectEqual(@as(u8, 2), by_long.alt_names_len);
    try testing.expect(by_long.hasAltName(alt_name));
    try testing.expect(by_long.hasAltName("zt_alt0_b"));
    // A short alternative name is found like an interface name.
    try testing.expectEqual(dev.index, (try link.linkByName(&sock, "zt_alt0_b")).index);
}

test "integration: bridge options" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = fullBridge();
    attrs.setName("zt_br0");
    // Netfilter hooks need a module of their own; leave them alone.
    attrs.bridge_nf_call_iptables = null;
    attrs.bridge_nf_call_ip6tables = null;
    attrs.bridge_nf_call_arptables = null;
    defer delByName(&sock, "zt_br0");
    var got = try addAndGet(&sock, &attrs);
    attrs.bridge_nf_call_iptables = got.bridge_nf_call_iptables;
    attrs.bridge_nf_call_ip6tables = got.bridge_nf_call_ip6tables;
    attrs.bridge_nf_call_arptables = got.bridge_nf_call_arptables;
    try expectFieldsEqual("bridge_", &attrs, &got);

    // Options change on an existing bridge.
    var change = named("zt_br0", .bridge);
    change.bridge_hello_time = 300;
    change.bridge_vlan_filtering = false;
    change.bridge_mcast_snooping = true;
    try link.linkModify(&sock, &change);
    got = try link.linkByName(&sock, "zt_br0");
    try testing.expectEqual(@as(?u32, 300), got.bridge_hello_time);
    try testing.expectEqual(@as(?bool, false), got.bridge_vlan_filtering);
    try testing.expectEqual(@as(?bool, true), got.bridge_mcast_snooping);
    try testing.expectEqual(@as(?u32, 2000), got.bridge_max_age);

    // A port names its master.
    var port = named("zt_br0p", .dummy);
    port.master_index = got.index;
    defer delByName(&sock, "zt_br0p");
    const p = try addAndGet(&sock, &port);
    try testing.expectEqual(got.index, p.master_index);
    try testing.expectEqualStrings("bridge", p.getSlaveKind());
}

test "integration: vlan with priority maps" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_vlp");
    const parent = try addDummy(&sock, "zt_vlp");

    var attrs = named("zt_vl0", .vlan);
    attrs.parent_index = parent.index;
    attrs.vlan_id = 900;
    attrs.vlan_proto = 0x88a8;
    attrs.vlan_flags = types.VLAN_FLAG_REORDER_HDR | types.VLAN_FLAG_LOOSE_BINDING;
    attrs.vlan_flags_mask = types.VLAN_FLAG_REORDER_HDR | types.VLAN_FLAG_LOOSE_BINDING;
    try attrs.setVlanIngressQos(&.{ .{ .from = 1, .to = 3 }, .{ .from = 6, .to = 2 } });
    try attrs.setVlanEgressQos(&.{ .{ .from = 3, .to = 1 }, .{ .from = 5, .to = 7 } });
    defer delByName(&sock, "zt_vl0");
    const got = try addAndGet(&sock, &attrs);

    try testing.expectEqual(parent.index, got.parent_index);
    try testing.expectEqual(@as(u16, 900), got.vlan_id);
    try testing.expectEqual(@as(u16, 0x88a8), got.vlan_proto);
    try testing.expectEqual(attrs.vlan_flags, got.vlan_flags);
    try testing.expectEqualSlices(types.VlanQosMapping, attrs.getVlanIngressQos(), got.getVlanIngressQos());
    try testing.expectEqualSlices(types.VlanQosMapping, attrs.getVlanEgressQos(), got.getVlanEgressQos());
}

test "integration: veth peer attributes" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var peer = types.PeerAttrs{};
    peer.setName("zt_ve0p");
    peer.hardware_addr = .{ 2, 0, 0, 0x7a, 0x74, 2 };
    peer.mtu = 1280;
    peer.tx_qlen = 200;
    peer.num_tx_queues = 2;
    peer.num_rx_queues = 3;
    peer.up = true;

    var attrs = named("zt_ve0", .veth);
    attrs.hardware_addr = .{ 2, 0, 0, 0x7a, 0x74, 1 };
    attrs.mtu = 1400;
    attrs.tx_qlen = 500;
    attrs.num_tx_queues = 4;
    attrs.num_rx_queues = 4;
    attrs.peer = peer;
    defer delByName(&sock, "zt_ve0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(u32, 1400), got.mtu);
    try testing.expectEqual(@as(i32, 500), got.tx_qlen);
    try testing.expectEqual(@as(u32, 4), got.num_tx_queues);
    try testing.expectEqual(@as(u32, 4), got.num_rx_queues);
    try testing.expectEqual(attrs.hardware_addr, got.hardware_addr);

    const p = try link.linkByName(&sock, "zt_ve0p");
    try testing.expectEqual(types.LinkType.veth, p.link_type);
    try testing.expectEqual(got.index, p.parent_index);
    try testing.expectEqual(p.index, got.parent_index);
    try testing.expectEqual(peer.hardware_addr, p.hardware_addr);
    try testing.expectEqual(@as(u32, 1280), p.mtu);
    try testing.expectEqual(@as(i32, 200), p.tx_qlen);
    try testing.expectEqual(@as(u32, 2), p.num_tx_queues);
    try testing.expectEqual(@as(u32, 3), p.num_rx_queues);
    try testing.expect(p.isUp());
    try testing.expect(!got.isUp());
}

test "integration: veth peer inherits the primary's settings" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_ve1", .veth);
    attrs.mtu = 1350;
    attrs.tx_qlen = 0;
    attrs.num_tx_queues = 2;
    attrs.num_rx_queues = 2;
    defer delByName(&sock, "zt_ve1");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(i32, 0), got.tx_qlen);

    // The kernel named the peer; it is the link this one points at.
    const p = try link.linkByIndex(&sock, got.parent_index);
    try testing.expectEqual(types.LinkType.veth, p.link_type);
    try testing.expectEqual(@as(u32, 1350), p.mtu);
    try testing.expectEqual(@as(i32, 0), p.tx_qlen);
    try testing.expectEqual(@as(u32, 2), p.num_tx_queues);
    try testing.expectEqual(@as(u32, 2), p.num_rx_queues);
}

test "integration: veth peer in another network namespace" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    // A child process holds a fresh network namespace open.
    var ready: [2]i32 = undefined;
    try testing.expectEqual(@as(usize, 0), linux.pipe2(&ready, .{}));
    const fork_rc = linux.fork();
    try testing.expect(linux.errno(fork_rc) == .SUCCESS);
    if (fork_rc == 0) {
        const ok = linux.errno(linux.unshare(linux.CLONE.NEWNET)) == .SUCCESS;
        _ = linux.write(ready[1], if (ok) "y" else "n", 1);
        while (true) _ = linux.pause();
    }
    const child: linux.pid_t = @intCast(fork_rc);
    defer {
        var status: i32 = 0;
        _ = linux.kill(child, linux.SIG.KILL);
        _ = linux.waitpid(child, &status, 0);
        _ = linux.close(ready[0]);
    }
    _ = linux.close(ready[1]);
    var answer: [1]u8 = .{0};
    try testing.expectEqual(@as(usize, 1), linux.read(ready[0], &answer, 1));
    try testing.expectEqual(@as(u8, 'y'), answer[0]);

    var peer = types.PeerAttrs{};
    peer.setName("zt_ve2p");
    peer.namespace = .{ .pid = @intCast(child) };
    var attrs = named("zt_ve2", .veth);
    attrs.peer = peer;
    defer delByName(&sock, "zt_ve2");
    const got = try addAndGet(&sock, &attrs);

    // A peer in another namespace cannot be brought up from here.
    var up_peer = attrs;
    up_peer.setName("zt_ve2u");
    up_peer.peer.?.up = true;
    try testing.expectError(error.InvalidArgument, link.linkAdd(&sock, &up_peer));
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, "zt_ve2u"));

    // The peer is not here, and the kernel says where it went.
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, "zt_ve2p"));
    try testing.expect(got.net_ns_id >= 0);
    try testing.expect(got.parent_index > 0);

    // The same through a namespace file descriptor.
    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/proc/{d}/ns/net\x00", .{child});
    const fd_rc = linux.open(@ptrCast(path.ptr), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    try testing.expect(linux.errno(fd_rc) == .SUCCESS);
    const ns_fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(ns_fd);

    var moved = named("zt_ve3", .dummy);
    moved.namespace = .{ .fd = ns_fd };
    try addOrSkip(&sock, &moved);
    // Created straight into the other namespace.
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, "zt_ve3"));
}

test "integration: macvlan modes" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_mvp");
    const parent = try addDummy(&sock, "zt_mvp");

    for ([_]types.MacvlanMode{ .private, .vepa, .bridge, .passthru }) |mode| {
        var attrs = named("zt_mv0", .macvlan);
        attrs.parent_index = parent.index;
        attrs.macvlan_mode = mode;
        if (mode == .passthru) attrs.macvlan_flags = types.MACVLAN_FLAG_NOPROMISC;
        const got = addAndGet(&sock, &attrs) catch |err| {
            delByName(&sock, "zt_mv0");
            return err;
        };
        delByName(&sock, "zt_mv0");
        try testing.expectEqual(mode, got.macvlan_mode);
        try testing.expectEqual(parent.index, got.parent_index);
        if (mode == .passthru) try testing.expectEqual(@as(?u16, types.MACVLAN_FLAG_NOPROMISC), got.macvlan_flags);
    }

    // Without a mode the kernel picks VEPA.
    var plain = named("zt_mv0", .macvlan);
    plain.parent_index = parent.index;
    defer delByName(&sock, "zt_mv0");
    const got = try addAndGet(&sock, &plain);
    try testing.expectEqual(types.MacvlanMode.vepa, got.macvlan_mode);
}

test "integration: macvlan source mode with addresses and broadcast queue" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_mvsp");
    const parent = try addDummy(&sock, "zt_mvsp");

    var attrs = named("zt_mvs", .macvlan);
    attrs.parent_index = parent.index;
    attrs.macvlan_mode = .source;
    attrs.macvlan_bc_queue_len = 500;
    try attrs.setMacvlanMacAddrs(&.{ .{ 2, 0, 0, 0, 9, 1 }, .{ 2, 0, 0, 0, 9, 2 } });
    defer delByName(&sock, "zt_mvs");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(types.MacvlanMode.source, got.macvlan_mode);
    try testing.expectEqual(@as(u32, 500), got.macvlan_bc_queue_len);
    try testing.expectEqual(@as(u32, 500), got.macvlan_bc_queue_len_used);
    try testing.expectEqual(@as(u32, 2), got.macvlan_mac_addr_count);
    const macs = got.getMacvlanMacAddrs();
    try testing.expectEqual(@as(usize, 2), macs.len);
    var seen: [2]bool = .{ false, false };
    for (macs) |mac| {
        try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0, 9 }, mac[0..5]);
        seen[mac[5] - 1] = true;
    }
    try testing.expect(seen[0] and seen[1]);
}

test "integration: macvtap" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_mtp");
    const parent = try addDummy(&sock, "zt_mtp");

    var attrs = named("zt_mt0", .macvtap);
    attrs.parent_index = parent.index;
    attrs.macvlan_mode = .bridge;
    defer delByName(&sock, "zt_mt0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(types.MacvlanMode.bridge, got.macvlan_mode);
}

test "integration: ipvlan modes and flags" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_ivp");
    const parent = try addDummy(&sock, "zt_ivp");

    const cases = [_]struct { ?types.IpvlanMode, ?types.IpvlanFlag }{
        .{ .l2, .bridge },
        .{ .l2, .private },
        .{ .l2, .vepa },
        .{ .l3, .bridge },
        .{ .l3, null },
        .{ null, null },
    };
    for (cases) |case| {
        var attrs = named("zt_iv0", .ipvlan);
        attrs.parent_index = parent.index;
        attrs.ipvlan_mode = case[0];
        attrs.ipvlan_flag = case[1];
        const got = addAndGet(&sock, &attrs) catch |err| {
            delByName(&sock, "zt_iv0");
            return err;
        };
        delByName(&sock, "zt_iv0");
        // The kernel's defaults are L3 and bridge.
        try testing.expectEqual(@as(?types.IpvlanMode, case[0] orelse .l3), got.ipvlan_mode);
        try testing.expectEqual(@as(?types.IpvlanFlag, case[1] orelse .bridge), got.ipvlan_flag);
        try testing.expectEqual(parent.index, got.parent_index);
    }

    // No parent, no request.
    const orphan = named("zt_iv0", .ipvlan);
    try testing.expectError(error.InvalidArgument, link.linkAdd(&sock, &orphan));
}

test "integration: ipvtap" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_itp");
    const parent = try addDummy(&sock, "zt_itp");

    var attrs = named("zt_it0", .ipvtap);
    attrs.parent_index = parent.index;
    attrs.ipvlan_mode = .l2;
    attrs.ipvlan_flag = .vepa;
    defer delByName(&sock, "zt_it0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(?types.IpvlanMode, .l2), got.ipvlan_mode);
    try testing.expectEqual(@as(?types.IpvlanFlag, .vepa), got.ipvlan_flag);
}

test "integration: bond active-backup with MII monitoring, slaves and modification" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_bo0", .bond);
    attrs.bond_mode = .active_backup;
    attrs.bond_miimon = 100;
    attrs.bond_up_delay = 200;
    attrs.bond_down_delay = 300;
    attrs.bond_peer_notif_delay = 400;
    attrs.bond_use_carrier = 1;
    attrs.bond_primary_reselect = .better;
    attrs.bond_fail_over_mac = .active;
    attrs.bond_resend_igmp = 5;
    attrs.bond_num_peer_notif = 6;
    attrs.bond_all_slaves_active = 1;
    attrs.bond_min_links = 1;
    defer delByName(&sock, "zt_bo0");
    var got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(?types.BondMode, .active_backup), got.bond_mode);
    try testing.expectEqual(@as(?u32, 100), got.bond_miimon);
    try testing.expectEqual(@as(?u32, 200), got.bond_up_delay);
    try testing.expectEqual(@as(?u32, 300), got.bond_down_delay);
    try testing.expectEqual(@as(?u32, 400), got.bond_peer_notif_delay);
    try testing.expectEqual(@as(?types.BondPrimaryReselect, .better), got.bond_primary_reselect);
    try testing.expectEqual(@as(?types.BondFailOverMac, .active), got.bond_fail_over_mac);
    try testing.expectEqual(@as(?u32, 5), got.bond_resend_igmp);
    try testing.expectEqual(@as(?u8, 6), got.bond_num_peer_notif);
    try testing.expectEqual(@as(?u8, 1), got.bond_all_slaves_active);
    try testing.expectEqual(@as(?u32, 1), got.bond_min_links);
    try testing.expect(got.bond_ad_info == null);

    // Slaves join at creation and report their state.
    var s1 = named("zt_bo0a", .dummy);
    s1.master_index = got.index;
    s1.hardware_addr = .{ 2, 0, 0, 0x7a, 0x74, 0x31 };
    defer delByName(&sock, "zt_bo0a");
    const slave1 = try addAndGet(&sock, &s1);
    var s2 = named("zt_bo0b", .dummy);
    s2.master_index = got.index;
    defer delByName(&sock, "zt_bo0b");
    const slave2 = try addAndGet(&sock, &s2);

    try testing.expectEqual(got.index, slave1.master_index);
    try testing.expectEqualStrings("bond", slave1.getSlaveKind());
    const info = slave1.bond_slave.?;
    try testing.expectEqual(@as(?[6]u8, .{ 2, 0, 0, 0x7a, 0x74, 0x31 }), info.perm_hardware_addr);
    try testing.expectEqual(@as(u16, 0), info.queue_id);
    try testing.expect(slave2.bond_slave != null);

    // The primary slave is set on the existing bond.
    var change = named("zt_bo0", .bond);
    change.bond_primary = @intCast(slave2.index);
    change.bond_miimon = 200;
    change.bond_up_delay = 400;
    try link.linkModify(&sock, &change);
    got = try link.linkByName(&sock, "zt_bo0");
    try testing.expectEqual(@as(?u32, @intCast(slave2.index)), got.bond_primary);
    try testing.expectEqual(@as(?u32, 200), got.bond_miimon);
    try testing.expectEqual(@as(?u32, 400), got.bond_up_delay);
    try testing.expectEqual(@as(?types.BondMode, .active_backup), got.bond_mode);
}

test "integration: bond ARP monitoring" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_bo1", .bond);
    attrs.bond_mode = .active_backup;
    attrs.bond_arp_interval = 250;
    try attrs.setBondArpIpTargets(&.{ .{ 192, 0, 2, 1 }, .{ 192, 0, 2, 2 }, .{ 192, 0, 2, 3 } });
    attrs.bond_arp_validate = .all;
    attrs.bond_arp_all_targets = .all;
    attrs.bond_missed_max = 4;
    defer delByName(&sock, "zt_bo1");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(?u32, 250), got.bond_arp_interval);
    try testing.expectEqualSlices([4]u8, attrs.getBondArpIpTargets(), got.getBondArpIpTargets());
    try testing.expectEqual(@as(?types.BondArpValidate, .all), got.bond_arp_validate);
    try testing.expectEqual(@as(?types.BondArpAllTargets, .all), got.bond_arp_all_targets);
    try testing.expectEqual(@as(?u8, 4), got.bond_missed_max);
    try testing.expectEqual(@as(?u32, 0), got.bond_miimon);
}

test "integration: bond 802.3ad options" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_bo2", .bond);
    attrs.bond_mode = .ieee802_3ad;
    attrs.bond_miimon = 100;
    attrs.bond_xmit_hash_policy = .layer3_4;
    attrs.bond_lacp_rate = .fast;
    attrs.bond_ad_select = .bandwidth;
    attrs.bond_ad_actor_sys_prio = 1234;
    attrs.bond_ad_user_port_key = 321;
    attrs.bond_ad_actor_system = .{ 2, 0, 0, 0x7a, 0x74, 0x99 };
    attrs.bond_ad_lacp_active = 0;
    attrs.bond_min_links = 2;
    defer delByName(&sock, "zt_bo2");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(?types.BondMode, .ieee802_3ad), got.bond_mode);
    try testing.expectEqual(@as(?types.BondXmitHashPolicy, .layer3_4), got.bond_xmit_hash_policy);
    try testing.expectEqual(@as(?types.BondLacpRate, .fast), got.bond_lacp_rate);
    try testing.expectEqual(@as(?types.BondAdSelect, .bandwidth), got.bond_ad_select);
    try testing.expectEqual(@as(?u16, 1234), got.bond_ad_actor_sys_prio);
    try testing.expectEqual(@as(?u16, 321), got.bond_ad_user_port_key);
    try testing.expectEqual(attrs.bond_ad_actor_system, got.bond_ad_actor_system);
    try testing.expectEqual(@as(?u8, 0), got.bond_ad_lacp_active);
    try testing.expectEqual(@as(?u32, 2), got.bond_min_links);

    // A slave of an 802.3ad bond reports its aggregator.
    var s = named("zt_bo2a", .dummy);
    s.master_index = got.index;
    defer delByName(&sock, "zt_bo2a");
    const slave = try addAndGet(&sock, &s);
    try testing.expect(slave.bond_slave != null);
    const with_slave = try link.linkByName(&sock, "zt_bo2");
    if (with_slave.bond_ad_info) |ad| try testing.expect(ad.aggregator_id == slave.bond_slave.?.aggregator_id);
}

test "integration: bond round-robin and TLB options" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var rr = named("zt_bo3", .bond);
    rr.bond_mode = .balance_rr;
    rr.bond_packets_per_slave = 8;
    defer delByName(&sock, "zt_bo3");
    var got = try addAndGet(&sock, &rr);
    try testing.expectEqual(@as(?types.BondMode, .balance_rr), got.bond_mode);
    try testing.expectEqual(@as(?u32, 8), got.bond_packets_per_slave);

    var tlb = named("zt_bo4", .bond);
    tlb.bond_mode = .balance_tlb;
    tlb.bond_miimon = 100;
    tlb.bond_tlb_dynamic_lb = 0;
    tlb.bond_lp_interval = 7;
    tlb.bond_xmit_hash_policy = .layer2_3;
    defer delByName(&sock, "zt_bo4");
    got = try addAndGet(&sock, &tlb);
    try testing.expectEqual(@as(?types.BondMode, .balance_tlb), got.bond_mode);
    try testing.expectEqual(@as(?u8, 0), got.bond_tlb_dynamic_lb);
    try testing.expectEqual(@as(?u32, 7), got.bond_lp_interval);
    try testing.expectEqual(@as(?types.BondXmitHashPolicy, .layer2_3), got.bond_xmit_hash_policy);
}

test "integration: vxlan with every option" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_vxp");
    const parent = try addDummy(&sock, "zt_vxp");

    var attrs = fullVxlan();
    attrs.setName("zt_vx0");
    attrs.vxlan_link = @intCast(parent.index);
    attrs.vxlan_gbp = false;
    attrs.vxlan_ageing = 300;
    defer delByName(&sock, "zt_vx0");
    var got = try addAndGet(&sock, &attrs);
    // Reported by the kernel whether or not it was asked for.
    attrs.vxlan_vni_filter = got.vxlan_vni_filter;
    try expectFieldsEqual("vxlan_", &attrs, &got);

    // Group policy over IPv6 on a second device.
    var gbp = named("zt_vx1", .vxlan);
    gbp.vxlan_id = 43;
    gbp.vxlan_gbp = true;
    gbp.vxlan_ageing = 0;
    gbp.vxlan_learning = false;
    gbp.vxlan_port = 4790;
    gbp.vxlan_local = ip("2001:db8::1");
    gbp.vxlan_group = ip("2001:db8::2");
    gbp.vxlan_udp6_zero_csum_rx = true;
    defer delByName(&sock, "zt_vx1");
    got = try addAndGet(&sock, &gbp);
    try testing.expectEqual(@as(u32, 43), got.vxlan_id);
    try testing.expect(got.vxlan_gbp);
    // The kernel replaces a zero lifetime with its default.
    try testing.expectEqual(@as(?u32, 300), got.vxlan_ageing);
    try testing.expectEqual(gbp.vxlan_local, got.vxlan_local);
    try testing.expectEqual(gbp.vxlan_group, got.vxlan_group);
    try testing.expectEqual(@as(?bool, true), got.vxlan_udp6_zero_csum_rx);
    try testing.expectEqual(@as(?bool, false), got.vxlan_udp6_zero_csum_tx);
    try testing.expectEqual(@as(?bool, false), got.vxlan_learning);
    try testing.expectEqual(@as(?bool, false), got.vxlan_proxy);
    try testing.expect(!got.vxlan_flow_based);
}

test "integration: vxlan in collect-metadata mode with a VNI filter" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_vx2", .vxlan);
    attrs.vxlan_flow_based = true;
    attrs.vxlan_vni_filter = true;
    attrs.vxlan_port = 4791;
    defer delByName(&sock, "zt_vx2");
    const got = try addAndGet(&sock, &attrs);
    try testing.expect(got.vxlan_flow_based);
    try testing.expectEqual(@as(?bool, true), got.vxlan_vni_filter);
    try testing.expectEqual(@as(u16, 4791), got.vxlan_port);
}

test "integration: geneve" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_gn0", .geneve);
    attrs.geneve_id = 0x1000;
    attrs.geneve_remote = ip("192.0.2.9");
    attrs.geneve_ttl = 64;
    attrs.geneve_tos = 4;
    attrs.geneve_port = 6082;
    attrs.geneve_udp_csum = true;
    attrs.geneve_df = .set;
    attrs.geneve_port_low = 10000;
    attrs.geneve_port_high = 20000;
    defer delByName(&sock, "zt_gn0");
    var got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(u32, 0x1000), got.geneve_id);
    try testing.expectEqual(attrs.geneve_remote, got.geneve_remote);
    try testing.expectEqual(@as(u8, 64), got.geneve_ttl);
    try testing.expectEqual(@as(u8, 4), got.geneve_tos);
    try testing.expectEqual(@as(u16, 6082), got.geneve_port);
    try testing.expectEqual(@as(?bool, true), got.geneve_udp_csum);
    try testing.expectEqual(@as(?types.GeneveDf, .set), got.geneve_df);
    try testing.expectEqual(@as(u16, 10000), got.geneve_port_low);
    try testing.expectEqual(@as(u16, 20000), got.geneve_port_high);
    try testing.expect(!got.geneve_flow_based);

    var v6 = named("zt_gn1", .geneve);
    v6.geneve_id = 7;
    v6.geneve_remote = ip("2001:db8::9");
    v6.geneve_port = 6083;
    v6.geneve_udp6_zero_csum_tx = true;
    v6.geneve_udp6_zero_csum_rx = true;
    defer delByName(&sock, "zt_gn1");
    got = try addAndGet(&sock, &v6);
    try testing.expectEqual(v6.geneve_remote, got.geneve_remote);
    try testing.expectEqual(@as(?bool, true), got.geneve_udp6_zero_csum_tx);
    try testing.expectEqual(@as(?bool, true), got.geneve_udp6_zero_csum_rx);

    var md = named("zt_gn2", .geneve);
    md.geneve_flow_based = true;
    md.geneve_inner_proto_inherit = true;
    md.geneve_port = 6084;
    defer delByName(&sock, "zt_gn2");
    got = try addAndGet(&sock, &md);
    try testing.expect(got.geneve_flow_based);
    try testing.expect(got.geneve_inner_proto_inherit);
}

test "integration: bareudp" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_bu0", .bareudp);
    attrs.bareudp_port = 6635;
    attrs.bareudp_ethertype = 0x8847;
    attrs.bareudp_srcport_min = 1000;
    attrs.bareudp_multiproto = true;
    defer delByName(&sock, "zt_bu0");
    const got = try addAndGet(&sock, &attrs);
    try expectFieldsEqual("bareudp_", &attrs, &got);
}

test "integration: ipip" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_ipp");
    const parent = try addDummy(&sock, "zt_ipp");

    var attrs = named("zt_ip0", .iptun);
    attrs.iptun_link = @intCast(parent.index);
    attrs.iptun_local = ip("192.0.2.1");
    attrs.iptun_remote = ip("192.0.2.2");
    attrs.iptun_ttl = 64;
    attrs.iptun_tos = 8;
    attrs.iptun_pmtudisc = 1;
    attrs.iptun_proto = 4;
    attrs.iptun_encap_type = link.TUNNEL_ENCAP_FOU;
    attrs.iptun_encap_flags = link.TUNNEL_ENCAP_FLAG_CSUM;
    attrs.iptun_encap_sport = 4000;
    attrs.iptun_encap_dport = 5555;
    defer delByName(&sock, "zt_ip0");
    var got = try addAndGet(&sock, &attrs);
    try expectFieldsEqual("iptun_", &attrs, &got);
    try testing.expectEqualStrings("ipip", got.getEncapType());

    var md = named("zt_ip1", .iptun);
    md.iptun_flow_based = true;
    defer delByName(&sock, "zt_ip1");
    got = try addAndGet(&sock, &md);
    try testing.expect(got.iptun_flow_based);
}

test "integration: ip6tnl" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_6t0", .ip6tnl);
    attrs.iptun_local = ip("2001:db8::1");
    attrs.iptun_remote = ip("2001:db8::2");
    attrs.iptun_ttl = 32;
    attrs.iptun_proto = 41;
    attrs.iptun_flags = link.IP6_TNL_F_USE_ORIG_TCLASS | link.IP6_TNL_F_ALLOW_LOCAL_REMOTE;
    attrs.iptun_flowinfo = 0x000a1234;
    attrs.iptun_encap_limit = 5;
    defer delByName(&sock, "zt_6t0");
    var got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(attrs.iptun_local, got.iptun_local);
    try testing.expectEqual(attrs.iptun_remote, got.iptun_remote);
    try testing.expectEqual(@as(u8, 32), got.iptun_ttl);
    try testing.expectEqual(@as(?u8, 41), got.iptun_proto);
    // The kernel adds capability bits of its own above the settable ones.
    try testing.expectEqual(attrs.iptun_flags, got.iptun_flags & 0xffff);
    try testing.expectEqual(@as(u32, 0x000a1234), got.iptun_flowinfo);
    try testing.expectEqual(@as(?u8, 5), got.iptun_encap_limit);
    try testing.expectEqualStrings("tunnel6", got.getEncapType());

    var md = named("zt_6t1", .ip6tnl);
    md.iptun_flow_based = true;
    defer delByName(&sock, "zt_6t1");
    got = try addAndGet(&sock, &md);
    try testing.expect(got.iptun_flow_based);
}

test "integration: sit" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_si0", .sit);
    attrs.iptun_local = ip("192.0.2.1");
    attrs.iptun_remote = ip("192.0.2.2");
    attrs.iptun_ttl = 64;
    attrs.iptun_tos = 2;
    attrs.iptun_pmtudisc = 1;
    attrs.iptun_proto = 41;
    defer delByName(&sock, "zt_si0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(attrs.iptun_local, got.iptun_local);
    try testing.expectEqual(attrs.iptun_remote, got.iptun_remote);
    try testing.expectEqual(@as(u8, 64), got.iptun_ttl);
    try testing.expectEqual(@as(u8, 2), got.iptun_tos);
    try testing.expectEqual(@as(?u8, 1), got.iptun_pmtudisc);
    try testing.expectEqual(@as(?u8, 41), got.iptun_proto);
    try testing.expectEqualStrings("sit", got.getEncapType());
}

test "integration: vti" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_vtp");
    const parent = try addDummy(&sock, "zt_vtp");

    var attrs = named("zt_vt0", .vti);
    attrs.vti_link = @intCast(parent.index);
    attrs.vti_ikey = 0x101;
    attrs.vti_okey = 0x202;
    attrs.vti_local = ip("192.0.2.1");
    attrs.vti_remote = ip("192.0.2.2");
    defer delByName(&sock, "zt_vt0");
    const got = try addAndGet(&sock, &attrs);
    try expectFieldsEqual("vti_", &attrs, &got);
}

test "integration: vti6" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_vt6", .vti);
    attrs.vti_ikey = 0x303;
    attrs.vti_okey = 0x404;
    attrs.vti_local = ip("2001:db8::1");
    attrs.vti_remote = ip("2001:db8::2");
    defer delByName(&sock, "zt_vt6");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqualStrings("vti6", got.getKind());
    try expectFieldsEqual("vti_", &attrs, &got);
}

test "integration: erspan" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var v1 = named("zt_er0", .erspan);
    v1.gre_local = ip("192.0.2.1");
    v1.gre_remote = ip("192.0.2.2");
    v1.gre_ikey = 5;
    v1.gre_okey = 5;
    v1.gre_iflags = link.GRE_SEQ;
    v1.gre_oflags = link.GRE_SEQ;
    v1.gre_erspan_ver = 1;
    v1.gre_erspan_index = 0x12345;
    defer delByName(&sock, "zt_er0");
    var got = try addAndGet(&sock, &v1);
    try testing.expectEqual(v1.gre_local, got.gre_local);
    try testing.expectEqual(v1.gre_remote, got.gre_remote);
    try testing.expectEqual(@as(u32, 5), got.gre_okey);
    try testing.expectEqual(@as(?u8, 1), got.gre_erspan_ver);
    try testing.expectEqual(@as(?u32, 0x12345), got.gre_erspan_index);

    var v2 = named("zt_er1", .erspan);
    v2.gre_local = ip("192.0.2.3");
    v2.gre_remote = ip("192.0.2.4");
    v2.gre_ikey = 6;
    v2.gre_okey = 6;
    v2.gre_iflags = link.GRE_SEQ;
    v2.gre_oflags = link.GRE_SEQ;
    v2.gre_erspan_ver = 2;
    v2.gre_erspan_dir = 1;
    v2.gre_erspan_hwid = 0x2a;
    defer delByName(&sock, "zt_er1");
    got = try addAndGet(&sock, &v2);
    try testing.expectEqual(@as(?u8, 2), got.gre_erspan_ver);
    try testing.expectEqual(@as(?u8, 1), got.gre_erspan_dir);
    try testing.expectEqual(@as(?u16, 0x2a), got.gre_erspan_hwid);
}

test "integration: ip6erspan" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_er6", .erspan);
    attrs.gre_local = ip("2001:db8::1");
    attrs.gre_remote = ip("2001:db8::2");
    attrs.gre_ikey = 7;
    attrs.gre_okey = 7;
    attrs.gre_iflags = link.GRE_SEQ;
    attrs.gre_oflags = link.GRE_SEQ;
    attrs.gre_erspan_ver = 2;
    attrs.gre_erspan_dir = 0;
    attrs.gre_erspan_hwid = 3;
    defer delByName(&sock, "zt_er6");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqualStrings("ip6erspan", got.getKind());
    try testing.expectEqual(attrs.gre_remote, got.gre_remote);
    try testing.expectEqual(@as(?u8, 2), got.gre_erspan_ver);
    try testing.expectEqual(@as(?u8, 0), got.gre_erspan_dir);
    try testing.expectEqual(@as(?u16, 3), got.gre_erspan_hwid);
}

test "integration: vrf table and slave table" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_vrf0", .vrf);
    attrs.vrf_table = 1234;
    defer delByName(&sock, "zt_vrf0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(u32, 1234), got.vrf_table);

    var port = named("zt_vrf0p", .dummy);
    port.master_index = got.index;
    defer delByName(&sock, "zt_vrf0p");
    const p = try addAndGet(&sock, &port);
    try testing.expectEqual(got.index, p.master_index);
    try testing.expectEqualStrings("vrf", p.getSlaveKind());
    try testing.expectEqual(@as(?u32, 1234), p.vrf_slave_table);
    try testing.expect(p.bond_slave == null);
}

test "integration: xfrm interface" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_xfp");
    const parent = try addDummy(&sock, "zt_xfp");

    var attrs = named("zt_xf0", .xfrm);
    attrs.parent_index = parent.index;
    attrs.xfrm_if_id = 42;
    defer delByName(&sock, "zt_xf0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(u32, 42), got.xfrm_if_id);
    try testing.expectEqual(parent.index, got.parent_index);

    // An interface id is mandatory.
    var no_id = named("zt_xf1", .xfrm);
    no_id.parent_index = parent.index;
    defer delByName(&sock, "zt_xf1");
    try testing.expectError(error.NetlinkError, link.linkAdd(&sock, &no_id));
    try testing.expectEqual(@as(u32, 22), sock.last_errno);
}

test "integration: gtp" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const s0 = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    try testing.expect(linux.errno(s0) == .SUCCESS);
    defer _ = linux.close(@intCast(s0));
    const s1 = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    try testing.expect(linux.errno(s1) == .SUCCESS);
    defer _ = linux.close(@intCast(s1));

    var attrs = named("zt_gtp0", .gtp);
    attrs.gtp_fd0 = @intCast(s0);
    attrs.gtp_fd1 = @intCast(s1);
    attrs.gtp_role = link.GTP_ROLE_SGSN;
    attrs.gtp_pdp_hashsize = 1024;
    defer delByName(&sock, "zt_gtp0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(u32, link.GTP_ROLE_SGSN), got.gtp_role);
    try testing.expectEqual(@as(u32, 1024), got.gtp_pdp_hashsize);
}

test "integration: hsr" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    defer delByName(&sock, "zt_hsa");
    const a = try addDummy(&sock, "zt_hsa");
    defer delByName(&sock, "zt_hsb");
    const b = try addDummy(&sock, "zt_hsb");

    var attrs = named("zt_hs0", .hsr);
    attrs.hsr_slave1 = @intCast(a.index);
    attrs.hsr_slave2 = @intCast(b.index);
    attrs.hsr_multicast_spec = 7;
    attrs.hsr_version = 1;
    attrs.hsr_protocol = .hsr;
    defer delByName(&sock, "zt_hs0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqual(@as(u32, @intCast(a.index)), got.hsr_slave1);
    try testing.expectEqual(@as(u32, @intCast(b.index)), got.hsr_slave2);
    try testing.expectEqual(@as(?types.HsrProtocol, .hsr), got.hsr_protocol);
    // The last byte of the supervision address is the multicast spec.
    try testing.expectEqual(@as(u8, 7), got.hsr_supervision_addr.?[5]);
}

test "integration: generic kind" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_nlm0", .generic);
    try attrs.setKind("nlmon");
    defer delByName(&sock, "zt_nlm0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expectEqualStrings("netlink", got.getEncapType());

    // A kind no kernel has.
    var bogus = named("zt_bogus", .generic);
    try bogus.setKind("zt_nokind");
    try testing.expectError(error.NetlinkError, link.linkAdd(&sock, &bogus));
    try testing.expectEqual(@as(u32, EOPNOTSUPP), sock.last_errno);
}

test "integration: multi-queue tap gains queues" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_tap0", .tuntap);
    attrs.tuntap_mode = .tap;
    attrs.tuntap_flags = nl.IFF_MULTI_QUEUE | nl.IFF_NO_PI;
    attrs.tuntap_queues = 2;
    attrs.tuntap_non_persist = true;
    var fds: [2]linux.fd_t = undefined;
    link.linkAddTuntap(&attrs, &fds) catch |err| switch (err) {
        error.TunOpenFailed => return error.SkipZigTest,
        else => return err,
    };
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };

    var got = try link.linkByName(&sock, "zt_tap0");
    try testing.expectEqual(types.LinkType.tuntap, got.link_type);
    try testing.expectEqual(types.TuntapMode.tap, got.tuntap_mode);
    try testing.expectEqual(@as(u16, 2), got.tuntap_queues);
    try testing.expectEqual(@as(u32, 0), got.tuntap_disabled_queues);

    var more: [2]linux.fd_t = undefined;
    try link.linkTuntapAddQueues(&attrs, &more);
    got = try link.linkByName(&sock, "zt_tap0");
    try testing.expectEqual(@as(u16, 4), got.tuntap_queues);

    // Closing a descriptor detaches its queue.
    _ = linux.close(more[0]);
    _ = linux.close(more[1]);
    got = try link.linkByName(&sock, "zt_tap0");
    try testing.expectEqual(@as(u16, 2), got.tuntap_queues);

    // No such device to attach to.
    var missing = attrs;
    missing.setName("zt_tap_none");
    missing.tuntap_flags = nl.IFF_MULTI_QUEUE | nl.IFF_NO_PI;
    var one: [1]linux.fd_t = undefined;
    link.linkTuntapAddQueues(&missing, &one) catch return;
    // Attaching to an unknown name creates a device; remove it again.
    _ = linux.close(one[0]);
}

test "integration: loopback statistics and the link list" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const lo = try link.linkByName(&sock, "lo");
    try testing.expectEqual(@as(i32, 1), lo.index);
    try testing.expectEqualStrings("loopback", lo.getEncapType());
    try testing.expect(lo.statistics != null);
    try testing.expectEqual(@as(i32, 0), lo.parent_index);
    try testing.expectEqual(@as(u32, 0), lo.num_vf);
    try testing.expect(lo.num_tx_queues >= 1);
    try testing.expectEqual(types.LinkType.device, lo.link_type);

    const all = try link.linkList(&sock, testing.allocator);
    defer testing.allocator.free(all);
    try testing.expect(all.len >= 1);
    try testing.expectEqualStrings("lo", all[0].getName());
}

// =============================================================================
// Refused requests and multi-step operations
// =============================================================================

fn tryBuildAdd(attrs: *const LinkAttrs) !void {
    _ = try buildAdd(attrs);
}

test "a name cut by setName is refused instead of being sent" {
    var attrs = named("zt_sixteen_bytes", .veth);
    try testing.expectError(error.NameTooLong, tryBuildAdd(&attrs));
    attrs.setName("zt_short");
    _ = try buildAdd(&attrs);

    attrs.peer = .{};
    attrs.peer.?.setName("zt_sixteen_bytes");
    try testing.expectError(error.NameTooLong, tryBuildAdd(&attrs));
    attrs.link_type = .netkit;
    try testing.expectError(error.NameTooLong, tryBuildAdd(&attrs));
    attrs.peer.?.setName("zt_peer");
    _ = try buildAdd(&attrs);

    // A length that leaves no room for the terminator.
    attrs.name_len = 16;
    try testing.expectError(error.NameTooLong, tryBuildAdd(&attrs));

    attrs = named("zt_sixteen_bytes", .tuntap);
    try testing.expectError(error.NameTooLong, link.linkAddTuntap(&attrs, null));
    var fds: [1]linux.fd_t = undefined;
    attrs.tuntap_flags = nl.IFF_MULTI_QUEUE;
    try testing.expectError(error.NameTooLong, link.linkTuntapAddQueues(&attrs, &fds));
}

test "linkSetName refuses a name the kernel cannot hold" {
    var sock = try openRoute();
    defer sock.close();
    try testing.expectError(error.NameTooLong, link.linkSetName(&sock, 2147480000, "zt_sixteen_bytes"));
    // The kernel would acknowledge an empty name without renaming anything.
    try testing.expectError(error.InvalidArgument, link.linkSetName(&sock, 2147480000, ""));
    // The longest name goes to the kernel, which knows no such link.
    try testing.expectError(error.NetlinkError, link.linkSetName(&sock, 2147480000, "zt_fifteen_byte"));
}

test "a lookup name beyond the kernel's limit is not cut" {
    const long: [types.alt_name_size]u8 = @splat('n');
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    link.buildLinkGetRequest(&req, 0, &long, 0);
    try testing.expect(req.overflowed);

    req = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    link.buildLinkGetRequest(&req, 0, long[1..], 0);
    try testing.expect(!req.overflowed);
    try expectBytes(topAttrs(&req), nl.IFLA_ALT_IFNAME, long[1..] ++ "\x00");
}

test "transport failures are not reported as a rejection by the kernel" {
    var sock = try openRoute();
    sock.close();
    try testing.expectError(error.SendFailed, link.linkDel(&sock, 2147480000));
    try testing.expectError(error.SendFailed, link.linkByIndex(&sock, 2147480000));
}

test "linkModify needs an index or a name" {
    var sock = try openRoute();
    defer sock.close();
    // The kernel would apply this to every member of group 9.
    var attrs = LinkAttrs{ .link_type = .device };
    attrs.group = 9;
    try testing.expectError(error.InvalidArgument, link.linkModify(&sock, &attrs));
}

test "integration: linkAdd refuses follow-up settings it could not apply" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    // The kernel picks the name, so the link could not be found again.
    var attrs = named("zt_al%d", .dummy);
    try attrs.setAlias("zt alias");
    try testing.expectError(error.InvalidArgument, link.linkAdd(&sock, &attrs));
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, "zt_al0"));

    // An index finds it as well as a name does.
    attrs.index = 4300;
    try link.linkAdd(&sock, &attrs);
    const got = try link.linkByIndex(&sock, 4300);
    defer link.linkDel(&sock, 4300) catch {};
    try testing.expectEqualStrings("zt_al0", got.getName());
    try testing.expectEqualStrings("zt alias", got.getAlias());

    // A link created in another namespace shares its name with this one.
    var elsewhere = named("zt_al0", .dummy);
    elsewhere.namespace = .{ .pid = @intCast(linux.getpid()) };
    try elsewhere.setAlias("another");
    try testing.expectError(error.InvalidArgument, link.linkAdd(&sock, &elsewhere));
    try testing.expectEqualStrings("zt alias", (try link.linkByIndex(&sock, 4300)).getAlias());
}

test "integration: an XDP program given to linkAdd is attached" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const XDP_PASS = 2;
    const fd = @import("bpf.zig").loadSimpleBpf(.xdp, XDP_PASS) catch return error.SkipZigTest;
    defer _ = linux.close(fd);

    var attrs = named("zt_xdp0", .dummy);
    attrs.xdp = .{ .fd = fd, .flags = nl.XDP_FLAGS_SKB_MODE };
    defer delByName(&sock, "zt_xdp0");
    const got = try addAndGet(&sock, &attrs);
    try testing.expect(got.xdp.?.attached);
    try testing.expect(got.xdp.?.prog_id != 0);

    // A program that cannot be attached leaves no device behind.
    var bad = named("zt_xdp1", .dummy);
    bad.xdp = .{ .fd = sock.fd };
    try testing.expectError(error.NetlinkError, link.linkAdd(&sock, &bad));
    try testing.expect(sock.last_errno != 0);
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, "zt_xdp1"));
}

test "integration: a netkit peer comes up" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_nku0", .netkit);
    attrs.peer = .{ .up = true };
    attrs.peer.?.setName("zt_nku1");
    defer delByName(&sock, "zt_nku0");
    _ = try addAndGet(&sock, &attrs);
    try testing.expect((try link.linkByName(&sock, "zt_nku1")).isUp());
}

test "integration: linkModify on kinds whose options are fixed at creation" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var veth = named("zt_mv0", .veth);
    veth.peer = .{};
    veth.peer.?.setName("zt_mv1");
    var vrf = named("zt_mvrf", .vrf);
    vrf.vrf_table = 77;
    var netkit = named("zt_mnk0", .netkit);
    netkit.netkit_mode = .l2;
    netkit.netkit_headroom = 32;
    netkit.peer = .{};
    netkit.peer.?.setName("zt_mnk1");

    var bareudp = named("zt_mbu", .bareudp);
    bareudp.bareudp_port = 6635;
    bareudp.bareudp_ethertype = 0x8847;

    for ([_]*LinkAttrs{ &veth, &vrf, &netkit, &bareudp }) |attrs| {
        defer delByName(&sock, attrs.getName());
        _ = try addAndGet(&sock, attrs);
        var change = named(attrs.getName(), attrs.link_type);
        change.mtu = 1300;
        change.netkit_policy = .blackhole;
        link.linkModify(&sock, &change) catch |err| {
            std.debug.print("changing {s}: errno {d}: {s}\n", .{ attrs.getName(), sock.last_errno, sock.lastExtAck() });
            return err;
        };
        const got = try link.linkByName(&sock, attrs.getName());
        try testing.expectEqual(@as(u32, 1300), got.mtu);
        if (attrs.link_type == .netkit) {
            try testing.expectEqual(types.NetkitPolicy.blackhole, got.netkit_policy);
            try testing.expectEqual(types.NetkitMode.l2, got.netkit_mode);
        }
    }
}

test "integration: linkAdd applies generic attributes to a tap" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const br = named("zt_tapbr", .bridge);
    try addOrSkip(&sock, &br);
    defer delByName(&sock, "zt_tapbr");
    const master = (try link.linkByName(&sock, "zt_tapbr")).index;

    var attrs = named("zt_tapg", .tuntap);
    attrs.tuntap_mode = .tap;
    attrs.flags = nl.IFF_UP;
    attrs.mtu = 1400;
    attrs.tx_qlen = 77;
    attrs.group = 5;
    attrs.master_index = master;
    attrs.hardware_addr = .{ 2, 0, 0, 0x7a, 0x74, 9 };
    try attrs.setAlias("zt tap");
    defer delByName(&sock, "zt_tapg");
    try link.linkAdd(&sock, &attrs);
    const got = try link.linkByName(&sock, "zt_tapg");
    try testing.expect(got.isUp());
    try testing.expectEqual(@as(u32, 1400), got.mtu);
    try testing.expectEqual(@as(i32, 77), got.tx_qlen);
    try testing.expectEqual(@as(u32, 5), got.group);
    try testing.expectEqual(master, got.master_index);
    try testing.expectEqual(attrs.hardware_addr, got.hardware_addr);
    try testing.expectEqualStrings("zt tap", got.getAlias());

    // A setting the kernel refuses leaves no device behind.
    var bad = named("zt_tapbad", .tuntap);
    bad.tuntap_mode = .tap;
    bad.mtu = 1;
    try testing.expectError(error.NetlinkError, link.linkAdd(&sock, &bad));
    try testing.expect(sock.last_errno != 0);
    try testing.expectError(error.LinkNotFound, link.linkByName(&sock, "zt_tapbad"));

    // Without IFF_TUN_EXCL an existing device is attached to; it survives.
    bad = named("zt_tapg", .tuntap);
    bad.tuntap_mode = .tap;
    bad.tuntap_flags = nl.IFF_ONE_QUEUE;
    bad.mtu = 1;
    try testing.expectError(error.NetlinkError, link.linkAdd(&sock, &bad));
    try testing.expectEqual(got.index, (try link.linkByName(&sock, "zt_tapg")).index);
}

test "integration: an exclusive multi-queue tap gets all its queues" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var attrs = named("zt_tapx", .tuntap);
    attrs.tuntap_mode = .tap;
    attrs.tuntap_flags = nl.IFF_MULTI_QUEUE | nl.IFF_NO_PI | nl.IFF_TUN_EXCL;
    attrs.tuntap_queues = 2;
    attrs.tuntap_non_persist = true;
    var fds: [2]linux.fd_t = undefined;
    try link.linkAddTuntap(&attrs, &fds);
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    var other: [2]linux.fd_t = undefined;
    try testing.expectError(error.TunIoctlFailed, link.linkAddTuntap(&attrs, &other));

    var more: [1]linux.fd_t = undefined;
    try link.linkTuntapAddQueues(&attrs, &more);
    defer _ = linux.close(more[0]);
    try testing.expectEqual(@as(u16, 3), (try link.linkByName(&sock, "zt_tapx")).tuntap_queues);
}
