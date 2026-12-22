const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const bridge = @import("bridge.zig");
const link = @import("link.zig");
const BridgeVlanInfo = bridge.BridgeVlanInfo;
const TunnelInfo = bridge.TunnelInfo;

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

fn vlanInfo(flags: u16, vid: u16) [4]u8 {
    return nl.uint16Attr(flags) ++ nl.uint16Attr(vid);
}

// The payload of one IFLA_BRIDGE_VLAN_TUNNEL_INFO attribute.
fn tunnelInfo(tun_id: u32, vid: u16, flags: u16) MsgBuilder {
    var m = MsgBuilder{};
    m.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_ID, &nl.uint32Attr(tun_id));
    m.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_VID, &nl.uint16Attr(vid));
    m.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_FLAGS, &nl.uint16Attr(flags));
    return m;
}

fn buildVlan(msg_type: u16, link_index: i32, change: bridge.BridgeVlanChange) nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(msg_type, nl.NLM_F_ACK);
    bridge.buildVlanModifyRequest(&req, link_index, change);
    return req;
}

// The payload of the request's only attribute, IFLA_AF_SPEC.
fn afSpec(req: *const nl.NetlinkRequest) ![]const u8 {
    const attrs = req.data_buf[@sizeOf(nl.IfInfoMsg)..req.data_len];
    const len = std.mem.readInt(u16, attrs[0..2], native_endian);
    try testing.expectEqual(nl.IFLA_AF_SPEC, std.mem.readInt(u16, attrs[2..4], native_endian));
    try testing.expectEqual(attrs.len, @as(usize, nl.rtaAlign(len)));
    return attrs[4..len];
}

// --- Requests ---------------------------------------------------------------

test "kernel struct sizes for bridge messages" {
    try testing.expectEqual(@as(usize, 4), @sizeOf(BridgeVlanInfo));
    try testing.expectEqual(@as(usize, 8), @sizeOf(bridge.TunnelMsg));
    try testing.expectEqual(@as(usize, 4), @offsetOf(bridge.TunnelMsg, "ifindex"));
    try testing.expectEqual(@as(usize, 2), @offsetOf(BridgeVlanInfo, "vid"));
}

test "VLAN add request is exactly the bridge header and one VLAN" {
    var req = buildVlan(nl.RTM_SETLINK, 5, .{ .vid = 100 });
    const expected = [_]u8{ bridge.AF_BRIDGE, 0, 0, 0 } ++ nl.uint32Attr(5) ++ // family, padding, type, index
        [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 } ++ // flags, change
        [_]u8{ 12, 0, 26, 0 } ++ // IFLA_AF_SPEC
        [_]u8{ 8, 0, 2, 0, 0, 0, 100, 0 }; // IFLA_BRIDGE_VLAN_INFO { flags, vid }
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
    }
    try testing.expectEqual(nl.RTM_SETLINK, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, req.hdr.flags);
    try testing.expect(!req.overflowed);
}

test "VLAN request flags: pvid, untagged, self and master" {
    var plain = buildVlan(nl.RTM_SETLINK, 5, .{ .vid = 2 });
    try expectAttrs(try afSpec(&plain), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(0, 2) },
    });

    var pvid = buildVlan(nl.RTM_SETLINK, 5, .{ .vid = 3, .pvid = true, .untagged = true });
    try expectAttrs(try afSpec(&pvid), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(6, 3) },
    });

    var untagged = buildVlan(nl.RTM_SETLINK, 5, .{ .vid = 3, .untagged = true });
    try expectAttrs(try afSpec(&untagged), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(4, 3) },
    });

    var self = buildVlan(nl.RTM_DELLINK, 5, .{ .vid = 3, .self = true });
    try testing.expectEqual(nl.RTM_DELLINK, self.hdr.type_);
    try expectAttrs(try afSpec(&self), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_FLAGS, .data = &nl.uint16Attr(2) },
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(0, 3) },
    });

    var both = buildVlan(nl.RTM_SETLINK, 5, .{ .vid = 3, .pvid = true, .self = true, .master = true });
    try expectAttrs(try afSpec(&both), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_FLAGS, .data = &nl.uint16Attr(3) },
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(2, 3) },
    });

    var master = buildVlan(nl.RTM_SETLINK, 5, .{ .vid = 3, .master = true });
    try expectAttrs(try afSpec(&master), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_FLAGS, .data = &nl.uint16Attr(1) },
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(0, 3) },
    });
}

test "VLAN range request marks both ends and repeats the flags" {
    var req = buildVlan(nl.RTM_SETLINK, 5, .{ .vid = 4, .vid_end = 6, .untagged = true });
    try expectAttrs(try afSpec(&req), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(bridge.BRIDGE_VLAN_INFO_UNTAGGED | bridge.BRIDGE_VLAN_INFO_RANGE_BEGIN, 4) },
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_INFO, .data = &vlanInfo(bridge.BRIDGE_VLAN_INFO_UNTAGGED | bridge.BRIDGE_VLAN_INFO_RANGE_END, 6) },
    });
}

test "tunnel mapping request for one VLAN" {
    var req = buildVlan(nl.RTM_SETLINK, 7, .{ .vid = 10, .tun_id = 20, .pvid = true, .self = true });
    const info = tunnelInfo(20, 10, 0);
    try expectAttrs(try afSpec(&req), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_FLAGS, .data = &nl.uint16Attr(2) },
        // No VLAN entry, and the VLAN flags do not apply.
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, .data = info.bytes() },
    });
    try expectAttrs(info.bytes(), &.{
        .{ .type_ = 1, .data = &nl.uint32Attr(20) },
        .{ .type_ = 2, .data = &nl.uint16Attr(10) },
        .{ .type_ = 3, .data = &nl.uint16Attr(0) },
    });
}

test "tunnel mapping request for a range" {
    var req = buildVlan(nl.RTM_DELLINK, 7, .{ .vid = 10, .vid_end = 11, .tun_id = 20, .tun_id_end = 21 });
    const begin = tunnelInfo(20, 10, bridge.BRIDGE_VLAN_INFO_RANGE_BEGIN);
    const end = tunnelInfo(21, 11, bridge.BRIDGE_VLAN_INFO_RANGE_END);
    try expectAttrs(try afSpec(&req), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, .data = begin.bytes() },
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, .data = end.bytes() },
    });

    // The largest request still fits the attribute's buffer.
    var full = buildVlan(nl.RTM_SETLINK, 7, .{
        .vid = 4000,
        .vid_end = 4094,
        .tun_id = 0xfffffff0,
        .tun_id_end = 0xffffffff,
        .self = true,
        .master = true,
    });
    try testing.expect(!full.overflowed);
    try testing.expectEqual(@as(usize, 8 + 2 * 28), (try afSpec(&full)).len);
}

test "tunnel id 0 is a mapping, not a VLAN change" {
    var req = buildVlan(nl.RTM_DELLINK, 7, .{ .vid = 10, .tun_id = 0 });
    const single = tunnelInfo(0, 10, 0);
    try expectAttrs(try afSpec(&req), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, .data = single.bytes() },
    });

    // A range with only one end given is sent as such for the kernel to
    // refuse, not cut to its first VLAN.
    req = buildVlan(nl.RTM_SETLINK, 7, .{ .vid = 10, .vid_end = 11, .tun_id = 20 });
    const begin = tunnelInfo(20, 10, bridge.BRIDGE_VLAN_INFO_RANGE_BEGIN);
    const end = tunnelInfo(0, 11, bridge.BRIDGE_VLAN_INFO_RANGE_END);
    try expectAttrs(try afSpec(&req), &.{
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, .data = begin.bytes() },
        .{ .type_ = bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, .data = end.bytes() },
    });
}

test "VLAN dump request asks for one entry per VLAN" {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    bridge.buildVlanDumpRequest(&req);
    const hdr = nl.bytesAsValue(nl.IfInfoMsg, &req.data_buf);
    try testing.expectEqual(bridge.AF_BRIDGE, hdr.family);
    try testing.expectEqual(@as(i32, 0), hdr.index);
    try expectAttrs(req.data_buf[@sizeOf(nl.IfInfoMsg)..req.data_len], &.{
        .{ .type_ = nl.IFLA_EXT_MASK, .data = &nl.uint32Attr(2) },
    });
}

test "VNI filter requests" {
    var single = nl.NetlinkRequest.init(bridge.RTM_NEWTUNNEL, nl.NLM_F_ACK);
    bridge.buildVniModifyRequest(&single, 9, 100, 0);
    const expected = [_]u8{ bridge.AF_BRIDGE, 0, 0, 0 } ++ nl.uint32Attr(9) ++ // family, flags, reserved, ifindex
        [_]u8{ 12, 0, 1, 0x80 } ++ // VXLAN_VNIFILTER_ENTRY | NLA_F_NESTED
        [_]u8{ 8, 0, 1, 0, 100, 0, 0, 0 }; // VXLAN_VNIFILTER_ENTRY_START
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &expected, single.data_buf[0..single.data_len]);
    }
    try testing.expectEqual(@as(u16, 120), single.hdr.type_);

    var range = nl.NetlinkRequest.init(bridge.RTM_DELTUNNEL, nl.NLM_F_ACK);
    bridge.buildVniModifyRequest(&range, 9, 200, 210);
    var entry = MsgBuilder{};
    entry.attr(bridge.VXLAN_VNIFILTER_ENTRY_START, &nl.uint32Attr(200));
    entry.attr(bridge.VXLAN_VNIFILTER_ENTRY_END, &nl.uint32Attr(210));
    try expectAttrs(range.data_buf[@sizeOf(bridge.TunnelMsg)..range.data_len], &.{
        .{ .type_ = bridge.VXLAN_VNIFILTER_ENTRY | nl.NLA_F_NESTED, .data = entry.bytes() },
    });
    try testing.expectEqual(@as(u16, 121), range.hdr.type_);

    var dump = nl.NetlinkRequest.init(bridge.RTM_GETTUNNEL, nl.NLM_F_DUMP);
    bridge.buildVniDumpRequest(&dump, 0);
    try testing.expectEqualSlices(u8, &.{ bridge.AF_BRIDGE, 0, 0, 0, 0, 0, 0, 0 }, dump.data_buf[0..dump.data_len]);

    var dump_one = nl.NetlinkRequest.init(bridge.RTM_GETTUNNEL, nl.NLM_F_DUMP);
    bridge.buildVniDumpRequest(&dump_one, 9);
    try testing.expectEqual(@as(u32, 9), nl.bytesAsValue(bridge.TunnelMsg, &dump_one.data_buf).ifindex);
    try testing.expectEqual(@as(u32, 8), dump_one.data_len);
}

// --- Messages ---------------------------------------------------------------

test "parseBridgeLinkMsg lists the VLANs of a link" {
    var spec = MsgBuilder{};
    spec.attr(bridge.IFLA_BRIDGE_FLAGS, &nl.uint16Attr(1));
    spec.attr(bridge.IFLA_BRIDGE_VLAN_INFO, &vlanInfo(4, 1));
    spec.attr(bridge.IFLA_BRIDGE_VLAN_INFO, &vlanInfo(0, 2));
    // Too short to be a VLAN.
    spec.attr(bridge.IFLA_BRIDGE_VLAN_INFO, &.{ 1, 2 });
    spec.attr(bridge.IFLA_BRIDGE_VLAN_INFO, &vlanInfo(6, 3));

    var m = MsgBuilder{};
    m.header(nl.IfInfoMsg{ .family = bridge.AF_BRIDGE, .index = 12 });
    m.attr(nl.IFLA_IFNAME, "port0\x00");
    m.attr(nl.IFLA_MASTER, &nl.uint32Attr(3));
    // The kernel marks the attribute as nested.
    m.attr(nl.IFLA_AF_SPEC | nl.NLA_F_NESTED, spec.bytes());

    const msg = bridge.parseBridgeLinkMsg(m.bytes()).?;
    try testing.expectEqual(@as(i32, 12), msg.link_index);

    var vlans = msg.vlans();
    const first = vlans.next().?;
    try testing.expectEqual(@as(u16, 1), first.vid);
    try testing.expect(!first.portVid());
    try testing.expect(first.egressUntag());
    const second = vlans.next().?;
    try testing.expectEqual(BridgeVlanInfo{ .flags = 0, .vid = 2 }, second);
    try testing.expect(!second.portVid() and !second.egressUntag());
    const third = vlans.next().?;
    try testing.expectEqual(@as(u16, 3), third.vid);
    try testing.expect(third.portVid() and third.egressUntag());
    try testing.expect(vlans.next() == null);
    try testing.expect(vlans.next() == null);

    // No tunnel mappings in there.
    var tunnels = msg.tunnels();
    try testing.expect(tunnels.next() == null);
}

test "parseBridgeLinkMsg handles links without VLANs and truncated messages" {
    try testing.expect(bridge.parseBridgeLinkMsg(&.{}) == null);
    try testing.expect(bridge.parseBridgeLinkMsg(&@as([15]u8, @splat(0))) == null);

    var m = MsgBuilder{};
    m.header(nl.IfInfoMsg{ .family = bridge.AF_BRIDGE, .index = 4 });
    m.attr(nl.IFLA_IFNAME, "br0\x00");
    const msg = bridge.parseBridgeLinkMsg(m.bytes()).?;
    try testing.expectEqual(@as(i32, 4), msg.link_index);
    var vlans = msg.vlans();
    try testing.expect(vlans.next() == null);
    var tunnels = msg.tunnels();
    try testing.expect(tunnels.next() == null);

    // An IFLA_AF_SPEC cut short loses only the VLAN that no longer fits.
    var spec = MsgBuilder{};
    spec.attr(bridge.IFLA_BRIDGE_VLAN_INFO, &vlanInfo(0, 7));
    spec.attr(bridge.IFLA_BRIDGE_VLAN_INFO, &vlanInfo(0, 8));
    const cut = bridge.BridgeLinkMsg{ .link_index = 1, .af_spec = spec.bytes()[0 .. spec.len - 1] };
    var cut_vlans = cut.vlans();
    try testing.expectEqual(@as(u16, 7), cut_vlans.next().?.vid);
    try testing.expect(cut_vlans.next() == null);
}

test "tunnel mappings: single entries and filled-in ranges" {
    var spec = MsgBuilder{};
    spec.attr(bridge.IFLA_BRIDGE_VLAN_INFO, &vlanInfo(0, 10));
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(100, 10, 0).bytes());
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(200, 20, bridge.BRIDGE_VLAN_INFO_RANGE_BEGIN).bytes());
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(203, 23, bridge.BRIDGE_VLAN_INFO_RANGE_END).bytes());
    // A range of two has nothing in between.
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(300, 30, bridge.BRIDGE_VLAN_INFO_RANGE_BEGIN).bytes());
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(301, 31, bridge.BRIDGE_VLAN_INFO_RANGE_END).bytes());
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(400, 40, 0).bytes());

    const msg = bridge.BridgeLinkMsg{ .link_index = 6, .af_spec = spec.bytes() };
    const expected = [_]TunnelInfo{
        .{ .link_index = 6, .tun_id = 100, .vid = 10 },
        .{ .link_index = 6, .tun_id = 200, .vid = 20 },
        .{ .link_index = 6, .tun_id = 201, .vid = 21 },
        .{ .link_index = 6, .tun_id = 202, .vid = 22 },
        .{ .link_index = 6, .tun_id = 203, .vid = 23 },
        .{ .link_index = 6, .tun_id = 300, .vid = 30 },
        .{ .link_index = 6, .tun_id = 301, .vid = 31 },
        .{ .link_index = 6, .tun_id = 400, .vid = 40 },
    };
    var tunnels = msg.tunnels();
    for (expected) |want| try testing.expectEqual(want, tunnels.next().?);
    try testing.expect(tunnels.next() == null);
    try testing.expect(tunnels.next() == null);
}

test "tunnel mappings: malformed input" {
    var spec = MsgBuilder{};
    // A range end with nothing before it stands for itself.
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(50, 5, bridge.BRIDGE_VLAN_INFO_RANGE_END).bytes());
    // A range end that does not lie after its beginning adds nothing.
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, tunnelInfo(40, 4, bridge.BRIDGE_VLAN_INFO_RANGE_END).bytes());
    // Attributes too short to hold their value read as zero.
    var short = MsgBuilder{};
    short.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_ID, &.{ 1, 2 });
    short.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_VID, &.{1});
    short.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_FLAGS, &.{});
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, short.bytes());
    spec.attr(bridge.IFLA_BRIDGE_VLAN_TUNNEL_INFO, &.{});

    const msg = bridge.BridgeLinkMsg{ .link_index = 2, .af_spec = spec.bytes() };
    var tunnels = msg.tunnels();
    try testing.expectEqual(TunnelInfo{ .link_index = 2, .tun_id = 50, .vid = 5 }, tunnels.next().?);
    try testing.expectEqual(TunnelInfo{ .link_index = 2, .tun_id = 40, .vid = 4 }, tunnels.next().?);
    try testing.expectEqual(TunnelInfo{ .link_index = 2 }, tunnels.next().?);
    try testing.expectEqual(TunnelInfo{ .link_index = 2 }, tunnels.next().?);
    try testing.expect(tunnels.next() == null);
}

test "parseBridgeVniMsg lists single VNIs and ranges" {
    var single = MsgBuilder{};
    single.attr(bridge.VXLAN_VNIFILTER_ENTRY_START, &nl.uint32Attr(100));
    var range = MsgBuilder{};
    range.attr(bridge.VXLAN_VNIFILTER_ENTRY_START, &nl.uint32Attr(200));
    range.attr(bridge.VXLAN_VNIFILTER_ENTRY_END, &nl.uint32Attr(210));
    // VXLAN_VNIFILTER_ENTRY_GROUP = 3 is not decoded.
    range.attr(3, &.{ 239, 1, 1, 1 });
    var short = MsgBuilder{};
    short.attr(bridge.VXLAN_VNIFILTER_ENTRY_START, &.{ 1, 2 });
    short.attr(bridge.VXLAN_VNIFILTER_ENTRY_END, &.{});

    var m = MsgBuilder{};
    m.header(bridge.TunnelMsg{ .family = bridge.AF_BRIDGE, .ifindex = 14 });
    m.attr(bridge.VXLAN_VNIFILTER_ENTRY | nl.NLA_F_NESTED, single.bytes());
    m.attr(5, &.{ 1, 2, 3, 4 });
    m.attr(bridge.VXLAN_VNIFILTER_ENTRY | nl.NLA_F_NESTED, range.bytes());
    m.attr(bridge.VXLAN_VNIFILTER_ENTRY | nl.NLA_F_NESTED, short.bytes());

    var msg = bridge.parseBridgeVniMsg(m.bytes()).?;
    try testing.expectEqual(@as(i32, 14), msg.link_index);
    try testing.expectEqual(bridge.BridgeVniInfo{ .link_index = 14, .vni = 100, .vni_end = 0 }, msg.next().?);
    try testing.expectEqual(bridge.BridgeVniInfo{ .link_index = 14, .vni = 200, .vni_end = 210 }, msg.next().?);
    try testing.expectEqual(bridge.BridgeVniInfo{ .link_index = 14 }, msg.next().?);
    try testing.expect(msg.next() == null);

    try testing.expect(bridge.parseBridgeVniMsg(&.{ 7, 0, 0, 0, 1, 0, 0 }) == null);
    var bare = bridge.parseBridgeVniMsg(&.{ 7, 0, 0, 0, 1, 0, 0, 0 }).?;
    try testing.expect(bare.next() == null);
}

test "bridge values print like their upstream counterparts" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings(
        "{Flags:6 Vid:1}",
        try std.fmt.bufPrint(&buf, "{f}", .{BridgeVlanInfo{ .flags = 6, .vid = 1 }}),
    );
    try testing.expectEqualStrings(
        "{Vni:200 VniEnd:210}",
        try std.fmt.bufPrint(&buf, "{f}", .{bridge.BridgeVniInfo{ .vni = 200, .vni_end = 210 }}),
    );
}

// --- Kernel-backed tests ----------------------------------------------------

const ENOENT = 2;
const EINVAL = 22;
const EOPNOTSUPP = 95;

// Attribute numbers of the link kinds used below.
const IFLA_BR_VLAN_FILTERING = 7;
const IFLA_VXLAN_LOCAL = 4;
const IFLA_VXLAN_LEARNING = 7;
const IFLA_VXLAN_PORT = 15;
const IFLA_VXLAN_COLLECT_METADATA = 25;
const IFLA_VXLAN_VNIFILTER = 30;
const IFLA_BRPORT_VLAN_TUNNEL = 29;

// Skips the test when the kernel lacks what the request needs.
fn run(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) !void {
    const result = req.executeAlloc(sock, testing.allocator) catch |err| {
        if (sock.last_errno == EOPNOTSUPP or sock.last_errno == ENOENT) return error.SkipZigTest;
        return err;
    };
    for (result) |item| testing.allocator.free(item);
    testing.allocator.free(result);
}

// Creates a link of the given kind with raw IFLA_INFO_DATA.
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

    try run(sock, &req);
    return (try link.linkByName(sock, name)).index;
}

fn delLink(sock: *nl.NetlinkSocket, index: i32) void {
    link.linkDel(sock, index) catch {};
}

fn addFilteringBridge(sock: *nl.NetlinkSocket, name: []const u8) !i32 {
    var data = MsgBuilder{};
    data.attr(IFLA_BR_VLAN_FILTERING, &.{1});
    return addLink(sock, name, "bridge", data.bytes());
}

// A VXLAN device in metadata mode, as needed for VLAN tunnelling and for
// VNI filtering.
fn addVxlan(sock: *nl.NetlinkSocket, name: []const u8, port: u16, vni_filter: bool) !i32 {
    var data = MsgBuilder{};
    data.attr(IFLA_VXLAN_LOCAL, &.{ 10, 0, 1, 1 });
    data.attr(IFLA_VXLAN_LEARNING, &.{0});
    data.attr(IFLA_VXLAN_PORT, &nl.uint16AttrBE(port));
    data.attr(IFLA_VXLAN_COLLECT_METADATA, &.{1});
    if (vni_filter) data.attr(IFLA_VXLAN_VNIFILTER, &.{1});
    return addLink(sock, name, "vxlan", data.bytes());
}

// Turns on VLAN tunnelling on a bridge port.
fn setVlanTunnel(sock: *nl.NetlinkSocket, port: i32) !void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    var msg = nl.IfInfoMsg{ .family = bridge.AF_BRIDGE, .index = port };
    req.addData(std.mem.asBytes(&msg));
    var info = MsgBuilder{};
    info.attr(IFLA_BRPORT_VLAN_TUNNEL, &.{1});
    var protinfo = MsgBuilder{};
    protinfo.attr(nl.IFLA_PROTINFO | nl.NLA_F_NESTED, info.bytes());
    req.addData(protinfo.bytes());
    try run(sock, &req);
}

fn expectVlans(sock: *nl.NetlinkSocket, index: i32, expected: []const BridgeVlanInfo) !void {
    // Once out of the list of every link, once asking for the link alone.
    const all = try bridge.bridgeVlanList(sock, 0, testing.allocator);
    defer testing.allocator.free(all);
    var n: usize = 0;
    for (all) |entry| {
        if (entry.link_index != index) continue;
        try testing.expect(n < expected.len);
        try testing.expectEqual(expected[n], entry.info);
        n += 1;
    }
    try testing.expectEqual(expected.len, n);

    const own = try bridge.bridgeVlanList(sock, index, testing.allocator);
    defer testing.allocator.free(own);
    try testing.expectEqual(expected.len, own.len);
    for (own, expected) |entry, want| {
        try testing.expectEqual(index, entry.link_index);
        try testing.expectEqual(want, entry.info);
    }
}

test "bridge VLANs: add, add range, list and delete" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const br = try addFilteringBridge(&sock, "zt_vlbr");
    defer delLink(&sock, br);

    // A filtering bridge starts with VLAN 1 as its untagged port VLAN.
    try expectVlans(&sock, br, &.{.{ .flags = 6, .vid = 1 }});
    {
        const own = try bridge.bridgeVlanList(&sock, br, testing.allocator);
        defer testing.allocator.free(own);
        try testing.expect(own[0].info.portVid() and own[0].info.egressUntag());
    }

    const port = try addLink(&sock, "zt_vlp0", "dummy", &.{});
    defer delLink(&sock, port);
    try link.linkSetMaster(&sock, port, br);

    try bridge.bridgeVlanAdd(&sock, port, 2, .{});
    try bridge.bridgeVlanAdd(&sock, port, 3, .{ .pvid = true, .untagged = true });
    try bridge.bridgeVlanAddRange(&sock, port, 4, 6, .{});

    try expectVlans(&sock, br, &.{.{ .flags = 6, .vid = 1 }});
    // VLAN 3 took over as the port VLAN from VLAN 1.
    try expectVlans(&sock, port, &.{
        .{ .flags = 4, .vid = 1 },
        .{ .flags = 0, .vid = 2 },
        .{ .flags = 6, .vid = 3 },
        .{ .flags = 0, .vid = 4 },
        .{ .flags = 0, .vid = 5 },
        .{ .flags = 0, .vid = 6 },
    });

    try bridge.bridgeVlanDel(&sock, port, 2, .{});
    try bridge.bridgeVlanDelRange(&sock, port, 4, 5, .{});
    try expectVlans(&sock, port, &.{
        .{ .flags = 4, .vid = 1 },
        .{ .flags = 6, .vid = 3 },
        .{ .flags = 0, .vid = 6 },
    });

    // On the bridge itself, with `self`; the port is not affected.
    try bridge.bridgeVlanAdd(&sock, br, 10, .{ .self = true });
    try bridge.bridgeVlanAddRange(&sock, br, 20, 21, .{ .untagged = true, .self = true });
    try expectVlans(&sock, br, &.{
        .{ .flags = 6, .vid = 1 },
        .{ .flags = 0, .vid = 10 },
        .{ .flags = 4, .vid = 20 },
        .{ .flags = 4, .vid = 21 },
    });
    try bridge.bridgeVlanDel(&sock, br, 10, .{ .self = true });
    try bridge.bridgeVlanDelRange(&sock, br, 20, 21, .{ .self = true });
    try expectVlans(&sock, br, &.{.{ .flags = 6, .vid = 1 }});
    try expectVlans(&sock, port, &.{
        .{ .flags = 4, .vid = 1 },
        .{ .flags = 6, .vid = 3 },
        .{ .flags = 0, .vid = 6 },
    });

    // A VLAN id out of range is refused.
    try testing.expectError(error.NetlinkError, bridge.bridgeVlanAdd(&sock, port, 4095, .{}));
}

fn expectTunnels(sock: *nl.NetlinkSocket, index: i32, expected: []const TunnelInfo) !void {
    const tunnels = try bridge.bridgeVlanTunnelShow(sock, index, testing.allocator);
    defer testing.allocator.free(tunnels);
    try testing.expectEqualSlices(TunnelInfo, expected, tunnels);
}

test "bridge VLAN tunnel mappings: add, show and delete, single and range" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const br = try addFilteringBridge(&sock, "zt_tibr");
    defer delLink(&sock, br);
    const vxlan = try addVxlan(&sock, "zt_tivx", 4789, false);
    defer delLink(&sock, vxlan);
    try link.linkSetMaster(&sock, vxlan, br);
    try setVlanTunnel(&sock, vxlan);

    try bridge.bridgeVlanAdd(&sock, vxlan, 10, .{});
    try bridge.bridgeVlanAdd(&sock, vxlan, 11, .{});
    try bridge.bridgeVlanAdd(&sock, vxlan, 12, .{});

    try bridge.bridgeVlanAddTunnelInfo(&sock, vxlan, 10, 20, .{});
    try expectTunnels(&sock, vxlan, &.{.{ .link_index = vxlan, .tun_id = 20, .vid = 10 }});
    // Nothing else in this namespace maps VLANs to tunnels.
    try expectTunnels(&sock, 0, &.{.{ .link_index = vxlan, .tun_id = 20, .vid = 10 }});

    try bridge.bridgeVlanDelTunnelInfo(&sock, vxlan, 10, 20, .{});
    try expectTunnels(&sock, 0, &.{});

    // Tunnel id 0 is an id like any other; the VLANs themselves stay.
    const before = try bridge.bridgeVlanList(&sock, vxlan, testing.allocator);
    defer testing.allocator.free(before);
    try bridge.bridgeVlanAddTunnelInfo(&sock, vxlan, 10, 0, .{});
    try expectTunnels(&sock, vxlan, &.{.{ .link_index = vxlan, .tun_id = 0, .vid = 10 }});
    try bridge.bridgeVlanDelTunnelInfo(&sock, vxlan, 10, 0, .{});
    try expectTunnels(&sock, vxlan, &.{});
    const after = try bridge.bridgeVlanList(&sock, vxlan, testing.allocator);
    defer testing.allocator.free(after);
    try testing.expectEqualSlices(bridge.BridgeVlanEntry, before, after);

    // Half a range is refused rather than cut to its first VLAN.
    try testing.expectError(error.NetlinkError, bridge.bridgeVlanAddRangeTunnelInfoRange(&sock, vxlan, 10, 12, 20, 0, .{}));
    try expectTunnels(&sock, vxlan, &.{});

    // The kernel reports a range by its ends; the middle is filled in.
    try bridge.bridgeVlanAddRangeTunnelInfoRange(&sock, vxlan, 10, 12, 20, 22, .{});
    try expectTunnels(&sock, vxlan, &.{
        .{ .link_index = vxlan, .tun_id = 20, .vid = 10 },
        .{ .link_index = vxlan, .tun_id = 21, .vid = 11 },
        .{ .link_index = vxlan, .tun_id = 22, .vid = 12 },
    });

    try bridge.bridgeVlanDelRangeTunnelInfoRange(&sock, vxlan, 10, 12, 20, 22, .{});
    try expectTunnels(&sock, 0, &.{});
}

test "bridgeVlanTunnelShow of one device among several" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const br = try addFilteringBridge(&sock, "zt_tsbr");
    defer delLink(&sock, br);
    const vxlan0 = try addVxlan(&sock, "zt_tsvx0", 4789, false);
    defer delLink(&sock, vxlan0);
    const vxlan1 = try addVxlan(&sock, "zt_tsvx1", 4790, false);
    defer delLink(&sock, vxlan1);
    for ([_]i32{ vxlan0, vxlan1 }) |vxlan| {
        try link.linkSetMaster(&sock, vxlan, br);
        try setVlanTunnel(&sock, vxlan);
    }

    try bridge.bridgeVlanAdd(&sock, vxlan0, 10, .{});
    try bridge.bridgeVlanAddTunnelInfo(&sock, vxlan0, 10, 100, .{});
    try bridge.bridgeVlanAdd(&sock, vxlan0, 11, .{});
    // Not adjacent to the first mapping's tunnel id, so no range forms.
    try bridge.bridgeVlanAddTunnelInfo(&sock, vxlan0, 11, 111, .{});
    try bridge.bridgeVlanAdd(&sock, vxlan1, 20, .{});
    try bridge.bridgeVlanAddTunnelInfo(&sock, vxlan1, 20, 200, .{});

    try expectTunnels(&sock, vxlan0, &.{
        .{ .link_index = vxlan0, .tun_id = 100, .vid = 10 },
        .{ .link_index = vxlan0, .tun_id = 111, .vid = 11 },
    });
    try expectTunnels(&sock, vxlan1, &.{.{ .link_index = vxlan1, .tun_id = 200, .vid = 20 }});
    try expectTunnels(&sock, br, &.{});

    const all = try bridge.bridgeVlanTunnelShow(&sock, 0, testing.allocator);
    defer testing.allocator.free(all);
    try testing.expectEqual(@as(usize, 3), all.len);
}

fn expectVnis(sock: *nl.NetlinkSocket, index: i32, expected: []const bridge.BridgeVniInfo) !void {
    for ([_]i32{ 0, index }) |filter| {
        const all = try bridge.bridgeVniList(sock, filter, testing.allocator);
        defer testing.allocator.free(all);
        var n: usize = 0;
        for (all) |entry| {
            if (entry.link_index != index) continue;
            try testing.expect(n < expected.len);
            try testing.expectEqual(expected[n], entry);
            n += 1;
        }
        try testing.expectEqual(expected.len, n);
    }
}

test "VXLAN VNI filter: add, list and delete, single and range" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const vxlan = addVxlan(&sock, "zt_vnivx", 4789, true) catch |err| {
        // VNI filtering needs Linux 5.18.
        if (sock.last_errno == EINVAL) return error.SkipZigTest;
        return err;
    };
    defer delLink(&sock, vxlan);

    bridge.bridgeVniAdd(&sock, vxlan, 100) catch |err| {
        if (sock.last_errno == EOPNOTSUPP) return error.SkipZigTest;
        return err;
    };
    try expectVnis(&sock, vxlan, &.{.{ .link_index = vxlan, .vni = 100, .vni_end = 0 }});

    try bridge.bridgeVniDel(&sock, vxlan, 100);
    try expectVnis(&sock, vxlan, &.{});

    try bridge.bridgeVniAddRange(&sock, vxlan, 200, 210);
    try expectVnis(&sock, vxlan, &.{.{ .link_index = vxlan, .vni = 200, .vni_end = 210 }});

    // Not adjacent to the range, so listed on its own.
    try bridge.bridgeVniAdd(&sock, vxlan, 300);
    try expectVnis(&sock, vxlan, &.{
        .{ .link_index = vxlan, .vni = 200, .vni_end = 210 },
        .{ .link_index = vxlan, .vni = 300, .vni_end = 0 },
    });

    try bridge.bridgeVniDelRange(&sock, vxlan, 200, 210);
    try bridge.bridgeVniDel(&sock, vxlan, 300);
    try expectVnis(&sock, vxlan, &.{});

    // A device without VNI filtering has no filter to change.
    const plain = try addVxlan(&sock, "zt_vnivy", 4790, false);
    defer delLink(&sock, plain);
    try testing.expectError(error.NetlinkError, bridge.bridgeVniAdd(&sock, plain, 100));
}
