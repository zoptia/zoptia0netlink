const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const link = @import("link.zig");
const ls = @import("link_set.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

const ENOENT: u32 = 2;
const EINVAL: u32 = 22;
const EOPNOTSUPP: u32 = 95;

const hdr_len = @sizeOf(nl.IfInfoMsg);

// --- Helpers ----------------------------------------------------------------

fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

// Follows a chain of nested attribute types.
fn findPath(data: []const u8, path: []const u16) ?[]const u8 {
    var cur = data;
    for (path) |attr_type| cur = findAttr(cur, attr_type) orelse return null;
    return cur;
}

fn countAttrs(data: []const u8) usize {
    var n: usize = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |_| n += 1;
    return n;
}

fn header(req: *const nl.NetlinkRequest) nl.IfInfoMsg {
    return nl.bytesAsValue(nl.IfInfoMsg, &req.data_buf);
}

fn attrsOf(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[hdr_len..req.data_len];
}

// The attribute type as it is on the wire, flags included.
fn wireType(attrs: []const u8) u16 {
    return std.mem.readInt(u16, attrs[2..4], native_endian);
}

fn newReq() nl.NetlinkRequest {
    return nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
}

// A request that only identifies the link: nothing but the index is set.
fn expectPlainHeader(req: *const nl.NetlinkRequest, family: u8, index: i32) !void {
    const hdr = header(req);
    try testing.expectEqual(family, hdr.family);
    try testing.expectEqual(index, hdr.index);
    try testing.expectEqual(@as(u16, 0), hdr.type_);
    try testing.expectEqual(@as(u32, 0), hdr.flags);
    try testing.expectEqual(@as(u32, 0), hdr.change);
    try testing.expect(!req.overflowed);
}

// Minimal attribute encoder, independent of the one under test.
const Buf = struct {
    data: [2048]u8 = undefined,
    len: usize = 0,

    fn put(self: *Buf, attr_type: u16, payload: []const u8) void {
        const len = 4 + payload.len;
        const aligned = (len + 3) & ~@as(usize, 3);
        const out = self.data[self.len..][0..aligned];
        @memset(out, 0);
        std.mem.writeInt(u16, out[0..2], @intCast(len), native_endian);
        std.mem.writeInt(u16, out[2..4], attr_type, native_endian);
        @memcpy(out[4..][0..payload.len], payload);
        self.len += aligned;
    }

    fn bytes(self: *const Buf) []const u8 {
        return self.data[0..self.len];
    }
};

// --- Request builders -------------------------------------------------------

test "set flags request carries flags and change mask only" {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    ls.buildSetFlagsRequest(&req, 7, nl.IFF_ALLMULTI, nl.IFF_ALLMULTI);
    try testing.expectEqual(@as(u32, hdr_len), req.data_len);
    var hdr = header(&req);
    try testing.expectEqual(nl.FAMILY_ALL, hdr.family);
    try testing.expectEqual(@as(i32, 7), hdr.index);
    try testing.expectEqual(@as(u32, 0x200), hdr.flags);
    try testing.expectEqual(@as(u32, 0x200), hdr.change);

    // Clearing a flag: the bit is in the mask but not in the flags.
    req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    ls.buildSetFlagsRequest(&req, 7, 0, nl.IFF_MULTICAST);
    hdr = header(&req);
    try testing.expectEqual(@as(u32, 0), hdr.flags);
    try testing.expectEqual(@as(u32, 0x1000), hdr.change);
}

test "set u32 request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    var req = newReq();
    ls.buildSetU32Request(&req, 3, nl.IFLA_TXQLEN, 500);
    const expected = [_]u8{
        0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, index 3
        8, 0, 13, 0, 0xf4, 0x01, 0, 0, // IFLA_TXQLEN = 500
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "set u32 request attribute types" {
    const cases = [_]struct { u16, u32 }{
        .{ nl.IFLA_GROUP, 42 },
        .{ nl.IFLA_GSO_MAX_SEGS, 32 },
        .{ nl.IFLA_GSO_MAX_SIZE, 32768 },
        .{ nl.IFLA_GRO_MAX_SIZE, 32768 },
        .{ nl.IFLA_GSO_IPV4_MAX_SIZE, 32768 },
        .{ nl.IFLA_GRO_IPV4_MAX_SIZE, 32768 },
        .{ nl.IFLA_NET_NS_PID, 1234 },
        .{ nl.IFLA_NET_NS_FD, 5 },
    };
    for (cases) |case| {
        var req = newReq();
        ls.buildSetU32Request(&req, 9, case[0], case[1]);
        try expectPlainHeader(&req, nl.FAMILY_ALL, 9);
        try testing.expectEqual(@as(usize, 1), countAttrs(attrsOf(&req)));
        const value = findAttr(attrsOf(&req), case[0]).?;
        try testing.expectEqual(@as(usize, 4), value.len);
        try testing.expectEqual(case[1], nl.readUint32(value));
    }
}

test "attribute numbers match the kernel" {
    try testing.expectEqual(@as(u16, 13), nl.IFLA_TXQLEN);
    try testing.expectEqual(@as(u16, 27), nl.IFLA_GROUP);
    try testing.expectEqual(@as(u16, 19), nl.IFLA_NET_NS_PID);
    try testing.expectEqual(@as(u16, 28), nl.IFLA_NET_NS_FD);
    try testing.expectEqual(@as(u16, 40), nl.IFLA_GSO_MAX_SEGS);
    try testing.expectEqual(@as(u16, 41), nl.IFLA_GSO_MAX_SIZE);
    try testing.expectEqual(@as(u16, 58), nl.IFLA_GRO_MAX_SIZE);
    try testing.expectEqual(@as(u16, 63), nl.IFLA_GSO_IPV4_MAX_SIZE);
    try testing.expectEqual(@as(u16, 64), nl.IFLA_GRO_IPV4_MAX_SIZE);
    try testing.expectEqual(@as(u16, 20), nl.IFLA_IFALIAS);
    try testing.expectEqual(@as(u16, 53), nl.IFLA_ALT_IFNAME);
    try testing.expectEqual(@as(u16, 22), nl.IFLA_VFINFO_LIST);
    try testing.expectEqual(@as(u16, 26), nl.IFLA_AF_SPEC);
    try testing.expectEqual(@as(u16, 12), nl.IFLA_PROTINFO);
    try testing.expectEqual(@as(u16, 5), nl.IFLA_INFO_SLAVE_DATA);
    try testing.expectEqual(@as(u32, 7), linux.AF.BRIDGE);
}

test "VF structs have the kernel's sizes" {
    try testing.expectEqual(@as(usize, 36), @sizeOf(ls.VfMac));
    try testing.expectEqual(@as(usize, 12), @sizeOf(ls.VfVlan));
    try testing.expectEqual(@as(usize, 16), @sizeOf(ls.VfVlanInfo));
    try testing.expectEqual(@as(usize, 12), @offsetOf(ls.VfVlanInfo, "vlan_proto"));
    try testing.expectEqual(@as(usize, 8), @sizeOf(ls.VfTxRate));
    try testing.expectEqual(@as(usize, 12), @sizeOf(ls.VfRate));
    try testing.expectEqual(@as(usize, 8), @sizeOf(ls.VfToggle));
    try testing.expectEqual(@as(usize, 8), @sizeOf(ls.VfLinkState));
    if (@import("builtin").target.cpu.arch == .x86_64) {
        try testing.expectEqual(@as(usize, 16), @sizeOf(ls.VfGuid));
        try testing.expectEqual(@as(usize, 8), @offsetOf(ls.VfGuid, "guid"));
    }
}

test "alias request" {
    var req = newReq();
    try ls.buildSetAliasRequest(&req, 4, "barAlias");
    try expectPlainHeader(&req, nl.FAMILY_ALL, 4);
    try testing.expectEqual(@as(usize, 1), countAttrs(attrsOf(&req)));
    // Sent without a trailing NUL.
    try testing.expectEqualStrings("barAlias", findAttr(attrsOf(&req), nl.IFLA_IFALIAS).?);

    // An empty alias is a valid request: it removes the alias.
    req = newReq();
    try ls.buildSetAliasRequest(&req, 4, "");
    try testing.expectEqual(@as(usize, 0), findAttr(attrsOf(&req), nl.IFLA_IFALIAS).?.len);
    try testing.expectEqual(@as(u32, hdr_len + 4), req.data_len);

    const longest: [ls.max_alias_len]u8 = @splat('a');
    req = newReq();
    try ls.buildSetAliasRequest(&req, 4, &longest);
    try testing.expectEqual(@as(usize, 255), findAttr(attrsOf(&req), nl.IFLA_IFALIAS).?.len);

    const too_long: [ls.max_alias_len + 1]u8 = @splat('a');
    req = newReq();
    try testing.expectError(error.InvalidName, ls.buildSetAliasRequest(&req, 4, &too_long));
    try testing.expectEqual(@as(u32, 0), req.data_len);
}

test "alternative name request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    var req = nl.NetlinkRequest.init(ls.RTM_NEWLINKPROP, nl.NLM_F_ACK);
    try ls.buildAltNameRequest(&req, 2, "altname");
    const expected = [_]u8{
        0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, index 2
        16, 0, 52, 0x80, // IFLA_PROP_LIST | NLA_F_NESTED
        11, 0, 53, 0, 'a', 'l', 't', 'n', 'a', 'm', 'e', 0, // IFLA_ALT_IFNAME + padding
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
    try testing.expectEqual(@as(u16, 108), req.hdr.type_);
    try testing.expectEqual(@as(u16, 109), ls.RTM_DELLINKPROP);
}

test "alternative name length limits" {
    var req = newReq();
    try testing.expectError(error.InvalidName, ls.buildAltNameRequest(&req, 2, ""));

    const too_long: [ls.max_alt_name_len + 1]u8 = @splat('n');
    try testing.expectError(error.InvalidName, ls.buildAltNameRequest(&req, 2, &too_long));
    try testing.expectEqual(@as(u32, 0), req.data_len);

    const longest: [ls.max_alt_name_len]u8 = @splat('n');
    try ls.buildAltNameRequest(&req, 2, &longest);
    const name = findPath(attrsOf(&req), &.{ ls.IFLA_PROP_LIST, nl.IFLA_ALT_IFNAME }).?;
    try testing.expectEqual(@as(usize, 127), name.len);
}

test "IPv6 address generation mode request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    var req = newReq();
    ls.buildSetIP6AddrGenModeRequest(&req, 5, ls.IN6_ADDR_GEN_MODE_STABLE_PRIVACY);
    const expected = [_]u8{
        0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, index 5
        16, 0, 26, 0, // IFLA_AF_SPEC
        12, 0, 10, 0, // AF_INET6
        5, 0, 8, 0, 2, 0, 0, 0, // IFLA_INET6_ADDR_GEN_MODE = 2
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

// The payload of the single attribute inside IFLA_VFINFO_LIST / IFLA_VF_INFO.
fn vfAttr(req: *const nl.NetlinkRequest, attr_type: u16) ![]const u8 {
    try expectPlainHeader(req, nl.FAMILY_ALL, 6);
    try testing.expectEqual(@as(usize, 1), countAttrs(attrsOf(req)));
    // The containers go out without NLA_F_NESTED.
    try testing.expectEqual(nl.IFLA_VFINFO_LIST, wireType(attrsOf(req)));
    const list = findAttr(attrsOf(req), nl.IFLA_VFINFO_LIST).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(list));
    const info = findAttr(list, ls.IFLA_VF_INFO).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(info));
    return findAttr(info, attr_type) orelse error.AttrNotFound;
}

test "VF hardware address request" {
    var req = newReq();
    try ls.buildSetVfRequest(&req, 6, 3, .{ .hardware_addr = &.{ 0x00, 0x12, 0x34, 0x56, 0x78, 0xab } });
    const data = try vfAttr(&req, ls.IFLA_VF_MAC);
    try testing.expectEqual(@as(usize, 36), data.len);
    try testing.expectEqual(@as(u32, 3), nl.readUint32(data));
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x12, 0x34, 0x56, 0x78, 0xab }, data[4..10]);
    // The rest of the 32-byte address field is zero.
    try testing.expect(std.mem.allEqual(u8, data[10..], 0));

    // A full-length (for example InfiniBand) address fills the field.
    const full: [ls.max_addr_len]u8 = @splat(0x5a);
    req = newReq();
    try ls.buildSetVfRequest(&req, 6, 0, .{ .hardware_addr = &full });
    try testing.expectEqualSlices(u8, &full, (try vfAttr(&req, ls.IFLA_VF_MAC))[4..]);

    const too_long: [ls.max_addr_len + 1]u8 = @splat(0x5a);
    req = newReq();
    try testing.expectError(error.InvalidHardwareAddr, ls.buildSetVfRequest(&req, 6, 0, .{ .hardware_addr = &too_long }));
    try testing.expectEqual(@as(u32, 0), req.data_len);
}

test "VF vlan request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    var req = newReq();
    try ls.buildSetVfRequest(&req, 6, 1, .{ .vlan = .{ .vlan = 100, .qos = 5 } });
    const expected = [_]u8{
        0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, index 6
        24, 0, 22, 0, // IFLA_VFINFO_LIST
        20, 0, 1, 0, // IFLA_VF_INFO
        16, 0, 2, 0, // IFLA_VF_VLAN
        1, 0, 0, 0, 100, 0, 0, 0, 5, 0, 0, 0, // vf, vlan, qos
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "VF vlan with protocol request" {
    var req = newReq();
    try ls.buildSetVfRequest(&req, 6, 2, .{ .vlan_proto = .{ .vlan = 200, .qos = 3, .proto = 0x88a8 } });
    try expectPlainHeader(&req, nl.FAMILY_ALL, 6);
    const data = findPath(attrsOf(&req), &.{ nl.IFLA_VFINFO_LIST, ls.IFLA_VF_INFO, ls.IFLA_VF_VLAN_LIST, ls.IFLA_VF_VLAN_INFO }).?;
    try testing.expectEqual(@as(usize, 16), data.len);
    try testing.expectEqual(@as(u32, 2), nl.readUint32(data[0..]));
    try testing.expectEqual(@as(u32, 200), nl.readUint32(data[4..]));
    try testing.expectEqual(@as(u32, 3), nl.readUint32(data[8..]));
    // The protocol is big-endian, the padding after it zero.
    try testing.expectEqualSlices(u8, &.{ 0x88, 0xa8, 0, 0 }, data[12..16]);
    // The plain VLAN attribute is not sent alongside.
    try testing.expect(findPath(attrsOf(&req), &.{ nl.IFLA_VFINFO_LIST, ls.IFLA_VF_INFO, ls.IFLA_VF_VLAN }) == null);
}

test "VF rate, state, spoofchk and trust requests" {
    var req = newReq();
    try ls.buildSetVfRequest(&req, 6, 4, .{ .tx_rate = 1000 });
    var data = try vfAttr(&req, ls.IFLA_VF_TX_RATE);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(4) ++ nl.uint32Attr(1000)), data);

    req = newReq();
    try ls.buildSetVfRequest(&req, 6, 4, .{ .rate = .{ .min = 10, .max = 100 } });
    data = try vfAttr(&req, ls.IFLA_VF_RATE);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(4) ++ nl.uint32Attr(10) ++ nl.uint32Attr(100)), data);

    req = newReq();
    try ls.buildSetVfRequest(&req, 6, 4, .{ .link_state = ls.IFLA_VF_LINK_STATE_DISABLE });
    data = try vfAttr(&req, ls.IFLA_VF_LINK_STATE);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(4) ++ nl.uint32Attr(2)), data);

    req = newReq();
    try ls.buildSetVfRequest(&req, 6, 4, .{ .spoofchk = true });
    data = try vfAttr(&req, ls.IFLA_VF_SPOOFCHK);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(4) ++ nl.uint32Attr(1)), data);

    req = newReq();
    try ls.buildSetVfRequest(&req, 6, 4, .{ .spoofchk = false });
    data = try vfAttr(&req, ls.IFLA_VF_SPOOFCHK);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(4) ++ nl.uint32Attr(0)), data);

    req = newReq();
    try ls.buildSetVfRequest(&req, 6, 4, .{ .trust = true });
    data = try vfAttr(&req, ls.IFLA_VF_TRUST);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(4) ++ nl.uint32Attr(1)), data);
}

test "VF GUID requests" {
    var req = newReq();
    try ls.buildSetVfRequest(&req, 6, 1, .{ .node_guid = 0x0011223344556677 });
    var data = try vfAttr(&req, ls.IFLA_VF_IB_NODE_GUID);
    try testing.expectEqual(@sizeOf(ls.VfGuid), data.len);
    try testing.expectEqual(@as(u32, 1), nl.readUint32(data));
    const guid_off = @offsetOf(ls.VfGuid, "guid");
    try testing.expectEqual(@as(u64, 0x0011223344556677), std.mem.readInt(u64, data[guid_off..][0..8], native_endian));
    // Padding between the fields is zero.
    try testing.expect(std.mem.allEqual(u8, data[4..guid_off], 0));

    req = newReq();
    try ls.buildSetVfRequest(&req, 6, 1, .{ .port_guid = 1 });
    data = try vfAttr(&req, ls.IFLA_VF_IB_PORT_GUID);
    try testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, data[guid_off..][0..8], native_endian));
}

test "bridge port flag request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    var req = newReq();
    ls.buildSetProtinfoRequest(&req, 8, ls.IFLA_BRPORT_MODE, &.{1});
    const expected = [_]u8{
        7, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, AF_BRIDGE, index 8
        12, 0, 12, 0x80, // IFLA_PROTINFO | NLA_F_NESTED
        5, 0, 4, 0, 1, 0, 0, 0, // IFLA_BRPORT_MODE = 1
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "bridge port group forward mask request" {
    var req = newReq();
    ls.buildSetProtinfoRequest(&req, 8, ls.IFLA_BRPORT_GROUP_FWD_MASK, &nl.uint16Attr(0x4008));
    try expectPlainHeader(&req, linux.AF.BRIDGE, 8);
    const value = findPath(attrsOf(&req), &.{ nl.IFLA_PROTINFO, ls.IFLA_BRPORT_GROUP_FWD_MASK }).?;
    try testing.expectEqual(@as(usize, 2), value.len);
    try testing.expectEqual(@as(u16, 0x4008), nl.readUint16(value));
}

test "link option request" {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    ls.buildSetInfoDataRequest(&req, 11, "bridge", ls.IFLA_BR_VLAN_DEFAULT_PVID, &nl.uint16Attr(100));
    try expectPlainHeader(&req, nl.FAMILY_ALL, 11);
    try testing.expectEqual(@as(usize, 1), countAttrs(attrsOf(&req)));
    const info = findAttr(attrsOf(&req), nl.IFLA_LINKINFO).?;
    try testing.expectEqual(@as(usize, 2), countAttrs(info));
    // The kind is sent without a trailing NUL.
    try testing.expectEqualStrings("bridge", findAttr(info, nl.IFLA_INFO_KIND).?);
    const data = findAttr(info, nl.IFLA_INFO_DATA).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(data));
    try testing.expectEqual(@as(u16, 100), nl.readUint16(findAttr(data, ls.IFLA_BR_VLAN_DEFAULT_PVID).?));
}

test "link option request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    ls.buildSetInfoDataRequest(&req, 1, "macvlan", ls.IFLA_MACVLAN_MODE, &nl.uint32Attr(@backingInt(ls.MacvlanMode.vepa)));
    const expected = [_]u8{
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, index 1
        28, 0, 18, 0, // IFLA_LINKINFO
        11, 0, 1, 0, 'm', 'a', 'c', 'v', 'l', 'a', 'n', 0, // IFLA_INFO_KIND + padding
        12, 0, 2, 0, // IFLA_INFO_DATA
        8, 0, 1, 0, 2, 0, 0, 0, // IFLA_MACVLAN_MODE = MACVLAN_MODE_VEPA
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "macvlan modes are the kernel's bits" {
    try testing.expectEqual(@as(u32, 1), @backingInt(ls.MacvlanMode.private));
    try testing.expectEqual(@as(u32, 2), @backingInt(ls.MacvlanMode.vepa));
    try testing.expectEqual(@as(u32, 4), @backingInt(ls.MacvlanMode.bridge));
    try testing.expectEqual(@as(u32, 8), @backingInt(ls.MacvlanMode.passthru));
    try testing.expectEqual(@as(u32, 16), @backingInt(ls.MacvlanMode.source));
}

const mac_a = [6]u8{ 0x02, 0, 0, 0, 0, 0x0a };
const mac_b = [6]u8{ 0x02, 0, 0, 0, 0, 0x0b };
const mac_c = [6]u8{ 0x02, 0, 0, 0, 0, 0x0c };

fn macvlanData(req: *const nl.NetlinkRequest, kind: []const u8) ![]const u8 {
    try expectPlainHeader(req, nl.FAMILY_ALL, 12);
    const info = findAttr(attrsOf(req), nl.IFLA_LINKINFO).?;
    try testing.expectEqualStrings(kind, findAttr(info, nl.IFLA_INFO_KIND).?);
    return findAttr(info, nl.IFLA_INFO_DATA).?;
}

test "macvlan source address requests" {
    // Add and delete carry the address directly.
    var req = newReq();
    ls.buildMacvlanMacAddrRequest(&req, 12, .macvlan, ls.MACVLAN_MACADDR_ADD, &.{mac_a});
    var data = try macvlanData(&req, "macvlan");
    try testing.expectEqual(@as(usize, 2), countAttrs(data));
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(data, ls.IFLA_MACVLAN_MACADDR_MODE).?));
    try testing.expectEqualSlices(u8, &mac_a, findAttr(data, ls.IFLA_MACVLAN_MACADDR).?);

    req = newReq();
    ls.buildMacvlanMacAddrRequest(&req, 12, .macvtap, ls.MACVLAN_MACADDR_DEL, &.{mac_b});
    data = try macvlanData(&req, "macvtap");
    try testing.expectEqual(@as(u32, 1), nl.readUint32(findAttr(data, ls.IFLA_MACVLAN_MACADDR_MODE).?));
    try testing.expectEqualSlices(u8, &mac_b, findAttr(data, ls.IFLA_MACVLAN_MACADDR).?);

    // Flush carries the mode only, whatever addresses are passed.
    req = newReq();
    ls.buildMacvlanMacAddrRequest(&req, 12, .macvlan, ls.MACVLAN_MACADDR_FLUSH, &.{mac_a});
    data = try macvlanData(&req, "macvlan");
    try testing.expectEqual(@as(usize, 1), countAttrs(data));
    try testing.expectEqual(@as(u32, 2), nl.readUint32(findAttr(data, ls.IFLA_MACVLAN_MACADDR_MODE).?));

    // Set nests the whole list, in order.
    req = newReq();
    ls.buildMacvlanMacAddrRequest(&req, 12, .macvlan, ls.MACVLAN_MACADDR_SET, &.{ mac_a, mac_b, mac_c });
    data = try macvlanData(&req, "macvlan");
    try testing.expectEqual(@as(usize, 2), countAttrs(data));
    try testing.expectEqual(@as(u32, 3), nl.readUint32(findAttr(data, ls.IFLA_MACVLAN_MACADDR_MODE).?));
    try testing.expect(findAttr(data, ls.IFLA_MACVLAN_MACADDR) == null);
    const list = findAttr(data, ls.IFLA_MACVLAN_MACADDR_DATA).?;
    var expected: Buf = .{};
    for ([_][6]u8{ mac_a, mac_b, mac_c }) |mac| expected.put(ls.IFLA_MACVLAN_MACADDR, &mac);
    try testing.expectEqualSlices(u8, expected.bytes(), list);

    // An empty set is an empty list, which clears the addresses.
    req = newReq();
    ls.buildMacvlanMacAddrRequest(&req, 12, .macvlan, ls.MACVLAN_MACADDR_SET, &.{});
    data = try macvlanData(&req, "macvlan");
    try testing.expectEqual(@as(usize, 0), findAttr(data, ls.IFLA_MACVLAN_MACADDR_DATA).?.len);
}

test "macvlan source address list too long for a request" {
    const many: [400][6]u8 = @splat(mac_a);
    var req = newReq();
    ls.buildMacvlanMacAddrRequest(&req, 12, .macvlan, ls.MACVLAN_MACADDR_SET, &many);
    try testing.expect(req.overflowed);

    // 300 addresses of 12 bytes each still fit, and every length is right.
    req = newReq();
    ls.buildMacvlanMacAddrRequest(&req, 12, .macvlan, ls.MACVLAN_MACADDR_SET, many[0..300]);
    try testing.expect(!req.overflowed);
    const data = try macvlanData(&req, "macvlan");
    try testing.expectEqual(@as(usize, 300), countAttrs(findAttr(data, ls.IFLA_MACVLAN_MACADDR_DATA).?));
}

test "bond slave queue id request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    ls.buildSetBondSlaveQueueIdRequest(&req, 9, 3);
    const expected = [_]u8{
        0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ifinfomsg, index 9
        16, 0, 18, 0, // IFLA_LINKINFO
        12, 0, 5, 0, // IFLA_INFO_SLAVE_DATA
        6, 0, 5, 0, 3, 0, 0, 0, // IFLA_BOND_SLAVE_QUEUE_ID = 3
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "bond ioctl argument" {
    const ifr = try ls.bondSlaveIfreq("zt_slave", "zt_bond");
    const raw = std.mem.asBytes(&ifr);
    // struct ifreq: the bond's name, then the slave's name in the union.
    try testing.expect(raw.len >= 32);
    try testing.expectEqualStrings("zt_bond", std.mem.sliceTo(raw[0..16], 0));
    try testing.expectEqualStrings("zt_slave", std.mem.sliceTo(raw[16..32], 0));
    try testing.expect(std.mem.allEqual(u8, raw[7..16], 0));
    try testing.expect(std.mem.allEqual(u8, raw[24..], 0));

    // 15 bytes is the longest name; the terminator still fits.
    const longest = try ls.bondSlaveIfreq("fifteen_chars_x", "fifteen_chars_y");
    try testing.expectEqual(@as(u8, 0), std.mem.asBytes(&longest)[15]);
    try testing.expectEqual(@as(u8, 0), std.mem.asBytes(&longest)[31]);

    try testing.expectError(error.NameTooLong, ls.bondSlaveIfreq("sixteen_chars_xx", "zt_bond"));
    try testing.expectError(error.NameTooLong, ls.bondSlaveIfreq("zt_slave", "sixteen_chars_xx"));

    try testing.expectEqual(@as(u32, 0x8990), ls.SIOCBONDENSLAVE);
    try testing.expectEqual(@as(u32, 0x8991), ls.SIOCBONDRELEASE);
    try testing.expectEqual(@as(u32, 0x8995), ls.SIOCBONDCHANGEACTIVE);
}

// --- Protinfo ---------------------------------------------------------------

test "protinfo dump request" {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    ls.buildGetProtinfoRequest(&req);
    try testing.expectEqual(@as(u32, hdr_len), req.data_len);
    try expectPlainHeader(&req, linux.AF.BRIDGE, 0);
}

// A bridge link dump message for port `index` with the given IFLA_PROTINFO
// payload.
fn protinfoMsg(out: *Buf, index: i32, protinfo: ?[]const u8) []const u8 {
    const hdr = nl.IfInfoMsg{ .family = linux.AF.BRIDGE, .index = index };
    @memcpy(out.data[0..hdr_len], std.mem.asBytes(&hdr));
    out.len = hdr_len;
    out.put(nl.IFLA_IFNAME, "zt_port\x00");
    out.put(nl.IFLA_MASTER, &nl.uint32Attr(2));
    if (protinfo) |p| out.put(nl.IFLA_PROTINFO | nl.NLA_F_NESTED, p);
    return out.bytes();
}

test "parse protinfo message" {
    var port: Buf = .{};
    port.put(1, &.{3}); // IFLA_BRPORT_STATE, not a flag
    port.put(ls.IFLA_BRPORT_MODE, &.{1});
    port.put(ls.IFLA_BRPORT_GUARD, &.{0});
    port.put(ls.IFLA_BRPORT_PROTECT, &.{1});
    port.put(ls.IFLA_BRPORT_FAST_LEAVE, &.{0});
    port.put(ls.IFLA_BRPORT_LEARNING, &.{1});
    port.put(ls.IFLA_BRPORT_UNICAST_FLOOD, &.{1});
    port.put(ls.IFLA_BRPORT_PROXYARP, &.{0});
    port.put(ls.IFLA_BRPORT_PROXYARP_WIFI, &.{1});
    port.put(ls.IFLA_BRPORT_VLAN_TUNNEL, &.{1});
    port.put(ls.IFLA_BRPORT_GROUP_FWD_MASK, &nl.uint16Attr(0xffff));
    port.put(ls.IFLA_BRPORT_NEIGH_SUPPRESS, &.{0});
    port.put(ls.IFLA_BRPORT_ISOLATED, &.{1});

    var msg: Buf = .{};
    const parsed = ls.parseProtinfoMsg(protinfoMsg(&msg, 17, port.bytes())).?;
    try testing.expectEqual(@as(i32, 17), parsed.index);
    try testing.expectEqual(ls.Protinfo{
        .hairpin = true,
        .guard = false,
        .root_block = true,
        .fast_leave = false,
        .learning = true,
        .flood = true,
        .proxy_arp = false,
        .proxy_arp_wifi = true,
        .vlan_tunnel = true,
        .neigh_suppress = false,
        .isolated = true,
    }, parsed.info);
}

test "parse protinfo: each attribute sets its own flag" {
    const cases = [_]struct { u16, ls.Protinfo }{
        .{ ls.IFLA_BRPORT_MODE, .{ .hairpin = true } },
        .{ ls.IFLA_BRPORT_GUARD, .{ .guard = true } },
        .{ ls.IFLA_BRPORT_FAST_LEAVE, .{ .fast_leave = true } },
        .{ ls.IFLA_BRPORT_PROTECT, .{ .root_block = true } },
        .{ ls.IFLA_BRPORT_LEARNING, .{ .learning = true } },
        .{ ls.IFLA_BRPORT_UNICAST_FLOOD, .{ .flood = true } },
        .{ ls.IFLA_BRPORT_PROXYARP, .{ .proxy_arp = true } },
        .{ ls.IFLA_BRPORT_PROXYARP_WIFI, .{ .proxy_arp_wifi = true } },
        .{ ls.IFLA_BRPORT_ISOLATED, .{ .isolated = true } },
        .{ ls.IFLA_BRPORT_NEIGH_SUPPRESS, .{ .neigh_suppress = true } },
        .{ ls.IFLA_BRPORT_VLAN_TUNNEL, .{ .vlan_tunnel = true } },
    };
    for (cases) |case| {
        var port: Buf = .{};
        port.put(case[0], &.{1});
        try testing.expectEqual(case[1], ls.parseProtinfo(port.bytes()));
        // A zero value clears nothing else and sets nothing.
        port = .{};
        port.put(case[0], &.{0});
        try testing.expectEqual(ls.Protinfo{}, ls.parseProtinfo(port.bytes()));
    }
}

test "parse protinfo: truncated and malformed input" {
    var msg: Buf = .{};
    var port: Buf = .{};
    port.put(ls.IFLA_BRPORT_MODE, &.{1});
    port.put(ls.IFLA_BRPORT_LEARNING, &.{1});
    const full = protinfoMsg(&msg, 17, port.bytes());

    // Shorter than the header.
    try testing.expect(ls.parseProtinfoMsg(&.{}) == null);
    try testing.expect(ls.parseProtinfoMsg(full[0 .. hdr_len - 1]) == null);
    // Header only, and header plus a cut-off attribute header.
    try testing.expect(ls.parseProtinfoMsg(full[0..hdr_len]) == null);
    try testing.expect(ls.parseProtinfoMsg(full[0 .. hdr_len + 3]) == null);
    // Cut anywhere inside IFLA_PROTINFO: the attribute's length no longer
    // fits, so it is not reported at all.
    var cut: usize = hdr_len;
    while (cut < full.len) : (cut += 1) {
        try testing.expect(ls.parseProtinfoMsg(full[0..cut]) == null);
    }
    try testing.expect(ls.parseProtinfoMsg(full) != null);

    // A message without IFLA_PROTINFO, as the bridge device itself sends.
    var bridge: Buf = .{};
    try testing.expect(ls.parseProtinfoMsg(protinfoMsg(&bridge, 2, null)) == null);

    // An empty IFLA_PROTINFO reports a port with no flags.
    var empty: Buf = .{};
    const no_flags = ls.parseProtinfoMsg(protinfoMsg(&empty, 5, &.{})).?;
    try testing.expectEqual(@as(i32, 5), no_flags.index);
    try testing.expectEqual(ls.Protinfo{}, no_flags.info);

    // Nested attributes: a flag without a value is skipped, and a cut-off
    // attribute ends the walk while keeping what came before it.
    var odd: Buf = .{};
    odd.put(ls.IFLA_BRPORT_GUARD, &.{});
    odd.put(ls.IFLA_BRPORT_MODE, &.{1});
    odd.put(ls.IFLA_BRPORT_LEARNING, &.{1});
    try testing.expectEqual(ls.Protinfo{ .hairpin = true, .learning = true }, ls.parseProtinfo(odd.bytes()));
    try testing.expectEqual(ls.Protinfo{ .hairpin = true }, ls.parseProtinfo(odd.bytes()[0 .. odd.len - 4]));
    try testing.expectEqual(ls.Protinfo{ .hairpin = true }, ls.parseProtinfo(odd.bytes()[0 .. odd.len - 7]));
    try testing.expectEqual(ls.Protinfo{}, ls.parseProtinfo(odd.bytes()[0..6]));
    // An attribute claiming more bytes than there are.
    try testing.expectEqual(ls.Protinfo{}, ls.parseProtinfo(&.{ 0xff, 0xff, 4, 0, 1 }));
    // An attribute length below the header size.
    try testing.expectEqual(ls.Protinfo{}, ls.parseProtinfo(&.{ 2, 0, 4, 0, 1, 0, 0, 0 }));
}

test "protinfo lists its enabled flags" {
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("", try std.fmt.bufPrint(&buf, "{f}", .{ls.Protinfo{}}));
    try testing.expectEqualStrings("Hairpin", try std.fmt.bufPrint(&buf, "{f}", .{ls.Protinfo{ .hairpin = true }}));
    try testing.expectEqualStrings(
        "Guard Learning Flood VlanTunnel",
        try std.fmt.bufPrint(&buf, "{f}", .{ls.Protinfo{ .guard = true, .learning = true, .flood = true, .vlan_tunnel = true }}),
    );
    try testing.expectEqualStrings(
        "Hairpin Guard FastLeave RootBlock Learning Flood ProxyArp ProxyArpWiFi Isolated NeighSuppress VlanTunnel",
        try std.fmt.bufPrint(&buf, "{f}", .{ls.Protinfo{
            .hairpin = true,
            .guard = true,
            .fast_leave = true,
            .root_block = true,
            .learning = true,
            .flood = true,
            .proxy_arp = true,
            .proxy_arp_wifi = true,
            .isolated = true,
            .neigh_suppress = true,
            .vlan_tunnel = true,
        }}),
    );
}

// --- Integration helpers ----------------------------------------------------

// A feature the running kernel lacks skips the test instead of failing it.
fn skipUnsupported(sock: *const nl.NetlinkSocket, err: anyerror) anyerror {
    if (err == error.NetlinkError and (sock.last_errno == ENOENT or sock.last_errno == EOPNOTSUPP)) {
        return error.SkipZigTest;
    }
    return err;
}

const Selector = union(enum) {
    index: i32,
    name: []const u8,
    alt_name: []const u8,
};

// Fetches the RTM_NEWLINK message of one link. The caller frees it with
// testing.allocator.
fn getLink(sock: *nl.NetlinkSocket, sel: Selector, ext_mask: u32) ![]u8 {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    const hdr = nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = if (sel == .index) sel.index else 0 };
    var attrs: Buf = .{};
    switch (sel) {
        .index => {},
        .name => |name| attrs.put(nl.IFLA_IFNAME, name),
        .alt_name => |name| attrs.put(nl.IFLA_ALT_IFNAME, name),
    }
    if (ext_mask != 0) attrs.put(nl.IFLA_EXT_MASK, &nl.uint32Attr(ext_mask));
    req.addData(std.mem.asBytes(&hdr));
    req.addData(attrs.bytes());

    const msgs = try req.executeAlloc(sock, testing.allocator);
    defer testing.allocator.free(msgs);
    if (msgs.len == 0) return error.NoReply;
    for (msgs[1..]) |extra| testing.allocator.free(extra);
    return msgs[0];
}

fn msgIndex(msg: []const u8) i32 {
    return nl.bytesAsValue(nl.IfInfoMsg, msg).index;
}

fn msgFlags(msg: []const u8) u32 {
    return nl.bytesAsValue(nl.IfInfoMsg, msg).flags;
}

fn msgAttrs(msg: []const u8) []const u8 {
    return msg[hdr_len..];
}

// Reads a 32-bit top-level attribute of a link.
fn linkU32(sock: *nl.NetlinkSocket, index: i32, attr_type: u16) !u32 {
    const msg = try getLink(sock, .{ .index = index }, 0);
    defer testing.allocator.free(msg);
    const value = findAttr(msgAttrs(msg), attr_type) orelse return error.AttrNotFound;
    return nl.readUint32(value);
}

fn linkExists(sock: *nl.NetlinkSocket, name: []const u8) bool {
    const msg = getLink(sock, .{ .name = name }, 0) catch return false;
    testing.allocator.free(msg);
    return true;
}

// Creates a link of the given kind and returns its index. Skips the test when
// the kernel does not have the kind.
fn addLink(sock: *nl.NetlinkSocket, name: []const u8, kind: []const u8, parent: i32, info_data: []const u8) !i32 {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    const hdr = nl.IfInfoMsg{ .family = nl.FAMILY_ALL };
    req.addData(std.mem.asBytes(&hdr));

    var info: Buf = .{};
    info.put(nl.IFLA_INFO_KIND, kind);
    if (info_data.len > 0) info.put(nl.IFLA_INFO_DATA, info_data);

    var attrs: Buf = .{};
    attrs.put(nl.IFLA_IFNAME, name);
    if (parent != 0) attrs.put(nl.IFLA_LINK, &nl.uint32Attr(@bitCast(parent)));
    attrs.put(nl.IFLA_LINKINFO, info.bytes());
    req.addData(attrs.bytes());

    const result = req.executeAlloc(sock, testing.allocator) catch |err| return skipUnsupported(sock, err);
    testing.allocator.free(result);

    const msg = try getLink(sock, .{ .name = name }, 0);
    defer testing.allocator.free(msg);
    return msgIndex(msg);
}

fn addDummy(sock: *nl.NetlinkSocket, name: []const u8) !i32 {
    return addLink(sock, name, "dummy", 0, &.{});
}

fn delLink(sock: *nl.NetlinkSocket, index: i32) void {
    link.linkDel(sock, index) catch {};
}

fn openRoute() !nl.NetlinkSocket {
    return nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
}

// --- Integration tests ------------------------------------------------------

// Upstream TestLinkSet, for the setters of this module.
test "link set txqlen, alias and group integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const index = try addDummy(&sock, "zt_set");
    defer delLink(&sock, index);

    try ls.linkSetTxQLen(&sock, index, 500);
    try testing.expectEqual(@as(u32, 500), try linkU32(&sock, index, nl.IFLA_TXQLEN));

    try ls.linkSetAlias(&sock, index, "barAlias");
    {
        const msg = try getLink(&sock, .{ .index = index }, 0);
        defer testing.allocator.free(msg);
        const alias = findAttr(msgAttrs(msg), nl.IFLA_IFALIAS).?;
        try testing.expectEqualStrings("barAlias", std.mem.sliceTo(alias, 0));
    }
    // The decoder of link.zig agrees.
    const attrs = try link.linkByName(&sock, "zt_set");
    try testing.expectEqualStrings("barAlias", attrs.getAlias());
    try testing.expectEqual(@as(i32, 500), attrs.tx_qlen);

    // An empty alias removes it.
    try ls.linkSetAlias(&sock, index, "");
    {
        const msg = try getLink(&sock, .{ .index = index }, 0);
        defer testing.allocator.free(msg);
        try testing.expect(findAttr(msgAttrs(msg), nl.IFLA_IFALIAS) == null);
    }

    try ls.linkSetGroup(&sock, index, 42);
    try testing.expectEqual(@as(u32, 42), try linkU32(&sock, index, nl.IFLA_GROUP));

    // A link that does not exist is an error, not a silent success.
    try testing.expectError(error.NetlinkError, ls.linkSetGroup(&sock, 0x7ffffff0, 1));
}

// The alternative names of a link, sorted and joined with commas.
fn altNames(sock: *nl.NetlinkSocket, index: i32, out: []u8) ![]const u8 {
    const msg = try getLink(sock, .{ .index = index }, 0);
    defer testing.allocator.free(msg);

    var names: [8][]const u8 = undefined;
    var n: usize = 0;
    if (findAttr(msgAttrs(msg), ls.IFLA_PROP_LIST)) |list| {
        var iter = nl.parseAttrs(list);
        while (iter.next()) |attr| {
            if (attr.type_ != nl.IFLA_ALT_IFNAME) continue;
            names[n] = std.mem.sliceTo(attr.data, 0);
            n += 1;
        }
    }
    std.mem.sort([]const u8, names[0..n], {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);

    var len: usize = 0;
    for (names[0..n], 0..) |name, i| {
        if (i > 0) {
            out[len] = ',';
            len += 1;
        }
        @memcpy(out[len..][0..name.len], name);
        len += name.len;
    }
    return out[0..len];
}

// Upstream TestLinkAltName.
test "link alternative names integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const index = try addDummy(&sock, "zt_alt");
    defer delLink(&sock, index);

    // Already sorted.
    const names = [_][]const u8{ "zt_altname", "zt_altname2", "zt_some_longer_altname" };
    for (names) |name| {
        ls.linkAddAltName(&sock, index, name) catch |err| return skipUnsupported(&sock, err);
    }

    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("zt_altname,zt_altname2,zt_some_longer_altname", try altNames(&sock, index, &buf));

    // The link answers to each of them.
    for (names) |name| {
        const msg = try getLink(&sock, .{ .alt_name = name }, 0);
        defer testing.allocator.free(msg);
        try testing.expectEqual(index, msgIndex(msg));
    }

    // Adding a name twice fails.
    try testing.expectError(error.NetlinkError, ls.linkAddAltName(&sock, index, names[0]));

    const remaining = [_][]const u8{ "zt_altname2,zt_some_longer_altname", "zt_some_longer_altname", "" };
    for (names, remaining) |name, rest| {
        try ls.linkDelAltName(&sock, index, name);
        try testing.expectEqualStrings(rest, try altNames(&sock, index, &buf));
    }

    // Deleting a name the link does not have fails.
    try testing.expectError(error.NetlinkError, ls.linkDelAltName(&sock, index, names[0]));
}

// Upstream TestLinkSetAllmulticast and TestLinkSetMulticast.
test "link set allmulticast and multicast integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const index = try addDummy(&sock, "zt_multi");
    defer delLink(&sock, index);
    try link.linkSetUp(&sock, index);

    const flagsOf = struct {
        fn get(s: *nl.NetlinkSocket, i: i32) !u32 {
            const msg = try getLink(s, .{ .index = i }, 0);
            defer testing.allocator.free(msg);
            return msgFlags(msg);
        }
    }.get;

    try ls.linkSetAllmulticastOn(&sock, index);
    try testing.expect(try flagsOf(&sock, index) & nl.IFF_ALLMULTI != 0);
    try ls.linkSetAllmulticastOff(&sock, index);
    try testing.expect(try flagsOf(&sock, index) & nl.IFF_ALLMULTI == 0);

    try ls.linkSetMulticastOn(&sock, index);
    try testing.expect(try flagsOf(&sock, index) & nl.IFF_MULTICAST != 0);
    try ls.linkSetMulticastOff(&sock, index);
    try testing.expect(try flagsOf(&sock, index) & nl.IFF_MULTICAST == 0);
    try ls.linkSetMulticastOn(&sock, index);
    try testing.expect(try flagsOf(&sock, index) & nl.IFF_MULTICAST != 0);

    // The link stayed up throughout: only the selected flag changes.
    try testing.expect(try flagsOf(&sock, index) & nl.IFF_UP != 0);
}

// Upstream TestLinkSetGSOMaxSize, TestLinkSetGSOMaxSegs, TestLinkSetGROMaxSize,
// TestLinkSetGSOIPv4MaxSize and TestLinkSetGROIPv4MaxSize.
test "link set GSO and GRO limits integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const index = try addDummy(&sock, "zt_gso");
    defer delLink(&sock, index);

    try ls.linkSetGSOMaxSize(&sock, index, 32768);
    try testing.expectEqual(@as(u32, 32768), try linkU32(&sock, index, nl.IFLA_GSO_MAX_SIZE));

    try ls.linkSetGSOMaxSegs(&sock, index, 32);
    try testing.expectEqual(@as(u32, 32), try linkU32(&sock, index, nl.IFLA_GSO_MAX_SEGS));

    // The remaining three attributes are newer (Linux 5.19 and 6.3); a
    // kernel that does not know them ignores the request and does not report
    // them.
    try ls.linkSetGROMaxSize(&sock, index, 24576);
    if (linkU32(&sock, index, nl.IFLA_GRO_MAX_SIZE)) |value| {
        try testing.expectEqual(@as(u32, 24576), value);
    } else |err| if (err != error.AttrNotFound) return err;

    try ls.linkSetGSOIPv4MaxSize(&sock, index, 16384);
    if (linkU32(&sock, index, nl.IFLA_GSO_IPV4_MAX_SIZE)) |value| {
        try testing.expectEqual(@as(u32, 16384), value);
    } else |err| if (err != error.AttrNotFound) return err;

    try ls.linkSetGROIPv4MaxSize(&sock, index, 20480);
    if (linkU32(&sock, index, nl.IFLA_GRO_IPV4_MAX_SIZE)) |value| {
        try testing.expectEqual(@as(u32, 20480), value);
    } else |err| if (err != error.AttrNotFound) return err;

    // The settings are independent of each other.
    try testing.expectEqual(@as(u32, 32768), try linkU32(&sock, index, nl.IFLA_GSO_MAX_SIZE));
    try testing.expectEqual(@as(u32, 32), try linkU32(&sock, index, nl.IFLA_GSO_MAX_SEGS));
}

test "link set IPv6 address generation mode integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const index = try addDummy(&sock, "zt_genmode");
    defer delLink(&sock, index);

    const modeOf = struct {
        fn get(s: *nl.NetlinkSocket, i: i32) !?u8 {
            const msg = try getLink(s, .{ .index = i }, 0);
            defer testing.allocator.free(msg);
            const value = findPath(msgAttrs(msg), &.{ nl.IFLA_AF_SPEC, nl.FAMILY_V6, ls.IFLA_INET6_ADDR_GEN_MODE }) orelse return null;
            return value[0];
        }
    }.get;

    // Without IPv6 the link reports no mode.
    const initial = (try modeOf(&sock, index)) orelse return error.SkipZigTest;
    try testing.expectEqual(ls.IN6_ADDR_GEN_MODE_EUI64, initial);

    ls.linkSetIP6AddrGenMode(&sock, index, ls.IN6_ADDR_GEN_MODE_NONE) catch |err| return skipUnsupported(&sock, err);
    try testing.expectEqual(ls.IN6_ADDR_GEN_MODE_NONE, (try modeOf(&sock, index)).?);

    try ls.linkSetIP6AddrGenMode(&sock, index, ls.IN6_ADDR_GEN_MODE_RANDOM);
    try testing.expectEqual(ls.IN6_ADDR_GEN_MODE_RANDOM, (try modeOf(&sock, index)).?);

    // The kernel rejects a mode it does not know.
    try testing.expectError(error.NetlinkError, ls.linkSetIP6AddrGenMode(&sock, index, 200));
    try testing.expectEqual(EINVAL, sock.last_errno);
}

const CLONE_NEWNET: u32 = 0x40000000;

// Upstream TestLinkSetNs: move a link into another namespace by namespace fd.
test "link set namespace by fd integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    // Create a namespace, keep an fd and a socket for it, and switch back.
    const orig_rc = linux.open("/proc/thread-self/ns/net", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(orig_rc) != .SUCCESS) return error.SkipZigTest;
    const orig_ns: linux.fd_t = @intCast(orig_rc);
    defer _ = linux.close(orig_ns);

    if (linux.errno(linux.unshare(CLONE_NEWNET)) != .SUCCESS) return error.SkipZigTest;
    const new_rc = linux.open("/proc/thread-self/ns/net", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    const opened = openRoute();
    if (linux.errno(linux.setns(orig_ns, CLONE_NEWNET)) != .SUCCESS) return error.NamespaceRestoreFailed;

    var new_sock = opened catch return error.SkipZigTest;
    defer new_sock.close();
    if (linux.errno(new_rc) != .SUCCESS) return error.SkipZigTest;
    const new_ns: linux.fd_t = @intCast(new_rc);
    defer _ = linux.close(new_ns);

    const index = try addDummy(&sock, "zt_nsfd");
    var moved = false;
    defer if (!moved) delLink(&sock, index);

    try testing.expect(!linkExists(&new_sock, "zt_nsfd"));
    try ls.linkSetNsFd(&sock, index, new_ns);
    moved = true;

    // Gone here, present there.
    try testing.expect(!linkExists(&sock, "zt_nsfd"));
    const msg = try getLink(&new_sock, .{ .name = "zt_nsfd" }, 0);
    defer testing.allocator.free(msg);
    try link.linkDel(&new_sock, msgIndex(msg));
    try testing.expect(!linkExists(&new_sock, "zt_nsfd"));

    // An fd that is not a namespace is refused.
    const other = try addDummy(&sock, "zt_nsfd2");
    defer delLink(&sock, other);
    try testing.expectError(error.NetlinkError, ls.linkSetNsFd(&sock, other, sock.fd));
    try testing.expect(linkExists(&sock, "zt_nsfd2"));
}

// A thread that lives in its own network namespace until told to stop.
const NsThread = struct {
    // The thread id once the namespace is ready; -1 if it could not be made.
    tid: std.atomic.Value(i32) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),
    // A route socket inside the namespace; valid once `tid` is positive.
    sock: nl.NetlinkSocket = undefined,

    fn pause() void {
        const ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
        _ = linux.nanosleep(&ts, null);
    }

    fn run(self: *NsThread) void {
        if (linux.errno(linux.unshare(CLONE_NEWNET)) != .SUCCESS) {
            self.tid.store(-1, .release);
            return;
        }
        self.sock = openRoute() catch {
            self.tid.store(-1, .release);
            return;
        };
        self.tid.store(linux.gettid(), .release);
        while (!self.stop.load(.acquire)) pause();
    }

    fn waitReady(self: *NsThread) !u32 {
        while (true) {
            const tid = self.tid.load(.acquire);
            if (tid < 0) return error.SkipZigTest;
            if (tid > 0) return @intCast(tid);
            pause();
        }
    }
};

// Move a link into the namespace of another task, named by its id.
test "link set namespace by pid integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var ns: NsThread = .{};
    const thread = std.Thread.spawn(.{}, NsThread.run, .{&ns}) catch return error.SkipZigTest;
    defer {
        ns.stop.store(true, .release);
        thread.join();
    }
    const tid = try ns.waitReady();
    defer ns.sock.close();

    const index = try addDummy(&sock, "zt_nspid");
    var moved = false;
    defer if (!moved) delLink(&sock, index);

    try testing.expect(!linkExists(&ns.sock, "zt_nspid"));
    try ls.linkSetNsPid(&sock, index, tid);
    moved = true;

    try testing.expect(!linkExists(&sock, "zt_nspid"));
    const msg = try getLink(&ns.sock, .{ .name = "zt_nspid" }, 0);
    defer testing.allocator.free(msg);
    try link.linkDel(&ns.sock, msgIndex(msg));

    // A task that does not exist is refused.
    const other = try addDummy(&sock, "zt_nspid2");
    defer delLink(&sock, other);
    try testing.expectError(error.NetlinkError, ls.linkSetNsPid(&sock, other, 0x3ffffff0));
    try testing.expect(linkExists(&sock, "zt_nspid2"));
}

// Upstream TestProtinfo.
test "bridge port flags integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const bridge = try addLink(&sock, "zt_pbr", "bridge", 0, &.{});
    defer delLink(&sock, bridge);
    const port1 = try addDummy(&sock, "zt_pp1");
    defer delLink(&sock, port1);
    const port2 = try addDummy(&sock, "zt_pp2");
    defer delLink(&sock, port2);
    const loose = try addDummy(&sock, "zt_pp3");
    defer delLink(&sock, loose);
    const port4 = try addDummy(&sock, "zt_pp4");
    defer delLink(&sock, port4);
    for ([_]i32{ port1, port2, port4 }) |port| try link.linkSetMaster(&sock, port, bridge);

    const old1 = try ls.linkGetProtinfo(&sock, port1);
    const old2 = try ls.linkGetProtinfo(&sock, port2);
    const old4 = try ls.linkGetProtinfo(&sock, port4);
    // The kernel's defaults for a new port.
    try testing.expectEqual(ls.Protinfo{ .learning = true, .flood = true }, old1);

    try ls.linkSetHairpin(&sock, port1, true);
    try ls.linkSetRootBlock(&sock, port1, true);
    var expected1 = old1;
    expected1.hairpin = true;
    expected1.root_block = true;
    try testing.expectEqual(expected1, try ls.linkGetProtinfo(&sock, port1));

    try ls.linkSetGuard(&sock, port2, true);
    try ls.linkSetLearning(&sock, port2, false);
    var expected2 = old2;
    expected2.guard = true;
    expected2.learning = false;
    try testing.expectEqual(expected2, try ls.linkGetProtinfo(&sock, port2));

    // A link without a master is not a bridge port.
    try testing.expectError(error.NetlinkError, ls.linkSetHairpin(&sock, loose, true));
    try testing.expectEqual(EOPNOTSUPP, sock.last_errno);
    try testing.expectError(error.LinkNotFound, ls.linkGetProtinfo(&sock, loose));
    // Nor is the bridge itself.
    try testing.expectError(error.LinkNotFound, ls.linkGetProtinfo(&sock, bridge));

    try ls.linkSetBrProxyArp(&sock, port4, true);
    try ls.linkSetBrProxyArpWiFi(&sock, port4, true);
    var expected4 = old4;
    expected4.proxy_arp = true;
    expected4.proxy_arp_wifi = true;
    try testing.expectEqual(expected4, try ls.linkGetProtinfo(&sock, port4));

    try ls.linkSetBrNeighSuppress(&sock, port1, true);
    expected1.neigh_suppress = true;
    try testing.expectEqual(expected1, try ls.linkGetProtinfo(&sock, port1));

    try ls.linkSetIsolated(&sock, port1, true);
    expected1.isolated = true;
    try testing.expectEqual(expected1, try ls.linkGetProtinfo(&sock, port1));

    // The remaining flags, each switched on and back off.
    try ls.linkSetFastLeave(&sock, port4, true);
    try ls.linkSetFlood(&sock, port4, false);
    try ls.linkSetVlanTunnel(&sock, port4, true);
    expected4.fast_leave = true;
    expected4.flood = false;
    expected4.vlan_tunnel = true;
    try testing.expectEqual(expected4, try ls.linkGetProtinfo(&sock, port4));

    try ls.linkSetFastLeave(&sock, port4, false);
    try ls.linkSetFlood(&sock, port4, true);
    try ls.linkSetVlanTunnel(&sock, port4, false);
    try ls.linkSetBrProxyArp(&sock, port4, false);
    try ls.linkSetBrProxyArpWiFi(&sock, port4, false);
    try testing.expectEqual(old4, try ls.linkGetProtinfo(&sock, port4));

    // Port 2 was not touched by any of this.
    try testing.expectEqual(expected2, try ls.linkGetProtinfo(&sock, port2));

    // The group forward mask is reported next to the flags.
    try ls.linkSetBRSlaveGroupFwdMask(&sock, port2, 0x4008);
    const dump = try getBridgePort(&sock, port2);
    defer testing.allocator.free(dump);
    const mask = findPath(msgAttrs(dump), &.{ nl.IFLA_PROTINFO, ls.IFLA_BRPORT_GROUP_FWD_MASK }).?;
    try testing.expectEqual(@as(u16, 0x4008), nl.readUint16(mask));
}

// The AF_BRIDGE dump message of one port.
fn getBridgePort(sock: *nl.NetlinkSocket, index: i32) ![]u8 {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    ls.buildGetProtinfoRequest(&req);
    const msgs = try req.executeAlloc(sock, testing.allocator);
    defer testing.allocator.free(msgs);
    var found: ?[]u8 = null;
    for (msgs) |msg| {
        if (found == null and msg.len >= hdr_len and msgIndex(msg) == index) {
            found = msg;
        } else {
            testing.allocator.free(msg);
        }
    }
    return found orelse error.LinkNotFound;
}

// Reads one option of a link from IFLA_LINKINFO / IFLA_INFO_DATA into `out`.
fn infoData(sock: *nl.NetlinkSocket, index: i32, attr_type: u16, out: []u8) ![]const u8 {
    const msg = try getLink(sock, .{ .index = index }, 0);
    defer testing.allocator.free(msg);
    const value = findPath(msgAttrs(msg), &.{ nl.IFLA_LINKINFO, nl.IFLA_INFO_DATA, attr_type }) orelse return error.AttrNotFound;
    @memcpy(out[0..value.len], value);
    return out[0..value.len];
}

// Upstream TestBridgeSetMcastSnoop, TestBridgeSetVlanFiltering and
// TestBridgeDefaultPVID.
test "bridge options integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const bridge = try addLink(&sock, "zt_obr", "bridge", 0, &.{});
    defer delLink(&sock, bridge);
    var buf: [8]u8 = undefined;

    const snoop = infoData(&sock, bridge, ls.IFLA_BR_MCAST_SNOOPING, &buf) catch |err| switch (err) {
        // A bridge built without multicast snooping does not report it.
        error.AttrNotFound => return error.SkipZigTest,
        else => return err,
    };
    try testing.expectEqual(@as(u8, 1), snoop[0]);
    try ls.bridgeSetMcastSnoop(&sock, bridge, false);
    try testing.expectEqual(@as(u8, 0), (try infoData(&sock, bridge, ls.IFLA_BR_MCAST_SNOOPING, &buf))[0]);
    try ls.bridgeSetMcastSnoop(&sock, bridge, true);
    try testing.expectEqual(@as(u8, 1), (try infoData(&sock, bridge, ls.IFLA_BR_MCAST_SNOOPING, &buf))[0]);

    try testing.expectEqual(@as(u8, 0), (try infoData(&sock, bridge, ls.IFLA_BR_VLAN_FILTERING, &buf))[0]);
    try ls.bridgeSetVlanFiltering(&sock, bridge, true);
    try testing.expectEqual(@as(u8, 1), (try infoData(&sock, bridge, ls.IFLA_BR_VLAN_FILTERING, &buf))[0]);
    try ls.bridgeSetVlanFiltering(&sock, bridge, false);
    try testing.expectEqual(@as(u8, 0), (try infoData(&sock, bridge, ls.IFLA_BR_VLAN_FILTERING, &buf))[0]);

    try testing.expectEqual(@as(u16, 1), nl.readUint16(try infoData(&sock, bridge, ls.IFLA_BR_VLAN_DEFAULT_PVID, &buf)));
    try ls.bridgeSetVlanDefaultPVID(&sock, bridge, 100);
    try testing.expectEqual(@as(u16, 100), nl.readUint16(try infoData(&sock, bridge, ls.IFLA_BR_VLAN_DEFAULT_PVID, &buf)));
    try ls.bridgeSetVlanDefaultPVID(&sock, bridge, 0);
    try testing.expectEqual(@as(u16, 0), nl.readUint16(try infoData(&sock, bridge, ls.IFLA_BR_VLAN_DEFAULT_PVID, &buf)));

    // Changing one option leaves the others alone.
    try testing.expectEqual(@as(u8, 1), (try infoData(&sock, bridge, ls.IFLA_BR_MCAST_SNOOPING, &buf))[0]);

    // The options of one kind are refused on a link of another.
    const dummy = try addDummy(&sock, "zt_odummy");
    defer delLink(&sock, dummy);
    try testing.expectError(error.NetlinkError, ls.bridgeSetVlanFiltering(&sock, dummy, true));
}

fn macvlanModeData(mode: ls.MacvlanMode) Buf {
    var data: Buf = .{};
    data.put(ls.IFLA_MACVLAN_MODE, &nl.uint32Attr(@backingInt(mode)));
    return data;
}

// Upstream TestLinkSetMacvlanMode.
test "link set macvlan mode integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const parent = try addDummy(&sock, "zt_mvparent");
    defer delLink(&sock, parent);
    var buf: [8]u8 = undefined;
    const modes = [_]ls.MacvlanMode{ .vepa, .private, .source, .bridge };

    const macvlan = try addLink(&sock, "zt_macvlan", "macvlan", parent, macvlanModeData(.bridge).bytes());
    defer delLink(&sock, macvlan);
    for (modes) |mode| {
        try ls.linkSetMacvlanMode(&sock, macvlan, .macvlan, mode);
        try testing.expectEqual(@backingInt(mode), nl.readUint32(try infoData(&sock, macvlan, ls.IFLA_MACVLAN_MODE, &buf)));
    }

    // Passthru mode cannot be switched to.
    try testing.expectError(error.NetlinkError, ls.linkSetMacvlanMode(&sock, macvlan, .macvlan, .passthru));
    // .default names no mode.
    try testing.expectError(error.NetlinkError, ls.linkSetMacvlanMode(&sock, macvlan, .macvlan, .default));
    try testing.expectEqual(@as(u32, 4), nl.readUint32(try infoData(&sock, macvlan, ls.IFLA_MACVLAN_MODE, &buf)));

    // The kind has to match the link.
    try testing.expectError(error.NetlinkError, ls.linkSetMacvlanMode(&sock, macvlan, .macvtap, .vepa));

    const macvtap = try addLink(&sock, "zt_macvtap", "macvtap", parent, macvlanModeData(.bridge).bytes());
    defer delLink(&sock, macvtap);
    for (modes) |mode| {
        try ls.linkSetMacvlanMode(&sock, macvtap, .macvtap, mode);
        try testing.expectEqual(@backingInt(mode), nl.readUint32(try infoData(&sock, macvtap, ls.IFLA_MACVLAN_MODE, &buf)));
    }
}

// The source addresses of a macvlan, sorted by their last byte and reduced to
// it; all test addresses differ there only.
fn macvlanSources(sock: *nl.NetlinkSocket, index: i32, out: []u8) ![]const u8 {
    const msg = try getLink(sock, .{ .index = index }, 0);
    defer testing.allocator.free(msg);
    const data = findPath(msgAttrs(msg), &.{ nl.IFLA_LINKINFO, nl.IFLA_INFO_DATA }).?;
    const count = nl.readUint32(findAttr(data, ls.IFLA_MACVLAN_MACADDR_COUNT) orelse return error.AttrNotFound);

    var n: usize = 0;
    if (findAttr(data, ls.IFLA_MACVLAN_MACADDR_DATA)) |list| {
        var iter = nl.parseAttrs(list);
        while (iter.next()) |attr| {
            try testing.expectEqual(ls.IFLA_MACVLAN_MACADDR, attr.type_);
            try testing.expectEqualSlices(u8, mac_a[0..5], attr.data[0..5]);
            out[n] = attr.data[5];
            n += 1;
        }
    }
    try testing.expectEqual(@as(usize, count), n);
    std.mem.sort(u8, out[0..n], {}, std.sort.asc(u8));
    return out[0..n];
}

test "macvlan source address list integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const parent = try addDummy(&sock, "zt_msparent");
    defer delLink(&sock, parent);
    const macvlan = try addLink(&sock, "zt_macsrc", "macvlan", parent, macvlanModeData(.source).bytes());
    defer delLink(&sock, macvlan);

    var buf: [16]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{}, try macvlanSources(&sock, macvlan, &buf));

    try ls.macvlanMACAddrAdd(&sock, macvlan, .macvlan, mac_a);
    try testing.expectEqualSlices(u8, &.{0x0a}, try macvlanSources(&sock, macvlan, &buf));

    try ls.macvlanMACAddrAdd(&sock, macvlan, .macvlan, mac_b);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x0b }, try macvlanSources(&sock, macvlan, &buf));

    try ls.macvlanMACAddrDel(&sock, macvlan, .macvlan, mac_a);
    try testing.expectEqualSlices(u8, &.{0x0b}, try macvlanSources(&sock, macvlan, &buf));

    // Set replaces the list.
    try ls.macvlanMACAddrSet(&sock, macvlan, .macvlan, &.{ mac_a, mac_c });
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x0c }, try macvlanSources(&sock, macvlan, &buf));

    try ls.macvlanMACAddrFlush(&sock, macvlan, .macvlan);
    try testing.expectEqualSlices(u8, &.{}, try macvlanSources(&sock, macvlan, &buf));

    try ls.macvlanMACAddrSet(&sock, macvlan, .macvlan, &.{ mac_a, mac_b, mac_c });
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x0b, 0x0c }, try macvlanSources(&sock, macvlan, &buf));
    try ls.macvlanMACAddrSet(&sock, macvlan, .macvlan, &.{});
    try testing.expectEqualSlices(u8, &.{}, try macvlanSources(&sock, macvlan, &buf));

    // A list that does not fit one request is refused before it is sent.
    const many: [600][6]u8 = @splat(mac_a);
    try testing.expectError(error.RequestTooLarge, ls.macvlanMACAddrSet(&sock, macvlan, .macvlan, &many));

    // The list only exists in source mode.
    try ls.linkSetMacvlanMode(&sock, macvlan, .macvlan, .bridge);
    try testing.expectError(error.NetlinkError, ls.macvlanMACAddrAdd(&sock, macvlan, .macvlan, mac_a));
}

test "link set vxlan group and VTEP device integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    const vtep = try addDummy(&sock, "zt_vtep");
    defer delLink(&sock, vtep);

    var data: Buf = .{};
    data.put(nl.IFLA_VXLAN_ID, &nl.uint32Attr(4242));
    data.put(nl.IFLA_VXLAN_PORT, &nl.uint16AttrBE(4789));
    const vxlan = try addLink(&sock, "zt_vxlan", "vxlan", 0, data.bytes());
    defer delLink(&sock, vxlan);

    var buf: [16]u8 = undefined;
    // A multicast group needs a VTEP device.
    try testing.expectError(error.NetlinkError, ls.linkSetVXLANGroup(&sock, vxlan, .{ .v4 = .{ 239, 0, 0, 1 } }));

    ls.linkSetVXLANVtepDevIndex(&sock, vxlan, @intCast(vtep)) catch |err| return skipUnsupported(&sock, err);
    try testing.expectEqual(@as(u32, @intCast(vtep)), nl.readUint32(try infoData(&sock, vxlan, nl.IFLA_VXLAN_LINK, &buf)));

    try ls.linkSetVXLANGroup(&sock, vxlan, .{ .v4 = .{ 239, 0, 0, 1 } });
    try testing.expectEqualSlices(u8, &.{ 239, 0, 0, 1 }, try infoData(&sock, vxlan, nl.IFLA_VXLAN_GROUP, &buf));

    try ls.linkSetVXLANGroup(&sock, vxlan, .{ .v4 = .{ 239, 0, 0, 2 } });
    try testing.expectEqualSlices(u8, &.{ 239, 0, 0, 2 }, try infoData(&sock, vxlan, nl.IFLA_VXLAN_GROUP, &buf));
    // The VTEP device is unchanged, as is the VNI.
    try testing.expectEqual(@as(u32, @intCast(vtep)), nl.readUint32(try infoData(&sock, vxlan, nl.IFLA_VXLAN_LINK, &buf)));
    try testing.expectEqual(@as(u32, 4242), nl.readUint32(try infoData(&sock, vxlan, nl.IFLA_VXLAN_ID, &buf)));
}

const IFLA_BOND_MODE: u16 = 1;
const IFLA_BOND_ACTIVE_SLAVE: u16 = 2;
const BOND_MODE_ACTIVEBACKUP: u8 = 1;

// Upstream TestLinkSetBondSlave, TestLinkSlaveBond, TestLinkFailover and
// TestLinkSetBondSlaveQueueId.
test "bond slaves integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    var data: Buf = .{};
    data.put(IFLA_BOND_MODE, &.{BOND_MODE_ACTIVEBACKUP});
    const bond = try addLink(&sock, "zt_bond", "bond", 0, data.bytes());
    defer delLink(&sock, bond);
    const slave1 = try addDummy(&sock, "zt_bslave1");
    defer delLink(&sock, slave1);
    const slave2 = try addDummy(&sock, "zt_bslave2");
    defer delLink(&sock, slave2);
    const outsider = try addDummy(&sock, "zt_bslave3");
    defer delLink(&sock, outsider);

    try ls.linkSetBondSlave("zt_bslave1", "zt_bond");
    try ls.linkSetBondSlave("zt_bslave2", "zt_bond");
    try testing.expectEqual(@as(u32, @intCast(bond)), try linkU32(&sock, slave1, nl.IFLA_MASTER));
    try testing.expectEqual(@as(u32, @intCast(bond)), try linkU32(&sock, slave2, nl.IFLA_MASTER));
    {
        const msg = try getLink(&sock, .{ .index = slave1 }, 0);
        defer testing.allocator.free(msg);
        const kind = findPath(msgAttrs(msg), &.{ nl.IFLA_LINKINFO, nl.IFLA_INFO_SLAVE_KIND }).?;
        try testing.expectEqualStrings("bond", std.mem.sliceTo(kind, 0));
    }

    // Errors of the ioctl interface.
    try testing.expectError(error.NoSuchDevice, ls.linkSetBondSlave("zt_missing", "zt_bond"));
    try testing.expectError(error.NoSuchDevice, ls.linkSetBondSlave("zt_bslave3", "zt_missing"));
    try testing.expectError(error.NameTooLong, ls.linkSetBondSlave("zt_bslave3", "zt_a_name_too_long"));
    // A dummy is not a bond.
    try testing.expectError(error.OperationNotSupported, ls.linkSetBondSlave("zt_bslave3", "zt_bslave1"));

    // Failover: either slave can be made the active one, repeatedly.
    try link.linkSetUp(&sock, bond);
    var buf: [8]u8 = undefined;
    for ([_]struct { []const u8, i32 }{
        .{ "zt_bslave2", slave2 },
        .{ "zt_bslave1", slave1 },
        .{ "zt_bslave1", slave1 },
        .{ "zt_bslave2", slave2 },
    }) |step| {
        try ls.linkSetBondSlaveActive(step[0], "zt_bond");
        const active = try infoData(&sock, bond, IFLA_BOND_ACTIVE_SLAVE, &buf);
        try testing.expectEqual(@as(u32, @intCast(step[1])), nl.readUint32(active));
    }
    // A link that is not a slave of the bond cannot become active.
    try testing.expectError(error.InvalidArgument, ls.linkSetBondSlaveActive("zt_bslave3", "zt_bond"));

    // Queue id.
    const queueId = struct {
        fn get(s: *nl.NetlinkSocket, index: i32) !u16 {
            const msg = try getLink(s, .{ .index = index }, 0);
            defer testing.allocator.free(msg);
            const value = findPath(msgAttrs(msg), &.{ nl.IFLA_LINKINFO, nl.IFLA_INFO_SLAVE_DATA, ls.IFLA_BOND_SLAVE_QUEUE_ID }) orelse return error.AttrNotFound;
            return nl.readUint16(value);
        }
    }.get;
    try testing.expectEqual(@as(u16, 0), try queueId(&sock, slave1));
    try ls.linkSetBondSlaveQueueId(&sock, slave1, 1);
    try testing.expectEqual(@as(u16, 1), try queueId(&sock, slave1));
    try testing.expectEqual(@as(u16, 0), try queueId(&sock, slave2));

    // Release.
    try ls.linkDelBondSlave("zt_bslave1", "zt_bond");
    {
        const msg = try getLink(&sock, .{ .index = slave1 }, 0);
        defer testing.allocator.free(msg);
        try testing.expect(findAttr(msgAttrs(msg), nl.IFLA_MASTER) == null);
    }
    try testing.expectEqual(@as(u32, @intCast(bond)), try linkU32(&sock, slave2, nl.IFLA_MASTER));
    // Releasing it again fails: it is no longer a slave.
    try testing.expectError(error.InvalidArgument, ls.linkDelBondSlave("zt_bslave1", "zt_bond"));
    try ls.linkDelBondSlave("zt_bslave2", "zt_bond");
}

// --- SR-IOV virtual functions on a simulated device ------------------------

const RTEXT_FILTER_VF: u32 = 1;
const IFLA_PARENT_DEV_NAME: u16 = 56;

fn writeFile(path: [*:0]const u8, content: []const u8) !void {
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.OpenFailed;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const written = linux.write(fd, content.ptr, content.len);
    if (linux.errno(written) != .SUCCESS or written != content.len) return error.WriteFailed;
}

// The index of the link whose parent device has the given name.
fn linkOfDevice(sock: *nl.NetlinkSocket, device: []const u8) !?i32 {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    const hdr = nl.IfInfoMsg{ .family = nl.FAMILY_ALL };
    req.addData(std.mem.asBytes(&hdr));
    const msgs = try req.executeAlloc(sock, testing.allocator);
    defer {
        for (msgs) |msg| testing.allocator.free(msg);
        testing.allocator.free(msgs);
    }
    for (msgs) |msg| {
        if (msg.len < hdr_len) continue;
        const parent = findAttr(msgAttrs(msg), IFLA_PARENT_DEV_NAME) orelse continue;
        if (std.mem.eql(u8, std.mem.sliceTo(parent, 0), device)) return msgIndex(msg);
    }
    return null;
}

// The IFLA_VF_INFO payload of one virtual function, copied into `out`.
fn vfInfo(sock: *nl.NetlinkSocket, index: i32, vf: u32, out: []u8) ![]const u8 {
    const msg = try getLink(sock, .{ .index = index }, RTEXT_FILTER_VF);
    defer testing.allocator.free(msg);
    const list = findAttr(msgAttrs(msg), nl.IFLA_VFINFO_LIST) orelse return error.AttrNotFound;
    var iter = nl.parseAttrs(list);
    while (iter.next()) |info| {
        if (info.type_ != ls.IFLA_VF_INFO) continue;
        const mac = findAttr(info.data, ls.IFLA_VF_MAC) orelse continue;
        if (nl.readUint32(mac) != vf) continue;
        @memcpy(out[0..info.data.len], info.data);
        return out[0..info.data.len];
    }
    return error.VfNotFound;
}

fn expectVf(sock: *nl.NetlinkSocket, index: i32, vf: u32, attr_type: u16, expected: []const u8) !void {
    var buf: [1024]u8 = undefined;
    const info = try vfInfo(sock, index, vf, &buf);
    const value = findAttr(info, attr_type) orelse return error.AttrNotFound;
    try testing.expectEqualSlices(u8, expected, value);
}

test "virtual function settings integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openRoute();
    defer sock.close();

    // netdevsim provides a device with simulated virtual functions.
    writeFile("/sys/bus/netdevsim/new_device", "4711 1") catch return error.SkipZigTest;
    defer writeFile("/sys/bus/netdevsim/del_device", "4711") catch {};

    const index = (try linkOfDevice(&sock, "netdevsim4711")) orelse return error.SkipZigTest;
    try link.linkSetName(&sock, index, "zt_nsim");
    writeFile("/sys/bus/netdevsim/devices/netdevsim4711/sriov_numvfs", "3") catch return error.SkipZigTest;
    {
        // The VF count is only reported together with the VF list.
        const msg = try getLink(&sock, .{ .index = index }, RTEXT_FILTER_VF);
        defer testing.allocator.free(msg);
        try testing.expectEqual(@as(u32, 3), nl.readUint32(findAttr(msgAttrs(msg), nl.IFLA_NUM_VF).?));
    }

    const vf: u32 = 1;
    const u = nl.uint32Attr;

    const mac = [6]u8{ 0x00, 0x12, 0x34, 0x56, 0x78, 0xab };
    try ls.linkSetVfHardwareAddr(&sock, index, vf, &mac);
    var expected_mac = ls.VfMac{ .vf = vf };
    @memcpy(expected_mac.mac[0..6], &mac);
    try expectVf(&sock, index, vf, ls.IFLA_VF_MAC, std.mem.asBytes(&expected_mac));

    try ls.linkSetVfVlan(&sock, index, vf, 100);
    try expectVf(&sock, index, vf, ls.IFLA_VF_VLAN, &(u(vf) ++ u(100) ++ u(0)));

    try ls.linkSetVfVlanQos(&sock, index, vf, 200, 5);
    try expectVf(&sock, index, vf, ls.IFLA_VF_VLAN, &(u(vf) ++ u(200) ++ u(5)));

    try ls.linkSetVfVlanQosProto(&sock, index, vf, 300, 3, 0x88a8);
    {
        var buf: [1024]u8 = undefined;
        const info = try vfInfo(&sock, index, vf, &buf);
        const vlan = findPath(info, &.{ ls.IFLA_VF_VLAN_LIST, ls.IFLA_VF_VLAN_INFO }).?;
        try testing.expectEqualSlices(u8, &(u(vf) ++ u(300) ++ u(3) ++ [2]u8{ 0x88, 0xa8 }), vlan[0..14]);
    }
    try ls.linkSetVfVlanQosProto(&sock, index, vf, 300, 3, 0x8100);
    {
        var buf: [1024]u8 = undefined;
        const info = try vfInfo(&sock, index, vf, &buf);
        const vlan = findPath(info, &.{ ls.IFLA_VF_VLAN_LIST, ls.IFLA_VF_VLAN_INFO }).?;
        try testing.expectEqualSlices(u8, &.{ 0x81, 0x00 }, vlan[12..14]);
    }

    try ls.linkSetVfRate(&sock, index, vf, 10, 100);
    try expectVf(&sock, index, vf, ls.IFLA_VF_RATE, &(u(vf) ++ u(10) ++ u(100)));

    // The legacy form sets the maximum and keeps the minimum.
    try ls.linkSetVfTxRate(&sock, index, vf, 50);
    try expectVf(&sock, index, vf, ls.IFLA_VF_RATE, &(u(vf) ++ u(10) ++ u(50)));
    try expectVf(&sock, index, vf, ls.IFLA_VF_TX_RATE, &(u(vf) ++ u(50)));

    try ls.linkSetVfState(&sock, index, vf, ls.IFLA_VF_LINK_STATE_DISABLE);
    try expectVf(&sock, index, vf, ls.IFLA_VF_LINK_STATE, &(u(vf) ++ u(2)));
    try ls.linkSetVfState(&sock, index, vf, ls.IFLA_VF_LINK_STATE_ENABLE);
    try expectVf(&sock, index, vf, ls.IFLA_VF_LINK_STATE, &(u(vf) ++ u(1)));

    try ls.linkSetVfSpoofchk(&sock, index, vf, true);
    try expectVf(&sock, index, vf, ls.IFLA_VF_SPOOFCHK, &(u(vf) ++ u(1)));
    try ls.linkSetVfSpoofchk(&sock, index, vf, false);
    try expectVf(&sock, index, vf, ls.IFLA_VF_SPOOFCHK, &(u(vf) ++ u(0)));

    try ls.linkSetVfTrust(&sock, index, vf, true);
    try expectVf(&sock, index, vf, ls.IFLA_VF_TRUST, &(u(vf) ++ u(1)));
    try ls.linkSetVfTrust(&sock, index, vf, false);
    try expectVf(&sock, index, vf, ls.IFLA_VF_TRUST, &(u(vf) ++ u(0)));

    // The other virtual functions were left alone.
    try expectVf(&sock, index, 0, ls.IFLA_VF_VLAN, &(u(0) ++ u(0) ++ u(0)));
    try expectVf(&sock, index, 2, ls.IFLA_VF_RATE, &(u(2) ++ u(0) ++ u(0)));

    // GUIDs belong to InfiniBand devices: the request is well-formed, but
    // this device does not take it.
    try testing.expectError(error.NetlinkError, ls.linkSetVfNodeGUID(&sock, index, vf, 0x0011223344556677));
    try testing.expectEqual(EOPNOTSUPP, sock.last_errno);
    try testing.expectError(error.NetlinkError, ls.linkSetVfPortGUID(&sock, index, vf, 0x0011223344556677));
    try testing.expectEqual(EOPNOTSUPP, sock.last_errno);

    // A virtual function that does not exist is refused.
    try testing.expectError(error.NetlinkError, ls.linkSetVfVlan(&sock, index, 7, 100));
    // So is a link without virtual functions.
    const dummy = try addDummy(&sock, "zt_novf");
    defer delLink(&sock, dummy);
    try testing.expectError(error.NetlinkError, ls.linkSetVfVlan(&sock, dummy, 0, 100));
}
