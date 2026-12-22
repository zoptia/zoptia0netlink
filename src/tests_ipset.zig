const std = @import("std");
const testing = std.testing;
const ipset = @import("ipset.zig");
const nl = @import("nl.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

const NESTED = nl.NLA_F_NESTED;
const NBO = nl.NLA_F_NET_BYTEORDER;

// =============================================================================
// Fixtures: replies captured from a real kernel (upstream testdata/)
// =============================================================================

// testdata/ipset_protocol_result
const protocol_fixture = [_]u8{
    0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00,
};

// testdata/ipset_list_result: a hash:mac set named "clients" with two entries.
const list_fixture = [_]u8{
    0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x0c, 0x00, 0x02, 0x00, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x73, 0x00,
    0x0d, 0x00, 0x03, 0x00, 0x68, 0x61, 0x73, 0x68, 0x3a, 0x6d, 0x61, 0x63,
    0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x07, 0x80,
    0x08, 0x00, 0x12, 0x40, 0x00, 0x00, 0x04, 0x00, 0x08, 0x00, 0x13, 0x40,
    0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x19, 0x40, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x1a, 0x40, 0x00, 0x00, 0x01, 0xf0, 0x08, 0x00, 0x18, 0x40,
    0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x06, 0x40, 0x00, 0x00, 0x0e, 0x10,
    0x08, 0x00, 0x08, 0x40, 0x00, 0x00, 0x00, 0x18, 0x70, 0x00, 0x08, 0x80,
    0x3c, 0x00, 0x07, 0x80, 0x0a, 0x00, 0x11, 0x00, 0xde, 0xad, 0x00, 0x00,
    0xbe, 0xef, 0x00, 0x00, 0x08, 0x00, 0x06, 0x40, 0x00, 0x00, 0x0d, 0xf9,
    0x0c, 0x00, 0x18, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x19,
    0x0c, 0x00, 0x19, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a,
    0x0c, 0x00, 0x1a, 0x00, 0x66, 0x6f, 0x6f, 0x20, 0x62, 0x61, 0x72, 0x00,
    0x30, 0x00, 0x07, 0x80, 0x0a, 0x00, 0x11, 0x00, 0x01, 0x02, 0x03, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x08, 0x00, 0x06, 0x40, 0x00, 0x00, 0x08, 0x29,
    0x0c, 0x00, 0x18, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc3, 0xca,
    0x0c, 0x00, 0x19, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
};

// =============================================================================
// Helpers
// =============================================================================

const RawAttr = struct {
    // The type as it is on the wire, flag bits included.
    raw_type: u16,
    data: []const u8,
};

// The first attribute with the given number, flag bits kept for inspection.
fn findRaw(data: []const u8, id: u16) ?RawAttr {
    var off: usize = 0;
    while (off + 4 <= data.len) {
        const len = std.mem.readInt(u16, data[off..][0..2], native_endian);
        const raw_type = std.mem.readInt(u16, data[off + 2 ..][0..2], native_endian);
        if (len < 4 or off + len > data.len) return null;
        if (raw_type & ~(NESTED | NBO) == id) return .{ .raw_type = raw_type, .data = data[off + 4 .. off + len] };
        off += nl.rtaAlign(len);
    }
    return null;
}

fn countAttrs(data: []const u8) usize {
    var n: usize = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |_| n += 1;
    return n;
}

// The attributes of a built request, after the nfgenmsg header.
fn reqAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.NfGenMsg)..req.data_len];
}

fn reqData(req: *const nl.NetlinkRequest) []const u8 {
    return findRaw(reqAttrs(req), ipset.IPSET_ATTR_DATA).?.data;
}

fn buildCreate(name: []const u8, type_name: []const u8, options: ipset.IpsetCreateOptions) !nl.NetlinkRequest {
    var req = ipset.newIpsetRequest(ipset.IPSET_CMD_CREATE);
    try ipset.buildIpsetCreateRequest(&req, name, type_name, options);
    return req;
}

fn buildEntry(cmd: u8, name: []const u8, entry: *const ipset.IPSetEntry) !nl.NetlinkRequest {
    var req = ipset.newIpsetRequest(cmd);
    try ipset.buildIpsetEntryRequest(&req, cmd, name, entry);
    return req;
}

// Expect attribute `id` with exactly this wire type and payload.
fn expectAttr(data: []const u8, id: u16, raw_type: u16, payload: []const u8) !void {
    const attr = findRaw(data, id) orelse return error.AttributeMissing;
    try testing.expectEqual(raw_type, attr.raw_type);
    try testing.expectEqualSlices(u8, payload, attr.data);
}

// Expect a nested address attribute `id` holding `inner_type` and `addr`.
fn expectAddrAttr(data: []const u8, id: u16, inner_type: u16, addr: []const u8) !void {
    const outer = findRaw(data, id) orelse return error.AttributeMissing;
    try testing.expectEqual(id | NESTED, outer.raw_type);
    try testing.expectEqual(@as(usize, 1), countAttrs(outer.data));
    try expectAttr(outer.data, inner_type, inner_type | NBO, addr);
}

// A small message writer for hand-made kernel replies.
const MsgBuf = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn init() MsgBuf {
        var m = MsgBuf{};
        m.raw(&.{ 0x02, 0x00, 0x00, 0x00 }); // nfgenmsg: AF_INET, v0, res_id 0
        m.put(ipset.IPSET_ATTR_PROTOCOL, &.{6});
        return m;
    }

    fn raw(self: *MsgBuf, data: []const u8) void {
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn put(self: *MsgBuf, attr_type: u16, data: []const u8) void {
        const len: u16 = @intCast(4 + data.len);
        const aligned = nl.rtaAlign(len);
        @memset(self.buf[self.len..][0..aligned], 0);
        std.mem.writeInt(u16, self.buf[self.len..][0..2], len, native_endian);
        std.mem.writeInt(u16, self.buf[self.len + 2 ..][0..2], attr_type, native_endian);
        @memcpy(self.buf[self.len + 4 ..][0..data.len], data);
        self.len += aligned;
    }

    fn nestBegin(self: *MsgBuf, attr_type: u16) usize {
        const start = self.len;
        self.put(attr_type | NESTED, &.{});
        return start;
    }

    fn nestEnd(self: *MsgBuf, start: usize) void {
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(self.len - start), native_endian);
    }

    fn bytes(self: *const MsgBuf) []const u8 {
        return self.buf[0..self.len];
    }
};

// =============================================================================
// Constants
// =============================================================================

test "ipset constants match the kernel headers" {
    try testing.expectEqual(@as(u16, 6), ipset.NFNL_SUBSYS_IPSET);
    try testing.expectEqual(@as(u8, 1), ipset.IPSET_CMD_PROTOCOL);
    try testing.expectEqual(@as(u8, 2), ipset.IPSET_CMD_CREATE);
    try testing.expectEqual(@as(u8, 6), ipset.IPSET_CMD_SWAP);
    try testing.expectEqual(@as(u8, 7), ipset.IPSET_CMD_LIST);
    try testing.expectEqual(@as(u8, 9), ipset.IPSET_CMD_ADD);
    try testing.expectEqual(@as(u8, 11), ipset.IPSET_CMD_TEST);
    try testing.expectEqual(@as(u16, 7), ipset.IPSET_ATTR_DATA);
    try testing.expectEqual(@as(u16, 8), ipset.IPSET_ATTR_ADT);
    try testing.expectEqual(@as(u16, 10), ipset.IPSET_ATTR_PROTOCOL_MIN);
    try testing.expectEqual(@as(u16, 10), ipset.IPSET_ATTR_MARK);
    try testing.expectEqual(@as(u16, 18), ipset.IPSET_ATTR_HASHSIZE);
    try testing.expectEqual(@as(u16, 19), ipset.IPSET_ATTR_MAXELEM);
    try testing.expectEqual(@as(u16, 26), ipset.IPSET_ATTR_MEMSIZE);
    try testing.expectEqual(@as(u16, 17), ipset.IPSET_ATTR_ETHER);
    try testing.expectEqual(@as(u16, 20), ipset.IPSET_ATTR_IP2);
    try testing.expectEqual(@as(u16, 23), ipset.IPSET_ATTR_IFACE);
    try testing.expectEqual(@as(u16, 26), ipset.IPSET_ATTR_COMMENT);
    try testing.expectEqual(@as(u32, 8), ipset.IPSET_FLAG_WITH_COUNTERS);
    try testing.expectEqual(@as(u32, 16), ipset.IPSET_FLAG_WITH_COMMENT);
    try testing.expectEqual(@as(u32, 64), ipset.IPSET_FLAG_WITH_SKBINFO);
    try testing.expectEqual(@as(u32, 4103), ipset.IPSET_ERR_EXIST);
    try testing.expectEqual(@as(u32, 4114), ipset.IPSET_ERR_SKBINFO);
    try testing.expectEqual(@as(u32, 4115), ipset.IPSET_ERR_BITMASK_NETMASK_EXCL);
}

test "ipset command flags" {
    const ack = nl.NLM_F_ACK;
    try testing.expectEqual(ack | nl.NLM_F_CREATE, ipset.ipsetFlags(ipset.IPSET_CMD_CREATE));
    for ([_]u8{
        ipset.IPSET_CMD_DESTROY, ipset.IPSET_CMD_FLUSH, ipset.IPSET_CMD_RENAME, ipset.IPSET_CMD_SWAP,
        ipset.IPSET_CMD_TEST,    ipset.IPSET_CMD_ADD,   ipset.IPSET_CMD_DEL,
    }) |cmd| {
        try testing.expectEqual(ack, ipset.ipsetFlags(cmd));
    }
    try testing.expectEqual(ack | nl.NLM_F_ROOT | nl.NLM_F_MATCH, ipset.ipsetFlags(ipset.IPSET_CMD_LIST));
    try testing.expectEqual(ack | nl.NLM_F_ROOT | nl.NLM_F_MATCH, ipset.ipsetFlags(ipset.IPSET_CMD_SAVE));
    for ([_]u8{ ipset.IPSET_CMD_PROTOCOL, ipset.IPSET_CMD_HEADER, ipset.IPSET_CMD_TYPE, 99 }) |cmd| {
        try testing.expectEqual(@as(u16, 0), ipset.ipsetFlags(cmd));
    }
}

// =============================================================================
// Error mapping
// =============================================================================

test "ipset error codes map to named errors" {
    const E = ipset.IpsetKernelError;
    const cases = [_]struct { errno: u32, want: E }{
        .{ .errno = ipset.IPSET_ERR_PRIVATE, .want = error.IpsetPrivate },
        .{ .errno = ipset.IPSET_ERR_PROTOCOL, .want = error.IpsetProtocol },
        .{ .errno = ipset.IPSET_ERR_FIND_TYPE, .want = error.IpsetFindType },
        .{ .errno = ipset.IPSET_ERR_MAX_SETS, .want = error.IpsetMaxSets },
        .{ .errno = ipset.IPSET_ERR_BUSY, .want = error.IpsetBusy },
        .{ .errno = ipset.IPSET_ERR_EXIST_SETNAME2, .want = error.IpsetExistSetname2 },
        .{ .errno = ipset.IPSET_ERR_TYPE_MISMATCH, .want = error.IpsetTypeMismatch },
        .{ .errno = ipset.IPSET_ERR_EXIST, .want = error.IpsetExist },
        .{ .errno = ipset.IPSET_ERR_INVALID_CIDR, .want = error.IpsetInvalidCidr },
        .{ .errno = ipset.IPSET_ERR_INVALID_NETMASK, .want = error.IpsetInvalidNetmask },
        .{ .errno = ipset.IPSET_ERR_INVALID_FAMILY, .want = error.IpsetInvalidFamily },
        .{ .errno = ipset.IPSET_ERR_TIMEOUT, .want = error.IpsetTimeout },
        .{ .errno = ipset.IPSET_ERR_REFERENCED, .want = error.IpsetReferenced },
        .{ .errno = ipset.IPSET_ERR_IPADDR_IPV4, .want = error.IpsetIpaddrIpv4 },
        .{ .errno = ipset.IPSET_ERR_IPADDR_IPV6, .want = error.IpsetIpaddrIpv6 },
        .{ .errno = ipset.IPSET_ERR_COUNTER, .want = error.IpsetCounter },
        .{ .errno = ipset.IPSET_ERR_COMMENT, .want = error.IpsetComment },
        .{ .errno = ipset.IPSET_ERR_INVALID_MARKMASK, .want = error.IpsetInvalidMarkmask },
        .{ .errno = ipset.IPSET_ERR_SKBINFO, .want = error.IpsetSkbinfo },
        .{ .errno = ipset.IPSET_ERR_BITMASK_NETMASK_EXCL, .want = error.IpsetBitmaskNetmaskExcl },
        // Unassigned private code.
        .{ .errno = 4200, .want = error.IpsetPrivate },
        .{ .errno = ipset.IPSET_ERR_TYPE_SPECIFIC, .want = error.IpsetTypeSpecific },
        .{ .errno = ipset.IPSET_ERR_TYPE_SPECIFIC + 3, .want = error.IpsetTypeSpecific },
    };
    for (cases) |c| {
        try testing.expectEqual(@as(?E, c.want), ipset.ipsetErrorFromErrno(c.errno));
    }
}

test "ordinary errno values are not ipset errors" {
    const E = ipset.IpsetKernelError;
    for ([_]u32{ 0, 1, 2, 17, 22, 95, 4095 }) |errno| {
        try testing.expectEqual(@as(?E, null), ipset.ipsetErrorFromErrno(errno));
    }
}

// Mirrors upstream TestIpsetExecuteReturnsNonErrno: a transport failure must
// come back as itself, whatever errno an earlier request left behind.
test "transport failure is returned as is and never read as an ipset errno" {
    var sock = nl.NetlinkSocket{ .fd = -1, .sa = std.mem.zeroes(std.os.linux.sockaddr.nl) };
    sock.last_errno = ipset.IPSET_ERR_EXIST;

    try testing.expectError(error.SendFailed, ipset.ipsetFlush(&sock, "zt_closed"));
    try testing.expectError(error.SendFailed, ipset.ipsetProtocol(&sock));
    // A stale IPSET_ERR_EXIST must not turn the failure into "not a member".
    const entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } } };
    try testing.expectError(error.SendFailed, ipset.ipsetTest(&sock, "zt_closed", &entry));
    try testing.expectError(error.SendFailed, ipset.ipsetList(&sock, "zt_closed", testing.allocator));
    try testing.expectError(error.SendFailed, ipset.ipsetListAll(&sock, testing.allocator));
}

// =============================================================================
// Decoding
// =============================================================================

test "parse protocol reply fixture" {
    const version = try ipset.parseIpsetProtocolMsgs(&.{&protocol_fixture});
    try testing.expectEqual(@as(u8, 6), version.protocol);
    try testing.expectEqual(@as(u8, 0), version.min_protocol);

    // The same message through the generic parser, as upstream's test does.
    var result = try ipset.parseIpsetMsgs(testing.allocator, &.{&protocol_fixture});
    defer result.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 6), result.protocol);
    try testing.expectEqual(@as(usize, 0), result.entries.len);
}

test "parse protocol reply with minimum version" {
    var msg = MsgBuf.init();
    msg.put(ipset.IPSET_ATTR_PROTOCOL_MIN, &.{6});
    msg.buf[8] = 7;
    const version = try ipset.parseIpsetProtocolMsgs(&.{msg.bytes()});
    try testing.expectEqual(@as(u8, 7), version.protocol);
    try testing.expectEqual(@as(u8, 6), version.min_protocol);
}

test "parse list reply fixture" {
    var result = try ipset.parseIpsetMsgs(testing.allocator, &.{&list_fixture});
    defer result.deinit(testing.allocator);

    try testing.expectEqualStrings("clients", result.getSetName());
    try testing.expectEqualStrings("hash:mac", result.getTypeName());
    try testing.expectEqual(@as(u8, 6), result.protocol);
    try testing.expectEqual(@as(u8, 0), result.family);
    try testing.expectEqual(@as(u8, 0), result.revision);
    try testing.expectEqual(@as(u8, 2), result.nfgenmsg.family);
    try testing.expectEqual(@as(u32, 0), result.references);
    try testing.expectEqual(@as(u32, 2), result.num_entries);
    try testing.expectEqual(@as(u32, 1024), result.hash_size);
    try testing.expectEqual(@as(?u32, 3600), result.timeout);
    try testing.expectEqual(@as(u32, 65536), result.max_elements);
    try testing.expectEqual(@as(u32, 496), result.size_in_memory);
    try testing.expectEqual(ipset.IPSET_FLAG_WITH_COMMENT | ipset.IPSET_FLAG_WITH_COUNTERS, result.cadt_flags);
    try testing.expectEqual(@as(usize, 2), result.entries.len);

    const first = result.entries[0];
    try testing.expectEqual(@as(?u32, 3577), first.timeout);
    try testing.expectEqual(@as(?u64, 4121), first.bytes);
    try testing.expectEqual(@as(?u64, 42), first.packets);
    try testing.expectEqualStrings("foo bar", first.getComment());
    try testing.expectEqual(@as(?[6]u8, .{ 0xde, 0xad, 0x00, 0x00, 0xbe, 0xef }), first.mac);
    try testing.expectEqual(@as(?nl.Address, null), first.ip);
    try testing.expectEqual(@as(?u16, null), first.port);

    const second = result.entries[1];
    try testing.expectEqual(@as(?[6]u8, .{ 0x01, 0x02, 0x03, 0x00, 0x01, 0x02 }), second.mac);
    try testing.expectEqual(@as(?u32, 2089), second.timeout);
    try testing.expectEqual(@as(?u64, 50122), second.bytes);
    try testing.expectEqual(@as(?u64, 512), second.packets);
    try testing.expectEqualStrings("", second.getComment());
}

test "parse entry with addresses, ports, interface and mark" {
    var msg = MsgBuf{};
    var nest = msg.nestBegin(ipset.IPSET_ATTR_IP);
    msg.put(ipset.IPSET_ATTR_IPADDR_IPV4 | NBO, &.{ 10, 99, 99, 0 });
    msg.nestEnd(nest);
    msg.put(ipset.IPSET_ATTR_CIDR, &.{24});
    nest = msg.nestBegin(ipset.IPSET_ATTR_IP2);
    msg.put(ipset.IPSET_ATTR_IPADDR_IPV6 | NBO, &.{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 });
    msg.nestEnd(nest);
    msg.put(ipset.IPSET_ATTR_CIDR2, &.{64});
    msg.put(ipset.IPSET_ATTR_PORT | NBO, &.{ 0x1f, 0x90 });
    msg.put(ipset.IPSET_ATTR_PROTO, &.{17});
    msg.put(ipset.IPSET_ATTR_IFACE, "eth0\x00");
    msg.put(ipset.IPSET_ATTR_MARK | NBO, &.{ 0x00, 0x00, 0x01, 0x02 });

    const entry = try ipset.parseIpsetEntry(msg.bytes());
    try testing.expect(entry.ip.?.eql(.{ .v4 = .{ 10, 99, 99, 0 } }));
    try testing.expectEqual(@as(u8, 24), entry.cidr);
    try testing.expect(entry.ip2.? == .v6);
    try testing.expectEqual(@as(u8, 2), entry.ip2.?.v6[15]);
    try testing.expectEqual(@as(u8, 64), entry.cidr2);
    try testing.expectEqual(@as(?u16, 8080), entry.port);
    try testing.expectEqual(@as(?u8, 17), entry.protocol);
    try testing.expectEqualStrings("eth0", entry.getIface());
    try testing.expectEqual(@as(?u32, 0x102), entry.mark);
    try testing.expectEqual(@as(?[6]u8, null), entry.mac);
    try testing.expectEqual(@as(?u32, null), entry.timeout);
}

test "integer attributes follow their byte order flag" {
    // The kernel sends the mark mask of a set in host order, without the flag.
    var msg = MsgBuf.init();
    const data = msg.nestBegin(ipset.IPSET_ATTR_DATA);
    msg.put(ipset.IPSET_ATTR_MARKMASK, &nl.uint32Attr(0xff00));
    msg.put(ipset.IPSET_ATTR_HASHSIZE | NBO, &.{ 0, 0, 0x08, 0 });
    msg.nestEnd(data);

    var result = try ipset.parseIpsetMsgs(testing.allocator, &.{msg.bytes()});
    defer result.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0xff00), result.mark_mask);
    try testing.expectEqual(@as(u32, 2048), result.hash_size);
}

test "parse bitmap set header ranges" {
    var msg = MsgBuf.init();
    msg.put(ipset.IPSET_ATTR_SETNAME, "zt_bm\x00");
    msg.put(ipset.IPSET_ATTR_TYPENAME, "bitmap:ip\x00");
    const data = msg.nestBegin(ipset.IPSET_ATTR_DATA);
    var nest = msg.nestBegin(ipset.IPSET_ATTR_IP);
    msg.put(ipset.IPSET_ATTR_IPADDR_IPV4 | NBO, &.{ 192, 168, 0, 0 });
    msg.nestEnd(nest);
    nest = msg.nestBegin(ipset.IPSET_ATTR_IP_TO);
    msg.put(ipset.IPSET_ATTR_IPADDR_IPV4 | NBO, &.{ 192, 168, 0, 255 });
    msg.nestEnd(nest);
    msg.put(ipset.IPSET_ATTR_PORT_FROM | NBO, &.{ 0x00, 0x64 });
    msg.put(ipset.IPSET_ATTR_PORT_TO | NBO, &.{ 0x02, 0x58 });
    msg.nestEnd(data);

    var result = try ipset.parseIpsetMsgs(testing.allocator, &.{msg.bytes()});
    defer result.deinit(testing.allocator);
    try testing.expectEqualStrings("bitmap:ip", result.getTypeName());
    try testing.expect(result.ip_from.?.eql(.{ .v4 = .{ 192, 168, 0, 0 } }));
    try testing.expect(result.ip_to.?.eql(.{ .v4 = .{ 192, 168, 0, 255 } }));
    try testing.expectEqual(@as(u16, 100), result.port_from);
    try testing.expectEqual(@as(u16, 600), result.port_to);
    // The range of the set is not one of its entries.
    try testing.expectEqual(@as(usize, 0), result.entries.len);
}

// A continuation message of a set too large for one message.
fn continuationMsg(set_name: []const u8, mac: [6]u8) MsgBuf {
    var msg = MsgBuf.init();
    msg.put(ipset.IPSET_ATTR_SETNAME, set_name);
    const adt = msg.nestBegin(ipset.IPSET_ATTR_ADT);
    const data = msg.nestBegin(ipset.IPSET_ATTR_DATA);
    msg.put(ipset.IPSET_ATTR_ETHER, &mac);
    msg.nestEnd(data);
    msg.nestEnd(adt);
    return msg;
}

test "single set dump folds continuation messages into one result" {
    const cont = continuationMsg("clients\x00", .{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff });
    var result = try ipset.parseIpsetMsgs(testing.allocator, &.{ &list_fixture, cont.bytes() });
    defer result.deinit(testing.allocator);

    try testing.expectEqualStrings("clients", result.getSetName());
    try testing.expectEqualStrings("hash:mac", result.getTypeName());
    try testing.expectEqual(@as(u32, 1024), result.hash_size);
    try testing.expectEqual(@as(usize, 3), result.entries.len);
    try testing.expectEqual(@as(?[6]u8, .{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff }), result.entries[2].mac);
}

test "dump of all sets yields one result per set" {
    const cont = continuationMsg("clients\x00", .{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff });

    var other = MsgBuf.init();
    other.put(ipset.IPSET_ATTR_SETNAME, "zt_other\x00");
    other.put(ipset.IPSET_ATTR_TYPENAME, "hash:ip\x00");
    other.put(ipset.IPSET_ATTR_FAMILY, &.{2});
    other.put(ipset.IPSET_ATTR_REVISION, &.{4});
    const adt = other.nestBegin(ipset.IPSET_ATTR_ADT);
    const data = other.nestBegin(ipset.IPSET_ATTR_DATA);
    const ip = other.nestBegin(ipset.IPSET_ATTR_IP);
    other.put(ipset.IPSET_ATTR_IPADDR_IPV4 | NBO, &.{ 10, 0, 0, 1 });
    other.nestEnd(ip);
    other.nestEnd(data);
    other.nestEnd(adt);

    // A second set with the same name prefix but no entries at all.
    var empty = MsgBuf.init();
    empty.put(ipset.IPSET_ATTR_SETNAME, "zt_other2\x00");
    empty.put(ipset.IPSET_ATTR_TYPENAME, "hash:net\x00");

    const results = try ipset.parseIpsetListAll(testing.allocator, &.{ &list_fixture, cont.bytes(), other.bytes(), empty.bytes() });
    defer ipset.freeIpsetResults(testing.allocator, results);

    try testing.expectEqual(@as(usize, 3), results.len);
    try testing.expectEqualStrings("clients", results[0].getSetName());
    try testing.expectEqual(@as(usize, 3), results[0].entries.len);
    try testing.expectEqual(@as(?u32, 3600), results[0].timeout);

    try testing.expectEqualStrings("zt_other", results[1].getSetName());
    try testing.expectEqualStrings("hash:ip", results[1].getTypeName());
    try testing.expectEqual(@as(u8, 2), results[1].family);
    try testing.expectEqual(@as(u8, 4), results[1].revision);
    try testing.expectEqual(@as(?u32, null), results[1].timeout);
    try testing.expectEqual(@as(usize, 1), results[1].entries.len);
    try testing.expect(results[1].entries[0].ip.?.eql(.{ .v4 = .{ 10, 0, 0, 1 } }));

    try testing.expectEqualStrings("zt_other2", results[2].getSetName());
    try testing.expectEqual(@as(usize, 0), results[2].entries.len);

    const none = try ipset.parseIpsetListAll(testing.allocator, &.{});
    defer ipset.freeIpsetResults(testing.allocator, none);
    try testing.expectEqual(@as(usize, 0), none.len);
}

test "truncated replies return an error instead of crashing" {
    // Every possible cut of a real reply either parses or is rejected.
    var rejected: usize = 0;
    for (0..list_fixture.len) |n| {
        if (ipset.parseIpsetMsgs(testing.allocator, &.{list_fixture[0..n]})) |ok| {
            var result = ok;
            result.deinit(testing.allocator);
        } else |err| {
            try testing.expectEqual(error.InvalidMessage, err);
            rejected += 1;
        }
        if (ipset.parseIpsetListAll(testing.allocator, &.{list_fixture[0..n]})) |results| {
            ipset.freeIpsetResults(testing.allocator, results);
        } else |err| {
            try testing.expectEqual(error.InvalidMessage, err);
        }
    }
    try testing.expect(rejected > list_fixture.len / 2);

    // Shorter than the nfgenmsg header.
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetMsgs(testing.allocator, &.{list_fixture[0..3]}));
    // Cut in the middle of an attribute header.
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetMsgs(testing.allocator, &.{list_fixture[0..6]}));
    // Cut inside the last entry: the entries parsed so far must be released.
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetMsgs(testing.allocator, &.{list_fixture[0 .. list_fixture.len - 2]}));
}

test "malformed attributes return an error" {
    // Attribute length below the header size.
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetProtocolMsgs(&.{&.{ 2, 0, 0, 0, 2, 0, 1, 0 }}));
    // Protocol attribute without a value.
    var no_value = [_]u8{ 2, 0, 0, 0, 0, 0, 0, 0 };
    std.mem.writeInt(u16, no_value[4..6], 4, native_endian);
    std.mem.writeInt(u16, no_value[6..8], ipset.IPSET_ATTR_PROTOCOL, native_endian);
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetProtocolMsgs(&.{&no_value}));
    // A reply without the protocol attribute, an empty message, no reply.
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetProtocolMsgs(&.{&.{ 2, 0, 0, 0 }}));
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetProtocolMsgs(&.{&.{}}));
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetProtocolMsgs(&.{}));

    // Entry attributes with payloads shorter than their type.
    var short_mac = MsgBuf{};
    short_mac.put(ipset.IPSET_ATTR_ETHER, &.{ 1, 2, 3 });
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetEntry(short_mac.bytes()));

    var short_counter = MsgBuf{};
    short_counter.put(ipset.IPSET_ATTR_BYTES | NBO, &.{ 0, 0, 0, 1 });
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetEntry(short_counter.bytes()));

    var short_port = MsgBuf{};
    short_port.put(ipset.IPSET_ATTR_PORT | NBO, &.{80});
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetEntry(short_port.bytes()));

    var bad_ip = MsgBuf{};
    const nest = bad_ip.nestBegin(ipset.IPSET_ATTR_IP);
    bad_ip.put(ipset.IPSET_ATTR_IPADDR_IPV4 | NBO, &.{ 10, 0, 0 });
    bad_ip.nestEnd(nest);
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetEntry(bad_ip.bytes()));

    // Strings that do not fit the fixed buffers.
    var long_iface = MsgBuf{};
    long_iface.put(ipset.IPSET_ATTR_IFACE, "0123456789abcdef\x00");
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetEntry(long_iface.bytes()));

    var long_name = MsgBuf.init();
    long_name.put(ipset.IPSET_ATTR_SETNAME, "0123456789abcdef0123456789abcdef\x00");
    try testing.expectError(error.InvalidMessage, ipset.parseIpsetMsgs(testing.allocator, &.{long_name.bytes()}));
}

// =============================================================================
// Request encoding
// =============================================================================

test "every request starts with nfgenmsg and the protocol version" {
    const req = ipset.newIpsetRequest(ipset.IPSET_CMD_PROTOCOL);
    try testing.expectEqual(@as(u16, 0x0601), req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST, req.hdr.flags);
    // family AF_NETLINK, version 0, res_id 0
    try testing.expectEqualSlices(u8, &.{ 16, 0, 0, 0 }, req.data_buf[0..4]);
    try testing.expectEqual(@as(usize, 1), countAttrs(reqAttrs(&req)));
    try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_PROTOCOL, ipset.IPSET_ATTR_PROTOCOL, &.{6});
}

test "create request wire format" {
    if (native_endian != .little) return error.SkipZigTest;

    const req = try buildCreate("zt_a", "hash:ip", .{ .replace = true, .timeout = 3, .counters = true, .comments = true });
    try testing.expectEqual(@as(u16, 0x0602), req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK | nl.NLM_F_CREATE, req.hdr.flags);
    try testing.expectEqualSlices(u8, &.{
        0x10, 0x00, 0x00, 0x00, // nfgenmsg
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, // PROTOCOL 6
        0x09, 0x00, 0x02, 0x00, 'z', 't', '_', 'a', 0x00, 0x00, 0x00, 0x00, // SETNAME
        0x0c, 0x00, 0x03, 0x00, 'h', 'a', 's', 'h', ':', 'i', 'p', 0x00, // TYPENAME
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, // REVISION 2
        0x05, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, // FAMILY AF_INET
        0x14, 0x00, 0x07, 0x80, // DATA, nested
        0x08, 0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x03, // TIMEOUT 3, big-endian
        0x08, 0x00, 0x08, 0x40, 0x00, 0x00, 0x00, 0x18, // CADT_FLAGS
    }, req.data_buf[0..req.data_len]);
}

test "create request: defaults" {
    const req = try buildCreate("zt_set", "hash:net", .{});
    const attrs = reqAttrs(&req);
    // Without replace the kernel must fail on an existing set.
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK | nl.NLM_F_CREATE | nl.NLM_F_EXCL, req.hdr.flags);
    try expectAttr(attrs, ipset.IPSET_ATTR_SETNAME, ipset.IPSET_ATTR_SETNAME, "zt_set\x00");
    try expectAttr(attrs, ipset.IPSET_ATTR_TYPENAME, ipset.IPSET_ATTR_TYPENAME, "hash:net\x00");
    try expectAttr(attrs, ipset.IPSET_ATTR_REVISION, ipset.IPSET_ATTR_REVISION, &.{0});
    try expectAttr(attrs, ipset.IPSET_ATTR_FAMILY, ipset.IPSET_ATTR_FAMILY, &.{2});
    // The data container is mandatory and nested even when empty.
    try expectAttr(attrs, ipset.IPSET_ATTR_DATA, ipset.IPSET_ATTR_DATA | NESTED, &.{});
    try testing.expectEqual(@as(usize, 6), countAttrs(attrs));
}

test "create request: each option" {
    // timeout
    {
        const req = try buildCreate("zt_set", "hash:net", .{ .timeout = 0x01020304 });
        try testing.expectEqual(@as(usize, 1), countAttrs(reqData(&req)));
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_TIMEOUT, ipset.IPSET_ATTR_TIMEOUT | NBO, &.{ 1, 2, 3, 4 });
    }
    // A zero timeout is still a timeout.
    {
        const req = try buildCreate("zt_set", "hash:net", .{ .timeout = 0 });
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_TIMEOUT, ipset.IPSET_ATTR_TIMEOUT | NBO, &.{ 0, 0, 0, 0 });
    }
    // counters, comments, skbinfo
    {
        const req = try buildCreate("zt_set", "hash:net", .{ .counters = true });
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_CADT_FLAGS, ipset.IPSET_ATTR_CADT_FLAGS | NBO, &.{ 0, 0, 0, 0x08 });
    }
    {
        const req = try buildCreate("zt_set", "hash:net", .{ .comments = true });
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_CADT_FLAGS, ipset.IPSET_ATTR_CADT_FLAGS | NBO, &.{ 0, 0, 0, 0x10 });
    }
    {
        const req = try buildCreate("zt_set", "hash:net", .{ .skbinfo = true });
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_CADT_FLAGS, ipset.IPSET_ATTR_CADT_FLAGS | NBO, &.{ 0, 0, 0, 0x40 });
    }
    {
        const req = try buildCreate("zt_set", "hash:net", .{ .counters = true, .comments = true, .skbinfo = true });
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_CADT_FLAGS, ipset.IPSET_ATTR_CADT_FLAGS | NBO, &.{ 0, 0, 0, 0x58 });
    }
    // family
    {
        const req = try buildCreate("zt_set", "hash:net", .{ .family = nl.FAMILY_V6 });
        try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_FAMILY, ipset.IPSET_ATTR_FAMILY, &.{10});
    }
    // An explicit revision wins over the default for the type.
    {
        const req = try buildCreate("zt_set", "hash:ip", .{ .revision = 6, .comments = true });
        try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_REVISION, ipset.IPSET_ATTR_REVISION, &.{6});
    }
    {
        const req = try buildCreate("zt_set", "hash:ip,port", .{ .skbinfo = true });
        try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_REVISION, ipset.IPSET_ATTR_REVISION, &.{5});
    }
    // max elements and hash size
    {
        const req = try buildCreate("zt_set", "hash:ip", .{ .max_elements = 128 << 10, .hash_size = 4096 });
        try testing.expectEqual(@as(usize, 2), countAttrs(reqData(&req)));
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_MAXELEM, ipset.IPSET_ATTR_MAXELEM | NBO, &.{ 0, 2, 0, 0 });
        try expectAttr(reqData(&req), ipset.IPSET_ATTR_HASHSIZE, ipset.IPSET_ATTR_HASHSIZE | NBO, &.{ 0, 0, 0x10, 0 });
    }
    // replace
    {
        const req = try buildCreate("zt_set", "hash:ip", .{ .replace = true });
        try testing.expectEqual(@as(u16, 0), req.hdr.flags & nl.NLM_F_EXCL);
    }
}

test "create request: bitmap:port carries the port range and no family" {
    const req = try buildCreate("zt_bm", "bitmap:port", .{ .port_from = 100, .port_to = 600, .family = nl.FAMILY_V4 });
    try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_FAMILY, ipset.IPSET_ATTR_FAMILY, &.{0});
    try testing.expectEqual(@as(usize, 2), countAttrs(reqData(&req)));
    try expectAttr(reqData(&req), ipset.IPSET_ATTR_PORT_FROM, ipset.IPSET_ATTR_PORT_FROM | NBO, &.{ 0x00, 0x64 });
    try expectAttr(reqData(&req), ipset.IPSET_ATTR_PORT_TO, ipset.IPSET_ATTR_PORT_TO | NBO, &.{ 0x02, 0x58 });

    // Other types never carry a port range.
    const hash = try buildCreate("zt_h", "hash:ip", .{ .port_from = 100, .port_to = 600 });
    try testing.expectEqual(@as(usize, 0), countAttrs(reqData(&hash)));
}

test "create request: hash:mac has no family" {
    const req = try buildCreate("zt_mac", "hash:mac", .{ .family = nl.FAMILY_V6 });
    try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_FAMILY, ipset.IPSET_ATTR_FAMILY, &.{0});
}

test "create request: bitmap:ip address range" {
    const req = try buildCreate("zt_bm", "bitmap:ip", .{
        .ip_from = .{ .v4 = .{ 192, 168, 0, 0 } },
        .ip_to = .{ .v4 = .{ 192, 168, 0, 255 } },
    });
    try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_FAMILY, ipset.IPSET_ATTR_FAMILY, &.{2});
    try testing.expectEqual(@as(usize, 2), countAttrs(reqData(&req)));
    try expectAddrAttr(reqData(&req), ipset.IPSET_ATTR_IP_FROM, ipset.IPSET_ATTR_IPADDR_IPV4, &.{ 192, 168, 0, 0 });
    try expectAddrAttr(reqData(&req), ipset.IPSET_ATTR_IP_TO, ipset.IPSET_ATTR_IPADDR_IPV4, &.{ 192, 168, 0, 255 });
}

// Mirrors upstream TestIpsetDefaultRevision.
test "default revision per type and feature" {
    const C = ipset.IPSET_FLAG_WITH_COUNTERS;
    const M = ipset.IPSET_FLAG_WITH_COMMENT;
    const S = ipset.IPSET_FLAG_WITH_SKBINFO;
    const F = ipset.IPSET_FLAG_WITH_FORCEADD;
    const cases = [_]struct { type_name: []const u8, flags: u32, want: u8 }{
        .{ .type_name = "hash:ip,port", .flags = C | M, .want = 3 },
        .{ .type_name = "hash:ip,port", .flags = C, .want = 2 },
        .{ .type_name = "hash:ip,port", .flags = C | S, .want = 5 },
        .{ .type_name = "hash:ip,port", .flags = F, .want = 4 },
        .{ .type_name = "hash:ip,port", .flags = 0, .want = 1 },
        .{ .type_name = "hash:ip,port,ip", .flags = M, .want = 3 },
        .{ .type_name = "hash:ip,port,net", .flags = C | S, .want = 7 },
        .{ .type_name = "hash:ip,port,net", .flags = F, .want = 6 },
        .{ .type_name = "hash:net,port", .flags = M, .want = 5 },
        .{ .type_name = "hash:net,port", .flags = C, .want = 4 },
        .{ .type_name = "hash:net,port", .flags = ipset.IPSET_FLAG_NOMATCH, .want = 3 },
        .{ .type_name = "hash:net,port", .flags = 0, .want = 2 },
        .{ .type_name = "hash:ip", .flags = S, .want = 4 },
        .{ .type_name = "hash:ip", .flags = F, .want = 3 },
        .{ .type_name = "hash:ip", .flags = M | C, .want = 2 },
        .{ .type_name = "hash:ip", .flags = C, .want = 1 },
        .{ .type_name = "hash:ip", .flags = 0, .want = 1 },
        .{ .type_name = "hash:net", .flags = S | M | C, .want = 0 },
        .{ .type_name = "bitmap:port", .flags = 0, .want = 0 },
    };
    for (cases) |c| {
        try testing.expectEqual(c.want, ipset.ipsetDefaultRevision(c.type_name, c.flags));
    }
}

test "destroy, flush, list and swap requests" {
    var destroy = ipset.newIpsetRequest(ipset.IPSET_CMD_DESTROY);
    try ipset.buildIpsetNameRequest(&destroy, "zt_set");
    try testing.expectEqual(@as(u16, 0x0603), destroy.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, destroy.hdr.flags);
    try testing.expectEqual(@as(usize, 2), countAttrs(reqAttrs(&destroy)));
    try expectAttr(reqAttrs(&destroy), ipset.IPSET_ATTR_SETNAME, ipset.IPSET_ATTR_SETNAME, "zt_set\x00");

    var flush = ipset.newIpsetRequest(ipset.IPSET_CMD_FLUSH);
    try ipset.buildIpsetNameRequest(&flush, "zt_set");
    try testing.expectEqual(@as(u16, 0x0604), flush.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, flush.hdr.flags);

    var list = ipset.newIpsetRequest(ipset.IPSET_CMD_LIST);
    try ipset.buildIpsetNameRequest(&list, "zt_set");
    try testing.expectEqual(@as(u16, 0x0607), list.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK | nl.NLM_F_DUMP, list.hdr.flags);
    try expectAttr(reqAttrs(&list), ipset.IPSET_ATTR_SETNAME, ipset.IPSET_ATTR_SETNAME, "zt_set\x00");

    var swap = ipset.newIpsetRequest(ipset.IPSET_CMD_SWAP);
    try ipset.buildIpsetSwapRequest(&swap, "zt_one", "zt_two");
    try testing.expectEqual(@as(u16, 0x0606), swap.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, swap.hdr.flags);
    try testing.expectEqual(@as(usize, 3), countAttrs(reqAttrs(&swap)));
    try expectAttr(reqAttrs(&swap), ipset.IPSET_ATTR_SETNAME, ipset.IPSET_ATTR_SETNAME, "zt_one\x00");
    try expectAttr(reqAttrs(&swap), ipset.IPSET_ATTR_SETNAME2, ipset.IPSET_ATTR_SETNAME2, "zt_two\x00");
}

test "add request wire format" {
    if (native_endian != .little) return error.SkipZigTest;

    var entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 99, 99, 99 } } };
    try entry.setComment("hi");
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_a", &entry);
    try testing.expectEqual(@as(u16, 0x0609), req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK | nl.NLM_F_EXCL, req.hdr.flags);
    try testing.expectEqualSlices(u8, &.{
        0x10, 0x00, 0x00, 0x00, // nfgenmsg
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, // PROTOCOL 6
        0x09, 0x00, 0x02, 0x00, 'z', 't', '_', 'a', 0x00, 0x00, 0x00, 0x00, // SETNAME
        0x20, 0x00, 0x07, 0x80, // DATA, nested
        0x07, 0x00, 0x1a, 0x00, 'h', 'i', 0x00, 0x00, // COMMENT
        0x0c, 0x00, 0x01, 0x80, // IP, nested
        0x08, 0x00, 0x01, 0x40, 0x0a, 0x63, 0x63, 0x63, // IPADDR_IPV4, network order
        0x08, 0x00, 0x09, 0x40, 0x00, 0x00, 0x00, 0x00, // LINENO
    }, req.data_buf[0..req.data_len]);
}

test "entry request: hash:ip" {
    const entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 99, 99, 99 } }, .timeout = 300 };
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    try expectAttr(reqAttrs(&req), ipset.IPSET_ATTR_SETNAME, ipset.IPSET_ATTR_SETNAME, "zt_set\x00");
    try testing.expectEqual(ipset.IPSET_ATTR_DATA | NESTED, findRaw(reqAttrs(&req), ipset.IPSET_ATTR_DATA).?.raw_type);

    const data = reqData(&req);
    try testing.expectEqual(@as(usize, 3), countAttrs(data));
    try expectAttr(data, ipset.IPSET_ATTR_TIMEOUT, ipset.IPSET_ATTR_TIMEOUT | NBO, &.{ 0, 0, 0x01, 0x2c });
    try expectAddrAttr(data, ipset.IPSET_ATTR_IP, ipset.IPSET_ATTR_IPADDR_IPV4, &.{ 10, 99, 99, 99 });
    try expectAttr(data, ipset.IPSET_ATTR_LINENO, ipset.IPSET_ATTR_LINENO | NBO, &.{ 0, 0, 0, 0 });
}

test "entry request: hash:net with IPv6" {
    var entry = ipset.IPSetEntry{ .cidr = 64 };
    entry.ip = .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } };
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    const data = reqData(&req);
    try testing.expectEqual(@as(usize, 3), countAttrs(data));
    try expectAddrAttr(data, ipset.IPSET_ATTR_IP, ipset.IPSET_ATTR_IPADDR_IPV6, entry.ip.?.toBytes());
    try expectAttr(data, ipset.IPSET_ATTR_CIDR, ipset.IPSET_ATTR_CIDR, &.{64});
}

test "entry request: hash:net,net" {
    const entry = ipset.IPSetEntry{
        .ip = .{ .v4 = .{ 10, 99, 99, 0 } },
        .cidr = 24,
        .ip2 = .{ .v4 = .{ 10, 99, 0, 0 } },
        .cidr2 = 16,
    };
    const req = try buildEntry(ipset.IPSET_CMD_DEL, "zt_set", &entry);
    try testing.expectEqual(@as(u16, 0x060a), req.hdr.type_);
    const data = reqData(&req);
    try testing.expectEqual(@as(usize, 5), countAttrs(data));
    try expectAddrAttr(data, ipset.IPSET_ATTR_IP, ipset.IPSET_ATTR_IPADDR_IPV4, &.{ 10, 99, 99, 0 });
    try expectAttr(data, ipset.IPSET_ATTR_CIDR, ipset.IPSET_ATTR_CIDR, &.{24});
    try expectAddrAttr(data, ipset.IPSET_ATTR_IP2, ipset.IPSET_ATTR_IPADDR_IPV4, &.{ 10, 99, 0, 0 });
    try expectAttr(data, ipset.IPSET_ATTR_CIDR2, ipset.IPSET_ATTR_CIDR2, &.{16});
    try expectAttr(data, ipset.IPSET_ATTR_LINENO, ipset.IPSET_ATTR_LINENO | NBO, &.{ 0, 0, 0, 0 });
}

test "entry request: hash:ip,port" {
    const entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 99, 99, 1 } }, .protocol = 6, .port = 8080 };
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    const data = reqData(&req);
    try testing.expectEqual(@as(usize, 4), countAttrs(data));
    try expectAddrAttr(data, ipset.IPSET_ATTR_IP, ipset.IPSET_ATTR_IPADDR_IPV4, &.{ 10, 99, 99, 1 });
    try expectAttr(data, ipset.IPSET_ATTR_PROTO, ipset.IPSET_ATTR_PROTO, &.{6});
    try expectAttr(data, ipset.IPSET_ATTR_PORT, ipset.IPSET_ATTR_PORT | NBO, &.{ 0x1f, 0x90 });
}

test "entry request: hash:mac" {
    const entry = ipset.IPSetEntry{ .mac = .{ 0x26, 0x6f, 0x0d, 0x5b, 0xc1, 0x9d } };
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    const data = reqData(&req);
    try testing.expectEqual(@as(usize, 2), countAttrs(data));
    try expectAttr(data, ipset.IPSET_ATTR_ETHER, ipset.IPSET_ATTR_ETHER, &.{ 0x26, 0x6f, 0x0d, 0x5b, 0xc1, 0x9d });
}

// Upstream commit c822ed7: a port used to drag an implicit TCP protocol
// along, which the kernel rejects for bitmap:port.
test "entry request: bitmap:port sends the port without a protocol" {
    const entry = ipset.IPSetEntry{ .port = 80 };
    for ([_]u8{ ipset.IPSET_CMD_ADD, ipset.IPSET_CMD_DEL, ipset.IPSET_CMD_TEST }) |cmd| {
        const req = try buildEntry(cmd, "zt_bm", &entry);
        const data = reqData(&req);
        try expectAttr(data, ipset.IPSET_ATTR_PORT, ipset.IPSET_ATTR_PORT | NBO, &.{ 0x00, 0x50 });
        try testing.expect(findRaw(data, ipset.IPSET_ATTR_PROTO) == null);
        try testing.expectEqual(@as(usize, if (cmd == ipset.IPSET_CMD_TEST) 1 else 2), countAttrs(data));
    }

    // A protocol without a port is sent on its own as well.
    const proto_only = ipset.IPSetEntry{ .protocol = 17 };
    const req = try buildEntry(ipset.IPSET_CMD_TEST, "zt_bm", &proto_only);
    try testing.expectEqual(@as(usize, 1), countAttrs(reqData(&req)));
    try expectAttr(reqData(&req), ipset.IPSET_ATTR_PROTO, ipset.IPSET_ATTR_PROTO, &.{17});
}

test "entry request: hash:net,iface" {
    var entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 99, 99, 0 } }, .cidr = 24 };
    try entry.setIface("eth0");
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    const data = reqData(&req);
    try testing.expectEqual(@as(usize, 4), countAttrs(data));
    try expectAddrAttr(data, ipset.IPSET_ATTR_IP, ipset.IPSET_ATTR_IPADDR_IPV4, &.{ 10, 99, 99, 0 });
    try expectAttr(data, ipset.IPSET_ATTR_CIDR, ipset.IPSET_ATTR_CIDR, &.{24});
    try expectAttr(data, ipset.IPSET_ATTR_IFACE, ipset.IPSET_ATTR_IFACE, "eth0\x00");
}

test "entry request: hash:ip,mark and comment" {
    var entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 99, 99, 0 } }, .mark = 0x01020304 };
    try entry.setComment("test comment");
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    const data = reqData(&req);
    try testing.expectEqual(@as(usize, 4), countAttrs(data));
    try expectAttr(data, ipset.IPSET_ATTR_MARK, ipset.IPSET_ATTR_MARK | NBO, &.{ 1, 2, 3, 4 });
    try expectAttr(data, ipset.IPSET_ATTR_COMMENT, ipset.IPSET_ATTR_COMMENT, "test comment\x00");
}

test "entry request: flags and line number per command" {
    const entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } } };
    var replacing = entry;
    replacing.replace = true;

    const add = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    try testing.expectEqual(@as(u16, 0x0609), add.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK | nl.NLM_F_EXCL, add.hdr.flags);
    try testing.expect(findRaw(reqData(&add), ipset.IPSET_ATTR_LINENO) != null);

    const add_replace = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &replacing);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, add_replace.hdr.flags);

    const del = try buildEntry(ipset.IPSET_CMD_DEL, "zt_set", &entry);
    try testing.expectEqual(@as(u16, 0x060a), del.hdr.type_);
    try testing.expect(findRaw(reqData(&del), ipset.IPSET_ATTR_LINENO) != null);

    const tst = try buildEntry(ipset.IPSET_CMD_TEST, "zt_set", &entry);
    try testing.expectEqual(@as(u16, 0x060b), tst.hdr.type_);
    try testing.expect(findRaw(reqData(&tst), ipset.IPSET_ATTR_LINENO) == null);
    try testing.expectEqual(@as(usize, 1), countAttrs(reqData(&tst)));
}

test "a built entry decodes back to itself" {
    var entry = ipset.IPSetEntry{
        .mac = .{ 1, 2, 3, 4, 5, 6 },
        .ip = .{ .v4 = .{ 10, 99, 99, 0 } },
        .cidr = 24,
        .timeout = 77,
        .protocol = 6,
        .port = 443,
        .ip2 = .{ .v6 = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 } },
        .cidr2 = 128,
        .mark = 0xdeadbeef,
    };
    try entry.setComment("round trip");
    try entry.setIface("zt_dummy0");

    const req = try buildEntry(ipset.IPSET_CMD_TEST, "zt_set", &entry);
    const parsed = try ipset.parseIpsetEntry(reqData(&req));
    try testing.expectEqualStrings("round trip", parsed.getComment());
    try testing.expectEqualStrings("zt_dummy0", parsed.getIface());
    try testing.expectEqual(entry.mac, parsed.mac);
    try testing.expect(parsed.ip.?.eql(entry.ip.?));
    try testing.expect(parsed.ip2.?.eql(entry.ip2.?));
    try testing.expectEqual(entry.cidr, parsed.cidr);
    try testing.expectEqual(entry.cidr2, parsed.cidr2);
    try testing.expectEqual(entry.timeout, parsed.timeout);
    try testing.expectEqual(entry.protocol, parsed.protocol);
    try testing.expectEqual(entry.port, parsed.port);
    try testing.expectEqual(entry.mark, parsed.mark);
}

test "entry request: counters travel only when adding" {
    const entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .packets = 5, .bytes = 0x0102030405060708 };
    const add = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    const packets = findRaw(reqData(&add), ipset.IPSET_ATTR_PACKETS).?;
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 5 }, packets.data);
    try testing.expect(packets.raw_type & NBO != 0);
    const bytes = findRaw(reqData(&add), ipset.IPSET_ATTR_BYTES).?;
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, bytes.data);
    try testing.expect(bytes.raw_type & NBO != 0);

    for ([_]u8{ ipset.IPSET_CMD_DEL, ipset.IPSET_CMD_TEST }) |cmd| {
        const parsed = try ipset.parseIpsetEntry(reqData(&try buildEntry(cmd, "zt_set", &entry)));
        try testing.expectEqual(null, parsed.packets);
        try testing.expectEqual(null, parsed.bytes);
    }
}

test "over-long and invalid names are rejected, not truncated" {
    const max_name = "0123456789abcdef0123456789abcde"; // 31 bytes: the longest valid name
    const long_name = max_name ++ "f";
    try testing.expectEqual(@as(usize, ipset.IPSET_MAXNAMELEN - 1), max_name.len);

    _ = try buildCreate(max_name, "hash:ip", .{});
    try testing.expectError(error.NameTooLong, buildCreate(long_name, "hash:ip", .{}));
    try testing.expectError(error.NameTooLong, buildCreate("zt_set", long_name, .{}));
    try testing.expectError(error.InvalidName, buildCreate("zt\x00set", "hash:ip", .{}));

    var req = ipset.newIpsetRequest(ipset.IPSET_CMD_DESTROY);
    try testing.expectError(error.NameTooLong, ipset.buildIpsetNameRequest(&req, long_name));
    req = ipset.newIpsetRequest(ipset.IPSET_CMD_SWAP);
    try testing.expectError(error.NameTooLong, ipset.buildIpsetSwapRequest(&req, long_name, "zt_two"));
    req = ipset.newIpsetRequest(ipset.IPSET_CMD_SWAP);
    try testing.expectError(error.NameTooLong, ipset.buildIpsetSwapRequest(&req, "zt_one", long_name));

    const entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } } };
    try testing.expectError(error.NameTooLong, buildEntry(ipset.IPSET_CMD_ADD, long_name, &entry));

    // The public operations validate before touching the socket.
    var sock = nl.NetlinkSocket{ .fd = -1, .sa = std.mem.zeroes(std.os.linux.sockaddr.nl) };
    try testing.expectError(error.NameTooLong, ipset.ipsetCreate(&sock, long_name, "hash:ip", .{}));
    try testing.expectError(error.NameTooLong, ipset.ipsetDestroy(&sock, long_name));
    try testing.expectError(error.NameTooLong, ipset.ipsetFlush(&sock, long_name));
    try testing.expectError(error.NameTooLong, ipset.ipsetSwap(&sock, "zt_one", long_name));
    try testing.expectError(error.NameTooLong, ipset.ipsetList(&sock, long_name, testing.allocator));
    try testing.expectError(error.NameTooLong, ipset.ipsetAdd(&sock, long_name, &entry));
    try testing.expectError(error.NameTooLong, ipset.ipsetDel(&sock, long_name, &entry));
    try testing.expectError(error.NameTooLong, ipset.ipsetTest(&sock, long_name, &entry));
}

test "over-long comments and interface names are rejected" {
    var entry = ipset.IPSetEntry{};
    const max_comment: [ipset.IPSET_MAX_COMMENT_SIZE]u8 = @splat('c');
    const long_comment: [ipset.IPSET_MAX_COMMENT_SIZE + 1]u8 = @splat('c');
    try testing.expectError(error.CommentTooLong, entry.setComment(&long_comment));
    try testing.expectEqualStrings("", entry.getComment());

    // The longest comment still fits the request, NUL included.
    try entry.setComment(&max_comment);
    const req = try buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry);
    const comment = findRaw(reqData(&req), ipset.IPSET_ATTR_COMMENT).?;
    try testing.expectEqual(@as(usize, 256), comment.data.len);
    try testing.expectEqual(@as(u8, 0), comment.data[255]);

    try testing.expectError(error.NameTooLong, entry.setIface("0123456789abcdef"));
    try entry.setIface("0123456789abcde");
    try testing.expectEqualStrings("0123456789abcde", entry.getIface());

    // A length set behind the setter's back is caught when building.
    entry.iface_len = 16;
    try testing.expectError(error.NameTooLong, buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &entry));

    var nul_comment = ipset.IPSetEntry{};
    try nul_comment.setComment("a\x00b");
    try testing.expectError(error.InvalidName, buildEntry(ipset.IPSET_CMD_ADD, "zt_set", &nul_comment));
}

test "a full request buffer is reported, not overrun" {
    var entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } } };
    try entry.setComment("some comment");

    // Leave too little room for the entry attributes.
    var req = ipset.newIpsetRequest(ipset.IPSET_CMD_ADD);
    req.data_len = @intCast(req.data_buf.len - 32);
    try testing.expectError(error.RequestTooLarge, ipset.buildIpsetEntryRequest(&req, ipset.IPSET_CMD_ADD, "zt_set", &entry));
    try testing.expect(req.data_len <= req.data_buf.len);

    var create = ipset.newIpsetRequest(ipset.IPSET_CMD_CREATE);
    create.data_len = @intCast(create.data_buf.len - 4);
    try testing.expectError(error.RequestTooLarge, ipset.buildIpsetCreateRequest(&create, "zt_set", "hash:ip", .{}));

    var full = ipset.newIpsetRequest(ipset.IPSET_CMD_DESTROY);
    full.data_len = @intCast(full.data_buf.len);
    try testing.expectError(error.RequestTooLarge, ipset.buildIpsetNameRequest(&full, "zt_set"));
}

// =============================================================================
// Integration tests (root and the ip_set kernel module required)
// =============================================================================

// Open a netfilter socket; skip the test when the kernel has no ipset.
fn openIpsetSocket() !nl.NetlinkSocket {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_NETFILTER) catch return error.SkipZigTest;
    errdefer sock.close();
    _ = ipset.ipsetProtocol(&sock) catch |err| switch (err) {
        error.NetlinkError => return error.SkipZigTest,
        else => return err,
    };
    return sock;
}

fn destroyQuietly(sock: *nl.NetlinkSocket, name: []const u8) void {
    ipset.ipsetDestroy(sock, name) catch {};
}

fn findSet(results: []const ipset.IPSetResult, name: []const u8) ?*const ipset.IPSetResult {
    for (results) |*r| {
        if (std.mem.eql(u8, r.getSetName(), name)) return r;
    }
    return null;
}

test "integration: ipset protocol" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();

    const version = try ipset.ipsetProtocol(&sock);
    try testing.expect(version.protocol >= ipset.IPSET_PROTOCOL_MIN);
    try testing.expect(version.min_protocol <= version.protocol);
}

// Mirrors upstream TestIpsetCreateListAddDelDestroy.
test "integration: ipset create, list, add, del, destroy" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();
    const allocator = testing.allocator;

    const set1 = "zt_ipset_1";
    const set2 = "zt_ipset_2";
    destroyQuietly(&sock, set1);
    destroyQuietly(&sock, set2);

    try ipset.ipsetCreate(&sock, set1, "hash:ip", .{ .replace = true, .timeout = 3, .counters = true, .comments = true });
    defer destroyQuietly(&sock, set1);
    try ipset.ipsetCreate(&sock, set2, "hash:net", .{ .replace = true, .timeout = 3, .comments = true, .skbinfo = true });
    defer destroyQuietly(&sock, set2);

    // Creating an existing set without replace fails with a named error.
    try testing.expectError(error.IpsetExist, ipset.ipsetCreate(&sock, set1, "hash:ip", .{ .timeout = 3, .counters = true, .comments = true }));
    try testing.expectEqual(@as(u32, 17), sock.last_errno); // EEXIST

    {
        const results = try ipset.ipsetListAll(&sock, allocator);
        defer ipset.freeIpsetResults(allocator, results);

        const r1 = findSet(results, set1) orelse return error.SetNotListed;
        const r2 = findSet(results, set2) orelse return error.SetNotListed;
        try testing.expectEqualStrings("hash:ip", r1.getTypeName());
        try testing.expectEqualStrings("hash:net", r2.getTypeName());
        try testing.expectEqual(@as(?u32, 3), r1.timeout);
        try testing.expectEqual(@as(?u32, 3), r2.timeout);
        try testing.expect(r1.cadt_flags & ipset.IPSET_FLAG_WITH_COUNTERS != 0);
        try testing.expect(r2.cadt_flags & ipset.IPSET_FLAG_WITH_SKBINFO != 0);
    }

    const ip = nl.Address{ .v4 = .{ 10, 99, 99, 99 } };
    const probe = ipset.IPSetEntry{ .ip = ip };
    try testing.expect(!try ipset.ipsetTest(&sock, set1, &probe));

    var entry = ipset.IPSetEntry{ .ip = ip };
    try entry.setComment("test comment");
    try ipset.ipsetAdd(&sock, set1, &entry);
    try testing.expect(try ipset.ipsetTest(&sock, set1, &probe));

    // Adding it again fails unless replace is set.
    try testing.expectError(error.IpsetExist, ipset.ipsetAdd(&sock, set1, &entry));
    var replacing = entry;
    replacing.replace = true;
    try ipset.ipsetAdd(&sock, set1, &replacing);

    {
        var result = try ipset.ipsetList(&sock, set1, allocator);
        defer result.deinit(allocator);
        try testing.expectEqualStrings(set1, result.getSetName());
        try testing.expectEqualStrings("hash:ip", result.getTypeName());
        try testing.expectEqual(@as(u8, nl.FAMILY_V4), result.family);
        try testing.expectEqual(@as(usize, 1), result.entries.len);
        try testing.expect(result.entries[0].ip.?.eql(ip));
        try testing.expectEqualStrings("test comment", result.entries[0].getComment());
        try testing.expect(result.entries[0].timeout != null);
        try testing.expect(result.entries[0].packets != null);
        try testing.expect(result.entries[0].bytes != null);
    }

    try ipset.ipsetDel(&sock, set1, &entry);
    try testing.expectError(error.IpsetExist, ipset.ipsetDel(&sock, set1, &entry));
    {
        var result = try ipset.ipsetList(&sock, set1, allocator);
        defer result.deinit(allocator);
        try testing.expectEqual(@as(usize, 0), result.entries.len);
    }

    try ipset.ipsetDestroy(&sock, set1);
    try ipset.ipsetDestroy(&sock, set2);

    // A set that is gone is an ordinary ENOENT, not an ipset error.
    try testing.expectError(error.NetlinkError, ipset.ipsetList(&sock, set1, allocator));
    try testing.expectEqual(@as(u32, 2), sock.last_errno);
}

const SetCase = struct {
    name: []const u8,
    type_name: []const u8,
    options: ipset.IpsetCreateOptions,
    entry: ipset.IPSetEntry,
    iface: []const u8 = "",
};

// Mirrors upstream TestIpsetCreateListAddDelDestroyWithTestCases.
test "integration: ipset entries per set type" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();
    const allocator = testing.allocator;

    const timeout: u32 = 3;
    const tcp: u8 = 6;
    const port: u16 = 80;
    const v6_one: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const v6_two: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    const cases = [_]SetCase{
        .{
            .name = "zt_ipset_ip",
            .type_name = "hash:ip",
            .options = .{ .replace = true, .timeout = timeout, .counters = true, .comments = true },
            .entry = .{ .ip = .{ .v4 = .{ 10, 99, 99, 99 } } },
        },
        .{
            .name = "zt_ipset_net",
            .type_name = "hash:net",
            .options = .{ .replace = true, .timeout = timeout, .comments = true, .skbinfo = true },
            .entry = .{ .ip = .{ .v4 = .{ 10, 99, 99, 0 } }, .cidr = 24 },
        },
        .{
            .name = "zt_ipset_netnet",
            .type_name = "hash:net,net",
            .options = .{ .replace = true, .timeout = timeout, .comments = true, .skbinfo = true },
            .entry = .{ .ip = .{ .v4 = .{ 10, 99, 99, 0 } }, .cidr = 24, .ip2 = .{ .v4 = .{ 10, 99, 0, 0 } }, .cidr2 = 24 },
        },
        .{
            .name = "zt_ipset_ipip",
            .type_name = "hash:net,net",
            .options = .{ .replace = true, .timeout = timeout, .comments = true, .skbinfo = true },
            .entry = .{ .ip = .{ .v4 = .{ 10, 99, 99, 0 } }, .ip2 = .{ .v4 = .{ 10, 99, 0, 0 } } },
        },
        .{
            .name = "zt_ipset_ipport",
            .type_name = "hash:ip,port",
            .options = .{ .replace = true, .timeout = timeout, .comments = true, .skbinfo = true },
            .entry = .{ .ip = .{ .v4 = .{ 10, 99, 99, 1 } }, .protocol = tcp, .port = port },
        },
        .{
            .name = "zt_ipset_netportnet",
            .type_name = "hash:net,port,net",
            .options = .{ .replace = true, .timeout = timeout, .comments = true, .skbinfo = true },
            .entry = .{
                .ip = .{ .v4 = .{ 10, 99, 99, 0 } },
                .cidr = 24,
                .ip2 = .{ .v4 = .{ 10, 99, 0, 0 } },
                .cidr2 = 24,
                .protocol = tcp,
                .port = port,
            },
        },
        .{
            .name = "zt_ipset_mac",
            .type_name = "hash:mac",
            .options = .{ .replace = true, .timeout = timeout, .counters = true, .comments = true },
            .entry = .{ .mac = .{ 0x26, 0x6f, 0x0d, 0x5b, 0xc1, 0x9d } },
        },
        .{
            .name = "zt_ipset_netiface",
            .type_name = "hash:net,iface",
            .options = .{ .replace = true, .timeout = timeout, .counters = true, .comments = true },
            .entry = .{ .ip = .{ .v4 = .{ 10, 99, 99, 0 } }, .cidr = 24 },
            .iface = "eth0",
        },
        .{
            .name = "zt_ipset_ipmark",
            .type_name = "hash:ip,mark",
            .options = .{ .replace = true, .timeout = timeout, .counters = true, .comments = true },
            .entry = .{ .ip = .{ .v4 = .{ 10, 99, 99, 0 } }, .mark = timeout },
        },
        .{
            .name = "zt_ipset_net6",
            .type_name = "hash:net",
            .options = .{ .replace = true, .timeout = timeout, .comments = true, .skbinfo = true, .family = nl.FAMILY_V6 },
            .entry = .{ .ip = .{ .v6 = v6_one }, .cidr = 128 },
        },
        .{
            .name = "zt_ipset_net6net6",
            .type_name = "hash:net,net",
            .options = .{ .replace = true, .timeout = timeout, .comments = true, .skbinfo = true, .family = nl.FAMILY_V6 },
            .entry = .{ .ip = .{ .v6 = v6_one }, .cidr = 128, .ip2 = .{ .v6 = v6_two }, .cidr2 = 128 },
        },
        .{
            .name = "zt_ipset_bmport",
            .type_name = "bitmap:port",
            .options = .{ .replace = true, .timeout = timeout, .port_from = 0, .port_to = 1024 },
            .entry = .{ .port = port },
        },
    };

    for (cases) |c| {
        errdefer std.debug.print("ipset case failed: {s} ({s})\n", .{ c.name, c.type_name });

        destroyQuietly(&sock, c.name);
        ipset.ipsetCreate(&sock, c.name, c.type_name, c.options) catch |err| switch (err) {
            // The module for this set type is not available.
            error.IpsetFindType => continue,
            else => return err,
        };
        defer destroyQuietly(&sock, c.name);

        var entry = c.entry;
        // Only sets created with comment support accept a comment.
        if (c.options.comments) try entry.setComment("test comment");
        if (c.iface.len > 0) try entry.setIface(c.iface);

        {
            var result = try ipset.ipsetList(&sock, c.name, allocator);
            defer result.deinit(allocator);
            try testing.expectEqualStrings(c.name, result.getSetName());
            try testing.expectEqualStrings(c.type_name, result.getTypeName());
            try testing.expectEqual(@as(?u32, timeout), result.timeout);
            try testing.expectEqual(@as(usize, 0), result.entries.len);
        }

        try ipset.ipsetAdd(&sock, c.name, &entry);
        try testing.expect(try ipset.ipsetTest(&sock, c.name, &entry));

        {
            var result = try ipset.ipsetList(&sock, c.name, allocator);
            defer result.deinit(allocator);
            try testing.expectEqual(@as(usize, 1), result.entries.len);
            const got = result.entries[0];

            if (entry.ip) |want| try testing.expect(got.ip != null and got.ip.?.eql(want));
            if (entry.cidr > 0) try testing.expectEqual(entry.cidr, got.cidr);
            if (entry.ip2) |want| try testing.expect(got.ip2 != null and got.ip2.?.eql(want));
            if (entry.cidr2 > 0) try testing.expectEqual(entry.cidr2, got.cidr2);
            if (entry.port != null) try testing.expectEqual(entry.port, got.port);
            if (entry.protocol != null) try testing.expectEqual(entry.protocol, got.protocol);
            if (entry.mac != null) try testing.expectEqual(entry.mac, got.mac);
            if (entry.iface_len > 0) try testing.expectEqualStrings(entry.getIface(), got.getIface());
            if (entry.mark != null) try testing.expectEqual(entry.mark, got.mark);
        }

        try ipset.ipsetDel(&sock, c.name, &entry);
        try testing.expect(!try ipset.ipsetTest(&sock, c.name, &entry));

        {
            var result = try ipset.ipsetList(&sock, c.name, allocator);
            defer result.deinit(allocator);
            try testing.expectEqual(@as(usize, 0), result.entries.len);
        }

        try ipset.ipsetDestroy(&sock, c.name);
    }
}

// Mirrors upstream TestIpsetBitmapCreateListWithTestCases.
test "integration: ipset bitmap ranges" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();
    const allocator = testing.allocator;

    {
        const name = "zt_ipset_bm_port";
        destroyQuietly(&sock, name);
        try ipset.ipsetCreate(&sock, name, "bitmap:port", .{ .replace = true, .timeout = 3, .counters = true, .port_from = 100, .port_to = 600 });
        defer destroyQuietly(&sock, name);

        var result = try ipset.ipsetList(&sock, name, allocator);
        defer result.deinit(allocator);
        try testing.expectEqualStrings("bitmap:port", result.getTypeName());
        try testing.expectEqual(@as(u16, 100), result.port_from);
        try testing.expectEqual(@as(u16, 600), result.port_to);

        // Outside the range of the set.
        const outside = ipset.IPSetEntry{ .port = 700 };
        try testing.expectError(error.IpsetTypeSpecific, ipset.ipsetAdd(&sock, name, &outside));
    }

    {
        const name = "zt_ipset_bm_ip";
        const from = nl.Address{ .v4 = .{ 10, 99, 99, 0 } };
        const to = nl.Address{ .v4 = .{ 10, 99, 99, 255 } };
        destroyQuietly(&sock, name);
        ipset.ipsetCreate(&sock, name, "bitmap:ip", .{ .replace = true, .ip_from = from, .ip_to = to }) catch |err| switch (err) {
            error.IpsetFindType => return,
            else => return err,
        };
        defer destroyQuietly(&sock, name);

        var result = try ipset.ipsetList(&sock, name, allocator);
        defer result.deinit(allocator);
        try testing.expect(result.ip_from != null and result.ip_from.?.eql(from));
        try testing.expect(result.ip_to != null and result.ip_to.?.eql(to));
        try testing.expectEqual(@as(usize, 0), result.entries.len);
    }
}

// Mirrors upstream TestIpsetSwap, plus flush.
test "integration: ipset swap and flush" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();

    const set1 = "zt_ipset_swap_1";
    const set2 = "zt_ipset_swap_2";
    destroyQuietly(&sock, set1);
    destroyQuietly(&sock, set2);
    try ipset.ipsetCreate(&sock, set1, "hash:ip", .{ .replace = true });
    defer destroyQuietly(&sock, set1);
    try ipset.ipsetCreate(&sock, set2, "hash:ip", .{ .replace = true });
    defer destroyQuietly(&sock, set2);

    const ip = nl.Address{ .v4 = .{ 10, 99, 99, 99 } };
    try ipset.ipsetAdd(&sock, set1, &.{ .ip = ip });

    const expectEntries = struct {
        fn check(s: *nl.NetlinkSocket, name: []const u8, want: ?nl.Address) !void {
            var result = try ipset.ipsetList(s, name, testing.allocator);
            defer result.deinit(testing.allocator);
            if (want) |addr| {
                try testing.expectEqual(@as(usize, 1), result.entries.len);
                try testing.expect(result.entries[0].ip.?.eql(addr));
            } else {
                try testing.expectEqual(@as(usize, 0), result.entries.len);
            }
        }
    }.check;

    try expectEntries(&sock, set1, ip);
    try expectEntries(&sock, set2, null);

    try ipset.ipsetSwap(&sock, set1, set2);
    try expectEntries(&sock, set1, null);
    try expectEntries(&sock, set2, ip);

    try ipset.ipsetFlush(&sock, set2);
    try expectEntries(&sock, set2, null);
}

test "integration: ipset entry counters" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();

    const name = "zt_ipset_count";
    destroyQuietly(&sock, name);
    try ipset.ipsetCreate(&sock, name, "hash:ip", .{ .counters = true });
    defer destroyQuietly(&sock, name);

    const entry = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .packets = 5, .bytes = 1 << 40 };
    try ipset.ipsetAdd(&sock, name, &entry);
    // Testing for the entry leaves its counters alone.
    try testing.expect(try ipset.ipsetTest(&sock, name, &entry));

    var result = try ipset.ipsetList(&sock, name, testing.allocator);
    defer result.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), result.entries.len);
    try testing.expectEqual(@as(?u64, 5), result.entries[0].packets);
    try testing.expectEqual(@as(?u64, 1 << 40), result.entries[0].bytes);

    // A listed entry can be deleted and added back as it is.
    try ipset.ipsetDel(&sock, name, &result.entries[0]);
    try ipset.ipsetAdd(&sock, name, &result.entries[0]);
}

test "integration: ipset add to a full set" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();

    const name = "zt_ipset_full";
    destroyQuietly(&sock, name);
    try ipset.ipsetCreate(&sock, name, "hash:ip", .{ .max_elements = 8 });
    defer destroyQuietly(&sock, name);

    for (0..8) |i| {
        try ipset.ipsetAdd(&sock, name, &.{ .ip = .{ .v4 = .{ 10, 0, 0, @intCast(i) } } });
    }
    const extra = ipset.IPSetEntry{ .ip = .{ .v4 = .{ 11, 0, 0, 0 } } };
    try testing.expectError(error.IpsetTypeSpecific, ipset.ipsetAdd(&sock, name, &extra));
    try testing.expectEqual(@as(u32, 4352), sock.last_errno); // IPSET_ERR_HASH_FULL
}

// Mirrors upstream TestIpsetMaxElements: a set holding 128k entries, twice
// the default limit, listed back over many dump messages.
test "integration: ipset max elements" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIpsetSocket();
    defer sock.close();
    const allocator = testing.allocator;

    const name = "zt_ipset_max";
    const max_elements: u32 = 128 << 10;
    destroyQuietly(&sock, name);
    try ipset.ipsetCreate(&sock, name, "hash:ip", .{ .replace = true, .max_elements = max_elements });
    defer destroyQuietly(&sock, name);

    const base: u32 = 10 << 24;
    for (0..max_elements) |i| {
        const addr = nl.uint32AttrBE(base + @as(u32, @intCast(i)));
        try ipset.ipsetAdd(&sock, name, &.{ .ip = .{ .v4 = addr } });
    }
    {
        var result = try ipset.ipsetList(&sock, name, allocator);
        defer result.deinit(allocator);
        try testing.expectEqual(@as(u32, max_elements), result.max_elements);
        try testing.expectEqual(@as(usize, max_elements), result.entries.len);
    }

    // The same set through the dump of all sets stays a single result.
    const results = try ipset.ipsetListAll(&sock, allocator);
    defer ipset.freeIpsetResults(allocator, results);
    var seen: usize = 0;
    for (results) |*r| {
        if (!std.mem.eql(u8, r.getSetName(), name)) continue;
        seen += 1;
        try testing.expectEqual(@as(usize, max_elements), r.entries.len);
    }
    try testing.expectEqual(@as(usize, 1), seen);
}
