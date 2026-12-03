const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const rdma = @import("rdma.zig");
const link = @import("link.zig");
const types = @import("types.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// =============================================================================
// Helpers
// =============================================================================

// Hand-builds attribute streams: expected requests and kernel replies. nldev
// messages have no fixed header, so a message is just attributes.
const Builder = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn put(self: *Builder, attr_type: u16, data: []const u8) void {
        const start = self.begin(attr_type);
        @memcpy(self.buf[self.len..][0..data.len], data);
        const padded = nl.rtaAlign(data.len);
        @memset(self.buf[self.len + data.len ..][0 .. padded - data.len], 0);
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(4 + data.len), native_endian);
        self.len += padded;
    }

    // A string attribute with its terminator.
    fn putStr(self: *Builder, attr_type: u16, s: []const u8) void {
        var tmp: [512]u8 = undefined;
        @memcpy(tmp[0..s.len], s);
        tmp[s.len] = 0;
        self.put(attr_type, tmp[0 .. s.len + 1]);
    }

    fn putU32(self: *Builder, attr_type: u16, v: u32) void {
        self.put(attr_type, &nl.uint32Attr(v));
    }

    fn putU64(self: *Builder, attr_type: u16, v: u64) void {
        var tmp: [8]u8 = undefined;
        std.mem.writeInt(u64, &tmp, v, native_endian);
        self.put(attr_type, &tmp);
    }

    fn begin(self: *Builder, attr_type: u16) usize {
        const start = self.len;
        std.mem.writeInt(u16, self.buf[start..][0..2], 4, native_endian);
        std.mem.writeInt(u16, self.buf[start + 2 ..][0..2], attr_type, native_endian);
        self.len += 4;
        return start;
    }

    fn end(self: *Builder, start: usize) void {
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(self.len - start), native_endian);
    }

    // One entry of a counter table: a nest holding a name and a value.
    fn counter(self: *Builder, entry_type: u16, name_type: u16, value_type: u16, name: []const u8, value: u64) void {
        const entry = self.begin(entry_type | nl.NLA_F_NESTED);
        self.putStr(name_type, name);
        self.putU64(value_type, value);
        self.end(entry);
    }

    fn summary(self: *Builder, name: []const u8, value: u64) void {
        self.counter(
            rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY,
            rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_NAME,
            rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR,
            name,
            value,
        );
    }

    fn hwcounter(self: *Builder, name: []const u8, value: u64) void {
        self.counter(
            rdma.RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY,
            rdma.RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_NAME,
            rdma.RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_VALUE,
            name,
            value,
        );
    }

    fn bytes(self: *const Builder) []const u8 {
        return self.buf[0..self.len];
    }
};

// Check the netlink header and the whole payload of a built request.
fn expectRequest(req: *const nl.NetlinkRequest, cmd: u16, flags: u16, payload: []const u8) !void {
    try testing.expectEqual(@as(u16, (5 << 10) | cmd), req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | flags, req.hdr.flags);
    try testing.expect(!req.overflowed);
    try testing.expectEqualSlices(u8, payload, req.data_buf[0..req.data_len]);
}

const a15: [15]u8 = @splat('a');
const a16: [16]u8 = @splat('a');
const a63: [63]u8 = @splat('a');
const a64: [64]u8 = @splat('a');

// =============================================================================
// Request encoding
// =============================================================================

test "rdma constants match the kernel headers" {
    try testing.expectEqual(@as(u32, 20), rdma.NETLINK_RDMA);
    try testing.expectEqual(@as(u16, 5), rdma.RDMA_NL_NLDEV);
    try testing.expectEqual(@as(u16, 1), rdma.RDMA_NLDEV_CMD_GET);
    try testing.expectEqual(@as(u16, 2), rdma.RDMA_NLDEV_CMD_SET);
    try testing.expectEqual(@as(u16, 3), rdma.RDMA_NLDEV_CMD_NEWLINK);
    try testing.expectEqual(@as(u16, 4), rdma.RDMA_NLDEV_CMD_DELLINK);
    try testing.expectEqual(@as(u16, 6), rdma.RDMA_NLDEV_CMD_SYS_GET);
    try testing.expectEqual(@as(u16, 7), rdma.RDMA_NLDEV_CMD_SYS_SET);
    try testing.expectEqual(@as(u16, 9), rdma.RDMA_NLDEV_CMD_RES_GET);
    try testing.expectEqual(@as(u16, 17), rdma.RDMA_NLDEV_CMD_STAT_GET);
    try testing.expectEqual(@as(u16, 14), rdma.RDMA_NLDEV_ATTR_DEV_NODE_TYPE);
    try testing.expectEqual(@as(u16, 18), rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR);
    try testing.expectEqual(@as(u16, 51), rdma.RDMA_NLDEV_ATTR_NDEV_NAME);
    try testing.expectEqual(@as(u16, 65), rdma.RDMA_NLDEV_ATTR_LINK_TYPE);
    try testing.expectEqual(@as(u16, 66), rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE);
    try testing.expectEqual(@as(u16, 67), rdma.RDMA_NLDEV_ATTR_DEV_PROTOCOL);
    try testing.expectEqual(@as(u16, 68), rdma.RDMA_NLDEV_NET_NS_FD);
    try testing.expectEqual(@as(u16, 83), rdma.RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_VALUE);
    try testing.expectEqual(@as(u16, 84), rdma.RDMA_NLDEV_ATTR_DEV_DIM);
}

test "nldev message types carry the client in the high bits" {
    try testing.expectEqual(@as(u16, 0x1401), rdma.nldevMsgType(rdma.RDMA_NLDEV_CMD_GET));
    try testing.expectEqual(@as(u16, 0x1411), rdma.nldevMsgType(rdma.RDMA_NLDEV_CMD_STAT_GET));
}

test "dump requests have no payload" {
    const list = rdma.buildLinkListRequest();
    try expectRequest(&list, 1, nl.NLM_F_DUMP, &.{});
    const res = rdma.buildResourceListRequest();
    try expectRequest(&res, 9, nl.NLM_F_DUMP, &.{});
    const sys = rdma.buildSystemGetRequest();
    try expectRequest(&sys, 6, 0, &.{});
}

test "set name request: exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try rdma.buildLinkSetNameRequest(7, "bar");
    try expectRequest(&req, 2, nl.NLM_F_ACK, &.{
        8, 0, 1, 0, 7, 0, 0, 0, // RDMA_NLDEV_ATTR_DEV_INDEX
        8, 0, 2, 0, 'b', 'a', 'r', 0, // RDMA_NLDEV_ATTR_DEV_NAME
    });

    // A name that needs padding: the length field excludes it.
    const padded = try rdma.buildLinkSetNameRequest(0x01020304, "rxe_0");
    try expectRequest(&padded, 2, nl.NLM_F_ACK, &.{
        8,   0, 1, 0, 4,   3,   2,   1,
        10,  0, 2, 0, 'r', 'x', 'e', '_',
        '0', 0, 0, 0,
    });
}

test "serialized request starts with the netlink header" {
    var req = try rdma.buildLinkDelRequest(3);
    var buf: [64]u8 = undefined;
    const total = req.serialize(&buf);
    try testing.expectEqual(@as(u32, 16 + 8), total);
    const hdr = nl.bytesAsValue(nl.NlMsgHdr, buf[0..16]);
    try testing.expectEqual(@as(u32, 24), hdr.len);
    try testing.expectEqual(@as(u16, 0x1404), hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, hdr.flags);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(3), buf[20..24]);
}

test "set name request validates the name" {
    try testing.expectError(error.InvalidName, rdma.buildLinkSetNameRequest(1, ""));
    try testing.expectError(error.InvalidName, rdma.buildLinkSetNameRequest(1, "a\x00b"));
    try testing.expectError(error.NameTooLong, rdma.buildLinkSetNameRequest(1, &a64));

    // The longest name the kernel can store.
    const req = try rdma.buildLinkSetNameRequest(1, &a63);
    var want = Builder{};
    want.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 1);
    want.putStr(rdma.RDMA_NLDEV_ATTR_DEV_NAME, &a63);
    try expectRequest(&req, 2, nl.NLM_F_ACK, want.bytes());
}

test "set netns request" {
    const req = try rdma.buildLinkSetNsFdRequest(9, 5);
    var want = Builder{};
    want.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 9);
    want.putU32(rdma.RDMA_NLDEV_NET_NS_FD, 5);
    try expectRequest(&req, 2, nl.NLM_F_ACK, want.bytes());

    const zero = try rdma.buildLinkSetNsFdRequest(9, 0);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), zero.data_buf[12..16]);
    try testing.expectError(error.InvalidFd, rdma.buildLinkSetNsFdRequest(9, -1));
}

test "adaptive moderation request" {
    const on = try rdma.buildLinkSetAdaptiveModerationRequest(2, true);
    var want = Builder{};
    want.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 2);
    want.put(rdma.RDMA_NLDEV_ATTR_DEV_DIM, &.{1});
    try expectRequest(&on, 2, nl.NLM_F_ACK, want.bytes());
    // A one-byte attribute: length 5, padded to 8.
    try testing.expectEqual(@as(u32, 16), on.data_len);
    try testing.expectEqual(@as(u16, 5), std.mem.readInt(u16, on.data_buf[8..10], native_endian));

    const off = try rdma.buildLinkSetAdaptiveModerationRequest(2, false);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, off.data_buf[12..16]);
}

test "system netns mode request" {
    const shared = try rdma.buildSystemSetNetnsModeRequest(.shared);
    var want = Builder{};
    want.put(rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &.{1});
    try expectRequest(&shared, 7, nl.NLM_F_ACK, want.bytes());

    const exclusive = try rdma.buildSystemSetNetnsModeRequest(.exclusive);
    var want_exclusive = Builder{};
    want_exclusive.put(rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &.{0});
    try expectRequest(&exclusive, 7, nl.NLM_F_ACK, want_exclusive.bytes());

    const unknown: rdma.RdmaNetnsMode = @fromBackingInt(2);
    try testing.expectError(error.InvalidMode, rdma.buildSystemSetNetnsModeRequest(unknown));
}

test "netns mode names" {
    try testing.expectEqualStrings("exclusive", rdma.RdmaNetnsMode.exclusive.toString());
    try testing.expectEqualStrings("shared", rdma.RdmaNetnsMode.shared.toString());
    const unknown: rdma.RdmaNetnsMode = @fromBackingInt(9);
    try testing.expectEqualStrings("unknown", unknown.toString());
    try testing.expectEqual(rdma.RdmaNetnsMode.exclusive, rdma.RdmaNetnsMode.fromString("exclusive").?);
    try testing.expectEqual(rdma.RdmaNetnsMode.shared, rdma.RdmaNetnsMode.fromString("shared").?);
    try testing.expect(rdma.RdmaNetnsMode.fromString("Shared") == null);
    try testing.expect(rdma.RdmaNetnsMode.fromString("") == null);
}

test "link add request" {
    const req = try rdma.buildLinkAddRequest("rxe_eth0", "rxe", "eth0");
    var want = Builder{};
    want.putStr(rdma.RDMA_NLDEV_ATTR_DEV_NAME, "rxe_eth0");
    want.putStr(rdma.RDMA_NLDEV_ATTR_LINK_TYPE, "rxe");
    want.putStr(rdma.RDMA_NLDEV_ATTR_NDEV_NAME, "eth0");
    try expectRequest(&req, 3, nl.NLM_F_ACK, want.bytes());
    // 4 + 9 padded to 16, 4 + 4, 4 + 5 padded to 12.
    try testing.expectEqual(@as(u32, 36), req.data_len);
}

test "link add request validates every name" {
    try testing.expectError(error.InvalidName, rdma.buildLinkAddRequest("", "rxe", "eth0"));
    try testing.expectError(error.InvalidName, rdma.buildLinkAddRequest("r0", "", "eth0"));
    try testing.expectError(error.InvalidName, rdma.buildLinkAddRequest("r0", "rxe", ""));
    try testing.expectError(error.InvalidName, rdma.buildLinkAddRequest("r0", "rxe", "eth\x000"));
    try testing.expectError(error.NameTooLong, rdma.buildLinkAddRequest(&a64, "rxe", "eth0"));
    try testing.expectError(error.NameTooLong, rdma.buildLinkAddRequest("r0", &a16, "eth0"));
    try testing.expectError(error.NameTooLong, rdma.buildLinkAddRequest("r0", "rxe", &a16));

    // The largest request there is still fits the buffer.
    const req = try rdma.buildLinkAddRequest(&a63, &a15, &a15);
    try testing.expect(!req.overflowed);
    try testing.expectEqual(@as(u32, 68 + 20 + 20), req.data_len);
}

test "link del and port statistic requests" {
    const del = try rdma.buildLinkDelRequest(0xfffffffe);
    var want_del = Builder{};
    want_del.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 0xfffffffe);
    try expectRequest(&del, 4, nl.NLM_F_ACK, want_del.bytes());

    const stat = try rdma.buildPortStatisticRequest(3, 1);
    var want_stat = Builder{};
    want_stat.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 3);
    want_stat.putU32(rdma.RDMA_NLDEV_ATTR_PORT_INDEX, 1);
    try expectRequest(&stat, 17, 0, want_stat.bytes());
}

// =============================================================================
// Message decoding
// =============================================================================

test "guidString prints the bytes least significant first" {
    try testing.expectEqualStrings("77:66:55:44:33:22:11:00", &rdma.guidString(0x0011223344556677));
    try testing.expectEqualStrings("00:00:00:00:00:00:00:00", &rdma.guidString(0));
    try testing.expectEqualStrings("ff:fe:ab:0c:00:00:00:a0", &rdma.guidString(0xa00000000cabfeff));
}

test "parseLinkMsg decodes a device" {
    var b = Builder{};
    b.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 4);
    b.putStr(rdma.RDMA_NLDEV_ATTR_DEV_NAME, "mlx5_0");
    b.putU32(rdma.RDMA_NLDEV_ATTR_PORT_INDEX, 2);
    b.putU64(rdma.RDMA_NLDEV_ATTR_CAP_FLAGS, 0x0000_0012_3456_789a);
    b.putStr(rdma.RDMA_NLDEV_ATTR_FW_VERSION, "16.35.2000");
    b.putU64(rdma.RDMA_NLDEV_ATTR_NODE_GUID, 0x0011223344556677);
    b.putU64(rdma.RDMA_NLDEV_ATTR_SYS_IMAGE_GUID, 0x8899aabbccddeeff);
    b.put(rdma.RDMA_NLDEV_ATTR_DEV_NODE_TYPE, &.{1});
    b.put(rdma.RDMA_NLDEV_ATTR_DEV_DIM, &.{1});
    b.putStr(rdma.RDMA_NLDEV_ATTR_DEV_PROTOCOL, "roce");
    // Attributes this module does not decode are skipped.
    b.put(102, &.{1});

    const got = try rdma.parseLinkMsg(b.bytes());
    try testing.expectEqual(@as(u32, 4), got.index);
    try testing.expectEqualStrings("mlx5_0", got.getName());
    try testing.expectEqual(@as(u32, 2), got.num_ports);
    try testing.expectEqual(@as(u64, 0x123456789a), got.cap_flags);
    try testing.expectEqualStrings("16.35.2000", got.getFirmwareVersion());
    try testing.expectEqual(@as(u64, 0x0011223344556677), got.node_guid);
    try testing.expectEqual(@as(u64, 0x8899aabbccddeeff), got.sys_image_guid);
    try testing.expectEqual(@as(u8, 1), got.node_type);
    try testing.expectEqual(@as(?bool, true), got.adaptive_moderation);
    try testing.expectEqualStrings("roce", got.getProtocol());
}

test "parseLinkMsg: absent attributes keep their defaults" {
    const empty = try rdma.parseLinkMsg(&.{});
    try testing.expectEqual(@as(u32, 0), empty.index);
    try testing.expectEqualStrings("", empty.getName());
    try testing.expectEqualStrings("", empty.getFirmwareVersion());
    try testing.expect(empty.adaptive_moderation == null);

    var b = Builder{};
    b.put(rdma.RDMA_NLDEV_ATTR_DEV_DIM, &.{0});
    const off = try rdma.parseLinkMsg(b.bytes());
    try testing.expectEqual(@as(?bool, false), off.adaptive_moderation);
}

test "parseLinkMsg: string edge cases" {
    // No terminator.
    var b = Builder{};
    b.put(rdma.RDMA_NLDEV_ATTR_DEV_NAME, "rxe0");
    try testing.expectEqualStrings("rxe0", (try rdma.parseLinkMsg(b.bytes())).getName());

    // Longer than the kernel allows: cut, never overrun.
    const long: [100]u8 = @splat('n');
    var c = Builder{};
    c.putStr(rdma.RDMA_NLDEV_ATTR_DEV_NAME, &long);
    c.putStr(rdma.RDMA_NLDEV_ATTR_FW_VERSION, &long);
    c.putStr(rdma.RDMA_NLDEV_ATTR_DEV_PROTOCOL, &long);
    const got = try rdma.parseLinkMsg(c.bytes());
    try testing.expectEqualStrings(long[0..63], got.getName());
    try testing.expectEqualStrings(long[0..63], got.getFirmwareVersion());
    try testing.expectEqualStrings(long[0..15], got.getProtocol());

    // An empty string attribute.
    var d = Builder{};
    d.put(rdma.RDMA_NLDEV_ATTR_DEV_NAME, &.{});
    try testing.expectEqualStrings("", (try rdma.parseLinkMsg(d.bytes())).getName());
}

test "parseLinkMsg rejects malformed messages" {
    var b = Builder{};
    b.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 4);
    b.putStr(rdma.RDMA_NLDEV_ATTR_DEV_NAME, "mlx5_0");
    const good = b.bytes();
    _ = try rdma.parseLinkMsg(good);

    // Cut anywhere inside an attribute. A cut that only removes the padding
    // of the last attribute, or falls between attributes, is still valid.
    for (1..good.len) |cut| {
        if (cut == 8 or cut >= 19) {
            _ = try rdma.parseLinkMsg(good[0..cut]);
        } else {
            try testing.expectError(error.InvalidMessage, rdma.parseLinkMsg(good[0..cut]));
        }
    }

    // An attribute length shorter than its own header.
    try testing.expectError(error.InvalidMessage, rdma.parseLinkMsg(&.{ 3, 0, 1, 0 }));
    try testing.expectError(error.InvalidMessage, rdma.parseLinkMsg(&.{ 0, 0, 0, 0 }));

    // Numbers of the wrong size.
    const sized = [_]struct { u16, usize }{
        .{ rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 2 },
        .{ rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 8 },
        .{ rdma.RDMA_NLDEV_ATTR_PORT_INDEX, 3 },
        .{ rdma.RDMA_NLDEV_ATTR_NODE_GUID, 4 },
        .{ rdma.RDMA_NLDEV_ATTR_SYS_IMAGE_GUID, 0 },
        .{ rdma.RDMA_NLDEV_ATTR_CAP_FLAGS, 9 },
        .{ rdma.RDMA_NLDEV_ATTR_DEV_NODE_TYPE, 2 },
        .{ rdma.RDMA_NLDEV_ATTR_DEV_DIM, 0 },
    };
    const zeros: [16]u8 = @splat(0);
    for (sized) |case| {
        var m = Builder{};
        m.put(case[0], zeros[0..case[1]]);
        try testing.expectError(error.InvalidMessage, rdma.parseLinkMsg(m.bytes()));
    }
}

test "parseNetnsModeMsg" {
    var b = Builder{};
    b.put(rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &.{1});
    // The kernel sends further system attributes alongside.
    b.put(93, &.{1});
    try testing.expectEqual(rdma.RdmaNetnsMode.shared, try rdma.parseNetnsModeMsg(b.bytes()));

    var c = Builder{};
    c.put(rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &.{0});
    try testing.expectEqual(rdma.RdmaNetnsMode.exclusive, try rdma.parseNetnsModeMsg(c.bytes()));

    var d = Builder{};
    d.put(rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &.{7});
    try testing.expectEqualStrings("unknown", (try rdma.parseNetnsModeMsg(d.bytes())).toString());
}

test "parseNetnsModeMsg rejects replies without a usable mode" {
    try testing.expectError(error.InvalidMessage, rdma.parseNetnsModeMsg(&.{}));

    var other = Builder{};
    other.put(93, &.{1});
    try testing.expectError(error.InvalidMessage, rdma.parseNetnsModeMsg(other.bytes()));

    var wide = Builder{};
    wide.putU32(rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, 1);
    try testing.expectError(error.InvalidMessage, rdma.parseNetnsModeMsg(wide.bytes()));

    var b = Builder{};
    b.put(rdma.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &.{1});
    try testing.expectError(error.InvalidMessage, rdma.parseNetnsModeMsg(b.bytes()[0..3]));
    try testing.expectError(error.InvalidMessage, rdma.parseNetnsModeMsg(b.bytes()[0..4]));
}

test "parseResourceMsg decodes the summary table" {
    var b = Builder{};
    b.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 1);
    b.putStr(rdma.RDMA_NLDEV_ATTR_DEV_NAME, "rxe0");
    const table = b.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY | nl.NLA_F_NESTED);
    b.summary("pd", 3);
    b.summary("cq", 0);
    b.summary("qp", 0x1_0000_0002);
    b.summary("cm_id", 7);
    b.end(table);

    const got = try rdma.parseResourceMsg(b.bytes());
    try testing.expectEqual(@as(u32, 1), got.index);
    try testing.expectEqualStrings("rxe0", got.getName());
    try testing.expectEqual(@as(usize, 4), got.getEntries().len);
    try testing.expectEqualStrings("pd", got.getEntries()[0].getName());
    try testing.expectEqualStrings("cm_id", got.getEntries()[3].getName());
    try testing.expectEqual(@as(?u64, 3), got.get("pd"));
    try testing.expectEqual(@as(?u64, 0), got.get("cq"));
    try testing.expectEqual(@as(?u64, 0x1_0000_0002), got.get("qp"));
    try testing.expectEqual(@as(?u64, 7), got.get("cm_id"));
    try testing.expectEqual(@as(?u64, null), got.get("mr"));
    try testing.expectEqual(@as(?u64, null), got.get("p"));
}

test "parseResourceMsg: empty, padded and oversized tables" {
    const none = try rdma.parseResourceMsg(&.{});
    try testing.expectEqual(@as(usize, 0), none.getEntries().len);

    var empty = Builder{};
    empty.put(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY | nl.NLA_F_NESTED, &.{});
    try testing.expectEqual(@as(usize, 0), (try rdma.parseResourceMsg(empty.bytes())).getEntries().len);

    // Alignment padding before the 64-bit value, and the value before the name.
    var b = Builder{};
    const table = b.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY | nl.NLA_F_NESTED);
    const entry = b.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY | nl.NLA_F_NESTED);
    b.put(rdma.RDMA_NLDEV_ATTR_PAD, &.{});
    b.putU64(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR, 11);
    b.putStr(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_NAME, "srq");
    b.end(entry);
    b.end(table);
    try testing.expectEqual(@as(?u64, 11), (try rdma.parseResourceMsg(b.bytes())).get("srq"));

    // More entries than are kept, and a name longer than is kept.
    var many = Builder{};
    const big = many.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY | nl.NLA_F_NESTED);
    many.summary("a_very_long_resource_name", 1);
    for (1..rdma.max_resource_entries + 4) |i| {
        var name: [8]u8 = undefined;
        many.summary(try std.fmt.bufPrint(&name, "r{d}", .{i}), i);
    }
    many.end(big);
    const got = try rdma.parseResourceMsg(many.bytes());
    try testing.expectEqual(rdma.max_resource_entries, got.getEntries().len);
    try testing.expectEqualStrings("a_very_long_res", got.getEntries()[0].getName());
    try testing.expectEqual(@as(?u64, 15), got.get("r15"));
    try testing.expectEqual(@as(?u64, null), got.get("r16"));
}

test "parseResourceMsg rejects malformed tables" {
    const Case = struct {
        fn run(comptime fill: fn (*Builder) void) !void {
            var b = Builder{};
            const table = b.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY | nl.NLA_F_NESTED);
            fill(&b);
            b.end(table);
            try testing.expectError(error.InvalidMessage, rdma.parseResourceMsg(b.bytes()));
        }

        // An entry of a foreign type.
        fn wrongEntry(b: *Builder) void {
            const entry = b.begin(rdma.RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY);
            b.putStr(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_NAME, "qp");
            b.putU64(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR, 1);
            b.end(entry);
        }

        fn noName(b: *Builder) void {
            const entry = b.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY);
            b.putU64(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR, 1);
            b.end(entry);
        }

        fn noValue(b: *Builder) void {
            const entry = b.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY);
            b.putStr(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_NAME, "qp");
            b.end(entry);
        }

        fn shortValue(b: *Builder) void {
            const entry = b.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY);
            b.putStr(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_NAME, "qp");
            b.putU32(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR, 1);
            b.end(entry);
        }

        // The entry claims more bytes than the table holds.
        fn truncatedEntry(b: *Builder) void {
            b.summary("qp", 1);
            b.len -= 4;
        }

        fn garbage(b: *Builder) void {
            b.summary("qp", 1);
            @memcpy(b.buf[b.len..][0..2], &[_]u8{ 0xff, 0xff });
            b.len += 2;
        }
    };
    try Case.run(Case.wrongEntry);
    try Case.run(Case.noName);
    try Case.run(Case.noValue);
    try Case.run(Case.shortValue);
    try Case.run(Case.truncatedEntry);
    try Case.run(Case.garbage);

    // Entries past the ones that are kept are still checked.
    var late = Builder{};
    const table = late.begin(rdma.RDMA_NLDEV_ATTR_RES_SUMMARY | nl.NLA_F_NESTED);
    for (0..rdma.max_resource_entries + 1) |i| late.summary("r", i);
    Case.noValue(&late);
    late.end(table);
    try testing.expectError(error.InvalidMessage, rdma.parseResourceMsg(late.bytes()));

    var wide = Builder{};
    wide.putU64(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 1);
    try testing.expectError(error.InvalidMessage, rdma.parseResourceMsg(wide.bytes()));
}

fn statReply(b: *Builder) void {
    b.putU32(rdma.RDMA_NLDEV_ATTR_DEV_INDEX, 1);
    b.putStr(rdma.RDMA_NLDEV_ATTR_DEV_NAME, "rxe0");
    b.putU32(rdma.RDMA_NLDEV_ATTR_PORT_INDEX, 1);
    const table = b.begin(rdma.RDMA_NLDEV_ATTR_STAT_HWCOUNTERS | nl.NLA_F_NESTED);
    b.hwcounter("sent_pkts", 10);
    b.hwcounter("rcvd_pkts", 0xffff_ffff_ffff_ffff);
    b.hwcounter("a_counter_with_quite_a_long_name_that_no_fixed_buffer_would_hold_in_full", 3);
    b.end(table);
}

test "parsePortStatisticMsg decodes the hardware counters" {
    var b = Builder{};
    statReply(&b);

    var stat = try rdma.parsePortStatisticMsg(testing.allocator, b.bytes());
    defer stat.deinit(testing.allocator);

    // The result must not point into the message it was parsed from.
    @memset(&b.buf, 0xaa);

    try testing.expectEqual(@as(u32, 1), stat.port_index);
    try testing.expectEqual(@as(usize, 3), stat.counters.len);
    try testing.expectEqualStrings("sent_pkts", stat.counters[0].name);
    try testing.expectEqual(@as(u64, 10), stat.counters[0].value);
    try testing.expectEqual(@as(?u64, 0xffff_ffff_ffff_ffff), stat.get("rcvd_pkts"));
    try testing.expectEqual(@as(?u64, 3), stat.get("a_counter_with_quite_a_long_name_that_no_fixed_buffer_would_hold_in_full"));
    try testing.expectEqual(@as(?u64, null), stat.get("sent"));
}

test "parsePortStatisticMsg without counters" {
    var b = Builder{};
    b.putU32(rdma.RDMA_NLDEV_ATTR_PORT_INDEX, 2);
    var stat = try rdma.parsePortStatisticMsg(testing.allocator, b.bytes());
    defer stat.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 2), stat.port_index);
    try testing.expectEqual(@as(usize, 0), stat.counters.len);

    var none = try rdma.parsePortStatisticMsg(testing.allocator, &.{});
    defer none.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), none.counters.len);

    // deinit leaves a value that can be released again.
    var twice = try rdma.parsePortStatisticMsg(testing.allocator, b.bytes());
    twice.deinit(testing.allocator);
    twice.deinit(testing.allocator);
}

test "parsePortStatisticMsg rejects malformed replies without leaking" {
    var b = Builder{};
    statReply(&b);
    const good = b.bytes();

    // Every cut that lands inside the counter table breaks an attribute.
    var cut: usize = 29;
    while (cut < good.len - 3) : (cut += 1) {
        try testing.expectError(error.InvalidMessage, rdma.parsePortStatisticMsg(testing.allocator, good[0..cut]));
    }

    // A good entry followed by one of the summary type.
    var mixed = Builder{};
    const table = mixed.begin(rdma.RDMA_NLDEV_ATTR_STAT_HWCOUNTERS | nl.NLA_F_NESTED);
    mixed.hwcounter("sent_pkts", 10);
    mixed.summary("qp", 1);
    mixed.end(table);
    try testing.expectError(error.InvalidMessage, rdma.parsePortStatisticMsg(testing.allocator, mixed.bytes()));

    var wide = Builder{};
    wide.putU64(rdma.RDMA_NLDEV_ATTR_PORT_INDEX, 1);
    try testing.expectError(error.InvalidMessage, rdma.parsePortStatisticMsg(testing.allocator, wide.bytes()));
}

fn parseStatAndFree(allocator: std.mem.Allocator, data: []const u8) !void {
    var stat = try rdma.parsePortStatisticMsg(allocator, data);
    stat.deinit(allocator);
}

test "parsePortStatisticMsg releases memory on allocation failure" {
    var b = Builder{};
    statReply(&b);
    try testing.checkAllAllocationFailures(testing.allocator, parseStatAndFree, .{b.bytes()});
}

test "device statistic releases every port" {
    var b = Builder{};
    statReply(&b);
    const ports = try testing.allocator.alloc(rdma.RdmaPortStatistic, 2);
    ports[0] = try rdma.parsePortStatisticMsg(testing.allocator, b.bytes());
    ports[1] = try rdma.parsePortStatisticMsg(testing.allocator, b.bytes());
    var stat = rdma.RdmaDeviceStatistic{ .ports = ports };
    stat.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), stat.ports.len);
}

// =============================================================================
// Running kernel, as root
// =============================================================================

fn moduleLoaded(comptime name: []const u8) bool {
    return linux.errno(linux.access("/sys/module/" ++ name, 0)) == .SUCCESS;
}

// A software RDMA device on a dummy network device of its own.
const Fixture = struct {
    rt: nl.NetlinkSocket,
    sock: nl.NetlinkSocket,
    netdev_index: i32,
    dev: rdma.RdmaLink,

    // Skips the test when the kernel lacks the RDMA core or the driver.
    fn create(comptime link_type: []const u8, comptime module: []const u8, comptime name: []const u8) !Fixture {
        if (!moduleLoaded("ib_core") or !moduleLoaded(module)) return error.SkipZigTest;

        var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
        errdefer rt.close();
        var sock = nl.NetlinkSocket.open(rdma.NETLINK_RDMA) catch return error.SkipZigTest;
        errdefer sock.close();

        // Leftovers of an earlier run that was killed.
        rdma.rdmaLinkDel(&sock, name) catch {};
        const netdev = "nd_" ++ name;
        if (link.linkByName(&rt, netdev)) |old| link.linkDel(&rt, old.index) catch {} else |_| {}

        var attrs = types.LinkAttrs{};
        attrs.setName(netdev);
        attrs.link_type = .dummy;
        try link.linkAdd(&rt, &attrs);
        const nd = try link.linkByName(&rt, netdev);
        errdefer link.linkDel(&rt, nd.index) catch {};
        try link.linkSetUp(&rt, nd.index);

        try rdma.rdmaLinkAdd(&sock, name, link_type, netdev);
        errdefer rdma.rdmaLinkDel(&sock, name) catch {};
        const dev = try rdma.rdmaLinkByName(&sock, name);

        return .{ .rt = rt, .sock = sock, .netdev_index = nd.index, .dev = dev };
    }

    fn destroy(self: *Fixture) void {
        rdma.rdmaLinkDelByIndex(&self.sock, self.dev.index) catch {};
        link.linkDel(&self.rt, self.netdev_index) catch {};
        self.sock.close();
        self.rt.close();
    }
};

fn listed(sock: *nl.NetlinkSocket, name: []const u8) !bool {
    const links = try rdma.rdmaLinkList(sock, testing.allocator);
    defer testing.allocator.free(links);
    for (links) |*l| {
        if (std.mem.eql(u8, l.getName(), name)) return true;
    }
    return false;
}

test "integration: rxe link add, list, get and del" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("rxe", "rdma_rxe", "zt_rxe0");
    defer f.destroy();

    try testing.expect(try listed(&f.sock, "zt_rxe0"));
    try testing.expectEqualStrings("zt_rxe0", f.dev.getName());
    try testing.expectEqual(@as(u32, 1), f.dev.num_ports);
    try testing.expectEqualStrings("roce", f.dev.getProtocol());
    try testing.expect(f.dev.node_guid != 0);
    try testing.expect(f.dev.node_type != 0);

    // The list reports the same device as the lookup by name.
    const links = try rdma.rdmaLinkList(&f.sock, testing.allocator);
    defer testing.allocator.free(links);
    var seen: usize = 0;
    for (links) |*l| {
        if (l.index != f.dev.index) continue;
        seen += 1;
        try testing.expectEqualStrings("zt_rxe0", l.getName());
        try testing.expectEqual(f.dev.node_guid, l.node_guid);
    }
    try testing.expectEqual(@as(usize, 1), seen);

    try rdma.rdmaLinkDel(&f.sock, "zt_rxe0");
    try testing.expect(!try listed(&f.sock, "zt_rxe0"));
    try testing.expectError(error.NotFound, rdma.rdmaLinkByName(&f.sock, "zt_rxe0"));
    try testing.expectError(error.NotFound, rdma.rdmaLinkDel(&f.sock, "zt_rxe0"));
}

test "integration: siw link add and del" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("siw", "siw", "zt_siw0");
    defer f.destroy();

    try testing.expect(try listed(&f.sock, "zt_siw0"));
    try testing.expectEqualStrings("iw", f.dev.getProtocol());
    try testing.expectEqual(@as(u32, 1), f.dev.num_ports);

    try rdma.rdmaLinkDelByIndex(&f.sock, f.dev.index);
    try testing.expect(!try listed(&f.sock, "zt_siw0"));
}

test "integration: link add failures" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("rxe", "rdma_rxe", "zt_rxe1");
    defer f.destroy();

    // The network device already carries an rxe device.
    try testing.expectError(error.AlreadyExists, rdma.rdmaLinkAdd(&f.sock, "zt_rxe1b", "rxe", "nd_zt_rxe1"));
    try testing.expectEqual(@as(u32, 17), f.sock.last_errno);
    try testing.expect(!try listed(&f.sock, "zt_rxe1b"));

    try testing.expectError(error.NoDevice, rdma.rdmaLinkAdd(&f.sock, "zt_rxe1c", "rxe", "zt_no_netdev"));
    try testing.expectEqual(@as(u32, 19), f.sock.last_errno);

    // An index no device has is answered with EINVAL.
    try testing.expectError(error.NetlinkError, rdma.rdmaLinkDelByIndex(&f.sock, 0x7ffffff0));
    try testing.expectEqual(@as(u32, 22), f.sock.last_errno);
    try testing.expectError(error.NetlinkError, rdma.rdmaLinkSetName(&f.sock, 0x7ffffff0, "zt_nope"));
    try testing.expectError(error.NetlinkError, rdma.rdmaPortStatisticList(&f.sock, 0x7ffffff0, 1, testing.allocator));

    // A link type no driver registered.
    try testing.expectError(error.NetlinkError, rdma.rdmaLinkAdd(&f.sock, "zt_rxe1d", "zt_nodrv", "nd_zt_rxe1"));
    try testing.expectEqual(@as(u32, 22), f.sock.last_errno);
    try testing.expect(!try listed(&f.sock, "zt_rxe1d"));

    // The failures above left nothing unread on the socket.
    try testing.expect(try listed(&f.sock, "zt_rxe1"));
}

test "integration: set link name" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("rxe", "rdma_rxe", "zt_rxe2");
    defer f.destroy();

    try rdma.rdmaLinkSetName(&f.sock, f.dev.index, "zt_rxe2_new");
    const renamed = try rdma.rdmaLinkByName(&f.sock, "zt_rxe2_new");
    try testing.expectEqual(f.dev.index, renamed.index);
    try testing.expectError(error.NotFound, rdma.rdmaLinkByName(&f.sock, "zt_rxe2"));

    try rdma.rdmaLinkSetName(&f.sock, f.dev.index, "zt_rxe2");
    try testing.expectEqual(f.dev.index, (try rdma.rdmaLinkByName(&f.sock, "zt_rxe2")).index);
}

test "integration: system netns mode get and set" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    if (!moduleLoaded("ib_core")) return error.SkipZigTest;
    var sock = nl.NetlinkSocket.open(rdma.NETLINK_RDMA) catch return error.SkipZigTest;
    defer sock.close();

    const mode = try rdma.rdmaSystemGetNetnsMode(&sock);
    try testing.expect(mode == .exclusive or mode == .shared);
    defer rdma.rdmaSystemSetNetnsMode(&sock, mode) catch {};

    // Setting the current mode again changes nothing.
    try rdma.rdmaSystemSetNetnsMode(&sock, mode);
    try testing.expectEqual(mode, try rdma.rdmaSystemGetNetnsMode(&sock));

    const flipped: rdma.RdmaNetnsMode = if (mode == .exclusive) .shared else .exclusive;
    try rdma.rdmaSystemSetNetnsMode(&sock, flipped);
    try testing.expectEqual(flipped, try rdma.rdmaSystemGetNetnsMode(&sock));

    try rdma.rdmaSystemSetNetnsMode(&sock, mode);
    try testing.expectEqual(mode, try rdma.rdmaSystemGetNetnsMode(&sock));
}

fn openNetns() !linux.fd_t {
    const rc = linux.open("/proc/thread-self/ns/net", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    return @intCast(rc);
}

test "integration: move a link to another network namespace" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("rxe", "rdma_rxe", "zt_rxe3");
    defer f.destroy();

    const mode = try rdma.rdmaSystemGetNetnsMode(&f.sock);
    defer rdma.rdmaSystemSetNetnsMode(&f.sock, mode) catch {};
    rdma.rdmaSystemSetNetnsMode(&f.sock, .exclusive) catch return error.SkipZigTest;

    // A descriptor that is not a namespace is refused.
    try testing.expectError(error.NetlinkError, rdma.rdmaLinkSetNsFd(&f.sock, f.dev.index, f.rt.fd));

    // Make a new namespace and step back into the original one.
    const base = try openNetns();
    defer _ = linux.close(base);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.unshare(linux.CLONE.NEWNET)));
    const new_ns = openNetns();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setns(base, linux.CLONE.NEWNET)));
    const ns_fd = try new_ns;
    defer _ = linux.close(ns_fd);

    rdma.rdmaLinkSetNsFd(&f.sock, f.dev.index, ns_fd) catch |err| switch (err) {
        // The driver cannot change namespaces.
        error.NotSupported => return error.SkipZigTest,
        else => return err,
    };

    // In exclusive mode the device is now invisible from here.
    try testing.expect(!try listed(&f.sock, "zt_rxe3"));

    // A socket opened inside the new namespace sees it.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setns(ns_fd, linux.CLONE.NEWNET)));
    const inner = nl.NetlinkSocket.open(rdma.NETLINK_RDMA);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setns(base, linux.CLONE.NEWNET)));
    var inner_sock = try inner;
    defer inner_sock.close();
    const moved = try rdma.rdmaLinkByName(&inner_sock, "zt_rxe3");
    try testing.expectEqual(f.dev.index, moved.index);

    // From outside the device's namespace the kernel refuses to move it.
    try testing.expectError(error.NoDevice, rdma.rdmaLinkSetNsFd(&inner_sock, f.dev.index, base));

    // Bring it back so the fixture can remove it.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setns(ns_fd, linux.CLONE.NEWNET)));
    const back = rdma.rdmaLinkSetNsFd(&inner_sock, f.dev.index, base);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setns(base, linux.CLONE.NEWNET)));
    try back;
    try testing.expect(try listed(&f.sock, "zt_rxe3"));
}

test "integration: resource summary" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("rxe", "rdma_rxe", "zt_rxe4");
    defer f.destroy();

    const resources = try rdma.rdmaResourceList(&f.sock, testing.allocator);
    defer testing.allocator.free(resources);

    var found = false;
    for (resources) |*res| {
        if (res.index != f.dev.index) continue;
        found = true;
        try testing.expectEqualStrings("zt_rxe4", res.getName());
        try testing.expect(res.getEntries().len >= 4);
        for (res.getEntries()) |*entry| try testing.expect(entry.getName().len > 0);
        try testing.expect(res.get("qp") != null);
        try testing.expect(res.get("cq") != null);
        try testing.expect(res.get("pd") != null);
        try testing.expect(res.get("mr") != null);
    }
    try testing.expect(found);
}

test "integration: port statistics" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("rxe", "rdma_rxe", "zt_rxe5");
    defer f.destroy();

    var stat = try rdma.rdmaStatistic(&f.sock, &f.dev, testing.allocator);
    defer stat.deinit(testing.allocator);

    try testing.expectEqual(@as(usize, 1), stat.ports.len);
    const port = &stat.ports[0];
    try testing.expectEqual(@as(u32, 1), port.port_index);
    try testing.expect(port.counters.len > 0);
    for (port.counters, 0..) |counter, i| {
        try testing.expect(counter.name.len > 0);
        for (port.counters[0..i]) |earlier| try testing.expect(!std.mem.eql(u8, earlier.name, counter.name));
    }
    // Nothing was sent over a device that was just created.
    try testing.expectEqual(@as(?u64, 0), port.get("sent_pkts"));
    try testing.expectEqual(@as(?u64, 0), port.get("rcvd_pkts"));

    var single = try rdma.rdmaPortStatisticList(&f.sock, f.dev.index, 1, testing.allocator);
    defer single.deinit(testing.allocator);
    try testing.expectEqual(port.counters.len, single.counters.len);

    // The device has one port only.
    try testing.expect(std.meta.isError(rdma.rdmaPortStatisticList(&f.sock, f.dev.index, 2, testing.allocator)));
}

test "integration: adaptive moderation" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var f = try Fixture.create("rxe", "rdma_rxe", "zt_rxe6");
    defer f.destroy();

    const before = f.dev.adaptive_moderation orelse return error.SkipZigTest;
    rdma.rdmaLinkSetAdaptiveModeration(&f.sock, f.dev.index, !before) catch |err| switch (err) {
        // The driver has no completion queue moderation.
        error.NotSupported => return error.SkipZigTest,
        else => return err,
    };
    const changed = try rdma.rdmaLinkByName(&f.sock, "zt_rxe6");
    try testing.expectEqual(@as(?bool, !before), changed.adaptive_moderation);

    try rdma.rdmaLinkSetAdaptiveModeration(&f.sock, f.dev.index, before);
    const restored = try rdma.rdmaLinkByName(&f.sock, "zt_rxe6");
    try testing.expectEqual(@as(?bool, before), restored.adaptive_moderation);
}
