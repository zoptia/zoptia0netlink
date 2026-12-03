const std = @import("std");
const testing = std.testing;
const nl = @import("nl.zig");
const genl = @import("genl.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// =============================================================================
// Request encoding and message decoding (no kernel involved)
// =============================================================================

// Collects attributes into a flat buffer to hand-build kernel replies.
const ReplyBuilder = struct {
    buf: [2048]u8 = undefined,
    len: usize = 0,

    fn header(self: *ReplyBuilder, cmd: u8, version: u8) void {
        const hdr = nl.GenlMsgHdr{ .cmd = cmd, .version = version };
        @memcpy(self.buf[0..4], std.mem.asBytes(&hdr));
        self.len = 4;
    }

    fn put(self: *ReplyBuilder, attr_type: u16, data: []const u8) void {
        const start = self.begin(attr_type);
        @memcpy(self.buf[self.len..][0..data.len], data);
        const padded = nl.rtaAlign(data.len);
        @memset(self.buf[self.len + data.len ..][0 .. padded - data.len], 0);
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(4 + data.len), native_endian);
        self.len += padded;
    }

    fn begin(self: *ReplyBuilder, attr_type: u16) usize {
        const start = self.len;
        std.mem.writeInt(u16, self.buf[start + 2 ..][0..2], attr_type, native_endian);
        self.len += 4;
        return start;
    }

    fn end(self: *ReplyBuilder, start: usize) void {
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(self.len - start), native_endian);
    }

    fn bytes(self: *const ReplyBuilder) []const u8 {
        return self.buf[0..self.len];
    }
};

test "genl constants match the kernel headers" {
    try testing.expectEqual(@as(usize, 4), genl.GENL_HDRLEN);
    try testing.expectEqual(@as(usize, 4), @sizeOf(nl.GenlMsgHdr));
    try testing.expectEqual(@as(usize, 0), @offsetOf(nl.GenlMsgHdr, "cmd"));
    try testing.expectEqual(@as(usize, 1), @offsetOf(nl.GenlMsgHdr, "version"));
    try testing.expectEqual(@as(usize, 2), @offsetOf(nl.GenlMsgHdr, "reserved"));
    try testing.expectEqual(@as(u16, 16), genl.GENL_ID_CTRL);
    try testing.expectEqual(@as(u8, 3), genl.CTRL_CMD_GETFAMILY);
    try testing.expectEqual(@as(u16, 7), genl.CTRL_ATTR_MCAST_GROUPS);
    try testing.expectEqual(@as(u32, 0x10), genl.GENL_UNS_ADMIN_PERM);
}

test "genlRequest writes the header and zeroes the reserved field" {
    // The request buffer starts out undefined, so the reserved bytes are only
    // zero if the header writes them.
    var req = genl.genlRequest(0x1234, 7, 3, nl.NLM_F_ACK);
    try testing.expectEqual(@as(u16, 0x1234), req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, req.hdr.flags);
    try testing.expectEqual(@as(u32, 4), req.data_len);
    try testing.expectEqualSlices(u8, &.{ 7, 3, 0, 0 }, req.data_buf[0..4]);

    @memset(&req.data_buf, 0xff);
    req = genl.genlRequest(0x1234, 7, 3, 0);
    try testing.expectEqualSlices(u8, &.{ 7, 3, 0, 0 }, req.data_buf[0..4]);
}

test "family get request wire format" {
    var req = try genl.buildFamilyGetRequest("nlctrl");
    try testing.expectEqual(genl.GENL_ID_CTRL, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST, req.hdr.flags);

    var expected: [16]u8 = undefined;
    // genlmsghdr: CTRL_CMD_GETFAMILY, version 2, reserved 0.
    @memcpy(expected[0..4], &[_]u8{ 3, 2, 0, 0 });
    // CTRL_ATTR_FAMILY_NAME: length 11 covers the header and "nlctrl\0".
    std.mem.writeInt(u16, expected[4..6], 11, native_endian);
    std.mem.writeInt(u16, expected[6..8], genl.CTRL_ATTR_FAMILY_NAME, native_endian);
    @memcpy(expected[8..16], "nlctrl\x00\x00");
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);

    var out: [64]u8 = undefined;
    const total = req.serialize(&out);
    try testing.expectEqual(@as(u32, 16 + 16), total);
}

test "family list request wire format" {
    const req = genl.buildFamilyListRequest();
    try testing.expectEqual(genl.GENL_ID_CTRL, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_DUMP, req.hdr.flags);
    try testing.expectEqualSlices(u8, &.{ 3, 2, 0, 0 }, req.data_buf[0..req.data_len]);
}

test "family get rejects names that do not fit" {
    _ = try genl.buildFamilyGetRequest("123456789012345");
    try testing.expectError(error.NameTooLong, genl.buildFamilyGetRequest("1234567890123456"));
    try testing.expectError(error.NameTooLong, genl.buildFamilyGetRequest("a-very-long-family-name-indeed"));
}

test "parseFamilyMsg decodes a family with ops and groups" {
    var b = ReplyBuilder{};
    b.header(genl.CTRL_CMD_NEWFAMILY, 2);
    b.put(genl.CTRL_ATTR_FAMILY_NAME, "ethtool\x00");
    b.put(genl.CTRL_ATTR_FAMILY_ID, &nl.uint16Attr(21));
    b.put(genl.CTRL_ATTR_VERSION, &nl.uint32Attr(1));
    b.put(genl.CTRL_ATTR_HDRSIZE, &nl.uint32Attr(0));
    b.put(genl.CTRL_ATTR_MAXATTR, &nl.uint32Attr(9));

    const ops = b.begin(genl.CTRL_ATTR_OPS | nl.NLA_F_NESTED);
    const op_values = [_]genl.GenlOp{
        .{ .id = 11, .flags = genl.GENL_CMD_CAP_DO | genl.GENL_CMD_CAP_DUMP | genl.GENL_CMD_CAP_HASPOL },
        .{ .id = 12, .flags = genl.GENL_UNS_ADMIN_PERM | genl.GENL_CMD_CAP_DO },
        .{ .id = 255, .flags = 0 },
    };
    for (op_values, 1..) |op, i| {
        const entry = b.begin(@intCast(i));
        b.put(genl.CTRL_ATTR_OP_ID, &nl.uint32Attr(op.id));
        b.put(genl.CTRL_ATTR_OP_FLAGS, &nl.uint32Attr(op.flags));
        b.end(entry);
    }
    b.end(ops);

    const groups = b.begin(genl.CTRL_ATTR_MCAST_GROUPS | nl.NLA_F_NESTED);
    const g1 = b.begin(1);
    b.put(genl.CTRL_ATTR_MCAST_GRP_NAME, "monitor\x00");
    b.put(genl.CTRL_ATTR_MCAST_GRP_ID, &nl.uint32Attr(5));
    b.end(g1);
    const g2 = b.begin(2);
    // The kernel sends the id first for some families; order must not matter.
    b.put(genl.CTRL_ATTR_MCAST_GRP_ID, &nl.uint32Attr(6));
    b.put(genl.CTRL_ATTR_MCAST_GRP_NAME, "events\x00");
    b.end(g2);
    b.end(groups);

    const family = genl.parseFamilyMsg(b.bytes()).?;
    try testing.expectEqual(@as(u16, 21), family.id);
    try testing.expectEqualStrings("ethtool", family.getName());
    try testing.expectEqual(@as(u32, 1), family.version);
    try testing.expectEqual(@as(u32, 0), family.hdr_size);
    try testing.expectEqual(@as(u32, 9), family.max_attr);

    try testing.expectEqualSlices(genl.GenlOp, &op_values, family.getOps());
    try testing.expectEqual(op_values[1], family.findOp(12).?);
    try testing.expect(family.findOp(13) == null);

    try testing.expectEqual(@as(usize, 2), family.getGroups().len);
    try testing.expectEqualStrings("monitor", family.getGroups()[0].getName());
    try testing.expectEqual(@as(u32, 5), family.getGroups()[0].id);
    try testing.expectEqualStrings("events", family.getGroups()[1].getName());
    try testing.expectEqual(@as(u32, 6), family.findGroup("events").?.id);
    try testing.expect(family.findGroup("event") == null);
}

test "parseFamilyMsg handles short and bare messages" {
    try testing.expect(genl.parseFamilyMsg(&.{}) == null);
    try testing.expect(genl.parseFamilyMsg(&.{ 1, 2, 0 }) == null);

    const bare = genl.parseFamilyMsg(&.{ 1, 2, 0, 0 }).?;
    try testing.expectEqual(@as(u16, 0), bare.id);
    try testing.expectEqualStrings("", bare.getName());
    try testing.expectEqual(@as(usize, 0), bare.getOps().len);
    try testing.expectEqual(@as(usize, 0), bare.getGroups().len);
}

test "parseFamilyMsg ignores undersized and unknown attributes" {
    var b = ReplyBuilder{};
    b.header(genl.CTRL_CMD_NEWFAMILY, 2);
    b.put(genl.CTRL_ATTR_FAMILY_ID, &.{7});
    b.put(genl.CTRL_ATTR_VERSION, &.{ 1, 2 });
    b.put(200, "whatever");
    // An unterminated name is taken whole.
    b.put(genl.CTRL_ATTR_FAMILY_NAME, "abc");
    const ops = b.begin(genl.CTRL_ATTR_OPS);
    const entry = b.begin(1);
    b.put(genl.CTRL_ATTR_OP_ID, &.{ 1, 2 });
    b.put(9, &nl.uint32Attr(77));
    b.end(entry);
    b.end(ops);

    const family = genl.parseFamilyMsg(b.bytes()).?;
    try testing.expectEqual(@as(u16, 0), family.id);
    try testing.expectEqual(@as(u32, 0), family.version);
    try testing.expectEqualStrings("abc", family.getName());
    try testing.expectEqualSlices(genl.GenlOp, &.{.{}}, family.getOps());
}

test "parseFamilyMsg bounds names and group counts" {
    var b = ReplyBuilder{};
    b.header(genl.CTRL_CMD_NEWFAMILY, 2);
    b.put(genl.CTRL_ATTR_FAMILY_NAME, "0123456789abcdefXYZ\x00");
    const groups = b.begin(genl.CTRL_ATTR_MCAST_GROUPS);
    for (0..genl.max_genl_groups + 3) |i| {
        const g = b.begin(@intCast(i + 1));
        b.put(genl.CTRL_ATTR_MCAST_GRP_ID, &nl.uint32Attr(@intCast(100 + i)));
        b.put(genl.CTRL_ATTR_MCAST_GRP_NAME, "g\x00");
        b.end(g);
    }
    b.end(groups);

    const family = genl.parseFamilyMsg(b.bytes()).?;
    try testing.expectEqualStrings("0123456789abcde", family.getName());
    try testing.expectEqual(genl.max_genl_groups, family.getGroups().len);
    try testing.expectEqual(@as(u32, 100 + genl.max_genl_groups - 1), family.getGroups()[genl.max_genl_groups - 1].id);
}

test "parseFamilyMsg keeps at most 256 ops" {
    const allocator = testing.allocator;
    const count = genl.max_genl_ops + 4;
    // Each entry: nest header plus one u32 id attribute.
    const buf = try allocator.alloc(u8, 4 + 4 + count * 12);
    defer allocator.free(buf);
    @memset(buf, 0);
    // The nest is longer than a u16 length could describe only past 5461
    // entries, so 260 fit comfortably.
    std.mem.writeInt(u16, buf[4..6], @intCast(4 + count * 12), native_endian);
    std.mem.writeInt(u16, buf[6..8], genl.CTRL_ATTR_OPS, native_endian);
    for (0..count) |i| {
        const off = 8 + i * 12;
        std.mem.writeInt(u16, buf[off..][0..2], 12, native_endian);
        std.mem.writeInt(u16, buf[off + 2 ..][0..2], @intCast(i + 1), native_endian);
        std.mem.writeInt(u16, buf[off + 4 ..][0..2], 8, native_endian);
        std.mem.writeInt(u16, buf[off + 6 ..][0..2], genl.CTRL_ATTR_OP_ID, native_endian);
        std.mem.writeInt(u32, buf[off + 8 ..][0..4], @intCast(i), native_endian);
    }

    const family = genl.parseFamilyMsg(buf).?;
    try testing.expectEqual(genl.max_genl_ops, family.getOps().len);
    try testing.expectEqual(@as(u32, 255), family.getOps()[255].id);
}

test "AttrWriter nests, pads and reports overflow" {
    var req = genl.genlRequest(20, 1, 1, 0);
    @memset(req.data_buf[4..], 0xaa);
    const w = genl.AttrWriter.init(&req);

    const nest = try w.begin(5 | nl.NLA_F_NESTED);
    try w.put(1, &.{ 0xde, 0xad, 0xbe });
    try w.putString(2, "ab");
    try w.put(3, &.{});
    try w.end(nest);

    var expected: [24]u8 = undefined;
    std.mem.writeInt(u16, expected[0..2], 24, native_endian);
    std.mem.writeInt(u16, expected[2..4], 5 | nl.NLA_F_NESTED, native_endian);
    std.mem.writeInt(u16, expected[4..6], 7, native_endian);
    std.mem.writeInt(u16, expected[6..8], 1, native_endian);
    @memcpy(expected[8..12], &[_]u8{ 0xde, 0xad, 0xbe, 0 });
    std.mem.writeInt(u16, expected[12..14], 7, native_endian);
    std.mem.writeInt(u16, expected[14..16], 2, native_endian);
    @memcpy(expected[16..20], "ab\x00\x00");
    std.mem.writeInt(u16, expected[20..22], 4, native_endian);
    std.mem.writeInt(u16, expected[22..24], 3, native_endian);
    try testing.expectEqualSlices(u8, &expected, req.data_buf[4..req.data_len]);

    // Fill up to four bytes short of the end: a bare header still fits, a
    // payload does not, and a failed put leaves the request untouched.
    const filler: [1024]u8 = @splat(0);
    while (req.data_buf.len - req.data_len > 1028) try w.put(9, &filler);
    const room = req.data_buf.len - req.data_len - 8;
    try w.put(9, filler[0..room]);
    try testing.expectEqual(@as(usize, 4), req.data_buf.len - req.data_len);

    const before = req.data_len;
    try testing.expectError(error.RequestTooLarge, w.put(9, &.{1}));
    try testing.expectError(error.RequestTooLarge, w.putString(9, ""));
    try testing.expectEqual(before, req.data_len);
    try w.put(9, &.{});
    try testing.expectEqual(req.data_buf.len, @as(usize, req.data_len));
    try testing.expectError(error.RequestTooLarge, w.begin(9));
    try testing.expectError(error.RequestTooLarge, w.put(9, &.{}));
}

// =============================================================================
// Running kernel, no privileges needed
// =============================================================================

test "genlFamilyGet resolves nlctrl" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
    defer sock.close();

    const family = try genl.genlFamilyGet(&sock, genl.GENL_CTRL_NAME);
    try testing.expectEqual(genl.GENL_ID_CTRL, family.id);
    try testing.expectEqualStrings("nlctrl", family.getName());
    try testing.expectEqual(@as(u32, genl.GENL_CTRL_VERSION), family.version);

    const get = family.findOp(genl.CTRL_CMD_GETFAMILY) orelse return error.TestUnexpectedResult;
    try testing.expect(get.flags & genl.GENL_CMD_CAP_DO != 0);
    try testing.expect(get.flags & genl.GENL_CMD_CAP_DUMP != 0);

    const notify = family.findGroup("notify") orelse return error.TestUnexpectedResult;
    try testing.expect(notify.id != 0);
}

test "genlFamilyGet reports an unknown family" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
    defer sock.close();

    try testing.expectError(error.FamilyNotFound, genl.genlFamilyGet(&sock, "zt_no_such_fam"));
    try testing.expectError(error.NameTooLong, genl.genlFamilyGet(&sock, "zt_family_name_too_long"));
    // The socket stays usable after a rejected request.
    const family = try genl.genlFamilyGet(&sock, "nlctrl");
    try testing.expectEqual(genl.GENL_ID_CTRL, family.id);
}

test "genlFamilyList agrees with genlFamilyGet" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
    defer sock.close();

    const families = try genl.genlFamilyList(&sock, testing.allocator);
    defer testing.allocator.free(families);
    try testing.expect(families.len > 0);

    var saw_ctrl = false;
    for (families) |*family| {
        try testing.expect(family.id >= genl.GENL_MIN_ID);
        try testing.expect(family.id <= genl.GENL_MAX_ID);
        try testing.expect(family.getName().len > 0);
        if (family.id == genl.GENL_ID_CTRL) {
            saw_ctrl = true;
            try testing.expectEqualStrings("nlctrl", family.getName());
        }

        const single = try genl.genlFamilyGet(&sock, family.getName());
        try testing.expectEqual(family.id, single.id);
        try testing.expectEqual(family.version, single.version);
        try testing.expectEqual(family.max_attr, single.max_attr);
        try testing.expectEqualSlices(genl.GenlOp, family.getOps(), single.getOps());
        try testing.expectEqual(family.getGroups().len, single.getGroups().len);
    }
    try testing.expect(saw_ctrl);
}

test "genlFamilyGet resolves ethtool" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
    defer sock.close();

    const family = genl.genlFamilyGet(&sock, "ethtool") catch |err| switch (err) {
        error.FamilyNotFound => return error.SkipZigTest,
        else => return err,
    };
    try testing.expectEqualStrings("ethtool", family.getName());
    try testing.expect(family.id > genl.GENL_ID_CTRL);
    try testing.expectEqual(@as(u32, 1), family.version);
    try testing.expect(family.getOps().len > 0);
    try testing.expect(family.findGroup("monitor") != null);
}
