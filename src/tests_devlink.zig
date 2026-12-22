const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const genl = @import("genl.zig");
const devlink = @import("devlink.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// An arbitrary family id for requests that are only built, never sent.
const fam: u16 = 23;

// =============================================================================
// Helpers
// =============================================================================

const RawAttr = struct {
    // The type as sent, flag bits included.
    type_: u16,
    data: []const u8,
};

// Like nl.parseAttrs, but keeps NLA_F_NESTED in the type and fails the test on
// a malformed attribute instead of stopping quietly.
const RawIterator = struct {
    data: []const u8,
    offset: usize = 0,

    fn next(self: *RawIterator) !?RawAttr {
        if (self.offset == self.data.len) return null;
        if (self.offset + 4 > self.data.len) return error.TestUnexpectedResult;
        const len = std.mem.readInt(u16, self.data[self.offset..][0..2], native_endian);
        const type_ = std.mem.readInt(u16, self.data[self.offset + 2 ..][0..2], native_endian);
        if (len < 4 or self.offset + len > self.data.len) return error.TestUnexpectedResult;
        const payload = self.data[self.offset + 4 .. self.offset + len];
        self.offset += nl.rtaAlign(len);
        if (self.offset > self.data.len) return error.TestUnexpectedResult;
        return .{ .type_ = type_, .data = payload };
    }
};

// Check the netlink header, the genlmsghdr and every attribute of a request.
fn expectRequest(req: *const nl.NetlinkRequest, cmd: u8, flags: u16, expected: []const RawAttr) !void {
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | flags, req.hdr.flags);
    try testing.expect(!req.overflowed);
    try testing.expectEqualSlices(u8, &.{ cmd, devlink.DEVLINK_GENL_VERSION, 0, 0 }, req.data_buf[0..4]);

    var iter = RawIterator{ .data = req.data_buf[4..req.data_len] };
    for (expected) |want| {
        const got = (try iter.next()) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(want.type_, got.type_);
        try testing.expectEqualSlices(u8, want.data, got.data);
    }
    try testing.expectEqual(@as(?RawAttr, null), try iter.next());
}

// Check a request addressed to the device "pci"/"0000:08:00.0", whose two
// name attributes come first.
fn expectDeviceRequest(req: *const nl.NetlinkRequest, cmd: u8, flags: u16, rest: []const RawAttr) !void {
    var all: [16]RawAttr = undefined;
    all[0] = .{ .type_ = devlink.DEVLINK_ATTR_BUS_NAME, .data = "pci\x00" };
    all[1] = .{ .type_ = devlink.DEVLINK_ATTR_DEV_NAME, .data = "0000:08:00.0\x00" };
    @memcpy(all[2..][0..rest.len], rest);
    try expectRequest(req, cmd, flags, all[0 .. 2 + rest.len]);
}

const bus = "pci";
const dev = "0000:08:00.0";

// Hand-builds kernel replies.
const ReplyBuilder = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn init(cmd: u8) ReplyBuilder {
        var b = ReplyBuilder{};
        const hdr = nl.GenlMsgHdr{ .cmd = cmd, .version = devlink.DEVLINK_GENL_VERSION, .reserved = 0 };
        @memcpy(b.buf[0..4], std.mem.asBytes(&hdr));
        b.len = 4;
        return b;
    }

    // A reply that names the device "pci"/"0000:08:00.0".
    fn initDevice(cmd: u8) ReplyBuilder {
        var b = init(cmd);
        b.putString(devlink.DEVLINK_ATTR_BUS_NAME, bus);
        b.putString(devlink.DEVLINK_ATTR_DEV_NAME, dev);
        return b;
    }

    fn put(self: *ReplyBuilder, attr_type: u16, data: []const u8) void {
        const start = self.begin(attr_type);
        @memcpy(self.buf[self.len..][0..data.len], data);
        const padded = nl.rtaAlign(data.len);
        @memset(self.buf[self.len + data.len ..][0 .. padded - data.len], 0);
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(4 + data.len), native_endian);
        self.len += padded;
    }

    // A NUL-terminated string, the way the kernel sends one.
    fn putString(self: *ReplyBuilder, attr_type: u16, s: []const u8) void {
        var tmp: [512]u8 = undefined;
        @memcpy(tmp[0..s.len], s);
        tmp[s.len] = 0;
        self.put(attr_type, tmp[0 .. s.len + 1]);
    }

    fn putU64(self: *ReplyBuilder, attr_type: u16, v: u64) void {
        self.put(attr_type, std.mem.asBytes(&v));
    }

    fn begin(self: *ReplyBuilder, attr_type: u16) usize {
        const start = self.len;
        std.mem.writeInt(u16, self.buf[start..][0..2], 4, native_endian);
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

fn u64Bytes(v: u64) [8]u8 {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, v, native_endian);
    return buf;
}

// =============================================================================
// Constants
// =============================================================================

test "devlink constants match the kernel headers" {
    try testing.expectEqualStrings("devlink", devlink.DEVLINK_GENL_NAME);
    try testing.expectEqual(@as(u8, 1), devlink.DEVLINK_GENL_VERSION);

    try testing.expectEqual(@as(u8, 1), devlink.DEVLINK_CMD_GET);
    try testing.expectEqual(@as(u8, 5), devlink.DEVLINK_CMD_PORT_GET);
    try testing.expectEqual(@as(u8, 6), devlink.DEVLINK_CMD_PORT_SET);
    try testing.expectEqual(@as(u8, 7), devlink.DEVLINK_CMD_PORT_NEW);
    try testing.expectEqual(@as(u8, 8), devlink.DEVLINK_CMD_PORT_DEL);
    try testing.expectEqual(@as(u8, 9), devlink.DEVLINK_CMD_PORT_SPLIT);
    try testing.expectEqual(@as(u8, 10), devlink.DEVLINK_CMD_PORT_UNSPLIT);
    try testing.expectEqual(@as(u8, 29), devlink.DEVLINK_CMD_ESWITCH_GET);
    try testing.expectEqual(@as(u8, 30), devlink.DEVLINK_CMD_ESWITCH_SET);
    try testing.expectEqual(@as(u8, 36), devlink.DEVLINK_CMD_RESOURCE_DUMP);
    try testing.expectEqual(@as(u8, 38), devlink.DEVLINK_CMD_PARAM_GET);
    try testing.expectEqual(@as(u8, 39), devlink.DEVLINK_CMD_PARAM_SET);
    try testing.expectEqual(@as(u8, 51), devlink.DEVLINK_CMD_INFO_GET);

    try testing.expectEqual(@as(u16, 9), devlink.DEVLINK_ATTR_PORT_SPLIT_COUNT);
    try testing.expectEqual(@as(u16, 26), devlink.DEVLINK_ATTR_ESWITCH_INLINE_MODE);
    try testing.expectEqual(@as(u16, 62), devlink.DEVLINK_ATTR_ESWITCH_ENCAP_MODE);
    try testing.expectEqual(@as(u16, 63), devlink.DEVLINK_ATTR_RESOURCE_LIST);
    try testing.expectEqual(@as(u16, 74), devlink.DEVLINK_ATTR_RESOURCE_OCC);
    try testing.expectEqual(@as(u16, 76), devlink.DEVLINK_ATTR_DPIPE_TABLE_RESOURCE_UNITS);
    try testing.expectEqual(@as(u16, 78), devlink.DEVLINK_ATTR_PORT_NUMBER);
    try testing.expectEqual(@as(u16, 80), devlink.DEVLINK_ATTR_PARAM);
    try testing.expectEqual(@as(u16, 87), devlink.DEVLINK_ATTR_PARAM_VALUE_CMODE);
    try testing.expectEqual(@as(u16, 98), devlink.DEVLINK_ATTR_INFO_DRIVER_NAME);
    try testing.expectEqual(@as(u16, 104), devlink.DEVLINK_ATTR_INFO_VERSION_VALUE);
    try testing.expectEqual(@as(u16, 127), devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER);
    try testing.expectEqual(@as(u16, 128), devlink.DEVLINK_ATTR_PORT_PCI_VF_NUMBER);
    try testing.expectEqual(@as(u16, 145), devlink.DEVLINK_ATTR_PORT_FUNCTION);
    try testing.expectEqual(@as(u16, 149), devlink.DEVLINK_ATTR_PORT_EXTERNAL);
    try testing.expectEqual(@as(u16, 150), devlink.DEVLINK_ATTR_PORT_CONTROLLER_NUMBER);
    try testing.expectEqual(@as(u16, 164), devlink.DEVLINK_ATTR_PORT_PCI_SF_NUMBER);

    try testing.expectEqual(@as(u16, 7), devlink.DEVLINK_PORT_FLAVOUR_PCI_SF);
    try testing.expectEqual(@as(u16, 3), devlink.DEVLINK_PORT_TYPE_IB);
    try testing.expectEqual(@as(u16, 4), devlink.DEVLINK_PORT_FN_ATTR_CAPS);
    try testing.expectEqual(@as(u32, 2), devlink.DEVLINK_PORT_FN_CAP_MIGRATABLE);
    try testing.expectEqual(@as(u32, 8), devlink.DEVLINK_PORT_FN_CAP_IPSEC_PACKET);
    try testing.expectEqual(@as(u8, 4), devlink.DEVLINK_PARAM_TYPE_U64);
    try testing.expectEqual(@as(u8, 5), devlink.DEVLINK_PARAM_TYPE_STRING);
    try testing.expectEqual(@as(u8, 6), devlink.DEVLINK_PARAM_TYPE_BOOL);
    try testing.expectEqual(@as(u8, 2), devlink.DEVLINK_PARAM_CMODE_PERMANENT);
    try testing.expectEqual(@as(u16, 2), devlink.DEVLINK_ESWITCH_MODE_SWITCHDEV_INACTIVE);
    try testing.expectEqual(@as(u8, 3), devlink.DEVLINK_ESWITCH_INLINE_MODE_TRANSPORT);
}

test "eswitch mode names" {
    try testing.expectEqualStrings("legacy", devlink.DevlinkEswitchMode.legacy.name());
    try testing.expectEqualStrings("switchdev", devlink.DevlinkEswitchMode.switchdev.name());
    try testing.expectEqualStrings("unknown", @as(devlink.DevlinkEswitchMode, @fromBackingInt(9)).name());
    try testing.expectEqual(devlink.DevlinkEswitchMode.switchdev, devlink.DevlinkEswitchMode.fromName("switchdev").?);
    try testing.expectEqual(devlink.DevlinkEswitchMode.legacy, devlink.DevlinkEswitchMode.fromName("legacy").?);
    try testing.expectEqual(@as(?devlink.DevlinkEswitchMode, null), devlink.DevlinkEswitchMode.fromName("unknown"));
    try testing.expectEqual(@as(?devlink.DevlinkEswitchMode, null), devlink.DevlinkEswitchMode.fromName(""));

    try testing.expectEqualStrings("none", devlink.DevlinkEswitchInlineMode.none.name());
    try testing.expectEqualStrings("link", devlink.DevlinkEswitchInlineMode.link.name());
    try testing.expectEqualStrings("network", devlink.DevlinkEswitchInlineMode.network.name());
    try testing.expectEqualStrings("transport", devlink.DevlinkEswitchInlineMode.transport.name());
    try testing.expectEqualStrings("unknown", @as(devlink.DevlinkEswitchInlineMode, @fromBackingInt(4)).name());

    try testing.expectEqualStrings("disable", devlink.DevlinkEswitchEncapMode.none.name());
    try testing.expectEqualStrings("enable", devlink.DevlinkEswitchEncapMode.basic.name());
    try testing.expectEqualStrings("unknown", @as(devlink.DevlinkEswitchEncapMode, @fromBackingInt(2)).name());
}

// =============================================================================
// Requests
// =============================================================================

test "device list request wire format" {
    const req = devlink.buildDeviceListRequest(fam);
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_DUMP, req.hdr.flags);
    try testing.expectEqualSlices(u8, &.{ 1, 1, 0, 0 }, req.data_buf[0..req.data_len]);
}

test "device get request wire format" {
    const req = try devlink.buildDeviceGetRequest(fam, bus, dev);
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST, req.hdr.flags);

    // The lengths below are host-endian u16 values.
    if (native_endian != .little) return error.SkipZigTest;
    // genlmsghdr: DEVLINK_CMD_GET, version 1.
    const expected = [_]u8{ 1, 1, 0, 0 } ++
        // DEVLINK_ATTR_BUS_NAME
        [_]u8{ 8, 0, 1, 0 } ++ "pci\x00" ++
        // DEVLINK_ATTR_DEV_NAME, padded to four bytes
        [_]u8{ 17, 0, 2, 0 } ++ "0000:08:00.0\x00" ++ [_]u8{ 0, 0, 0 };
    try testing.expectEqualSlices(u8, expected, req.data_buf[0..req.data_len]);
}

test "requests validate bus, device and parameter names" {
    const long: [devlink.max_name_len + 1]u8 = @splat('a');
    const max = long[0..devlink.max_name_len];

    try testing.expectError(error.InvalidName, devlink.buildDeviceGetRequest(fam, "", dev));
    try testing.expectError(error.InvalidName, devlink.buildDeviceGetRequest(fam, bus, ""));
    try testing.expectError(error.InvalidName, devlink.buildDeviceGetRequest(fam, "p\x00ci", dev));
    try testing.expectError(error.InvalidName, devlink.buildDeviceGetRequest(fam, bus, "a\x00"));
    try testing.expectError(error.NameTooLong, devlink.buildDeviceGetRequest(fam, &long, dev));
    try testing.expectError(error.NameTooLong, devlink.buildDeviceGetRequest(fam, bus, &long));

    const req = try devlink.buildDeviceGetRequest(fam, max, max);
    var iter = RawIterator{ .data = req.data_buf[4..req.data_len] };
    const first = (try iter.next()).?;
    try testing.expectEqual(devlink.max_name_len + 1, first.data.len);
    try testing.expectEqualSlices(u8, max, first.data[0..devlink.max_name_len]);
    try testing.expectEqual(@as(u8, 0), first.data[devlink.max_name_len]);

    // Every device-addressed builder runs the same checks.
    try testing.expectError(error.InvalidName, devlink.buildEswitchGetRequest(fam, "", dev));
    try testing.expectError(error.InvalidName, devlink.buildEswitchSetRequest(fam, "", dev, .{ .mode = .legacy }));
    try testing.expectError(error.NameTooLong, devlink.buildPortGetRequest(fam, &long, dev, 0));
    try testing.expectError(error.InvalidName, devlink.buildPortAddRequest(fam, bus, "", 0, .{}));
    try testing.expectError(error.InvalidName, devlink.buildPortDelRequest(fam, bus, "", 0));
    try testing.expectError(error.InvalidName, devlink.buildPortFnSetRequest(fam, bus, "", 0, .{ .state = 1 }));
    try testing.expectError(error.InvalidName, devlink.buildPortSplitRequest(fam, bus, "", 0, 2));
    try testing.expectError(error.InvalidName, devlink.buildPortUnsplitRequest(fam, bus, "", 0));
    try testing.expectError(error.InvalidName, devlink.buildInfoGetRequest(fam, bus, ""));
    try testing.expectError(error.InvalidName, devlink.buildResourceDumpRequest(fam, bus, ""));
    try testing.expectError(error.InvalidName, devlink.buildParamListRequest(fam, bus, ""));

    try testing.expectError(error.InvalidName, devlink.buildParamGetRequest(fam, bus, dev, ""));
    try testing.expectError(error.InvalidName, devlink.buildParamGetRequest(fam, bus, dev, "a\x00b"));
    try testing.expectError(error.NameTooLong, devlink.buildParamGetRequest(fam, bus, dev, &long));
    try testing.expectError(error.InvalidName, devlink.buildParamSetRequest(fam, bus, dev, "", 0, .{ .bool = true }));
    try testing.expectError(error.NameTooLong, devlink.buildParamSetRequest(fam, bus, dev, &long, 0, .{ .bool = true }));
}

test "eswitch get and set requests" {
    var req = try devlink.buildEswitchGetRequest(fam, bus, dev);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_ESWITCH_GET, 0, &.{});

    req = try devlink.buildEswitchSetRequest(fam, bus, dev, .{ .mode = .switchdev });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_ESWITCH_SET, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_ESWITCH_MODE, .data = &nl.uint16Attr(1) },
    });

    req = try devlink.buildEswitchSetRequest(fam, bus, dev, .{ .mode = .legacy });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_ESWITCH_SET, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_ESWITCH_MODE, .data = &nl.uint16Attr(0) },
    });

    req = try devlink.buildEswitchSetRequest(fam, bus, dev, .{ .inline_mode = .transport });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_ESWITCH_SET, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_ESWITCH_INLINE_MODE, .data = &.{3} },
    });

    req = try devlink.buildEswitchSetRequest(fam, bus, dev, .{ .encap_mode = .basic });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_ESWITCH_SET, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_ESWITCH_ENCAP_MODE, .data = &.{1} },
    });

    req = try devlink.buildEswitchSetRequest(fam, bus, dev, .{ .mode = .switchdev_inactive, .inline_mode = .none, .encap_mode = .none });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_ESWITCH_SET, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_ESWITCH_MODE, .data = &nl.uint16Attr(2) },
        .{ .type_ = devlink.DEVLINK_ATTR_ESWITCH_INLINE_MODE, .data = &.{0} },
        .{ .type_ = devlink.DEVLINK_ATTR_ESWITCH_ENCAP_MODE, .data = &.{0} },
    });

    try testing.expectError(error.InvalidConfig, devlink.buildEswitchSetRequest(fam, bus, dev, .{}));
}

test "eswitch set request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try devlink.buildEswitchSetRequest(fam, "a", "b", .{ .mode = .switchdev });
    // DEVLINK_CMD_ESWITCH_SET, bus, device, then the mode as a padded u16.
    const expected = [_]u8{ 30, 1, 0, 0 } ++
        [_]u8{ 6, 0, 1, 0, 'a', 0, 0, 0 } ++
        [_]u8{ 6, 0, 2, 0, 'b', 0, 0, 0 } ++
        [_]u8{ 6, 0, 25, 0, 1, 0, 0, 0 };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "port list, get, del, split and unsplit requests" {
    var req = devlink.buildPortListRequest(fam);
    try expectRequest(&req, devlink.DEVLINK_CMD_PORT_GET, nl.NLM_F_DUMP, &.{});

    const index = [_]RawAttr{.{ .type_ = devlink.DEVLINK_ATTR_PORT_INDEX, .data = &nl.uint32Attr(131071) }};

    req = try devlink.buildPortGetRequest(fam, bus, dev, 131071);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_GET, 0, &index);

    req = try devlink.buildPortDelRequest(fam, bus, dev, 131071);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_DEL, nl.NLM_F_ACK, &index);

    req = try devlink.buildPortUnsplitRequest(fam, bus, dev, 131071);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_UNSPLIT, nl.NLM_F_ACK, &index);

    req = try devlink.buildPortSplitRequest(fam, bus, dev, 131071, 4);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_SPLIT, nl.NLM_F_ACK, &.{
        index[0],
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_SPLIT_COUNT, .data = &nl.uint32Attr(4) },
    });
}

test "port split request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try devlink.buildPortSplitRequest(fam, "a", "b", 0x01020304, 2);
    // DEVLINK_CMD_PORT_SPLIT, bus, device, port index, split count.
    const expected = [_]u8{ 9, 1, 0, 0 } ++
        [_]u8{ 6, 0, 1, 0, 'a', 0, 0, 0 } ++
        [_]u8{ 6, 0, 2, 0, 'b', 0, 0, 0 } ++
        [_]u8{ 8, 0, 3, 0, 4, 3, 2, 1 } ++
        [_]u8{ 8, 0, 9, 0, 2, 0, 0, 0 };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "port add request" {
    // The physical function number is always sent.
    var req = try devlink.buildPortAddRequest(fam, bus, dev, devlink.DEVLINK_PORT_FLAVOUR_PCI_SF, .{});
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_NEW, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FLAVOUR, .data = &nl.uint16Attr(7) },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER, .data = &nl.uint16Attr(0) },
    });

    req = try devlink.buildPortAddRequest(fam, bus, dev, devlink.DEVLINK_PORT_FLAVOUR_PCI_SF, .{
        .pf_number = 1,
        .sf_number = 88,
        .port_index = 32768,
        .controller = 2,
    });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_NEW, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FLAVOUR, .data = &nl.uint16Attr(7) },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER, .data = &nl.uint16Attr(1) },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_PCI_SF_NUMBER, .data = &nl.uint32Attr(88) },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_INDEX, .data = &nl.uint32Attr(32768) },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_CONTROLLER_NUMBER, .data = &nl.uint32Attr(2) },
    });

    // A sub-function number means nothing for another flavour.
    req = try devlink.buildPortAddRequest(fam, bus, dev, devlink.DEVLINK_PORT_FLAVOUR_PCI_VF, .{ .sf_number = 88, .controller = 0 });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_NEW, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FLAVOUR, .data = &nl.uint16Attr(4) },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER, .data = &nl.uint16Attr(0) },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_CONTROLLER_NUMBER, .data = &nl.uint32Attr(0) },
    });
}

test "port function set request" {
    const mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

    // Only the hardware address.
    var req = try devlink.buildPortFnSetRequest(fam, bus, dev, 7, .{ .hw_addr = &mac });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_SET, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_INDEX, .data = &nl.uint32Attr(7) },
        .{
            .type_ = devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED,
            .data = &.{ 10, 0, 1, 0, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0 },
        },
    });

    // Only the state.
    req = try devlink.buildPortFnSetRequest(fam, bus, dev, 7, .{ .state = devlink.DEVLINK_PORT_FN_STATE_ACTIVE });
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_SET, nl.NLM_F_ACK, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_INDEX, .data = &nl.uint32Attr(7) },
        .{
            .type_ = devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED,
            .data = &.{ 5, 0, 2, 0, 1, 0, 0, 0 },
        },
    });

    // Everything: address, state, then capabilities as value and selector.
    req = try devlink.buildPortFnSetRequest(fam, bus, dev, 7, .{
        .hw_addr = &mac,
        .state = devlink.DEVLINK_PORT_FN_STATE_INACTIVE,
        .caps = .{
            .value = devlink.DEVLINK_PORT_FN_CAP_ROCE,
            .selector = devlink.DEVLINK_PORT_FN_CAP_ROCE | devlink.DEVLINK_PORT_FN_CAP_MIGRATABLE,
        },
    });
    if (native_endian == .little) {
        const function = [_]u8{ 10, 0, 1, 0, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0 } ++
            [_]u8{ 5, 0, 2, 0, 0, 0, 0, 0 } ++
            [_]u8{ 12, 0, 4, 0, 1, 0, 0, 0, 3, 0, 0, 0 };
        try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PORT_SET, nl.NLM_F_ACK, &.{
            .{ .type_ = devlink.DEVLINK_ATTR_PORT_INDEX, .data = &nl.uint32Attr(7) },
            .{ .type_ = devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED, .data = &function },
        });
    }

    try testing.expectError(error.InvalidConfig, devlink.buildPortFnSetRequest(fam, bus, dev, 7, .{}));
}

test "info get and resource dump requests" {
    var req = try devlink.buildInfoGetRequest(fam, bus, dev);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_INFO_GET, 0, &.{});

    req = try devlink.buildResourceDumpRequest(fam, bus, dev);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_RESOURCE_DUMP, 0, &.{});
}

test "param list and get requests" {
    var req = try devlink.buildParamListRequest(fam, bus, dev);
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PARAM_GET, nl.NLM_F_DUMP, &.{});

    req = try devlink.buildParamGetRequest(fam, bus, dev, "max_macs");
    try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PARAM_GET, 0, &.{
        .{ .type_ = devlink.DEVLINK_ATTR_PARAM_NAME, .data = "max_macs\x00" },
    });
}

test "param set request for every value type and mode" {
    const Case = struct {
        value: devlink.DevlinkParamSetValue,
        cmode: u8,
        param_type: u8,
        // Null when the value attribute is left out.
        data: ?[]const u8,
    };
    const cases = [_]Case{
        .{ .value = .{ .u8 = 200 }, .cmode = devlink.DEVLINK_PARAM_CMODE_RUNTIME, .param_type = 1, .data = &.{200} },
        .{ .value = .{ .u16 = 0x1234 }, .cmode = devlink.DEVLINK_PARAM_CMODE_DRIVERINIT, .param_type = 2, .data = &nl.uint16Attr(0x1234) },
        .{ .value = .{ .u32 = 8 }, .cmode = devlink.DEVLINK_PARAM_CMODE_DRIVERINIT, .param_type = 3, .data = &nl.uint32Attr(8) },
        .{ .value = .{ .u64 = 0x0102030405060708 }, .cmode = devlink.DEVLINK_PARAM_CMODE_PERMANENT, .param_type = 4, .data = &u64Bytes(0x0102030405060708) },
        .{ .value = .{ .string = "flash" }, .cmode = devlink.DEVLINK_PARAM_CMODE_PERMANENT, .param_type = 5, .data = "flash\x00" },
        .{ .value = .{ .string = "" }, .cmode = devlink.DEVLINK_PARAM_CMODE_RUNTIME, .param_type = 5, .data = "\x00" },
        .{ .value = .{ .bool = true }, .cmode = devlink.DEVLINK_PARAM_CMODE_RUNTIME, .param_type = 6, .data = &.{} },
        .{ .value = .{ .bool = false }, .cmode = devlink.DEVLINK_PARAM_CMODE_DRIVERINIT, .param_type = 6, .data = null },
    };
    for (cases) |case| {
        try testing.expectEqual(case.param_type, case.value.paramType());
        var req = try devlink.buildParamSetRequest(fam, bus, dev, "test1", case.cmode, case.value);
        var want: [4]RawAttr = undefined;
        want[0] = .{ .type_ = devlink.DEVLINK_ATTR_PARAM_TYPE, .data = &.{case.param_type} };
        want[1] = .{ .type_ = devlink.DEVLINK_ATTR_PARAM_NAME, .data = "test1\x00" };
        want[2] = .{ .type_ = devlink.DEVLINK_ATTR_PARAM_VALUE_CMODE, .data = &.{case.cmode} };
        var n: usize = 3;
        if (case.data) |data| {
            want[3] = .{ .type_ = devlink.DEVLINK_ATTR_PARAM_VALUE_DATA, .data = data };
            n = 4;
        }
        try expectDeviceRequest(&req, devlink.DEVLINK_CMD_PARAM_SET, nl.NLM_F_ACK, want[0..n]);
    }

    try testing.expectError(error.InvalidName, devlink.buildParamSetRequest(fam, bus, dev, "p", 0, .{ .string = "a\x00b" }));
}

test "param set request exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try devlink.buildParamSetRequest(fam, "a", "b", "max_macs", devlink.DEVLINK_PARAM_CMODE_DRIVERINIT, .{ .u32 = 8 });
    // DEVLINK_CMD_PARAM_SET, bus, device.
    const expected = [_]u8{ 39, 1, 0, 0 } ++
        [_]u8{ 6, 0, 1, 0, 'a', 0, 0, 0 } ++
        [_]u8{ 6, 0, 2, 0, 'b', 0, 0, 0 } ++
        // DEVLINK_ATTR_PARAM_TYPE: u32
        [_]u8{ 5, 0, 83, 0, 3, 0, 0, 0 } ++
        // DEVLINK_ATTR_PARAM_NAME
        [_]u8{ 13, 0, 81, 0 } ++ "max_macs\x00" ++ [_]u8{ 0, 0, 0 } ++
        // DEVLINK_ATTR_PARAM_VALUE_CMODE: driverinit
        [_]u8{ 5, 0, 87, 0, 1, 0, 0, 0 } ++
        // DEVLINK_ATTR_PARAM_VALUE_DATA
        [_]u8{ 8, 0, 86, 0, 8, 0, 0, 0 };
    try testing.expectEqualSlices(u8, expected, req.data_buf[0..req.data_len]);
}

test "requests that do not fit report RequestTooLarge" {
    const big: [5000]u8 = @splat('x');
    try testing.expectError(error.RequestTooLarge, devlink.buildParamSetRequest(fam, bus, dev, "p", 0, .{ .string = &big }));
    try testing.expectError(error.RequestTooLarge, devlink.buildPortFnSetRequest(fam, bus, dev, 0, .{ .hw_addr = &big }));

    // The largest string that still fits: the buffer minus the genlmsghdr and
    // the attributes before the value, the value's header and its terminator.
    const fixed = 4 + 8 + 20 + 8 + 8 + 8;
    const room = 4096 - fixed - 4 - 1;
    const fits = try devlink.buildParamSetRequest(fam, bus, dev, "p", 0, .{ .string = big[0..room] });
    try testing.expectEqual(@as(u32, 4096), fits.data_len);
    try testing.expectError(error.RequestTooLarge, devlink.buildParamSetRequest(fam, bus, dev, "p", 0, .{ .string = big[0 .. room + 1] }));

    // The nest holding a hardware address has a header of its own.
    const addr_room = 4096 - (4 + 8 + 20 + 8) - 4 - 4;
    const addr_fits = try devlink.buildPortFnSetRequest(fam, bus, dev, 0, .{ .hw_addr = big[0..addr_room] });
    try testing.expectEqual(@as(u32, 4096), addr_fits.data_len);
    try testing.expectError(error.RequestTooLarge, devlink.buildPortFnSetRequest(fam, bus, dev, 0, .{ .hw_addr = big[0 .. addr_room + 1] }));
}

// =============================================================================
// Devices and eswitch replies
// =============================================================================

test "parseDeviceMsg decodes names" {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_GET);
    // Something newer kernels add (DEVLINK_ATTR_RELOAD_FAILED) is ignored.
    b.put(136, &.{0});
    const device = try devlink.parseDeviceMsg(b.bytes());
    try testing.expectEqualStrings("pci", device.getBusName());
    try testing.expectEqualStrings("0000:08:00.0", device.getDeviceName());
    try testing.expectEqual(devlink.DevlinkEswitchAttrs{}, device.eswitch);
}

test "parseDeviceMsg takes eswitch attributes" {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_MODE, &nl.uint16Attr(1));
    b.put(devlink.DEVLINK_ATTR_ESWITCH_INLINE_MODE, &.{2});
    b.put(devlink.DEVLINK_ATTR_ESWITCH_ENCAP_MODE, &.{1});
    const device = try devlink.parseDeviceMsg(b.bytes());
    try testing.expectEqual(devlink.DevlinkEswitchMode.switchdev, device.eswitch.mode.?);
    try testing.expectEqual(devlink.DevlinkEswitchInlineMode.network, device.eswitch.inline_mode.?);
    try testing.expectEqual(devlink.DevlinkEswitchEncapMode.basic, device.eswitch.encap_mode.?);
}

test "parseDeviceMsg rejects malformed messages" {
    try testing.expectError(error.InvalidMessage, devlink.parseDeviceMsg(&.{}));
    try testing.expectError(error.InvalidMessage, devlink.parseDeviceMsg(&.{ 1, 1, 0 }));
    // A bare header names no device.
    try testing.expectError(error.InvalidMessage, devlink.parseDeviceMsg(&.{ 1, 1, 0, 0 }));

    // Only one of the two names.
    var b = ReplyBuilder.init(devlink.DEVLINK_CMD_GET);
    b.putString(devlink.DEVLINK_ATTR_BUS_NAME, "pci");
    try testing.expectError(error.InvalidMessage, devlink.parseDeviceMsg(b.bytes()));

    // A name that does not fit is not cut short.
    const long: [devlink.max_name_len + 1]u8 = @splat('a');
    b = ReplyBuilder.init(devlink.DEVLINK_CMD_GET);
    b.putString(devlink.DEVLINK_ATTR_BUS_NAME, "pci");
    b.putString(devlink.DEVLINK_ATTR_DEV_NAME, &long);
    try testing.expectError(error.InvalidMessage, devlink.parseDeviceMsg(b.bytes()));

    b = ReplyBuilder.init(devlink.DEVLINK_CMD_GET);
    b.putString(devlink.DEVLINK_ATTR_BUS_NAME, "pci");
    b.putString(devlink.DEVLINK_ATTR_DEV_NAME, long[0..devlink.max_name_len]);
    const device = try devlink.parseDeviceMsg(b.bytes());
    try testing.expectEqualStrings(long[0..devlink.max_name_len], device.getDeviceName());

    // An eswitch mode of the wrong width.
    b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_MODE, &.{1});
    try testing.expectError(error.InvalidMessage, devlink.parseDeviceMsg(b.bytes()));
}

test "parseDeviceMsg survives every truncation" {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_MODE, &nl.uint16Attr(1));
    const msg = b.bytes();
    var whole: usize = 0;
    for (0..msg.len) |n| {
        if (devlink.parseDeviceMsg(msg[0..n])) |device| {
            // A cut after the names, at an attribute boundary or in padding,
            // leaves a shorter, whole message.
            whole += 1;
            try testing.expect(n >= msg.len - 8 - 3);
            try testing.expectEqualStrings("0000:08:00.0", device.getDeviceName());
            const mode: ?devlink.DevlinkEswitchMode = if (n >= msg.len - 2) .switchdev else null;
            try testing.expectEqual(mode, device.eswitch.mode);
        } else |err| try testing.expectEqual(error.InvalidMessage, err);
    }
    try testing.expectEqual(@as(usize, 6), whole);
    _ = try devlink.parseDeviceMsg(msg);
}

test "parseEswitchMsg decodes each attribute" {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_ESWITCH_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_MODE, &nl.uint16Attr(0));
    var eswitch = try devlink.parseEswitchMsg(b.bytes());
    try testing.expectEqual(devlink.DevlinkEswitchMode.legacy, eswitch.mode.?);
    try testing.expectEqual(@as(?devlink.DevlinkEswitchInlineMode, null), eswitch.inline_mode);
    try testing.expectEqual(@as(?devlink.DevlinkEswitchEncapMode, null), eswitch.encap_mode);

    b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_ESWITCH_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_MODE, &nl.uint16Attr(7));
    b.put(devlink.DEVLINK_ATTR_ESWITCH_INLINE_MODE, &.{3});
    b.put(devlink.DEVLINK_ATTR_ESWITCH_ENCAP_MODE, &.{0});
    eswitch = try devlink.parseEswitchMsg(b.bytes());
    // A mode this library has no name for is kept as a number.
    try testing.expectEqual(@as(u16, 7), @backingInt(eswitch.mode.?));
    try testing.expectEqualStrings("unknown", eswitch.mode.?.name());
    try testing.expectEqual(devlink.DevlinkEswitchInlineMode.transport, eswitch.inline_mode.?);
    try testing.expectEqual(devlink.DevlinkEswitchEncapMode.none, eswitch.encap_mode.?);

    // A device without an eswitch reports nothing.
    b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_ESWITCH_GET);
    try testing.expectEqual(devlink.DevlinkEswitchAttrs{}, try devlink.parseEswitchMsg(b.bytes()));
}

test "parseEswitchMsg rejects malformed messages" {
    try testing.expectError(error.InvalidMessage, devlink.parseEswitchMsg(&.{ 29, 1 }));

    var b = ReplyBuilder.init(devlink.DEVLINK_CMD_ESWITCH_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_MODE, &nl.uint32Attr(1));
    try testing.expectError(error.InvalidMessage, devlink.parseEswitchMsg(b.bytes()));

    b = ReplyBuilder.init(devlink.DEVLINK_CMD_ESWITCH_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_INLINE_MODE, &.{});
    try testing.expectError(error.InvalidMessage, devlink.parseEswitchMsg(b.bytes()));

    b = ReplyBuilder.init(devlink.DEVLINK_CMD_ESWITCH_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_ENCAP_MODE, &nl.uint16Attr(1));
    try testing.expectError(error.InvalidMessage, devlink.parseEswitchMsg(b.bytes()));

    // An attribute header that claims more than the message holds.
    b = ReplyBuilder.init(devlink.DEVLINK_CMD_ESWITCH_GET);
    b.put(devlink.DEVLINK_ATTR_ESWITCH_MODE, &nl.uint16Attr(1));
    try testing.expectError(error.InvalidMessage, devlink.parseEswitchMsg(b.bytes()[0 .. b.len - 4]));
    // An attribute length below the size of its own header.
    try testing.expectError(error.InvalidMessage, devlink.parseEswitchMsg(&.{ 29, 1, 0, 0, 3, 0, 25, 0 }));
}

// =============================================================================
// Port replies
// =============================================================================

// The attributes every port in these tests has.
fn portCommon() ReplyBuilder {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_PORT_GET);
    b.put(devlink.DEVLINK_ATTR_PORT_INDEX, &nl.uint32Attr(131071));
    b.put(devlink.DEVLINK_ATTR_PORT_TYPE, &nl.uint16Attr(devlink.DEVLINK_PORT_TYPE_ETH));
    b.putString(devlink.DEVLINK_ATTR_PORT_NETDEV_NAME, "eth0");
    b.put(devlink.DEVLINK_ATTR_PORT_NETDEV_IFINDEX, &nl.uint32Attr(5));
    b.putString(devlink.DEVLINK_ATTR_PORT_IBDEV_NAME, "rdma0");
    return b;
}

fn putPortFn(b: *ReplyBuilder) void {
    const function = b.begin(devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED);
    b.put(devlink.DEVLINK_PORT_FUNCTION_ATTR_HW_ADDR, &.{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
    b.end(function);
}

fn putVf(b: *ReplyBuilder) void {
    b.put(devlink.DEVLINK_ATTR_PORT_FLAVOUR, &nl.uint16Attr(devlink.DEVLINK_PORT_FLAVOUR_PCI_VF));
    b.put(devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER, &nl.uint16Attr(0));
    b.put(devlink.DEVLINK_ATTR_PORT_PCI_VF_NUMBER, &nl.uint16Attr(4));
    putPortFn(b);
}

fn expectPortCommon(port: *const devlink.DevlinkPort) !void {
    try testing.expectEqualStrings("pci", port.getBusName());
    try testing.expectEqualStrings("0000:08:00.0", port.getDeviceName());
    try testing.expectEqual(@as(u32, 131071), port.port_index);
    try testing.expectEqual(devlink.DEVLINK_PORT_TYPE_ETH, port.port_type);
    try testing.expectEqualStrings("eth0", port.getNetdevName());
    try testing.expectEqual(@as(u32, 5), port.netdev_ifindex);
    try testing.expectEqualStrings("rdma0", port.getRdmaDeviceName());
}

test "parsePortMsg: physical flavour" {
    var b = portCommon();
    b.put(devlink.DEVLINK_ATTR_PORT_FLAVOUR, &nl.uint16Attr(devlink.DEVLINK_PORT_FLAVOUR_PHYSICAL));
    b.put(devlink.DEVLINK_ATTR_PORT_NUMBER, &nl.uint32Attr(1));
    const port = try devlink.parsePortMsg(b.bytes());

    try expectPortCommon(&port);
    try testing.expectEqual(devlink.DEVLINK_PORT_FLAVOUR_PHYSICAL, port.port_flavour);
    try testing.expectEqual(@as(?u32, 1), port.port_number);
    try testing.expect(port.function == null);
    try testing.expectEqual(@as(?u16, null), port.pf_number);
    try testing.expectEqual(@as(?u16, null), port.vf_number);
    try testing.expectEqual(@as(?u32, null), port.sf_number);
    try testing.expectEqual(@as(?u32, null), port.controller_number);
    try testing.expectEqual(@as(?bool, null), port.external);
}

test "parsePortMsg: PCI PF flavour" {
    var b = portCommon();
    b.put(devlink.DEVLINK_ATTR_PORT_FLAVOUR, &nl.uint16Attr(devlink.DEVLINK_PORT_FLAVOUR_PCI_PF));
    b.put(devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER, &nl.uint16Attr(1));
    const port = try devlink.parsePortMsg(b.bytes());

    try expectPortCommon(&port);
    try testing.expectEqual(devlink.DEVLINK_PORT_FLAVOUR_PCI_PF, port.port_flavour);
    try testing.expectEqual(@as(?u16, 1), port.pf_number);
    try testing.expect(port.function == null);
    try testing.expectEqual(@as(?u32, null), port.port_number);
    try testing.expectEqual(@as(?u16, null), port.vf_number);
    try testing.expectEqual(@as(?u32, null), port.sf_number);
    try testing.expectEqual(@as(?u32, null), port.controller_number);
    try testing.expectEqual(@as(?bool, null), port.external);
}

test "parsePortMsg: PCI VF flavour" {
    var b = portCommon();
    putVf(&b);
    const port = try devlink.parsePortMsg(b.bytes());

    try expectPortCommon(&port);
    try testing.expectEqual(devlink.DEVLINK_PORT_FLAVOUR_PCI_VF, port.port_flavour);
    try testing.expectEqual(@as(?u16, 0), port.pf_number);
    try testing.expectEqual(@as(?u16, 4), port.vf_number);
    const function = port.function.?;
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, function.getHwAddr());
    try testing.expectEqual(@as(u8, 0), function.state);
    try testing.expectEqual(@as(u8, 0), function.op_state);
    try testing.expect(function.caps == null);
    try testing.expectEqual(@as(?u32, null), port.port_number);
    try testing.expectEqual(@as(?u32, null), port.sf_number);
    try testing.expectEqual(@as(?u32, null), port.controller_number);
    try testing.expectEqual(@as(?bool, null), port.external);
}

test "parsePortMsg: PCI SF flavour" {
    var b = portCommon();
    b.put(devlink.DEVLINK_ATTR_PORT_FLAVOUR, &nl.uint16Attr(devlink.DEVLINK_PORT_FLAVOUR_PCI_SF));
    b.put(devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER, &nl.uint16Attr(0));
    b.put(devlink.DEVLINK_ATTR_PORT_PCI_SF_NUMBER, &nl.uint32Attr(123));
    putPortFn(&b);
    const port = try devlink.parsePortMsg(b.bytes());

    try expectPortCommon(&port);
    try testing.expectEqual(devlink.DEVLINK_PORT_FLAVOUR_PCI_SF, port.port_flavour);
    try testing.expectEqual(@as(?u16, 0), port.pf_number);
    try testing.expectEqual(@as(?u32, 123), port.sf_number);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, port.function.?.getHwAddr());
    try testing.expectEqual(@as(?u32, null), port.port_number);
    try testing.expectEqual(@as(?u16, null), port.vf_number);
    try testing.expectEqual(@as(?u32, null), port.controller_number);
    try testing.expectEqual(@as(?bool, null), port.external);
}

test "parsePortMsg: controller and external" {
    var b = portCommon();
    putVf(&b);
    b.put(devlink.DEVLINK_ATTR_PORT_CONTROLLER_NUMBER, &nl.uint32Attr(0));
    b.put(devlink.DEVLINK_ATTR_PORT_EXTERNAL, &.{0});
    var port = try devlink.parsePortMsg(b.bytes());
    try testing.expectEqual(@as(?u32, 0), port.controller_number);
    try testing.expectEqual(@as(?bool, false), port.external);

    b = portCommon();
    putVf(&b);
    b.put(devlink.DEVLINK_ATTR_PORT_CONTROLLER_NUMBER, &nl.uint32Attr(1));
    b.put(devlink.DEVLINK_ATTR_PORT_EXTERNAL, &.{1});
    port = try devlink.parsePortMsg(b.bytes());
    try testing.expectEqual(@as(?u32, 1), port.controller_number);
    try testing.expectEqual(@as(?bool, true), port.external);
}

test "parsePortMsg: function state and capabilities" {
    var b = portCommon();
    const function = b.begin(devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED);
    b.put(devlink.DEVLINK_PORT_FUNCTION_ATTR_HW_ADDR, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 });
    b.put(devlink.DEVLINK_PORT_FN_ATTR_STATE, &.{devlink.DEVLINK_PORT_FN_STATE_ACTIVE});
    b.put(devlink.DEVLINK_PORT_FN_ATTR_OPSTATE, &.{devlink.DEVLINK_PORT_FN_OPSTATE_ATTACHED});
    var caps: [8]u8 = undefined;
    caps[0..4].* = nl.uint32Attr(devlink.DEVLINK_PORT_FN_CAP_MIGRATABLE);
    caps[4..8].* = nl.uint32Attr(devlink.DEVLINK_PORT_FN_CAP_ROCE | devlink.DEVLINK_PORT_FN_CAP_MIGRATABLE);
    b.put(devlink.DEVLINK_PORT_FN_ATTR_CAPS, &caps);
    // DEVLINK_PORT_FN_ATTR_MAX_IO_EQS, which this library does not decode.
    b.put(6, &nl.uint32Attr(32));
    b.end(function);
    const port = try devlink.parsePortMsg(b.bytes());

    const f = port.function.?;
    try testing.expectEqual(@as(usize, 20), f.getHwAddr().len);
    try testing.expectEqual(@as(u8, 20), f.getHwAddr()[19]);
    try testing.expectEqual(devlink.DEVLINK_PORT_FN_STATE_ACTIVE, f.state);
    try testing.expectEqual(devlink.DEVLINK_PORT_FN_OPSTATE_ATTACHED, f.op_state);
    const c = f.caps.?;
    try testing.expectEqual(@as(u32, 2), c.value);
    try testing.expectEqual(@as(u32, 3), c.selector);
    try testing.expect(!c.enabled(devlink.DEVLINK_PORT_FN_CAP_ROCE));
    try testing.expect(c.enabled(devlink.DEVLINK_PORT_FN_CAP_MIGRATABLE));
    // Not selected, so not reported.
    try testing.expect(!c.enabled(devlink.DEVLINK_PORT_FN_CAP_IPSEC_CRYPTO));

    // An empty function nest still marks the port as having a function.
    b = portCommon();
    b.end(b.begin(devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED));
    const bare = try devlink.parsePortMsg(b.bytes());
    try testing.expectEqual(@as(usize, 0), bare.function.?.getHwAddr().len);
}

test "parsePortMsg: a port with no netdev" {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_PORT_GET);
    b.put(devlink.DEVLINK_ATTR_PORT_INDEX, &nl.uint32Attr(0));
    b.put(devlink.DEVLINK_ATTR_PORT_TYPE, &nl.uint16Attr(devlink.DEVLINK_PORT_TYPE_NOTSET));
    const port = try devlink.parsePortMsg(b.bytes());
    try testing.expectEqual(@as(u32, 0), port.port_index);
    try testing.expectEqualStrings("", port.getNetdevName());
    try testing.expectEqualStrings("", port.getRdmaDeviceName());
    try testing.expectEqual(@as(u32, 0), port.netdev_ifindex);
}

test "parsePortMsg rejects malformed messages" {
    try testing.expectError(error.InvalidMessage, devlink.parsePortMsg(&.{ 5, 1, 0 }));

    const Bad = struct { type_: u16, data: []const u8 };
    const bad = [_]Bad{
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_INDEX, .data = &.{ 1, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_TYPE, .data = &.{1} },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_TYPE, .data = &.{ 1, 0, 0, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_NETDEV_IFINDEX, .data = &.{} },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FLAVOUR, .data = &.{ 0, 0, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_NUMBER, .data = &.{ 0, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_PCI_PF_NUMBER, .data = &.{0} },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_PCI_VF_NUMBER, .data = &.{ 0, 0, 0, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_PCI_SF_NUMBER, .data = &.{ 0, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_CONTROLLER_NUMBER, .data = &.{0} },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_EXTERNAL, .data = &.{} },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_EXTERNAL, .data = &.{ 1, 0 } },
        // An interface name of IFNAMSIZ bytes without a terminator.
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_NETDEV_NAME, .data = "0123456789abcdef" },
        // Function attributes cut short.
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FUNCTION, .data = &.{ 10, 0, 1, 0, 1, 2 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FUNCTION, .data = &.{ 6, 0, 2, 0, 1, 0, 0, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FUNCTION, .data = &.{ 4, 0, 3, 0 } },
        .{ .type_ = devlink.DEVLINK_ATTR_PORT_FUNCTION, .data = &.{ 8, 0, 4, 0, 1, 0, 0, 0 } },
    };
    for (bad) |case| {
        var b = portCommon();
        b.put(case.type_, case.data);
        try testing.expectError(error.InvalidMessage, devlink.parsePortMsg(b.bytes()));
    }

    // A hardware address longer than any the kernel has.
    var b = portCommon();
    const function = b.begin(devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED);
    const addr: [devlink.max_hw_addr_len + 1]u8 = @splat(0xaa);
    b.put(devlink.DEVLINK_PORT_FUNCTION_ATTR_HW_ADDR, &addr);
    b.end(function);
    try testing.expectError(error.InvalidMessage, devlink.parsePortMsg(b.bytes()));

    b = portCommon();
    const full = b.begin(devlink.DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED);
    b.put(devlink.DEVLINK_PORT_FUNCTION_ATTR_HW_ADDR, addr[0..devlink.max_hw_addr_len]);
    b.end(full);
    const port = try devlink.parsePortMsg(b.bytes());
    try testing.expectEqual(devlink.max_hw_addr_len, port.function.?.getHwAddr().len);
}

test "parsePortMsg survives every truncation" {
    var b = portCommon();
    putVf(&b);
    b.put(devlink.DEVLINK_ATTR_PORT_CONTROLLER_NUMBER, &nl.uint32Attr(1));
    const msg = b.bytes();
    var whole: usize = 0;
    for (0..msg.len) |n| {
        if (devlink.parsePortMsg(msg[0..n])) |port| {
            // A cut at an attribute boundary leaves a shorter, whole message.
            whole += 1;
            try testing.expectEqual(@as(?u32, null), port.controller_number);
            try testing.expect(port.port_index == 0 or port.port_index == 131071);
        } else |err| try testing.expectEqual(error.InvalidMessage, err);
    }
    try testing.expect(whole >= 12);
    try testing.expect(whole < msg.len / 2);
    const port = try devlink.parsePortMsg(msg);
    try testing.expectEqual(@as(?u32, 1), port.controller_number);
}

// =============================================================================
// Device information replies
// =============================================================================

// A DEVLINK_CMD_INFO_GET reply captured from a device driven by "ice".
const info_fixture = [_]u8{
    51,  1,   0,   0,   8,   0,   1,   0,   112, 99,  105, 0,   17,  0,   2,   0,   48,
    48,  48,  48,  58,  56,  52,  58,  48,  48,  46,  48,  0,   0,   0,   0,   8,   0,
    98,  0,   105, 99,  101, 0,   28,  0,   99,  0,   51,  48,  45,  56,  57,  45,  97,
    51,  45,  102, 102, 45,  102, 102, 45,  99,  97,  45,  48,  53,  45,  54,  56,  0,
    36,  0,   100, 0,   13,  0,   103, 0,   98,  111, 97,  114, 100, 46,  105, 100, 0,
    0,   0,   0,   15,  0,   104, 0,   75,  56,  53,  53,  56,  53,  45,  48,  48,  48,
    0,   0,   28,  0,   101, 0,   12,  0,   103, 0,   102, 119, 46,  109, 103, 109, 116,
    0,   10,  0,   104, 0,   53,  46,  52,  46,  53,  0,   0,   0,   28,  0,   101, 0,
    16,  0,   103, 0,   102, 119, 46,  109, 103, 109, 116, 46,  97,  112, 105, 0,   8,
    0,   104, 0,   49,  46,  55,  0,   40,  0,   101, 0,   18,  0,   103, 0,   102, 119,
    46,  109, 103, 109, 116, 46,  98,  117, 105, 108, 100, 0,   0,   0,   15,  0,   104,
    0,   48,  120, 51,  57,  49,  102, 55,  54,  52,  48,  0,   0,   32,  0,   101, 0,
    12,  0,   103, 0,   102, 119, 46,  117, 110, 100, 105, 0,   13,  0,   104, 0,   49,
    46,  50,  56,  57,  56,  46,  48,  0,   0,   0,   0,   32,  0,   101, 0,   16,  0,
    103, 0,   102, 119, 46,  112, 115, 105, 100, 46,  97,  112, 105, 0,   9,   0,   104,
    0,   50,  46,  52,  50,  0,   0,   0,   0,   40,  0,   101, 0,   17,  0,   103, 0,
    102, 119, 46,  98,  117, 110, 100, 108, 101, 95,  105, 100, 0,   0,   0,   0,   15,
    0,   104, 0,   48,  120, 56,  48,  48,  48,  55,  48,  54,  98,  0,   0,   48,  0,
    101, 0,   16,  0,   103, 0,   102, 119, 46,  97,  112, 112, 46,  110, 97,  109, 101,
    0,   27,  0,   104, 0,   73,  67,  69,  32,  79,  83,  32,  68,  101, 102, 97,  117,
    108, 116, 32,  80,  97,  99,  107, 97,  103, 101, 0,   0,   32,  0,   101, 0,   11,
    0,   103, 0,   102, 119, 46,  97,  112, 112, 0,   0,   13,  0,   104, 0,   49,  46,
    51,  46,  50,  52,  46,  48,  0,   0,   0,   0,   44,  0,   101, 0,   21,  0,   103,
    0,   102, 119, 46,  97,  112, 112, 46,  98,  117, 110, 100, 108, 101, 95,  105, 100,
    0,   0,   0,   0,   15,  0,   104, 0,   48,  120, 99,  48,  48,  48,  48,  48,  48,
    49,  0,   0,   44,  0,   101, 0,   15,  0,   103, 0,   102, 119, 46,  110, 101, 116,
    108, 105, 115, 116, 0,   0,   21,  0,   104, 0,   50,  46,  52,  48,  46,  50,  48,
    48,  48,  45,  51,  46,  49,  54,  46,  48,  0,   0,   0,   0,   44,  0,   101, 0,
    21,  0,   103, 0,   102, 119, 46,  110, 101, 116, 108, 105, 115, 116, 46,  98,  117,
    105, 108, 100, 0,   0,   0,   0,   15,  0,   104, 0,   48,  120, 54,  55,  54,  97,
    52,  56,  57,  100, 0,   0,
};

const InfoPair = struct { key: []const u8, value: []const u8, kind: devlink.DevlinkInfoKind };

// What info_fixture holds, in the order it holds it.
const info_fixture_entries = [_]InfoPair{
    .{ .key = "driver", .value = "ice", .kind = .driver },
    .{ .key = "serialNumber", .value = "30-89-a3-ff-ff-ca-05-68", .kind = .serial_number },
    .{ .key = "board.id", .value = "K85585-000", .kind = .fixed },
    .{ .key = "fw.mgmt", .value = "5.4.5", .kind = .running },
    .{ .key = "fw.mgmt.api", .value = "1.7", .kind = .running },
    .{ .key = "fw.mgmt.build", .value = "0x391f7640", .kind = .running },
    .{ .key = "fw.undi", .value = "1.2898.0", .kind = .running },
    .{ .key = "fw.psid.api", .value = "2.42", .kind = .running },
    .{ .key = "fw.bundle_id", .value = "0x8000706b", .kind = .running },
    .{ .key = "fw.app.name", .value = "ICE OS Default Package", .kind = .running },
    .{ .key = "fw.app", .value = "1.3.24.0", .kind = .running },
    .{ .key = "fw.app.bundle_id", .value = "0xc0000001", .kind = .running },
    .{ .key = "fw.netlist", .value = "2.40.2000-3.16.0", .kind = .running },
    .{ .key = "fw.netlist.build", .value = "0x676a489d", .kind = .running },
};

test "parseInfoMsg decodes a captured reply" {
    if (native_endian != .little) return error.SkipZigTest;
    const allocator = testing.allocator;

    var map = try devlink.parseInfoMsg(allocator, &info_fixture);
    defer map.deinit(allocator);

    try testing.expectEqual(info_fixture_entries.len, map.entries.len);
    for (info_fixture_entries, map.entries) |want, got| {
        try testing.expectEqualStrings(want.key, got.key);
        try testing.expectEqualStrings(want.value, got.value);
        try testing.expectEqual(want.kind, got.kind);
        try testing.expectEqualStrings(want.value, map.get(want.key).?);
        try testing.expectEqualStrings(want.value, map.getKind(want.kind, want.key).?);
    }
    try testing.expectEqual(@as(?[]const u8, null), map.get("fw.roms"));
    try testing.expectEqual(@as(?[]const u8, null), map.getKind(.stored, "fw.mgmt"));
    // The map holds its own copy of every string.
    for (map.entries) |entry| {
        for ([_][]const u8{ entry.key, entry.value }) |text| {
            try testing.expect(@intFromPtr(text.ptr) >= @intFromPtr(map.text.ptr));
            try testing.expect(@intFromPtr(text.ptr) + text.len <= @intFromPtr(map.text.ptr) + map.text.len);
        }
    }
}

test "DevlinkDeviceInfo picks the well-known fields" {
    if (native_endian != .little) return error.SkipZigTest;
    const allocator = testing.allocator;

    var info = devlink.DevlinkDeviceInfo.fromMap(try devlink.parseInfoMsg(allocator, &info_fixture));
    defer info.deinit(allocator);

    try testing.expectEqualStrings("ice", info.driver);
    try testing.expectEqualStrings("30-89-a3-ff-ff-ca-05-68", info.serial_number);
    try testing.expectEqualStrings("K85585-000", info.board_id);
    try testing.expectEqualStrings("1.3.24.0", info.fw_app);
    try testing.expectEqualStrings("0xc0000001", info.fw_app_bundle_id);
    try testing.expectEqualStrings("ICE OS Default Package", info.fw_app_name);
    try testing.expectEqualStrings("0x8000706b", info.fw_bundle_id);
    try testing.expectEqualStrings("5.4.5", info.fw_mgmt);
    try testing.expectEqualStrings("1.7", info.fw_mgmt_api);
    try testing.expectEqualStrings("0x391f7640", info.fw_mgmt_build);
    try testing.expectEqualStrings("2.40.2000-3.16.0", info.fw_netlist);
    try testing.expectEqualStrings("0x676a489d", info.fw_netlist_build);
    try testing.expectEqualStrings("2.42", info.fw_psid_api);
    try testing.expectEqualStrings("1.2898.0", info.fw_undi);
    try testing.expectEqual(@as(usize, 14), info.map.entries.len);
}

fn putVersion(b: *ReplyBuilder, attr_type: u16, name: ?[]const u8, value: ?[]const u8) void {
    const nest = b.begin(attr_type | nl.NLA_F_NESTED);
    if (name) |n| b.putString(devlink.DEVLINK_ATTR_INFO_VERSION_NAME, n);
    if (value) |v| b.putString(devlink.DEVLINK_ATTR_INFO_VERSION_VALUE, v);
    b.end(nest);
}

test "parseInfoMsg keeps running and stored versions apart" {
    const allocator = testing.allocator;

    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_INFO_GET);
    b.putString(devlink.DEVLINK_ATTR_INFO_DRIVER_NAME, "netdevsim");
    putVersion(&b, devlink.DEVLINK_ATTR_INFO_VERSION_RUNNING, "fw.mgmt", "10.20.30");
    putVersion(&b, devlink.DEVLINK_ATTR_INFO_VERSION_STORED, "fw.mgmt", "10.20.31");
    putVersion(&b, devlink.DEVLINK_ATTR_INFO_VERSION_FIXED, "board.id", "  rev A \n");

    var info = devlink.DevlinkDeviceInfo.fromMap(try devlink.parseInfoMsg(allocator, b.bytes()));
    defer info.deinit(allocator);
    const map = &info.map;

    try testing.expectEqual(@as(usize, 4), map.entries.len);
    try testing.expectEqualStrings("10.20.30", map.getKind(.running, "fw.mgmt").?);
    try testing.expectEqualStrings("10.20.31", map.getKind(.stored, "fw.mgmt").?);
    // Without a kind, the entry sent last wins.
    try testing.expectEqualStrings("10.20.31", map.get("fw.mgmt").?);
    try testing.expectEqualStrings("10.20.31", info.fw_mgmt);
    // Surrounding white space is dropped.
    try testing.expectEqualStrings("rev A", info.board_id);
    try testing.expectEqualStrings("netdevsim", info.driver);
    try testing.expectEqualStrings("", info.serial_number);
    try testing.expectEqual(@as(?[]const u8, null), map.get("serialNumber"));
    try testing.expectEqual(@as(?[]const u8, null), map.getKind(.fixed, "fw.mgmt"));
}

test "parseInfoMsg rejects malformed messages" {
    const allocator = testing.allocator;

    try testing.expectError(error.InvalidMessage, devlink.parseInfoMsg(allocator, &.{}));
    try testing.expectError(error.InvalidMessage, devlink.parseInfoMsg(allocator, &.{ 51, 1, 0, 0 }));

    // A reply that names the device but says nothing about it.
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_INFO_GET);
    try testing.expectError(error.InvalidMessage, devlink.parseInfoMsg(allocator, b.bytes()));

    // A version without a name, with an empty name, or without a value.
    const Version = struct { name: ?[]const u8, value: ?[]const u8 };
    for ([_]Version{
        .{ .name = null, .value = "1" },
        .{ .name = "", .value = "1" },
        .{ .name = "fw", .value = null },
        .{ .name = null, .value = null },
    }) |version| {
        b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_INFO_GET);
        b.putString(devlink.DEVLINK_ATTR_INFO_DRIVER_NAME, "ice");
        putVersion(&b, devlink.DEVLINK_ATTR_INFO_VERSION_RUNNING, version.name, version.value);
        try testing.expectError(error.InvalidMessage, devlink.parseInfoMsg(allocator, b.bytes()));
    }

    // A version nest cut short inside.
    b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_INFO_GET);
    b.put(devlink.DEVLINK_ATTR_INFO_VERSION_STORED, &.{ 12, 0, 103, 0, 'f', 'w' });
    try testing.expectError(error.InvalidMessage, devlink.parseInfoMsg(allocator, b.bytes()));
}

test "parseInfoMsg accepts an empty version value" {
    const allocator = testing.allocator;
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_INFO_GET);
    putVersion(&b, devlink.DEVLINK_ATTR_INFO_VERSION_RUNNING, "fw", "");
    var map = try devlink.parseInfoMsg(allocator, b.bytes());
    defer map.deinit(allocator);
    try testing.expectEqualStrings("", map.get("fw").?);
}

test "parseInfoMsg survives every truncation and allocation failure" {
    if (native_endian != .little) return error.SkipZigTest;
    const allocator = testing.allocator;
    for (0..info_fixture.len) |n| {
        if (devlink.parseInfoMsg(allocator, info_fixture[0..n])) |map_const| {
            var map = map_const;
            map.deinit(allocator);
        } else |err| try testing.expectEqual(error.InvalidMessage, err);
    }

    const Run = struct {
        fn run(a: std.mem.Allocator) !void {
            var map = try devlink.parseInfoMsg(a, &info_fixture);
            map.deinit(a);
        }
    };
    try testing.checkAllAllocationFailures(allocator, Run.run, .{});
}

// =============================================================================
// Resource replies
// =============================================================================

const ResourceSpec = struct {
    name: []const u8,
    id: u64,
    size: u64,
    size_new: ?u64 = null,
    occ: ?u64 = null,
    size_valid: ?bool = true,
    min: u64 = 0,
    max: u64 = std.math.maxInt(u64),
    gran: u64 = 1,
    unit: u8 = devlink.DEVLINK_RESOURCE_UNIT_ENTRY,
    children: []const ResourceSpec = &.{},
    // An attribute type to leave out, to build a broken resource.
    omit: ?u16 = null,
};

// One resource nest in the order the kernel writes it.
fn putResource(b: *ReplyBuilder, spec: ResourceSpec) void {
    const nest = b.begin(devlink.DEVLINK_ATTR_RESOURCE | nl.NLA_F_NESTED);
    const omit = spec.omit orelse 0;
    if (omit != devlink.DEVLINK_ATTR_RESOURCE_NAME) b.putString(devlink.DEVLINK_ATTR_RESOURCE_NAME, spec.name);
    if (omit != devlink.DEVLINK_ATTR_RESOURCE_SIZE) b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE, spec.size);
    if (omit != devlink.DEVLINK_ATTR_RESOURCE_ID) b.putU64(devlink.DEVLINK_ATTR_RESOURCE_ID, spec.id);
    if (spec.size_new) |v| b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE_NEW, v);
    if (spec.occ) |v| b.putU64(devlink.DEVLINK_ATTR_RESOURCE_OCC, v);
    if (omit != devlink.DEVLINK_ATTR_RESOURCE_SIZE_GRAN) b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE_GRAN, spec.gran);
    if (omit != devlink.DEVLINK_ATTR_RESOURCE_SIZE_MAX) b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE_MAX, spec.max);
    if (omit != devlink.DEVLINK_ATTR_RESOURCE_SIZE_MIN) b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE_MIN, spec.min);
    if (omit != devlink.DEVLINK_ATTR_RESOURCE_UNIT) b.put(devlink.DEVLINK_ATTR_RESOURCE_UNIT, &.{spec.unit});
    if (spec.size_valid) |v| b.put(devlink.DEVLINK_ATTR_RESOURCE_SIZE_VALID, &.{@intFromBool(v)});
    if (spec.children.len != 0) {
        const list = b.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED);
        for (spec.children) |child| putResource(b, child);
        b.end(list);
    }
    b.end(nest);
}

fn resourceReply(specs: []const ResourceSpec) ReplyBuilder {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    const list = b.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED);
    for (specs) |spec| putResource(&b, spec);
    b.end(list);
    return b;
}

const resource_tree = [_]ResourceSpec{
    .{
        .name = "IPv4",
        .id = 1,
        .size = 100,
        .children = &.{
            .{ .name = "fib", .id = 2, .size = 60, .occ = 7, .min = 1, .max = 1000, .gran = 4 },
            .{ .name = "fib-rules", .id = 3, .size = 40, .size_new = 50, .occ = 0, .size_valid = false, .children = &.{
                .{ .name = "leaf", .id = 9, .size = 1, .unit = 3, .size_valid = null },
            } },
        },
    },
    .{ .name = "nexthops", .id = 8, .size = 5, .occ = 2 },
};

test "parseResourcesMsgs decodes a nested tree" {
    const b = resourceReply(&resource_tree);
    var res = try devlink.parseResourcesMsgs(testing.allocator, &.{b.bytes()});
    defer res.deinit();

    try testing.expectEqualStrings("pci", res.bus);
    try testing.expectEqualStrings("0000:08:00.0", res.device);
    try testing.expectEqual(@as(usize, 2), res.resources.len);

    const ipv4 = &res.resources[0];
    try testing.expectEqualStrings("IPv4", ipv4.name);
    try testing.expectEqual(@as(u64, 1), ipv4.id);
    try testing.expectEqual(@as(u64, 100), ipv4.size);
    try testing.expectEqual(@as(u64, 100), ipv4.size_new);
    try testing.expect(!ipv4.pending_change);
    try testing.expectEqual(@as(u64, 0), ipv4.size_min);
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), ipv4.size_max);
    try testing.expectEqual(@as(u64, 1), ipv4.size_granularity);
    try testing.expectEqual(devlink.DEVLINK_RESOURCE_UNIT_ENTRY, ipv4.unit);
    try testing.expect(ipv4.size_valid);
    try testing.expect(!ipv4.occ_valid);
    try testing.expectEqual(@as(u64, 0), ipv4.occ_size);
    try testing.expect(ipv4.parent == null);
    try testing.expectEqual(@as(usize, 2), ipv4.children.len);

    const fib = &ipv4.children[0];
    try testing.expectEqualStrings("fib", fib.name);
    try testing.expectEqual(@as(u64, 2), fib.id);
    try testing.expectEqual(@as(u64, 60), fib.size);
    try testing.expectEqual(@as(u64, 1), fib.size_min);
    try testing.expectEqual(@as(u64, 1000), fib.size_max);
    try testing.expectEqual(@as(u64, 4), fib.size_granularity);
    try testing.expect(fib.occ_valid);
    try testing.expectEqual(@as(u64, 7), fib.occ_size);
    try testing.expectEqual(@as(?*const devlink.DevlinkResource, ipv4), fib.parent);
    try testing.expectEqual(@as(usize, 0), fib.children.len);

    const rules = &ipv4.children[1];
    try testing.expectEqualStrings("fib-rules", rules.name);
    try testing.expectEqual(@as(u64, 40), rules.size);
    try testing.expectEqual(@as(u64, 50), rules.size_new);
    try testing.expect(rules.pending_change);
    try testing.expect(!rules.size_valid);
    // An occupancy of zero is still a reported occupancy.
    try testing.expect(rules.occ_valid);
    try testing.expectEqual(@as(u64, 0), rules.occ_size);
    try testing.expectEqual(@as(?*const devlink.DevlinkResource, ipv4), rules.parent);

    const leaf = &rules.children[0];
    try testing.expectEqualStrings("leaf", leaf.name);
    try testing.expectEqual(@as(u8, 3), leaf.unit);
    try testing.expect(!leaf.size_valid);
    try testing.expectEqual(@as(?*const devlink.DevlinkResource, rules), leaf.parent);
    try testing.expectEqualStrings("IPv4", leaf.parent.?.parent.?.name);

    const nexthops = res.find("nexthops").?;
    try testing.expectEqual(@as(u64, 8), nexthops.id);
    try testing.expectEqual(@as(u64, 2), nexthops.occ_size);
    try testing.expect(nexthops.parent == null);
    try testing.expectEqual(@as(?*const devlink.DevlinkResource, null), res.find("fib"));
    try testing.expectEqual(@as(?*const devlink.DevlinkResource, fib), devlink.findResource(res.find("IPv4").?.children, "fib"));
}

test "parseResourcesMsgs joins a reply split over several messages" {
    const first = resourceReply(resource_tree[0..1]);
    const second = resourceReply(resource_tree[1..2]);
    const third = resourceReply(&.{ .{ .name = "IPv6", .id = 4, .size = 9 }, .{ .name = "kvd", .id = 5, .size = 10 } });
    var res = try devlink.parseResourcesMsgs(testing.allocator, &.{ first.bytes(), second.bytes(), third.bytes() });
    defer res.deinit();

    try testing.expectEqual(@as(usize, 4), res.resources.len);
    try testing.expectEqualStrings("IPv4", res.resources[0].name);
    try testing.expectEqualStrings("nexthops", res.resources[1].name);
    try testing.expectEqualStrings("IPv6", res.resources[2].name);
    try testing.expectEqualStrings("kvd", res.resources[3].name);
    for (res.resources) |*r| try testing.expect(r.parent == null);
    // Children still point at their parent in the joined top level.
    try testing.expectEqual(@as(?*const devlink.DevlinkResource, &res.resources[0]), res.resources[0].children[1].parent);

    // Every message must be about the same device.
    var other = ReplyBuilder.init(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    other.putString(devlink.DEVLINK_ATTR_BUS_NAME, "pci");
    other.putString(devlink.DEVLINK_ATTR_DEV_NAME, "0000:09:00.0");
    other.end(other.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED));
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(testing.allocator, &.{ first.bytes(), other.bytes() }));
}

test "parseResourcesMsgs accepts an empty list" {
    const b = resourceReply(&.{});
    var res = try devlink.parseResourcesMsgs(testing.allocator, &.{b.bytes()});
    defer res.deinit();
    try testing.expectEqual(@as(usize, 0), res.resources.len);
    try testing.expectEqualStrings("pci", res.bus);
}

test "parseResourcesMsgs rejects malformed messages" {
    const allocator = testing.allocator;

    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{}));
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{&.{ 36, 1, 0 }}));

    // No resource list.
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{b.bytes()}));

    // No device name, no bus name.
    b = ReplyBuilder.init(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    b.putString(devlink.DEVLINK_ATTR_BUS_NAME, "pci");
    b.end(b.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED));
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{b.bytes()}));
    b = ReplyBuilder.init(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    b.putString(devlink.DEVLINK_ATTR_DEV_NAME, "x");
    b.end(b.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED));
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{b.bytes()}));

    // Each attribute the kernel always sends, missing at the top level and in
    // a child.
    for ([_]u16{
        devlink.DEVLINK_ATTR_RESOURCE_NAME,
        devlink.DEVLINK_ATTR_RESOURCE_ID,
        devlink.DEVLINK_ATTR_RESOURCE_SIZE,
        devlink.DEVLINK_ATTR_RESOURCE_SIZE_GRAN,
        devlink.DEVLINK_ATTR_RESOURCE_SIZE_MIN,
        devlink.DEVLINK_ATTR_RESOURCE_SIZE_MAX,
        devlink.DEVLINK_ATTR_RESOURCE_UNIT,
    }) |omit| {
        b = resourceReply(&.{.{ .name = "a", .id = 1, .size = 1, .omit = omit }});
        try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{b.bytes()}));
        b = resourceReply(&.{.{ .name = "a", .id = 1, .size = 1, .children = &.{
            .{ .name = "ok", .id = 2, .size = 1 },
            .{ .name = "b", .id = 3, .size = 1, .omit = omit },
        } }});
        try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{b.bytes()}));
    }

    // A size of the wrong width.
    b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    const list = b.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED);
    const nest = b.begin(devlink.DEVLINK_ATTR_RESOURCE | nl.NLA_F_NESTED);
    b.putString(devlink.DEVLINK_ATTR_RESOURCE_NAME, "a");
    b.put(devlink.DEVLINK_ATTR_RESOURCE_SIZE, &nl.uint32Attr(1));
    b.end(nest);
    b.end(list);
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{b.bytes()}));
}

// A chain of `depth` resources, each the only child of the one before.
fn resourceChain(depth: usize) ReplyBuilder {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    var open: [2 * (devlink.max_resource_depth + 1)]usize = undefined;
    for (0..depth) |i| {
        open[2 * i] = b.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED);
        open[2 * i + 1] = b.begin(devlink.DEVLINK_ATTR_RESOURCE | nl.NLA_F_NESTED);
        b.putString(devlink.DEVLINK_ATTR_RESOURCE_NAME, "n");
        b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE, i);
        b.putU64(devlink.DEVLINK_ATTR_RESOURCE_ID, i);
        b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE_GRAN, 1);
        b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE_MAX, 1);
        b.putU64(devlink.DEVLINK_ATTR_RESOURCE_SIZE_MIN, 1);
        b.put(devlink.DEVLINK_ATTR_RESOURCE_UNIT, &.{0});
    }
    var i = 2 * depth;
    while (i > 0) {
        i -= 1;
        b.end(open[i]);
    }
    return b;
}

test "parseResourcesMsgs rejects a second resource list in one message" {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_RESOURCE_DUMP);
    for (0..2) |_| {
        const list = b.begin(devlink.DEVLINK_ATTR_RESOURCE_LIST | nl.NLA_F_NESTED);
        putResource(&b, .{ .name = "a", .id = 1, .size = 1 });
        b.end(list);
    }
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(testing.allocator, &.{b.bytes()}));
}

test "parseResourcesMsgs bounds the nesting depth" {
    const allocator = testing.allocator;

    const deepest = resourceChain(devlink.max_resource_depth);
    var res = try devlink.parseResourcesMsgs(allocator, &.{deepest.bytes()});
    defer res.deinit();
    var node = &res.resources[0];
    var levels: usize = 1;
    while (node.children.len != 0) : (levels += 1) {
        try testing.expectEqual(@as(?*const devlink.DevlinkResource, node), node.children[0].parent);
        node = &node.children[0];
    }
    try testing.expectEqual(devlink.max_resource_depth, levels);
    try testing.expectEqual(@as(u64, devlink.max_resource_depth - 1), node.id);

    const too_deep = resourceChain(devlink.max_resource_depth + 1);
    try testing.expectError(error.InvalidMessage, devlink.parseResourcesMsgs(allocator, &.{too_deep.bytes()}));
}

test "parseResourcesMsgs survives every truncation and allocation failure" {
    const allocator = testing.allocator;
    const b = resourceReply(&resource_tree);
    const msg = b.bytes();
    for (0..msg.len) |n| {
        if (devlink.parseResourcesMsgs(allocator, &.{msg[0..n]})) |res_const| {
            var res = res_const;
            res.deinit();
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(error.InvalidMessage, err);
    }

    const Run = struct {
        fn run(a: std.mem.Allocator, data: []const u8) !void {
            var res = try devlink.parseResourcesMsgs(a, &.{ data, data });
            res.deinit();
        }
    };
    try testing.checkAllAllocationFailures(allocator, Run.run, .{msg});
}

// =============================================================================
// Parameter replies
// =============================================================================

const ValueSpec = struct {
    cmode: ?u8,
    // Null leaves the data attribute out.
    data: ?[]const u8,
};

fn paramReply(name: ?[]const u8, generic: bool, param_type: ?[]const u8, values: ?[]const ValueSpec) ReplyBuilder {
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_PARAM_GET);
    const param = b.begin(devlink.DEVLINK_ATTR_PARAM | nl.NLA_F_NESTED);
    if (name) |n| b.putString(devlink.DEVLINK_ATTR_PARAM_NAME, n);
    if (generic) b.put(devlink.DEVLINK_ATTR_PARAM_GENERIC, &.{});
    if (param_type) |t| b.put(devlink.DEVLINK_ATTR_PARAM_TYPE, t);
    if (values) |list| {
        const values_list = b.begin(devlink.DEVLINK_ATTR_PARAM_VALUES_LIST | nl.NLA_F_NESTED);
        for (list) |spec| {
            const value = b.begin(devlink.DEVLINK_ATTR_PARAM_VALUE | nl.NLA_F_NESTED);
            if (spec.data) |data| b.put(devlink.DEVLINK_ATTR_PARAM_VALUE_DATA, data);
            if (spec.cmode) |cmode| b.put(devlink.DEVLINK_ATTR_PARAM_VALUE_CMODE, &.{cmode});
            b.end(value);
        }
        b.end(values_list);
    }
    b.end(param);
    return b;
}

test "parseParamMsg decodes a generic u32 parameter" {
    const b = paramReply("max_macs", true, &.{devlink.DEVLINK_PARAM_TYPE_U32}, &.{
        .{ .cmode = devlink.DEVLINK_PARAM_CMODE_DRIVERINIT, .data = &nl.uint32Attr(32) },
    });
    const param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqualStrings("max_macs", param.getName());
    try testing.expect(param.is_generic);
    try testing.expectEqual(devlink.DEVLINK_PARAM_TYPE_U32, param.type_);
    try testing.expectEqual(@as(usize, 1), param.getValues().len);
    try testing.expectEqual(devlink.DEVLINK_PARAM_CMODE_DRIVERINIT, param.getValues()[0].cmode);
    try testing.expectEqual(@as(u32, 32), param.getValues()[0].data.u32);
    try testing.expectEqual(@as(u32, 32), param.valueFor(devlink.DEVLINK_PARAM_CMODE_DRIVERINIT).?.u32);
    try testing.expect(param.valueFor(devlink.DEVLINK_PARAM_CMODE_RUNTIME) == null);
}

test "parseParamMsg keeps one value per configuration mode" {
    const b = paramReply("fw_load_policy", true, &.{devlink.DEVLINK_PARAM_TYPE_U8}, &.{
        .{ .cmode = devlink.DEVLINK_PARAM_CMODE_RUNTIME, .data = &.{1} },
        .{ .cmode = devlink.DEVLINK_PARAM_CMODE_DRIVERINIT, .data = &.{2} },
        .{ .cmode = devlink.DEVLINK_PARAM_CMODE_PERMANENT, .data = &.{3} },
    });
    const param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(@as(usize, 3), param.getValues().len);
    try testing.expectEqual(@as(u8, 1), param.valueFor(devlink.DEVLINK_PARAM_CMODE_RUNTIME).?.u8);
    try testing.expectEqual(@as(u8, 2), param.valueFor(devlink.DEVLINK_PARAM_CMODE_DRIVERINIT).?.u8);
    try testing.expectEqual(@as(u8, 3), param.valueFor(devlink.DEVLINK_PARAM_CMODE_PERMANENT).?.u8);
    try testing.expectEqual(devlink.DEVLINK_PARAM_CMODE_PERMANENT, param.getValues()[2].cmode);
}

test "parseParamMsg decodes every value type" {
    var b = paramReply("p", false, &.{devlink.DEVLINK_PARAM_TYPE_U16}, &.{.{ .cmode = 0, .data = &nl.uint16Attr(0xbeef) }});
    var param = try devlink.parseParamMsg(b.bytes());
    try testing.expect(!param.is_generic);
    try testing.expectEqual(@as(u16, 0xbeef), param.getValues()[0].data.u16);

    b = paramReply("p", false, &.{devlink.DEVLINK_PARAM_TYPE_U64}, &.{.{ .cmode = 0, .data = &u64Bytes(0x1122334455667788) }});
    param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(@as(u64, 0x1122334455667788), param.getValues()[0].data.u64);

    b = paramReply("p", false, &.{devlink.DEVLINK_PARAM_TYPE_STRING}, &.{
        .{ .cmode = 2, .data = "disk\x00" },
        .{ .cmode = 0, .data = "\x00" },
    });
    param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqualStrings("disk", param.valueFor(2).?.string.get());
    try testing.expectEqualStrings("", param.valueFor(0).?.string.get());

    // A boolean is a flag: there when true, left out when false.
    b = paramReply("test1", false, &.{devlink.DEVLINK_PARAM_TYPE_BOOL}, &.{
        .{ .cmode = 0, .data = &.{} },
        .{ .cmode = 1, .data = null },
    });
    param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(true, param.valueFor(0).?.bool);
    try testing.expectEqual(false, param.valueFor(1).?.bool);

    // A type from a newer kernel: the modes are kept, the data is not.
    b = paramReply("p", false, &.{11}, &.{.{ .cmode = 1, .data = &.{ 1, 2, 3 } }});
    param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(@as(u8, 11), param.type_);
    try testing.expectEqual(devlink.DevlinkParamData.unknown, param.valueFor(1).?);
}

test "parseParamMsg handles missing and surplus values" {
    // No value list at all.
    var b = paramReply("p", false, &.{devlink.DEVLINK_PARAM_TYPE_U32}, null);
    var param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(@as(usize, 0), param.getValues().len);

    b = paramReply("p", false, &.{devlink.DEVLINK_PARAM_TYPE_U32}, &.{});
    param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(@as(usize, 0), param.getValues().len);

    // More modes than there is room for: the first ones are kept.
    var specs: [devlink.max_param_values + 2]ValueSpec = undefined;
    var datas: [specs.len][1]u8 = undefined;
    for (&specs, &datas, 0..) |*spec, *data, i| {
        data[0] = @intCast(10 + i);
        spec.* = .{ .cmode = @intCast(i), .data = data };
    }
    b = paramReply("p", false, &.{devlink.DEVLINK_PARAM_TYPE_U8}, &specs);
    param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(devlink.max_param_values, param.getValues().len);
    try testing.expectEqual(@as(u8, 10 + devlink.max_param_values - 1), param.valueFor(devlink.max_param_values - 1).?.u8);
    try testing.expect(param.valueFor(devlink.max_param_values) == null);
}

test "parseParamMsg rejects malformed messages" {
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(&.{ 38, 1 }));
    // No parameter nest.
    var b = ReplyBuilder.initDevice(devlink.DEVLINK_CMD_PARAM_GET);
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));

    const u32_type: []const u8 = &.{devlink.DEVLINK_PARAM_TYPE_U32};
    const value = [_]ValueSpec{.{ .cmode = 0, .data = &nl.uint32Attr(1) }};

    b = paramReply(null, false, u32_type, &value);
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));
    b = paramReply("", false, u32_type, &value);
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));
    b = paramReply("p", false, null, &value);
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));
    b = paramReply("p", false, &.{ 3, 0 }, &value);
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));
    const long: [devlink.max_name_len + 1]u8 = @splat('n');
    b = paramReply(&long, false, u32_type, &value);
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));

    // A value without a mode, or with a mode of the wrong width.
    b = paramReply("p", false, u32_type, &.{.{ .cmode = null, .data = &nl.uint32Attr(1) }});
    try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));

    // Data that is missing or of the wrong width for the type.
    const Bad = struct { param_type: u8, data: ?[]const u8 };
    const long_string: [devlink.max_param_string_len + 1]u8 = @splat('s');
    for ([_]Bad{
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U8, .data = null },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U8, .data = &.{ 1, 2 } },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U16, .data = null },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U16, .data = &.{1} },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U32, .data = null },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U32, .data = &.{ 1, 2 } },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U32, .data = &.{ 1, 2, 3, 4, 5, 6, 7, 8 } },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U64, .data = null },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_U64, .data = &.{ 1, 2, 3, 4 } },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_STRING, .data = null },
        .{ .param_type = devlink.DEVLINK_PARAM_TYPE_STRING, .data = &long_string },
    }) |case| {
        b = paramReply("p", false, &.{case.param_type}, &.{
            .{ .cmode = 0, .data = if (case.param_type == devlink.DEVLINK_PARAM_TYPE_STRING) "ok\x00" else null },
            .{ .cmode = 1, .data = case.data },
        });
        // The first value is only well-formed for a string.
        try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));
        b = paramReply("p", false, &.{case.param_type}, &.{.{ .cmode = 1, .data = case.data }});
        try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(b.bytes()));
    }

    // The longest string that fits.
    b = paramReply("p", false, &.{devlink.DEVLINK_PARAM_TYPE_STRING}, &.{
        .{ .cmode = 0, .data = long_string[0..devlink.max_param_string_len] },
    });
    const param = try devlink.parseParamMsg(b.bytes());
    try testing.expectEqual(devlink.max_param_string_len, param.getValues()[0].data.string.get().len);
}

test "msgIsForDevice compares both names" {
    const b = paramReply("max_macs", true, &.{devlink.DEVLINK_PARAM_TYPE_U32}, null);
    try testing.expect(try devlink.msgIsForDevice(b.bytes(), "pci", "0000:08:00.0"));
    try testing.expect(!try devlink.msgIsForDevice(b.bytes(), "pci", "0000:08:00.1"));
    try testing.expect(!try devlink.msgIsForDevice(b.bytes(), "pc", "0000:08:00.0"));
    try testing.expect(!try devlink.msgIsForDevice(b.bytes(), "pci", "0000:08:00."));
    try testing.expect(!try devlink.msgIsForDevice(b.bytes(), "", ""));

    // A message naming only a bus is about no device in particular.
    var only_bus = ReplyBuilder.init(devlink.DEVLINK_CMD_PARAM_GET);
    only_bus.putString(devlink.DEVLINK_ATTR_BUS_NAME, "pci");
    try testing.expect(!try devlink.msgIsForDevice(only_bus.bytes(), "pci", "0000:08:00.0"));
    try testing.expect(!try devlink.msgIsForDevice(&.{ 38, 1, 0, 0 }, "pci", "0000:08:00.0"));

    try testing.expectError(error.InvalidMessage, devlink.msgIsForDevice(&.{ 38, 1 }, "pci", "x"));
    try testing.expectError(error.InvalidMessage, devlink.msgIsForDevice(b.bytes()[0 .. b.len - 1], "pci", "0000:08:00.0"));
}

test "parseParamMsg survives every truncation" {
    const b = paramReply("max_macs", true, &.{devlink.DEVLINK_PARAM_TYPE_U32}, &.{
        .{ .cmode = 0, .data = &nl.uint32Attr(1) },
        .{ .cmode = 1, .data = &nl.uint32Attr(2) },
    });
    const msg = b.bytes();
    for (0..msg.len) |n| {
        try testing.expectError(error.InvalidMessage, devlink.parseParamMsg(msg[0..n]));
    }
    const param = try devlink.parseParamMsg(msg);
    try testing.expectEqual(@as(u32, 2), param.valueFor(1).?.u32);
}

// =============================================================================
// Running kernel, no privileges needed
// =============================================================================

const Generic = struct {
    sock: nl.NetlinkSocket,
    family_id: u16,

    // Skips the test on a kernel without devlink.
    fn open() !Generic {
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
        errdefer sock.close();
        const family_id = devlink.devlinkFamilyId(&sock) catch |err| switch (err) {
            error.FamilyNotFound => return error.SkipZigTest,
            else => return err,
        };
        return .{ .sock = sock, .family_id = family_id };
    }
};

test "devlinkFamilyId agrees with the controller" {
    var g = try Generic.open();
    defer g.sock.close();
    const family = try genl.genlFamilyGet(&g.sock, devlink.DEVLINK_GENL_NAME);
    try testing.expectEqual(family.id, g.family_id);
    try testing.expect(g.family_id >= genl.GENL_MIN_ID);
    try testing.expect(family.findOp(devlink.DEVLINK_CMD_GET) != null);
    try testing.expect(family.findOp(devlink.DEVLINK_CMD_PORT_GET) != null);
}

test "device and port lists can be read without privileges" {
    var g = try Generic.open();
    defer g.sock.close();
    const allocator = testing.allocator;

    const devices = try devlink.devlinkGetDeviceList(&g.sock, g.family_id, allocator);
    defer allocator.free(devices);
    for (devices) |*device| {
        try testing.expect(device.getBusName().len != 0);
        try testing.expect(device.getDeviceName().len != 0);
        const again = try devlink.devlinkGetDeviceByName(&g.sock, g.family_id, device.getBusName(), device.getDeviceName());
        try testing.expectEqualStrings(device.getDeviceName(), again.getDeviceName());
    }

    const ports = try devlink.devlinkGetAllPortList(&g.sock, g.family_id, allocator);
    defer allocator.free(ports);
    for (ports) |*port| {
        try testing.expect(port.getBusName().len != 0);
        try testing.expect(port.getDeviceName().len != 0);
    }
}

test "a device that does not exist is reported" {
    var g = try Generic.open();
    defer g.sock.close();
    try testing.expectError(error.NoDevice, devlink.devlinkGetDeviceByName(&g.sock, g.family_id, "foo", "bar"));
    try testing.expectEqual(@as(u32, 19), g.sock.last_errno);
    try testing.expectError(error.NoDevice, devlink.devlinkGetPortByIndex(&g.sock, g.family_id, "foo", "bar", 0));
}

// =============================================================================
// Integration tests (need root and the netdevsim driver)
// =============================================================================

fn writeFile(path: [*:0]const u8, text: []const u8) !void {
    const open_rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(open_rc) != .SUCCESS) return error.OpenFailed;
    const fd: linux.fd_t = @intCast(open_rc);
    defer _ = linux.close(fd);
    const rc = linux.write(fd, text.ptr, text.len);
    if (linux.errno(rc) != .SUCCESS or rc != text.len) return error.WriteFailed;
}

// A simulated device, "netdevsim"/"netdevsim<id>", with one port.
const Sim = struct {
    id: u32,
    name_buf: [32]u8 = undefined,
    name_len: usize = 0,

    const sim_bus = "netdevsim";

    // Skips the test when the netdevsim driver is not loaded.
    fn create(id: u32) !Sim {
        if (linux.errno(linux.access("/sys/bus/netdevsim/new_device", 0)) != .SUCCESS) return error.SkipZigTest;
        var sim = Sim{ .id = id };
        sim.name_len = (try std.fmt.bufPrint(&sim.name_buf, "netdevsim{d}", .{id})).len;
        // A device of the same id may be left over from an aborted run.
        sim.destroy();
        var buf: [32]u8 = undefined;
        try writeFile("/sys/bus/netdevsim/new_device", try std.fmt.bufPrint(&buf, "{d} 1", .{id}));
        return sim;
    }

    fn destroy(self: *const Sim) void {
        var buf: [32]u8 = undefined;
        const text = std.fmt.bufPrint(&buf, "{d}", .{self.id}) catch return;
        writeFile("/sys/bus/netdevsim/del_device", text) catch {};
    }

    fn device(self: *const Sim) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    // Give the simulated device `count` virtual functions.
    fn setVfs(self: *const Sim, count: u32) !void {
        var path_buf: [96]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "/sys/bus/netdevsim/devices/{s}/sriov_numvfs\x00", .{self.device()});
        var buf: [16]u8 = undefined;
        try writeFile(path[0 .. path.len - 1 :0], try std.fmt.bufPrint(&buf, "{d}", .{count}));
    }
};

test "integration: device list and get by name" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(10);
    defer sim.destroy();
    const allocator = testing.allocator;

    const devices = try devlink.devlinkGetDeviceList(&g.sock, g.family_id, allocator);
    defer allocator.free(devices);
    var found: usize = 0;
    for (devices) |*device| {
        if (!std.mem.eql(u8, device.getBusName(), Sim.sim_bus)) continue;
        if (!std.mem.eql(u8, device.getDeviceName(), sim.device())) continue;
        found += 1;
        // The list carries the eswitch attributes of each device.
        try testing.expectEqual(devlink.DevlinkEswitchMode.legacy, device.eswitch.mode.?);
    }
    try testing.expectEqual(@as(usize, 1), found);

    const device = try devlink.devlinkGetDeviceByName(&g.sock, g.family_id, Sim.sim_bus, sim.device());
    try testing.expectEqualStrings("netdevsim", device.getBusName());
    try testing.expectEqualStrings("netdevsim10", device.getDeviceName());
    try testing.expectEqual(devlink.DevlinkEswitchMode.legacy, device.eswitch.mode.?);
    try testing.expectEqualStrings("legacy", device.eswitch.mode.?.name());

    // Once removed, the device is gone from devlink too.
    sim.destroy();
    try testing.expectError(error.NoDevice, devlink.devlinkGetDeviceByName(&g.sock, g.family_id, Sim.sim_bus, sim.device()));
}

test "integration: eswitch mode set and get" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(11);
    defer sim.destroy();
    const name = sim.device();

    var eswitch = try devlink.devlinkGetEswitch(&g.sock, g.family_id, Sim.sim_bus, name);
    try testing.expectEqual(devlink.DevlinkEswitchMode.legacy, eswitch.mode.?);
    // netdevsim has neither an inline nor an encapsulation mode.
    try testing.expectEqual(@as(?devlink.DevlinkEswitchInlineMode, null), eswitch.inline_mode);
    try testing.expectEqual(@as(?devlink.DevlinkEswitchEncapMode, null), eswitch.encap_mode);

    try devlink.devlinkSetEswitchMode(&g.sock, g.family_id, Sim.sim_bus, name, .switchdev);
    eswitch = try devlink.devlinkGetEswitch(&g.sock, g.family_id, Sim.sim_bus, name);
    try testing.expectEqual(devlink.DevlinkEswitchMode.switchdev, eswitch.mode.?);
    const device = try devlink.devlinkGetDeviceByName(&g.sock, g.family_id, Sim.sim_bus, name);
    try testing.expectEqualStrings("switchdev", device.eswitch.mode.?.name());

    try devlink.devlinkSetEswitchMode(&g.sock, g.family_id, Sim.sim_bus, name, devlink.DevlinkEswitchMode.fromName("legacy").?);
    eswitch = try devlink.devlinkGetEswitch(&g.sock, g.family_id, Sim.sim_bus, name);
    try testing.expectEqual(devlink.DevlinkEswitchMode.legacy, eswitch.mode.?);

    try testing.expectError(error.NotSupported, devlink.devlinkSetEswitchInlineMode(&g.sock, g.family_id, Sim.sim_bus, name, .link));
    try testing.expectError(error.NotSupported, devlink.devlinkSetEswitchEncapMode(&g.sock, g.family_id, Sim.sim_bus, name, .basic));
    try testing.expectError(error.NoDevice, devlink.devlinkSetEswitchMode(&g.sock, g.family_id, Sim.sim_bus, "netdevsim999", .legacy));
}

test "integration: port list and get by index" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(12);
    defer sim.destroy();
    const name = sim.device();
    const allocator = testing.allocator;

    const ports = try devlink.devlinkGetAllPortList(&g.sock, g.family_id, allocator);
    defer allocator.free(ports);
    var mine: ?devlink.DevlinkPort = null;
    for (ports) |*port| {
        if (!std.mem.eql(u8, port.getDeviceName(), name)) continue;
        try testing.expect(mine == null);
        mine = port.*;
    }
    const listed = mine orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("netdevsim", listed.getBusName());
    try testing.expectEqual(devlink.DEVLINK_PORT_FLAVOUR_PHYSICAL, listed.port_flavour);
    try testing.expectEqual(devlink.DEVLINK_PORT_TYPE_ETH, listed.port_type);
    try testing.expect(listed.getNetdevName().len != 0);
    try testing.expect(listed.netdev_ifindex != 0);
    try testing.expectEqual(@as(?u32, 1), listed.port_number);
    try testing.expect(listed.function == null);
    try testing.expectEqual(@as(?u16, null), listed.vf_number);

    const port = try devlink.devlinkGetPortByIndex(&g.sock, g.family_id, Sim.sim_bus, name, listed.port_index);
    try testing.expectEqual(listed.port_index, port.port_index);
    try testing.expectEqualStrings(listed.getNetdevName(), port.getNetdevName());
    try testing.expectEqual(listed.netdev_ifindex, port.netdev_ifindex);
    try testing.expectEqual(listed.port_flavour, port.port_flavour);
    try testing.expectEqual(listed.port_number, port.port_number);

    try testing.expectError(error.NoDevice, devlink.devlinkGetPortByIndex(&g.sock, g.family_id, Sim.sim_bus, name, 4000));
}

test "integration: virtual function ports in switchdev mode" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(13);
    defer sim.destroy();
    const name = sim.device();
    const allocator = testing.allocator;

    sim.setVfs(2) catch return error.SkipZigTest;
    try devlink.devlinkSetEswitchMode(&g.sock, g.family_id, Sim.sim_bus, name, .switchdev);

    const ports = try devlink.devlinkGetAllPortList(&g.sock, g.family_id, allocator);
    defer allocator.free(ports);
    var vfs: [2]bool = @splat(false);
    var physical: usize = 0;
    for (ports) |*port| {
        if (!std.mem.eql(u8, port.getDeviceName(), name)) continue;
        if (port.port_flavour == devlink.DEVLINK_PORT_FLAVOUR_PHYSICAL) {
            physical += 1;
            continue;
        }
        try testing.expectEqual(devlink.DEVLINK_PORT_FLAVOUR_PCI_VF, port.port_flavour);
        try testing.expectEqual(@as(?u16, 0), port.pf_number);
        const vf = port.vf_number orelse return error.TestUnexpectedResult;
        try testing.expect(vf < 2);
        try testing.expect(!vfs[vf]);
        vfs[vf] = true;
        try testing.expectEqual(@as(?u32, null), port.port_number);
        try testing.expectEqual(@as(?u32, null), port.sf_number);

        const again = try devlink.devlinkGetPortByIndex(&g.sock, g.family_id, Sim.sim_bus, name, port.port_index);
        try testing.expectEqual(port.vf_number, again.vf_number);
        try testing.expectEqual(port.external, again.external);
        try testing.expectEqual(port.controller_number, again.controller_number);
    }
    try testing.expectEqual(@as(usize, 1), physical);
    try testing.expect(vfs[0] and vfs[1]);
}

test "integration: port add, del, function set, split and unsplit" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(14);
    defer sim.destroy();
    const name = sim.device();

    // netdevsim implements none of these, so what can be checked is that each
    // request reaches the right handler and its refusal is reported.
    try testing.expectError(error.NotSupported, devlink.devlinkPortAdd(&g.sock, g.family_id, Sim.sim_bus, name, devlink.DEVLINK_PORT_FLAVOUR_PCI_SF, .{ .sf_number = 88 }));
    try testing.expectError(error.NotSupported, devlink.devlinkPortDel(&g.sock, g.family_id, Sim.sim_bus, name, 0));
    try testing.expectError(error.NotSupported, devlink.devlinkPortFnSet(&g.sock, g.family_id, Sim.sim_bus, name, 0, .{
        .hw_addr = &.{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
    }));
    try testing.expectError(error.NotSupported, devlink.devlinkPortFnSet(&g.sock, g.family_id, Sim.sim_bus, name, 0, .{
        .state = devlink.DEVLINK_PORT_FN_STATE_ACTIVE,
    }));
    try testing.expectError(error.NotSupported, devlink.devlinkSplitPort(&g.sock, g.family_id, Sim.sim_bus, name, 0, 2));
    try testing.expectError(error.NotSupported, devlink.devlinkUnsplitPort(&g.sock, g.family_id, Sim.sim_bus, name, 0));

    // A port that does not exist is refused before the driver is asked.
    try testing.expectError(error.NoDevice, devlink.devlinkPortDel(&g.sock, g.family_id, Sim.sim_bus, name, 4000));
    try testing.expectError(error.NoDevice, devlink.devlinkSplitPort(&g.sock, g.family_id, Sim.sim_bus, name, 4000, 2));

    // The socket is still in step after the refusals.
    const port = try devlink.devlinkGetPortByIndex(&g.sock, g.family_id, Sim.sim_bus, name, 0);
    try testing.expectEqual(@as(u32, 0), port.port_index);
}

test "integration: device info" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(15);
    defer sim.destroy();
    const allocator = testing.allocator;

    var map = try devlink.devlinkGetDeviceInfoByNameAsMap(&g.sock, g.family_id, Sim.sim_bus, sim.device(), allocator);
    defer map.deinit(allocator);
    try testing.expectEqualStrings("netdevsim", map.get("driver").?);
    try testing.expectEqualStrings("netdevsim", map.getKind(.driver, "driver").?);
    for (map.entries) |entry| try testing.expect(entry.key.len != 0);

    var info = try devlink.devlinkGetDeviceInfoByName(&g.sock, g.family_id, Sim.sim_bus, sim.device(), allocator);
    defer info.deinit(allocator);
    try testing.expectEqualStrings("netdevsim", info.driver);
    try testing.expectEqual(map.entries.len, info.map.entries.len);
    if (map.get("fw.mgmt")) |version| {
        try testing.expectEqualStrings(version, info.fw_mgmt);
        try testing.expect(version.len != 0);
    }

    try testing.expectError(error.NoDevice, devlink.devlinkGetDeviceInfoByNameAsMap(&g.sock, g.family_id, Sim.sim_bus, "netdevsim999", allocator));
}

test "integration: device resources" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(16);
    defer sim.destroy();
    const allocator = testing.allocator;

    var res = try devlink.devlinkGetDeviceResources(&g.sock, g.family_id, Sim.sim_bus, sim.device(), allocator);
    defer res.deinit();
    try testing.expectEqualStrings("netdevsim", res.bus);
    try testing.expectEqualStrings("netdevsim16", res.device);

    // netdevsim registers IPv4 and IPv6, each with a FIB and a FIB rule table
    // below it, and a nexthop table.
    for ([_][]const u8{ "IPv4", "IPv6" }) |family| {
        const top = res.find(family) orelse return error.TestUnexpectedResult;
        try testing.expect(top.parent == null);
        try testing.expect(top.size_valid);
        try testing.expectEqual(devlink.DEVLINK_RESOURCE_UNIT_ENTRY, top.unit);
        for ([_][]const u8{ "fib", "fib-rules" }) |table| {
            const child = devlink.findResource(top.children, table) orelse return error.TestUnexpectedResult;
            try testing.expectEqual(@as(?*const devlink.DevlinkResource, top), child.parent);
            try testing.expect(child.id != top.id);
            try testing.expect(child.size != 0);
            try testing.expectEqual(child.size, child.size_new);
            try testing.expect(!child.pending_change);
            try testing.expect(child.size_min <= child.size and child.size <= child.size_max);
            try testing.expect(child.size_granularity != 0);
            try testing.expect(child.occ_valid);
            try testing.expectEqual(@as(usize, 0), child.children.len);
        }
    }
    const nexthops = res.find("nexthops") orelse return error.TestUnexpectedResult;
    try testing.expect(nexthops.occ_valid);
    try testing.expectEqual(@as(usize, 0), nexthops.children.len);

    try testing.expectError(error.NoDevice, devlink.devlinkGetDeviceResources(&g.sock, g.family_id, Sim.sim_bus, "netdevsim999", allocator));
}

fn validateParam(param: *const devlink.DevlinkParam) !void {
    try testing.expect(param.getName().len != 0);
    const is_max_macs = std.mem.eql(u8, param.getName(), "max_macs");
    const is_test1 = std.mem.eql(u8, param.getName(), "test1");
    // max_macs is one of devlink's generic parameters; test1 is netdevsim's own.
    if (is_max_macs) try testing.expect(param.is_generic);
    if (is_test1) try testing.expect(!param.is_generic);
    if (is_max_macs) try testing.expectEqual(devlink.DEVLINK_PARAM_TYPE_U32, param.type_);
    if (is_test1) try testing.expectEqual(devlink.DEVLINK_PARAM_TYPE_BOOL, param.type_);

    try testing.expect(param.getValues().len != 0);
    for (param.getValues()) |value| {
        try testing.expect(value.cmode <= devlink.DEVLINK_PARAM_CMODE_PERMANENT);
        const tag: std.meta.Tag(devlink.DevlinkParamData) = switch (param.type_) {
            devlink.DEVLINK_PARAM_TYPE_U8 => .u8,
            devlink.DEVLINK_PARAM_TYPE_U16 => .u16,
            devlink.DEVLINK_PARAM_TYPE_U32 => .u32,
            devlink.DEVLINK_PARAM_TYPE_U64 => .u64,
            devlink.DEVLINK_PARAM_TYPE_STRING => .string,
            devlink.DEVLINK_PARAM_TYPE_BOOL => .bool,
            else => return error.TestUnexpectedResult,
        };
        try testing.expectEqual(tag, std.meta.activeTag(value.data));
    }
}

test "integration: device params" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(17);
    defer sim.destroy();
    // A second device, whose parameters must not show up in the first's list.
    const other = try Sim.create(18);
    defer other.destroy();
    const allocator = testing.allocator;

    const params = try devlink.devlinkGetDeviceParams(&g.sock, g.family_id, Sim.sim_bus, sim.device(), allocator);
    defer allocator.free(params);
    try testing.expect(params.len != 0);
    var max_macs: usize = 0;
    var test1: usize = 0;
    for (params) |*param| {
        try validateParam(param);
        if (std.mem.eql(u8, param.getName(), "max_macs")) max_macs += 1;
        if (std.mem.eql(u8, param.getName(), "test1")) test1 += 1;
    }
    try testing.expectEqual(@as(usize, 1), max_macs);
    try testing.expectEqual(@as(usize, 1), test1);

    // A device that does not exist has no parameters; kernels differ in
    // whether they say so with an empty dump or with ENODEV.
    if (devlink.devlinkGetDeviceParams(&g.sock, g.family_id, Sim.sim_bus, "netdevsim999", allocator)) |none| {
        defer allocator.free(none);
        try testing.expectEqual(@as(usize, 0), none.len);
    } else |err| try testing.expectEqual(error.NoDevice, err);
}

test "integration: device param by name" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(19);
    defer sim.destroy();

    const param = try devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, sim.device(), "max_macs");
    try testing.expectEqualStrings("max_macs", param.getName());
    try validateParam(&param);
    try testing.expect(param.valueFor(devlink.DEVLINK_PARAM_CMODE_DRIVERINIT) != null);

    const test1 = try devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, sim.device(), "test1");
    try validateParam(&test1);

    // The kernel answers EINVAL for a name it does not know.
    try testing.expectError(error.NetlinkError, devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, sim.device(), "no_such_param"));
    try testing.expectEqual(@as(u32, 22), g.sock.last_errno);
    try testing.expectError(error.NoDevice, devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, "netdevsim999", "max_macs"));
}

test "integration: device param set" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    const sim = try Sim.create(20);
    defer sim.destroy();
    const name = sim.device();
    const driverinit = devlink.DEVLINK_PARAM_CMODE_DRIVERINIT;

    try devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs", driverinit, .{ .u32 = 8 });
    var param = try devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs");
    try validateParam(&param);
    try testing.expectEqual(@as(u32, 8), param.valueFor(driverinit).?.u32);

    try devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs", driverinit, .{ .u32 = 16 });
    param = try devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs");
    try testing.expectEqual(@as(u32, 16), param.valueFor(driverinit).?.u32);

    // A boolean in both states: true is a flag, false its absence.
    for ([_]bool{ false, true, false }) |want| {
        try devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "test1", driverinit, .{ .bool = want });
        param = try devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, name, "test1");
        try testing.expectEqual(want, param.valueFor(driverinit).?.bool);
    }

    // A value of the wrong type is caught before it is sent.
    try testing.expectError(error.ParamTypeMismatch, devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs", driverinit, .{ .u8 = 8 }));
    try testing.expectError(error.ParamTypeMismatch, devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs", driverinit, .{ .bool = true }));
    try testing.expectError(error.ParamTypeMismatch, devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "test1", driverinit, .{ .string = "on" }));
    param = try devlink.devlinkGetDeviceParamByName(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs");
    try testing.expectEqual(@as(u32, 16), param.valueFor(driverinit).?.u32);

    // max_macs cannot be set at run time.
    try testing.expectError(error.NotSupported, devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "max_macs", devlink.DEVLINK_PARAM_CMODE_RUNTIME, .{ .u32 = 4 }));
    try testing.expectError(error.NetlinkError, devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, name, "no_such_param", driverinit, .{ .u32 = 4 }));
    try testing.expectError(error.NoDevice, devlink.devlinkSetDeviceParam(&g.sock, g.family_id, Sim.sim_bus, "netdevsim999", "max_macs", driverinit, .{ .u32 = 4 }));
}
