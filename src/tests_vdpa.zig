const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const genl = @import("genl.zig");
const vdpa = @import("vdpa.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// An arbitrary family id for requests that are only built, never sent.
const fam: u16 = 29;

// =============================================================================
// Helpers
// =============================================================================

// Hand-builds expected requests and kernel replies: a genlmsghdr followed by
// attributes.
const Builder = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,

    fn init(cmd: u8) Builder {
        var b = Builder{};
        const hdr = nl.GenlMsgHdr{ .cmd = cmd, .version = vdpa.VDPA_GENL_VERSION };
        @memcpy(b.buf[0..4], std.mem.asBytes(&hdr));
        b.len = 4;
        return b;
    }

    fn put(self: *Builder, attr_type: u16, data: []const u8) void {
        const start = self.len;
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(4 + data.len), native_endian);
        std.mem.writeInt(u16, self.buf[start + 2 ..][0..2], attr_type, native_endian);
        @memcpy(self.buf[start + 4 ..][0..data.len], data);
        const padded = nl.rtaAlign(data.len);
        @memset(self.buf[start + 4 + data.len ..][0 .. padded - data.len], 0);
        self.len += 4 + padded;
    }

    // A string attribute with its terminator.
    fn putStr(self: *Builder, attr_type: u16, s: []const u8) void {
        var tmp: [512]u8 = undefined;
        @memcpy(tmp[0..s.len], s);
        tmp[s.len] = 0;
        self.put(attr_type, tmp[0 .. s.len + 1]);
    }

    fn putU16(self: *Builder, attr_type: u16, v: u16) void {
        self.put(attr_type, &nl.uint16Attr(v));
    }

    fn putU32(self: *Builder, attr_type: u16, v: u32) void {
        self.put(attr_type, &nl.uint32Attr(v));
    }

    fn putU64(self: *Builder, attr_type: u16, v: u64) void {
        var tmp: [8]u8 = undefined;
        std.mem.writeInt(u64, &tmp, v, native_endian);
        self.put(attr_type, &tmp);
    }

    fn bytes(self: *const Builder) []const u8 {
        return self.buf[0..self.len];
    }
};

// Check the netlink header and the whole payload of a built request.
fn expectRequest(req: *const nl.NetlinkRequest, flags: u16, want: *const Builder) !void {
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | flags, req.hdr.flags);
    try testing.expect(!req.overflowed);
    try testing.expectEqualSlices(u8, want.bytes(), req.data_buf[0..req.data_len]);
}

const n255: [255]u8 = @splat('n');
const n256: [256]u8 = @splat('n');

// =============================================================================
// Request encoding
// =============================================================================

test "vdpa constants match the kernel headers" {
    try testing.expectEqualStrings("vdpa", vdpa.VDPA_GENL_NAME);
    try testing.expectEqual(@as(u8, 1), vdpa.VDPA_GENL_VERSION);
    try testing.expectEqual(@as(u8, 2), vdpa.VDPA_CMD_MGMTDEV_GET);
    try testing.expectEqual(@as(u8, 3), vdpa.VDPA_CMD_DEV_NEW);
    try testing.expectEqual(@as(u8, 4), vdpa.VDPA_CMD_DEV_DEL);
    try testing.expectEqual(@as(u8, 5), vdpa.VDPA_CMD_DEV_GET);
    try testing.expectEqual(@as(u8, 6), vdpa.VDPA_CMD_DEV_CONFIG_GET);
    try testing.expectEqual(@as(u8, 7), vdpa.VDPA_CMD_DEV_VSTATS_GET);
    try testing.expectEqual(@as(u16, 1), vdpa.VDPA_ATTR_MGMTDEV_BUS_NAME);
    try testing.expectEqual(@as(u16, 4), vdpa.VDPA_ATTR_DEV_NAME);
    try testing.expectEqual(@as(u16, 10), vdpa.VDPA_ATTR_DEV_NET_CFG_MACADDR);
    try testing.expectEqual(@as(u16, 13), vdpa.VDPA_ATTR_DEV_NET_CFG_MTU);
    try testing.expectEqual(@as(u16, 14), vdpa.VDPA_ATTR_DEV_NEGOTIATED_FEATURES);
    try testing.expectEqual(@as(u16, 16), vdpa.VDPA_ATTR_DEV_SUPPORTED_FEATURES);
    try testing.expectEqual(@as(u16, 17), vdpa.VDPA_ATTR_DEV_QUEUE_INDEX);
    try testing.expectEqual(@as(u16, 19), vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_VALUE);
    try testing.expectEqual(@as(u16, 20), vdpa.VDPA_ATTR_DEV_FEATURES);
    try testing.expectEqual(@as(u6, 22), vdpa.VIRTIO_NET_F_MQ);
    try testing.expectEqual(@as(u6, 63), vdpa.VIRTIO_NET_F_SPEED_DUPLEX);
    try testing.expectEqual(@as(u6, 32), vdpa.VIRTIO_F_VERSION_1);
    try testing.expectEqual(@as(u32, 41), vdpa.VIRTIO_ID_GPIO);
}

test "setBits and isBitSet" {
    const features = vdpa.setBits(0, &.{ vdpa.VIRTIO_NET_F_CSUM, vdpa.VIRTIO_NET_F_MQ });
    try testing.expectEqual(@as(u64, 0x400001), features);
    try testing.expect(vdpa.isBitSet(features, vdpa.VIRTIO_NET_F_CSUM));
    try testing.expect(vdpa.isBitSet(features, vdpa.VIRTIO_NET_F_MQ));
    try testing.expect(!vdpa.isBitSet(features, vdpa.VIRTIO_NET_F_STATUS));

    // Existing bits are kept; the highest bit works.
    const more = vdpa.setBits(features, &.{vdpa.VIRTIO_NET_F_SPEED_DUPLEX});
    try testing.expectEqual(@as(u64, 0x8000000000400001), more);
    try testing.expect(vdpa.isBitSet(more, vdpa.VIRTIO_NET_F_SPEED_DUPLEX));
    try testing.expectEqual(@as(u64, 5), vdpa.setBits(5, &.{}));

    // Device classes of a management device are bits too.
    try testing.expect(vdpa.isBitSet(1 << 1, vdpa.VIRTIO_ID_NET));
    try testing.expect(!vdpa.isBitSet(1 << 1, vdpa.VIRTIO_ID_BLOCK));
}

test "new device request: exact bytes" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try vdpa.buildNewDevRequest(fam, "vd0", null, "vdpasim_net", .{});
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, req.hdr.flags);
    try testing.expectEqualSlices(u8, &.{
        3, 1, 0, 0, // VDPA_CMD_DEV_NEW, version 1, reserved
        8, 0, 4, 0, 'v', 'd', '0', 0, // VDPA_ATTR_DEV_NAME
        16,  0,   2,   0,   'v', 'd', 'p', 'a', // VDPA_ATTR_MGMTDEV_DEV_NAME
        's', 'i', 'm', '_', 'n', 'e', 't', 0,
    }, req.data_buf[0..req.data_len]);
}

test "new device request with every parameter" {
    const req = try vdpa.buildNewDevRequest(fam, "vd0", "pci", "0000:06:00.2", .{
        .mac = .{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .max_vqp = 4,
        .mtu = 9000,
        .features = vdpa.setBits(0, &.{ vdpa.VIRTIO_NET_F_MTU, vdpa.VIRTIO_F_VERSION_1 }),
    });
    var want = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    want.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    want.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "0000:06:00.2");
    want.putStr(vdpa.VDPA_ATTR_MGMTDEV_BUS_NAME, "pci");
    want.put(vdpa.VDPA_ATTR_DEV_NET_CFG_MACADDR, &.{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 });
    want.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MAX_VQP, 4);
    want.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MTU, 9000);
    want.putU64(vdpa.VDPA_ATTR_DEV_FEATURES, 0x1_0000_0008);
    try expectRequest(&req, nl.NLM_F_ACK, &want);
}

test "new device request: optional parameters" {
    // An empty bus is no bus.
    const no_bus = try vdpa.buildNewDevRequest(fam, "vd0", "", "sim", .{});
    var want = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    want.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    want.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "sim");
    try expectRequest(&no_bus, nl.NLM_F_ACK, &want);

    // Zero is a value, not an absent parameter.
    const zeros = try vdpa.buildNewDevRequest(fam, "vd0", null, "sim", .{ .max_vqp = 0, .mtu = 0, .features = 0 });
    want.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MAX_VQP, 0);
    want.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MTU, 0);
    want.putU64(vdpa.VDPA_ATTR_DEV_FEATURES, 0);
    try expectRequest(&zeros, nl.NLM_F_ACK, &want);

    // Only the MTU.
    const mtu = try vdpa.buildNewDevRequest(fam, "vd0", null, "sim", .{ .mtu = 1500 });
    var want_mtu = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    want_mtu.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    want_mtu.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "sim");
    want_mtu.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MTU, 1500);
    try expectRequest(&mtu, nl.NLM_F_ACK, &want_mtu);
}

test "requests validate names" {
    try testing.expectError(error.InvalidName, vdpa.buildNewDevRequest(fam, "", null, "sim", .{}));
    try testing.expectError(error.InvalidName, vdpa.buildNewDevRequest(fam, "vd0", null, "", .{}));
    try testing.expectError(error.InvalidName, vdpa.buildNewDevRequest(fam, "v\x00d", null, "sim", .{}));
    try testing.expectError(error.InvalidName, vdpa.buildNewDevRequest(fam, "vd0", "p\x00ci", "sim", .{}));
    try testing.expectError(error.NameTooLong, vdpa.buildNewDevRequest(fam, &n256, null, "sim", .{}));
    try testing.expectError(error.NameTooLong, vdpa.buildNewDevRequest(fam, "vd0", null, &n256, .{}));
    try testing.expectError(error.NameTooLong, vdpa.buildNewDevRequest(fam, "vd0", &n256, "sim", .{}));

    try testing.expectError(error.InvalidName, vdpa.buildDelDevRequest(fam, ""));
    try testing.expectError(error.NameTooLong, vdpa.buildDelDevRequest(fam, &n256));
    try testing.expectError(error.InvalidName, vdpa.buildDevGetRequest(fam, ""));
    try testing.expectError(error.NameTooLong, vdpa.buildDevConfigGetRequest(fam, &n256));
    try testing.expectError(error.InvalidName, vdpa.buildDevVStatsGetRequest(fam, "", 0));
    try testing.expectError(error.InvalidName, vdpa.buildMgmtDevGetRequest(fam, null, ""));
    try testing.expectError(error.NameTooLong, vdpa.buildMgmtDevGetRequest(fam, &n256, "sim"));
}

test "the largest request fits the buffer" {
    const req = try vdpa.buildNewDevRequest(fam, &n255, &n255, &n255, .{
        .mac = @splat(0xff),
        .max_vqp = 0xffff,
        .mtu = 0xffff,
        .features = 0xffff_ffff_ffff_ffff,
    });
    try testing.expect(!req.overflowed);
    try testing.expectEqual(@as(u32, 4 + 3 * 260 + 12 + 8 + 8 + 12), req.data_len);
    // The last attribute is intact.
    try testing.expectEqualSlices(u8, &@as([8]u8, @splat(0xff)), req.data_buf[req.data_len - 8 .. req.data_len]);
}

test "del device request" {
    const req = try vdpa.buildDelDevRequest(fam, "vdpa-test");
    var want = Builder.init(vdpa.VDPA_CMD_DEV_DEL);
    want.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vdpa-test");
    try expectRequest(&req, nl.NLM_F_ACK, &want);
    // 4 + 10 bytes of attribute, padded to 16.
    try testing.expectEqual(@as(u32, 20), req.data_len);
    try testing.expectEqual(@as(u16, 14), std.mem.readInt(u16, req.data_buf[4..6], native_endian));
}

test "get requests name one object or dump" {
    const one = try vdpa.buildDevGetRequest(fam, "vd0");
    var want = Builder.init(vdpa.VDPA_CMD_DEV_GET);
    want.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    try expectRequest(&one, 0, &want);

    const all = try vdpa.buildDevGetRequest(fam, null);
    const want_all = Builder.init(vdpa.VDPA_CMD_DEV_GET);
    try expectRequest(&all, nl.NLM_F_DUMP, &want_all);

    const config = try vdpa.buildDevConfigGetRequest(fam, "vd0");
    var want_config = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    want_config.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    try expectRequest(&config, 0, &want_config);

    const configs = try vdpa.buildDevConfigGetRequest(fam, null);
    const want_configs = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    try expectRequest(&configs, nl.NLM_F_DUMP, &want_configs);
}

test "vstats request" {
    const req = try vdpa.buildDevVStatsGetRequest(fam, "vd0", 0x01020304);
    var want = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    want.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    want.putU32(vdpa.VDPA_ATTR_DEV_QUEUE_INDEX, 0x01020304);
    try expectRequest(&req, 0, &want);
}

test "management device requests" {
    const all = try vdpa.buildMgmtDevGetRequest(fam, null, null);
    const want_all = Builder.init(vdpa.VDPA_CMD_MGMTDEV_GET);
    try expectRequest(&all, nl.NLM_F_DUMP, &want_all);

    // A bus without a name is still a dump of everything.
    const bus_only = try vdpa.buildMgmtDevGetRequest(fam, "pci", null);
    try expectRequest(&bus_only, nl.NLM_F_DUMP, &want_all);

    const by_name = try vdpa.buildMgmtDevGetRequest(fam, null, "vdpasim_net");
    var want_name = Builder.init(vdpa.VDPA_CMD_MGMTDEV_GET);
    want_name.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "vdpasim_net");
    try expectRequest(&by_name, 0, &want_name);

    const empty_bus = try vdpa.buildMgmtDevGetRequest(fam, "", "vdpasim_net");
    try expectRequest(&empty_bus, 0, &want_name);

    const full = try vdpa.buildMgmtDevGetRequest(fam, "pci", "0000:06:00.2");
    var want_full = Builder.init(vdpa.VDPA_CMD_MGMTDEV_GET);
    want_full.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "0000:06:00.2");
    want_full.putStr(vdpa.VDPA_ATTR_MGMTDEV_BUS_NAME, "pci");
    try expectRequest(&full, 0, &want_full);
}

// =============================================================================
// Message decoding
// =============================================================================

test "parseDevMsg decodes a device" {
    var b = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    b.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "vdpasim_net");
    b.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    b.putU32(vdpa.VDPA_ATTR_DEV_ID, vdpa.VIRTIO_ID_NET);
    b.putU32(vdpa.VDPA_ATTR_DEV_VENDOR_ID, 0x1af4);
    b.putU32(vdpa.VDPA_ATTR_DEV_MAX_VQS, 3);
    b.putU16(vdpa.VDPA_ATTR_DEV_MAX_VQ_SIZE, 256);
    b.putU16(vdpa.VDPA_ATTR_DEV_MIN_VQ_SIZE, 2);

    const dev = try vdpa.parseDevMsg(b.bytes());
    try testing.expectEqualStrings("vd0", dev.getName());
    try testing.expectEqual(@as(u32, 1), dev.id);
    try testing.expectEqual(@as(u32, 0x1af4), dev.vendor_id);
    try testing.expectEqual(@as(u32, 3), dev.max_vqs);
    try testing.expectEqual(@as(u16, 256), dev.max_vq_size);
    try testing.expectEqual(@as(u16, 2), dev.min_vq_size);
}

test "parseDevMsg: names" {
    // Header only.
    const header_only = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    const empty = try vdpa.parseDevMsg(header_only.bytes());
    try testing.expectEqualStrings("", empty.getName());
    try testing.expectEqual(@as(u32, 0), empty.id);

    // No terminator.
    var b = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    b.put(vdpa.VDPA_ATTR_DEV_NAME, "vd1");
    try testing.expectEqualStrings("vd1", (try vdpa.parseDevMsg(b.bytes())).getName());

    // The longest name there can be is kept whole.
    var c = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    c.putStr(vdpa.VDPA_ATTR_DEV_NAME, &n255);
    try testing.expectEqualStrings(&n255, (try vdpa.parseDevMsg(c.bytes())).getName());

    // Anything longer is cut, never overrun.
    const long: [300]u8 = @splat('n');
    var d = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    d.putStr(vdpa.VDPA_ATTR_DEV_NAME, &long);
    try testing.expectEqualStrings(&n255, (try vdpa.parseDevMsg(d.bytes())).getName());
}

test "parseDevMsg rejects malformed messages" {
    // Shorter than the generic netlink header.
    try testing.expectError(error.InvalidMessage, vdpa.parseDevMsg(&.{}));
    try testing.expectError(error.InvalidMessage, vdpa.parseDevMsg(&.{ 3, 1, 0 }));

    var b = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
    b.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    b.putU32(vdpa.VDPA_ATTR_DEV_ID, 1);
    const good = b.bytes();
    // Header 4, name attribute 8, id attribute 8.
    for (4..good.len) |cut| {
        if (cut == 4 or cut == 12) {
            _ = try vdpa.parseDevMsg(good[0..cut]);
        } else {
            try testing.expectError(error.InvalidMessage, vdpa.parseDevMsg(good[0..cut]));
        }
    }

    // An attribute length shorter than its own header.
    try testing.expectError(error.InvalidMessage, vdpa.parseDevMsg(&.{ 3, 1, 0, 0, 2, 0, 4, 0 }));

    const sized = [_]struct { u16, usize }{
        .{ vdpa.VDPA_ATTR_DEV_ID, 2 },
        .{ vdpa.VDPA_ATTR_DEV_VENDOR_ID, 8 },
        .{ vdpa.VDPA_ATTR_DEV_MAX_VQS, 0 },
        .{ vdpa.VDPA_ATTR_DEV_MAX_VQ_SIZE, 4 },
        .{ vdpa.VDPA_ATTR_DEV_MIN_VQ_SIZE, 1 },
    };
    const zeros: [16]u8 = @splat(0);
    for (sized) |case| {
        var m = Builder.init(vdpa.VDPA_CMD_DEV_NEW);
        m.put(case[0], zeros[0..case[1]]);
        try testing.expectError(error.InvalidMessage, vdpa.parseDevMsg(m.bytes()));
    }
}

test "parseDevConfigMsg decodes a network device" {
    var b = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    b.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    b.putU32(vdpa.VDPA_ATTR_DEV_ID, vdpa.VIRTIO_ID_NET);
    b.putU64(vdpa.VDPA_ATTR_DEV_NEGOTIATED_FEATURES, 0x1_0000_0020);
    b.put(vdpa.VDPA_ATTR_DEV_NET_CFG_MACADDR, &.{ 0x00, 0xe8, 0xca, 0x11, 0x22, 0x33 });
    b.putU16(vdpa.VDPA_ATTR_DEV_NET_STATUS, vdpa.VIRTIO_NET_S_LINK_UP);
    b.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MAX_VQP, 8);
    b.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MTU, 1500);
    b.putU64(vdpa.VDPA_ATTR_DEV_FEATURES, 0x3_0000_0028);

    const config = try vdpa.parseDevConfigMsg(b.bytes());
    try testing.expectEqualStrings("vd0", config.getName());
    try testing.expectEqual(@as(u32, 1), config.id);
    try testing.expectEqual(@as(u64, 0x3_0000_0028), config.features);
    try testing.expectEqual(@as(u64, 0x1_0000_0020), config.negotiated_features);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0xe8, 0xca, 0x11, 0x22, 0x33 }, &config.net.cfg.mac.?);
    try testing.expectEqual(@as(u16, 8), config.net.cfg.max_vqp);
    try testing.expectEqual(@as(u16, 1500), config.net.cfg.mtu);
    try testing.expect(config.net.status.link_up);
    try testing.expect(!config.net.status.announce);
}

test "parseDevConfigMsg: status bits and absent attributes" {
    const header_only = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    const none = try vdpa.parseDevConfigMsg(header_only.bytes());
    try testing.expect(none.net.cfg.mac == null);
    try testing.expect(!none.net.status.link_up);
    try testing.expectEqual(@as(u64, 0), none.features);

    var announce = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    announce.putU16(vdpa.VDPA_ATTR_DEV_NET_STATUS, vdpa.VIRTIO_NET_S_ANNOUNCE);
    const a = try vdpa.parseDevConfigMsg(announce.bytes());
    try testing.expect(!a.net.status.link_up);
    try testing.expect(a.net.status.announce);

    var both = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    both.putU16(vdpa.VDPA_ATTR_DEV_NET_STATUS, 3);
    const s = try vdpa.parseDevConfigMsg(both.bytes());
    try testing.expect(s.net.status.link_up and s.net.status.announce);

    // The one-byte form the header documents.
    var byte = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    byte.put(vdpa.VDPA_ATTR_DEV_NET_STATUS, &.{1});
    try testing.expect((try vdpa.parseDevConfigMsg(byte.bytes())).net.status.link_up);
}

test "parseDevConfigMsg rejects malformed attributes" {
    const sized = [_]struct { u16, usize }{
        .{ vdpa.VDPA_ATTR_DEV_NET_CFG_MACADDR, 5 },
        .{ vdpa.VDPA_ATTR_DEV_NET_CFG_MACADDR, 8 },
        .{ vdpa.VDPA_ATTR_DEV_NET_STATUS, 0 },
        .{ vdpa.VDPA_ATTR_DEV_NET_STATUS, 4 },
        .{ vdpa.VDPA_ATTR_DEV_NET_CFG_MAX_VQP, 1 },
        .{ vdpa.VDPA_ATTR_DEV_NET_CFG_MTU, 4 },
        .{ vdpa.VDPA_ATTR_DEV_FEATURES, 4 },
        .{ vdpa.VDPA_ATTR_DEV_NEGOTIATED_FEATURES, 12 },
        .{ vdpa.VDPA_ATTR_DEV_ID, 1 },
    };
    const zeros: [16]u8 = @splat(0);
    for (sized) |case| {
        var m = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
        m.put(case[0], zeros[0..case[1]]);
        try testing.expectError(error.InvalidMessage, vdpa.parseDevConfigMsg(m.bytes()));
    }

    var b = Builder.init(vdpa.VDPA_CMD_DEV_CONFIG_GET);
    b.putU64(vdpa.VDPA_ATTR_DEV_FEATURES, 1);
    try testing.expectError(error.InvalidMessage, vdpa.parseDevConfigMsg(b.bytes()[0 .. b.len - 1]));
    try testing.expectError(error.InvalidMessage, vdpa.parseDevConfigMsg(b.bytes()[0..2]));
}

test "parseMgmtDevMsg" {
    var b = Builder.init(vdpa.VDPA_CMD_MGMTDEV_NEW);
    b.putStr(vdpa.VDPA_ATTR_MGMTDEV_BUS_NAME, "pci");
    b.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "0000:06:00.2");
    b.putU64(vdpa.VDPA_ATTR_MGMTDEV_SUPPORTED_CLASSES, 1 << vdpa.VIRTIO_ID_NET);
    b.putU32(vdpa.VDPA_ATTR_DEV_MGMTDEV_MAX_VQS, 65);
    b.putU64(vdpa.VDPA_ATTR_DEV_SUPPORTED_FEATURES, 0x3_0070_0028);

    const dev = try vdpa.parseMgmtDevMsg(b.bytes());
    try testing.expectEqualStrings("pci", dev.getBusName());
    try testing.expectEqualStrings("0000:06:00.2", dev.getDevName());
    try testing.expectEqual(@as(u64, 2), dev.supported_classes);
    try testing.expect(vdpa.isBitSet(dev.supported_classes, vdpa.VIRTIO_ID_NET));
    try testing.expectEqual(@as(u32, 65), dev.max_vqs);
    try testing.expectEqual(@as(u64, 0x3_0070_0028), dev.supported_features);

    // A simulator has no bus.
    var sim = Builder.init(vdpa.VDPA_CMD_MGMTDEV_NEW);
    sim.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "vdpasim_net");
    const s = try vdpa.parseMgmtDevMsg(sim.bytes());
    try testing.expectEqualStrings("", s.getBusName());
    try testing.expectEqualStrings("vdpasim_net", s.getDevName());
}

test "parseMgmtDevMsg rejects malformed messages" {
    try testing.expectError(error.InvalidMessage, vdpa.parseMgmtDevMsg(&.{ 1, 1 }));

    const sized = [_]struct { u16, usize }{
        .{ vdpa.VDPA_ATTR_MGMTDEV_SUPPORTED_CLASSES, 4 },
        .{ vdpa.VDPA_ATTR_DEV_SUPPORTED_FEATURES, 0 },
        .{ vdpa.VDPA_ATTR_DEV_MGMTDEV_MAX_VQS, 8 },
    };
    const zeros: [16]u8 = @splat(0);
    for (sized) |case| {
        var m = Builder.init(vdpa.VDPA_CMD_MGMTDEV_NEW);
        m.put(case[0], zeros[0..case[1]]);
        try testing.expectError(error.InvalidMessage, vdpa.parseMgmtDevMsg(m.bytes()));
    }

    var b = Builder.init(vdpa.VDPA_CMD_MGMTDEV_NEW);
    b.putStr(vdpa.VDPA_ATTR_MGMTDEV_DEV_NAME, "vdpasim_net");
    try testing.expectError(error.InvalidMessage, vdpa.parseMgmtDevMsg(b.bytes()[0..10]));
}

fn vstatsReply(b: *Builder) void {
    b.putStr(vdpa.VDPA_ATTR_DEV_NAME, "vd0");
    b.putU64(vdpa.VDPA_ATTR_DEV_NEGOTIATED_FEATURES, 0x1_0000_0000);
    b.putU16(vdpa.VDPA_ATTR_DEV_NET_CFG_MAX_VQP, 2);
    b.putU32(vdpa.VDPA_ATTR_DEV_QUEUE_INDEX, 1);
    b.putStr(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_NAME, "received_desc");
    b.putU64(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_VALUE, 417);
    b.putStr(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_NAME, "completed_desc");
    b.putU64(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_VALUE, 0xffff_ffff_ffff_fffe);
}

test "parseDevVStatsMsg pairs names with values" {
    var b = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    vstatsReply(&b);

    var stats = try vdpa.parseDevVStatsMsg(testing.allocator, b.bytes());
    defer stats.deinit(testing.allocator);

    // The result must not point into the message it was parsed from.
    @memset(&b.buf, 0xaa);

    try testing.expectEqualStrings("vd0", stats.getName());
    try testing.expectEqual(@as(u32, 1), stats.queue_index);
    try testing.expectEqual(@as(u64, 0x1_0000_0000), stats.negotiated_features);
    try testing.expectEqual(@as(usize, 2), stats.vendor.len);
    try testing.expectEqualStrings("received_desc", stats.vendor[0].name);
    try testing.expectEqual(@as(u64, 417), stats.vendor[0].value);
    try testing.expectEqualStrings("completed_desc", stats.vendor[1].name);
    try testing.expectEqual(@as(?u64, 0xffff_ffff_ffff_fffe), stats.get("completed_desc"));
    try testing.expectEqual(@as(?u64, null), stats.get("completed"));
}

test "parseDevVStatsMsg: unpaired names and values" {
    var b = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    // A value before any name belongs to nothing.
    b.putU64(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_VALUE, 99);
    // A name without a value reads as zero.
    b.putStr(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_NAME, "first");
    b.putStr(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_NAME, "second");
    b.putU64(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_VALUE, 5);

    var stats = try vdpa.parseDevVStatsMsg(testing.allocator, b.bytes());
    defer stats.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), stats.vendor.len);
    try testing.expectEqual(@as(?u64, 0), stats.get("first"));
    try testing.expectEqual(@as(?u64, 5), stats.get("second"));

    const header_only = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    var none = try vdpa.parseDevVStatsMsg(testing.allocator, header_only.bytes());
    try testing.expectEqual(@as(usize, 0), none.vendor.len);
    // deinit leaves a value that can be released again.
    none.deinit(testing.allocator);
    none.deinit(testing.allocator);
}

test "parseDevVStatsMsg rejects malformed replies without leaking" {
    try testing.expectError(error.InvalidMessage, vdpa.parseDevVStatsMsg(testing.allocator, &.{ 7, 1 }));

    var b = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    vstatsReply(&b);
    const good = b.bytes();
    // Cut inside the last value, after both names were collected.
    try testing.expectError(error.InvalidMessage, vdpa.parseDevVStatsMsg(testing.allocator, good[0 .. good.len - 1]));
    try testing.expectError(error.InvalidMessage, vdpa.parseDevVStatsMsg(testing.allocator, good[0 .. good.len - 9]));

    var short = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    short.putStr(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_NAME, "received_desc");
    short.putU32(vdpa.VDPA_ATTR_DEV_VENDOR_ATTR_VALUE, 1);
    try testing.expectError(error.InvalidMessage, vdpa.parseDevVStatsMsg(testing.allocator, short.bytes()));

    var index = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    index.putU16(vdpa.VDPA_ATTR_DEV_QUEUE_INDEX, 1);
    try testing.expectError(error.InvalidMessage, vdpa.parseDevVStatsMsg(testing.allocator, index.bytes()));
}

fn parseVStatsAndFree(allocator: std.mem.Allocator, data: []const u8) !void {
    var stats = try vdpa.parseDevVStatsMsg(allocator, data);
    stats.deinit(allocator);
}

test "parseDevVStatsMsg releases memory on allocation failure" {
    var b = Builder.init(vdpa.VDPA_CMD_DEV_VSTATS_GET);
    vstatsReply(&b);
    try testing.checkAllAllocationFailures(testing.allocator, parseVStatsAndFree, .{b.bytes()});
}

// =============================================================================
// Running kernel, as root
// =============================================================================

const sim_mgmt_dev = "vdpasim_net";
const test_dev = "zt_vdpa0";

const Env = struct {
    sock: nl.NetlinkSocket,
    family_id: u16,

    // Skips the test on a kernel without vDPA, without the network simulator,
    // or without one of the commands the test needs.
    fn open(commands: []const u8) !Env {
        if (linux.errno(linux.access("/sys/module/vdpa_sim_net", 0)) != .SUCCESS) return error.SkipZigTest;
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
        errdefer sock.close();
        const family = genl.genlFamilyGet(&sock, vdpa.VDPA_GENL_NAME) catch |err| switch (err) {
            error.FamilyNotFound => return error.SkipZigTest,
            else => return err,
        };
        for (commands) |cmd| {
            if (family.findOp(cmd) == null) return error.SkipZigTest;
        }
        var env = Env{ .sock = sock, .family_id = family.id };
        // A leftover of an earlier run that was killed.
        env.delTestDev();
        return env;
    }

    fn close(self: *Env) void {
        self.delTestDev();
        self.sock.close();
    }

    fn newTestDev(self: *Env, params: vdpa.VdpaNewDevParams) !void {
        return vdpa.vdpaNewDev(&self.sock, self.family_id, test_dev, null, sim_mgmt_dev, params);
    }

    fn delTestDev(self: *Env) void {
        vdpa.vdpaDelDev(&self.sock, self.family_id, test_dev) catch {};
    }
};

test "integration: vdpaFamilyId agrees with the controller" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{});
    defer env.close();
    try testing.expectEqual(env.family_id, try vdpa.vdpaFamilyId(&env.sock));
}

test "integration: management device list" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{vdpa.VDPA_CMD_MGMTDEV_GET});
    defer env.close();

    const devs = try vdpa.vdpaGetMgmtDevList(&env.sock, env.family_id, testing.allocator);
    defer testing.allocator.free(devs);

    var found = false;
    for (devs) |*dev| {
        try testing.expect(dev.getDevName().len > 0);
        if (!std.mem.eql(u8, dev.getDevName(), sim_mgmt_dev) or dev.getBusName().len != 0) continue;
        found = true;
        try testing.expect(vdpa.isBitSet(dev.supported_classes, vdpa.VIRTIO_ID_NET));
        try testing.expect(vdpa.isBitSet(dev.supported_features, vdpa.VIRTIO_F_VERSION_1));
        try testing.expect(dev.max_vqs > 0);
    }
    try testing.expect(found);
}

test "integration: management device by bus and name" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{vdpa.VDPA_CMD_MGMTDEV_GET});
    defer env.close();

    const dev = try vdpa.vdpaGetMgmtDevByBusAndName(&env.sock, env.family_id, null, sim_mgmt_dev);
    try testing.expectEqualStrings(sim_mgmt_dev, dev.getDevName());
    try testing.expectEqualStrings("", dev.getBusName());
    try testing.expect(vdpa.isBitSet(dev.supported_classes, vdpa.VIRTIO_ID_NET));

    // An empty bus means the same as none.
    const again = try vdpa.vdpaGetMgmtDevByBusAndName(&env.sock, env.family_id, "", sim_mgmt_dev);
    try testing.expectEqual(dev.supported_features, again.supported_features);

    try testing.expectError(error.NoDevice, vdpa.vdpaGetMgmtDevByBusAndName(&env.sock, env.family_id, "pci", "__should_not_exist"));
    try testing.expectEqual(@as(u32, 19), env.sock.last_errno);
    try testing.expectError(error.NoDevice, vdpa.vdpaGetMgmtDevByBusAndName(&env.sock, env.family_id, null, "__should_not_exist"));
}

test "integration: new device, get by name, del" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{ vdpa.VDPA_CMD_DEV_GET, vdpa.VDPA_CMD_DEV_NEW, vdpa.VDPA_CMD_DEV_DEL });
    defer env.close();

    try env.newTestDev(.{});
    const dev = try vdpa.vdpaGetDevByName(&env.sock, env.family_id, test_dev);
    try testing.expectEqualStrings(test_dev, dev.getName());
    try testing.expectEqual(vdpa.VIRTIO_ID_NET, dev.id);
    try testing.expect(dev.max_vqs > 0);
    try testing.expect(dev.max_vq_size > 0);

    // The name is taken now.
    try testing.expectError(error.AlreadyExists, env.newTestDev(.{}));
    try testing.expectEqual(@as(u32, 17), env.sock.last_errno);

    try vdpa.vdpaDelDev(&env.sock, env.family_id, test_dev);
    try testing.expectError(error.NoDevice, vdpa.vdpaGetDevByName(&env.sock, env.family_id, test_dev));
    try testing.expectError(error.NoDevice, vdpa.vdpaDelDev(&env.sock, env.family_id, test_dev));
}

test "integration: unknown devices" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{ vdpa.VDPA_CMD_DEV_GET, vdpa.VDPA_CMD_DEV_NEW, vdpa.VDPA_CMD_DEV_DEL, vdpa.VDPA_CMD_DEV_CONFIG_GET });
    defer env.close();

    try testing.expectError(error.NoDevice, vdpa.vdpaNewDev(&env.sock, env.family_id, test_dev, null, "__should_not_exist", .{}));
    try testing.expectError(error.NoDevice, vdpa.vdpaDelDev(&env.sock, env.family_id, "__should_not_exist"));
    try testing.expectError(error.NoDevice, vdpa.vdpaGetDevByName(&env.sock, env.family_id, "__should_not_exist"));
    try testing.expectError(error.NoDevice, vdpa.vdpaGetDevConfigByName(&env.sock, env.family_id, "__should_not_exist"));
}

test "integration: device list" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{ vdpa.VDPA_CMD_DEV_GET, vdpa.VDPA_CMD_DEV_NEW });
    defer env.close();

    {
        const before = try vdpa.vdpaGetDevList(&env.sock, env.family_id, testing.allocator);
        defer testing.allocator.free(before);
        for (before) |*dev| try testing.expect(!std.mem.eql(u8, dev.getName(), test_dev));
    }

    try env.newTestDev(.{});
    const devs = try vdpa.vdpaGetDevList(&env.sock, env.family_id, testing.allocator);
    defer testing.allocator.free(devs);

    var found: usize = 0;
    for (devs) |*dev| {
        try testing.expect(dev.getName().len > 0);
        if (!std.mem.eql(u8, dev.getName(), test_dev)) continue;
        found += 1;
        try testing.expectEqual(vdpa.VIRTIO_ID_NET, dev.id);
    }
    try testing.expectEqual(@as(usize, 1), found);
}

test "integration: device config with provisioned mac, mtu and features" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{ vdpa.VDPA_CMD_DEV_GET, vdpa.VDPA_CMD_DEV_NEW, vdpa.VDPA_CMD_DEV_CONFIG_GET });
    defer env.close();

    const mgmt = try vdpa.vdpaGetMgmtDevByBusAndName(&env.sock, env.family_id, null, sim_mgmt_dev);
    const mac = [6]u8{ 0x02, 0x7a, 0x74, 0x00, 0x00, 0x01 };
    // Everything the simulator offers except multiqueue.
    const features = mgmt.supported_features & ~vdpa.setBits(0, &.{vdpa.VIRTIO_NET_F_MQ});
    env.newTestDev(.{ .mac = mac, .mtu = 1400, .features = features }) catch |err| switch (err) {
        // A kernel whose simulator cannot be provisioned.
        error.NotSupported => return error.SkipZigTest,
        else => return err,
    };

    const config = try vdpa.vdpaGetDevConfigByName(&env.sock, env.family_id, test_dev);
    try testing.expectEqualStrings(test_dev, config.getName());
    try testing.expectEqual(vdpa.VIRTIO_ID_NET, config.id);
    try testing.expectEqualSlices(u8, &mac, &config.net.cfg.mac.?);
    try testing.expectEqual(@as(u16, 1400), config.net.cfg.mtu);
    try testing.expectEqual(features, config.features);
    try testing.expect(!vdpa.isBitSet(config.features, vdpa.VIRTIO_NET_F_MQ));
    // A driver can only negotiate what was provisioned.
    try testing.expectEqual(@as(u64, 0), config.negotiated_features & ~features);

    const configs = try vdpa.vdpaGetDevConfigList(&env.sock, env.family_id, testing.allocator);
    defer testing.allocator.free(configs);
    var found: usize = 0;
    for (configs) |*c| {
        if (!std.mem.eql(u8, c.getName(), test_dev)) continue;
        found += 1;
        try testing.expectEqualSlices(u8, &mac, &c.net.cfg.mac.?);
        try testing.expectEqual(@as(u16, 1400), c.net.cfg.mtu);
    }
    try testing.expectEqual(@as(usize, 1), found);
}

test "integration: default device config" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{ vdpa.VDPA_CMD_DEV_GET, vdpa.VDPA_CMD_DEV_NEW, vdpa.VDPA_CMD_DEV_CONFIG_GET });
    defer env.close();

    try env.newTestDev(.{});
    const config = try vdpa.vdpaGetDevConfigByName(&env.sock, env.family_id, test_dev);
    try testing.expectEqualStrings(test_dev, config.getName());
    try testing.expectEqual(vdpa.VIRTIO_ID_NET, config.id);
    try testing.expect(config.net.cfg.mac != null);
    try testing.expect(config.net.cfg.mtu >= 68);
}

test "integration: parameters the simulator rejects" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{ vdpa.VDPA_CMD_DEV_GET, vdpa.VDPA_CMD_DEV_NEW });
    defer env.close();

    // The simulator has a fixed number of queue pairs.
    try testing.expectError(error.NotSupported, env.newTestDev(.{ .max_vqp = 4 }));
    try testing.expectError(error.NoDevice, vdpa.vdpaGetDevByName(&env.sock, env.family_id, test_dev));
}

// Best effort: the file may not exist, and the kernel may refuse the write.
fn sysfsWrite(comptime path: [*:0]const u8, text: []const u8) void {
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    _ = linux.write(fd, text.ptr, text.len);
}

test "integration: vstats" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open(&.{ vdpa.VDPA_CMD_DEV_NEW, vdpa.VDPA_CMD_DEV_VSTATS_GET });
    defer env.close();

    try testing.expectError(error.NoDevice, vdpa.vdpaGetDevVStats(&env.sock, env.family_id, "__should_not_exist", 0, testing.allocator));

    try env.newTestDev(.{});
    // Statistics need a virtio driver on the device; whichever vdpa bus
    // driver registered first has claimed it.
    sysfsWrite("/sys/bus/vdpa/drivers/vhost_vdpa/unbind", test_dev);
    sysfsWrite("/sys/bus/vdpa/drivers/virtio_vdpa/bind", test_dev);
    var stats = vdpa.vdpaGetDevVStats(&env.sock, env.family_id, test_dev, 0, testing.allocator) catch |err| {
        // EAGAIN: no virtio driver has bound to the device and negotiated
        // features, which statistics need.
        if (err == error.NetlinkError and env.sock.last_errno == 11) return error.SkipZigTest;
        return err;
    };
    defer stats.deinit(testing.allocator);

    try testing.expectEqualStrings(test_dev, stats.getName());
    try testing.expectEqual(@as(u32, 0), stats.queue_index);
    try testing.expect(stats.negotiated_features != 0);
    try testing.expect(stats.vendor.len > 0);
    for (stats.vendor) |entry| try testing.expect(entry.name.len > 0);
    try testing.expect(stats.get("rx packets") != null);

    // The configuration reports the same negotiated features.
    const config = try vdpa.vdpaGetDevConfigByName(&env.sock, env.family_id, test_dev);
    try testing.expectEqual(stats.negotiated_features, config.negotiated_features);
    try testing.expectEqual(@as(u64, 0), config.negotiated_features & ~config.features);

    // A queue the device does not have.
    try testing.expectError(error.NetlinkError, vdpa.vdpaGetDevVStats(&env.sock, env.family_id, test_dev, 0xffff, testing.allocator));
    try testing.expectEqual(@as(u32, 34), env.sock.last_errno);
}
