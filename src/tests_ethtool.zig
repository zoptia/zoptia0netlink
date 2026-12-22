const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const genl = @import("genl.zig");
const ethtool = @import("ethtool.zig");
const link = @import("link.zig");
const types = @import("types.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// An arbitrary family id for requests that are only built, never sent.
const fam: u16 = 21;

const a31: [31]u8 = @splat('a');
const a32: [32]u8 = @splat('a');
const x31: [31]u8 = @splat('x');
const x32: [32]u8 = @splat('x');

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

fn collectAttrs(data: []const u8, out: []RawAttr) ![]RawAttr {
    var iter = RawIterator{ .data = data };
    var n: usize = 0;
    while (try iter.next()) |attr| {
        if (n == out.len) return error.TestUnexpectedResult;
        out[n] = attr;
        n += 1;
    }
    return out[0..n];
}

// The attributes of a built request, after checking its genlmsghdr.
fn requestAttrs(req: *const nl.NetlinkRequest, cmd: u8) ![]const u8 {
    try testing.expectEqualSlices(u8, &.{ cmd, ethtool.ETHTOOL_GENL_VERSION, 0, 0 }, req.data_buf[0..4]);
    return req.data_buf[4..req.data_len];
}

// Check that `attr` is the nested request header naming `ifindex`.
fn expectHeader(attr: RawAttr, header_type: u16, ifindex: u32) !void {
    try testing.expectEqual(header_type | nl.NLA_F_NESTED, attr.type_);
    var buf: [2]RawAttr = undefined;
    const inner = try collectAttrs(attr.data, &buf);
    try testing.expectEqual(@as(usize, 1), inner.len);
    try testing.expectEqual(ethtool.ETHTOOL_A_HEADER_DEV_INDEX, inner[0].type_);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(ifindex), inner[0].data);
}

// Hand-builds kernel replies.
const ReplyBuilder = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,

    fn init(cmd: u8) ReplyBuilder {
        var b = ReplyBuilder{};
        const hdr = nl.GenlMsgHdr{ .cmd = cmd, .version = ethtool.ETHTOOL_GENL_VERSION };
        @memcpy(b.buf[0..4], std.mem.asBytes(&hdr));
        b.len = 4;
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

    const Bit = struct { name: []const u8, value: bool };

    // A verbose bitset the way the kernel sends it: index, name, value flag.
    fn bitset(self: *ReplyBuilder, attr_type: u16, bits: []const Bit, no_mask: bool) void {
        const set = self.begin(attr_type | nl.NLA_F_NESTED);
        if (no_mask) self.put(ethtool.ETHTOOL_A_BITSET_NOMASK, &.{});
        const list = self.begin(ethtool.ETHTOOL_A_BITSET_BITS | nl.NLA_F_NESTED);
        for (bits, 0..) |bit, i| {
            const entry = self.begin(ethtool.ETHTOOL_A_BITSET_BITS_BIT | nl.NLA_F_NESTED);
            self.put(ethtool.ETHTOOL_A_BITSET_BIT_INDEX, &nl.uint32Attr(@intCast(i)));
            var name_buf: [64]u8 = undefined;
            @memcpy(name_buf[0..bit.name.len], bit.name);
            name_buf[bit.name.len] = 0;
            self.put(ethtool.ETHTOOL_A_BITSET_BIT_NAME, name_buf[0 .. bit.name.len + 1]);
            if (bit.value) self.put(ethtool.ETHTOOL_A_BITSET_BIT_VALUE, &.{});
            self.end(entry);
        }
        self.end(list);
        self.end(set);
    }

    // A bitset holding a single bit with exactly the given fields.
    fn bitsetWithFields(self: *ReplyBuilder, attr_type: u16, fields: []const RawAttr) void {
        const set = self.begin(attr_type | nl.NLA_F_NESTED);
        const list = self.begin(ethtool.ETHTOOL_A_BITSET_BITS | nl.NLA_F_NESTED);
        const entry = self.begin(ethtool.ETHTOOL_A_BITSET_BITS_BIT | nl.NLA_F_NESTED);
        for (fields) |field| self.put(field.type_, field.data);
        self.end(entry);
        self.end(list);
        self.end(set);
    }

    fn bytes(self: *const ReplyBuilder) []const u8 {
        return self.buf[0..self.len];
    }
};

// =============================================================================
// ethtool netlink: request encoding and reply decoding (no kernel involved)
// =============================================================================

test "ethtool netlink constants match the kernel headers" {
    try testing.expectEqual(@as(u8, 11), ethtool.ETHTOOL_MSG_FEATURES_GET);
    try testing.expectEqual(@as(u8, 12), ethtool.ETHTOOL_MSG_FEATURES_SET);
    try testing.expectEqual(@as(u8, 15), ethtool.ETHTOOL_MSG_RINGS_GET);
    try testing.expectEqual(@as(u8, 16), ethtool.ETHTOOL_MSG_RINGS_SET);
    try testing.expectEqual(@as(u8, 38), ethtool.ETHTOOL_MSG_RSS_GET);
    try testing.expectEqual(@as(u8, 48), ethtool.ETHTOOL_MSG_RSS_SET);
    try testing.expectEqual(@as(u16, 5), ethtool.ETHTOOL_A_FEATURES_NOCHANGE);
    try testing.expectEqual(@as(u16, 18), ethtool.ETHTOOL_A_RINGS_HDS_THRESH_MAX);
    try testing.expectEqual(@as(u16, 8), ethtool.ETHTOOL_A_RSS_FLOW_HASH);
    try testing.expectEqual(@as(u16, 5), ethtool.ETHTOOL_A_BITSET_MASK);
    try testing.expectEqual(@as(u16, 3), ethtool.ETHTOOL_A_BITSET_BIT_VALUE);
}

test "request header is a nested device index" {
    const req = try ethtool.buildRingsGetRequest(fam, 42);
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST, req.hdr.flags);

    var expected: [16]u8 = undefined;
    @memcpy(expected[0..4], &[_]u8{ ethtool.ETHTOOL_MSG_RINGS_GET, 1, 0, 0 });
    std.mem.writeInt(u16, expected[4..6], 12, native_endian);
    std.mem.writeInt(u16, expected[6..8], ethtool.ETHTOOL_A_RINGS_HEADER | nl.NLA_F_NESTED, native_endian);
    std.mem.writeInt(u16, expected[8..10], 8, native_endian);
    std.mem.writeInt(u16, expected[10..12], ethtool.ETHTOOL_A_HEADER_DEV_INDEX, native_endian);
    std.mem.writeInt(u32, expected[12..16], 42, native_endian);
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "requests reject invalid interface indexes" {
    try testing.expectError(error.InvalidIfIndex, ethtool.buildRingsGetRequest(fam, 0));
    try testing.expectError(error.InvalidIfIndex, ethtool.buildRingsGetRequest(fam, -1));
    try testing.expectError(error.InvalidIfIndex, ethtool.buildFeaturesGetRequest(fam, 0));
    try testing.expectError(error.InvalidIfIndex, ethtool.buildFeaturesSetRequest(fam, 0, &.{.{ .name = "rx-gro", .enable = true }}));
    try testing.expectError(error.InvalidIfIndex, ethtool.buildRingsSetRequest(fam, -5, .{}));
    try testing.expectError(error.InvalidIfIndex, ethtool.buildRssGetRequest(fam, 0, 0));
    try testing.expectError(error.InvalidIfIndex, ethtool.buildRssSetRequest(fam, 0, 0, .{}));
    _ = try ethtool.buildRingsGetRequest(fam, std.math.maxInt(i32));
}

// ---- features ----------------------------------------------------------------

test "features get request" {
    const req = try ethtool.buildFeaturesGetRequest(fam, 7);
    try testing.expectEqual(nl.NLM_F_REQUEST, req.hdr.flags);
    var buf: [4]RawAttr = undefined;
    const attrs = try collectAttrs(try requestAttrs(&req, ethtool.ETHTOOL_MSG_FEATURES_GET), &buf);
    try testing.expectEqual(@as(usize, 1), attrs.len);
    try expectHeader(attrs[0], ethtool.ETHTOOL_A_FEATURES_HEADER, 7);
}

test "features set request wire format" {
    const req = try ethtool.buildFeaturesSetRequest(fam, 7, &.{
        .{ .name = "rx-gro-hw", .enable = true },
        .{ .name = "tx-checksum-ipv4", .enable = false },
    });
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, req.hdr.flags);

    var top_buf: [4]RawAttr = undefined;
    const top = try collectAttrs(try requestAttrs(&req, ethtool.ETHTOOL_MSG_FEATURES_SET), &top_buf);
    try testing.expectEqual(@as(usize, 2), top.len);
    try expectHeader(top[0], ethtool.ETHTOOL_A_FEATURES_HEADER, 7);
    try testing.expectEqual(ethtool.ETHTOOL_A_FEATURES_WANTED | nl.NLA_F_NESTED, top[1].type_);

    // No NOMASK flag: the named bits form the mask of features to change.
    var set_buf: [4]RawAttr = undefined;
    const set = try collectAttrs(top[1].data, &set_buf);
    try testing.expectEqual(@as(usize, 1), set.len);
    try testing.expectEqual(ethtool.ETHTOOL_A_BITSET_BITS | nl.NLA_F_NESTED, set[0].type_);

    var bits_buf: [4]RawAttr = undefined;
    const bits = try collectAttrs(set[0].data, &bits_buf);
    try testing.expectEqual(@as(usize, 2), bits.len);

    var field_buf: [4]RawAttr = undefined;
    try testing.expectEqual(ethtool.ETHTOOL_A_BITSET_BITS_BIT | nl.NLA_F_NESTED, bits[0].type_);
    var fields = try collectAttrs(bits[0].data, &field_buf);
    try testing.expectEqual(@as(usize, 2), fields.len);
    try testing.expectEqual(ethtool.ETHTOOL_A_BITSET_BIT_NAME, fields[0].type_);
    try testing.expectEqualSlices(u8, "rx-gro-hw\x00", fields[0].data);
    try testing.expectEqual(ethtool.ETHTOOL_A_BITSET_BIT_VALUE, fields[1].type_);
    try testing.expectEqual(@as(usize, 0), fields[1].data.len);

    try testing.expectEqual(ethtool.ETHTOOL_A_BITSET_BITS_BIT | nl.NLA_F_NESTED, bits[1].type_);
    fields = try collectAttrs(bits[1].data, &field_buf);
    try testing.expectEqual(@as(usize, 1), fields.len);
    try testing.expectEqual(ethtool.ETHTOOL_A_BITSET_BIT_NAME, fields[0].type_);
    try testing.expectEqualSlices(u8, "tx-checksum-ipv4\x00", fields[0].data);
}

test "features set request rejects invalid configurations" {
    const S = ethtool.NetDevFeatureSetting;
    try testing.expectError(error.InvalidConfig, ethtool.buildFeaturesSetRequest(fam, 1, &.{}));
    try testing.expectError(error.InvalidConfig, ethtool.buildFeaturesSetRequest(fam, 1, &[_]S{.{ .name = "", .enable = true }}));
    try testing.expectError(error.InvalidConfig, ethtool.buildFeaturesSetRequest(fam, 1, &[_]S{.{ .name = "bad\x00name", .enable = true }}));
    try testing.expectError(error.InvalidConfig, ethtool.buildFeaturesSetRequest(fam, 1, &[_]S{
        .{ .name = "rx-gro", .enable = true },
        .{ .name = "tx-tso", .enable = true },
        .{ .name = "rx-gro", .enable = false },
    }));
    // Names are bounded by ETH_GSTRING_LEN including the terminator.
    _ = try ethtool.buildFeaturesSetRequest(fam, 1, &[_]S{.{ .name = &a31, .enable = true }});
    try testing.expectError(error.InvalidConfig, ethtool.buildFeaturesSetRequest(fam, 1, &[_]S{.{ .name = &a32, .enable = true }}));
}

test "features set request reports overflow instead of truncating" {
    const S = ethtool.NetDevFeatureSetting;
    var names: [200][24]u8 = undefined;
    var config: [200]S = undefined;
    for (&names, &config, 0..) |*name, *setting, i| {
        _ = std.fmt.bufPrint(name, "feature-name-number-{d:0>4}", .{i}) catch unreachable;
        setting.* = .{ .name = name, .enable = true };
    }
    // Each bit takes 36 bytes, so about a hundred fit in the 4096-byte buffer.
    _ = try ethtool.buildFeaturesSetRequest(fam, 1, config[0..100]);
    try testing.expectError(error.RequestTooLarge, ethtool.buildFeaturesSetRequest(fam, 1, &config));
}

test "parseFeaturesMsg merges the four bitsets" {
    var b = ReplyBuilder.init(ethtool.ETHTOOL_MSG_FEATURES_GET + 1);
    const header = b.begin(ethtool.ETHTOOL_A_FEATURES_HEADER | nl.NLA_F_NESTED);
    b.put(ethtool.ETHTOOL_A_HEADER_DEV_INDEX, &nl.uint32Attr(1));
    b.end(header);
    b.bitset(ethtool.ETHTOOL_A_FEATURES_HW, &.{
        .{ .name = "rx-gro-hw", .value = true },
        .{ .name = "tx-generic-segmentation", .value = true },
    }, true);
    b.bitset(ethtool.ETHTOOL_A_FEATURES_WANTED, &.{
        .{ .name = "rx-gro-hw", .value = false },
        .{ .name = "tx-generic-segmentation", .value = true },
    }, false);
    b.bitset(ethtool.ETHTOOL_A_FEATURES_ACTIVE, &.{
        .{ .name = "rx-gro-hw", .value = false },
        .{ .name = "tx-generic-segmentation", .value = true },
    }, false);
    // In a bitset without a mask, a listed bit is set even without its flag.
    b.bitset(ethtool.ETHTOOL_A_FEATURES_NOCHANGE, &.{
        .{ .name = "tx-generic-segmentation", .value = false },
        .{ .name = "netns-local", .value = true },
    }, true);

    var features = try ethtool.parseFeaturesMsg(testing.allocator, b.bytes());
    defer features.deinit(testing.allocator);

    try testing.expectEqual(@as(usize, 3), features.entries.len);
    try testing.expectEqualStrings("rx-gro-hw", features.entries[0].getName());
    try testing.expectEqual(ethtool.NetDevFeature{ .hardware = true }, features.get("rx-gro-hw").?);
    try testing.expectEqual(
        ethtool.NetDevFeature{ .hardware = true, .wanted = true, .active = true, .no_change = true },
        features.get("tx-generic-segmentation").?,
    );
    try testing.expectEqual(ethtool.NetDevFeature{ .no_change = true }, features.get("netns-local").?);
    try testing.expect(features.get("rx-gro") == null);
    try testing.expect(features.get("") == null);
}

test "parseFeaturesMsg with no bitsets and with a short message" {
    var b = ReplyBuilder.init(12);
    var features = try ethtool.parseFeaturesMsg(testing.allocator, b.bytes());
    try testing.expectEqual(@as(usize, 0), features.entries.len);
    features.deinit(testing.allocator);

    try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesMsg(testing.allocator, &.{ 12, 1, 0 }));
    try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesSetReply(&.{}));
    try testing.expectError(error.InvalidMessage, ethtool.parseRingsMsg(&.{ 1, 2 }));
    try testing.expectError(error.InvalidMessage, ethtool.parseRssMsg(testing.allocator, &.{1}, 0));
}

test "feature bitset accepts a name without terminator" {
    var b = ReplyBuilder.init(12);
    b.bitsetWithFields(ethtool.ETHTOOL_A_FEATURES_ACTIVE, &.{
        .{ .type_ = ethtool.ETHTOOL_A_BITSET_BIT_NAME, .data = "rx-gro-hw" },
        .{ .type_ = ethtool.ETHTOOL_A_BITSET_BIT_VALUE, .data = &.{} },
    });
    var features = try ethtool.parseFeaturesMsg(testing.allocator, b.bytes());
    defer features.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), features.entries.len);
    try testing.expectEqual(ethtool.NetDevFeature{ .active = true }, features.get("rx-gro-hw").?);
}

test "feature bitset skips unnamed bits" {
    var b = ReplyBuilder.init(12);
    b.bitset(ethtool.ETHTOOL_A_FEATURES_ACTIVE, &.{
        .{ .name = "", .value = true },
        .{ .name = "rx-gro", .value = true },
        .{ .name = "", .value = true },
    }, true);
    var features = try ethtool.parseFeaturesMsg(testing.allocator, b.bytes());
    defer features.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), features.entries.len);
    try testing.expectEqualStrings("rx-gro", features.entries[0].getName());
}

test "feature bitset rejects malformed data" {
    const allocator = testing.allocator;
    const active = ethtool.ETHTOOL_A_FEATURES_ACTIVE;

    // The compact form, by value or by mask.
    for ([_]u16{ ethtool.ETHTOOL_A_BITSET_VALUE, ethtool.ETHTOOL_A_BITSET_MASK }) |compact| {
        var b = ReplyBuilder.init(12);
        const set = b.begin(active | nl.NLA_F_NESTED);
        b.put(compact, &.{ 1, 0, 0, 0 });
        const list = b.begin(ethtool.ETHTOOL_A_BITSET_BITS | nl.NLA_F_NESTED);
        b.end(list);
        b.end(set);
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesMsg(allocator, b.bytes()));
    }
    {
        // No list of bits at all.
        var b = ReplyBuilder.init(12);
        b.put(active, &.{});
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesMsg(allocator, b.bytes()));
    }
    {
        // The NOMASK flag with a payload.
        var b = ReplyBuilder.init(12);
        const set = b.begin(active | nl.NLA_F_NESTED);
        b.put(ethtool.ETHTOOL_A_BITSET_NOMASK, &.{1});
        const list = b.begin(ethtool.ETHTOOL_A_BITSET_BITS | nl.NLA_F_NESTED);
        b.end(list);
        b.end(set);
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesMsg(allocator, b.bytes()));
    }

    const name = ethtool.ETHTOOL_A_BITSET_BIT_NAME;
    const value = ethtool.ETHTOOL_A_BITSET_BIT_VALUE;
    const index = ethtool.ETHTOOL_A_BITSET_BIT_INDEX;
    const bad_bits = [_][]const RawAttr{
        // A bit without a name.
        &.{.{ .type_ = index, .data = &.{ 3, 0, 0, 0 } }},
        // A value flag with a payload.
        &.{ .{ .type_ = name, .data = "rx-gro\x00" }, .{ .type_ = value, .data = &.{1} } },
        // A NUL inside the name.
        &.{.{ .type_ = name, .data = "rx\x00gro\x00" }},
        // A name longer than an ethtool string.
        &.{.{ .type_ = name, .data = &(x32 ++ [_]u8{0}) }},
    };
    for (bad_bits) |fields| {
        var b = ReplyBuilder.init(12);
        b.bitsetWithFields(active, fields);
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesMsg(allocator, b.bytes()));
    }
    {
        // The longest name that fits is fine.
        var b = ReplyBuilder.init(12);
        b.bitsetWithFields(active, &.{.{ .type_ = name, .data = &(x31 ++ [_]u8{0}) }});
        var features = try ethtool.parseFeaturesMsg(allocator, b.bytes());
        defer features.deinit(allocator);
        try testing.expectEqual(@as(usize, 31), features.entries[0].getName().len);
    }
    {
        // One name twice in the same bitset, after another feature was stored.
        var b = ReplyBuilder.init(12);
        b.bitset(ethtool.ETHTOOL_A_FEATURES_HW, &.{.{ .name = "tx-tso", .value = true }}, true);
        b.bitset(active, &.{
            .{ .name = "rx-gro", .value = true },
            .{ .name = "tx-tso", .value = true },
            .{ .name = "rx-gro", .value = false },
        }, false);
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesMsg(allocator, b.bytes()));
    }
}

test "parseFeaturesMsg releases memory on allocation failure" {
    var b = ReplyBuilder.init(12);
    b.bitset(ethtool.ETHTOOL_A_FEATURES_HW, &.{
        .{ .name = "a", .value = true },
        .{ .name = "b", .value = true },
        .{ .name = "c", .value = true },
    }, true);
    b.bitset(ethtool.ETHTOOL_A_FEATURES_ACTIVE, &.{.{ .name = "d", .value = true }}, false);

    const Check = struct {
        fn run(allocator: std.mem.Allocator, data: []const u8) !void {
            var features = try ethtool.parseFeaturesMsg(allocator, data);
            features.deinit(allocator);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Check.run, .{b.bytes()});
}

test "parseFeaturesSetReply" {
    {
        // Nothing left unapplied: an empty wanted bitset.
        var b = ReplyBuilder.init(ethtool.ETHTOOL_MSG_FEATURES_SET + 1);
        b.bitset(ethtool.ETHTOOL_A_FEATURES_WANTED, &.{}, false);
        b.bitset(ethtool.ETHTOOL_A_FEATURES_ACTIVE, &.{.{ .name = "rx-gro-hw", .value = true }}, false);
        try ethtool.parseFeaturesSetReply(b.bytes());
    }
    {
        var b = ReplyBuilder.init(ethtool.ETHTOOL_MSG_FEATURES_SET + 1);
        b.bitset(ethtool.ETHTOOL_A_FEATURES_WANTED, &.{
            .{ .name = "tx-checksum-ipv4", .value = false },
            .{ .name = "rx-gro-hw", .value = true },
        }, false);
        b.bitset(ethtool.ETHTOOL_A_FEATURES_ACTIVE, &.{}, false);
        try testing.expectError(error.FeaturesNotApplied, ethtool.parseFeaturesSetReply(b.bytes()));
    }
    {
        // A single cleared bit is still an unapplied change.
        var b = ReplyBuilder.init(ethtool.ETHTOOL_MSG_FEATURES_SET + 1);
        b.bitset(ethtool.ETHTOOL_A_FEATURES_WANTED, &.{.{ .name = "rx-gro", .value = false }}, false);
        b.bitset(ethtool.ETHTOOL_A_FEATURES_ACTIVE, &.{}, false);
        try testing.expectError(error.FeaturesNotApplied, ethtool.parseFeaturesSetReply(b.bytes()));
    }
}

test "parseFeaturesSetReply rejects malformed replies" {
    const wanted = ethtool.ETHTOOL_A_FEATURES_WANTED;
    const active = ethtool.ETHTOOL_A_FEATURES_ACTIVE;
    {
        var b = ReplyBuilder.init(13);
        b.bitset(active, &.{}, false);
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesSetReply(b.bytes()));
    }
    {
        var b = ReplyBuilder.init(13);
        b.bitset(wanted, &.{}, false);
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesSetReply(b.bytes()));
    }
    {
        // An active bitset without its list of bits.
        var b = ReplyBuilder.init(13);
        b.bitset(wanted, &.{}, false);
        b.put(active, &.{});
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesSetReply(b.bytes()));
    }
    {
        // A malformed bit in the active bitset.
        var b = ReplyBuilder.init(13);
        b.bitset(wanted, &.{}, false);
        b.bitsetWithFields(active, &.{.{ .type_ = ethtool.ETHTOOL_A_BITSET_BIT_INDEX, .data = &.{ 1, 0, 0, 0 } }});
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesSetReply(b.bytes()));
    }
    inline for (.{ wanted, active }) |twice| {
        var b = ReplyBuilder.init(13);
        b.bitset(wanted, &.{}, false);
        b.bitset(active, &.{}, false);
        b.bitset(twice, &.{}, false);
        try testing.expectError(error.InvalidMessage, ethtool.parseFeaturesSetReply(b.bytes()));
    }
}

test "verifyFeatureStates" {
    var entries = [_]ethtool.NetDevFeatureEntry{.{ .feature = .{ .active = true } }};
    @memcpy(entries[0].name[0..9], "rx-gro-hw");
    entries[0].name_len = 9;
    const features = ethtool.NetDevFeatures{ .entries = &entries };

    try ethtool.verifyFeatureStates(&.{.{ .name = "rx-gro-hw", .enable = true }}, &features);
    try testing.expectError(error.FeaturesNotApplied, ethtool.verifyFeatureStates(&.{.{ .name = "rx-gro-hw", .enable = false }}, &features));
    // A feature the device does not report cannot have been applied, in
    // either direction.
    try testing.expectError(error.FeaturesNotApplied, ethtool.verifyFeatureStates(&.{.{ .name = "tx-checksum-ipv4", .enable = false }}, &features));
    try testing.expectError(error.FeaturesNotApplied, ethtool.verifyFeatureStates(&.{
        .{ .name = "rx-gro-hw", .enable = true },
        .{ .name = "tx-checksum-ipv4", .enable = true },
    }, &features));
}

// ---- rings -------------------------------------------------------------------

test "parseRingsMsg decodes every attribute" {
    var b = ReplyBuilder.init(ethtool.ETHTOOL_MSG_RINGS_GET + 1);
    b.put(ethtool.ETHTOOL_A_RINGS_RX_MAX, &nl.uint32Attr(1));
    b.put(ethtool.ETHTOOL_A_RINGS_RX_MINI_MAX, &nl.uint32Attr(2));
    b.put(ethtool.ETHTOOL_A_RINGS_RX_JUMBO_MAX, &nl.uint32Attr(3));
    b.put(ethtool.ETHTOOL_A_RINGS_TX_MAX, &nl.uint32Attr(4));
    b.put(ethtool.ETHTOOL_A_RINGS_RX, &nl.uint32Attr(5));
    b.put(ethtool.ETHTOOL_A_RINGS_RX_MINI, &nl.uint32Attr(6));
    b.put(ethtool.ETHTOOL_A_RINGS_RX_JUMBO, &nl.uint32Attr(7));
    b.put(ethtool.ETHTOOL_A_RINGS_TX, &nl.uint32Attr(8));
    b.put(ethtool.ETHTOOL_A_RINGS_RX_BUF_LEN, &nl.uint32Attr(9));
    b.put(ethtool.ETHTOOL_A_RINGS_TCP_DATA_SPLIT, &.{2});
    b.put(ethtool.ETHTOOL_A_RINGS_CQE_SIZE, &nl.uint32Attr(10));
    b.put(ethtool.ETHTOOL_A_RINGS_TX_PUSH, &.{1});
    b.put(ethtool.ETHTOOL_A_RINGS_RX_PUSH, &.{0});
    b.put(ethtool.ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN, &nl.uint32Attr(11));
    b.put(ethtool.ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN_MAX, &nl.uint32Attr(12));
    b.put(ethtool.ETHTOOL_A_RINGS_HDS_THRESH, &nl.uint32Attr(13));
    b.put(ethtool.ETHTOOL_A_RINGS_HDS_THRESH_MAX, &nl.uint32Attr(14));
    b.put(99, &nl.uint32Attr(15));

    try testing.expectEqual(ethtool.NetDevRings{
        .rx_max = 1,
        .rx_mini_max = 2,
        .rx_jumbo_max = 3,
        .tx_max = 4,
        .rx = 5,
        .rx_mini = 6,
        .rx_jumbo = 7,
        .tx = 8,
        .rx_buf_len = 9,
        .tcp_data_split = .enabled,
        .cqe_size = 10,
        .tx_push = true,
        .rx_push = false,
        .tx_push_buf_len = 11,
        .tx_push_buf_len_max = 12,
        .hds_threshold = 13,
        .hds_threshold_max = 14,
    }, try ethtool.parseRingsMsg(b.bytes()));
}

test "parseRingsMsg edge cases" {
    {
        var b = ReplyBuilder.init(16);
        try testing.expectEqual(ethtool.NetDevRings{}, try ethtool.parseRingsMsg(b.bytes()));
    }
    {
        var b = ReplyBuilder.init(16);
        b.put(ethtool.ETHTOOL_A_RINGS_RX, &.{ 1, 2, 3 });
        try testing.expectError(error.InvalidMessage, ethtool.parseRingsMsg(b.bytes()));
    }
    {
        var b = ReplyBuilder.init(16);
        b.put(ethtool.ETHTOOL_A_RINGS_TX_MAX, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
        try testing.expectError(error.InvalidMessage, ethtool.parseRingsMsg(b.bytes()));
    }
    {
        var b = ReplyBuilder.init(16);
        b.put(ethtool.ETHTOOL_A_RINGS_TCP_DATA_SPLIT, &.{ 1, 2 });
        try testing.expectError(error.InvalidMessage, ethtool.parseRingsMsg(b.bytes()));
    }
    {
        var b = ReplyBuilder.init(16);
        b.put(ethtool.ETHTOOL_A_RINGS_RX_PUSH, &.{});
        try testing.expectError(error.InvalidMessage, ethtool.parseRingsMsg(b.bytes()));
    }
    {
        // A split mode newer than this library is kept as its number.
        var b = ReplyBuilder.init(16);
        b.put(ethtool.ETHTOOL_A_RINGS_TCP_DATA_SPLIT, &.{7});
        b.put(ethtool.ETHTOOL_A_RINGS_RX_PUSH, &.{0xff});
        const rings = try ethtool.parseRingsMsg(b.bytes());
        try testing.expectEqual(@as(u8, 7), @backingInt(rings.tcp_data_split));
        try testing.expect(rings.rx_push);
    }
}

test "rings set request encodes only the given fields" {
    const req = try ethtool.buildRingsSetRequest(fam, 7, .{
        .rx = 128,
        .tx = 256,
        .tcp_data_split = .enabled,
        .tx_push = true,
        .rx_push = false,
        .hds_threshold = 64,
    });
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, req.hdr.flags);

    var buf: [16]RawAttr = undefined;
    const attrs = try collectAttrs(try requestAttrs(&req, ethtool.ETHTOOL_MSG_RINGS_SET), &buf);
    try testing.expectEqual(@as(usize, 7), attrs.len);
    try expectHeader(attrs[0], ethtool.ETHTOOL_A_RINGS_HEADER, 7);

    const expected = [_]RawAttr{
        .{ .type_ = ethtool.ETHTOOL_A_RINGS_RX, .data = &nl.uint32Attr(128) },
        .{ .type_ = ethtool.ETHTOOL_A_RINGS_TX, .data = &nl.uint32Attr(256) },
        .{ .type_ = ethtool.ETHTOOL_A_RINGS_TCP_DATA_SPLIT, .data = &.{2} },
        .{ .type_ = ethtool.ETHTOOL_A_RINGS_TX_PUSH, .data = &.{1} },
        .{ .type_ = ethtool.ETHTOOL_A_RINGS_RX_PUSH, .data = &.{0} },
        .{ .type_ = ethtool.ETHTOOL_A_RINGS_HDS_THRESH, .data = &nl.uint32Attr(64) },
    };
    for (expected, attrs[1..]) |want, got| {
        try testing.expectEqual(want.type_, got.type_);
        try testing.expectEqualSlices(u8, want.data, got.data);
    }
}

test "rings set request with every field and with none" {
    const full = try ethtool.buildRingsSetRequest(fam, 3, .{
        .rx = 1,
        .rx_mini = 2,
        .rx_jumbo = 3,
        .tx = 4,
        .rx_buf_len = 5,
        .tcp_data_split = .unknown,
        .cqe_size = 6,
        .tx_push = false,
        .rx_push = true,
        .tx_push_buf_len = 0,
        .hds_threshold = 0,
    });
    var buf: [16]RawAttr = undefined;
    const attrs = try collectAttrs(try requestAttrs(&full, ethtool.ETHTOOL_MSG_RINGS_SET), &buf);
    const types_ = [_]u16{
        ethtool.ETHTOOL_A_RINGS_HEADER | nl.NLA_F_NESTED,
        ethtool.ETHTOOL_A_RINGS_RX,
        ethtool.ETHTOOL_A_RINGS_RX_MINI,
        ethtool.ETHTOOL_A_RINGS_RX_JUMBO,
        ethtool.ETHTOOL_A_RINGS_TX,
        ethtool.ETHTOOL_A_RINGS_RX_BUF_LEN,
        ethtool.ETHTOOL_A_RINGS_TCP_DATA_SPLIT,
        ethtool.ETHTOOL_A_RINGS_CQE_SIZE,
        ethtool.ETHTOOL_A_RINGS_TX_PUSH,
        ethtool.ETHTOOL_A_RINGS_RX_PUSH,
        ethtool.ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN,
        ethtool.ETHTOOL_A_RINGS_HDS_THRESH,
    };
    try testing.expectEqual(types_.len, attrs.len);
    for (types_, attrs) |want, got| try testing.expectEqual(want, got.type_);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(5), attrs[5].data);
    try testing.expectEqualSlices(u8, &.{0}, attrs[6].data);
    try testing.expectEqualSlices(u8, &.{1}, attrs[9].data);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), attrs[11].data);

    const empty = try ethtool.buildRingsSetRequest(fam, 3, .{});
    const only_header = try collectAttrs(try requestAttrs(&empty, ethtool.ETHTOOL_MSG_RINGS_SET), &buf);
    try testing.expectEqual(@as(usize, 1), only_header.len);
}

test "rings set request rejects invalid values" {
    try testing.expectError(error.InvalidConfig, ethtool.buildRingsSetRequest(fam, 1, .{ .tcp_data_split = @fromBackingInt(@as(u8, 3)) }));
    try testing.expectError(error.InvalidConfig, ethtool.buildRingsSetRequest(fam, 1, .{ .rx_buf_len = 0 }));
    try testing.expectError(error.InvalidConfig, ethtool.buildRingsSetRequest(fam, 1, .{ .cqe_size = 0 }));
    _ = try ethtool.buildRingsSetRequest(fam, 1, .{ .rx = 0, .tx = 0 });
}

// ---- RSS ---------------------------------------------------------------------

test "parseRssMsg decodes a context" {
    var key = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    var indir: [8]u8 = undefined;
    @memcpy(indir[0..4], &nl.uint32Attr(3));
    @memcpy(indir[4..8], &nl.uint32Attr(1));

    var b = ReplyBuilder.init(ethtool.ETHTOOL_MSG_RSS_GET + 1);
    b.put(ethtool.ETHTOOL_A_RSS_CONTEXT, &nl.uint32Attr(4));
    b.put(ethtool.ETHTOOL_A_RSS_HFUNC, &nl.uint32Attr(1));
    b.put(ethtool.ETHTOOL_A_RSS_INDIR, &indir);
    b.put(ethtool.ETHTOOL_A_RSS_HKEY, &key);
    b.put(ethtool.ETHTOOL_A_RSS_INPUT_XFRM, &nl.uint32Attr(1));

    var rss = try ethtool.parseRssMsg(testing.allocator, b.bytes(), 4);
    defer rss.deinit(testing.allocator);

    try testing.expectEqual(@as(u32, 4), rss.context);
    try testing.expectEqual(ethtool.NetDevRssHashFunction.toeplitz, rss.hash_function);
    try testing.expectEqualSlices(u32, &.{ 3, 1 }, rss.indirection_table);
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, rss.hash_key);
    try testing.expectEqual(ethtool.NetDevRssInputTransformation.symmetric_xor, rss.input_transformation);

    // The result owns its data rather than pointing into the reply.
    @memset(&b.buf, 0);
    try testing.expectEqual(@as(u8, 0xde), rss.hash_key[0]);
    try testing.expectEqual(@as(u32, 3), rss.indirection_table[0]);
}

test "parseRssMsg context handling" {
    const allocator = testing.allocator;
    {
        // No context attribute: the result carries the context asked for.
        var b = ReplyBuilder.init(39);
        var rss = try ethtool.parseRssMsg(allocator, b.bytes(), 7);
        defer rss.deinit(allocator);
        try testing.expectEqual(@as(u32, 7), rss.context);
        try testing.expectEqual(@as(usize, 0), rss.indirection_table.len);
        try testing.expectEqual(@as(usize, 0), rss.hash_key.len);
    }
    {
        var b = ReplyBuilder.init(39);
        b.put(ethtool.ETHTOOL_A_RSS_HKEY, &.{ 1, 2, 3 });
        b.put(ethtool.ETHTOOL_A_RSS_CONTEXT, &nl.uint32Attr(8));
        try testing.expectError(error.InvalidMessage, ethtool.parseRssMsg(allocator, b.bytes(), 7));
    }
}

test "parseRssMsg rejects malformed attributes without leaking" {
    const allocator = testing.allocator;
    {
        var b = ReplyBuilder.init(39);
        b.put(ethtool.ETHTOOL_A_RSS_HKEY, &.{ 1, 2, 3 });
        b.put(ethtool.ETHTOOL_A_RSS_INDIR, &.{ 1, 2, 3 });
        try testing.expectError(error.InvalidMessage, ethtool.parseRssMsg(allocator, b.bytes(), 0));
    }
    {
        var b = ReplyBuilder.init(39);
        b.put(ethtool.ETHTOOL_A_RSS_INDIR, &.{ 1, 0, 0, 0 });
        b.put(ethtool.ETHTOOL_A_RSS_HFUNC, &.{ 1, 0 });
        try testing.expectError(error.InvalidMessage, ethtool.parseRssMsg(allocator, b.bytes(), 0));
    }
    {
        // A repeated attribute replaces the earlier value.
        var b = ReplyBuilder.init(39);
        b.put(ethtool.ETHTOOL_A_RSS_INDIR, &.{ 1, 0, 0, 0 });
        b.put(ethtool.ETHTOOL_A_RSS_HKEY, &.{9});
        b.put(ethtool.ETHTOOL_A_RSS_INDIR, &(nl.uint32Attr(5) ++ nl.uint32Attr(6)));
        b.put(ethtool.ETHTOOL_A_RSS_HKEY, &.{ 7, 8 });
        var rss = try ethtool.parseRssMsg(allocator, b.bytes(), 0);
        defer rss.deinit(allocator);
        try testing.expectEqualSlices(u32, &.{ 5, 6 }, rss.indirection_table);
        try testing.expectEqualSlices(u8, &.{ 7, 8 }, rss.hash_key);
    }
    {
        var b = ReplyBuilder.init(39);
        b.put(ethtool.ETHTOOL_A_RSS_INDIR, &(nl.uint32Attr(5) ++ nl.uint32Attr(6)));
        b.put(ethtool.ETHTOOL_A_RSS_HKEY, &.{ 7, 8 });
        const Check = struct {
            fn run(a: std.mem.Allocator, data: []const u8) !void {
                var rss = try ethtool.parseRssMsg(a, data, 0);
                rss.deinit(a);
            }
        };
        try testing.checkAllAllocationFailures(allocator, Check.run, .{b.bytes()});
    }
}

test "rss get request" {
    var buf: [4]RawAttr = undefined;
    const main = try ethtool.buildRssGetRequest(fam, 9, 0);
    try testing.expectEqual(nl.NLM_F_REQUEST, main.hdr.flags);
    var attrs = try collectAttrs(try requestAttrs(&main, ethtool.ETHTOOL_MSG_RSS_GET), &buf);
    try testing.expectEqual(@as(usize, 1), attrs.len);
    try expectHeader(attrs[0], ethtool.ETHTOOL_A_RSS_HEADER, 9);

    const extra = try ethtool.buildRssGetRequest(fam, 9, 12);
    attrs = try collectAttrs(try requestAttrs(&extra, ethtool.ETHTOOL_MSG_RSS_GET), &buf);
    try testing.expectEqual(@as(usize, 2), attrs.len);
    try testing.expectEqual(ethtool.ETHTOOL_A_RSS_CONTEXT, attrs[1].type_);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(12), attrs[1].data);
}

test "rss set request wire format" {
    const req = try ethtool.buildRssSetRequest(fam, 9, 12, .{
        .hash_function = .toeplitz,
        .indirection_table = &.{ 2, 0, 1 },
        .hash_key = &.{ 1, 2, 3, 4, 5 },
        .input_transformation = .symmetric_or_xor,
    });
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, req.hdr.flags);

    var buf: [8]RawAttr = undefined;
    const attrs = try collectAttrs(try requestAttrs(&req, ethtool.ETHTOOL_MSG_RSS_SET), &buf);
    try testing.expectEqual(@as(usize, 6), attrs.len);
    try expectHeader(attrs[0], ethtool.ETHTOOL_A_RSS_HEADER, 9);
    try testing.expectEqual(ethtool.ETHTOOL_A_RSS_CONTEXT, attrs[1].type_);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(12), attrs[1].data);
    try testing.expectEqual(ethtool.ETHTOOL_A_RSS_HFUNC, attrs[2].type_);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(1), attrs[2].data);
    try testing.expectEqual(ethtool.ETHTOOL_A_RSS_INDIR, attrs[3].type_);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(2) ++ nl.uint32Attr(0) ++ nl.uint32Attr(1)), attrs[3].data);
    try testing.expectEqual(ethtool.ETHTOOL_A_RSS_HKEY, attrs[4].type_);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5 }, attrs[4].data);
    try testing.expectEqual(ethtool.ETHTOOL_A_RSS_INPUT_XFRM, attrs[5].type_);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(2), attrs[5].data);
}

test "rss set request: indirection table presence" {
    var buf: [8]RawAttr = undefined;

    const omitted = try ethtool.buildRssSetRequest(fam, 1, 0, .{});
    var attrs = try collectAttrs(try requestAttrs(&omitted, ethtool.ETHTOOL_MSG_RSS_SET), &buf);
    try testing.expectEqual(@as(usize, 1), attrs.len);

    // An empty table is sent as an empty attribute, which resets the table.
    const reset = try ethtool.buildRssSetRequest(fam, 1, 0, .{ .indirection_table = &.{} });
    attrs = try collectAttrs(try requestAttrs(&reset, ethtool.ETHTOOL_MSG_RSS_SET), &buf);
    try testing.expectEqual(@as(usize, 2), attrs.len);
    try testing.expectEqual(ethtool.ETHTOOL_A_RSS_INDIR, attrs[1].type_);
    try testing.expectEqual(@as(usize, 0), attrs[1].data.len);

    try testing.expectError(error.InvalidConfig, ethtool.buildRssSetRequest(fam, 1, 2, .{ .indirection_table = &.{} }));
    _ = try ethtool.buildRssSetRequest(fam, 1, 2, .{ .indirection_table = &.{0} });
}

test "rss set request rejects invalid values" {
    const Func = ethtool.NetDevRssHashFunction;
    for ([_]u32{ 0, 3, 8, 0x100 }) |raw| {
        const func: Func = @fromBackingInt(raw);
        try testing.expectError(error.InvalidConfig, ethtool.buildRssSetRequest(fam, 1, 0, .{ .hash_function = func }));
    }
    for ([_]Func{ .toeplitz, .xor, .crc32 }) |func| {
        _ = try ethtool.buildRssSetRequest(fam, 1, 0, .{ .hash_function = func });
    }
    try testing.expectError(error.InvalidConfig, ethtool.buildRssSetRequest(fam, 1, 0, .{ .hash_key = &.{} }));
    try testing.expectError(error.InvalidConfig, ethtool.buildRssSetRequest(fam, 1, 0, .{
        .input_transformation = @fromBackingInt(@as(u32, 3)),
    }));
    _ = try ethtool.buildRssSetRequest(fam, 1, 0, .{ .input_transformation = .none });
}

test "rss set request reports overflow instead of truncating" {
    const table: [1100]u32 = @splat(1);
    const key: [5000]u8 = @splat(1);
    // 16 bytes of headers and one attribute header leave room for 1019
    // entries in the 4096-byte request buffer.
    _ = try ethtool.buildRssSetRequest(fam, 1, 0, .{ .indirection_table = table[0..1019] });
    try testing.expectError(error.RequestTooLarge, ethtool.buildRssSetRequest(fam, 1, 0, .{ .indirection_table = table[0..1020] }));
    try testing.expectError(error.RequestTooLarge, ethtool.buildRssSetRequest(fam, 1, 0, .{ .hash_key = &key }));
    try testing.expectError(error.RequestTooLarge, ethtool.buildRssSetRequest(fam, 1, 0, .{
        .indirection_table = table[0..1000],
        .hash_key = key[0..100],
    }));
}

// =============================================================================
// SIOCETHTOOL: struct layouts and rule encoding (no kernel involved)
// =============================================================================

test "ethtool ioctl constants match the kernel headers" {
    try testing.expectEqual(@as(u32, 0x8946), ethtool.SIOCETHTOOL);
    try testing.expectEqual(@as(u32, 0x1b), ethtool.ETHTOOL_GSTRINGS);
    try testing.expectEqual(@as(u32, 0x1d), ethtool.ETHTOOL_GSTATS);
    try testing.expectEqual(@as(u32, 0x37), ethtool.ETHTOOL_GSSET_INFO);
    try testing.expectEqual(@as(u32, 0x2e), ethtool.ETHTOOL_GRXCLSRLCNT);
    try testing.expectEqual(@as(u32, 0x2f), ethtool.ETHTOOL_GRXCLSRULE);
    try testing.expectEqual(@as(u32, 0x30), ethtool.ETHTOOL_GRXCLSRLALL);
    try testing.expectEqual(@as(u32, 0x31), ethtool.ETHTOOL_SRXCLSRLDEL);
    try testing.expectEqual(@as(u32, 0x32), ethtool.ETHTOOL_SRXCLSRLINS);
    try testing.expectEqual(@as(u32, 1), ethtool.ETH_SS_STATS);
    try testing.expectEqual(@as(u32, 4), ethtool.ETH_SS_FEATURES);
    try testing.expectEqual(@as(u32, 0x12), ethtool.ETHER_FLOW);
    try testing.expectEqual(@as(u32, 0x06), ethtool.UDP_V6_FLOW);
}

test "ethtool ioctl struct layouts match the kernel" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(ethtool.EthtoolStatsHdr));
    try testing.expectEqual(@as(usize, 4), @offsetOf(ethtool.EthtoolStatsHdr, "n_stats"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(ethtool.EthtoolSsetInfo, "sset_mask"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(ethtool.EthtoolSsetInfo, "data"));

    try testing.expectEqual(@as(usize, 16), @sizeOf(ethtool.EthtoolTcpip4Spec));
    try testing.expectEqual(@as(usize, 4), @offsetOf(ethtool.EthtoolTcpip4Spec, "ip4dst"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(ethtool.EthtoolTcpip4Spec, "psrc"));
    try testing.expectEqual(@as(usize, 10), @offsetOf(ethtool.EthtoolTcpip4Spec, "pdst"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(ethtool.EthtoolTcpip4Spec, "tos"));

    try testing.expectEqual(@as(usize, 40), @sizeOf(ethtool.EthtoolTcpip6Spec));
    try testing.expectEqual(@as(usize, 16), @offsetOf(ethtool.EthtoolTcpip6Spec, "ip6dst"));
    try testing.expectEqual(@as(usize, 32), @offsetOf(ethtool.EthtoolTcpip6Spec, "psrc"));
    try testing.expectEqual(@as(usize, 34), @offsetOf(ethtool.EthtoolTcpip6Spec, "pdst"));
    try testing.expectEqual(@as(usize, 36), @offsetOf(ethtool.EthtoolTcpip6Spec, "tclass"));

    try testing.expectEqual(@as(usize, 14), @sizeOf(ethtool.EthHdr));
    try testing.expectEqual(@as(usize, 6), @offsetOf(ethtool.EthHdr, "h_source"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(ethtool.EthHdr, "h_proto"));

    try testing.expectEqual(@as(usize, 52), @sizeOf(ethtool.EthtoolFlowUnion));
    try testing.expectEqual(@as(usize, 4), @alignOf(ethtool.EthtoolFlowUnion));

    try testing.expectEqual(@as(usize, 20), @sizeOf(ethtool.EthtoolFlowExt));
    try testing.expectEqual(@as(usize, 2), @offsetOf(ethtool.EthtoolFlowExt, "h_dest"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(ethtool.EthtoolFlowExt, "vlan_etype"));
    try testing.expectEqual(@as(usize, 10), @offsetOf(ethtool.EthtoolFlowExt, "vlan_tci"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(ethtool.EthtoolFlowExt, "data"));

    const Spec = ethtool.EthtoolRxFlowSpec;
    try testing.expectEqual(@as(usize, 0), @offsetOf(Spec, "flow_type"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(Spec, "h_u"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(Spec, "h_ext"));
    try testing.expectEqual(@as(usize, 76), @offsetOf(Spec, "m_u"));
    try testing.expectEqual(@as(usize, 128), @offsetOf(Spec, "m_ext"));

    const Nfc = ethtool.EthtoolRxnfc;
    try testing.expectEqual(@as(usize, 0), @offsetOf(Nfc, "cmd"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(Nfc, "flow_type"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(Nfc, "data"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(Nfc, "fs"));

    // A u64 is aligned to 4 bytes on i386 and to 8 everywhere else, which
    // moves everything from ring_cookie on.
    if (@alignOf(u64) == 8) {
        try testing.expectEqual(@as(usize, 24), @sizeOf(ethtool.EthtoolSsetInfo));
        try testing.expectEqual(@as(usize, 152), @offsetOf(Spec, "ring_cookie"));
        try testing.expectEqual(@as(usize, 160), @offsetOf(Spec, "location"));
        try testing.expectEqual(@as(usize, 168), @sizeOf(Spec));
        try testing.expectEqual(@as(usize, 184), @offsetOf(Nfc, "rule_cnt"));
        try testing.expectEqual(@as(usize, 188), ethtool.rxnfc_rule_locs_offset);
        try testing.expectEqual(@as(usize, 192), @sizeOf(Nfc));
    } else {
        try testing.expectEqual(@as(usize, 20), @sizeOf(ethtool.EthtoolSsetInfo));
        try testing.expectEqual(@as(usize, 148), @offsetOf(Spec, "ring_cookie"));
        try testing.expectEqual(@as(usize, 156), @offsetOf(Spec, "location"));
        try testing.expectEqual(@as(usize, 160), @sizeOf(Spec));
        try testing.expectEqual(@as(usize, 176), @offsetOf(Nfc, "rule_cnt"));
        try testing.expectEqual(@as(usize, 180), ethtool.rxnfc_rule_locs_offset);
        try testing.expectEqual(@as(usize, 180), @sizeOf(Nfc));
    }

    // struct ifreq: the kernel copies all of it for SIOCETHTOOL.
    try testing.expectEqual(@as(usize, 16), @offsetOf(linux.ifreq, "ifru"));
    try testing.expectEqual(@as(usize, if (@sizeOf(usize) == 8) 40 else 32), @sizeOf(linux.ifreq));
}

test "device names are validated before any ioctl" {
    try testing.expectError(error.InvalidName, ethtool.validateDevName(""));
    try testing.expectError(error.InvalidName, ethtool.validateDevName("eth\x000"));
    try testing.expectError(error.NameTooLong, ethtool.validateDevName("1234567890123456"));
    try ethtool.validateDevName("123456789012345");

    const long = "zt_name_too_long_";
    const flow = ethtool.NetDevRxFlow{ .match = .{ .tcp4 = .{} } };
    try testing.expectError(error.NameTooLong, ethtool.ethtoolStringSetCount(long, ethtool.ETH_SS_STATS));
    try testing.expectError(error.NameTooLong, ethtool.ethtoolStats(testing.allocator, long));
    try testing.expectError(error.NameTooLong, ethtool.vethPeerIndex(long));
    try testing.expectError(error.NameTooLong, ethtool.netDevRxFlowInsert(long, flow));
    try testing.expectError(error.NameTooLong, ethtool.netDevRxFlowDelete(long, 0));
    try testing.expectError(error.NameTooLong, ethtool.netDevRxFlowList(testing.allocator, long));
    try testing.expectError(error.NameTooLong, ethtool.netDevRxFlowTableGet(long));
    try testing.expectError(error.NameTooLong, ethtool.netDevRxFlowGet(long, 0));
    try testing.expectError(error.NameTooLong, ethtool.netDevRxFlowActionGet(long, 0));
    try testing.expectError(error.InvalidName, ethtool.netDevRxFlowGet("", 0));
    try testing.expectError(error.InvalidArgument, ethtool.ethtoolStringSetCount("lo", 64));
}

test "ioctl errno translation" {
    try testing.expectEqual(ethtool.EthtoolError.NotSupported, ethtool.ioctlError(.OPNOTSUPP));
    try testing.expectEqual(ethtool.EthtoolError.PermissionDenied, ethtool.ioctlError(.PERM));
    try testing.expectEqual(ethtool.EthtoolError.NoDevice, ethtool.ioctlError(.NODEV));
    try testing.expectEqual(ethtool.EthtoolError.NotFound, ethtool.ioctlError(.NOENT));
    try testing.expectEqual(ethtool.EthtoolError.InvalidArgument, ethtool.ioctlError(.INVAL));
    try testing.expectEqual(ethtool.EthtoolError.MessageTooLarge, ethtool.ioctlError(.MSGSIZE));
    try testing.expectEqual(ethtool.EthtoolError.IoctlFailed, ethtool.ioctlError(.FAULT));
}

// Stands in for a device whose number of statistics changes. ETHTOOL_GSTATS is
// played by a real system call, so that writes beyond the buffer behave like
// the kernel's.
const FakeStats = struct {
    // What each successive call reports; the last one repeats.
    counts: []const u32,
    actual: []const u32,
    // Whether the kernel refuses to write for a count that is not current.
    checks_count: bool,
    count_calls: usize = 0,
    ioctl_calls: usize = 0,
    // Set when more was written than the caller asked room for.
    overran: bool = false,

    const max_actual = 2048;

    pub fn count(self: *FakeStats) ethtool.EthtoolError!u32 {
        defer self.count_calls += 1;
        return self.counts[@min(self.count_calls, self.counts.len - 1)];
    }

    pub fn ioctl(self: *FakeStats, data: *anyopaque) ethtool.EthtoolError!linux.E {
        const n = self.actual[@min(self.ioctl_calls, self.actual.len - 1)];
        self.ioctl_calls += 1;

        const given = nl.bytesAsValue(ethtool.EthtoolStatsHdr, @as([*]const u8, @ptrCast(data))[0..8]);
        testing.expectEqual(ethtool.ETHTOOL_GSTATS, given.cmd) catch return error.Unexpected;
        const written = if (self.checks_count and given.n_stats != n) 0 else n;

        // The header, then the values 1, 2, 3...
        var reply: [1 + max_actual]u64 = undefined;
        const hdr = ethtool.EthtoolStatsHdr{ .n_stats = written };
        @memcpy(std.mem.asBytes(&reply[0]), std.mem.asBytes(&hdr));
        for (reply[1..], 1..) |*value, i| value.* = i;
        const src = std.mem.sliceAsBytes(reply[0 .. 1 + written]);

        var fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return error.Unexpected;
        defer for (fds) |fd| {
            _ = linux.close(fd);
        };
        if (linux.write(fds[1], src.ptr, src.len) != src.len) return error.Unexpected;
        const rc = linux.read(fds[0], @ptrCast(data), src.len);
        // A read that hits the end of the buffer is cut short or fails.
        if (linux.errno(rc) != .SUCCESS or rc != src.len) return .FAULT;
        if (written > given.n_stats) self.overran = true;
        return .SUCCESS;
    }
};

test "statistics are read again when their number changes" {
    const Case = struct {
        counts: []const u32,
        actual: []const u32,
        checks_count: bool = false,
        // The length of the result, or null if the count never settles.
        want: ?usize,
        ioctls: usize,
    };
    for ([_]Case{
        .{ .counts = &.{3}, .actual = &.{3}, .want = 3, .ioctls = 1 },
        .{ .counts = &.{0}, .actual = &.{5}, .want = 0, .ioctls = 0 },
        // More than a page of statistics.
        .{ .counts = &.{1500}, .actual = &.{1500}, .want = 1500, .ioctls = 1 },
        // Statistics appeared after the count: by one, and by many.
        .{ .counts = &.{ 3, 4 }, .actual = &.{4}, .want = 4, .ioctls = 2 },
        .{ .counts = &.{ 3, 1500 }, .actual = &.{1500}, .want = 1500, .ioctls = 2 },
        .{ .counts = &.{ 3, 4 }, .actual = &.{4}, .checks_count = true, .want = 4, .ioctls = 2 },
        // Statistics went away after the count.
        .{ .counts = &.{ 3, 2 }, .actual = &.{2}, .want = 2, .ioctls = 2 },
        .{ .counts = &.{ 3, 2 }, .actual = &.{2}, .checks_count = true, .want = 2, .ioctls = 2 },
        // The count is wrong every time.
        .{ .counts = &.{3}, .actual = &.{4}, .want = null, .ioctls = 10 },
        .{ .counts = &.{3}, .actual = &.{4}, .checks_count = true, .want = null, .ioctls = 10 },
    }) |case| {
        var fake = FakeStats{ .counts = case.counts, .actual = case.actual, .checks_count = case.checks_count };
        const result = ethtool.ethtoolStatsWith(testing.allocator, &fake);
        if (case.want) |want| {
            const stats = try result;
            defer testing.allocator.free(stats);
            try testing.expectEqual(want, stats.len);
            for (stats, 1..) |value, i| try testing.expectEqual(@as(u64, i), value);
        } else {
            try testing.expectError(error.MessageTooLarge, result);
        }
        try testing.expectEqual(case.ioctls, fake.ioctl_calls);
        try testing.expect(!fake.overran);
    }
}

test "veth peer index is the first statistic" {
    try testing.expectEqual(@as(i32, 42), try ethtool.parseVethPeerIndex(&.{ 42, 7, 7 }));
    try testing.expectError(error.NotSupported, ethtool.parseVethPeerIndex(&.{}));
    try testing.expectError(error.InvalidMessage, ethtool.parseVethPeerIndex(&.{1 << 31}));
}

// ---- flow specs --------------------------------------------------------------

const ip4_fields = ethtool.TcpIp4Fields{
    .src_ip = .{ 192, 0, 2, 1 },
    .src_ip_mask = .{ 255, 255, 255, 0 },
    .dst_ip = .{ 198, 51, 100, 7 },
    .dst_ip_mask = .{ 255, 255, 255, 255 },
    .src_port = 0x1234,
    .src_port_mask = 0xff00,
    .dst_port = 443,
    .dst_port_mask = 0xffff,
};

const ip6_fields = ethtool.TcpIp6Fields{
    .src_ip = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11 },
    .src_ip_mask = .{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .dst_ip = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22 },
    .dst_ip_mask = @splat(0xff),
    .src_port = 0x1234,
    .src_port_mask = 0xff00,
    .dst_port = 53,
    .dst_port_mask = 0xffff,
};

const ether_fields = ethtool.EtherFlow{
    .src_mac = .{ 0x02, 0, 0, 0, 0, 0x02 },
    .src_mac_mask = .{ 0xff, 0xff, 0xff, 0, 0, 0 },
    .dst_mac = .{ 0x02, 0, 0, 0, 0, 0x01 },
    .dst_mac_mask = @splat(0xff),
    .eth_proto = 0x0800,
    .proto_mask = 0xffff,
};

test "IPv4 flow spec serialization" {
    inline for (.{
        .{ ethtool.NetDevRxFlowMatch{ .tcp4 = ip4_fields }, ethtool.TCP_V4_FLOW },
        .{ ethtool.NetDevRxFlowMatch{ .udp4 = ip4_fields }, ethtool.UDP_V4_FLOW },
    }) |case| {
        const spec = ethtool.serializeRxFlowMatch(case[0]);
        try testing.expectEqual(@as(u32, case[1]), spec.flow_type);
        try testing.expectEqual(spec.flow_type, case[0].flowType());

        // Read the bytes back through the kernel's struct.
        const val = nl.bytesAsValue(ethtool.EthtoolTcpip4Spec, &spec.val);
        try testing.expectEqualSlices(u8, &.{ 192, 0, 2, 1 }, std.mem.asBytes(&val.ip4src));
        try testing.expectEqualSlices(u8, &.{ 198, 51, 100, 7 }, std.mem.asBytes(&val.ip4dst));
        try testing.expectEqual(@as(u16, 0x1234), std.mem.bigToNative(u16, val.psrc));
        try testing.expectEqual(@as(u16, 443), std.mem.bigToNative(u16, val.pdst));
        try testing.expectEqual(@as(u8, 0), val.tos);

        const mask = nl.bytesAsValue(ethtool.EthtoolTcpip4Spec, &spec.mask);
        try testing.expectEqualSlices(u8, &.{ 255, 255, 255, 0 }, std.mem.asBytes(&mask.ip4src));
        try testing.expectEqualSlices(u8, &.{ 255, 255, 255, 255 }, std.mem.asBytes(&mask.ip4dst));
        try testing.expectEqual(@as(u16, 0xff00), std.mem.bigToNative(u16, mask.psrc));
        try testing.expectEqual(@as(u16, 0xffff), std.mem.bigToNative(u16, mask.pdst));

        // Ports are big-endian on the wire and nothing past them is touched.
        try testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x01, 0xbb }, spec.val[8..12]);
        try testing.expect(std.mem.allEqual(u8, spec.val[12..], 0));
        try testing.expect(std.mem.allEqual(u8, spec.mask[12..], 0));
    }
}

test "IPv6 flow spec serialization" {
    inline for (.{
        .{ ethtool.NetDevRxFlowMatch{ .tcp6 = ip6_fields }, ethtool.TCP_V6_FLOW },
        .{ ethtool.NetDevRxFlowMatch{ .udp6 = ip6_fields }, ethtool.UDP_V6_FLOW },
    }) |case| {
        const spec = ethtool.serializeRxFlowMatch(case[0]);
        try testing.expectEqual(@as(u32, case[1]), spec.flow_type);

        const val = nl.bytesAsValue(ethtool.EthtoolTcpip6Spec, &spec.val);
        try testing.expectEqualSlices(u8, &ip6_fields.src_ip, std.mem.asBytes(&val.ip6src));
        try testing.expectEqualSlices(u8, &ip6_fields.dst_ip, std.mem.asBytes(&val.ip6dst));
        try testing.expectEqual(@as(u16, 0x1234), std.mem.bigToNative(u16, val.psrc));
        try testing.expectEqual(@as(u16, 53), std.mem.bigToNative(u16, val.pdst));
        try testing.expectEqual(@as(u8, 0), val.tclass);

        const mask = nl.bytesAsValue(ethtool.EthtoolTcpip6Spec, &spec.mask);
        try testing.expectEqualSlices(u8, &ip6_fields.src_ip_mask, std.mem.asBytes(&mask.ip6src));
        try testing.expectEqualSlices(u8, &ip6_fields.dst_ip_mask, std.mem.asBytes(&mask.ip6dst));
        try testing.expectEqual(@as(u16, 0xff00), std.mem.bigToNative(u16, mask.psrc));
        try testing.expectEqual(@as(u16, 0xffff), std.mem.bigToNative(u16, mask.pdst));

        try testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x00, 0x35 }, spec.val[32..36]);
        try testing.expect(std.mem.allEqual(u8, spec.val[36..], 0));
        try testing.expect(std.mem.allEqual(u8, spec.mask[36..], 0));
    }
}

test "Ethernet flow spec serialization" {
    const spec = ethtool.serializeRxFlowMatch(.{ .ether = ether_fields });
    try testing.expectEqual(ethtool.ETHER_FLOW, spec.flow_type);

    const val = nl.bytesAsValue(ethtool.EthHdr, &spec.val);
    try testing.expectEqualSlices(u8, &ether_fields.dst_mac, &val.h_dest);
    try testing.expectEqualSlices(u8, &ether_fields.src_mac, &val.h_source);
    try testing.expectEqual(@as(u16, 0x0800), std.mem.bigToNative(u16, val.h_proto));
    try testing.expectEqualSlices(u8, &.{ 0x08, 0x00 }, spec.val[12..14]);

    const mask = nl.bytesAsValue(ethtool.EthHdr, &spec.mask);
    try testing.expectEqualSlices(u8, &ether_fields.dst_mac_mask, &mask.h_dest);
    try testing.expectEqualSlices(u8, &ether_fields.src_mac_mask, &mask.h_source);
    try testing.expectEqual(@as(u16, 0xffff), std.mem.bigToNative(u16, mask.h_proto));
    try testing.expect(std.mem.allEqual(u8, spec.val[14..], 0));
    try testing.expect(std.mem.allEqual(u8, spec.mask[14..], 0));
}

test "an empty match serializes to zeros" {
    inline for (.{
        ethtool.NetDevRxFlowMatch{ .ether = .{} },
        ethtool.NetDevRxFlowMatch{ .tcp4 = .{} },
        ethtool.NetDevRxFlowMatch{ .udp6 = .{} },
    }) |match| {
        const spec = ethtool.serializeRxFlowMatch(match);
        try testing.expect(std.mem.allEqual(u8, &spec.val, 0));
        try testing.expect(std.mem.allEqual(u8, &spec.mask, 0));
    }
}

test "rule insert command layout" {
    const nfc = try ethtool.buildRxFlowInsert(.{
        .match = .{ .udp4 = ip4_fields },
        .action = .{ .queue = 0x01020304 },
        .location = ethtool.RX_CLS_LOC_ANY,
    });
    const spec = ethtool.serializeRxFlowMatch(.{ .udp4 = ip4_fields });

    // Check the bytes the kernel will read at the offsets of its struct.
    const bytes = std.mem.asBytes(&nfc);
    const fs = 16;
    try testing.expectEqual(ethtool.ETHTOOL_SRXCLSRLINS, std.mem.readInt(u32, bytes[0..4], native_endian));
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, bytes[4..8], native_endian));
    try testing.expectEqual(@as(u64, 0), std.mem.readInt(u64, bytes[8..16], native_endian));
    try testing.expectEqual(ethtool.UDP_V4_FLOW, std.mem.readInt(u32, bytes[fs..][0..4], native_endian));
    try testing.expectEqualSlices(u8, &spec.val, bytes[fs + 4 ..][0..52]);
    try testing.expect(std.mem.allEqual(u8, bytes[fs + 56 ..][0..20], 0));
    try testing.expectEqualSlices(u8, &spec.mask, bytes[fs + 76 ..][0..52]);
    try testing.expect(std.mem.allEqual(u8, bytes[fs + 128 ..][0..20], 0));
    const cookie_off = fs + @offsetOf(ethtool.EthtoolRxFlowSpec, "ring_cookie");
    try testing.expectEqual(@as(u64, 0x01020304), std.mem.readInt(u64, bytes[cookie_off..][0..8], native_endian));
    try testing.expectEqual(ethtool.RX_CLS_LOC_ANY, std.mem.readInt(u32, bytes[cookie_off + 8 ..][0..4], native_endian));
    try testing.expectEqual(@as(u32, 0), nfc.rule_cnt);
}

test "rule insert accepts only plain queue actions" {
    const Action = ethtool.NetDevRxFlowAction;
    const match = ethtool.NetDevRxFlowMatch{ .tcp4 = .{} };

    const zero = try ethtool.buildRxFlowInsert(.{ .match = match });
    try testing.expectEqual(@as(u64, 0), zero.fs.ring_cookie);
    const max = try ethtool.buildRxFlowInsert(.{ .match = match, .action = .{ .queue = 0xffffffff } });
    try testing.expectEqual(@as(u64, 0xffffffff), max.fs.ring_cookie);

    for ([_]Action{
        .{ .drop = true },
        .{ .wake_on_lan = true },
        .{ .vf = 1 },
        .{ .uses_rss_context = true },
        .{ .rss_context = 1 },
        .{ .drop = true, .queue = 3 },
    }) |action| {
        try testing.expectError(error.NotImplemented, ethtool.buildRxFlowInsert(.{ .match = match, .action = action }));
        // The action is rejected before the device name is looked at.
        try testing.expectError(error.NotImplemented, ethtool.netDevRxFlowInsert("", .{ .match = match, .action = action }));
    }
    try testing.expectError(error.InvalidName, ethtool.netDevRxFlowInsert("", .{ .match = match }));
}

fn specFor(match: ethtool.NetDevRxFlowMatch, queue: u64, location: u32) ethtool.EthtoolRxFlowSpec {
    const data = ethtool.serializeRxFlowMatch(match);
    return .{
        .flow_type = data.flow_type,
        .h_u = .{ .hdata = data.val },
        .m_u = .{ .hdata = data.mask },
        .ring_cookie = queue,
        .location = location,
    };
}

test "parseRxFlow decodes what insert encodes" {
    const matches = [_]ethtool.NetDevRxFlowMatch{
        .{ .ether = ether_fields },
        .{ .tcp4 = ip4_fields },
        .{ .udp4 = ip4_fields },
        .{ .tcp6 = ip6_fields },
        .{ .udp6 = ip6_fields },
        .{ .ether = .{} },
        .{ .tcp4 = .{ .dst_port = 80, .dst_port_mask = 0xffff } },
        // An IPv4-mapped IPv6 address is an ordinary IPv6 match.
        .{ .tcp6 = .{
            .src_ip = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1 },
            .src_ip_mask = @splat(0xff),
        } },
    };
    for (matches, 0..) |match, i| {
        const want = ethtool.NetDevRxFlow{
            .match = match,
            .action = .{ .queue = @intCast(60 + i) },
            .location = @intCast(i),
        };
        const nfc = try ethtool.buildRxFlowInsert(want);
        try testing.expectEqualDeep(want, try ethtool.parseRxFlow(&nfc.fs));
    }
}

test "parseRxFlow reports rules it cannot represent" {
    const tcp4 = ethtool.NetDevRxFlowMatch{ .tcp4 = .{ .dst_port = 80, .dst_port_mask = 0xffff } };
    const valid = specFor(tcp4, 3, 0);
    _ = try ethtool.parseRxFlow(&valid);

    {
        var fs = valid;
        fs.flow_type |= ethtool.FLOW_RSS;
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlow(&fs));
    }
    for ([_]u64{ ethtool.RX_CLS_FLOW_DISC, ethtool.RX_CLS_FLOW_WAKE, (1 << 32) | 3 }) |cookie| {
        var fs = valid;
        fs.ring_cookie = cookie;
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlow(&fs));
    }

    // Extension masks that are switched on by their flag: byte offset in
    // ethtool_flow_ext and the flag enabling it.
    const Ext = struct { flag: u32, offset: usize };
    for ([_]Ext{
        .{ .flag = ethtool.FLOW_EXT, .offset = 10 }, // vlan_tci
        .{ .flag = ethtool.FLOW_EXT, .offset = 8 }, // vlan_etype
        .{ .flag = ethtool.FLOW_MAC_EXT, .offset = 2 }, // first h_dest byte
        .{ .flag = ethtool.FLOW_MAC_EXT, .offset = 7 }, // last h_dest byte
        .{ .flag = ethtool.FLOW_EXT, .offset = 12 }, // first data byte
        .{ .flag = ethtool.FLOW_EXT, .offset = 19 }, // last data byte
    }) |ext| {
        var fs = valid;
        fs.flow_type |= ext.flag;
        std.mem.asBytes(&fs.m_ext)[ext.offset] = 0xff;
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlow(&fs));
    }

    {
        // IPv4 TOS takes part in the match.
        var fs = valid;
        fs.m_u.hdata[12] = 0xff;
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlow(&fs));
    }
    {
        // IPv6 traffic class.
        var fs = ethtool.EthtoolRxFlowSpec{ .flow_type = ethtool.TCP_V6_FLOW, .ring_cookie = 3 };
        fs.m_u.hdata[36] = 0xff;
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlow(&fs));
    }
    {
        // Bytes past the Ethernet header.
        var fs = specFor(.{ .ether = ether_fields }, 3, 0);
        fs.m_u.hdata[14] = 0x01;
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlow(&fs));
    }
    for ([_]u32{ 0x0d, 0x03, 0x0e, 0 }) |flow_type| {
        // IPV4_USER_FLOW, SCTP_V4_FLOW, IPV6_USER_FLOW and nothing at all.
        var fs = valid;
        fs.flow_type = flow_type;
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlow(&fs));
    }
}

test "parseRxFlow ignores extension masks that are not switched on" {
    const tcp4 = ethtool.NetDevRxFlowMatch{ .tcp4 = .{ .dst_port = 80, .dst_port_mask = 0xffff } };
    const Case = struct { flags: u32, offset: usize };
    for ([_]Case{
        .{ .flags = 0, .offset = 2 },
        .{ .flags = 0, .offset = 10 },
        .{ .flags = ethtool.FLOW_EXT, .offset = 6 },
        .{ .flags = ethtool.FLOW_MAC_EXT, .offset = 10 },
        .{ .flags = ethtool.FLOW_MAC_EXT, .offset = 12 },
        .{ .flags = ethtool.FLOW_EXT | ethtool.FLOW_MAC_EXT, .offset = 0 },
    }) |case| {
        var fs = specFor(tcp4, 3, 0);
        fs.flow_type |= case.flags;
        const m_ext = std.mem.asBytes(&fs.m_ext);
        m_ext[case.offset] = 0xff;
        m_ext[case.offset + 1] = 0xff;
        const want = ethtool.NetDevRxFlow{ .match = tcp4, .action = .{ .queue = 3 } };
        try testing.expectEqualDeep(want, try ethtool.parseRxFlow(&fs));
    }
}

test "parseRxFlowAction" {
    const Nfc = ethtool.EthtoolRxnfc;
    const Action = ethtool.NetDevRxFlowAction;
    const Case = struct { nfc: Nfc, want: Action };
    const cases = [_]Case{
        .{
            .nfc = .{ .fs = .{ .flow_type = ethtool.TCP_V4_FLOW, .ring_cookie = 62 } },
            .want = .{ .queue = 62 },
        },
        // A rule whose match parseRxFlow cannot represent.
        .{
            .nfc = .{ .fs = .{ .flow_type = 0x0d | ethtool.FLOW_EXT, .ring_cookie = 7 } },
            .want = .{ .queue = 7 },
        },
        .{
            .nfc = .{ .fs = .{ .ring_cookie = ethtool.RX_CLS_FLOW_DISC } },
            .want = .{ .drop = true },
        },
        .{
            .nfc = .{ .fs = .{ .ring_cookie = ethtool.RX_CLS_FLOW_WAKE } },
            .want = .{ .wake_on_lan = true },
        },
        .{
            .nfc = .{ .fs = .{ .ring_cookie = (255 << 32) | 5 } },
            .want = .{ .vf = 255, .queue = 5 },
        },
        .{
            .nfc = .{ .fs = .{ .ring_cookie = 0xffffffff } },
            .want = .{ .queue = 0xffffffff },
        },
        .{
            .nfc = .{
                .fs = .{ .flow_type = ethtool.UDP_V6_FLOW | ethtool.FLOW_RSS, .ring_cookie = 2 },
                .rule_cnt = 4,
            },
            .want = .{ .queue = 2, .uses_rss_context = true, .rss_context = 4 },
        },
        // Without FLOW_RSS the shared field is not an RSS context.
        .{
            .nfc = .{ .fs = .{ .flow_type = ethtool.UDP_V6_FLOW, .ring_cookie = 2 }, .rule_cnt = 4 },
            .want = .{ .queue = 2 },
        },
        .{
            .nfc = .{
                .fs = .{ .flow_type = ethtool.TCP_V4_FLOW | ethtool.FLOW_RSS, .ring_cookie = ethtool.RX_CLS_FLOW_DISC },
                .rule_cnt = 4,
            },
            .want = .{ .drop = true },
        },
    };
    for (cases) |case| {
        try testing.expectEqual(case.want, try ethtool.parseRxFlowAction(&case.nfc));
    }

    for ([_]u6{ 40, 63 }) |bit| {
        const nfc = Nfc{ .fs = .{ .ring_cookie = (@as(u64, 1) << bit) | 62 } };
        try testing.expectError(error.NotImplemented, ethtool.parseRxFlowAction(&nfc));
    }
}

test "parseRxFlowTable" {
    const Nfc = ethtool.EthtoolRxnfc;
    const Table = ethtool.NetDevRxFlowTable;
    try testing.expectEqual(Table{ .rules = 3, .size = 1024 }, ethtool.parseRxFlowTable(&Nfc{ .data = 1024, .rule_cnt = 3 }));
    try testing.expectEqual(
        Table{ .rules = 3, .size = 1024, .special_locations = true },
        ethtool.parseRxFlowTable(&Nfc{ .data = ethtool.RX_CLS_LOC_SPECIAL | 1024, .rule_cnt = 3 }),
    );
    try testing.expectEqual(
        Table{ .special_locations = true },
        ethtool.parseRxFlowTable(&Nfc{ .data = ethtool.RX_CLS_LOC_SPECIAL }),
    );
    // Only the low 32 bits are meaningful.
    try testing.expectEqual(Table{ .size = 5 }, ethtool.parseRxFlowTable(&Nfc{ .data = (7 << 32) | 5 }));
}

// Stands in for the kernel in rxFlowTableGetWith.
const FakeRxnfc = struct {
    count_data: u64 = 0,
    count_rules: u32 = 0,
    list_rules: u32 = 0,
    fail_cmd: u32 = 0,
    fail_with: ethtool.EthtoolError = error.IoctlFailed,

    cmds: [4]u32 = @splat(0),
    cmds_len: usize = 0,
    requested_rules: ?u32 = null,

    pub fn ioctl(self: *FakeRxnfc, nfc: *ethtool.EthtoolRxnfc) ethtool.EthtoolError!void {
        self.cmds[self.cmds_len] = nfc.cmd;
        self.cmds_len += 1;
        if (nfc.cmd == self.fail_cmd) return self.fail_with;
        switch (nfc.cmd) {
            ethtool.ETHTOOL_GRXCLSRLCNT => {
                nfc.data = self.count_data;
                nfc.rule_cnt = self.count_rules;
            },
            ethtool.ETHTOOL_GRXCLSRLALL => {
                self.requested_rules = nfc.rule_cnt;
                nfc.data = 0x12345;
                nfc.rule_cnt = self.list_rules;
            },
            else => return error.Unexpected,
        }
    }
};

test "rxFlowTableGetWith command sequence" {
    const Table = ethtool.NetDevRxFlowTable;
    const cnt = ethtool.ETHTOOL_GRXCLSRLCNT;
    const all = ethtool.ETHTOOL_GRXCLSRLALL;
    const special: u64 = ethtool.RX_CLS_LOC_SPECIAL;

    const Case = struct {
        fake: FakeRxnfc,
        list: bool = false,
        want: ?Table = null,
        want_err: ?anyerror = null,
    };
    const cases = [_]Case{
        // The count already reports the size.
        .{ .fake = .{ .count_data = 0x12345, .count_rules = 3 }, .want = .{ .rules = 3, .size = 0x12345 } },
        .{
            .fake = .{ .count_data = special | 256, .count_rules = 3 },
            .want = .{ .rules = 3, .size = 256, .special_locations = true },
        },
        // The size only comes with the list; the flag is kept from the count.
        .{
            .fake = .{ .count_data = special, .count_rules = 3, .list_rules = 3 },
            .list = true,
            .want = .{ .rules = 3, .size = 0x12345, .special_locations = true },
        },
        .{
            .fake = .{ .count_rules = 3, .list_rules = 3 },
            .list = true,
            .want = .{ .rules = 3, .size = 0x12345 },
        },
        .{ .fake = .{}, .list = true, .want = .{ .size = 0x12345 } },
        // A rule was removed between the two calls.
        .{
            .fake = .{ .count_rules = 3, .list_rules = 1 },
            .list = true,
            .want = .{ .rules = 1, .size = 0x12345 },
        },
        .{ .fake = .{ .fail_cmd = cnt, .fail_with = error.NotSupported }, .want_err = error.NotSupported },
        .{
            .fake = .{ .count_rules = 3, .fail_cmd = all, .fail_with = error.InvalidArgument },
            .list = true,
            .want_err = error.InvalidArgument,
        },
        // Rules were added between the two calls.
        .{
            .fake = .{ .count_rules = 3, .fail_cmd = all, .fail_with = error.MessageTooLarge },
            .list = true,
            .want_err = error.MessageTooLarge,
        },
    };

    for (cases) |case| {
        var fake = case.fake;
        const result = ethtool.rxFlowTableGetWith(&fake);

        const want_cmds: []const u32 = if (case.list) &.{ cnt, all } else &.{cnt};
        try testing.expectEqualSlices(u32, want_cmds, fake.cmds[0..fake.cmds_len]);
        // The list must be asked for with the count just read, since that
        // decides how much the kernel may write.
        if (case.list and fake.fail_cmd != all) {
            try testing.expectEqual(@as(?u32, fake.count_rules), fake.requested_rules);
        }

        if (case.want_err) |err| {
            try testing.expectError(err, result);
        } else {
            try testing.expectEqual(case.want.?, try result);
        }
    }
}

test "rxnfc buffers are sized from the command" {
    const size = @sizeOf(ethtool.EthtoolRxnfc);
    const locs = ethtool.rxnfc_rule_locs_offset;

    // Only the list command gets room for rule locations, whatever the
    // shared rule_cnt/rss_context field holds.
    for ([_]u32{
        ethtool.ETHTOOL_GRXCLSRLCNT,
        ethtool.ETHTOOL_GRXCLSRULE,
        ethtool.ETHTOOL_SRXCLSRLDEL,
        ethtool.ETHTOOL_SRXCLSRLINS,
    }) |cmd| {
        try testing.expectEqual(@as(usize, size), try ethtool.rxnfcBufferLen(cmd, 0));
        try testing.expectEqual(@as(usize, size), try ethtool.rxnfcBufferLen(cmd, 1000));
        try testing.expectEqual(@as(usize, size), try ethtool.rxnfcBufferLen(cmd, 0xffffffff));
    }

    const all = ethtool.ETHTOOL_GRXCLSRLALL;
    try testing.expectEqual(@as(usize, size), try ethtool.rxnfcBufferLen(all, 0));
    // One location fits in the struct's tail padding where there is any.
    try testing.expectEqual(@as(usize, @max(size, locs + 4)), try ethtool.rxnfcBufferLen(all, 1));
    try testing.expectEqual(@as(usize, locs + 8), try ethtool.rxnfcBufferLen(all, 2));
    try testing.expectEqual(@as(usize, locs + 4000), try ethtool.rxnfcBufferLen(all, 1000));
    if (@sizeOf(usize) == 8) {
        try testing.expectEqual(@as(usize, locs + 4 * 0xffffffff), try ethtool.rxnfcBufferLen(all, 0xffffffff));
    } else {
        try testing.expectError(error.RequestTooLarge, ethtool.rxnfcBufferLen(all, 0xffffffff));
    }
}

test "serializeRxnfc lays the command out in a zeroed buffer" {
    const allocator = testing.allocator;
    const size = @sizeOf(ethtool.EthtoolRxnfc);
    const locs = ethtool.rxnfc_rule_locs_offset;

    var nfc = ethtool.EthtoolRxnfc{ .cmd = ethtool.ETHTOOL_GRXCLSRLALL, .data = 0x1122334455667788, .rule_cnt = 5 };
    nfc.fs.location = 9;
    {
        const buf = try ethtool.serializeRxnfc(allocator, &nfc);
        defer allocator.free(buf);
        const bytes = std.mem.sliceAsBytes(buf);
        try testing.expectEqual(@as(usize, locs + 20), bytes.len);
        try testing.expectEqualSlices(u8, std.mem.asBytes(&nfc)[0..locs], bytes[0..locs]);
        try testing.expect(std.mem.allEqual(u8, bytes[locs..], 0));
        const back = nl.bytesAsValue(ethtool.EthtoolRxnfc, bytes);
        try testing.expectEqual(@as(u32, 5), back.rule_cnt);
        try testing.expectEqual(@as(u32, 9), back.fs.location);
        try testing.expectEqual(@as(u64, 0x1122334455667788), back.data);
    }
    {
        // The same count on another command is an RSS context, not a size.
        nfc.cmd = ethtool.ETHTOOL_GRXCLSRULE;
        const buf = try ethtool.serializeRxnfc(allocator, &nfc);
        defer allocator.free(buf);
        try testing.expectEqual(@as(usize, size), std.mem.sliceAsBytes(buf).len);
    }
    {
        nfc.cmd = ethtool.ETHTOOL_GRXCLSRLALL;
        nfc.rule_cnt = 0;
        const buf = try ethtool.serializeRxnfc(allocator, &nfc);
        defer allocator.free(buf);
        try testing.expectEqual(@as(usize, size), std.mem.sliceAsBytes(buf).len);
    }
}

test "parseRxFlowLocations" {
    const allocator = testing.allocator;
    const locs_off = ethtool.rxnfc_rule_locs_offset;
    const capacity = 4;

    const request = ethtool.EthtoolRxnfc{ .cmd = ethtool.ETHTOOL_GRXCLSRLALL, .rule_cnt = capacity };
    const words = try ethtool.serializeRxnfc(allocator, &request);
    defer allocator.free(words);
    const buf = std.mem.sliceAsBytes(words);

    // Have the "kernel" answer with three locations.
    const setCount = struct {
        fn f(bytes: []u8, n: u32) void {
            std.mem.writeInt(u32, bytes[@offsetOf(ethtool.EthtoolRxnfc, "rule_cnt")..][0..4], n, native_endian);
        }
    }.f;
    setCount(buf, 3);
    for ([_]u32{ 10, 0xfffffffe, 30, 40 }, 0..) |loc, i| {
        std.mem.writeInt(u32, buf[locs_off + i * 4 ..][0..4], loc, native_endian);
    }
    {
        const locs = try ethtool.parseRxFlowLocations(allocator, buf, capacity);
        defer allocator.free(locs);
        try testing.expectEqualSlices(u32, &.{ 10, 0xfffffffe, 30 }, locs);
    }
    {
        setCount(buf, 4);
        const locs = try ethtool.parseRxFlowLocations(allocator, buf, capacity);
        defer allocator.free(locs);
        try testing.expectEqualSlices(u32, &.{ 10, 0xfffffffe, 30, 40 }, locs);
    }
    {
        setCount(buf, 0);
        const locs = try ethtool.parseRxFlowLocations(allocator, buf, capacity);
        defer allocator.free(locs);
        try testing.expectEqual(@as(usize, 0), locs.len);
    }

    // More rules than the buffer was sized for.
    setCount(buf, 5);
    try testing.expectError(error.InvalidMessage, ethtool.parseRxFlowLocations(allocator, buf, capacity));
    // A count within the claimed capacity that the buffer cannot hold.
    try testing.expectError(error.InvalidMessage, ethtool.parseRxFlowLocations(allocator, buf, 100));
    setCount(buf, 4);
    try testing.expectError(error.InvalidMessage, ethtool.parseRxFlowLocations(allocator, buf[0 .. buf.len - 4], capacity));
    try testing.expectError(error.InvalidMessage, ethtool.parseRxFlowLocations(allocator, buf[0 .. @sizeOf(ethtool.EthtoolRxnfc) - 1], capacity));
}

// =============================================================================
// Running kernel, no privileges needed
// =============================================================================

const Generic = struct {
    sock: nl.NetlinkSocket,
    family_id: u16,

    // Skips the test on a kernel without ethtool netlink.
    fn open() !Generic {
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
        errdefer sock.close();
        const family_id = ethtool.ethtoolFamilyId(&sock) catch |err| switch (err) {
            error.FamilyNotFound => return error.SkipZigTest,
            else => return err,
        };
        return .{ .sock = sock, .family_id = family_id };
    }
};

fn ifindexOf(name: []const u8) !i32 {
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    const attrs = try link.linkByName(&rt, name);
    return attrs.index;
}

test "ethtoolFamilyId agrees with the controller" {
    var g = try Generic.open();
    defer g.sock.close();
    const family = try genl.genlFamilyGet(&g.sock, ethtool.ETHTOOL_GENL_NAME);
    try testing.expectEqual(family.id, g.family_id);
    try testing.expect(family.findOp(ethtool.ETHTOOL_MSG_FEATURES_GET) != null);
    try testing.expect(family.findOp(ethtool.ETHTOOL_MSG_RINGS_SET) != null);
}

test "netDevFeaturesGet on loopback" {
    var g = try Generic.open();
    defer g.sock.close();
    const lo = try ifindexOf("lo");

    var features = try ethtool.netDevFeaturesGet(&g.sock, g.family_id, lo, testing.allocator);
    defer features.deinit(testing.allocator);

    try testing.expect(features.entries.len > 8);
    var active: usize = 0;
    for (features.entries, 0..) |*entry, i| {
        try testing.expect(entry.getName().len > 0);
        if (entry.feature.active) active += 1;
        for (features.entries[0..i]) |*earlier| {
            try testing.expect(!std.mem.eql(u8, earlier.getName(), entry.getName()));
        }
    }
    try testing.expect(active > 0);

    // Loopback always has software GRO available, and it is never a
    // feature that cannot be changed.
    const gro = features.get("rx-gro") orelse return error.TestUnexpectedResult;
    try testing.expect(gro.hardware);
    try testing.expect(!gro.no_change);
    // The loopback feature is on for the loopback device and cannot be
    // toggled, which shows as active but absent from the hardware set.
    const loopback = features.get("loopback") orelse return error.TestUnexpectedResult;
    try testing.expect(loopback.active);
    try testing.expect(!loopback.hardware);

    // The socket is reusable and a second read agrees with the first.
    var again = try ethtool.netDevFeaturesGet(&g.sock, g.family_id, lo, testing.allocator);
    defer again.deinit(testing.allocator);
    try testing.expectEqual(features.entries.len, again.entries.len);
}

test "ethtool netlink reports a missing device" {
    var g = try Generic.open();
    defer g.sock.close();
    const missing = std.math.maxInt(i32) - 7;
    try testing.expectError(error.NoDevice, ethtool.netDevFeaturesGet(&g.sock, g.family_id, missing, testing.allocator));
    try testing.expectError(error.NoDevice, ethtool.netDevRingsGet(&g.sock, g.family_id, missing));
    try testing.expectError(error.NoDevice, ethtool.netDevRssGet(&g.sock, g.family_id, missing, 0, testing.allocator));
    try testing.expectError(error.InvalidIfIndex, ethtool.netDevRingsGet(&g.sock, g.family_id, 0));
}

test "loopback has no rings or RSS" {
    var g = try Generic.open();
    defer g.sock.close();
    const lo = try ifindexOf("lo");
    try testing.expectError(error.NotSupported, ethtool.netDevRingsGet(&g.sock, g.family_id, lo));
    try testing.expectError(error.NotSupported, ethtool.netDevRssGet(&g.sock, g.family_id, lo, 0, testing.allocator));
    // The rejected requests leave the socket usable.
    var features = try ethtool.netDevFeaturesGet(&g.sock, g.family_id, lo, testing.allocator);
    features.deinit(testing.allocator);
}

test "string set counts on loopback" {
    const features = try ethtool.ethtoolStringSetCount("lo", ethtool.ETH_SS_FEATURES);
    try testing.expect(features >= 32);
    try testing.expectError(error.NoDevice, ethtool.ethtoolStringSetCount("zt_absent", ethtool.ETH_SS_FEATURES));
}

test "rxnfc queries on loopback are unsupported" {
    // Loopback has no rxnfc operations; this exercises the ioctl path and the
    // errno translation, not the buffer layout.
    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowGet("lo", 0));
    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowTableGet("lo"));
    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowActionGet("lo", 0));
    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowList(testing.allocator, "lo"));
    try testing.expectError(error.NoDevice, ethtool.netDevRxFlowTableGet("zt_absent"));
}

test "changing settings needs privileges" {
    // Nothing here can take effect: without CAP_NET_ADMIN the kernel refuses,
    // and with it loopback still has neither rings nor rxnfc operations.
    const want: ethtool.EthtoolError = if (linux.getuid() == 0) error.NotSupported else error.PermissionDenied;

    var g = try Generic.open();
    defer g.sock.close();
    const lo = try ifindexOf("lo");
    try testing.expectError(want, ethtool.netDevRingsSet(&g.sock, g.family_id, lo, .{ .rx = 64 }));
    try testing.expectEqual(@as(u32, if (linux.getuid() == 0) 95 else 1), g.sock.last_errno);

    const flow = ethtool.NetDevRxFlow{
        .match = .{ .tcp4 = .{ .dst_port = 80, .dst_port_mask = 0xffff } },
        .location = ethtool.RX_CLS_LOC_ANY,
    };
    try testing.expectError(want, ethtool.netDevRxFlowInsert("lo", flow));
    try testing.expectError(want, ethtool.netDevRxFlowDelete("lo", 0));
}

// =============================================================================
// Integration tests (need root)
// =============================================================================

fn addLink(rt: *nl.NetlinkSocket, name: []const u8, link_type: types.LinkType) !i32 {
    var attrs = types.LinkAttrs{};
    attrs.setName(name);
    attrs.link_type = link_type;
    // A device of the same name may be left over from an aborted run.
    if (link.linkByName(rt, name)) |old| link.linkDel(rt, old.index) catch {} else |_| {}
    try link.linkAdd(rt, &attrs);
    const created = try link.linkByName(rt, name);
    return created.index;
}

test "integration: veth peer index" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();

    // The kernel creates and names the other end.
    const index = addLink(&rt, "zt_veth_a", .veth) catch return error.SkipZigTest;
    defer link.linkDel(&rt, index) catch {};

    const peer_index = try ethtool.vethPeerIndex("zt_veth_a");
    try testing.expect(peer_index > 0);
    try testing.expect(peer_index != index);

    const peer = try link.linkByIndex(&rt, peer_index);
    try testing.expectEqual(index, try ethtool.vethPeerIndex(peer.getName()));

    const stats = try ethtool.ethtoolStats(testing.allocator, "zt_veth_a");
    defer testing.allocator.free(stats);
    try testing.expectEqual(@as(usize, try ethtool.ethtoolStringSetCount("zt_veth_a", ethtool.ETH_SS_STATS)), stats.len);
    try testing.expectEqual(@as(u64, @intCast(peer_index)), stats[0]);
}

// Runs ETHTOOL_GSTATS on a real device, but starts with a count that is one
// too low.
const StaleCount = struct {
    dev: []const u8,
    count_calls: usize = 0,

    pub fn count(self: *StaleCount) ethtool.EthtoolError!u32 {
        defer self.count_calls += 1;
        const n = try ethtool.ethtoolStringSetCount(self.dev, ethtool.ETH_SS_STATS);
        return if (self.count_calls == 0) n - 1 else n;
    }

    pub fn ioctl(self: *StaleCount, data: *anyopaque) ethtool.EthtoolError!linux.E {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SocketOpenFailed;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);
        var ifr = std.mem.zeroes(linux.ifreq);
        @memcpy(ifr.ifrn.name[0..self.dev.len], self.dev);
        ifr.ifru.data = @ptrCast(data);
        return linux.errno(linux.ioctl(fd, ethtool.SIOCETHTOOL, @intFromPtr(&ifr)));
    }
};

test "integration: statistics survive a stale count" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    const index = addLink(&rt, "zt_veth_s", .veth) catch return error.SkipZigTest;
    defer link.linkDel(&rt, index) catch {};

    var ctx = StaleCount{ .dev = "zt_veth_s" };
    const stats = try ethtool.ethtoolStatsWith(testing.allocator, &ctx);
    defer testing.allocator.free(stats);
    try testing.expectEqual(@as(usize, 2), ctx.count_calls);
    try testing.expectEqual(@as(usize, try ethtool.ethtoolStringSetCount("zt_veth_s", ethtool.ETH_SS_STATS)), stats.len);
    try testing.expectEqual(try ethtool.vethPeerIndex("zt_veth_s"), try ethtool.parseVethPeerIndex(stats));
}

test "integration: dummy device has no driver statistics" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    const index = try addLink(&rt, "zt_eth_stats", .dummy);
    defer link.linkDel(&rt, index) catch {};

    try testing.expectError(error.NotSupported, ethtool.vethPeerIndex("zt_eth_stats"));
}

test "integration: features set and get" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var g = try Generic.open();
    defer g.sock.close();
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    const index = try addLink(&rt, "zt_eth_feat", .dummy);
    defer link.linkDel(&rt, index) catch {};

    const allocator = testing.allocator;
    const name = "rx-gro";
    const before = blk: {
        var features = try ethtool.netDevFeaturesGet(&g.sock, g.family_id, index, allocator);
        defer features.deinit(allocator);
        break :blk features.get(name) orelse return error.SkipZigTest;
    };
    if (!before.hardware or before.no_change) return error.SkipZigTest;

    // Flip the feature, then put it back; setting the current state again
    // must succeed too.
    for ([_]bool{ !before.active, !before.active, before.active }) |enable| {
        try ethtool.netDevFeaturesSet(&g.sock, g.family_id, index, &.{.{ .name = name, .enable = enable }});
        var features = try ethtool.netDevFeaturesGet(&g.sock, g.family_id, index, allocator);
        defer features.deinit(allocator);
        const now = features.get(name).?;
        try testing.expectEqual(enable, now.active);
        try testing.expectEqual(enable, now.wanted);
    }

    // A request for a feature the device cannot toggle is accepted by the
    // kernel but does not take effect.
    var features = try ethtool.netDevFeaturesGet(&g.sock, g.family_id, index, allocator);
    defer features.deinit(allocator);
    for (features.entries) |*entry| {
        if (entry.feature.hardware or entry.feature.no_change) continue;
        const setting = ethtool.NetDevFeatureSetting{ .name = entry.getName(), .enable = !entry.feature.active };
        try testing.expectError(error.FeaturesNotApplied, ethtool.netDevFeaturesSet(&g.sock, g.family_id, index, &.{setting}));
        break;
    }

    // An unknown feature name is rejected outright.
    if (ethtool.netDevFeaturesSet(&g.sock, g.family_id, index, &.{.{ .name = "zt-no-such-feature", .enable = true }})) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "integration: rings on a dummy device" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var g = try Generic.open();
    defer g.sock.close();
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    const index = try addLink(&rt, "zt_eth_ring", .dummy);
    defer link.linkDel(&rt, index) catch {};

    // dummy has no ring parameters; a driver that does must accept its own
    // current sizes back.
    const rings = ethtool.netDevRingsGet(&g.sock, g.family_id, index) catch |err| switch (err) {
        error.NotSupported => {
            try testing.expectError(error.NotSupported, ethtool.netDevRingsSet(&g.sock, g.family_id, index, .{ .rx = 64 }));
            return error.SkipZigTest;
        },
        else => return err,
    };
    try ethtool.netDevRingsSet(&g.sock, g.family_id, index, .{ .rx = rings.rx, .tx = rings.tx });
    try testing.expectEqual(rings, try ethtool.netDevRingsGet(&g.sock, g.family_id, index));
}

test "integration: RSS on a dummy device" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var g = try Generic.open();
    defer g.sock.close();
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    const index = try addLink(&rt, "zt_eth_rss", .dummy);
    defer link.linkDel(&rt, index) catch {};

    const allocator = testing.allocator;
    var rss = ethtool.netDevRssGet(&g.sock, g.family_id, index, 0, allocator) catch |err| switch (err) {
        error.NotSupported => {
            try testing.expectError(error.NotSupported, ethtool.netDevRssSet(&g.sock, g.family_id, index, 0, .{ .indirection_table = &.{0} }));
            return error.SkipZigTest;
        },
        else => return err,
    };
    defer rss.deinit(allocator);

    // Writing the current table and key back must leave them unchanged.
    try testing.expectEqual(@as(u32, 0), rss.context);
    if (rss.indirection_table.len == 0 or rss.indirection_table.len > 900) return error.SkipZigTest;
    try ethtool.netDevRssSet(&g.sock, g.family_id, index, 0, .{ .indirection_table = rss.indirection_table });
    var again = try ethtool.netDevRssGet(&g.sock, g.family_id, index, 0, allocator);
    defer again.deinit(allocator);
    try testing.expectEqualSlices(u32, rss.indirection_table, again.indirection_table);
    try testing.expectEqualSlices(u8, rss.hash_key, again.hash_key);
}

test "integration: rule insert reaches the driver" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    const dev = "zt_eth_nfc";
    const index = try addLink(&rt, dev, .dummy);
    defer link.linkDel(&rt, index) catch {};

    // dummy has no rxnfc operations, so the kernel may reject the request
    // before reading the whole buffer: this checks the error path, not the
    // layout.
    const matches = [_]ethtool.NetDevRxFlowMatch{
        .{ .tcp4 = .{ .dst_port = 80, .dst_port_mask = 0xffff } },
        .{ .udp4 = .{ .dst_port = 53, .dst_port_mask = 0xffff } },
        .{ .tcp6 = .{ .dst_port = 80, .dst_port_mask = 0xffff } },
        .{ .udp6 = .{ .dst_port = 53, .dst_port_mask = 0xffff } },
        .{ .ether = .{ .dst_mac = .{ 2, 0, 0, 0, 0, 1 }, .dst_mac_mask = @splat(0xff) } },
    };
    for (matches) |match| {
        const flow = ethtool.NetDevRxFlow{ .match = match, .location = ethtool.RX_CLS_LOC_ANY };
        if (ethtool.netDevRxFlowInsert(dev, flow)) |location| {
            // A driver that does take the rule must hand it back unchanged.
            defer ethtool.netDevRxFlowDelete(dev, location) catch {};
            const got = try ethtool.netDevRxFlowGet(dev, location);
            try testing.expectEqualDeep(match, got.match);
            try testing.expectEqual(ethtool.NetDevRxFlowAction{}, try ethtool.netDevRxFlowActionGet(dev, location));
            const locs = try ethtool.netDevRxFlowList(testing.allocator, dev);
            defer testing.allocator.free(locs);
            try testing.expect(std.mem.indexOfScalar(u32, locs, location) != null);
            const table = try ethtool.netDevRxFlowTableGet(dev);
            try testing.expect(table.rules >= 1);
        } else |err| {
            try testing.expectEqual(ethtool.EthtoolError.NotSupported, err);
        }
    }

    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowDelete(dev, 0));
    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowGet(dev, 0));
    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowTableGet(dev));
    try testing.expectError(error.NotSupported, ethtool.netDevRxFlowActionGet(dev, 0));
}
