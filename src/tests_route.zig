const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const types = @import("types.zig");
const route = @import("route.zig");
const encap = @import("route_encap.zig");
const link = @import("link.zig");
const addr = @import("addr.zig");
const rule = @import("rule.zig");
const nexthop = @import("nexthop.zig");
const Route = types.Route;
const Encap = types.Encap;
const AttrWriter = encap.AttrWriter;
const little_endian = @import("builtin").target.cpu.arch.endian() == .little;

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

fn countAttrs(data: []const u8, attr_type: u16) usize {
    var n: usize = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) n += 1;
    }
    return n;
}

fn attrsOf(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.RtMsg)..req.data_len];
}

fn headerOf(req: *const nl.NetlinkRequest) nl.RtMsg {
    return nl.bytesAsValue(nl.RtMsg, &req.data_buf);
}

fn buildAdd(r: *const Route) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try route.buildRouteRequest(&req, r);
    try testing.expect(!req.overflowed);
    return req;
}

fn roundTrip(r: *const Route) !Route {
    var req = try buildAdd(r);
    return route.parseRouteMsg(req.data_buf[0..req.data_len]);
}

fn ip6(text: []const u8) ![16]u8 {
    return (try types.parseIP(text)).v6;
}

fn encodeToBuf(buf: []u8, value: *const Encap) ![]const u8 {
    var w = AttrWriter{ .buf = buf };
    try encap.encodeEncap(&w, value);
    try testing.expect(!w.overflowed);
    return w.written();
}

fn expectFormat(expected: []const u8, value: anytype) !void {
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings(expected, try std.fmt.bufPrint(&buf, "{f}", .{value}));
}

// A kernel-style route message: the header followed by attributes.
const MsgBuilder = struct {
    buf: [1024]u8 = undefined,
    w: AttrWriter = undefined,

    fn init(self: *MsgBuilder, hdr: nl.RtMsg) void {
        self.w = .{ .buf = &self.buf };
        self.w.putRaw(std.mem.asBytes(&hdr));
    }

    fn bytes(self: *const MsgBuilder) []const u8 {
        return self.w.written();
    }
};

// =============================================================================
// AttrWriter
// =============================================================================

test "AttrWriter pads attributes and writes the unpadded length" {
    if (!little_endian) return error.SkipZigTest;
    var buf: [32]u8 = @splat(0xAA);
    var w = AttrWriter{ .buf = &buf };
    w.put(7, &.{ 1, 2, 3, 4, 5 });
    w.put(9, &.{});
    try testing.expectEqualSlices(u8, &.{
        9, 0, 7, 0, 1, 2, 3, 4, 5, 0, 0, 0,
        4, 0, 9, 0,
    }, w.written());
    try testing.expect(!w.overflowed);
}

test "AttrWriter nests attributes and terminates strings" {
    if (!little_endian) return error.SkipZigTest;
    var buf: [32]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    const start = w.begin(3);
    w.putString(2, "ab");
    w.put(1, &.{0xFF});
    w.end(start);
    try testing.expectEqualSlices(u8, &.{
        20,   0,   3, 0,
        7,    0,   2, 0,
        'a',  'b', 0, 0,
        5,    0,   1, 0,
        0xFF, 0,   0, 0,
    }, w.written());
}

test "AttrWriter overflow is sticky and writes nothing further" {
    var buf: [10]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    w.put(1, &.{ 1, 2, 3, 4 });
    try testing.expectEqual(@as(usize, 8), w.len);
    w.put(2, &.{1});
    try testing.expect(w.overflowed);
    try testing.expectEqual(@as(usize, 8), w.len);
    // Something that would fit is refused too once the writer overflowed.
    w.putRaw(&.{ 1, 2 });
    try testing.expectEqual(@as(usize, 8), w.len);
    const start = w.begin(3);
    w.end(start);
    try testing.expectEqual(@as(usize, 8), w.len);
}

test "AttrWriter refuses a payload longer than an attribute can describe" {
    const big = try testing.allocator.alloc(u8, 70000);
    defer testing.allocator.free(big);
    const data = try testing.allocator.alloc(u8, 65535);
    defer testing.allocator.free(data);
    var w = AttrWriter{ .buf = big };
    w.put(1, data);
    try testing.expect(w.overflowed);
    try testing.expectEqual(@as(usize, 0), w.len);
}

// =============================================================================
// MPLS label stacks
// =============================================================================

test "MPLS stack encodes labels big-endian with the bottom-of-stack bit last" {
    const stack = try types.MplsStack.init(&.{ 100, 200 });
    var buf: [encap.max_mpls_labels * 4]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{
        0x00, 0x06, 0x40, 0x00,
        0x00, 0x0c, 0x81, 0x00,
    }, try encap.encodeMplsStack(&buf, &stack));

    const decoded = try encap.decodeMplsStack(&.{ 0x00, 0x06, 0x40, 0x00, 0x00, 0x0c, 0x81, 0x00 });
    try testing.expectEqualSlices(u32, &.{ 100, 200 }, decoded.slice());
    try testing.expect(decoded.eql(&stack));
}

test "MPLS label encoding carries the full 20 bits and rejects more" {
    try testing.expectEqual([4]u8{ 0xFF, 0xFF, 0xF1, 0x00 }, try encap.encodeMplsLabel(0xFFFFF, true));
    try testing.expectEqual([4]u8{ 0x00, 0x00, 0x10, 0x00 }, try encap.encodeMplsLabel(1, false));
    try testing.expectError(error.InvalidEncap, encap.encodeMplsLabel(0x100000, true));

    const stack = try types.MplsStack.init(&.{ 16, 0x100000 });
    var buf: [encap.max_mpls_labels * 4]u8 = undefined;
    try testing.expectError(error.InvalidEncap, encap.encodeMplsStack(&buf, &stack));
}

test "MPLS stack decoding stops at the bottom of the stack" {
    // Label 16 with the bottom bit, then bytes that are not part of the stack.
    const decoded = try encap.decodeMplsStack(&.{ 0x00, 0x01, 0x01, 0x40, 0xDE, 0xAD, 0xBE, 0xEF });
    try testing.expectEqualSlices(u32, &.{16}, decoded.slice());
    // Traffic class and TTL bits do not leak into the label.
    const with_ttl = try encap.decodeMplsStack(&.{ 0x00, 0x01, 0x0F, 0xFF });
    try testing.expectEqualSlices(u32, &.{16}, with_ttl.slice());
}

test "MPLS stack decoding rejects odd lengths and too many labels" {
    try testing.expectError(error.InvalidEncap, encap.decodeMplsStack(&.{ 0, 1, 2 }));
    try testing.expectError(error.InvalidEncap, encap.decodeMplsStack(&.{ 0, 0, 0x11, 0, 0 }));
    try testing.expectEqual(@as(u8, 0), (try encap.decodeMplsStack(&.{})).len);

    // Nine labels without a bottom-of-stack bit until the last.
    var data: [(encap.max_mpls_labels + 1) * 4]u8 = @splat(0);
    for (0..encap.max_mpls_labels + 1) |i| data[i * 4 + 2] = 0x10;
    data[data.len - 2] |= 0x01;
    try testing.expectError(error.EncapTooLarge, encap.decodeMplsStack(&data));
    // Exactly the capacity is fine.
    data[encap.max_mpls_labels * 4 - 2] |= 0x01;
    try testing.expectEqual(@as(u8, encap.max_mpls_labels), (try encap.decodeMplsStack(&data)).len);
}

test "MplsStack.init rejects more labels than fit inline" {
    const labels: [encap.max_mpls_labels + 1]u32 = @splat(16);
    try testing.expectError(error.TooManyLabels, types.MplsStack.init(&labels));
    try testing.expectEqual(@as(u8, encap.max_mpls_labels), (try types.MplsStack.init(labels[0..encap.max_mpls_labels])).len);
}

// =============================================================================
// Segment routing headers
// =============================================================================

// The header iproute2 sends for `segs fc00:a000::11,fc00:a000::12`: the
// segment visited last comes first.
const srh_fixture = [_]u8{
    0x00, 0x04, 0x04, 0x01, 0x01, 0x00, 0x00, 0x00,
    0xfc, 0x00, 0xa0, 0x00, 0,    0,    0,    0,
    0,    0,    0,    0,    0,    0,    0,    0x12,
    0xfc, 0x00, 0xa0, 0x00, 0,    0,    0,    0,
    0,    0,    0,    0,    0,    0,    0,    0x11,
};

fn fixtureSegments() !encap.SegmentList {
    return encap.SegmentList.init(&.{ try ip6("fc00:a000::12"), try ip6("fc00:a000::11") });
}

test "segment routing header matches the kernel layout" {
    const segments = try fixtureSegments();
    var buf: [8 + encap.max_seg6_segments * 16]u8 = undefined;
    try testing.expectEqualSlices(u8, &srh_fixture, try encap.encodeSrh(&buf, &segments));

    const decoded = try encap.decodeSrh(&srh_fixture);
    try testing.expect(decoded.eql(&segments));
    try testing.expectEqual(@as(u8, 2), decoded.len);
}

test "a single segment has a header length of two units" {
    const segments = try encap.SegmentList.init(&.{try ip6("2001:db8::1")});
    var buf: [8 + encap.max_seg6_segments * 16]u8 = undefined;
    const srh = try encap.encodeSrh(&buf, &segments);
    try testing.expectEqual(@as(usize, 24), srh.len);
    try testing.expectEqualSlices(u8, &.{ 0, 2, 4, 0, 0, 0, 0, 0 }, srh[0..8]);
}

test "segment routing header without segments cannot be encoded" {
    var buf: [8 + encap.max_seg6_segments * 16]u8 = undefined;
    try testing.expectError(error.InvalidEncap, encap.encodeSrh(&buf, &.{}));
}

test "segment routing header decoding ignores trailing TLVs" {
    // One segment followed by an 8-byte padding TLV: header length 3 units.
    var data: [32]u8 = @splat(0);
    data[1] = 3;
    data[2] = 4;
    data[8] = 0x20;
    data[23] = 0x01;
    data[24] = 4; // SR6_TLV_PADDING
    data[25] = 6;
    const decoded = try encap.decodeSrh(&data);
    try testing.expectEqual(@as(u8, 1), decoded.len);
    try testing.expectEqual(@as(u8, 0x20), decoded.addrs[0][0]);
    try testing.expectEqual(@as(u8, 0x01), decoded.addrs[0][15]);
}

test "segment routing header decoding rejects truncated input" {
    try testing.expectError(error.InvalidEncap, encap.decodeSrh(srh_fixture[0..7]));
    // The header claims 40 bytes; only 39 are there.
    try testing.expectError(error.InvalidEncap, encap.decodeSrh(srh_fixture[0..39]));
    // The last-entry index points past the header length.
    var bad = srh_fixture;
    bad[4] = 2;
    try testing.expectError(error.InvalidEncap, encap.decodeSrh(&bad));
}

test "segment routing header with more segments than fit inline is too large" {
    const n = encap.max_seg6_segments + 1;
    var data: [8 + n * 16]u8 = @splat(0);
    data[1] = n * 2;
    data[2] = 4;
    data[4] = n - 1;
    try testing.expectError(error.EncapTooLarge, encap.decodeSrh(&data));
    const addrs: [n][16]u8 = @splat(@splat(0));
    try testing.expectError(error.TooManySegments, encap.SegmentList.init(&addrs));
}

// =============================================================================
// Encapsulations
// =============================================================================

test "MPLS encap sends the label stack and an optional TTL" {
    if (!little_endian) return error.SkipZigTest;
    var buf: [64]u8 = undefined;
    const plain = Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{ 100, 200 }) } };
    try testing.expectEqualSlices(u8, &.{
        12,   0,    1,    0,
        0x00, 0x06, 0x40, 0x00,
        0x00, 0x0c, 0x81, 0x00,
    }, try encodeToBuf(&buf, &plain));

    const with_ttl = Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{16}), .ttl = 64 } };
    const bytes = try encodeToBuf(&buf, &with_ttl);
    try testing.expectEqualSlices(u8, &.{
        8,    0,    1,    0,
        0x00, 0x01, 0x01, 0x00,
        5,    0,    2,    0,
        64,   0,    0,    0,
    }, bytes);
    const decoded = try encap.decodeEncap(nl.LWTUNNEL_ENCAP_MPLS, bytes);
    try testing.expect(decoded.eql(&with_ttl));
    try testing.expect(!decoded.eql(&plain));
}

test "MPLS encap needs labels, both ways" {
    var buf: [64]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    try testing.expectError(error.InvalidEncap, encap.encodeEncap(&w, &.{ .mpls = .{} }));
    // Only a TTL attribute.
    try testing.expectError(error.InvalidEncap, encap.decodeMplsEncap(&.{ 5, 0, 2, 0, 64, 0, 0, 0 }));
    try testing.expectError(error.InvalidEncap, encap.decodeMplsEncap(&.{}));
    // A label stack attribute cut in the middle of a label.
    try testing.expectError(error.InvalidEncap, encap.decodeMplsEncap(&.{ 7, 0, 1, 0, 0, 1, 1, 0 }));
}

// What the kernel reports for `encap seg6 mode encap segs fc00:a000::11,fc00:a000::12`.
const seg6_fixture = [_]u8{ 48, 0, 1, 0, 1, 0, 0, 0 } ++ srh_fixture;

test "seg6 encap matches the kernel layout" {
    if (!little_endian) return error.SkipZigTest;
    const value = Encap{ .seg6 = .{ .mode = encap.SEG6_IPTUN_MODE_ENCAP, .segments = try fixtureSegments() } };
    var buf: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, &seg6_fixture, try encodeToBuf(&buf, &value));

    const decoded = try encap.decodeEncap(nl.LWTUNNEL_ENCAP_SEG6, &seg6_fixture);
    try testing.expect(decoded.eql(&value));
    try testing.expectEqual(encap.SEG6_IPTUN_MODE_ENCAP, decoded.seg6.mode);
    try testing.expectEqual(@as(?[16]u8, null), decoded.seg6.src);
}

test "seg6 encap carries the tunnel source in its own attribute" {
    const src = try ip6("2001:db8::99");
    const value = Encap{ .seg6 = .{
        .mode = encap.SEG6_IPTUN_MODE_L2ENCAP,
        .segments = try encap.SegmentList.init(&.{try ip6("fc00::1")}),
        .src = src,
    } };
    var buf: [256]u8 = undefined;
    const bytes = try encodeToBuf(&buf, &value);
    try testing.expectEqualSlices(u8, &src, findAttr(bytes, encap.SEG6_IPTUNNEL_SRC).?);
    try testing.expectEqual(@as(usize, 4 + 24), findAttr(bytes, encap.SEG6_IPTUNNEL_SRH).?.len);
    const decoded = try encap.decodeSeg6Encap(bytes);
    try testing.expect(decoded.eql(&value.seg6));

    var other = value.seg6;
    other.src = null;
    try testing.expect(!decoded.eql(&other));
    other = value.seg6;
    other.mode = encap.SEG6_IPTUN_MODE_ENCAP;
    try testing.expect(!decoded.eql(&other));
}

test "seg6 encap rejects missing, truncated and oversized headers" {
    var buf: [256]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    try testing.expectError(error.InvalidEncap, encap.encodeEncap(&w, &.{ .seg6 = .{} }));

    try testing.expectError(error.InvalidEncap, encap.decodeSeg6Encap(&.{}));
    // Only the mode, no header.
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6Encap(&.{ 8, 0, 1, 0, 1, 0, 0, 0 }));
    // Mode cut short.
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6Encap(&.{ 6, 0, 1, 0, 1, 0, 0, 0 }));
    // A source address of the wrong size.
    const bad_src = seg6_fixture ++ [_]u8{ 8, 0, 2, 0, 1, 2, 3, 4 };
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6Encap(&bad_src));
    // The attribute is shorter than its header says: the iterator stops and
    // no header is found.
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6Encap(seg6_fixture[0..40]));
}

test "seg6local End.X matches the kernel layout" {
    if (!little_endian) return error.SkipZigTest;
    const nh6 = try ip6("2001:db8::2");
    const value = Encap{ .seg6_local = .{ .action = encap.SEG6_LOCAL_ACTION_END_X, .nh6 = nh6 } };
    var buf: [256]u8 = undefined;
    const bytes = try encodeToBuf(&buf, &value);
    try testing.expectEqualSlices(u8, &([_]u8{ 8, 0, 1, 0, 2, 0, 0, 0, 20, 0, 5, 0 } ++ nh6), bytes);
    const decoded = try encap.decodeEncap(encap.LWTUNNEL_ENCAP_SEG6_LOCAL, bytes);
    try testing.expect(decoded.eql(&value));
}

test "seg6local round-trips every parameter" {
    const value = encap.Seg6LocalEncap{
        .action = encap.SEG6_LOCAL_ACTION_END_B6_ENCAPS,
        .segments = try fixtureSegments(),
        .table = 100,
        .vrf_table = 200,
        .nh4 = .{ 192, 0, 2, 1 },
        .nh6 = try ip6("2001:db8::2"),
        .iif = 7,
        .oif = 8,
        .bpf = try encap.BpfProg.init(11, "prog"),
        .counters = .{},
        .flavors = .{ .operations = 1 << encap.SEG6_LOCAL_FLV_OP_NEXT_CSID, .lcblock_bits = 32, .lcnode_fn_bits = 16 },
    };
    var buf: [512]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    try encap.encodeSeg6LocalEncap(&w, &value);
    const bytes = w.written();
    try testing.expectEqualSlices(u8, &srh_fixture, findAttr(bytes, encap.SEG6_LOCAL_SRH).?);
    try testing.expectEqual(@as(u32, 200), nl.readUint32(findAttr(bytes, encap.SEG6_LOCAL_VRFTABLE).?));

    const decoded = try encap.decodeSeg6LocalEncap(bytes);
    try testing.expect(decoded.eql(&value));
    try testing.expectEqual(@as(?u32, 100), decoded.table);
    try testing.expectEqual(@as(?[4]u8, .{ 192, 0, 2, 1 }), decoded.nh4);
    try testing.expectEqual(@as(?u32, 7), decoded.iif);
    try testing.expectEqual(@as(?u32, 8), decoded.oif);
    try testing.expectEqual(@as(u32, 11), decoded.bpf.?.fd);
    try testing.expectEqualStrings("prog", decoded.bpf.?.getName());
    try testing.expectEqual(@as(?u8, 32), decoded.flavors.?.lcblock_bits);
    try testing.expectEqual(@as(?u8, 16), decoded.flavors.?.lcnode_fn_bits);

    // Each parameter takes part in the comparison.
    inline for (.{ "segments", "table", "vrf_table", "nh4", "nh6", "iif", "oif", "bpf", "counters", "flavors" }) |field| {
        var other = value;
        @field(other, field) = null;
        try testing.expect(!other.eql(&value));
    }
    var other = value;
    other.action = encap.SEG6_LOCAL_ACTION_END;
    try testing.expect(!other.eql(&value));
}

test "seg6local asks for counters with three zeroed values" {
    if (!little_endian) return error.SkipZigTest;
    const value = Encap{ .seg6_local = .{
        .action = encap.SEG6_LOCAL_ACTION_END,
        .counters = .{ .packets = 5, .bytes = 6, .errors = 7 },
    } };
    var buf: [256]u8 = undefined;
    const bytes = try encodeToBuf(&buf, &value);
    const zero8: [8]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &([_]u8{ 8, 0, 1, 0, 1, 0, 0, 0 } ++
        [_]u8{ 40, 0, 10, 0x80 } ++
        [_]u8{ 12, 0, 2, 0 } ++ zero8 ++
        [_]u8{ 12, 0, 3, 0 } ++ zero8 ++
        [_]u8{ 12, 0, 4, 0 } ++ zero8), bytes);
}

test "seg6local reads counters the way the kernel pads them" {
    if (!little_endian) return error.SkipZigTest;
    // The kernel aligns each 64-bit value with an empty pad attribute.
    const msg = [_]u8{ 8, 0, 1, 0, 1, 0, 0, 0 } ++
        [_]u8{ 52, 0, 10, 0 } ++
        [_]u8{ 4, 0, 1, 0 } ++
        [_]u8{ 12, 0, 2, 0, 9, 0, 0, 0, 0, 0, 0, 0 } ++
        [_]u8{ 4, 0, 1, 0 } ++
        [_]u8{ 12, 0, 3, 0, 0x10, 0x27, 0, 0, 1, 0, 0, 0 } ++
        [_]u8{ 4, 0, 1, 0 } ++
        [_]u8{ 12, 0, 4, 0, 3, 0, 0, 0, 0, 0, 0, 0 };
    const decoded = try encap.decodeSeg6LocalEncap(&msg);
    try testing.expectEqual(encap.SEG6_LOCAL_ACTION_END, decoded.action);
    try testing.expectEqual(@as(u64, 9), decoded.counters.?.packets);
    try testing.expectEqual(@as(u64, 0x1_0000_2710), decoded.counters.?.bytes);
    try testing.expectEqual(@as(u64, 3), decoded.counters.?.errors);
    // The counts themselves do not make two encapsulations differ.
    const fresh = encap.Seg6LocalEncap{ .action = encap.SEG6_LOCAL_ACTION_END, .counters = .{} };
    try testing.expect(decoded.eql(&fresh));
}

test "seg6local rejects a missing action and short values" {
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&.{}));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&.{ 8, 0, 3, 0, 1, 0, 0, 0 }));
    const action = [_]u8{ 8, 0, 1, 0, 1, 0, 0, 0 };
    // Action, table, next hops, interfaces, counters and flavors cut short.
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&.{ 6, 0, 1, 0, 1, 0, 0, 0 }));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 6, 0, 3, 0, 1, 0, 0, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 6, 0, 9, 0, 1, 0, 0, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 7, 0, 4, 0, 1, 2, 3, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 8, 0, 5, 0, 1, 2, 3, 4 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 5, 0, 6, 0, 1, 0, 0, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 5, 0, 7, 0, 1, 0, 0, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 4, 0, 2, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 12, 0, 10, 0, 8, 0, 2, 0, 1, 0, 0, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 12, 0, 11, 0, 6, 0, 1, 0, 1, 0, 0, 0 })));
    try testing.expectError(error.InvalidEncap, encap.decodeSeg6LocalEncap(&(action ++ [_]u8{ 12, 0, 8, 0, 6, 0, 1, 0, 1, 0, 0, 0 })));
    // An empty segment list cannot be sent.
    var buf: [64]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    try testing.expectError(error.InvalidEncap, encap.encodeSeg6LocalEncap(&w, &.{ .action = 9, .segments = .{} }));
}

test "BPF encap nests one program per hook" {
    if (!little_endian) return error.SkipZigTest;
    const value = Encap{ .bpf = .{
        .in = try encap.BpfProg.init(10, "in"),
        .xmit = try encap.BpfProg.init(21, "xmit"),
        .headroom = 128,
    } };
    var buf: [256]u8 = undefined;
    const bytes = try encodeToBuf(&buf, &value);
    try testing.expectEqualSlices(u8, &.{
        20,  0,   1,   0x80,
        8,   0,   1,   0,
        10,  0,   0,   0,
        7,   0,   2,   0,
        'i', 'n', 0,   0,
        24,  0,   3,   0x80,
        8,   0,   1,   0,
        21,  0,   0,   0,
        9,   0,   2,   0,
        'x', 'm', 'i', 't',
        0,   0,   0,   0,
        8,   0,   4,   0,
        128, 0,   0,   0,
    }, bytes);

    const decoded = try encap.decodeEncap(nl.LWTUNNEL_ENCAP_BPF, bytes);
    try testing.expect(decoded.eql(&value));
    try testing.expectEqual(@as(?encap.BpfProg, null), decoded.bpf.out);

    var other = value;
    other.bpf.xmit = try encap.BpfProg.init(21, "xmit2");
    try testing.expect(!other.eql(&value));
    other = value;
    other.bpf.headroom = 12;
    try testing.expect(!other.eql(&value));
}

test "BPF encap needs a program and a headroom within the limit" {
    var buf: [256]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    try testing.expectError(error.InvalidEncap, encap.encodeEncap(&w, &.{ .bpf = .{ .headroom = 8 } }));
    const prog = try encap.BpfProg.init(3, "p");
    try testing.expectError(error.InvalidEncap, encap.encodeEncap(&w, &.{ .bpf = .{
        .out = prog,
        .headroom = encap.LWT_BPF_MAX_HEADROOM + 1,
    } }));
    try encap.encodeEncap(&w, &.{ .bpf = .{ .out = prog, .headroom = encap.LWT_BPF_MAX_HEADROOM } });
    try testing.expectEqual(@as(u32, 256), nl.readUint32(findAttr(w.written(), encap.LWT_BPF_XMIT_HEADROOM).?));
}

test "BPF encap reads the names the kernel reports and truncates long ones" {
    if (!little_endian) return error.SkipZigTest;
    // The kernel reports only the name of each program.
    const msg = [_]u8{ 16, 0, 2, 0, 9, 0, 2, 0, 'd', 'r', 'o', 'p', 0, 0, 0, 0 };
    const decoded = try encap.decodeBpfEncap(&msg);
    try testing.expectEqualStrings("drop", decoded.out.?.getName());
    try testing.expectEqual(@as(u32, 0), decoded.out.?.fd);
    try testing.expectEqual(@as(?encap.BpfProg, null), decoded.in);

    var long: [4 + 4 + 100]u8 = @splat('x');
    long[0..4].* = .{ 108, 0, 1, 0 };
    long[4..8].* = .{ 104, 0, 2, 0 };
    const truncated = try encap.decodeBpfEncap(&long);
    try testing.expectEqual(@as(usize, encap.max_bpf_name), truncated.in.?.getName().len);

    // A short file descriptor or headroom is malformed.
    try testing.expectError(error.InvalidEncap, encap.decodeBpfEncap(&.{ 12, 0, 1, 0, 6, 0, 1, 0, 1, 0, 0, 0 }));
    try testing.expectError(error.InvalidEncap, encap.decodeBpfEncap(&.{ 6, 0, 4, 0, 1, 0, 0, 0 }));
}

test "BpfProg.init rejects a name that does not fit" {
    const name: [encap.max_bpf_name + 1]u8 = @splat('n');
    try testing.expectError(error.NameTooLong, encap.BpfProg.init(1, &name));
    const prog = try encap.BpfProg.init(1, name[0..encap.max_bpf_name]);
    try testing.expectEqual(@as(usize, encap.max_bpf_name), prog.getName().len);
}

test "IP encap sends id and flags in network byte order" {
    if (!little_endian) return error.SkipZigTest;
    const value = Encap{ .ip = .{
        .id = 0x0102030405060708,
        .dst = .{ 192, 0, 2, 1 },
        .src = .{ 192, 0, 2, 2 },
        .tos = 0x10,
        .ttl = 64,
        .flags = 0x0401,
    } };
    var buf: [128]u8 = undefined;
    const bytes = try encodeToBuf(&buf, &value);
    try testing.expectEqualSlices(u8, &.{
        12,   0,    1, 0, 1,    2, 3, 4, 5,  6, 7, 8,
        8,    0,    2, 0, 192,  0, 2, 1, 8,  0, 3, 0,
        192,  0,    2, 2, 5,    0, 4, 0, 64, 0, 0, 0,
        5,    0,    5, 0, 0x10, 0, 0, 0, 6,  0, 6, 0,
        0x04, 0x01, 0, 0,
    }, bytes);
    const decoded = try encap.decodeEncap(nl.LWTUNNEL_ENCAP_IP, bytes);
    try testing.expect(decoded.eql(&value));

    // Addresses are optional; the kernel pads the id with a pad attribute.
    const kernel_style = [_]u8{ 4, 0, 7, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 42, 5, 0, 4, 0, 9, 0, 0, 0 };
    const sparse = encap.decodeIpEncap(&kernel_style);
    try testing.expectEqual(@as(u64, 42), sparse.id);
    try testing.expectEqual(@as(u8, 9), sparse.ttl);
    try testing.expectEqual(@as(?[4]u8, null), sparse.dst);
}

test "IPv6 tunnel encap sends id and flags in network byte order" {
    if (!little_endian) return error.SkipZigTest;
    const dst = try ip6("2001:db8::1");
    const value = Encap{ .ip6 = .{ .id = 42, .dst = dst, .hoplimit = 64, .tc = 3, .flags = 0x0001 } };
    var buf: [128]u8 = undefined;
    const bytes = try encodeToBuf(&buf, &value);
    try testing.expectEqualSlices(u8, &([_]u8{ 12, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 42, 20, 0, 2, 0 } ++ dst ++
        [_]u8{ 5, 0, 4, 0, 64, 0, 0, 0, 5, 0, 5, 0, 3, 0, 0, 0, 6, 0, 6, 0, 0, 1, 0, 0 }), bytes);
    const decoded = try encap.decodeEncap(nl.LWTUNNEL_ENCAP_IP6, bytes);
    try testing.expect(decoded.eql(&value));
    try testing.expectEqual(@as(?[16]u8, null), decoded.ip6.src);
}

test "an encapsulation of unknown type is kept as its type and cannot be sent" {
    const decoded = try encap.decodeEncap(encap.LWTUNNEL_ENCAP_IOAM6, &.{ 1, 2, 3 });
    try testing.expectEqual(encap.LWTUNNEL_ENCAP_IOAM6, decoded.unknown);
    try testing.expectEqual(encap.LWTUNNEL_ENCAP_IOAM6, decoded.encapType());
    var buf: [16]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    try testing.expectError(error.InvalidEncap, encap.encodeEncap(&w, &decoded));
    try testing.expect(decoded.eql(&.{ .unknown = 9 }));
    try testing.expect(!decoded.eql(&.{ .unknown = 8 }));
}

test "encapsulations of different kinds are never equal" {
    const mpls = Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{100}) } };
    const seg6 = Encap{ .seg6 = .{ .segments = try fixtureSegments() } };
    try testing.expect(!mpls.eql(&seg6));
    try testing.expect(mpls.eql(&mpls));
    try testing.expectEqual(nl.LWTUNNEL_ENCAP_MPLS, mpls.encapType());
    try testing.expectEqual(nl.LWTUNNEL_ENCAP_SEG6, seg6.encapType());
    try testing.expectEqual(@as(u16, 7), (Encap{ .seg6_local = .{} }).encapType());
    try testing.expectEqual(@as(u16, 6), (Encap{ .bpf = .{} }).encapType());
    try testing.expectEqual(@as(u16, 2), (Encap{ .ip = .{} }).encapType());
    try testing.expectEqual(@as(u16, 4), (Encap{ .ip6 = .{} }).encapType());
}

test "encapsulations print like ip route" {
    try expectFormat("100/200", Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{ 100, 200 }) } });
    try expectFormat("16 ttl 3", Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{16}), .ttl = 3 } });
    // Segments print in the order they are visited.
    try expectFormat(
        "mode encap segs 2 [ fc00:a000:0:0:0:0:0:11 fc00:a000:0:0:0:0:0:12 ]",
        Encap{ .seg6 = .{ .mode = encap.SEG6_IPTUN_MODE_ENCAP, .segments = try fixtureSegments() } },
    );
    try expectFormat(
        "action End.DT4 vrftable 100",
        Encap{ .seg6_local = .{ .action = encap.SEG6_LOCAL_ACTION_END_DT4, .vrf_table = 100 } },
    );
    try expectFormat(
        "action End.DX4 nh4 192.0.2.1 oif 3",
        Encap{ .seg6_local = .{ .action = encap.SEG6_LOCAL_ACTION_END_DX4, .nh4 = .{ 192, 0, 2, 1 }, .oif = 3 } },
    );
    try expectFormat(
        "in: a xmit: b xmit headroom: 16",
        Encap{ .bpf = .{ .in = try encap.BpfProg.init(1, "a"), .xmit = try encap.BpfProg.init(2, "b"), .headroom = 16 } },
    );
    try expectFormat(
        "id 42 src 0.0.0.0 dst 192.0.2.1 ttl 64 tos 0 flags 0x0001",
        Encap{ .ip = .{ .id = 42, .dst = .{ 192, 0, 2, 1 }, .ttl = 64, .flags = 1 } },
    );
    try expectFormat(
        "id 42 src 0:0:0:0:0:0:0:0 dst 2001:db8:0:0:0:0:0:1 hoplimit 64 tc 0 flags 0x0000",
        Encap{ .ip6 = .{ .id = 42, .dst = try ip6("2001:db8::1"), .hoplimit = 64 } },
    );
    try expectFormat(
        "action End segs 2 [ fc00:a000:0:0:0:0:0:11 fc00:a000:0:0:0:0:0:12 ] bpf p[7] packets 1 bytes 2 errors 3 flavors 0x2",
        Encap{ .seg6_local = .{
            .action = encap.SEG6_LOCAL_ACTION_END,
            .segments = try fixtureSegments(),
            .bpf = try encap.BpfProg.init(7, "p"),
            .counters = .{ .packets = 1, .bytes = 2, .errors = 3 },
            .flavors = .{ .operations = 2 },
        } },
    );
    try expectFormat("type 9", Encap{ .unknown = 9 });
    try testing.expectEqualStrings("End.B6.Encaps", encap.seg6LocalActionString(10));
    try testing.expectEqualStrings("unknown", encap.seg6LocalActionString(99));
    try testing.expectEqualStrings("l2encap.red", encap.seg6ModeString(4));
    try testing.expectEqualStrings("unknown", encap.seg6ModeString(9));
}

// =============================================================================
// Route requests
// =============================================================================

const dst_v4 = types.IPNet{ .ip = .{ .v4 = .{ 192, 0, 2, 0 } }, .prefix_len = 24 };

test "a route without metrics sends no RTA_METRICS" {
    var req = try buildAdd(&.{ .dst = dst_v4, .link_index = 3 });
    try testing.expectEqual(@as(?[]const u8, null), findAttr(attrsOf(&req), nl.RTA_METRICS));
    try testing.expectEqual(@as(?[]const u8, null), findAttr(attrsOf(&req), nl.RTA_FLOW));
    try testing.expectEqual(@as(?[]const u8, null), findAttr(attrsOf(&req), nl.RTA_PREF));
    try testing.expectEqual(@as(?[]const u8, null), findAttr(attrsOf(&req), nl.RTA_ENCAP));
    try testing.expectEqual(@as(?[]const u8, null), findAttr(attrsOf(&req), nl.RTA_NEWDST));
    try testing.expectEqual(@as(u8, 0), headerOf(&req).tos);
}

test "route metrics nest one attribute per metric that is set" {
    var r = Route{ .dst = dst_v4, .mtu = 1400, .advmss = 1360, .hoplimit = 100, .features = route.RTAX_FEATURE_ECN };
    try r.setCongctl("reno");
    var req = try buildAdd(&r);
    const metrics = findAttr(attrsOf(&req), nl.RTA_METRICS).?;
    try testing.expectEqual(@as(u32, 1400), nl.readUint32(findAttr(metrics, route.RTAX_MTU).?));
    try testing.expectEqual(@as(u32, 1360), nl.readUint32(findAttr(metrics, route.RTAX_ADVMSS).?));
    try testing.expectEqual(@as(u32, 100), nl.readUint32(findAttr(metrics, route.RTAX_HOPLIMIT).?));
    try testing.expectEqual(@as(u32, 1), nl.readUint32(findAttr(metrics, route.RTAX_FEATURES).?));
    try testing.expectEqualSlices(u8, "reno\x00", findAttr(metrics, route.RTAX_CC_ALGO).?);
    try testing.expectEqual(@as(?[]const u8, null), findAttr(metrics, route.RTAX_LOCK));
    try testing.expectEqual(@as(?[]const u8, null), findAttr(metrics, route.RTAX_WINDOW));
    // 4 u32 metrics of 8 bytes and the 12-byte name.
    try testing.expectEqual(@as(usize, 4 * 8 + 12), metrics.len);
}

test "every metric round-trips through its own attribute" {
    var r = Route{
        .dst = dst_v4,
        .mtu = 1,
        .window = 2,
        .rtt = 3,
        .rttvar = 4,
        .ssthresh = 5,
        .cwnd = 6,
        .advmss = 7,
        .reordering = 8,
        .hoplimit = 9,
        .initcwnd = 10,
        .features = 11,
        .rto_min = 12,
        .initrwnd = 13,
        .quickack = 14,
        .fastopen_no_cookie = 15,
    };
    try r.setCongctl("cubic");
    var req = try buildAdd(&r);
    const metrics = findAttr(attrsOf(&req), nl.RTA_METRICS).?;
    const expected = [_]struct { u16, u32 }{
        .{ 2, 1 },   .{ 3, 2 },   .{ 4, 3 },   .{ 5, 4 },   .{ 6, 5 },
        .{ 7, 6 },   .{ 8, 7 },   .{ 9, 8 },   .{ 10, 9 },  .{ 11, 10 },
        .{ 12, 11 }, .{ 13, 12 }, .{ 14, 13 }, .{ 15, 14 }, .{ 17, 15 },
    };
    for (expected) |e| try testing.expectEqual(e[1], nl.readUint32(findAttr(metrics, e[0]).?));

    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(@as(u32, 1), parsed.mtu);
    try testing.expectEqual(@as(u32, 2), parsed.window);
    try testing.expectEqual(@as(u32, 3), parsed.rtt);
    try testing.expectEqual(@as(u32, 4), parsed.rttvar);
    try testing.expectEqual(@as(u32, 5), parsed.ssthresh);
    try testing.expectEqual(@as(u32, 6), parsed.cwnd);
    try testing.expectEqual(@as(u32, 7), parsed.advmss);
    try testing.expectEqual(@as(u32, 8), parsed.reordering);
    try testing.expectEqual(@as(u32, 9), parsed.hoplimit);
    try testing.expectEqual(@as(u32, 10), parsed.initcwnd);
    try testing.expectEqual(@as(u32, 11), parsed.features);
    try testing.expectEqual(@as(u32, 12), parsed.rto_min);
    try testing.expectEqual(@as(u32, 13), parsed.initrwnd);
    try testing.expectEqual(@as(u32, 14), parsed.quickack);
    try testing.expectEqual(@as(u32, 15), parsed.fastopen_no_cookie);
    try testing.expectEqualStrings("cubic", parsed.getCongctl());
    try testing.expectEqual(@as(u32, 0), parsed.metrics_lock);
    try testing.expect(!parsed.mtu_lock);
}

test "metric locks merge into a single RTAX_LOCK mask" {
    var req = try buildAdd(&.{ .dst = dst_v4, .mtu = 1400, .mtu_lock = true, .rto_min = 40, .rto_min_lock = true });
    var metrics = findAttr(attrsOf(&req), nl.RTA_METRICS).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(metrics, route.RTAX_LOCK));
    try testing.expectEqual(@as(u32, (1 << 2) | (1 << 13)), nl.readUint32(findAttr(metrics, route.RTAX_LOCK).?));

    var parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expect(parsed.mtu_lock);
    try testing.expect(parsed.rto_min_lock);
    try testing.expectEqual(@as(u32, 0x2004), parsed.metrics_lock);

    // The raw mask locks any metric, and reads back as the flags it covers.
    req = try buildAdd(&.{ .dst = dst_v4, .mtu = 1400, .metrics_lock = (1 << route.RTAX_MTU) | (1 << route.RTAX_WINDOW) });
    metrics = findAttr(attrsOf(&req), nl.RTA_METRICS).?;
    try testing.expectEqual(@as(u32, 0xC), nl.readUint32(findAttr(metrics, route.RTAX_LOCK).?));
    parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expect(parsed.mtu_lock);
    try testing.expect(!parsed.rto_min_lock);

    // Only the minimum RTO locked.
    parsed = try roundTrip(&.{ .dst = dst_v4, .rto_min = 40, .rto_min_lock = true });
    try testing.expect(parsed.rto_min_lock);
    try testing.expect(!parsed.mtu_lock);
    try testing.expectEqual(@as(u32, 1 << 13), route.metricsLockMask(&parsed));
}

test "setCongctl rejects a name the kernel cannot hold" {
    var r = Route{};
    try testing.expectError(error.NameTooLong, r.setCongctl("0123456789abcdef"));
    try r.setCongctl("0123456789abcde");
    try testing.expectEqualStrings("0123456789abcde", r.getCongctl());
    try r.setCongctl("bbr");
    try testing.expectEqualStrings("bbr", r.getCongctl());
    try testing.expectEqual(@as(u8, 0), r.congctl[3]);
}

test "realm, preference and tos go into their attribute and the header" {
    var req = try buildAdd(&.{ .dst = dst_v4, .realm = 239, .tos = 12, .pref = 1 });
    try testing.expectEqual(@as(u32, 239), nl.readUint32(findAttr(attrsOf(&req), nl.RTA_FLOW).?));
    try testing.expectEqualSlices(u8, &.{1}, findAttr(attrsOf(&req), nl.RTA_PREF).?);
    try testing.expectEqual(@as(u8, 12), headerOf(&req).tos);

    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(@as(u32, 239), parsed.realm);
    try testing.expectEqual(@as(?u8, 1), parsed.pref);
    try testing.expectEqual(@as(u8, 12), parsed.tos);

    // A medium preference is zero and is still sent.
    req = try buildAdd(&.{ .dst = dst_v4, .pref = 0 });
    try testing.expectEqualSlices(u8, &.{0}, findAttr(attrsOf(&req), nl.RTA_PREF).?);
}

test "MPLS route uses the label as a 20-bit destination" {
    const r = Route{
        .link_index = 4,
        .mpls_dst = 100,
        .new_dst = try types.MplsStack.init(&.{ 200, 300 }),
        .via = .{ .v4 = .{ 10, 0, 0, 2 } },
    };
    try testing.expectEqual(nl.FAMILY_MPLS, route.routeFamily(&r));
    var req = try buildAdd(&r);
    const hdr = headerOf(&req);
    try testing.expectEqual(nl.FAMILY_MPLS, hdr.family);
    try testing.expectEqual(@as(u8, 20), hdr.dst_len);
    try testing.expectEqual(nl.RTN_UNICAST, hdr.type_);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x06, 0x41, 0x00 }, findAttr(attrsOf(&req), nl.RTA_DST).?);
    try testing.expectEqualSlices(u8, &.{
        0x00, 0x0c, 0x80, 0x00,
        0x00, 0x12, 0xc1, 0x00,
    }, findAttr(attrsOf(&req), nl.RTA_NEWDST).?);

    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(@as(?u32, 100), parsed.mpls_dst);
    try testing.expectEqual(@as(?types.IPNet, null), parsed.dst);
    try testing.expectEqualSlices(u32, &.{ 200, 300 }, parsed.new_dst.?.slice());
    try testing.expect(parsed.via.?.eql(.{ .v4 = .{ 10, 0, 0, 2 } }));
    try testing.expectEqual(nl.FAMILY_MPLS, parsed.family);
}

test "a label stack on an IP route is a family mismatch" {
    const stack = try types.MplsStack.init(&.{200});
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try testing.expectError(error.FamilyMismatch, route.buildRouteRequest(&req, &.{ .dst = dst_v4, .new_dst = stack }));

    var r = Route{ .dst = dst_v4 };
    try r.setMultipath(&.{.{ .link_index = 1, .new_dst = stack }});
    req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try testing.expectError(error.FamilyMismatch, route.buildRouteRequest(&req, &r));

    // An IP gateway does not belong on an MPLS route; RTA_VIA does.
    req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try testing.expectError(error.FamilyMismatch, route.buildRouteRequest(&req, &.{ .mpls_dst = 100, .gw = .{ .v4 = .{ 10, 0, 0, 1 } } }));
}

test "invalid labels and empty stacks are refused" {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try testing.expectError(error.InvalidEncap, route.buildRouteRequest(&req, &.{ .mpls_dst = 0x100000 }));
    req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try testing.expectError(error.InvalidEncap, route.buildRouteRequest(&req, &.{ .mpls_dst = 100, .new_dst = .{} }));
    req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try testing.expectError(error.InvalidEncap, route.buildRouteRequest(&req, &.{ .dst = dst_v4, .encap = .{ .unknown = 9 } }));
    req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try testing.expectError(error.InvalidEncap, route.buildRouteRequest(&req, &.{ .dst = dst_v4, .encap = .{ .seg6 = .{} } }));
}

test "an IP destination wins over a label" {
    var req = try buildAdd(&.{ .dst = dst_v4, .mpls_dst = 100 });
    try testing.expectEqual(nl.FAMILY_V4, headerOf(&req).family);
    try testing.expectEqual(@as(u8, 24), headerOf(&req).dst_len);
    try testing.expectEqualSlices(u8, &.{ 192, 0, 2, 0 }, findAttr(attrsOf(&req), nl.RTA_DST).?);
}

test "route encap sends its type and the nested attributes" {
    const value = Encap{ .seg6 = .{ .mode = encap.SEG6_IPTUN_MODE_ENCAP, .segments = try fixtureSegments() } };
    var req = try buildAdd(&.{ .dst = dst_v4, .link_index = 2, .encap = value });
    try testing.expectEqual(nl.LWTUNNEL_ENCAP_SEG6, nl.readUint16(findAttr(attrsOf(&req), nl.RTA_ENCAP_TYPE).?));
    if (little_endian) try testing.expectEqualSlices(u8, &seg6_fixture, findAttr(attrsOf(&req), nl.RTA_ENCAP).?);

    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expect(parsed.encap.?.eql(&value));
    try testing.expectEqual(@as(?types.Ip6tnlEncap, null), parsed.encap_ip6);
    try testing.expectEqual(@as(i32, 2), parsed.link_index);
}

test "every kind of encap round-trips through a route" {
    const values = [_]Encap{
        .{ .mpls = .{ .labels = try types.MplsStack.init(&.{ 100, 200, 300 }), .ttl = 0 } },
        .{ .ip = .{ .id = 7, .dst = .{ 192, 0, 2, 9 }, .ttl = 3 } },
        .{ .ip6 = .{ .id = 8, .dst = try ip6("2001:db8::8"), .hoplimit = 4 } },
        .{ .seg6 = .{ .segments = try fixtureSegments(), .src = try ip6("2001:db8::5") } },
        .{ .seg6_local = .{ .action = encap.SEG6_LOCAL_ACTION_END_DT6, .table = 254 } },
        .{ .bpf = .{ .out = try encap.BpfProg.init(5, "out") } },
    };
    for (values) |value| {
        const parsed = try roundTrip(&.{ .dst = dst_v4, .encap = value });
        try testing.expect(parsed.encap.?.eql(&value));
        try testing.expect(parsed.getEncap().?.eql(&value));
    }
}

test "the IPv6 tunnel shorthand and the general encap agree" {
    const tunnel = types.Ip6tnlEncap{ .id = 42, .dst = try ip6("2001:db8::1"), .hoplimit = 64 };
    var legacy = try buildAdd(&.{ .dst = dst_v4, .encap_ip6 = tunnel });
    var general = try buildAdd(&.{ .dst = dst_v4, .encap = .{ .ip6 = tunnel } });
    try testing.expectEqualSlices(u8, general.data_buf[0..general.data_len], legacy.data_buf[0..legacy.data_len]);
    try testing.expectEqual(nl.LWTUNNEL_ENCAP_IP6, nl.readUint16(findAttr(attrsOf(&legacy), nl.RTA_ENCAP_TYPE).?));

    // A listed route has both forms.
    const parsed = route.parseRouteMsg(legacy.data_buf[0..legacy.data_len]);
    try testing.expectEqual(@as(u64, 42), parsed.encap_ip6.?.id);
    try testing.expectEqual(@as(u64, 42), parsed.encap.?.ip6.id);
    try testing.expectEqual(@as(u8, 64), parsed.encap_ip6.?.hoplimit);

    // The general field takes precedence when both are set.
    const mpls = Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{100}) } };
    var both = try buildAdd(&.{ .dst = dst_v4, .encap_ip6 = tunnel, .encap = mpls });
    try testing.expectEqual(nl.LWTUNNEL_ENCAP_MPLS, nl.readUint16(findAttr(attrsOf(&both), nl.RTA_ENCAP_TYPE).?));
    try testing.expectEqual(@as(usize, 1), countAttrs(attrsOf(&both), nl.RTA_ENCAP));

    // The two spellings compare equal.
    const a = Route{ .dst = dst_v4, .encap_ip6 = tunnel };
    const b = Route{ .dst = dst_v4, .encap = .{ .ip6 = tunnel } };
    try testing.expect(a.eql(&b));
    try testing.expect(a.eql(&parsed));
}

test "multipath nexthops carry their own label stack and encap" {
    const mpls = Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{ 100, 200 }) } };
    var r = Route{ .dst = dst_v4 };
    try r.setMultipath(&.{
        .{ .link_index = 2, .gw = .{ .v4 = .{ 10, 0, 0, 1 } }, .encap = mpls },
        .{ .link_index = 3, .hops = 4, .flags = route.FLAG_ONLINK, .gw = .{ .v4 = .{ 10, 0, 1, 1 } } },
    });
    var req = try buildAdd(&r);
    const mp = findAttr(attrsOf(&req), nl.RTA_MULTIPATH).?;
    // rtnexthop 8 + gateway 8 + encap type 8 + encap (4 + 12), then
    // rtnexthop 8 + gateway 8.
    try testing.expectEqual(@as(usize, 40 + 16), mp.len);
    const first = nl.bytesAsValue(nl.RtNexthop, mp);
    try testing.expectEqual(@as(u16, 40), first.len);
    try testing.expectEqual(@as(i32, 2), first.ifindex);
    const nested = mp[@sizeOf(nl.RtNexthop)..40];
    try testing.expectEqual(nl.LWTUNNEL_ENCAP_MPLS, nl.readUint16(findAttr(nested, nl.RTA_ENCAP_TYPE).?));
    try testing.expectEqual(@as(usize, 12), findAttr(nested, nl.RTA_ENCAP).?.len);
    const second = nl.bytesAsValue(nl.RtNexthop, mp[40..]);
    try testing.expectEqual(@as(u16, 16), second.len);
    try testing.expectEqual(@as(u8, 4), second.hops);
    try testing.expectEqual(@as(u8, 4), second.flags);
    // The route itself has no encapsulation.
    try testing.expectEqual(@as(?[]const u8, null), findAttr(attrsOf(&req), nl.RTA_ENCAP));

    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    const nexthops = parsed.getMultipath();
    try testing.expectEqual(@as(usize, 2), nexthops.len);
    try testing.expect(nexthops[0].encap.?.eql(&mpls));
    try testing.expectEqual(@as(?Encap, null), nexthops[1].encap);
    try testing.expectEqual(@as(?Encap, null), parsed.encap);
    try testing.expect(nexthops[0].eql(&r.multipath[0]));
    try testing.expect(nexthops[1].eql(&r.multipath[1]));
    try testing.expect(!nexthops[0].eql(&nexthops[1]));
}

test "MPLS multipath nexthops carry via and a new label stack" {
    var r = Route{ .mpls_dst = 100 };
    try r.setMultipath(&.{
        .{ .link_index = 2, .via = .{ .v4 = .{ 10, 0, 0, 1 } }, .new_dst = try types.MplsStack.init(&.{200}) },
        .{ .link_index = 3, .via = .{ .v6 = try ip6("2001:db8::1") }, .new_dst = try types.MplsStack.init(&.{ 300, 400 }) },
    });
    const parsed = try roundTrip(&r);
    const nexthops = parsed.getMultipath();
    try testing.expectEqual(@as(usize, 2), nexthops.len);
    try testing.expectEqualSlices(u32, &.{200}, nexthops[0].new_dst.?.slice());
    try testing.expectEqualSlices(u32, &.{ 300, 400 }, nexthops[1].new_dst.?.slice());
    try testing.expect(nexthops[1].via.?.eql(.{ .v6 = try ip6("2001:db8::1") }));
    try testing.expectEqual(@as(?u32, 100), parsed.mpls_dst);
    try testing.expect(parsed.eql(&blk: {
        var expected = r;
        expected.family = nl.FAMILY_MPLS;
        break :blk expected;
    }));
}

// A route whose nexthops each carry a seg6local encapsulation with every
// parameter does not fit the 4096-byte request buffer.
fn oversizedRoute() !Route {
    var addrs: [encap.max_seg6_segments][16]u8 = undefined;
    for (&addrs, 0..) |*a, i| {
        a.* = try ip6("fc00::1");
        a[15] = @intCast(i);
    }
    const name: [encap.max_bpf_name]u8 = @splat('p');
    const big = Encap{ .seg6_local = .{
        .action = encap.SEG6_LOCAL_ACTION_END_B6_ENCAPS,
        .segments = try encap.SegmentList.init(&addrs),
        .table = 1,
        .vrf_table = 2,
        .nh4 = .{ 192, 0, 2, 1 },
        .nh6 = addrs[0],
        .iif = 3,
        .oif = 4,
        .bpf = try encap.BpfProg.init(5, &name),
        .counters = .{},
        .flavors = .{ .operations = 2, .lcblock_bits = 32, .lcnode_fn_bits = 16 },
    } };
    var nexthops: [types.max_multipath]types.NexthopInfo = undefined;
    for (&nexthops, 0..) |*nh, i| {
        nh.* = .{ .link_index = @intCast(i + 1), .gw = .{ .v4 = .{ 10, 0, 0, @intCast(i + 1) } }, .encap = big };
    }
    var r = Route{ .dst = dst_v4, .encap = big };
    try r.setMultipath(&nexthops);
    return r;
}

test "a route larger than the request buffer marks the request overflowed" {
    const r = try oversizedRoute();
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try route.buildRouteRequest(&req, &r);
    try testing.expect(req.overflowed);
    try testing.expect(req.data_len <= req.data_buf.len);

    // The same route with a quarter of the nexthops fits.
    var smaller = r;
    smaller.multipath_len = 4;
    req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try route.buildRouteRequest(&req, &smaller);
    try testing.expect(!req.overflowed);
    const parsed = route.parseRouteMsg(req.data_buf[0..req.data_len]);
    try testing.expectEqual(@as(usize, 4), parsed.getMultipath().len);
    try testing.expect(parsed.getMultipath()[3].encap.?.eql(&r.encap.?));
}

test "an oversized route is refused before anything is sent" {
    const r = try oversizedRoute();
    var probe = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, 0);
    try route.buildRouteRequest(&probe, &r);
    try testing.expect(probe.overflowed);

    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    try testing.expectError(error.RequestTooLarge, route.routeAdd(&sock, &r));
    try testing.expectError(error.RequestTooLarge, route.routeReplace(&sock, &r));
    try testing.expectEqual(@as(u32, 0), sock.seq);
}

// =============================================================================
// Route messages from the kernel
// =============================================================================

test "parseRouteMsg reads the attributes of a looked-up IPv4 route" {
    var m = MsgBuilder{};
    m.init(.{
        .family = nl.FAMILY_V4,
        .dst_len = 32,
        .tos = 0x10,
        .table = nl.RT_TABLE_MAIN,
        .protocol = nl.RTPROT_STATIC,
        .scope = nl.RT_SCOPE_UNIVERSE,
        .type_ = nl.RTN_UNICAST,
        .flags = route.RTM_F_CLONED,
    });
    m.w.put(nl.RTA_TABLE, &nl.uint32Attr(1000));
    m.w.put(nl.RTA_DST, &.{ 192, 0, 2, 7 });
    m.w.put(nl.RTA_IIF, &nl.uint32Attr(5));
    m.w.put(nl.RTA_OIF, &nl.uint32Attr(6));
    m.w.put(nl.RTA_GATEWAY, &.{ 10, 0, 0, 1 });
    m.w.put(nl.RTA_FLOW, &nl.uint32Attr(0x00050007));
    const metrics = m.w.begin(nl.RTA_METRICS);
    m.w.put(route.RTAX_LOCK, &nl.uint32Attr(1 << route.RTAX_MTU));
    m.w.put(route.RTAX_MTU, &nl.uint32Attr(1300));
    m.w.putString(route.RTAX_CC_ALGO, "dctcp");
    m.w.put(99, &nl.uint32Attr(1)); // a metric this library does not know
    m.w.put(route.RTAX_WINDOW, &.{ 1, 2 }); // too short to be a value
    m.w.end(metrics);
    const cache = types.RouteCacheInfo{ .users = 1, .age = 2, .expires = 12345, .error_ = 3, .used = 4, .id = 5, .ts = 6, .tsage = 7 };
    m.w.put(nl.RTA_CACHEINFO, std.mem.asBytes(&cache));
    m.w.put(route.RTA_UID, &nl.uint32Attr(1000));

    const r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(u32, 1000), r.table);
    try testing.expect(r.dst.?.ip.eql(.{ .v4 = .{ 192, 0, 2, 7 } }));
    try testing.expectEqual(@as(u8, 32), r.dst.?.prefix_len);
    try testing.expectEqual(@as(i32, 5), r.iif_index);
    try testing.expectEqual(@as(i32, 6), r.link_index);
    try testing.expectEqual(@as(u32, 0x00050007), r.realm);
    try testing.expectEqual(@as(u8, 0x10), r.tos);
    try testing.expectEqual(types.RouteProtocol.static_, r.protocol);
    try testing.expectEqual(route.RTM_F_CLONED, r.flags);
    try testing.expectEqual(@as(u32, 1300), r.mtu);
    try testing.expect(r.mtu_lock);
    try testing.expect(!r.rto_min_lock);
    try testing.expectEqual(@as(u32, 0), r.window);
    try testing.expectEqualStrings("dctcp", r.getCongctl());
    try testing.expectEqual(@as(i32, 12345), r.cache_info.?.expires);
    try testing.expectEqual(@as(u32, 3), r.cache_info.?.error_);
    try testing.expectEqual(@as(u32, 7), r.cache_info.?.tsage);
    // 12345 clock ticks are 123 seconds.
    try testing.expectEqual(@as(?u32, 123), r.expires);
    try testing.expectEqual(@as(?u8, null), r.pref);
    try testing.expectEqual(@as(?Encap, null), r.encap);
}

test "parseRouteMsg keeps a permanent route free of a lifetime" {
    var m = MsgBuilder{};
    m.init(.{ .family = nl.FAMILY_V6, .dst_len = 64, .table = nl.RT_TABLE_MAIN, .type_ = nl.RTN_UNICAST });
    m.w.put(nl.RTA_DST, &(try ip6("2001:db8:1::")));
    m.w.put(nl.RTA_PREF, &.{3});
    m.w.put(nl.RTA_CACHEINFO, std.mem.asBytes(&types.RouteCacheInfo{}));
    var r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?u32, null), r.expires);
    try testing.expect(r.cache_info != null);
    try testing.expectEqual(@as(?u8, 3), r.pref);

    // A route that has expired but still exists reports a negative remaining
    // lifetime. It is not a permanent route.
    m.init(.{ .family = nl.FAMILY_V6 });
    m.w.put(nl.RTA_CACHEINFO, std.mem.asBytes(&types.RouteCacheInfo{ .expires = -500 }));
    r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?u32, 0), r.expires);
    try testing.expectEqual(@as(i32, -500), r.cache_info.?.expires);

    // A cache info of the wrong size is skipped.
    m.init(.{ .family = nl.FAMILY_V6 });
    m.w.put(nl.RTA_CACHEINFO, &@as([31]u8, @splat(1)));
    r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?types.RouteCacheInfo, null), r.cache_info);
}

test "a source prefix is sent and read as RTA_SRC, apart from the preferred source" {
    const wanted = Route{
        .dst = try types.parseIPNet("2001:db8:1::/64"),
        .src_net = try types.parseIPNet("2001:db8:2::/48"),
        .src = try types.parseIP("2001:db8:2::1"),
    };
    var req = try buildAdd(&wanted);
    try testing.expectEqual(@as(u8, 48), headerOf(&req).src_len);
    try testing.expectEqualSlices(u8, wanted.src_net.?.ip.toBytes(), findAttr(attrsOf(&req), nl.RTA_SRC).?);
    try testing.expectEqualSlices(u8, wanted.src.?.toBytes(), findAttr(attrsOf(&req), nl.RTA_PREFSRC).?);
    const got = try roundTrip(&wanted);
    try testing.expect(got.eql(&wanted));
    var without = got;
    without.src_net = null;
    try testing.expect(!got.eql(&without));

    try testing.expectEqual(nl.FAMILY_V6, route.routeFamily(&.{ .src_net = wanted.src_net }));
    try testing.expectError(error.FamilyMismatch, buildAdd(&.{ .dst = net4(10, 0, 0, 0, 8), .src_net = wanted.src_net }));

    // For IPv4 it is the source address of a lookup.
    var m = MsgBuilder{};
    m.init(.{ .family = nl.FAMILY_V4, .dst_len = 32, .src_len = 32 });
    m.w.put(nl.RTA_SRC, &.{ 10, 0, 0, 9 });
    const looked_up = route.parseRouteMsg(m.bytes());
    try testing.expect(looked_up.src.?.eql(.{ .v4 = .{ 10, 0, 0, 9 } }));
    try testing.expect(looked_up.src_net == null);
}

test "state flags of routes and nexthops are not sent" {
    var r = Route{
        .dst = net4(10, 0, 0, 0, 8),
        .flags = types.RTNH_F_ONLINK | types.RTNH_F_DEAD | types.RTNH_F_LINKDOWN | types.RTNH_F_OFFLOAD |
            types.RTNH_F_TRAP | route.RTM_F_OFFLOAD | route.RTM_F_TRAP | route.RTM_F_OFFLOAD_FAILED | route.RTM_F_CLONED,
    };
    try r.setMultipath(&.{.{ .link_index = 1, .flags = types.RTNH_F_ONLINK | types.RTNH_F_LINKDOWN | types.RTNH_F_DEAD }});
    const got = try roundTrip(&r);
    try testing.expectEqual(types.RTNH_F_ONLINK | route.RTM_F_CLONED, got.flags);
    try testing.expectEqual(types.RTNH_F_ONLINK, got.getMultipath()[0].flags);
}

test "parseRouteMsg reads an MPLS route the way the kernel dumps it" {
    if (!little_endian) return error.SkipZigTest;
    // `ip -f mpls route add 100 as 200/300 via inet 10.0.0.2 dev <ifindex 4>`
    const msg = [_]u8{
        28, 20, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0, // rtmsg
        8, 0, 1, 0, 0x00, 0x06, 0x41, 0x00, // RTA_DST 100
        12, 0, 19, 0, 0x00, 0x0c, 0x80, 0x00, 0x00, 0x12, 0xc1, 0x00, // RTA_NEWDST 200/300
        10, 0, 18, 0, 2, 0, 10, 0, 0, 2, 0, 0, // RTA_VIA inet 10.0.0.2
        8, 0, 4, 0, 4, 0, 0, 0, // RTA_OIF 4
    };
    const r = route.parseRouteMsg(&msg);
    try testing.expectEqual(nl.FAMILY_MPLS, r.family);
    try testing.expectEqual(@as(?u32, 100), r.mpls_dst);
    try testing.expectEqual(@as(?types.IPNet, null), r.dst);
    try testing.expectEqualSlices(u32, &.{ 200, 300 }, r.new_dst.?.slice());
    try testing.expect(r.via.?.eql(.{ .v4 = .{ 10, 0, 0, 2 } }));
    try testing.expectEqual(@as(i32, 4), r.link_index);
    try testing.expectEqual(types.RouteProtocol.boot, r.protocol);
}

test "parseRouteMsg skips malformed MPLS destinations" {
    var m = MsgBuilder{};
    // Two labels cannot be the destination of a route.
    m.init(.{ .family = nl.FAMILY_MPLS, .dst_len = 20 });
    m.w.put(nl.RTA_DST, &.{ 0x00, 0x06, 0x40, 0x00, 0x00, 0x0c, 0x81, 0x00 });
    try testing.expectEqual(@as(?u32, null), route.parseRouteMsg(m.bytes()).mpls_dst);
    // Neither can three bytes.
    m.init(.{ .family = nl.FAMILY_MPLS, .dst_len = 20 });
    m.w.put(nl.RTA_DST, &.{ 0x00, 0x06, 0x41 });
    m.w.put(nl.RTA_NEWDST, &.{ 0x00, 0x06 });
    const r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?u32, null), r.mpls_dst);
    try testing.expectEqual(@as(?types.MplsStack, null), r.new_dst);
    // The same four bytes are an address on an IPv4 route, and RTA_NEWDST
    // means nothing there.
    m.init(.{ .family = nl.FAMILY_V4, .dst_len = 32 });
    m.w.put(nl.RTA_DST, &.{ 0x00, 0x06, 0x41, 0x00 });
    m.w.put(nl.RTA_NEWDST, &.{ 0x00, 0x06, 0x41, 0x00 });
    const v4 = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?u32, null), v4.mpls_dst);
    try testing.expect(v4.dst.?.ip.eql(.{ .v4 = .{ 0, 6, 0x41, 0 } }));
    try testing.expectEqual(@as(?types.MplsStack, null), v4.new_dst);
}

test "parseRouteMsg needs both the encap type and the encap" {
    var m = MsgBuilder{};
    m.init(.{ .family = nl.FAMILY_V4 });
    m.w.put(nl.RTA_ENCAP, &seg6_fixture);
    var r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?Encap, null), r.encap);
    try testing.expectEqual(@as(?types.Ip6tnlEncap, null), r.encap_ip6);

    m.init(.{ .family = nl.FAMILY_V4 });
    m.w.put(nl.RTA_ENCAP_TYPE, &nl.uint16Attr(nl.LWTUNNEL_ENCAP_SEG6));
    r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?Encap, null), r.encap);

    // The kernel sends the type after the encap for some families; the
    // order does not matter.
    m.init(.{ .family = nl.FAMILY_V4 });
    m.w.put(nl.RTA_ENCAP, &seg6_fixture);
    m.w.put(nl.RTA_ENCAP_TYPE, &nl.uint16Attr(nl.LWTUNNEL_ENCAP_SEG6));
    r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(u8, 2), r.encap.?.seg6.segments.len);

    // A type attribute too short to hold the type.
    m.init(.{ .family = nl.FAMILY_V4 });
    m.w.put(nl.RTA_ENCAP, &seg6_fixture);
    m.w.put(nl.RTA_ENCAP_TYPE, &.{5});
    r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(?Encap, null), r.encap);
}

test "parseRouteMsg reports an undecodable encap as unknown" {
    var m = MsgBuilder{};
    // A seg6 encap cut in the middle of the segment list.
    m.init(.{ .family = nl.FAMILY_V4 });
    m.w.put(nl.RTA_ENCAP_TYPE, &nl.uint16Attr(nl.LWTUNNEL_ENCAP_SEG6));
    m.w.put(nl.RTA_ENCAP, seg6_fixture[0..32]);
    var r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(nl.LWTUNNEL_ENCAP_SEG6, r.encap.?.unknown);

    // More segments than fit inline.
    const n = encap.max_seg6_segments + 1;
    var big: [4 + 4 + 8 + n * 16]u8 = @splat(0);
    std.mem.writeInt(u16, big[0..2], big.len, .little);
    big[2] = 1;
    big[9] = n * 2;
    big[10] = 4;
    big[12] = n - 1;
    if (little_endian) {
        m.init(.{ .family = nl.FAMILY_V6 });
        m.w.put(nl.RTA_ENCAP_TYPE, &nl.uint16Attr(nl.LWTUNNEL_ENCAP_SEG6));
        m.w.put(nl.RTA_ENCAP, &big);
        r = route.parseRouteMsg(m.bytes());
        try testing.expectEqual(nl.LWTUNNEL_ENCAP_SEG6, r.encap.?.unknown);
    }

    // A type this library has no decoder for.
    m.init(.{ .family = nl.FAMILY_V6 });
    m.w.put(nl.RTA_ENCAP_TYPE, &nl.uint16Attr(encap.LWTUNNEL_ENCAP_RPL));
    m.w.put(nl.RTA_ENCAP, &.{ 1, 2, 3, 4 });
    r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(encap.LWTUNNEL_ENCAP_RPL, r.encap.?.unknown);
}

test "parseRouteMsg survives truncated messages" {
    try testing.expectEqual(@as(u8, 0), route.parseRouteMsg(&.{}).family);
    try testing.expectEqual(@as(u8, 0), route.parseRouteMsg(&.{ 2, 24, 0 }).family);

    var r = Route{ .dst = dst_v4, .mtu = 1400, .realm = 5, .encap = .{ .seg6 = .{ .segments = try fixtureSegments() } } };
    try r.setMultipath(&.{
        .{ .link_index = 2, .gw = .{ .v4 = .{ 10, 0, 0, 1 } }, .encap = .{ .mpls = .{ .labels = try types.MplsStack.init(&.{100}) } } },
        .{ .link_index = 3, .gw = .{ .v4 = .{ 10, 0, 1, 1 } } },
    });
    var req = try buildAdd(&r);
    // Every prefix of a valid message parses without reading out of bounds.
    for (0..req.data_len + 1) |len| {
        const parsed = route.parseRouteMsg(req.data_buf[0..len]);
        try testing.expect(parsed.multipath_len <= 2);
    }
    // And so does every single corrupted byte.
    for (0..req.data_len) |i| {
        var copy = req.data_buf;
        copy[i] ^= 0xFF;
        _ = route.parseRouteMsg(copy[0..req.data_len]);
    }
}

test "multipath parsing stops at a nexthop that overruns the attribute" {
    if (!little_endian) return error.SkipZigTest;
    var m = MsgBuilder{};
    m.init(.{ .family = nl.FAMILY_V4 });
    m.w.put(nl.RTA_MULTIPATH, &.{
        16, 0, 0, 0, 2, 0, 0, 0, 8, 0, 5, 0, 10, 0, 0, 1, // complete nexthop
        32, 0, 0, 0, 3, 0, 0, 0, 8, 0, 5, 0, 10, 0, 1, 1, // claims 32 bytes, has 16
    });
    const r = route.parseRouteMsg(m.bytes());
    try testing.expectEqual(@as(usize, 1), r.getMultipath().len);
    try testing.expectEqual(@as(i32, 2), r.getMultipath()[0].link_index);

    // A nexthop shorter than its own header ends the list as well.
    m.init(.{ .family = nl.FAMILY_V4 });
    m.w.put(nl.RTA_MULTIPATH, &.{ 4, 0, 0, 0, 2, 0, 0, 0 });
    try testing.expectEqual(@as(usize, 0), route.parseRouteMsg(m.bytes()).getMultipath().len);
}

test "multipath nexthops beyond the inline capacity are dropped" {
    var buf: [1024]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };
    w.putRaw(std.mem.asBytes(&nl.RtMsg{ .family = nl.FAMILY_V4 }));
    const start = w.begin(nl.RTA_MULTIPATH);
    for (0..types.max_multipath + 4) |i| {
        w.putRaw(std.mem.asBytes(&nl.RtNexthop{ .len = 8, .ifindex = @intCast(i + 1) }));
    }
    w.end(start);
    const r = route.parseRouteMsg(w.written());
    try testing.expectEqual(@as(usize, types.max_multipath), r.getMultipath().len);
    try testing.expectEqual(@as(i32, types.max_multipath), r.getMultipath()[types.max_multipath - 1].link_index);
}

// =============================================================================
// Filtering
// =============================================================================

test "routeMatches compares only the selected fields" {
    const r = Route{
        .link_index = 3,
        .iif_index = 4,
        .dst = dst_v4,
        .src = .{ .v4 = .{ 10, 0, 0, 9 } },
        .gw = .{ .v4 = .{ 10, 0, 0, 1 } },
        .protocol = .static_,
        .scope = .link,
        .type_ = nl.RTN_UNICAST,
        .tos = 12,
        .table = 1000,
        .hoplimit = 100,
        .priority = 13,
        .realm = 239,
    };
    try testing.expect(route.routeMatches(&r, &.{}, .{}));
    try testing.expect(route.routeMatches(&r, &r, .{
        .protocol = true,
        .scope = true,
        .type_ = true,
        .tos = true,
        .iif = true,
        .oif = true,
        .dst = true,
        .src = true,
        .gw = true,
        .table = true,
        .hoplimit = true,
        .priority = true,
        .realm = true,
    }));

    var f = r;
    f.protocol = .kernel;
    try testing.expect(!route.routeMatches(&r, &f, .{ .protocol = true }));
    try testing.expect(route.routeMatches(&r, &f, .{ .scope = true }));
    f = r;
    f.scope = .universe;
    try testing.expect(!route.routeMatches(&r, &f, .{ .scope = true }));
    f = r;
    f.type_ = nl.RTN_LOCAL;
    try testing.expect(!route.routeMatches(&r, &f, .{ .type_ = true }));
    f = r;
    f.tos = 0;
    try testing.expect(!route.routeMatches(&r, &f, .{ .tos = true }));
    f = r;
    f.iif_index = 0;
    try testing.expect(!route.routeMatches(&r, &f, .{ .iif = true }));
    f = r;
    f.link_index = 9;
    try testing.expect(!route.routeMatches(&r, &f, .{ .oif = true }));
    f = r;
    f.src = null;
    try testing.expect(!route.routeMatches(&r, &f, .{ .src = true }));
    f = r;
    f.gw = .{ .v4 = .{ 10, 0, 0, 2 } };
    try testing.expect(!route.routeMatches(&r, &f, .{ .gw = true }));
    f = r;
    f.hoplimit = 0;
    try testing.expect(!route.routeMatches(&r, &f, .{ .hoplimit = true }));
    f = r;
    f.priority = 0;
    try testing.expect(!route.routeMatches(&r, &f, .{ .priority = true }));
    f = r;
    f.realm = 0;
    try testing.expect(!route.routeMatches(&r, &f, .{ .realm = true }));
    f = r;
    f.dst.?.prefix_len = 25;
    try testing.expect(!route.routeMatches(&r, &f, .{ .dst = true }));
}

test "a table filter of zero selects every table" {
    const r = Route{ .table = 1000 };
    try testing.expect(route.routeMatches(&r, &.{ .table = nl.RT_TABLE_UNSPEC }, .{ .table = true }));
    try testing.expect(route.routeMatches(&r, &.{ .table = 1000 }, .{ .table = true }));
    try testing.expect(!route.routeMatches(&r, &.{ .table = 1001 }, .{ .table = true }));
    try testing.expect(!route.routeMatches(&r, &.{}, .{ .table = true }));
}

test "a destination filter treats a missing destination as the default route" {
    const default_route = Route{ .gw = .{ .v4 = .{ 10, 0, 0, 1 } } };
    const zero = types.IPNet{ .ip = .{ .v4 = .{ 0, 0, 0, 0 } }, .prefix_len = 0 };
    try testing.expect(route.routeMatches(&default_route, &.{}, .{ .dst = true }));
    try testing.expect(route.routeMatches(&default_route, &.{ .dst = zero }, .{ .dst = true }));
    try testing.expect(!route.routeMatches(&default_route, &.{ .dst = dst_v4 }, .{ .dst = true }));
    try testing.expect(!route.routeMatches(&.{ .dst = dst_v4 }, &.{}, .{ .dst = true }));

    // Labels compare with labels only.
    const labelled = Route{ .mpls_dst = 100 };
    try testing.expect(route.routeMatches(&labelled, &.{ .mpls_dst = 100 }, .{ .dst = true }));
    try testing.expect(!route.routeMatches(&labelled, &.{ .mpls_dst = 101 }, .{ .dst = true }));
    try testing.expect(!route.routeMatches(&labelled, &.{}, .{ .dst = true }));
    try testing.expect(!route.routeMatches(&default_route, &.{ .mpls_dst = 100, .dst = dst_v4 }, .{ .dst = true }));
}

test "routeListed hides cloned routes, other families and other tables" {
    const main_v4 = Route{ .family = nl.FAMILY_V4, .dst = dst_v4 };
    try testing.expect(route.routeListed(&main_v4, nl.FAMILY_V4, null, .{}));
    try testing.expect(route.routeListed(&main_v4, nl.FAMILY_ALL, null, .{}));
    try testing.expect(!route.routeListed(&main_v4, nl.FAMILY_V6, null, .{}));

    var cloned = main_v4;
    cloned.flags = route.RTM_F_CLONED;
    try testing.expect(!route.routeListed(&cloned, nl.FAMILY_V4, null, .{}));
    try testing.expect(!route.routeListed(&cloned, nl.FAMILY_V4, &cloned, .{ .table = true }));

    var other_table = main_v4;
    other_table.table = 1000;
    try testing.expect(!route.routeListed(&other_table, nl.FAMILY_V4, null, .{}));
    try testing.expect(!route.routeListed(&other_table, nl.FAMILY_V4, null, .{ .table = true }));
    try testing.expect(!route.routeListed(&other_table, nl.FAMILY_V4, &.{ .table = 1000 }, .{ .dst = true }));
    try testing.expect(route.routeListed(&other_table, nl.FAMILY_V4, &.{ .table = 1000 }, .{ .table = true }));
    try testing.expect(route.routeListed(&other_table, nl.FAMILY_V4, &.{ .table = 0 }, .{ .table = true }));
    try testing.expect(!route.routeListed(&other_table, nl.FAMILY_V4, &.{ .table = 1001 }, .{ .table = true }));
    // The main table still passes a filter on something else.
    try testing.expect(route.routeListed(&main_v4, nl.FAMILY_V4, &.{ .dst = dst_v4 }, .{ .dst = true }));
    try testing.expect(!route.routeListed(&main_v4, nl.FAMILY_V4, &.{}, .{ .dst = true }));
}

// =============================================================================
// Route lookups
// =============================================================================

fn buildGet(destination: nl.Address, options: route.RouteGetOptions) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_GETROUTE, 0);
    try route.buildRouteGetRequest(&req, destination, &options);
    try testing.expect(!req.overflowed);
    return req;
}

test "a plain lookup sends the destination with a full-length prefix" {
    if (!little_endian) return error.SkipZigTest;
    var req = try buildGet(.{ .v4 = .{ 192, 0, 2, 7 } }, .{});
    try testing.expectEqual(nl.NLM_F_REQUEST, req.hdr.flags);
    try testing.expectEqualSlices(u8, &.{
        2, 32, 0, 0, 0,   0, 0, 0, 0, 0x10, 0, 0, // rtmsg with RTM_F_LOOKUP_TABLE
        8, 0,  1, 0, 192, 0, 2, 7,
    }, req.data_buf[0..req.data_len]);

    req = try buildGet(.{ .v6 = try ip6("2001:db8::7") }, .{});
    const hdr = headerOf(&req);
    try testing.expectEqual(nl.FAMILY_V6, hdr.family);
    try testing.expectEqual(@as(u8, 128), hdr.dst_len);
    try testing.expectEqual(@as(u8, 0), hdr.src_len);
    // Only IPv4 is asked for the table of the result.
    try testing.expectEqual(@as(u32, 0), hdr.flags);
    req = try buildGet(.{ .v6 = try ip6("2001:db8::7") }, .{ .fib_match = true });
    try testing.expectEqual(route.RTM_F_FIB_MATCH, headerOf(&req).flags);
    try testing.expectEqual(@as(usize, 16), findAttr(attrsOf(&req), nl.RTA_DST).?.len);
}

test "lookup options become attributes" {
    var req = try buildGet(.{ .v4 = .{ 192, 0, 2, 7 } }, .{
        .iif_index = 3,
        .oif_index = 4,
        .src_addr = .{ .v4 = .{ 10, 0, 0, 9 } },
        .uid = 0,
        .mark = 0x33,
        .fib_match = true,
        .ip_proto = 17,
        .sport = 1234,
        .dport = 53,
    });
    const hdr = headerOf(&req);
    try testing.expectEqual(@as(u8, 32), hdr.src_len);
    try testing.expectEqual(route.RTM_F_LOOKUP_TABLE | route.RTM_F_FIB_MATCH, hdr.flags);
    const attrs = attrsOf(&req);
    try testing.expectEqual(@as(u32, 3), nl.readUint32(findAttr(attrs, nl.RTA_IIF).?));
    try testing.expectEqual(@as(u32, 4), nl.readUint32(findAttr(attrs, nl.RTA_OIF).?));
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 9 }, findAttr(attrs, nl.RTA_SRC).?);
    // A uid of zero (root) is sent, unlike an unset one.
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(attrs, route.RTA_UID).?));
    try testing.expectEqual(@as(u32, 0x33), nl.readUint32(findAttr(attrs, nl.RTA_MARK).?));
    try testing.expectEqualSlices(u8, &.{17}, findAttr(attrs, route.RTA_IP_PROTO).?);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0xD2 }, findAttr(attrs, route.RTA_SPORT).?);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x35 }, findAttr(attrs, route.RTA_DPORT).?);

    // Nothing optional is sent by default.
    req = try buildGet(.{ .v4 = .{ 192, 0, 2, 7 } }, .{});
    inline for (.{ nl.RTA_IIF, nl.RTA_OIF, nl.RTA_SRC, route.RTA_UID, nl.RTA_MARK, route.RTA_IP_PROTO, route.RTA_SPORT, route.RTA_DPORT }) |t| {
        try testing.expectEqual(@as(?[]const u8, null), findAttr(attrsOf(&req), t));
    }
}

test "a VRF is sent as an output interface that an explicit one overrides" {
    var req = try buildGet(.{ .v4 = .{ 192, 0, 2, 7 } }, .{ .vrf_index = 9 });
    try testing.expectEqual(@as(u32, 9), nl.readUint32(findAttr(attrsOf(&req), nl.RTA_OIF).?));

    req = try buildGet(.{ .v4 = .{ 192, 0, 2, 7 } }, .{ .vrf_index = 9, .oif_index = 4 });
    try testing.expectEqual(@as(usize, 2), countAttrs(attrsOf(&req), nl.RTA_OIF));
    // The kernel keeps the last occurrence of an attribute.
    var last: u32 = 0;
    var iter = nl.parseAttrs(attrsOf(&req));
    while (iter.next()) |attr| {
        if (attr.type_ == nl.RTA_OIF) last = nl.readUint32(attr.data);
    }
    try testing.expectEqual(@as(u32, 4), last);
}

test "a lookup source of another family is refused" {
    var req = nl.NetlinkRequest.init(nl.RTM_GETROUTE, 0);
    try testing.expectError(error.FamilyMismatch, route.buildRouteGetRequest(
        &req,
        .{ .v4 = .{ 192, 0, 2, 7 } },
        &.{ .src_addr = .{ .v6 = try ip6("2001:db8::1") } },
    ));
}

test "a lookup through an interface that does not exist fails before the lookup" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const result = route.routeGetWithOptions(&sock, .{ .v4 = .{ 192, 0, 2, 7 } }, &.{ .oif = "zt_nonexistent" }, testing.allocator);
    if (result) |routes| {
        testing.allocator.free(routes);
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "routeGet finds the route to the loopback address without privileges" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    const routes = route.routeGet(&sock, .{ .v4 = .{ 127, 0, 0, 1 } }, testing.allocator) catch |err| {
        // A network namespace whose loopback is down has no such route.
        if (err == error.NetlinkError) return error.SkipZigTest;
        return err;
    };
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 1), routes.len);
    try testing.expect(routes[0].dst.?.ip.eql(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try testing.expectEqual(@as(u8, 32), routes[0].dst.?.prefix_len);
    try testing.expectEqual(nl.RTN_LOCAL, routes[0].type_);
    // The local table is merged into the main one until rules are added.
    try testing.expect(routes[0].table == nl.RT_TABLE_LOCAL or routes[0].table == nl.RT_TABLE_MAIN);
    try testing.expect(routes[0].link_index > 0);
    try testing.expect(routes[0].cache_info != null);
}

// =============================================================================
// Equality and printing
// =============================================================================

test "Route.eql compares what identifies a route" {
    const base = Route{
        .link_index = 2,
        .dst = dst_v4,
        .src = .{ .v4 = .{ 10, 0, 0, 9 } },
        .gw = .{ .v4 = .{ 10, 0, 0, 1 } },
        .priority = 10,
        .realm = 3,
        .tos = 4,
        .hoplimit = 64,
        .flags = route.FLAG_ONLINK,
        .nh_id = 0,
    };
    try testing.expect(base.eql(&base));

    inline for (.{ "link_index", "iif_index", "priority", "realm", "table", "type_", "tos", "hoplimit", "flags", "nh_id" }) |field| {
        var other = base;
        @field(other, field) += 1;
        try testing.expect(!base.eql(&other));
    }
    var other = base;
    other.src = null;
    try testing.expect(!base.eql(&other));
    other = base;
    other.gw = .{ .v4 = .{ 10, 0, 0, 2 } };
    try testing.expect(!base.eql(&other));
    other = base;
    other.via = .{ .v6 = try ip6("2001:db8::1") };
    try testing.expect(!base.eql(&other));
    other = base;
    other.dst = null;
    try testing.expect(!base.eql(&other));
    other = base;
    other.scope = .link;
    try testing.expect(!base.eql(&other));
    other = base;
    other.protocol = .static_;
    try testing.expect(!base.eql(&other));
    other = base;
    other.mpls_dst = 100;
    try testing.expect(!base.eql(&other));
    other = base;
    other.new_dst = try types.MplsStack.init(&.{100});
    try testing.expect(!base.eql(&other));
    other = base;
    other.encap = .{ .mpls = .{ .labels = try types.MplsStack.init(&.{100}) } };
    try testing.expect(!base.eql(&other));
    other = base;
    try other.setMultipath(&.{.{ .link_index = 1 }});
    try testing.expect(!base.eql(&other));
    var third = other;
    third.multipath[0].hops = 1;
    try testing.expect(!third.eql(&other));

    // The family, the lifetime and the other metrics do not take part.
    other = base;
    other.family = nl.FAMILY_V4;
    other.expires = 30;
    other.mtu = 1400;
    other.cache_info = .{};
    try testing.expect(base.eql(&other));
}

test "route protocols have the names ip route prints" {
    try testing.expectEqualStrings("boot", route.protocolName(.boot).?);
    try testing.expectEqualStrings("static", route.protocolName(.static_).?);
    try testing.expectEqualStrings("bgp", route.protocolName(@fromBackingInt(route.RTPROT_BGP)).?);
    try testing.expectEqualStrings("babel", route.protocolName(@fromBackingInt(42)).?);
    try testing.expectEqualStrings("ra", route.protocolName(@fromBackingInt(9)).?);
    try testing.expectEqual(@as(?[]const u8, null), route.protocolName(@fromBackingInt(200)));
}

test "Route stays small enough to list by the thousand" {
    try testing.expect(@sizeOf(Route) <= 8192);
    try testing.expect(@sizeOf(Encap) <= 400);
}

test "route flags are set and cleared by mask" {
    var r = Route{};
    r.setFlag(route.FLAG_ONLINK);
    r.setFlag(route.FLAG_PERVASIVE);
    try testing.expectEqual(@as(u32, 6), r.flags);
    r.clearFlag(route.FLAG_ONLINK);
    try testing.expectEqual(@as(u32, 2), r.flags);
    try testing.expectEqual(@as(u8, 4), types.RTNH_F_ONLINK);
    try testing.expectEqual(@as(u8, 16), types.RTNH_F_LINKDOWN);
}

test "routes print their identifying fields" {
    try expectFormat(
        "{Ifindex: 2 Dst: 192.0.2.0/24 Src: <nil> Gw: 10.0.0.1 Flags: [onlink] Table: 254 Realm: 0}",
        Route{ .link_index = 2, .dst = dst_v4, .gw = .{ .v4 = .{ 10, 0, 0, 1 } }, .flags = route.FLAG_ONLINK },
    );
    try expectFormat(
        "{Ifindex: 0 Dst: <nil> Src: 10.0.0.9 Gw: <nil> Flags: [] Table: 100 Realm: 7 Expires: 30sec NHID: 5}",
        Route{ .src = .{ .v4 = .{ 10, 0, 0, 9 } }, .table = 100, .realm = 7, .expires = 30, .nh_id = 5 },
    );
    try expectFormat(
        "{Ifindex: 3 Dst: 100 NewDst: 200/300 Via: 10.0.0.2 Src: <nil> Gw: <nil> Flags: [] Table: 254 Realm: 0}",
        Route{ .link_index = 3, .mpls_dst = 100, .new_dst = try types.MplsStack.init(&.{ 200, 300 }), .via = .{ .v4 = .{ 10, 0, 0, 2 } } },
    );
    try expectFormat(
        "{Ifindex: 3 Dst: 192.0.2.0/24 Encap: 100 Src: <nil> Gw: <nil> Flags: [onlink pervasive] Table: 254 Realm: 0}",
        Route{
            .link_index = 3,
            .dst = dst_v4,
            .encap = .{ .mpls = .{ .labels = try types.MplsStack.init(&.{100}) } },
            .flags = route.FLAG_ONLINK | route.FLAG_PERVASIVE,
        },
    );

    var mp = Route{ .dst = dst_v4 };
    try mp.setMultipath(&.{
        .{ .link_index = 2, .gw = .{ .v4 = .{ 10, 0, 0, 1 } } },
        .{ .link_index = 3, .hops = 2, .flags = route.FLAG_ONLINK, .via = .{ .v4 = .{ 10, 0, 1, 1 } } },
    });
    try expectFormat(
        "{Dst: 192.0.2.0/24 Src: <nil> Gw: [{Ifindex: 2 Weight: 1 Gw: 10.0.0.1 Flags: []} " ++
            "{Ifindex: 3 Via: 10.0.1.1 Weight: 3 Gw: <nil> Flags: [onlink]}] Flags: [] Table: 254 Realm: 0}",
        mp,
    );
}

// =============================================================================
// Integration tests (need root; run them in a throwaway VM or namespace)
// =============================================================================

const ENOENT = 2;
const ESRCH = 3;
const EEXIST = 17;
const EINVAL = 22;
const EPROTONOSUPPORT = 93;
const EOPNOTSUPP = 95;
const EAFNOSUPPORT = 97;
const IFA_F_NODAD = 0x02;

// Whether the kernel refused the last request because it lacks the feature.
fn unsupported(sock: *const nl.NetlinkSocket) bool {
    return switch (sock.last_errno) {
        ENOENT, EPROTONOSUPPORT, EOPNOTSUPP, EAFNOSUPPORT => true,
        else => false,
    };
}

fn addDummy(sock: *nl.NetlinkSocket, name: []const u8, v4: ?[4]u8, v6: ?[]const u8) !i32 {
    var attrs = types.LinkAttrs{};
    attrs.setName(name);
    attrs.link_type = .dummy;
    try link.linkAdd(sock, &attrs);
    const created = try link.linkByName(sock, name);
    errdefer link.linkDel(sock, created.index) catch {};
    try link.linkSetUp(sock, created.index);
    if (v4) |ip| {
        var a = types.Addr{ .ip = .{ .v4 = ip }, .prefix_len = 24 };
        try addr.addrAdd(sock, created.index, &a);
    }
    if (v6) |text| {
        var a = types.Addr{ .ip = try types.parseIP(text), .prefix_len = 64, .flags = IFA_F_NODAD };
        try addr.addrAdd(sock, created.index, &a);
    }
    return created.index;
}

fn net4(a: u8, b: u8, c: u8, d: u8, len: u8) types.IPNet {
    return .{ .ip = .{ .v4 = .{ a, b, c, d } }, .prefix_len = len };
}

// The routes to `dst` through `oif`, in every table when `table` is 0.
fn routesTo(sock: *nl.NetlinkSocket, family: u8, dst: types.IPNet, oif: i32, table: u32) ![]Route {
    return route.routeListFilteredMask(
        sock,
        family,
        &.{ .dst = dst, .link_index = oif, .table = table },
        .{ .dst = true, .oif = oif != 0, .table = true },
        testing.allocator,
    );
}

fn expectOneRoute(sock: *nl.NetlinkSocket, family: u8, dst: types.IPNet, oif: i32) !Route {
    const routes = try routesTo(sock, family, dst, oif, nl.RT_TABLE_MAIN);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 1), routes.len);
    return routes[0];
}

fn expectNoRoute(sock: *nl.NetlinkSocket, family: u8, dst: types.IPNet) !void {
    const routes = try routesTo(sock, family, dst, 0, nl.RT_TABLE_UNSPEC);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 0), routes.len);
}

fn writeFile(path: [*:0]const u8, value: []const u8) bool {
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    return linux.errno(linux.write(fd, value.ptr, value.len)) == .SUCCESS;
}

fn readFile(path: [*:0]const u8, buf: []u8) ?[]const u8 {
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const n = linux.read(fd, buf.ptr, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    return std.mem.trim(u8, buf[0..n], " \n");
}

test "routeAppend adds a second route to the same destination" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rapp0", .{ 10, 230, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};
    var second = types.Addr{ .ip = .{ .v4 = .{ 10, 230, 0, 2 } }, .prefix_len = 24 };
    try addr.addrAdd(&sock, dev, &second);

    const dst = net4(192, 0, 2, 0, 24);
    const first = Route{ .link_index = dev, .dst = dst, .src = .{ .v4 = .{ 10, 230, 0, 1 } }, .scope = .link };
    try route.routeAdd(&sock, &first);
    defer route.routeDel(&sock, &first) catch {};
    {
        const routes = try routesTo(&sock, nl.FAMILY_V4, dst, dev, nl.RT_TABLE_MAIN);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
    }

    // Adding it again is refused, appending another source is not.
    try testing.expectError(error.NetlinkError, route.routeAdd(&sock, &first));
    try testing.expectEqual(@as(u32, EEXIST), sock.last_errno);

    const appended = Route{ .link_index = dev, .dst = dst, .src = .{ .v4 = .{ 10, 230, 0, 2 } }, .scope = .link };
    try route.routeAppend(&sock, &appended);
    defer route.routeDel(&sock, &appended) catch {};

    const routes = try routesTo(&sock, nl.FAMILY_V4, dst, dev, nl.RT_TABLE_MAIN);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 2), routes.len);
    try testing.expect(routes[0].src.?.eql(.{ .v4 = .{ 10, 230, 0, 1 } }));
    try testing.expect(routes[1].src.?.eql(.{ .v4 = .{ 10, 230, 0, 2 } }));
}

test "routeChange changes an existing route and fails without one" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rchg0", .{ 10, 231, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};
    var second = types.Addr{ .ip = .{ .v4 = .{ 10, 231, 0, 2 } }, .prefix_len = 24 };
    try addr.addrAdd(&sock, dev, &second);

    const dst = net4(192, 0, 2, 0, 24);
    var r = Route{ .link_index = dev, .dst = dst, .src = .{ .v4 = .{ 10, 231, 0, 1 } }, .scope = .link };
    try testing.expectError(error.NetlinkError, route.routeChange(&sock, &r));
    try testing.expectEqual(@as(u32, ENOENT), sock.last_errno);
    try expectNoRoute(&sock, nl.FAMILY_V4, dst);

    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};

    r.src = .{ .v4 = .{ 10, 231, 0, 2 } };
    try route.routeChange(&sock, &r);
    const got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expect(got.src.?.eql(.{ .v4 = .{ 10, 231, 0, 2 } }));
    try testing.expectEqual(types.Scope.link, got.scope);

    try route.routeDel(&sock, &r);
    try expectNoRoute(&sock, nl.FAMILY_V4, dst);
}

test "routeAddEcmp turns a second IPv6 route into another nexthop" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_recmp0", null, "2001:db8:230::1");
    defer link.linkDel(&sock, dev) catch {};

    const dst = try types.parseIPNet("2001:db8:1000::/64");
    const first = Route{ .link_index = dev, .dst = dst, .gw = try types.parseIP("2001:db8:230::2") };
    const second = Route{ .link_index = dev, .dst = dst, .gw = try types.parseIP("2001:db8:230::3") };
    try route.routeAdd(&sock, &first);
    defer route.routeDel(&sock, &Route{ .dst = dst }) catch {};

    // An exclusive add of the other gateway is refused.
    try testing.expectError(error.NetlinkError, route.routeAdd(&sock, &second));
    try testing.expectEqual(@as(u32, EEXIST), sock.last_errno);

    try route.routeAddEcmp(&sock, &second);

    const routes = try routesTo(&sock, nl.FAMILY_V6, dst, 0, nl.RT_TABLE_MAIN);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 1), routes.len);
    const nexthops = routes[0].getMultipath();
    try testing.expectEqual(@as(usize, 2), nexthops.len);
    try testing.expect(nexthops[0].gw.?.eql(first.gw.?));
    try testing.expect(nexthops[1].gw.?.eql(second.gw.?));
    try testing.expectEqual(dev, nexthops[0].link_index);
    try testing.expectEqual(dev, nexthops[1].link_index);
}

test "scope, priority, tos, hop limit and realm are set and filtered on" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rextra0", .{ 10, 232, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const src = nl.Address{ .v4 = .{ 10, 232, 0, 1 } };
    const r = Route{
        .link_index = dev,
        .dst = net4(192, 0, 2, 77, 32),
        .src = src,
        .scope = .link,
        .priority = 13,
        .tos = 12,
        .hoplimit = 100,
        .realm = 239,
    };
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};

    const filter = Route{
        .dst = r.dst,
        .src = src,
        .scope = .link,
        .table = nl.RT_TABLE_MAIN,
        .type_ = nl.RTN_UNICAST,
        .tos = 12,
        .hoplimit = 100,
        .realm = 239,
        .priority = 13,
    };
    const all = route.RouteFilterMask{
        .dst = true,
        .src = true,
        .scope = true,
        .table = true,
        .type_ = true,
        .tos = true,
        .hoplimit = true,
        .realm = true,
        .priority = true,
    };
    {
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_V4, &filter, all, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        const got = routes[0];
        try testing.expectEqual(types.Scope.link, got.scope);
        try testing.expectEqual(@as(u32, 13), got.priority);
        try testing.expectEqual(@as(u32, nl.RT_TABLE_MAIN), got.table);
        try testing.expectEqual(nl.RTN_UNICAST, got.type_);
        try testing.expectEqual(@as(u8, 12), got.tos);
        try testing.expectEqual(@as(u32, 100), got.hoplimit);
        try testing.expectEqual(@as(u32, 239), got.realm);
        try testing.expectEqual(dev, got.link_index);
        try testing.expect(got.src.?.eql(src));
    }

    // Each field of the template excludes the route when it differs.
    inline for (.{ "tos", "hoplimit", "realm", "priority" }) |field| {
        var other = filter;
        @field(other, field) += 1;
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_V4, &other, all, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 0), routes.len);
    }
    var other = filter;
    other.scope = .universe;
    const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_V4, &other, all, testing.allocator);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 0), routes.len);
}

test "a table filter of zero lists the routes of every table" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rtab0", .{ 10, 233, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 78, 32);
    const tables = [_]u32{ 1000, 1001, 1002 };
    var added: [tables.len]Route = undefined;
    for (tables, 0..) |table, i| {
        added[i] = Route{ .link_index = dev, .dst = dst, .scope = .link, .priority = 13, .table = table };
        try route.routeAdd(&sock, &added[i]);
    }
    defer for (&added) |*r| route.routeDel(&sock, r) catch {};

    {
        const routes = try routesTo(&sock, nl.FAMILY_V4, dst, dev, nl.RT_TABLE_UNSPEC);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 3), routes.len);
        var seen: [tables.len]bool = @splat(false);
        for (routes) |r| {
            try testing.expectEqual(@as(u32, 13), r.priority);
            const i = std.mem.indexOfScalar(u32, &tables, r.table) orelse return error.TestUnexpectedResult;
            seen[i] = true;
        }
        try testing.expectEqualSlices(bool, &.{ true, true, true }, &seen);
    }
    {
        const routes = try routesTo(&sock, nl.FAMILY_V4, dst, dev, 1001);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(@as(u32, 1001), routes[0].table);
    }
    {
        // Without a table in the mask only the main table is listed.
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_V4, &.{ .dst = dst }, .{ .dst = true }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 0), routes.len);
    }
}

test "a destination filter without a destination finds the default route" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rdef0", .{ 10, 229, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    // A default route in a table of its own, away from the main table.
    const gw = nl.Address{ .v4 = .{ 10, 229, 0, 2 } };
    const default_route = Route{ .link_index = dev, .gw = gw, .table = 1014 };
    const specific = Route{ .link_index = dev, .dst = net4(192, 0, 2, 0, 24), .gw = gw, .table = 1014 };
    try route.routeAdd(&sock, &default_route);
    defer route.routeDel(&sock, &default_route) catch {};
    try route.routeAdd(&sock, &specific);
    defer route.routeDel(&sock, &specific) catch {};

    const zero = net4(0, 0, 0, 0, 0);
    for ([_]?types.IPNet{ null, zero }) |dst| {
        const routes = try route.routeListFilteredMask(
            &sock,
            nl.FAMILY_V4,
            &.{ .dst = dst, .table = 1014 },
            .{ .dst = true, .table = true },
            testing.allocator,
        );
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(@as(?types.IPNet, null), routes[0].dst);
        try testing.expect(routes[0].gw.?.eql(gw));
        try testing.expectEqual(@as(u32, 1014), routes[0].table);
    }
    // Both routes of the table without the destination in the mask.
    const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_V4, &.{ .table = 1014 }, .{ .table = true }, testing.allocator);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 2), routes.len);
}

const StopAfter = struct {
    limit: usize,
    seen: usize = 0,
    oif: i32,

    fn visit(self: *StopAfter, r: *const Route) bool {
        std.debug.assert(r.link_index == self.oif);
        self.seen += 1;
        return self.seen < self.limit;
    }
};

test "routes are filtered by family and the iteration can stop early" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rfam0", .{ 10, 234, 0, 1 }, "2001:db8:234::1");
    defer link.linkDel(&sock, dev) catch {};

    const v4_routes = [_]Route{
        .{ .link_index = dev, .dst = net4(192, 0, 2, 0, 26), .scope = .link },
        .{ .link_index = dev, .dst = net4(192, 0, 2, 64, 26), .scope = .link },
        .{ .link_index = dev, .dst = net4(192, 0, 2, 128, 26), .scope = .link },
    };
    for (&v4_routes) |*r| try route.routeAdd(&sock, r);
    defer for (&v4_routes) |*r| route.routeDel(&sock, r) catch {};
    const v6_route = Route{ .link_index = dev, .dst = try types.parseIPNet("2001:db8:1001::/64") };
    try route.routeAdd(&sock, &v6_route);
    defer route.routeDel(&sock, &v6_route) catch {};

    const by_oif = Route{ .link_index = dev };
    {
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_V4, &by_oif, .{ .oif = true }, testing.allocator);
        defer testing.allocator.free(routes);
        // The three routes and the prefix route of the address.
        try testing.expectEqual(@as(usize, 4), routes.len);
        for (routes) |r| try testing.expectEqual(nl.FAMILY_V4, r.family);
    }
    {
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_V6, &by_oif, .{ .oif = true }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expect(routes.len >= 2);
        var found = false;
        for (routes) |r| {
            try testing.expectEqual(nl.FAMILY_V6, r.family);
            if (r.dst) |dst| found = found or dst.eql(&v6_route.dst.?);
        }
        try testing.expect(found);
    }
    {
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_ALL, &by_oif, .{ .oif = true }, testing.allocator);
        defer testing.allocator.free(routes);
        var v4_count: usize = 0;
        var v6_count: usize = 0;
        for (routes) |r| {
            if (r.family == nl.FAMILY_V4) v4_count += 1;
            if (r.family == nl.FAMILY_V6) v6_count += 1;
        }
        try testing.expectEqual(@as(usize, 4), v4_count);
        try testing.expect(v6_count >= 2);
    }

    var all = StopAfter{ .limit = 100, .oif = dev };
    try route.routeListFilteredIter(&sock, nl.FAMILY_V4, &by_oif, .{ .oif = true }, testing.allocator, &all, StopAfter.visit);
    try testing.expectEqual(@as(usize, 4), all.seen);

    var two = StopAfter{ .limit = 2, .oif = dev };
    try route.routeListFilteredIter(&sock, nl.FAMILY_V4, &by_oif, .{ .oif = true }, testing.allocator, &two, StopAfter.visit);
    try testing.expectEqual(@as(usize, 2), two.seen);
}

test "route metrics are stored by the kernel" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rmet0", .{ 10, 235, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    var r = Route{
        .link_index = dev,
        .dst = dst,
        .scope = .link,
        .mtu = 1400,
        .window = 30000,
        .rtt = 80,
        .rttvar = 40,
        .ssthresh = 20,
        .cwnd = 15,
        .advmss = 1360,
        .reordering = 5,
        .hoplimit = 64,
        .initcwnd = 12,
        .features = route.RTAX_FEATURE_ECN,
        .rto_min = 40,
        .initrwnd = 20,
        .quickack = 1,
        .fastopen_no_cookie = 1,
    };
    try r.setCongctl("reno");
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};

    const got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expectEqual(@as(u32, 1400), got.mtu);
    try testing.expectEqual(@as(u32, 30000), got.window);
    try testing.expectEqual(@as(u32, 80), got.rtt);
    try testing.expectEqual(@as(u32, 40), got.rttvar);
    try testing.expectEqual(@as(u32, 20), got.ssthresh);
    try testing.expectEqual(@as(u32, 15), got.cwnd);
    try testing.expectEqual(@as(u32, 1360), got.advmss);
    try testing.expectEqual(@as(u32, 5), got.reordering);
    try testing.expectEqual(@as(u32, 64), got.hoplimit);
    try testing.expectEqual(@as(u32, 12), got.initcwnd);
    try testing.expectEqual(route.RTAX_FEATURE_ECN, got.features);
    try testing.expectEqual(@as(u32, 40), got.rto_min);
    try testing.expectEqual(@as(u32, 20), got.initrwnd);
    try testing.expectEqual(@as(u32, 1), got.quickack);
    try testing.expectEqual(@as(u32, 1), got.fastopen_no_cookie);
    try testing.expectEqualStrings("reno", got.getCongctl());
    try testing.expect(!got.mtu_lock);
    try testing.expect(!got.rto_min_lock);
    try testing.expectEqual(@as(u32, 0), got.metrics_lock);
}

test "MTU and minimum RTO locks are stored by the kernel" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rlock0", .{ 10, 236, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    var r = Route{ .link_index = dev, .dst = dst, .scope = .link, .mtu = 1500, .mtu_lock = true };
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &Route{ .link_index = dev, .dst = dst, .scope = .link }) catch {};
    var got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expectEqual(@as(u32, 1500), got.mtu);
    try testing.expect(got.mtu_lock);
    try testing.expect(!got.rto_min_lock);

    r = Route{ .link_index = dev, .dst = dst, .scope = .link, .rto_min = 40, .rto_min_lock = true };
    try route.routeReplace(&sock, &r);
    got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expectEqual(@as(u32, 40), got.rto_min);
    try testing.expectEqual(@as(u32, 0), got.mtu);
    try testing.expect(got.rto_min_lock);
    try testing.expect(!got.mtu_lock);

    // Both at once, through the flags and through the raw mask.
    r = Route{ .link_index = dev, .dst = dst, .scope = .link, .mtu = 1300, .rto_min = 50, .mtu_lock = true, .metrics_lock = 1 << route.RTAX_RTO_MIN };
    try route.routeReplace(&sock, &r);
    got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expect(got.rto_min_lock);
    try testing.expect(got.mtu_lock);
    try testing.expectEqual(@as(u32, (1 << route.RTAX_MTU) | (1 << route.RTAX_RTO_MIN)), got.metrics_lock);
}

test "an on-link gateway outside the interface's subnets" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_ronl0", .{ 10, 237, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    var r = Route{ .link_index = dev, .dst = dst, .gw = .{ .v4 = .{ 10, 250, 0, 1 } } };
    // Without the flag the gateway is unreachable.
    try testing.expectError(error.NetlinkError, route.routeAdd(&sock, &r));

    r.setFlag(route.FLAG_ONLINK);
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};
    const got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expect(got.flags & route.FLAG_ONLINK != 0);
    try testing.expect(got.gw.?.eql(r.gw.?));
}

test "IPv6 route with a preference and a lifetime" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rpref0", null, "2001:db8:238::1");
    defer link.linkDel(&sock, dev) catch {};

    const dst = try types.parseIPNet("2001:db8:1002::/64");
    const r = Route{ .link_index = dev, .dst = dst, .pref = 1, .expires = 600, .hoplimit = 33, .mtu = 1380 };
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};

    const got = try expectOneRoute(&sock, nl.FAMILY_V6, dst, dev);
    try testing.expectEqual(@as(?u8, 1), got.pref);
    try testing.expectEqual(@as(u32, 33), got.hoplimit);
    try testing.expectEqual(@as(u32, 1380), got.mtu);
    // The remaining lifetime comes back through the cache info.
    try testing.expect(got.cache_info.?.expires > 0);
    try testing.expect(got.expires.? > 590 and got.expires.? <= 600);

    // A route without a lifetime reports none.
    const permanent = Route{ .link_index = dev, .dst = try types.parseIPNet("2001:db8:1003::/64") };
    try route.routeAdd(&sock, &permanent);
    defer route.routeDel(&sock, &permanent) catch {};
    const got_permanent = try expectOneRoute(&sock, nl.FAMILY_V6, permanent.dst.?, dev);
    try testing.expectEqual(@as(?u32, null), got_permanent.expires);
    try testing.expectEqual(@as(?u8, 0), got_permanent.pref);
}

test "routeGet returns the lookup result or the matching table entry" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rget0", .{ 10, 239, 0, 1 }, "2001:db8:239::1");
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    const r = Route{ .link_index = dev, .dst = dst, .gw = .{ .v4 = .{ 10, 239, 0, 2 } }, .protocol = .static_ };
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};

    const target = nl.Address{ .v4 = .{ 192, 0, 2, 7 } };
    {
        const routes = try route.routeGet(&sock, target, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expect(routes[0].dst.?.ip.eql(target));
        try testing.expectEqual(@as(u8, 32), routes[0].dst.?.prefix_len);
        try testing.expectEqual(dev, routes[0].link_index);
        try testing.expect(routes[0].gw.?.eql(r.gw.?));
        try testing.expect(routes[0].src.?.eql(.{ .v4 = .{ 10, 239, 0, 1 } }));
        try testing.expectEqual(@as(u32, nl.RT_TABLE_MAIN), routes[0].table);
        try testing.expect(routes[0].cache_info != null);
    }
    {
        const routes = try route.routeGetWithOptions(&sock, target, &.{ .fib_match = true }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expect(routes[0].dst.?.eql(&dst));
        try testing.expectEqual(types.RouteProtocol.static_, routes[0].protocol);
        try testing.expectEqual(dev, routes[0].link_index);
    }
    {
        // The source address and the transport header take part in the lookup.
        const routes = try route.routeGetWithOptions(&sock, target, &.{
            .src_addr = .{ .v4 = .{ 10, 239, 0, 1 } },
            .oif = "zt_rget0",
            .ip_proto = 17,
            .sport = 4000,
            .dport = 53,
        }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(dev, routes[0].link_index);
        try testing.expect(routes[0].src.?.eql(.{ .v4 = .{ 10, 239, 0, 1 } }));
    }
    {
        const v6_dst = try types.parseIPNet("2001:db8:1004::/64");
        const v6_route = Route{ .link_index = dev, .dst = v6_dst };
        try route.routeAdd(&sock, &v6_route);
        defer route.routeDel(&sock, &v6_route) catch {};
        const v6_target = try types.parseIP("2001:db8:1004::7");
        const routes = try route.routeGet(&sock, v6_target, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expect(routes[0].dst.?.ip.eql(v6_target));
        try testing.expectEqual(@as(u8, 128), routes[0].dst.?.prefix_len);
        try testing.expectEqual(dev, routes[0].link_index);
        try testing.expectEqual(@as(u32, nl.RT_TABLE_MAIN), routes[0].table);

        const matched = try route.routeGetWithOptions(&sock, v6_target, &.{ .fib_match = true }, testing.allocator);
        defer testing.allocator.free(matched);
        try testing.expectEqual(@as(usize, 1), matched.len);
        try testing.expect(matched[0].dst.?.eql(&v6_dst));
    }

    // A destination nothing routes to is an error.
    if (route.routeGet(&sock, .{ .v4 = .{ 198, 51, 100, 1 } }, testing.allocator)) |routes| {
        // A default route covers it; nothing to check then.
        testing.allocator.free(routes);
    } else |err| {
        try testing.expectEqual(error.NetlinkError, err);
        try testing.expect(sock.last_errno != 0);
    }
}

test "routeGet honors the output interface" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev_a = try addDummy(&sock, "zt_roif0", .{ 10, 240, 0, 1 }, null);
    defer link.linkDel(&sock, dev_a) catch {};
    const dev_b = try addDummy(&sock, "zt_roif1", .{ 10, 241, 0, 1 }, null);
    defer link.linkDel(&sock, dev_b) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    const preferred = Route{ .link_index = dev_a, .dst = dst, .scope = .link, .priority = 10 };
    const fallback = Route{ .link_index = dev_b, .dst = dst, .scope = .link, .priority = 20 };
    try route.routeAdd(&sock, &preferred);
    defer route.routeDel(&sock, &preferred) catch {};
    try route.routeAdd(&sock, &fallback);
    defer route.routeDel(&sock, &fallback) catch {};

    const target = nl.Address{ .v4 = .{ 192, 0, 2, 7 } };
    const cases = [_]struct { route.RouteGetOptions, i32 }{
        .{ .{}, dev_a },
        .{ .{ .oif = "zt_roif1" }, dev_b },
        .{ .{ .oif_index = dev_b }, dev_b },
        .{ .{ .oif_index = dev_a }, dev_a },
        // A name wins over an index.
        .{ .{ .oif = "zt_roif1", .oif_index = dev_a }, dev_b },
    };
    for (cases) |case| {
        const routes = try route.routeGetWithOptions(&sock, target, &case[0], testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(case[1], routes[0].link_index);
    }
}

test "routeGet looks a received packet up through its input interface" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev_in = try addDummy(&sock, "zt_riif0", .{ 10, 242, 0, 1 }, null);
    defer link.linkDel(&sock, dev_in) catch {};
    const dev_out = try addDummy(&sock, "zt_riif1", .{ 10, 243, 0, 1 }, null);
    defer link.linkDel(&sock, dev_out) catch {};

    // Forwarding from the input interface only; nothing else is changed.
    if (!writeFile("/proc/sys/net/ipv4/conf/zt_riif0/forwarding", "1")) return error.SkipZigTest;

    const dst = net4(192, 0, 2, 0, 24);
    const r = Route{ .link_index = dev_out, .dst = dst, .scope = .link };
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};

    const target = nl.Address{ .v4 = .{ 192, 0, 2, 7 } };
    const from = nl.Address{ .v4 = .{ 10, 242, 0, 9 } };
    const cases = [_]route.RouteGetOptions{
        .{ .iif = "zt_riif0", .src_addr = from },
        .{ .iif_index = dev_in, .src_addr = from },
    };
    for (cases) |options| {
        const routes = try route.routeGetWithOptions(&sock, target, &options, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(dev_in, routes[0].iif_index);
        try testing.expectEqual(dev_out, routes[0].link_index);
        try testing.expect(routes[0].dst.?.ip.eql(target));
    }

    // A packet for one of the host's own addresses is delivered locally.
    const routes = try route.routeGetWithOptions(&sock, .{ .v4 = .{ 10, 243, 0, 1 } }, &cases[0], testing.allocator);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 1), routes.len);
    try testing.expectEqual(nl.RTN_LOCAL, routes[0].type_);
    try testing.expectEqual(dev_in, routes[0].iif_index);
}

test "routeGet honors rules on the user id and the firewall mark" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_ruid0", .{ 10, 244, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    const uid_route = Route{ .link_index = dev, .dst = dst, .scope = .link, .table = 1010 };
    const mark_route = Route{ .link_index = dev, .dst = dst, .scope = .link, .table = 1011 };
    try route.routeAdd(&sock, &uid_route);
    defer route.routeDel(&sock, &uid_route) catch {};
    try route.routeAdd(&sock, &mark_route);
    defer route.routeDel(&sock, &mark_route) catch {};

    const uid_rule = rule.Rule{ .priority = 31010, .table = 1010, .uid_range = .{ .start = 4242, .end = 4242 } };
    const mark_rule = rule.Rule{ .priority = 31011, .table = 1011, .mark = 0x33, .mask = 0xff };
    try rule.ruleAdd(&sock, &uid_rule);
    defer rule.ruleDel(&sock, &uid_rule) catch {};
    try rule.ruleAdd(&sock, &mark_rule);
    defer rule.ruleDel(&sock, &mark_rule) catch {};

    const target = nl.Address{ .v4 = .{ 192, 0, 2, 7 } };
    {
        const routes = try route.routeGetWithOptions(&sock, target, &.{ .uid = 4242 }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(@as(u32, 1010), routes[0].table);
        try testing.expectEqual(dev, routes[0].link_index);
    }
    {
        const routes = try route.routeGetWithOptions(&sock, target, &.{ .mark = 0x33 }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(@as(u32, 1011), routes[0].table);
    }
    {
        // With both, the rule on the user id has the lower priority number.
        const routes = try route.routeGetWithOptions(&sock, target, &.{ .mark = 0x33, .uid = 4242 }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(u32, 1010), routes[0].table);
    }
    // Another user and another mark fall through to the main table, which
    // has no route to the destination unless a default route covers it.
    inline for (.{ route.RouteGetOptions{ .uid = 4243 }, route.RouteGetOptions{ .mark = 0x34 } }) |options| {
        if (route.routeGetWithOptions(&sock, target, &options, testing.allocator)) |routes| {
            defer testing.allocator.free(routes);
            try testing.expect(routes[0].table != 1010 and routes[0].table != 1011);
        } else |err| {
            try testing.expectEqual(error.NetlinkError, err);
        }
    }
}

test "routeGet looks a destination up in a VRF" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    var vrf_attrs = types.LinkAttrs{};
    vrf_attrs.setName("zt_rvrf0");
    vrf_attrs.link_type = .vrf;
    vrf_attrs.vrf_table = 1012;
    link.linkAdd(&sock, &vrf_attrs) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    const vrf = (try link.linkByName(&sock, "zt_rvrf0")).index;
    defer link.linkDel(&sock, vrf) catch {};
    try link.linkSetUp(&sock, vrf);

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_rvrf1");
    attrs.link_type = .dummy;
    try link.linkAdd(&sock, &attrs);
    const dev = (try link.linkByName(&sock, "zt_rvrf1")).index;
    defer link.linkDel(&sock, dev) catch {};
    try link.linkSetMaster(&sock, dev, vrf);
    try link.linkSetUp(&sock, dev);
    var a = types.Addr{ .ip = .{ .v4 = .{ 10, 245, 0, 1 } }, .prefix_len = 24 };
    try addr.addrAdd(&sock, dev, &a);

    const dst = net4(192, 0, 2, 0, 24);
    const r = Route{ .link_index = dev, .dst = dst, .scope = .link, .table = 1012 };
    try route.routeAdd(&sock, &r);
    defer route.routeDel(&sock, &r) catch {};

    const target = nl.Address{ .v4 = .{ 192, 0, 2, 7 } };
    const cases = [_]route.RouteGetOptions{ .{ .vrf_name = "zt_rvrf0" }, .{ .vrf_index = vrf } };
    for (cases) |options| {
        const routes = try route.routeGetWithOptions(&sock, target, &options, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        try testing.expectEqual(@as(u32, 1012), routes[0].table);
        try testing.expectEqual(dev, routes[0].link_index);
    }
    // Outside the VRF the destination is not in the main table.
    if (route.routeGet(&sock, target, testing.allocator)) |routes| {
        defer testing.allocator.free(routes);
        try testing.expect(routes[0].table != 1012);
    } else |err| {
        try testing.expectEqual(error.NetlinkError, err);
    }
}

// Make sure the MPLS label table holds labels up to 1023. Returns the
// previous size to restore, or null when the kernel has no MPLS support.
fn enableMplsLabels(previous: *[16]u8) ?[]const u8 {
    const path = "/proc/sys/net/mpls/platform_labels";
    const old = readFile(path, previous) orelse return null;
    const size = std.fmt.parseInt(u32, old, 10) catch return null;
    if (size < 1024 and !writeFile(path, "1024")) return null;
    return old;
}

test "MPLS route swaps a label and is listed and deleted" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    var previous: [16]u8 = undefined;
    const old_size = enableMplsLabels(&previous) orelse return error.SkipZigTest;
    defer _ = writeFile("/proc/sys/net/mpls/platform_labels", old_size);

    const dev = try addDummy(&sock, "zt_rmpls0", .{ 10, 246, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const r = Route{
        .link_index = dev,
        .mpls_dst = 100,
        .new_dst = try types.MplsStack.init(&.{ 200, 300 }),
        .via = .{ .v4 = .{ 10, 246, 0, 2 } },
    };
    route.routeAdd(&sock, &r) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    errdefer route.routeDel(&sock, &r) catch {};

    const by_label = Route{ .mpls_dst = 100 };
    {
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_MPLS, &by_label, .{ .dst = true }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 1), routes.len);
        const got = routes[0];
        try testing.expectEqual(nl.FAMILY_MPLS, got.family);
        try testing.expectEqual(@as(?u32, 100), got.mpls_dst);
        try testing.expectEqualSlices(u32, &.{ 200, 300 }, got.new_dst.?.slice());
        try testing.expect(got.via.?.eql(r.via.?));
        try testing.expectEqual(dev, got.link_index);
        try testing.expectEqual(@as(?types.IPNet, null), got.dst);
        var expected = r;
        expected.family = nl.FAMILY_MPLS;
        try testing.expect(got.eql(&expected));
    }
    {
        // Another label is not listed by the filter.
        const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_MPLS, &.{ .mpls_dst = 101 }, .{ .dst = true }, testing.allocator);
        defer testing.allocator.free(routes);
        try testing.expectEqual(@as(usize, 0), routes.len);
    }

    try route.routeDel(&sock, &r);
    const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_MPLS, &by_label, .{ .dst = true }, testing.allocator);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 0), routes.len);
}

test "MPLS multipath route with a label stack per nexthop" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    var previous: [16]u8 = undefined;
    const old_size = enableMplsLabels(&previous) orelse return error.SkipZigTest;
    defer _ = writeFile("/proc/sys/net/mpls/platform_labels", old_size);

    const dev = try addDummy(&sock, "zt_rmpls1", .{ 10, 247, 0, 1 }, "2001:db8:247::1");
    defer link.linkDel(&sock, dev) catch {};

    var r = Route{ .mpls_dst = 110 };
    try r.setMultipath(&.{
        .{ .link_index = dev, .via = .{ .v4 = .{ 10, 247, 0, 2 } }, .new_dst = try types.MplsStack.init(&.{210}) },
        .{ .link_index = dev, .via = try types.parseIP("2001:db8:247::2"), .new_dst = try types.MplsStack.init(&.{ 220, 230 }) },
        // No new labels: the label is popped.
        .{ .link_index = dev, .via = .{ .v4 = .{ 10, 247, 0, 3 } } },
    });
    route.routeAdd(&sock, &r) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &r) catch {};

    const routes = try route.routeListFilteredMask(&sock, nl.FAMILY_MPLS, &.{ .mpls_dst = 110 }, .{ .dst = true }, testing.allocator);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 1), routes.len);
    const nexthops = routes[0].getMultipath();
    try testing.expectEqual(@as(usize, 3), nexthops.len);
    try testing.expectEqualSlices(u32, &.{210}, nexthops[0].new_dst.?.slice());
    try testing.expect(nexthops[0].via.?.eql(.{ .v4 = .{ 10, 247, 0, 2 } }));
    try testing.expectEqualSlices(u32, &.{ 220, 230 }, nexthops[1].new_dst.?.slice());
    try testing.expect(nexthops[1].via.?.eql(try types.parseIP("2001:db8:247::2")));
    try testing.expectEqual(@as(?types.MplsStack, null), nexthops[2].new_dst);
    for (nexthops) |nh| try testing.expectEqual(dev, nh.link_index);
}

test "MPLS encap on a route and on the nexthops of a multipath route" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rmpls2", .{ 10, 248, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    const labels = Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{ 100, 200 }) } };
    var r = Route{ .link_index = dev, .dst = dst, .gw = .{ .v4 = .{ 10, 248, 0, 2 } }, .encap = labels };
    route.routeAdd(&sock, &r) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &Route{ .dst = dst }) catch {};

    var got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expect(got.encap.?.eql(&labels));
    try testing.expectEqualSlices(u32, &.{ 100, 200 }, got.encap.?.mpls.labels.slice());
    try testing.expectEqual(@as(?u8, null), got.encap.?.mpls.ttl);

    // An explicit TTL for the pushed labels.
    const with_ttl = Encap{ .mpls = .{ .labels = try types.MplsStack.init(&.{300}), .ttl = 9 } };
    r.encap = with_ttl;
    try route.routeReplace(&sock, &r);
    got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    try testing.expect(got.encap.?.eql(&with_ttl));
    try testing.expectEqual(@as(?u8, 9), got.encap.?.mpls.ttl);

    // Different labels on each nexthop, none on the last.
    var mp = Route{ .dst = dst };
    try mp.setMultipath(&.{
        .{ .link_index = dev, .gw = .{ .v4 = .{ 10, 248, 0, 2 } }, .encap = labels },
        .{ .link_index = dev, .gw = .{ .v4 = .{ 10, 248, 0, 3 } }, .encap = with_ttl },
        .{ .link_index = dev, .gw = .{ .v4 = .{ 10, 248, 0, 4 } }, .hops = 2 },
    });
    try route.routeReplace(&sock, &mp);
    const routes = try routesTo(&sock, nl.FAMILY_V4, dst, 0, nl.RT_TABLE_MAIN);
    defer testing.allocator.free(routes);
    try testing.expectEqual(@as(usize, 1), routes.len);
    const nexthops = routes[0].getMultipath();
    try testing.expectEqual(@as(usize, 3), nexthops.len);
    try testing.expect(nexthops[0].encap.?.eql(&labels));
    try testing.expect(nexthops[1].encap.?.eql(&with_ttl));
    try testing.expectEqual(@as(?Encap, null), nexthops[2].encap);
    try testing.expectEqual(@as(u8, 2), nexthops[2].hops);
    try testing.expectEqual(@as(?Encap, null), routes[0].encap);
}

test "seg6 encap in encap mode on IPv4 and inline on IPv6" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rseg0", .{ 10, 249, 0, 1 }, "2001:db8:249::1");
    defer link.linkDel(&sock, dev) catch {};

    const inline_encap = Encap{ .seg6 = .{
        .mode = encap.SEG6_IPTUN_MODE_INLINE,
        .segments = try encap.SegmentList.init(&.{ try ip6("2001:db8:a000::12"), try ip6("2001:db8:a000::11") }),
    } };
    const v6_dst = try types.parseIPNet("2001:db8:1005::1/128");
    const v6_route = Route{ .link_index = dev, .dst = v6_dst, .encap = inline_encap };
    route.routeAdd(&sock, &v6_route) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &v6_route) catch {};

    const encap_mode = Encap{ .seg6 = .{
        .mode = encap.SEG6_IPTUN_MODE_ENCAP,
        .segments = try encap.SegmentList.init(&.{ try ip6("2001:db8:a000::22"), try ip6("2001:db8:a000::21"), try ip6("2001:db8:a000::20") }),
    } };
    const v4_dst = net4(192, 0, 2, 102, 32);
    const v4_route = Route{ .link_index = dev, .dst = v4_dst, .encap = encap_mode };
    try route.routeAdd(&sock, &v4_route);
    defer route.routeDel(&sock, &v4_route) catch {};

    const got_v6 = try expectOneRoute(&sock, nl.FAMILY_V6, v6_dst, dev);
    try testing.expect(got_v6.encap.?.eql(&inline_encap));
    try testing.expectEqual(encap.SEG6_IPTUN_MODE_INLINE, got_v6.encap.?.seg6.mode);

    const got_v4 = try expectOneRoute(&sock, nl.FAMILY_V4, v4_dst, dev);
    try testing.expect(got_v4.encap.?.eql(&encap_mode));
    try testing.expectEqual(@as(u8, 3), got_v4.encap.?.seg6.segments.len);
    try testing.expect(!got_v4.encap.?.eql(&inline_encap));

    // Inline mode cannot carry IPv4.
    const bad = Route{ .link_index = dev, .dst = net4(192, 0, 2, 103, 32), .encap = inline_encap };
    try testing.expectError(error.NetlinkError, route.routeAdd(&sock, &bad));
    try testing.expectEqual(@as(u32, EINVAL), sock.last_errno);

    try route.routeDel(&sock, &v4_route);
    try expectNoRoute(&sock, nl.FAMILY_V4, v4_dst);
}

test "seg6local behaviors and their parameters" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rsl0", .{ 10, 251, 0, 1 }, "2001:db8:251::1");
    defer link.linkDel(&sock, dev) catch {};

    const segments = try encap.SegmentList.init(&.{ try ip6("2001:db8:a000::12"), try ip6("2001:db8:a000::11") });
    const cases = [_]encap.Seg6LocalEncap{
        .{ .action = encap.SEG6_LOCAL_ACTION_END },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_X, .nh6 = try ip6("2001:db8:251::2") },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_T, .table = 1013 },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_DX2, .oif = @intCast(dev) },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_DX6, .nh6 = try ip6("2001:db8:251::3") },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_DX4, .nh4 = .{ 10, 251, 0, 2 } },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_DT6, .table = 1013 },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_B6, .segments = segments },
        .{ .action = encap.SEG6_LOCAL_ACTION_END_B6_ENCAPS, .segments = segments },
    };
    var supported: usize = 0;
    for (cases, 0..) |case, i| {
        var dst = try types.parseIPNet("2001:db8:1006::/128");
        dst.ip.v6[15] = @intCast(i + 1);
        const value = Encap{ .seg6_local = case };
        const r = Route{ .link_index = dev, .dst = dst, .encap = value };
        route.routeAdd(&sock, &r) catch |err| {
            if (err == error.NetlinkError and unsupported(&sock)) continue;
            std.debug.print("seg6local action {s} refused with errno {d}\n", .{ encap.seg6LocalActionString(case.action), sock.last_errno });
            return err;
        };
        defer route.routeDel(&sock, &r) catch {};
        supported += 1;

        const got = try expectOneRoute(&sock, nl.FAMILY_V6, dst, dev);
        try testing.expect(got.encap.?.eql(&value));

        // The lookup of the address reports the behavior too.
        const looked_up = try route.routeGet(&sock, dst.ip, testing.allocator);
        defer testing.allocator.free(looked_up);
        try testing.expectEqual(@as(usize, 1), looked_up.len);
        try testing.expect(looked_up[0].encap.?.eql(&value));

        try route.routeDel(&sock, &r);
        try expectNoRoute(&sock, nl.FAMILY_V6, dst);
    }
    if (supported == 0) return error.SkipZigTest;
    try testing.expectEqual(cases.len, supported);
}

test "seg6local counters and flavors" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rsl1", null, "2001:db8:252::1");
    defer link.linkDel(&sock, dev) catch {};

    const counted_dst = try types.parseIPNet("2001:db8:1007::1/128");
    const counted = Encap{ .seg6_local = .{ .action = encap.SEG6_LOCAL_ACTION_END, .counters = .{} } };
    const counted_route = Route{ .link_index = dev, .dst = counted_dst, .encap = counted };
    route.routeAdd(&sock, &counted_route) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &counted_route) catch {};
    {
        const got = try expectOneRoute(&sock, nl.FAMILY_V6, counted_dst, dev);
        try testing.expect(got.encap.?.eql(&counted));
        const counters = got.encap.?.seg6_local.counters.?;
        try testing.expectEqual(@as(u64, 0), counters.packets);
        try testing.expectEqual(@as(u64, 0), counters.bytes);
        try testing.expectEqual(@as(u64, 0), counters.errors);
        // A behavior without counters reports none.
        try testing.expect(!got.encap.?.eql(&.{ .seg6_local = .{ .action = encap.SEG6_LOCAL_ACTION_END } }));
    }

    const flavored_dst = try types.parseIPNet("2001:db8:1007::2/128");
    const csid = Encap{ .seg6_local = .{
        .action = encap.SEG6_LOCAL_ACTION_END,
        .flavors = .{ .operations = 1 << encap.SEG6_LOCAL_FLV_OP_NEXT_CSID, .lcblock_bits = 48, .lcnode_fn_bits = 16 },
    } };
    const flavored_route = Route{ .link_index = dev, .dst = flavored_dst, .encap = csid };
    route.routeAdd(&sock, &flavored_route) catch |err| {
        // Kernels before 6.1 know no flavors.
        if (err == error.NetlinkError and (unsupported(&sock) or sock.last_errno == EINVAL)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &flavored_route) catch {};
    const got = try expectOneRoute(&sock, nl.FAMILY_V6, flavored_dst, dev);
    try testing.expect(got.encap.?.eql(&csid));
    const flavors = got.encap.?.seg6_local.flavors.?;
    try testing.expectEqual(@as(u32, 1 << 4), flavors.operations);
    try testing.expectEqual(@as(?u8, 48), flavors.lcblock_bits);
    try testing.expectEqual(@as(?u8, 16), flavors.lcnode_fn_bits);
}

test "IPv4 and IPv6 tunnel encaps" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rtun0", .{ 10, 253, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const v4_dst = net4(192, 0, 2, 0, 25);
    const ip_encap = Encap{ .ip = .{ .id = 42, .dst = .{ 10, 253, 0, 9 }, .src = .{ 10, 253, 0, 1 }, .tos = 4, .ttl = 64 } };
    const v4_route = Route{ .link_index = dev, .dst = v4_dst, .encap = ip_encap };
    route.routeAdd(&sock, &v4_route) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &v4_route) catch {};
    const got_v4 = try expectOneRoute(&sock, nl.FAMILY_V4, v4_dst, dev);
    try testing.expectEqual(@as(u64, 42), got_v4.encap.?.ip.id);
    try testing.expectEqual(@as(?[4]u8, .{ 10, 253, 0, 9 }), got_v4.encap.?.ip.dst);
    try testing.expectEqual(@as(?[4]u8, .{ 10, 253, 0, 1 }), got_v4.encap.?.ip.src);
    try testing.expectEqual(@as(u8, 4), got_v4.encap.?.ip.tos);
    try testing.expectEqual(@as(u8, 64), got_v4.encap.?.ip.ttl);
    try testing.expectEqual(@as(?types.Ip6tnlEncap, null), got_v4.encap_ip6);

    const v6_dst = net4(192, 0, 2, 128, 25);
    const tunnel = types.Ip6tnlEncap{ .id = 43, .dst = try ip6("2001:db8::9"), .src = try ip6("2001:db8::1"), .hoplimit = 33, .tc = 2 };
    const v6_route = Route{ .link_index = dev, .dst = v6_dst, .encap_ip6 = tunnel };
    try route.routeAdd(&sock, &v6_route);
    defer route.routeDel(&sock, &v6_route) catch {};
    const got_v6 = try expectOneRoute(&sock, nl.FAMILY_V4, v6_dst, dev);
    try testing.expectEqual(@as(u64, 43), got_v6.encap_ip6.?.id);
    try testing.expectEqual(@as(?[16]u8, tunnel.dst), got_v6.encap_ip6.?.dst);
    try testing.expectEqual(@as(?[16]u8, tunnel.src), got_v6.encap_ip6.?.src);
    try testing.expectEqual(@as(u8, 33), got_v6.encap_ip6.?.hoplimit);
    try testing.expectEqual(@as(u8, 2), got_v6.encap_ip6.?.tc);
    try testing.expectEqual(@as(u64, 43), got_v6.encap.?.ip6.id);
    try testing.expect(got_v6.eql(&blk: {
        var expected = v6_route;
        expected.scope = got_v6.scope;
        break :blk expected;
    }));
}

const BPF_PROG_LOAD = 5;
const BPF_PROG_TYPE_LWT_IN = 10;
const BPF_PROG_TYPE_LWT_XMIT = 12;
const BPF_PROG_TYPE_LWT_SEG6LOCAL = 19;

// Load a BPF program that returns 0; null when the kernel refuses it.
fn loadBpfProg(prog_type: u32) ?linux.fd_t {
    // mov64 r0, 0; exit
    const insns = [_]u64{ 0x0000_0000_0000_00b7, 0x0000_0000_0000_0095 };
    const license = "GPL";
    // union bpf_attr for BPF_PROG_LOAD, zero beyond the fields used here.
    var attr: [16]u64 = @splat(0);
    const bytes = std.mem.asBytes(&attr);
    std.mem.writeInt(u32, bytes[0..4], prog_type, .little);
    std.mem.writeInt(u32, bytes[4..8], insns.len, .little);
    std.mem.writeInt(u64, bytes[8..16], @intFromPtr(&insns), .little);
    std.mem.writeInt(u64, bytes[16..24], @intFromPtr(license.ptr), .little);
    const rc = linux.syscall3(.bpf, BPF_PROG_LOAD, @intFromPtr(&attr), @sizeOf(@TypeOf(attr)));
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

test "BPF encap attaches programs to a route" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    if (!little_endian) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const in_fd = loadBpfProg(BPF_PROG_TYPE_LWT_IN) orelse return error.SkipZigTest;
    defer _ = linux.close(in_fd);
    const xmit_fd = loadBpfProg(BPF_PROG_TYPE_LWT_XMIT) orelse return error.SkipZigTest;
    defer _ = linux.close(xmit_fd);

    const dev = try addDummy(&sock, "zt_rbpf0", .{ 10, 254, 0, 1 }, null);
    defer link.linkDel(&sock, dev) catch {};

    const dst = net4(192, 0, 2, 0, 24);
    const value = Encap{ .bpf = .{
        .in = try encap.BpfProg.init(@intCast(in_fd), "zt_in"),
        .xmit = try encap.BpfProg.init(@intCast(xmit_fd), "zt_xmit"),
        .headroom = 32,
    } };
    const r = Route{ .link_index = dev, .dst = dst, .encap = value };
    route.routeAdd(&sock, &r) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &r) catch {};

    const got = try expectOneRoute(&sock, nl.FAMILY_V4, dst, dev);
    const bpf = got.encap.?.bpf;
    // The kernel reports the names, not the file descriptors.
    try testing.expectEqualStrings("zt_in", bpf.in.?.getName());
    try testing.expectEqualStrings("zt_xmit", bpf.xmit.?.getName());
    try testing.expectEqual(@as(?encap.BpfProg, null), bpf.out);
    // Neither does it report the headroom.
    try testing.expectEqual(@as(u32, 0), bpf.headroom);

    // A file descriptor that is not a program is refused.
    const bad = Route{ .link_index = dev, .dst = net4(192, 0, 3, 0, 24), .encap = .{ .bpf = .{
        .in = try encap.BpfProg.init(@intCast(sock.fd), "zt_bad"),
    } } };
    try testing.expectError(error.NetlinkError, route.routeAdd(&sock, &bad));
}

test "seg6local End.BPF attaches a program" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    if (!little_endian) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const fd = loadBpfProg(BPF_PROG_TYPE_LWT_SEG6LOCAL) orelse return error.SkipZigTest;
    defer _ = linux.close(fd);

    const dev = try addDummy(&sock, "zt_rbpf1", null, "2001:db8:254::1");
    defer link.linkDel(&sock, dev) catch {};

    const dst = try types.parseIPNet("2001:db8:1008::1/128");
    const r = Route{ .link_index = dev, .dst = dst, .encap = .{ .seg6_local = .{
        .action = encap.SEG6_LOCAL_ACTION_END_BPF,
        .bpf = try encap.BpfProg.init(@intCast(fd), "zt_end"),
    } } };
    route.routeAdd(&sock, &r) catch |err| {
        if (err == error.NetlinkError and unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    defer route.routeDel(&sock, &r) catch {};

    const got = try expectOneRoute(&sock, nl.FAMILY_V6, dst, dev);
    const local = got.encap.?.seg6_local;
    try testing.expectEqual(encap.SEG6_LOCAL_ACTION_END_BPF, local.action);
    try testing.expectEqualStrings("zt_end", local.bpf.?.getName());
    // The kernel reports the id of the program in place of the descriptor.
    try testing.expect(local.bpf.?.fd != 0);
}

// Replace the route with priority `priority` by itself as listed, check that
// this changes nothing but the state flags, and delete it as listed.
fn expectListedRouteReusable(sock: *nl.NetlinkSocket, family: u8, priority: u32) !Route {
    const filter = Route{ .priority = priority, .table = nl.RT_TABLE_UNSPEC };
    const mask = route.RouteFilterMask{ .priority = true, .table = true };
    const before = try route.routeListFilteredMask(sock, family, &filter, mask, testing.allocator);
    defer testing.allocator.free(before);
    try testing.expectEqual(@as(usize, 1), before.len);
    try route.routeReplace(sock, &before[0]);
    {
        const after = try route.routeListFilteredMask(sock, family, &filter, mask, testing.allocator);
        defer testing.allocator.free(after);
        try testing.expectEqual(@as(usize, 1), after.len);
        try testing.expect(after[0].eql(&before[0]));
    }
    try route.routeDel(sock, &before[0]);
    const gone = try route.routeListFilteredMask(sock, family, &filter, mask, testing.allocator);
    defer testing.allocator.free(gone);
    try testing.expectEqual(@as(usize, 0), gone.len);
    return before[0];
}

test "a listed route through a nexthop object can be replaced and deleted" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rnh0", .{ 10, 239, 0, 1 }, "2001:db8:239::1");
    defer link.linkDel(&sock, dev) catch {};

    const gw4 = nl.Address{ .v4 = .{ 10, 239, 0, 2 } };
    const gw6 = try types.parseIP("2001:db8:239::2");
    nexthop.nexthopAdd(&sock, &.{ .id = 2391, .oif = @intCast(dev), .gateway = gw4 }) catch |err| {
        if (unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    try nexthop.nexthopAdd(&sock, &.{ .id = 2392, .oif = @intCast(dev), .gateway = gw6 });
    // An IPv6 nexthop without a gateway has to name its family.
    try nexthop.nexthopAdd(&sock, &.{ .id = 2393, .oif = @intCast(dev), .family = nl.FAMILY_V6 });
    var group = types.Nexthop{ .id = 2394 };
    try group.setGroup(&.{ .{ .id = 2391 }, .{ .id = 2392 } });
    try nexthop.nexthopAdd(&sock, &group);

    const net = net4(192, 0, 2, 0, 24);
    const net6 = try types.parseIPNet("2001:db8:1004::/64");
    try route.routeAdd(&sock, &.{ .dst = net, .nh_id = 2391, .priority = 23901 });
    const v4 = try expectListedRouteReusable(&sock, nl.FAMILY_V4, 23901);
    try testing.expectEqual(@as(u32, 2391), v4.nh_id);
    // The listing describes the nexthop as well.
    try testing.expect(v4.gw.?.eql(gw4));
    try testing.expectEqual(dev, v4.link_index);

    try route.routeAdd(&sock, &.{ .dst = net6, .nh_id = 2392, .priority = 23902 });
    _ = try expectListedRouteReusable(&sock, nl.FAMILY_V6, 23902);
    try route.routeAdd(&sock, &.{ .dst = net, .nh_id = 2394, .priority = 23904 });
    const multi = try expectListedRouteReusable(&sock, nl.FAMILY_V4, 23904);
    try testing.expectEqual(@as(u8, 2), multi.multipath_len);

    // A default route has only its family field to tell it is IPv6.
    try route.routeAdd(&sock, &.{ .family = nl.FAMILY_V6, .nh_id = 2392, .priority = 23905 });
    _ = try expectListedRouteReusable(&sock, nl.FAMILY_V6, 23905);

    // Replacing a listed gateway-less nexthop keeps its family.
    try route.routeAdd(&sock, &.{ .dst = net6, .nh_id = 2393, .priority = 23903 });
    const nexthops = try nexthop.nexthopList(&sock, testing.allocator);
    defer testing.allocator.free(nexthops);
    var replaced = false;
    for (nexthops) |*nh| {
        if (nh.id != 2393) continue;
        try testing.expectEqual(nl.FAMILY_V6, nh.family);
        try nexthop.nexthopReplace(&sock, nh);
        replaced = true;
    }
    try testing.expect(replaced);
    _ = try expectListedRouteReusable(&sock, nl.FAMILY_V6, 23903);
}

test "a listed route whose link is down can be replaced and deleted" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_rdown0");
    attrs.link_type = .veth;
    link.linkAdd(&sock, &attrs) catch |err| {
        if (unsupported(&sock)) return error.SkipZigTest;
        return err;
    };
    const dev = (try link.linkByName(&sock, "zt_rdown0")).index;
    defer link.linkDel(&sock, dev) catch {};
    // The other end stays down, so this one has no carrier.
    try link.linkSetUp(&sock, dev);
    try addr.addrAdd(&sock, dev, &.{ .ip = .{ .v4 = .{ 10, 240, 0, 1 } }, .prefix_len = 24 });
    const other = try addDummy(&sock, "zt_rdown1", .{ 10, 241, 0, 1 }, null);
    defer link.linkDel(&sock, other) catch {};

    const gw = nl.Address{ .v4 = .{ 10, 240, 0, 2 } };
    try route.routeAdd(&sock, &.{ .dst = net4(192, 0, 2, 0, 24), .gw = gw, .priority = 24001 });
    const single = try expectListedRouteReusable(&sock, nl.FAMILY_V4, 24001);
    try testing.expect(single.flags & types.RTNH_F_LINKDOWN != 0);

    var multi = Route{ .dst = net4(192, 0, 2, 0, 24), .priority = 24002 };
    try multi.setMultipath(&.{ .{ .gw = gw }, .{ .gw = .{ .v4 = .{ 10, 241, 0, 2 } }, .hops = 3 } });
    try route.routeAdd(&sock, &multi);
    const listed = try expectListedRouteReusable(&sock, nl.FAMILY_V4, 24002);
    try testing.expect(listed.getMultipath()[0].flags & types.RTNH_F_LINKDOWN != 0);
}

test "a source-specific IPv6 route can be added, replaced and deleted" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rfrom0", null, "2001:db8:242::1");
    defer link.linkDel(&sock, dev) catch {};

    const wanted = Route{
        .family = nl.FAMILY_V6,
        .src_net = try types.parseIPNet("2001:db8:77::/48"),
        .gw = try types.parseIP("2001:db8:242::2"),
        .link_index = dev,
        .priority = 24201,
    };
    route.routeAdd(&sock, &wanted) catch |err| {
        // The kernel may be built without IPv6 subtrees.
        if (sock.last_errno == 22) return error.SkipZigTest;
        return err;
    };
    const got = try expectListedRouteReusable(&sock, nl.FAMILY_V6, 24201);
    try testing.expect(got.src_net.?.eql(&wanted.src_net.?));
    try testing.expect(got.src == null);
}

test "a listed route that has expired is not taken for a permanent one" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const dev = try addDummy(&sock, "zt_rexp0", null, "2001:db8:243::1");
    defer link.linkDel(&sock, dev) catch {};
    const dst = try types.parseIPNet("2001:db8:1005::/64");
    try route.routeAdd(&sock, &.{ .link_index = dev, .dst = dst, .expires = 0 });

    // The kernel keeps an expired route until its next garbage collection.
    const pause = linux.timespec{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
    _ = linux.nanosleep(&pause, null);
    const routes = try routesTo(&sock, nl.FAMILY_V6, dst, dev, nl.RT_TABLE_MAIN);
    defer testing.allocator.free(routes);
    for (routes) |r| {
        try testing.expect(r.cache_info.?.expires < 0);
        try testing.expectEqual(@as(?u32, 0), r.expires);
    }
}
