const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const ct = @import("conntrack.zig");
const nl = @import("nl.zig");
const types = @import("types.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// =============================================================================
// Helpers
// =============================================================================

// The payload of the first attribute of the given type, or null.
fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

// Whether the first attribute of the given type carries NLA_F_NESTED.
fn isNested(data: []const u8, attr_type: u16) bool {
    var off: usize = 0;
    while (off + 4 <= data.len) {
        const len = nl.readUint16(data[off..]);
        const raw_type = nl.readUint16(data[off + 2 ..]);
        if (raw_type & ~(nl.NLA_F_NESTED | nl.NLA_F_NET_BYTEORDER) == attr_type) {
            return raw_type & nl.NLA_F_NESTED != 0;
        }
        if (len < 4) break;
        off += nl.rtaAlign(len);
    }
    return false;
}

fn countAttrs(data: []const u8) usize {
    var n: usize = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |_| n += 1;
    return n;
}

// The whole payload of a built request (nfgenmsg and attributes).
fn payload(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[0..req.data_len];
}

// The attributes following the nfgenmsg of a built request.
fn requestAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.NfGenMsg)..req.data_len];
}

fn buildFlow(family: u8, flow: *const ct.ConntrackFlow) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_NEW), nl.NLM_F_ACK | nl.NLM_F_CREATE);
    try ct.buildFlowRequest(&req, family, flow);
    return req;
}

fn formatFlow(buf: []u8, flow: ct.ConntrackFlow) ![]const u8 {
    return std.fmt.bufPrint(buf, "{f}", .{flow});
}

// Parses an address; "::ffff:a.b.c.d" gives the v4-mapped IPv6 form.
fn ip(s: []const u8) nl.Address {
    const mapped = "::ffff:";
    if (std.mem.startsWith(u8, s, mapped) and std.mem.indexOfScalar(u8, s, '.') != null) {
        return (types.parseIP(s[mapped.len..]) catch unreachable).toV4Mapped();
    }
    return types.parseIP(s) catch unreachable;
}

fn cidr(s: []const u8) types.IPNet {
    const slash = std.mem.indexOfScalar(u8, s, '/').?;
    return .{
        .ip = ip(s[0..slash]),
        .prefix_len = std.fmt.parseInt(u8, s[slash + 1 ..], 10) catch unreachable,
    };
}

const labels_fixture = [16]u8{ 0, 0, 0, 0, 3, 4, 61, 141, 207, 170, 2, 0, 0, 0, 0, 0 };

// The TCP flow used throughout upstream's tests.
fn tcpFlowV4() ct.ConntrackFlow {
    return .{
        .family = nl.FAMILY_V4,
        .forward = .{
            .src_ip = .{ .v4 = .{ 234, 234, 234, 234 } },
            .dst_ip = .{ .v4 = .{ 123, 123, 123, 123 } },
            .src_port = 48385,
            .dst_port = 53,
            .protocol = ct.IPPROTO_TCP,
        },
        .reverse = .{
            .src_ip = .{ .v4 = .{ 123, 123, 123, 123 } },
            .dst_ip = .{ .v4 = .{ 234, 234, 234, 234 } },
            .src_port = 53,
            .dst_port = 48385,
            .protocol = ct.IPPROTO_TCP,
        },
        .mark = 5,
        .status = ct.IPS_CONFIRMED | ct.IPS_ASSURED | ct.IPS_SEEN_REPLY,
        .labels = labels_fixture,
        .timeout = 10,
        .proto_info = .{ .tcp = .{ .state = ct.TCP_CONNTRACK_ESTABLISHED } },
    };
}

fn tcpFlowV6() ct.ConntrackFlow {
    var flow = tcpFlowV4();
    flow.family = nl.FAMILY_V6;
    flow.forward.src_ip = ip("2001:db8::68");
    flow.forward.dst_ip = ip("2001:db9::32");
    flow.reverse.src_ip = ip("2001:db9::32");
    flow.reverse.dst_ip = ip("2001:db8::68");
    return flow;
}

fn expectFlowsEqual(want: ct.ConntrackFlow, got: ct.ConntrackFlow) !void {
    try testing.expectEqual(want.family, got.family);
    try testing.expect(want.forward.eql(got.forward));
    try testing.expect(want.reverse.eql(got.reverse));
    try testing.expectEqual(want.mark, got.mark);
    try testing.expectEqual(want.zone, got.zone);
    try testing.expectEqual(want.status, got.status);
    try testing.expectEqual(want.timeout, got.timeout);
    try testing.expectEqual(want.time_start, got.time_start);
    try testing.expectEqual(want.time_stop, got.time_stop);
    try testing.expectEqual(want.labels, got.labels);
    try testing.expectEqual(want.proto_info, got.proto_info);
}

// Upstream TestParseRawData fixtures: messages captured from a kernel.
const udp_fixture = [_]u8{
    // nfgenmsg
    2,   0,   0,   0,
    // CTA_TUPLE_ORIG
    52,  0,   1,   128,
    20,  0,   1,   128,
    8,   0,   1,   0,
    192, 168, 0,   10,
    8,   0,   2,   0,
    192, 168, 0,   3,
    28,  0,   2,   128,
    5,   0,   1,   0,
    17,  0,   0,   0,
    6,   0,   2,   0,
    189, 1,   0,   0,
    6,   0,   3,   0,
    0,   53,  0,   0,
    // CTA_TUPLE_REPLY
    52,  0,   2,   128,
    20,  0,   1,   128,
    8,   0,   1,   0,
    192, 168, 0,   3,
    8,   0,   2,   0,
    192, 168, 0,   10,
    28,  0,   2,   128,
    5,   0,   1,   0,
    17,  0,   0,   0,
    6,   0,   2,   0,
    0,   53,  0,   0,
    6,   0,   3,   0,
    189, 1,   0,   0,
    // CTA_STATUS
    8,   0,   3,   0,
    0,   0,   1,   138,
    // CTA_MARK
    8,   0,   8,   0,
    0,   0,   0,   5,
    // CTA_ID
    8,   0,   12,  0,
    81,  172, 253, 151,
    // CTA_USE
    8,   0,   11,  0,
    0,   0,   0,   1,
    // CTA_TIMEOUT
    8,   0,   7,   0,
    0,   0,   0,   32,
    // CTA_COUNTERS_ORIG
    28,  0,   9,   128,
    12,  0,   1,   0,
    0,   0,   0,   0,
    0,   0,   0,   1,
    12,  0,   2,   0,
    0,   0,   0,   0,
    0,   0,   0,   55,
    // CTA_COUNTERS_REPLY
    28,  0,   10,  128,
    12,  0,   1,   0,
    0,   0,   0,   0,
    0,   0,   0,   1,
    12,  0,   2,   0,
    0,   0,   0,   0,
    0,   0,   0,   71,
    // CTA_TIMESTAMP
    16,  0,   20,  128,
    12,  0,   1,   0,
    22,  134, 80,  142,
    230, 127, 74,  166,
    // CTA_LABELS
    20,  0,   22,  0,
    0,   0,   0,   0,
    5,   0,   18,  172,
    66,  2,   1,   0,
    0,   0,   0,   0,
};

const tcp_fixture = [_]u8{
    // nfgenmsg
    2,   0,   0,   0,
    // CTA_TUPLE_ORIG
    52,  0,   1,   128,
    20,  0,   1,   128,
    8,   0,   1,   0,
    192, 168, 0,   10,
    8,   0,   2,   0,
    192, 168, 77,  73,
    28,  0,   2,   128,
    5,   0,   1,   0,
    6,   0,   0,   0,
    6,   0,   2,   0,
    166, 129, 0,   0,
    6,   0,   3,   0,
    13,  5,   0,   0,
    // CTA_TUPLE_REPLY
    52,  0,   2,   128,
    20,  0,   1,   128,
    8,   0,   1,   0,
    192, 168, 77,  73,
    8,   0,   2,   0,
    192, 168, 0,   10,
    28,  0,   2,   128,
    5,   0,   1,   0,
    6,   0,   0,   0,
    6,   0,   2,   0,
    13,  5,   0,   0,
    6,   0,   3,   0,
    166, 129, 0,   0,
    // CTA_STATUS
    8,   0,   3,   0,
    0,   0,   1,   142,
    // CTA_MARK
    8,   0,   8,   0,
    0,   0,   0,   5,
    // CTA_ID
    8,   0,   12,  0,
    177, 65,  179, 133,
    // CTA_USE
    8,   0,   11,  0,
    0,   0,   0,   1,
    // CTA_TIMEOUT
    8,   0,   7,   0,
    0,   0,   0,   152,
    // CTA_PROTOINFO > CTA_PROTOINFO_TCP > state, wscales, flags
    48,  0,   4,   128,
    44,  0,   1,   128,
    5,   0,   1,   0,
    8,   0,   0,   0,
    5,   0,   2,   0,
    0,   0,   0,   0,
    5,   0,   3,   0,
    0,   0,   0,   0,
    6,   0,   4,   0,
    39,  0,   0,   0,
    6,   0,   5,   0,
    32,  0,   0,   0,
    // CTA_COUNTERS_ORIG
    28,  0,   9,   128,
    12,  0,   1,   0,
    0,   0,   0,   0,
    0,   0,   0,   11,
    12,  0,   2,   0,
    0,   0,   0,   0,
    0,   0,   7,   122,
    // CTA_COUNTERS_REPLY
    28,  0,   10,  128,
    12,  0,   1,   0,
    0,   0,   0,   0,
    0,   0,   0,   10,
    12,  0,   2,   0,
    0,   0,   0,   0,
    0,   0,   7,   66,
    // CTA_ZONE
    8,   0,   18,  0,
    0,   100, 0,   0,
    // CTA_TIMESTAMP
    16,  0,   20,  128,
    12,  0,   1,   0,
    22,  134, 80,  175,
    134, 10,  182, 221,
};

// Appends attributes to a buffer; lengths and types in host byte order.
const MsgBuilder = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn init(family: u8) MsgBuilder {
        var b = MsgBuilder{};
        b.raw(&.{ family, 0, 0, 0 });
        return b;
    }

    fn raw(self: *MsgBuilder, data: []const u8) void {
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn attr(self: *MsgBuilder, attr_type: u16, data: []const u8) void {
        self.raw(&nl.uint16Attr(@intCast(4 + data.len)));
        self.raw(&nl.uint16Attr(attr_type));
        self.raw(data);
        const pad = nl.rtaAlign(data.len) - data.len;
        const zeros: [4]u8 = @splat(0);
        self.raw(zeros[0..pad]);
    }

    fn begin(self: *MsgBuilder, attr_type: u16) usize {
        const at = self.len;
        self.raw(&nl.uint16Attr(0));
        self.raw(&nl.uint16Attr(attr_type | nl.NLA_F_NESTED));
        return at;
    }

    fn end(self: *MsgBuilder, at: usize) void {
        const len = nl.uint16Attr(@intCast(self.len - at));
        @memcpy(self.buf[at..][0..2], &len);
    }

    fn bytes(self: *const MsgBuilder) []const u8 {
        return self.buf[0..self.len];
    }
};

// =============================================================================
// Constants
// =============================================================================

test "conntrack message types combine subsystem and operation" {
    try testing.expectEqual(@as(u16, 0x0100), ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_NEW));
    try testing.expectEqual(@as(u16, 0x0101), ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_GET));
    try testing.expectEqual(@as(u16, 0x0102), ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_DELETE));
    try testing.expectEqual(@as(u16, 0x0201), ct.msgType(.expect, ct.IPCTNL_MSG_CT_GET));
}

test "conntrack constants match the kernel headers" {
    try testing.expectEqual(@as(u16, 18), ct.CTA_ZONE);
    try testing.expectEqual(@as(u16, 20), ct.CTA_TIMESTAMP);
    try testing.expectEqual(@as(u16, 22), ct.CTA_LABELS);
    try testing.expectEqual(@as(u16, 27), ct.CTA_TIMESTAMP_EVENT);
    try testing.expectEqual(@as(u16, 3), ct.CTA_TUPLE_ZONE);
    try testing.expectEqual(@as(u16, 9), ct.CTA_PROTO_ICMPV6_CODE);
    try testing.expectEqual(@as(u32, 0x8000), ct.IPS_HW_OFFLOAD);
    try testing.expectEqual(@as(u32, 0x1000), ct.IPS_NAT_CLASH);
    try testing.expectEqual(@as(u32, 0x30), ct.IPS_NAT_MASK);
    try testing.expectEqual(@as(u32, 0x180), ct.IPS_NAT_DONE_MASK);
    try testing.expectEqual(@as(u8, 9), ct.TCP_CONNTRACK_SYN_SENT2);
    try testing.expectEqual(@as(u8, 8), ct.SCTP_CONNTRACK_HEARTBEAT_SENT);
}

// =============================================================================
// Request encoding
// =============================================================================

test "create request for an IPv4 flow is byte-exact" {
    if (native_endian != .little) return error.SkipZigTest;

    const flow = tcpFlowV4();
    var req = try buildFlow(nl.FAMILY_V4, &flow);

    try testing.expectEqual(@as(u16, 0x0100), req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK | nl.NLM_F_CREATE, req.hdr.flags);

    const expected = [_]u8{
        // nfgenmsg: AF_INET, version 0, res_id 0
        2,   0,   0,   0,
        // CTA_TUPLE_ORIG
        52,  0,   1,   128,
        20,  0,   1,   128,
        8,   0,   1,   0,
        234, 234, 234, 234,
        8,   0,   2,   0,
        123, 123, 123, 123,
        28,  0,   2,   128,
        5,   0,   1,   0,
        6,   0,   0,   0,
        6,   0,   2,   0,
        189, 1,   0,   0,
        6,   0,   3,   0,
        0,   53,  0,   0,
        // CTA_TUPLE_REPLY
        52,  0,   2,   128,
        20,  0,   1,   128,
        8,   0,   1,   0,
        123, 123, 123, 123,
        8,   0,   2,   0,
        234, 234, 234, 234,
        28,  0,   2,   128,
        5,   0,   1,   0,
        6,   0,   0,   0,
        6,   0,   2,   0,
        0,   53,  0,   0,
        6,   0,   3,   0,
        189, 1,   0,   0,
        // CTA_MARK
        8,   0,   8,   0,
        0,   0,   0,   5,
        // CTA_TIMEOUT
        8,   0,   7,   0,
        0,   0,   0,   10,
        // CTA_STATUS
        8,   0,   3,   0,
        0,   0,   0,   14,
        // CTA_LABELS
        20,  0,   22,  0,
        0,   0,   0,   0,
        3,   4,   61,  141,
        207, 170, 2,   0,
        0,   0,   0,   0,
        // CTA_PROTOINFO > CTA_PROTOINFO_TCP > CTA_PROTOINFO_TCP_STATE
        16,  0,   4,   128,
        12,  0,   1,   128,
        5,   0,   1,   0,
        3,   0,   0,   0,
    };
    try testing.expectEqualSlices(u8, &expected, payload(&req));
}

test "flow request header carries the family argument" {
    const flow = tcpFlowV4();
    // The header family is independent of the flow's own family.
    var req = try buildFlow(nl.FAMILY_ALL, &flow);
    const hdr = nl.bytesAsValue(nl.NfGenMsg, payload(&req));
    try testing.expectEqual(nl.FAMILY_ALL, hdr.family);
    try testing.expectEqual(ct.NFNETLINK_V0, hdr.version);
    try testing.expectEqual(@as(u16, 0), hdr.res_id);
    try testing.expect(findAttr(findAttr(requestAttrs(&req), ct.CTA_TUPLE_ORIG).?, ct.CTA_TUPLE_IP) != null);
}

test "flow request nests tuples and uses network byte order" {
    var flow = tcpFlowV4();
    flow.mark = 0x01020304;
    flow.timeout = 0x0a0b0c0d;
    flow.status = ct.IPS_HW_OFFLOAD | ct.IPS_CONFIRMED;
    flow.zone = 0x1234;

    var req = try buildFlow(nl.FAMILY_V4, &flow);
    const attrs = requestAttrs(&req);

    try testing.expect(isNested(attrs, ct.CTA_TUPLE_ORIG));
    try testing.expect(isNested(attrs, ct.CTA_TUPLE_REPLY));
    try testing.expect(isNested(attrs, ct.CTA_PROTOINFO));
    try testing.expect(!isNested(attrs, ct.CTA_MARK));

    const orig = findAttr(attrs, ct.CTA_TUPLE_ORIG).?;
    try testing.expect(isNested(orig, ct.CTA_TUPLE_IP));
    try testing.expect(isNested(orig, ct.CTA_TUPLE_PROTO));
    const orig_ip = findAttr(orig, ct.CTA_TUPLE_IP).?;
    try testing.expectEqualSlices(u8, &.{ 234, 234, 234, 234 }, findAttr(orig_ip, ct.CTA_IP_V4_SRC).?);
    try testing.expectEqualSlices(u8, &.{ 123, 123, 123, 123 }, findAttr(orig_ip, ct.CTA_IP_V4_DST).?);
    try testing.expect(findAttr(orig_ip, ct.CTA_IP_V6_SRC) == null);
    const orig_proto = findAttr(orig, ct.CTA_TUPLE_PROTO).?;
    try testing.expectEqualSlices(u8, &.{6}, findAttr(orig_proto, ct.CTA_PROTO_NUM).?);
    try testing.expectEqualSlices(u8, &.{ 0xbd, 0x01 }, findAttr(orig_proto, ct.CTA_PROTO_SRC_PORT).?);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x35 }, findAttr(orig_proto, ct.CTA_PROTO_DST_PORT).?);

    const reply = findAttr(attrs, ct.CTA_TUPLE_REPLY).?;
    const reply_ip = findAttr(reply, ct.CTA_TUPLE_IP).?;
    try testing.expectEqualSlices(u8, &.{ 123, 123, 123, 123 }, findAttr(reply_ip, ct.CTA_IP_V4_SRC).?);
    try testing.expectEqualSlices(u8, &.{ 234, 234, 234, 234 }, findAttr(reply_ip, ct.CTA_IP_V4_DST).?);
    const reply_proto = findAttr(reply, ct.CTA_TUPLE_PROTO).?;
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x35 }, findAttr(reply_proto, ct.CTA_PROTO_SRC_PORT).?);
    try testing.expectEqualSlices(u8, &.{ 0xbd, 0x01 }, findAttr(reply_proto, ct.CTA_PROTO_DST_PORT).?);

    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, findAttr(attrs, ct.CTA_MARK).?);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x0b, 0x0c, 0x0d }, findAttr(attrs, ct.CTA_TIMEOUT).?);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0x80, 0x08 }, findAttr(attrs, ct.CTA_STATUS).?);
    try testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, findAttr(attrs, ct.CTA_ZONE).?);
    try testing.expectEqualSlices(u8, &labels_fixture, findAttr(attrs, ct.CTA_LABELS).?);
}

test "flow request for IPv6 uses the IPv6 address attributes" {
    const flow = tcpFlowV6();
    var req = try buildFlow(nl.FAMILY_V6, &flow);
    try testing.expectEqual(nl.FAMILY_V6, payload(&req)[0]);

    const attrs = requestAttrs(&req);
    const orig_ip = findAttr(findAttr(attrs, ct.CTA_TUPLE_ORIG).?, ct.CTA_TUPLE_IP).?;
    try testing.expectEqualSlices(u8, ip("2001:db8::68").toBytes(), findAttr(orig_ip, ct.CTA_IP_V6_SRC).?);
    try testing.expectEqualSlices(u8, ip("2001:db9::32").toBytes(), findAttr(orig_ip, ct.CTA_IP_V6_DST).?);
    try testing.expect(findAttr(orig_ip, ct.CTA_IP_V4_SRC) == null);
    try testing.expect(findAttr(orig_ip, ct.CTA_IP_V4_DST) == null);

    const reply_ip = findAttr(findAttr(attrs, ct.CTA_TUPLE_REPLY).?, ct.CTA_TUPLE_IP).?;
    try testing.expectEqualSlices(u8, ip("2001:db9::32").toBytes(), findAttr(reply_ip, ct.CTA_IP_V6_SRC).?);
    try testing.expectEqualSlices(u8, ip("2001:db8::68").toBytes(), findAttr(reply_ip, ct.CTA_IP_V6_DST).?);
}

test "flow request omits unset optional attributes" {
    var flow = tcpFlowV4();
    flow.mark = 0;
    flow.timeout = 0;
    flow.status = 0;
    flow.labels = null;
    flow.proto_info = null;
    flow.zone = 0;

    var req = try buildFlow(nl.FAMILY_V4, &flow);
    const attrs = requestAttrs(&req);

    // Mark and timeout are always sent, even when zero.
    try testing.expectEqual(@as(usize, 4), countAttrs(attrs));
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, findAttr(attrs, ct.CTA_MARK).?);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, findAttr(attrs, ct.CTA_TIMEOUT).?);
    try testing.expect(findAttr(attrs, ct.CTA_STATUS) == null);
    try testing.expect(findAttr(attrs, ct.CTA_LABELS) == null);
    try testing.expect(findAttr(attrs, ct.CTA_PROTOINFO) == null);
    try testing.expect(findAttr(attrs, ct.CTA_ZONE) == null);
    try testing.expect(findAttr(findAttr(attrs, ct.CTA_TUPLE_ORIG).?, ct.CTA_TUPLE_ZONE) == null);
    try testing.expect(findAttr(findAttr(attrs, ct.CTA_TUPLE_REPLY).?, ct.CTA_TUPLE_ZONE) == null);
}

test "flow request sends all-zero labels to clear them" {
    var flow = tcpFlowV4();
    flow.labels = @splat(0);
    var req = try buildFlow(nl.FAMILY_V4, &flow);
    const zeros: [16]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &zeros, findAttr(requestAttrs(&req), ct.CTA_LABELS).?);
}

test "flow request encodes flow zone and per-direction zones separately" {
    var flow = tcpFlowV4();

    flow.forward.zone = 1234;
    var req = try buildFlow(nl.FAMILY_V4, &flow);
    var attrs = requestAttrs(&req);
    try testing.expect(findAttr(attrs, ct.CTA_ZONE) == null);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0xd2 }, findAttr(findAttr(attrs, ct.CTA_TUPLE_ORIG).?, ct.CTA_TUPLE_ZONE).?);
    try testing.expect(findAttr(findAttr(attrs, ct.CTA_TUPLE_REPLY).?, ct.CTA_TUPLE_ZONE) == null);

    flow.forward.zone = 0;
    flow.reverse.zone = 0xff01;
    req = try buildFlow(nl.FAMILY_V4, &flow);
    attrs = requestAttrs(&req);
    try testing.expect(findAttr(attrs, ct.CTA_ZONE) == null);
    try testing.expect(findAttr(findAttr(attrs, ct.CTA_TUPLE_ORIG).?, ct.CTA_TUPLE_ZONE) == null);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0x01 }, findAttr(findAttr(attrs, ct.CTA_TUPLE_REPLY).?, ct.CTA_TUPLE_ZONE).?);

    flow.reverse.zone = 0;
    flow.zone = 1;
    req = try buildFlow(nl.FAMILY_V4, &flow);
    attrs = requestAttrs(&req);
    try testing.expectEqualSlices(u8, &.{ 0, 1 }, findAttr(attrs, ct.CTA_ZONE).?);
    try testing.expect(findAttr(findAttr(attrs, ct.CTA_TUPLE_ORIG).?, ct.CTA_TUPLE_ZONE) == null);
}

test "flow request encodes TCP and SCTP protocol details" {
    var flow = tcpFlowV4();
    flow.proto_info = .{ .tcp = .{ .state = ct.TCP_CONNTRACK_SYN_SENT2 } };
    var req = try buildFlow(nl.FAMILY_V4, &flow);
    var info = findAttr(requestAttrs(&req), ct.CTA_PROTOINFO).?;
    try testing.expect(isNested(info, ct.CTA_PROTOINFO_TCP));
    try testing.expectEqual(@as(usize, 1), countAttrs(info));
    const tcp = findAttr(info, ct.CTA_PROTOINFO_TCP).?;
    try testing.expectEqualSlices(u8, &.{9}, findAttr(tcp, ct.CTA_PROTOINFO_TCP_STATE).?);

    flow.forward.protocol = ct.IPPROTO_SCTP;
    flow.reverse.protocol = ct.IPPROTO_SCTP;
    flow.proto_info = .{ .sctp = .{
        .state = ct.SCTP_CONNTRACK_ESTABLISHED,
        .vtag_original = 0x11223344,
        .vtag_reply = 0xaabbccdd,
    } };
    req = try buildFlow(nl.FAMILY_V4, &flow);
    info = findAttr(requestAttrs(&req), ct.CTA_PROTOINFO).?;
    try testing.expect(isNested(info, ct.CTA_PROTOINFO_SCTP));
    try testing.expect(findAttr(info, ct.CTA_PROTOINFO_TCP) == null);
    const sctp = findAttr(info, ct.CTA_PROTOINFO_SCTP).?;
    try testing.expectEqualSlices(u8, &.{4}, findAttr(sctp, ct.CTA_PROTOINFO_SCTP_STATE).?);
    try testing.expectEqualSlices(u8, &.{ 0x11, 0x22, 0x33, 0x44 }, findAttr(sctp, ct.CTA_PROTOINFO_SCTP_VTAG_ORIGINAL).?);
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb, 0xcc, 0xdd }, findAttr(sctp, ct.CTA_PROTOINFO_SCTP_VTAG_REPLY).?);
    const proto = findAttr(findAttr(requestAttrs(&req), ct.CTA_TUPLE_ORIG).?, ct.CTA_TUPLE_PROTO).?;
    try testing.expectEqualSlices(u8, &.{132}, findAttr(proto, ct.CTA_PROTO_NUM).?);
}

test "flow request rejects flows it cannot express" {
    var req = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_NEW), nl.NLM_F_ACK);

    var flow = tcpFlowV4();
    flow.proto_info = .{ .dccp = .{} };
    try testing.expectError(error.UnsupportedProtoInfo, ct.buildFlowRequest(&req, nl.FAMILY_V4, &flow));

    flow = tcpFlowV4();
    flow.forward.src_ip = null;
    try testing.expectError(error.InvalidFlow, ct.buildFlowRequest(&req, nl.FAMILY_V4, &flow));

    flow = tcpFlowV4();
    flow.reverse.dst_ip = null;
    try testing.expectError(error.InvalidFlow, ct.buildFlowRequest(&req, nl.FAMILY_V4, &flow));

    // Addresses of the other family.
    flow = tcpFlowV4();
    flow.family = nl.FAMILY_V6;
    try testing.expectError(error.InvalidFlow, ct.buildFlowRequest(&req, nl.FAMILY_V6, &flow));

    flow = tcpFlowV6();
    flow.forward.dst_ip = .{ .v4 = .{ 1, 2, 3, 4 } };
    try testing.expectError(error.InvalidFlow, ct.buildFlowRequest(&req, nl.FAMILY_V6, &flow));

    flow = tcpFlowV4();
    flow.family = nl.FAMILY_ALL;
    try testing.expectError(error.InvalidFlow, ct.buildFlowRequest(&req, nl.FAMILY_V4, &flow));

    // A rejected flow leaves nothing behind in the request.
    try testing.expectEqual(@as(u32, 0), req.data_len);
}

test "largest flow request fits the attribute buffer" {
    var flow = tcpFlowV6();
    flow.zone = 7;
    flow.forward.zone = 8;
    flow.reverse.zone = 9;
    flow.forward.protocol = ct.IPPROTO_SCTP;
    flow.reverse.protocol = ct.IPPROTO_SCTP;
    flow.proto_info = .{ .sctp = .{ .state = 1, .vtag_original = 2, .vtag_reply = 3 } };

    var req = try buildFlow(nl.FAMILY_V6, &flow);
    try testing.expectEqual(@as(u32, 4 + 252), req.data_len);
    try expectFlowsEqual(flow, ct.parseFlowMsg(payload(&req)).?);
}

test "dump request with and without a zone" {
    var req = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_GET), nl.NLM_F_DUMP);
    ct.buildDumpRequest(&req, nl.FAMILY_V6, null);
    try testing.expectEqualSlices(u8, &.{ nl.FAMILY_V6, 0, 0, 0 }, payload(&req));
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_DUMP, req.hdr.flags);

    req = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_GET), nl.NLM_F_DUMP);
    ct.buildDumpRequest(&req, nl.FAMILY_ALL, 1234);
    try testing.expectEqual(@as(u32, 12), req.data_len);
    try testing.expectEqual(nl.FAMILY_ALL, payload(&req)[0]);
    try testing.expectEqual(@as(usize, 1), countAttrs(requestAttrs(&req)));
    try testing.expectEqualSlices(u8, &.{ 0x04, 0xd2 }, findAttr(requestAttrs(&req), ct.CTA_ZONE).?);
    // The two bytes after the zone are padding and must be zero.
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, payload(&req)[10..12]);

    // Zone 0 is a real zone and is still sent.
    req = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_GET), nl.NLM_F_DUMP);
    ct.buildDumpRequest(&req, nl.FAMILY_ALL, 0);
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, findAttr(requestAttrs(&req), ct.CTA_ZONE).?);
}

test "flush request is a bare header" {
    var req = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_DELETE), nl.NLM_F_ACK);
    ct.buildFlushRequest(&req);
    try testing.expectEqualSlices(u8, &.{ nl.FAMILY_V4, 0, 0, 0 }, payload(&req));
}

test "delete request replays a dumped message under a fresh header" {
    var req = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_DELETE), nl.NLM_F_ACK);
    // The header is rebuilt with the dumped flow's family, not duplicated.
    try testing.expect(ct.buildDeleteFromDumpRequest(&req, &udp_fixture));
    try testing.expectEqual(udp_fixture.len, req.data_len);
    try testing.expectEqualSlices(u8, &.{ nl.FAMILY_V4, 0, 0, 0 }, payload(&req)[0..4]);
    try testing.expectEqualSlices(u8, udp_fixture[4..], requestAttrs(&req));
    // The flow id travels with the replay.
    try testing.expectEqualSlices(u8, &.{ 81, 172, 253, 151 }, findAttr(requestAttrs(&req), ct.CTA_ID).?);

    var empty = nl.NetlinkRequest.init(ct.msgType(.conntrack, ct.IPCTNL_MSG_CT_DELETE), nl.NLM_F_ACK);
    try testing.expect(!ct.buildDeleteFromDumpRequest(&empty, &.{ 2, 0 }));
    try testing.expectEqual(@as(u32, 0), empty.data_len);

    // A message larger than a request is refused instead of overflowing.
    const huge: [4097]u8 = @splat(0);
    try testing.expect(!ct.buildDeleteFromDumpRequest(&empty, &huge));
    try testing.expectEqual(@as(u32, 0), empty.data_len);

    // The reserved bytes of a dumped header are not carried over.
    var exact: [4096]u8 = @splat(0);
    exact[0..4].* = .{ nl.FAMILY_V6, 0, 0, 3 };
    try testing.expect(ct.buildDeleteFromDumpRequest(&empty, &exact));
    try testing.expectEqual(@as(u32, 4096), empty.data_len);
    try testing.expectEqualSlices(u8, &.{ nl.FAMILY_V6, 0, 0, 0 }, payload(&empty)[0..4]);
}

// =============================================================================
// Message decoding
// =============================================================================

test "parse upstream UDP fixture" {
    if (native_endian != .little) return error.SkipZigTest;

    const flow = ct.parseFlowMsg(&udp_fixture).?;
    try expectFlowsEqual(.{
        .family = nl.FAMILY_V4,
        .forward = .{
            .src_ip = .{ .v4 = .{ 192, 168, 0, 10 } },
            .dst_ip = .{ .v4 = .{ 192, 168, 0, 3 } },
            .src_port = 48385,
            .dst_port = 53,
            .protocol = 17,
            .packets = 1,
            .bytes = 55,
        },
        .reverse = .{
            .src_ip = .{ .v4 = .{ 192, 168, 0, 3 } },
            .dst_ip = .{ .v4 = .{ 192, 168, 0, 10 } },
            .src_port = 53,
            .dst_port = 48385,
            .protocol = 17,
            .packets = 1,
            .bytes = 71,
        },
        .mark = 5,
        .zone = 0,
        .status = 0x18a,
        .timeout = 32,
        .time_start = 0x1686508ee67f4aa6,
        .time_stop = 0,
        .labels = .{ 0, 0, 0, 0, 5, 0, 18, 172, 66, 2, 1, 0, 0, 0, 0, 0 },
        .proto_info = null,
    }, flow);

    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings(
        "udp\t17 src=192.168.0.10 dst=192.168.0.3 sport=48385 dport=53 packets=1 bytes=55 " ++
            "src=192.168.0.3 dst=192.168.0.10 sport=53 dport=48385 packets=1 bytes=71 [status=0b110001010] mark=0x5 labels=0x00000000050012ac4202010000000000 " ++
            "start=2021-06-07 13:41:30.39632247 +0000 UTC stop=1970-01-01 00:00:00 +0000 UTC timeout=32(sec)",
        try formatFlow(&buf, flow),
    );
}

test "parse upstream TCP fixture" {
    if (native_endian != .little) return error.SkipZigTest;

    const flow = ct.parseFlowMsg(&tcp_fixture).?;
    try expectFlowsEqual(.{
        .family = nl.FAMILY_V4,
        .forward = .{
            .src_ip = .{ .v4 = .{ 192, 168, 0, 10 } },
            .dst_ip = .{ .v4 = .{ 192, 168, 77, 73 } },
            .src_port = 42625,
            .dst_port = 3333,
            .protocol = 6,
            .packets = 11,
            .bytes = 1914,
        },
        .reverse = .{
            .src_ip = .{ .v4 = .{ 192, 168, 77, 73 } },
            .dst_ip = .{ .v4 = .{ 192, 168, 0, 10 } },
            .src_port = 3333,
            .dst_port = 42625,
            .protocol = 6,
            .packets = 10,
            .bytes = 1858,
        },
        .mark = 5,
        .zone = 100,
        .status = 0x18e,
        .timeout = 152,
        .time_start = 0x168650af860ab6dd,
        .labels = null,
        .proto_info = .{ .tcp = .{ .state = ct.TCP_CONNTRACK_CLOSE } },
    }, flow);
    try testing.expectEqualStrings("tcp", flow.proto_info.?.protocol());

    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings(
        "tcp\t6 src=192.168.0.10 dst=192.168.77.73 sport=42625 dport=3333 packets=11 bytes=1914 " ++
            "src=192.168.77.73 dst=192.168.0.10 sport=3333 dport=42625 packets=10 bytes=1858 [status=0b110001110, ASSURED] " ++
            "mark=0x5 zone=100 start=2021-06-07 13:43:50.511990493 +0000 UTC stop=1970-01-01 00:00:00 +0000 UTC timeout=152(sec)",
        try formatFlow(&buf, flow),
    );
}

test "parse rejects a message shorter than the header" {
    try testing.expect(ct.parseFlowMsg(&.{}) == null);
    try testing.expect(ct.parseFlowMsg(&.{ 2, 0, 0 }) == null);
}

test "parse of a bare header leaves every optional field absent" {
    const flow = ct.parseFlowMsg(&.{ nl.FAMILY_V6, 0, 0, 0 }).?;
    try expectFlowsEqual(.{ .family = nl.FAMILY_V6 }, flow);
    try testing.expect(flow.forward.src_ip == null);
    try testing.expect(flow.reverse.dst_ip == null);
    try testing.expect(flow.labels == null);
    try testing.expect(flow.proto_info == null);
}

test "parse tolerates truncated and undersized attributes" {
    // Cut the fixture at every length: no panic, and the header survives.
    var len: usize = 4;
    while (len <= udp_fixture.len) : (len += 1) {
        const flow = ct.parseFlowMsg(udp_fixture[0..len]).?;
        try testing.expectEqual(nl.FAMILY_V4, flow.family);
    }

    // Attributes whose payload is too short for their type are skipped.
    var b = MsgBuilder.init(nl.FAMILY_V4);
    b.attr(ct.CTA_MARK, &.{ 1, 2 });
    b.attr(ct.CTA_ZONE, &.{9});
    b.attr(ct.CTA_STATUS, &.{});
    const tuple = b.begin(ct.CTA_TUPLE_ORIG);
    const tuple_ip = b.begin(ct.CTA_TUPLE_IP);
    b.attr(ct.CTA_IP_V4_SRC, &.{ 1, 2, 3 });
    b.end(tuple_ip);
    const proto = b.begin(ct.CTA_TUPLE_PROTO);
    b.attr(ct.CTA_PROTO_NUM, &.{});
    b.attr(ct.CTA_PROTO_SRC_PORT, &.{1});
    b.end(proto);
    b.end(tuple);
    b.attr(ct.CTA_TIMEOUT, &.{ 0, 0, 0, 9 });
    try expectFlowsEqual(.{ .family = nl.FAMILY_V4, .timeout = 9 }, ct.parseFlowMsg(b.bytes()).?);
}

test "parse per-direction zones, stop timestamp and unknown attributes" {
    var b = MsgBuilder.init(nl.FAMILY_V4);

    const orig = b.begin(ct.CTA_TUPLE_ORIG);
    // The zone may come before the addresses.
    b.attr(ct.CTA_TUPLE_ZONE, &.{ 0x04, 0xd2 });
    var nest = b.begin(ct.CTA_TUPLE_IP);
    b.attr(ct.CTA_IP_V4_DST, &.{ 10, 0, 0, 2 });
    b.attr(ct.CTA_IP_V4_SRC, &.{ 10, 0, 0, 1 });
    b.end(nest);
    nest = b.begin(ct.CTA_TUPLE_PROTO);
    b.attr(ct.CTA_PROTO_NUM, &.{1});
    b.attr(ct.CTA_PROTO_ICMP_ID, &.{ 0, 7 });
    b.attr(ct.CTA_PROTO_ICMP_TYPE, &.{8});
    b.attr(ct.CTA_PROTO_ICMP_CODE, &.{0});
    b.end(nest);
    b.end(orig);

    const reply = b.begin(ct.CTA_TUPLE_REPLY);
    nest = b.begin(ct.CTA_TUPLE_IP);
    b.attr(ct.CTA_IP_V4_SRC, &.{ 10, 0, 0, 2 });
    b.attr(ct.CTA_IP_V4_DST, &.{ 10, 0, 0, 1 });
    b.end(nest);
    b.attr(ct.CTA_TUPLE_ZONE, &.{ 0x00, 0x05 });
    b.end(reply);

    b.attr(ct.CTA_HELP, "ftp\x00");
    b.attr(ct.CTA_ID, &.{ 1, 2, 3, 4 });
    b.attr(ct.CTA_USE, &.{ 0, 0, 0, 1 });

    nest = b.begin(ct.CTA_TIMESTAMP);
    b.attr(ct.CTA_TIMESTAMP_STOP, &.{ 0, 0, 0, 0, 0, 0, 0, 9 });
    b.attr(ct.CTA_TIMESTAMP_START, &.{ 0, 0, 0, 0, 0, 0, 0, 8 });
    b.end(nest);

    nest = b.begin(ct.CTA_COUNTERS_REPLY);
    b.attr(ct.CTA_COUNTERS_BYTES, &.{ 1, 0, 0, 0, 0, 0, 0, 2 });
    b.attr(ct.CTA_COUNTERS_PACKETS, &.{ 0, 0, 0, 0, 0, 0, 1, 0 });
    b.end(nest);

    const flow = ct.parseFlowMsg(b.bytes()).?;
    try expectFlowsEqual(.{
        .family = nl.FAMILY_V4,
        .forward = .{
            .src_ip = .{ .v4 = .{ 10, 0, 0, 1 } },
            .dst_ip = .{ .v4 = .{ 10, 0, 0, 2 } },
            .protocol = 1,
            .zone = 1234,
        },
        .reverse = .{
            .src_ip = .{ .v4 = .{ 10, 0, 0, 2 } },
            .dst_ip = .{ .v4 = .{ 10, 0, 0, 1 } },
            .zone = 5,
            .packets = 256,
            .bytes = 0x0100000000000002,
        },
        .time_start = 8,
        .time_stop = 9,
    }, flow);
    try testing.expectEqual(@as(u16, 1234), flow.zoneId());
}

test "zoneId prefers the flow zone, then the forward zone" {
    var flow = ct.ConntrackFlow{};
    try testing.expectEqual(@as(u16, 0), flow.zoneId());
    flow.reverse.zone = 3;
    try testing.expectEqual(@as(u16, 3), flow.zoneId());
    flow.forward.zone = 2;
    try testing.expectEqual(@as(u16, 2), flow.zoneId());
    flow.zone = 1;
    try testing.expectEqual(@as(u16, 1), flow.zoneId());
}

test "parse SCTP and DCCP protocol details" {
    var b = MsgBuilder.init(nl.FAMILY_V4);
    var outer = b.begin(ct.CTA_PROTOINFO);
    var inner = b.begin(ct.CTA_PROTOINFO_SCTP);
    b.attr(ct.CTA_PROTOINFO_SCTP_STATE, &.{ct.SCTP_CONNTRACK_COOKIE_WAIT});
    b.attr(ct.CTA_PROTOINFO_SCTP_VTAG_ORIGINAL, &.{ 1, 2, 3, 4 });
    b.attr(ct.CTA_PROTOINFO_SCTP_VTAG_REPLY, &.{ 5, 6, 7, 8 });
    b.end(inner);
    b.end(outer);
    var flow = ct.parseFlowMsg(b.bytes()).?;
    try testing.expectEqual(ct.ProtoInfo{ .sctp = .{
        .state = ct.SCTP_CONNTRACK_COOKIE_WAIT,
        .vtag_original = 0x01020304,
        .vtag_reply = 0x05060708,
    } }, flow.proto_info.?);
    try testing.expectEqualStrings("sctp", flow.proto_info.?.protocol());

    b = MsgBuilder.init(nl.FAMILY_V4);
    outer = b.begin(ct.CTA_PROTOINFO);
    inner = b.begin(ct.CTA_PROTOINFO_DCCP);
    b.attr(ct.CTA_PROTOINFO_DCCP_ROLE, &.{1});
    b.attr(ct.CTA_PROTOINFO_DCCP_STATE, &.{4});
    b.end(inner);
    b.end(outer);
    flow = ct.parseFlowMsg(b.bytes()).?;
    try testing.expectEqual(ct.ProtoInfo{ .dccp = .{ .state = 4 } }, flow.proto_info.?);
    try testing.expectEqualStrings("dccp", flow.proto_info.?.protocol());

    // An empty CTA_PROTOINFO, as the kernel sends for UDP, means no details.
    b = MsgBuilder.init(nl.FAMILY_V4);
    outer = b.begin(ct.CTA_PROTOINFO);
    b.end(outer);
    try testing.expect(ct.parseFlowMsg(b.bytes()).?.proto_info == null);
}

// The mask, class and flags of an expectation have the attribute numbers of a
// flow's status, counters and mark.
test "parse a message of the expect table" {
    const master = kernelTcpFlow(nl.FAMILY_V4, 40000);
    var expected = kernelTcpFlow(nl.FAMILY_V4, 0);
    expected.forward.dst_port = 50000;

    // Two flow requests provide the tuples, encoded as the kernel does.
    var master_req = nl.NetlinkRequest.init(0, 0);
    try ct.buildFlowRequest(&master_req, nl.FAMILY_V4, &master);
    var expected_req = nl.NetlinkRequest.init(0, 0);
    try ct.buildFlowRequest(&expected_req, nl.FAMILY_V4, &expected);
    const master_tuple = rawTuple(&master_req);
    const expected_tuple = rawTuple(&expected_req);

    var msg = nl.NetlinkRequest.init(0, 0);
    msg.addData(&.{ nl.FAMILY_V4, 0, 0, 0 });
    for ([_]struct { u16, []const u8 }{
        .{ ct.CTA_EXPECT_MASTER | nl.NLA_F_NESTED, master_tuple },
        .{ ct.CTA_EXPECT_TUPLE | nl.NLA_F_NESTED, expected_tuple },
        .{ ct.CTA_EXPECT_MASK | nl.NLA_F_NESTED, expected_tuple },
        .{ ct.CTA_EXPECT_TIMEOUT, &nl.uint32AttrBE(300) },
        .{ ct.CTA_EXPECT_ZONE, &(nl.uint16AttrBE(7) ++ [_]u8{ 0, 0 }) },
        .{ ct.CTA_EXPECT_FLAGS, &nl.uint32AttrBE(1) },
        .{ ct.CTA_EXPECT_CLASS, &nl.uint32AttrBE(2) },
    }) |a| {
        msg.addData(&(nl.uint16Attr(@intCast(4 + a[1].len)) ++ nl.uint16Attr(a[0])));
        msg.addData(a[1]);
    }

    const flow = ct.parseExpectMsg(msg.data_buf[0..msg.data_len]).?;
    try testing.expectEqual(ct.ConntrackFlow{
        .family = nl.FAMILY_V4,
        .forward = master.forward,
        .reverse = expected.forward,
        .timeout = 300,
        .zone = 7,
    }, flow);
    try testing.expect(ct.parseExpectMsg(&.{ 2, 0, 0 }) == null);
}

// The payload of the CTA_TUPLE_ORIG attribute of a flow request.
fn rawTuple(req: *const nl.NetlinkRequest) []const u8 {
    var iter = nl.parseAttrs(req.data_buf[4..req.data_len]);
    while (iter.next()) |attr| {
        if (attr.type_ == ct.CTA_TUPLE_ORIG) return attr.data;
    }
    unreachable;
}

test "parse short labels are zero-padded" {
    var b = MsgBuilder.init(nl.FAMILY_V4);
    b.attr(ct.CTA_LABELS, &.{ 1, 2, 3, 4 });
    const flow = ct.parseFlowMsg(b.bytes()).?;
    try testing.expectEqual([16]u8{ 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, flow.labels.?);
}

// Upstream TestConntrackFlowToNlData.
test "flows round-trip through build and parse" {
    const v4 = tcpFlowV4();
    var req = try buildFlow(nl.FAMILY_V4, &v4);
    try expectFlowsEqual(v4, ct.parseFlowMsg(payload(&req)).?);

    const v6 = tcpFlowV6();
    req = try buildFlow(nl.FAMILY_V6, &v6);
    try expectFlowsEqual(v6, ct.parseFlowMsg(payload(&req)).?);

    // Zoned UDP flow without labels, status or protocol details.
    var udp = tcpFlowV6();
    udp.forward.protocol = ct.IPPROTO_UDP;
    udp.reverse.protocol = ct.IPPROTO_UDP;
    udp.labels = null;
    udp.status = 0;
    udp.proto_info = null;
    udp.zone = 65535;
    udp.mark = 0xffffffff;
    udp.timeout = 0xfffffffe;
    req = try buildFlow(nl.FAMILY_V6, &udp);
    try expectFlowsEqual(udp, ct.parseFlowMsg(payload(&req)).?);

    var dir = tcpFlowV4();
    dir.forward.zone = 10;
    dir.reverse.zone = 20;
    dir.status = 0xffff;
    req = try buildFlow(nl.FAMILY_V4, &dir);
    try expectFlowsEqual(dir, ct.parseFlowMsg(payload(&req)).?);
}

// =============================================================================
// Formatting
// =============================================================================

test "format shows every status bit" {
    const Case = struct { status: u32, text: []const u8 };
    const cases = [_]Case{
        .{ .status = 0, .text = "[UNREPLIED] src=1.1.1.1 dst=2.2.2.2 sport=0 dport=0 packets=0 bytes=0 [status=0b0] " },
        .{ .status = ct.IPS_EXPECTED, .text = "[status=0b1] " },
        .{ .status = ct.IPS_SEEN_REPLY, .text = "[status=0b10] " },
        .{ .status = ct.IPS_ASSURED, .text = "[status=0b100, ASSURED] " },
        .{ .status = ct.IPS_CONFIRMED, .text = "[status=0b1000] " },
        .{ .status = ct.IPS_SRC_NAT, .text = "[status=0b10000] " },
        .{ .status = ct.IPS_DST_NAT, .text = "[status=0b100000] " },
        .{ .status = ct.IPS_SEQ_ADJUST, .text = "[status=0b1000000] " },
        .{ .status = ct.IPS_SRC_NAT_DONE, .text = "[status=0b10000000] " },
        .{ .status = ct.IPS_DST_NAT_DONE, .text = "[status=0b100000000] " },
        .{ .status = ct.IPS_DYING, .text = "[status=0b1000000000] " },
        .{ .status = ct.IPS_FIXED_TIMEOUT, .text = "[status=0b10000000000] " },
        .{ .status = ct.IPS_TEMPLATE, .text = "[status=0b100000000000] " },
        .{ .status = ct.IPS_NAT_CLASH, .text = "[status=0b1000000000000] " },
        .{ .status = ct.IPS_HELPER, .text = "[status=0b10000000000000] " },
        .{ .status = ct.IPS_OFFLOAD, .text = "[status=0b100000000000000, OFFLOAD] " },
        .{ .status = ct.IPS_HW_OFFLOAD, .text = "[status=0b1000000000000000, HW_OFFLOAD] " },
        // Only the strongest annotation is shown.
        .{ .status = ct.IPS_OFFLOAD | ct.IPS_ASSURED, .text = "[status=0b100000000000100, OFFLOAD] " },
        .{ .status = ct.IPS_HW_OFFLOAD | ct.IPS_OFFLOAD | ct.IPS_ASSURED, .text = "[status=0b1100000000000100, HW_OFFLOAD] " },
        .{ .status = 0xffff, .text = "[status=0b1111111111111111, HW_OFFLOAD] " },
    };

    for (cases) |case| {
        const flow = ct.ConntrackFlow{
            .forward = .{ .src_ip = .{ .v4 = .{ 2, 2, 2, 2 } }, .dst_ip = .{ .v4 = .{ 1, 1, 1, 1 } } },
            .reverse = .{ .src_ip = .{ .v4 = .{ 1, 1, 1, 1 } }, .dst_ip = .{ .v4 = .{ 2, 2, 2, 2 } } },
            .status = case.status,
        };
        var buf: [512]u8 = undefined;
        const text = try formatFlow(&buf, flow);
        try testing.expect(std.mem.indexOf(u8, text, case.text) != null);
        // "[UNREPLIED]" appears exactly when no reply was seen.
        const unreplied = std.mem.indexOf(u8, text, "[UNREPLIED] ") != null;
        try testing.expectEqual(case.status & ct.IPS_SEEN_REPLY == 0, unreplied);
    }
}

test "format of an unreplied IPv6 flow with labels and zone" {
    const flow = ct.ConntrackFlow{
        .family = nl.FAMILY_V6,
        .forward = .{
            .src_ip = ip("2001:db8::68"),
            .dst_ip = ip("::1"),
            .src_port = 1,
            .dst_port = 65535,
            .protocol = ct.IPPROTO_SCTP,
            .packets = 18446744073709551615,
            .bytes = 2,
        },
        .reverse = .{
            .src_ip = ip("fe80:0:0:1::"),
            .dst_ip = ip("::ffff:10.1.2.3"),
        },
        .mark = 0xdeadbeef,
        .zone = 65535,
        .labels = .{ 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a },
        // Go's zero fraction trimming: .120000000 prints as .12
        .time_start = 1_000_000_000 * 951_782_400 + 120_000_000,
        .time_stop = 1_000_000_000 * 1_709_251_199,
        .timeout = 0xffffffff,
    };
    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings(
        "\t132 src=2001:db8::68 dst=::1 sport=1 dport=65535 packets=18446744073709551615 bytes=2 [UNREPLIED] " ++
            "src=fe80:0:0:1:: dst=10.1.2.3 sport=0 dport=0 packets=0 bytes=0 [status=0b0] mark=0xdeadbeef " ++
            "labels=0xff00000000000000000000000000000a zone=65535 " ++
            "start=2000-02-29 00:00:00.12 +0000 UTC stop=2024-02-29 23:59:59 +0000 UTC timeout=-1(sec)",
        try formatFlow(&buf, flow),
    );
}

test "format of IPv6 addresses and missing addresses" {
    const Case = struct { addr: ?nl.Address, text: []const u8 };
    const cases = [_]Case{
        .{ .addr = null, .text = "src=<nil> " },
        .{ .addr = ip("::"), .text = "src=:: " },
        .{ .addr = ip("1::"), .text = "src=1:: " },
        .{ .addr = ip("1:2:3:4:5:6:7:8"), .text = "src=1:2:3:4:5:6:7:8 " },
        // A single zero group is not collapsed.
        .{ .addr = ip("1:0:3:4:5:6:7:8"), .text = "src=1:0:3:4:5:6:7:8 " },
        // The first of two equally long runs is collapsed.
        .{ .addr = ip("1:0:0:4:5:0:0:8"), .text = "src=1::4:5:0:0:8 " },
        // The longest run wins.
        .{ .addr = ip("1:0:0:4:0:0:0:8"), .text = "src=1:0:0:4::8 " },
        .{ .addr = ip("0:0:0:0:0:0:0:1"), .text = "src=::1 " },
        .{ .addr = ip("abcd:ef01:0:0:0:0:0:0"), .text = "src=abcd:ef01:: " },
        .{ .addr = .{ .v4 = .{ 255, 0, 10, 1 } }, .text = "src=255.0.10.1 " },
    };
    for (cases) |case| {
        const flow = ct.ConntrackFlow{ .forward = .{ .src_ip = case.addr } };
        var buf: [512]u8 = undefined;
        const text = try formatFlow(&buf, flow);
        try testing.expect(std.mem.indexOf(u8, text, case.text) != null);
    }
}

test "format omits labels and zone when absent" {
    var buf: [512]u8 = undefined;
    const text = try formatFlow(&buf, .{});
    try testing.expect(std.mem.indexOf(u8, text, "labels=") == null);
    try testing.expect(std.mem.indexOf(u8, text, "zone=") == null);
    try testing.expect(std.mem.endsWith(u8, text, "mark=0x0 start=1970-01-01 00:00:00 +0000 UTC stop=1970-01-01 00:00:00 +0000 UTC timeout=0(sec)"));

    // Per-direction zones are not printed, as upstream.
    const dir = try formatFlow(&buf, .{ .forward = .{ .zone = 4 } });
    try testing.expect(std.mem.indexOf(u8, dir, "zone=") == null);
}

test "format timestamps across month and year boundaries" {
    const Case = struct { ns: u64, text: []const u8 };
    const cases = [_]Case{
        .{ .ns = 1, .text = "start=1970-01-01 00:00:00.000000001 +0000 UTC" },
        .{ .ns = 999_999_999, .text = "start=1970-01-01 00:00:00.999999999 +0000 UTC" },
        .{ .ns = 86_399 * 1_000_000_000, .text = "start=1970-01-01 23:59:59 +0000 UTC" },
        .{ .ns = 86_400 * 1_000_000_000, .text = "start=1970-01-02 00:00:00 +0000 UTC" },
        .{ .ns = 1_000_000_000 * 1_563_845_181 + 557_800_506, .text = "start=2019-07-23 01:26:21.557800506 +0000 UTC" },
        .{ .ns = 1_000_000_000 * 1_609_459_199, .text = "start=2020-12-31 23:59:59 +0000 UTC" },
        .{ .ns = 1_000_000_000 * 1_609_459_200 + 500_000_000, .text = "start=2021-01-01 00:00:00.5 +0000 UTC" },
        .{ .ns = 1_000_000_000 * 4_107_542_400, .text = "start=2100-03-01 00:00:00 +0000 UTC" },
    };
    for (cases) |case| {
        var buf: [512]u8 = undefined;
        const text = try formatFlow(&buf, .{ .time_start = case.ns });
        try testing.expect(std.mem.indexOf(u8, text, case.text) != null);
    }
}

// =============================================================================
// Filter
// =============================================================================

// The three flows of upstream TestConntrackFilter.
fn filterFlows() [3]ct.ConntrackFlow {
    return .{
        .{
            .family = nl.FAMILY_V4,
            .forward = .{ .src_ip = ip("10.0.0.1"), .dst_ip = ip("20.0.0.1"), .src_port = 1000, .dst_port = 2000, .protocol = 17 },
            .reverse = .{ .src_ip = ip("20.0.0.1"), .dst_ip = ip("192.168.1.1"), .src_port = 2000, .dst_port = 1000, .protocol = 17 },
        },
        .{
            .family = nl.FAMILY_V4,
            .forward = .{ .src_ip = ip("10.0.0.2"), .dst_ip = ip("20.0.0.2"), .src_port = 5000, .dst_port = 6000, .protocol = 6 },
            .reverse = .{ .src_ip = ip("20.0.0.2"), .dst_ip = ip("192.168.1.1"), .src_port = 6000, .dst_port = 5000, .protocol = 6 },
            .status = ct.IPS_SRC_NAT_DONE | ct.IPS_CONFIRMED | ct.IPS_ASSURED | ct.IPS_SEEN_REPLY,
            .labels = labels_fixture,
            .zone = 200,
        },
        .{
            .family = nl.FAMILY_V6,
            .forward = .{
                .src_ip = ip("eeee:eeee:eeee:eeee:eeee:eeee:eeee:eeee"),
                .dst_ip = ip("dddd:dddd:dddd:dddd:dddd:dddd:dddd:dddd"),
                .src_port = 1000,
                .dst_port = 2000,
                .protocol = 132,
            },
            .reverse = .{
                .src_ip = ip("dddd:dddd:dddd:dddd:dddd:dddd:dddd:dddd"),
                .dst_ip = ip("eeee:eeee:eeee:eeee:eeee:eeee:eeee:eeee"),
                .src_port = 2000,
                .dst_port = 1000,
                .protocol = 132,
            },
            .zone = 200,
        },
    };
}

const Matches = struct { v4: usize = 0, v6: usize = 0 };

fn applyFilter(filter: *const ct.ConntrackFilter) Matches {
    var m = Matches{};
    for (&filterFlows()) |*flow| {
        if (!filter.matchConntrackFlow(flow)) continue;
        if (flow.family == nl.FAMILY_V4) m.v4 += 1 else m.v6 += 1;
    }
    return m;
}

fn expectMatches(v4: usize, v6: usize, filter: ct.ConntrackFilter) !void {
    const m = applyFilter(&filter);
    try testing.expectEqual(v4, m.v4);
    try testing.expectEqual(v6, m.v6);
}

test "filter: empty filter matches nothing" {
    try expectMatches(0, 0, .{});
    // An empty label list is no criterion either.
    try expectMatches(0, 0, .{ .match_labels = &.{} });
    try expectMatches(0, 0, .{ .unmatch_labels = &.{} });
    try expectMatches(1, 0, .{ .match_labels = &.{}, .protocol = 6 });
}

test "filter: add methods reject duplicates and invalid types" {
    var filter = ct.ConntrackFilter{};
    try filter.addIP(.orig_src_ip, ip("10.0.0.1"));
    try testing.expectError(error.FilterAttributeAlreadyPresent, filter.addIP(.orig_src_ip, ip("10.0.0.1")));
    try filter.addIP(.orig_dst_ip, ip("10.0.0.1"));
    try testing.expectError(error.InvalidFilterType, filter.addIP(.orig_src_port, ip("10.0.0.1")));
    try filter.addProtocol(6);
    try testing.expectError(error.FilterAttributeAlreadyPresent, filter.addProtocol(17));
    try filter.addPort(.orig_src_port, 80);
    try testing.expectError(error.FilterAttributeAlreadyPresent, filter.addPort(.orig_src_port, 80));
    try testing.expectError(error.InvalidFilterType, filter.addPort(.orig_src_ip, 80));
    try filter.addZone(0);
    try testing.expectError(error.FilterAttributeAlreadyPresent, filter.addZone(1));
    try filter.addLabels(.match_labels, &.{&.{1}});
    try testing.expectError(error.FilterAttributeAlreadyPresent, filter.addLabels(.match_labels, &.{&.{1}}));
    try testing.expectError(error.EmptyLabels, filter.addLabels(.unmatch_labels, &.{}));
    try testing.expectError(error.InvalidFilterType, filter.addLabels(.match_status, &.{&.{1}}));
    try testing.expectError(error.InvalidFilterType, filter.addStatus(.match_labels, 1));

    // Status bits accumulate.
    try filter.addStatus(.match_status, ct.IPS_ASSURED);
    try filter.addStatus(.match_status, ct.IPS_CONFIRMED);
    try filter.addStatus(.unmatch_status, ct.IPS_DYING);
    try testing.expectEqual(ct.IPS_ASSURED | ct.IPS_CONFIRMED, filter.status);
    try testing.expectEqual(ct.IPS_DYING, filter.unstatus);

    // A port filter needs a protocol that has ports.
    var no_proto = ct.ConntrackFilter{};
    try testing.expectError(error.ProtocolRequired, no_proto.addPort(.orig_src_port, 80));
    var gre = ct.ConntrackFilter{};
    try gre.addProtocol(47);
    try testing.expectError(error.ProtocolRequired, gre.addPort(.orig_src_port, 80));
    for ([_]u8{ 6, 17, 33, 132, 136 }) |proto| {
        var f = ct.ConntrackFilter{};
        try f.addProtocol(proto);
        try f.addPort(.orig_dst_port, 80);
        try testing.expectEqual(@as(?u16, 80), f.orig_dst_port);
    }
}

test "filter: status" {
    try expectMatches(1, 0, .{ .status = ct.IPS_ASSURED });
    try expectMatches(1, 1, .{ .unstatus = ct.IPS_ASSURED });
    // Every wanted bit must be set.
    try expectMatches(1, 0, .{ .status = ct.IPS_ASSURED | ct.IPS_CONFIRMED });
    try expectMatches(0, 0, .{ .status = ct.IPS_ASSURED | ct.IPS_DYING });
    // Any unwanted bit excludes the flow.
    try expectMatches(1, 1, .{ .unstatus = ct.IPS_DYING | ct.IPS_SEEN_REPLY });
    try expectMatches(2, 1, .{ .unstatus = ct.IPS_DYING });
    try expectMatches(0, 0, .{ .status = ct.IPS_ASSURED, .unstatus = ct.IPS_CONFIRMED });
}

test "filter: protocol" {
    try expectMatches(1, 0, .{ .protocol = 6 });
    try expectMatches(1, 0, .{ .protocol = 17 });
    try expectMatches(0, 1, .{ .protocol = 132 });
    try expectMatches(0, 0, .{ .protocol = 1 });
}

test "filter: single addresses" {
    try expectMatches(1, 0, .{ .orig_src_ip = types.newIPNet(ip("10.0.0.1")) });
    try expectMatches(0, 1, .{ .orig_src_ip = types.newIPNet(ip("eeee:eeee:eeee:eeee:eeee:eeee:eeee:eeee")) });
    try expectMatches(0, 0, .{ .orig_src_ip = types.newIPNet(ip("10.0.0.3")) });

    try expectMatches(1, 0, .{ .orig_dst_ip = types.newIPNet(ip("20.0.0.1")) });
    try expectMatches(0, 1, .{ .orig_dst_ip = types.newIPNet(ip("dddd:dddd:dddd:dddd:dddd:dddd:dddd:dddd")) });
    try expectMatches(0, 0, .{ .orig_dst_ip = types.newIPNet(ip("10.0.0.1")) });

    try expectMatches(1, 0, .{ .reply_src_ip = types.newIPNet(ip("20.0.0.1")) });
    try expectMatches(0, 1, .{ .reply_src_ip = types.newIPNet(ip("dddd:dddd:dddd:dddd:dddd:dddd:dddd:dddd")) });
    try expectMatches(0, 0, .{ .reply_src_ip = types.newIPNet(ip("192.168.1.1")) });

    try expectMatches(2, 0, .{ .reply_dst_ip = types.newIPNet(ip("192.168.1.1")) });
    try expectMatches(0, 0, .{ .reply_dst_ip = types.newIPNet(ip("dddd:dddd:dddd:dddd:dddd:dddd:dddd:dddd")) });

    // Either end of the reply direction.
    try expectMatches(2, 0, .{ .reply_any_ip = types.newIPNet(ip("192.168.1.1")) });
    try expectMatches(1, 0, .{ .reply_any_ip = types.newIPNet(ip("20.0.0.2")) });
    try expectMatches(0, 1, .{ .reply_any_ip = types.newIPNet(ip("eeee:eeee:eeee:eeee:eeee:eeee:eeee:eeee")) });
    try expectMatches(0, 0, .{ .reply_any_ip = types.newIPNet(ip("10.0.0.1")) });

    // All set criteria must hold together.
    try expectMatches(1, 0, .{
        .orig_src_ip = types.newIPNet(ip("10.0.0.2")),
        .reply_dst_ip = types.newIPNet(ip("192.168.1.1")),
    });
    try expectMatches(0, 0, .{
        .orig_src_ip = types.newIPNet(ip("10.0.0.2")),
        .orig_dst_ip = types.newIPNet(ip("20.0.0.1")),
    });
}

test "filter: networks" {
    try expectMatches(2, 0, .{ .orig_src_ip = cidr("10.0.0.0/12") });
    try expectMatches(0, 1, .{ .orig_src_ip = cidr("eeee:eeee:eeee:eeee::/64") });
    try expectMatches(2, 0, .{ .orig_dst_ip = cidr("20.0.0.0/12") });
    try expectMatches(0, 1, .{ .orig_dst_ip = cidr("dddd:dddd:dddd:dddd::/64") });
    try expectMatches(2, 0, .{ .reply_src_ip = cidr("20.0.0.0/12") });
    try expectMatches(0, 1, .{ .reply_src_ip = cidr("dddd:dddd:dddd:dddd::/64") });
    try expectMatches(2, 0, .{ .reply_dst_ip = cidr("192.168.0.0/12") });
    try expectMatches(0, 0, .{ .reply_dst_ip = cidr("dddd:dddd:dddd:dddd::/64") });
    try expectMatches(2, 0, .{ .reply_any_ip = cidr("192.168.0.0/12") });
    try expectMatches(0, 1, .{ .reply_any_ip = cidr("eeee:eeee:eeee:eeee::/64") });
}

test "filter: network prefix boundaries" {
    const Case = struct { net: []const u8, addr: []const u8, want: bool };
    const cases = [_]Case{
        .{ .net = "10.0.0.0/8", .addr = "10.255.255.255", .want = true },
        .{ .net = "10.0.0.0/8", .addr = "11.0.0.0", .want = false },
        .{ .net = "10.0.0.0/8", .addr = "9.255.255.255", .want = false },
        .{ .net = "192.168.1.128/25", .addr = "192.168.1.128", .want = true },
        .{ .net = "192.168.1.128/25", .addr = "192.168.1.255", .want = true },
        .{ .net = "192.168.1.128/25", .addr = "192.168.1.127", .want = false },
        .{ .net = "192.168.1.128/25", .addr = "192.168.2.128", .want = false },
        .{ .net = "10.1.2.4/30", .addr = "10.1.2.7", .want = true },
        .{ .net = "10.1.2.4/30", .addr = "10.1.2.8", .want = false },
        .{ .net = "10.1.2.4/30", .addr = "10.1.2.3", .want = false },
        .{ .net = "10.1.2.4/31", .addr = "10.1.2.5", .want = true },
        .{ .net = "10.1.2.4/31", .addr = "10.1.2.6", .want = false },
        .{ .net = "10.1.2.4/32", .addr = "10.1.2.4", .want = true },
        .{ .net = "10.1.2.4/32", .addr = "10.1.2.5", .want = false },
        .{ .net = "0.0.0.0/0", .addr = "255.255.255.255", .want = true },
        .{ .net = "0.0.0.0/1", .addr = "127.255.255.255", .want = true },
        .{ .net = "0.0.0.0/1", .addr = "128.0.0.0", .want = false },
        // Host bits of the network address are ignored.
        .{ .net = "10.1.2.77/24", .addr = "10.1.2.1", .want = true },
        .{ .net = "2001:db8::/32", .addr = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", .want = true },
        .{ .net = "2001:db8::/32", .addr = "2001:db9::", .want = false },
        .{ .net = "2001:db8::/33", .addr = "2001:db8:7fff::", .want = true },
        .{ .net = "2001:db8::/33", .addr = "2001:db8:8000::", .want = false },
        .{ .net = "2001:db8::1/128", .addr = "2001:db8::1", .want = true },
        .{ .net = "2001:db8::1/128", .addr = "2001:db8::2", .want = false },
        .{ .net = "2001:db8::/127", .addr = "2001:db8::1", .want = true },
        .{ .net = "::/0", .addr = "ffff::1", .want = true },
        // Families do not mix, except through the v4-mapped form.
        .{ .net = "::/0", .addr = "10.0.0.1", .want = false },
        .{ .net = "0.0.0.0/0", .addr = "2001:db8::1", .want = false },
        .{ .net = "10.0.0.0/8", .addr = "::ffff:10.2.3.4", .want = true },
        .{ .net = "10.0.0.0/8", .addr = "::ffff:11.2.3.4", .want = false },
        .{ .net = "::ffff:10.0.0.0/104", .addr = "10.2.3.4", .want = true },
        .{ .net = "::ffff:10.0.0.0/104", .addr = "11.2.3.4", .want = false },
    };
    for (cases) |case| {
        const filter = ct.ConntrackFilter{ .orig_src_ip = cidr(case.net) };
        const flow = ct.ConntrackFlow{ .forward = .{ .src_ip = ip(case.addr) } };
        testing.expectEqual(case.want, filter.matchConntrackFlow(&flow)) catch |err| {
            std.debug.print("net {s} addr {s}\n", .{ case.net, case.addr });
            return err;
        };
    }

    // A prefix longer than the address means the whole address.
    const long = ct.ConntrackFilter{ .orig_src_ip = .{ .ip = ip("10.0.0.1"), .prefix_len = 200 } };
    try testing.expect(long.matchConntrackFlow(&.{ .forward = .{ .src_ip = ip("10.0.0.1") } }));
    try testing.expect(!long.matchConntrackFlow(&.{ .forward = .{ .src_ip = ip("10.0.0.0") } }));

    // A flow without the address never matches an address criterion.
    const any = ct.ConntrackFilter{ .orig_src_ip = cidr("0.0.0.0/0") };
    try testing.expect(!any.matchConntrackFlow(&.{}));
}

test "filter: ports" {
    try expectMatches(1, 0, .{ .protocol = 6, .orig_src_port = 5000 });
    try expectMatches(0, 1, .{ .protocol = 132, .orig_src_port = 1000 });
    try expectMatches(1, 0, .{ .protocol = 6, .orig_dst_port = 6000 });
    try expectMatches(0, 1, .{ .protocol = 132, .orig_dst_port = 2000 });
    try expectMatches(0, 0, .{ .protocol = 6, .orig_src_port = 5001 });
    try expectMatches(0, 0, .{ .protocol = 6, .orig_dst_port = 5000 });
    // Ports alone span protocols.
    try expectMatches(1, 1, .{ .orig_src_port = 1000 });
    try expectMatches(1, 1, .{ .orig_dst_port = 2000 });
    try expectMatches(1, 1, .{ .orig_src_port = 1000, .orig_dst_port = 2000 });
    try expectMatches(0, 0, .{ .orig_src_port = 1000, .orig_dst_port = 6000 });
    // The reply direction's ports are not consulted.
    try expectMatches(0, 0, .{ .orig_src_port = 6000 });
}

test "filter: labels" {
    const present = [_][]const u8{&.{ 3, 4, 61, 141, 207, 170 }};
    const present_two = [_][]const u8{ &.{ 3, 4 }, &.{ 207, 170, 2 } };
    const absent = [_][]const u8{&.{ 9, 9 }};
    const mixed = [_][]const u8{ &.{ 3, 4 }, &.{ 9, 9 } };
    const whole = [_][]const u8{&labels_fixture};

    // Only the labelled flow can match either kind of label criterion.
    try expectMatches(1, 0, .{ .match_labels = &present });
    try expectMatches(1, 0, .{ .match_labels = &present_two });
    try expectMatches(1, 0, .{ .match_labels = &whole });
    try expectMatches(0, 0, .{ .match_labels = &absent });
    try expectMatches(0, 0, .{ .match_labels = &mixed });

    try expectMatches(0, 0, .{ .unmatch_labels = &present });
    try expectMatches(1, 0, .{ .unmatch_labels = &absent });
    try expectMatches(0, 0, .{ .unmatch_labels = &mixed });

    try expectMatches(1, 0, .{ .match_labels = &present, .unmatch_labels = &absent });
    try expectMatches(0, 0, .{ .match_labels = &present, .unmatch_labels = &present_two });
}

test "filter: zone" {
    try expectMatches(1, 1, .{ .zone = 200 });
    try expectMatches(1, 0, .{ .zone = 0 });
    try expectMatches(0, 0, .{ .zone = 201 });
    try expectMatches(1, 0, .{ .zone = 200, .protocol = 6 });

    // Per-direction zones are not what the zone criterion looks at.
    const filter = ct.ConntrackFilter{ .zone = 7 };
    try testing.expect(!filter.matchConntrackFlow(&.{ .forward = .{ .zone = 7 } }));
    try testing.expect(filter.matchConntrackFlow(&.{ .zone = 7 }));
}

// =============================================================================
// Integration tests (root only)
// =============================================================================

const CLONE_NEWNET: u32 = 0x40000000;

// Opens a netfilter socket inside a fresh network namespace and switches the
// thread back, so the tests never touch the host's conntrack table. The
// namespace lives as long as the socket. Skips the test when namespaces or
// conntrack are unavailable.
fn openIsolatedConntrack() !nl.NetlinkSocket {
    const orig_rc = linux.open("/proc/thread-self/ns/net", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(orig_rc) != .SUCCESS) return error.SkipZigTest;
    const orig_ns: linux.fd_t = @intCast(orig_rc);
    defer _ = linux.close(orig_ns);

    if (linux.errno(linux.unshare(CLONE_NEWNET)) != .SUCCESS) return error.SkipZigTest;
    const opened = nl.NetlinkSocket.open(nl.NETLINK_NETFILTER);
    if (linux.errno(linux.setns(orig_ns, CLONE_NEWNET)) != .SUCCESS) return error.NamespaceRestoreFailed;

    var sock = opened catch return error.SkipZigTest;
    errdefer sock.close();

    // The first request fails if the kernel lacks nf_conntrack_netlink.
    const flows = ct.conntrackTableList(&sock, .conntrack, nl.FAMILY_ALL, testing.allocator) catch return error.SkipZigTest;
    defer testing.allocator.free(flows);
    try testing.expectEqual(@as(usize, 0), flows.len);
    return sock;
}

fn kernelTcpFlow(family: u8, src_port: u16) ct.ConntrackFlow {
    var flow: ct.ConntrackFlow = if (family == nl.FAMILY_V6) tcpFlowV6() else tcpFlowV4();
    flow.forward.src_port = src_port;
    flow.reverse.dst_port = src_port;
    // No point checking the timeout back, but it must outlive the test.
    flow.timeout = 100;
    flow.status = ct.IPS_CONFIRMED;
    flow.mark = 12;
    flow.labels = null;
    flow.proto_info = .{ .tcp = .{ .state = ct.TCP_CONNTRACK_SYN_SENT2 } };
    return flow;
}

fn kernelUdpFlow(src_port: u16, dst: [4]u8, dst_port: u16) ct.ConntrackFlow {
    return .{
        .family = nl.FAMILY_V4,
        .forward = .{
            .src_ip = .{ .v4 = .{ 127, 0, 0, 1 } },
            .dst_ip = .{ .v4 = dst },
            .src_port = src_port,
            .dst_port = dst_port,
            .protocol = ct.IPPROTO_UDP,
        },
        .reverse = .{
            .src_ip = .{ .v4 = dst },
            .dst_ip = .{ .v4 = .{ 127, 0, 0, 1 } },
            .src_port = dst_port,
            .dst_port = src_port,
            .protocol = ct.IPPROTO_UDP,
        },
        .timeout = 100,
    };
}

// A filter selecting exactly the given flow, as upstream's tests build it.
fn exactFilter(flow: *const ct.ConntrackFlow) ct.ConntrackFilter {
    return .{
        .orig_src_ip = types.newIPNet(flow.forward.src_ip.?),
        .orig_dst_ip = types.newIPNet(flow.forward.dst_ip.?),
        .reply_src_ip = types.newIPNet(flow.reverse.src_ip.?),
        .reply_dst_ip = types.newIPNet(flow.reverse.dst_ip.?),
        .orig_src_port = flow.forward.src_port,
        .orig_dst_port = flow.forward.dst_port,
        .protocol = flow.forward.protocol,
    };
}

fn findFlow(sock: *nl.NetlinkSocket, family: u8, filter: *const ct.ConntrackFilter) !?ct.ConntrackFlow {
    const flows = try ct.conntrackTableList(sock, .conntrack, family, testing.allocator);
    defer testing.allocator.free(flows);
    for (flows) |*flow| {
        if (filter.matchConntrackFlow(flow)) return flow.*;
    }
    return null;
}

// What upstream's checkFlowsEqual compares: the timeout and the timestamps
// differ between reads, and only the kind of protocol details is compared.
fn expectKernelFlow(want: ct.ConntrackFlow, got: ct.ConntrackFlow) !void {
    try testing.expectEqual(want.family, got.family);
    try testing.expectEqual(want.status, got.status);
    try testing.expectEqual(want.mark, got.mark);
    try testing.expectEqual(want.zone, got.zone);
    try testing.expect(want.forward.eql(got.forward));
    try testing.expect(want.reverse.eql(got.reverse));
    try testing.expectEqual(want.labels, got.labels);
    try testing.expectEqual(want.proto_info != null, got.proto_info != null);
    if (want.proto_info) |info| {
        try testing.expectEqual(std.meta.activeTag(info), std.meta.activeTag(got.proto_info.?));
    }
}

// Upstream TestConntrackUpdateV4/V6, TestConntrackCreateV4/V6 and
// TestConntrackDeleteV4/V6 in one pass.
fn createUpdateDelete(family: u8) !void {
    var sock = try openIsolatedConntrack();
    defer sock.close();

    var flow = kernelTcpFlow(family, 48385);
    const filter = exactFilter(&flow);

    // Updating or deleting a flow that does not exist fails.
    try testing.expectError(error.NetlinkError, ct.conntrackUpdate(&sock, .conntrack, family, &flow));
    try testing.expectError(error.NetlinkError, ct.conntrackDelete(&sock, .conntrack, family, &flow));

    try ct.conntrackCreate(&sock, .conntrack, family, &flow);
    const created = (try findFlow(&sock, family, &filter)) orelse return error.FlowNotFound;
    try expectKernelFlow(flow, created);
    try testing.expectEqual(ct.TCP_CONNTRACK_SYN_SENT2, created.proto_info.?.tcp.state);
    try testing.expect(created.timeout > 0 and created.timeout <= 100);

    // Listing the other family does not return it.
    const other: u8 = if (family == nl.FAMILY_V4) nl.FAMILY_V6 else nl.FAMILY_V4;
    try testing.expect((try findFlow(&sock, other, &filter)) == null);

    // Creating the flow again updates it.
    flow.mark = 11;
    try ct.conntrackCreate(&sock, .conntrack, family, &flow);
    try expectKernelFlow(flow, (try findFlow(&sock, family, &filter)) orelse return error.FlowNotFound);

    flow.status |= ct.IPS_ASSURED | ct.IPS_SEEN_REPLY;
    flow.mark = 10;
    flow.proto_info = .{ .tcp = .{ .state = ct.TCP_CONNTRACK_ESTABLISHED } };
    try ct.conntrackUpdate(&sock, .conntrack, family, &flow);
    const updated = (try findFlow(&sock, family, &filter)) orelse return error.FlowNotFound;
    try expectKernelFlow(flow, updated);
    try testing.expectEqual(ct.TCP_CONNTRACK_ESTABLISHED, updated.proto_info.?.tcp.state);

    try ct.conntrackDelete(&sock, .conntrack, family, &flow);
    try testing.expect((try findFlow(&sock, family, &filter)) == null);
}

test "conntrack create, list, update and delete (IPv4) integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    try createUpdateDelete(nl.FAMILY_V4);
}

test "conntrack create, list, update and delete (IPv6) integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    try createUpdateDelete(nl.FAMILY_V6);
}

// Upstream TestConntrackDeleteV4: a zoned flow is found and deleted by its
// tuples and zone.
test "conntrack delete in a zone integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIsolatedConntrack();
    defer sock.close();

    var flow = kernelTcpFlow(nl.FAMILY_V4, 48385);
    flow.zone = 123;
    ct.conntrackCreate(&sock, .conntrack, nl.FAMILY_V4, &flow) catch |err| {
        // Kernels built without conntrack zones reject zoned flows.
        if (sock.last_errno == 95) return error.SkipZigTest;
        return err;
    };

    var filter = exactFilter(&flow);
    filter.zone = 123;
    try expectKernelFlow(flow, (try findFlow(&sock, nl.FAMILY_V4, &filter)) orelse return error.FlowNotFound);

    // The same tuples in the default zone are a different flow.
    var unzoned = flow;
    unzoned.zone = 0;
    try testing.expectError(error.NetlinkError, ct.conntrackDelete(&sock, .conntrack, nl.FAMILY_V4, &unzoned));
    try testing.expectEqual(@as(u32, 2), sock.last_errno);

    try ct.conntrackDelete(&sock, .conntrack, nl.FAMILY_V4, &flow);
    try testing.expect((try findFlow(&sock, nl.FAMILY_V4, &filter)) == null);
}

// Upstream TestConntrackLabels.
test "conntrack labels set and cleared integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIsolatedConntrack();
    defer sock.close();

    var flow = kernelTcpFlow(nl.FAMILY_V4, 48385);
    flow.labels = labels_fixture;
    const filter = exactFilter(&flow);

    try testing.expectError(error.NetlinkError, ct.conntrackUpdate(&sock, .conntrack, nl.FAMILY_V4, &flow));
    ct.conntrackCreate(&sock, .conntrack, nl.FAMILY_V4, &flow) catch |err| {
        // ENOSPC: this kernel only stores labels once a rule uses them.
        if (sock.last_errno == 28) return error.SkipZigTest;
        return err;
    };
    const created = (try findFlow(&sock, nl.FAMILY_V4, &filter)) orelse return error.FlowNotFound;
    // A network namespace stores labels only once something in it uses them
    // (an nftables or iptables connlabel rule); until then the kernel accepts
    // the flow and drops its labels. The fresh namespace of this test has no
    // such rule, so there is nothing to compare.
    if (created.labels == null) return error.SkipZigTest;
    try expectKernelFlow(flow, created);

    flow.mark = 10;
    flow.labels = @splat(0);
    flow.proto_info = .{ .tcp = .{ .state = ct.TCP_CONNTRACK_ESTABLISHED } };
    try ct.conntrackUpdate(&sock, .conntrack, nl.FAMILY_V4, &flow);

    // Cleared labels are sent as zeros but read back as absent.
    flow.labels = null;
    try expectKernelFlow(flow, (try findFlow(&sock, nl.FAMILY_V4, &filter)) orelse return error.FlowNotFound);
}

// Upstream TestConntrackTableListByZone.
test "conntrackTableListByZone integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIsolatedConntrack();
    defer sock.close();

    try testing.expectError(error.UnsupportedTable, ct.conntrackTableListByZone(&sock, .expect, 1, testing.allocator));

    const zone: u16 = 1234;
    // The kernel reports a zone that applies to both directions as CTA_ZONE
    // and a zone of a single direction as CTA_TUPLE_ZONE in that tuple.
    var both = kernelTcpFlow(nl.FAMILY_V4, 48385);
    both.zone = zone;
    var orig_only = kernelTcpFlow(nl.FAMILY_V4, 48386);
    orig_only.forward.zone = zone;
    var reply_only = kernelTcpFlow(nl.FAMILY_V4, 48387);
    reply_only.reverse.zone = zone;
    var other_zone = kernelTcpFlow(nl.FAMILY_V4, 48388);
    other_zone.zone = zone + 1;
    const unzoned = kernelTcpFlow(nl.FAMILY_V4, 48389);

    const want = [_]ct.ConntrackFlow{ both, orig_only, reply_only };
    for ([_]*const ct.ConntrackFlow{ &both, &orig_only, &reply_only, &other_zone, &unzoned }) |flow| {
        ct.conntrackCreate(&sock, .conntrack, nl.FAMILY_V4, flow) catch |err| {
            if (sock.last_errno == 95) return error.SkipZigTest;
            return err;
        };
    }

    const flows = try ct.conntrackTableListByZone(&sock, .conntrack, zone, testing.allocator);
    defer testing.allocator.free(flows);
    try testing.expectEqual(want.len, flows.len);
    for (flows) |got| {
        const idx = @as(usize, got.forward.src_port) -% 48385;
        try testing.expect(idx < want.len);
        try expectKernelFlow(want[idx], got);
    }

    const zone0 = try ct.conntrackTableListByZone(&sock, .conntrack, 0, testing.allocator);
    defer testing.allocator.free(zone0);
    try testing.expectEqual(@as(usize, 1), zone0.len);
    try expectKernelFlow(unzoned, zone0[0]);

    const empty = try ct.conntrackTableListByZone(&sock, .conntrack, 77, testing.allocator);
    defer testing.allocator.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
}

// Upstream TestConntrackTableList and TestConntrackTableFlush, with the flows
// inserted over netlink instead of generated with UDP traffic.
test "conntrackTableList and conntrackTableFlush integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIsolatedConntrack();
    defer sock.close();

    var port: u16 = 2000;
    while (port < 2005) : (port += 1) {
        const flow = kernelUdpFlow(port, .{ 127, 0, 0, 10 }, 3000);
        try ct.conntrackCreate(&sock, .conntrack, nl.FAMILY_V4, &flow);
    }
    const v6 = kernelTcpFlow(nl.FAMILY_V6, 48385);
    try ct.conntrackCreate(&sock, .conntrack, nl.FAMILY_V6, &v6);

    const v4_flows = try ct.conntrackTableList(&sock, .conntrack, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(v4_flows);
    try testing.expectEqual(@as(usize, 5), v4_flows.len);
    for (v4_flows) |flow| {
        try testing.expectEqual(nl.FAMILY_V4, flow.family);
        try testing.expectEqual(ct.IPPROTO_UDP, flow.forward.protocol);
        try testing.expect(flow.forward.dst_ip.?.eql(.{ .v4 = .{ 127, 0, 0, 10 } }));
        try testing.expectEqual(@as(u16, 3000), flow.forward.dst_port);
        try testing.expect(flow.forward.src_port >= 2000 and flow.forward.src_port < 2005);
        try testing.expect(flow.proto_info == null);
    }

    const all = try ct.conntrackTableList(&sock, .conntrack, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(all);
    try testing.expectEqual(@as(usize, 6), all.len);

    // The flush empties every family.
    try ct.conntrackTableFlush(&sock, .conntrack);
    const after = try ct.conntrackTableList(&sock, .conntrack, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(after);
    try testing.expectEqual(@as(usize, 0), after.len);
}

// Upstream TestConntrackTableDelete.
test "conntrackDeleteFilters integration" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openIsolatedConntrack();
    defer sock.close();

    var i: u16 = 0;
    while (i < 5) : (i += 1) {
        const a = kernelUdpFlow(5000 + i, .{ 127, 0, 0, 10 }, 6000);
        try ct.conntrackCreate(&sock, .conntrack, nl.FAMILY_V4, &a);
        const b = kernelUdpFlow(7000 + i, .{ 127, 0, 0, 20 }, 8000);
        try ct.conntrackCreate(&sock, .conntrack, nl.FAMILY_V4, &b);
    }

    var filter = ct.ConntrackFilter{};
    try filter.addIP(.orig_dst_ip, .{ .v4 = .{ 127, 0, 0, 20 } });
    try filter.addProtocol(ct.IPPROTO_UDP);
    try filter.addPort(.orig_dst_port, 8000);

    // No filter, or a filter that matches nothing, deletes nothing.
    try testing.expectEqual(@as(usize, 0), try ct.conntrackDeleteFilters(&sock, .conntrack, nl.FAMILY_V4, &.{}, testing.allocator));
    try testing.expectEqual(@as(usize, 0), try ct.conntrackDeleteFilters(&sock, .conntrack, nl.FAMILY_V4, &.{.{}}, testing.allocator));

    // A flow matched by several filters is deleted and counted once. The
    // dump covers every family; each delete still names the flow's own.
    const deleted = try ct.conntrackDeleteFilters(&sock, .conntrack, nl.FAMILY_ALL, &.{ filter, filter }, testing.allocator);
    try testing.expectEqual(@as(usize, 5), deleted);

    const flows = try ct.conntrackTableList(&sock, .conntrack, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(flows);
    try testing.expectEqual(@as(usize, 5), flows.len);
    for (flows) |flow| {
        try testing.expect(flow.forward.dst_ip.?.eql(.{ .v4 = .{ 127, 0, 0, 10 } }));
        try testing.expectEqual(@as(u16, 6000), flow.forward.dst_port);
    }
}
