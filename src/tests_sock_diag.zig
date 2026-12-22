const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const sd = @import("sock_diag.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

// The byte fixtures are written for little-endian targets.
fn littleEndianOnly() !void {
    if (native_endian != .little) return error.SkipZigTest;
}

fn rep(comptime n: usize, comptime value: u8) [n]u8 {
    return @splat(value);
}

// Builds a reply payload: a header followed by attributes.
const MsgBuf = struct {
    buf: [2048]u8 = undefined,
    len: usize = 0,

    fn bytes(self: *MsgBuf, b: []const u8) void {
        @memcpy(self.buf[self.len..][0..b.len], b);
        self.len += b.len;
    }

    fn attr(self: *MsgBuf, attr_type: u16, payload: []const u8) void {
        self.bytes(&nl.uint16Attr(@intCast(4 + payload.len)));
        self.bytes(&nl.uint16Attr(attr_type));
        self.bytes(payload);
        while (self.len % 4 != 0) {
            self.buf[self.len] = 0;
            self.len += 1;
        }
    }

    fn slice(self: *const MsgBuf) []const u8 {
        return self.buf[0..self.len];
    }
};

fn serialized(req: *nl.NetlinkRequest, out: *[8192]u8) []const u8 {
    return out[0..req.serialize(out)];
}

// --- Layout ------------------------------------------------------------------

test "wire structures have the kernel's sizes and offsets" {
    try testing.expectEqual(48, @sizeOf(sd.InetDiagSockId));
    try testing.expectEqual(0, @offsetOf(sd.InetDiagSockId, "sport"));
    try testing.expectEqual(2, @offsetOf(sd.InetDiagSockId, "dport"));
    try testing.expectEqual(4, @offsetOf(sd.InetDiagSockId, "src"));
    try testing.expectEqual(20, @offsetOf(sd.InetDiagSockId, "dst"));
    try testing.expectEqual(36, @offsetOf(sd.InetDiagSockId, "if_"));
    try testing.expectEqual(40, @offsetOf(sd.InetDiagSockId, "cookie"));

    try testing.expectEqual(56, @sizeOf(sd.InetDiagReqV2));
    try testing.expectEqual(2, @offsetOf(sd.InetDiagReqV2, "ext"));
    try testing.expectEqual(4, @offsetOf(sd.InetDiagReqV2, "states"));
    try testing.expectEqual(8, @offsetOf(sd.InetDiagReqV2, "id"));

    try testing.expectEqual(72, @sizeOf(sd.InetDiagMsg));
    try testing.expectEqual(4, @offsetOf(sd.InetDiagMsg, "id"));
    try testing.expectEqual(52, @offsetOf(sd.InetDiagMsg, "expires"));
    try testing.expectEqual(56, @offsetOf(sd.InetDiagMsg, "rqueue"));
    try testing.expectEqual(60, @offsetOf(sd.InetDiagMsg, "wqueue"));
    try testing.expectEqual(64, @offsetOf(sd.InetDiagMsg, "uid"));
    try testing.expectEqual(68, @offsetOf(sd.InetDiagMsg, "inode"));

    try testing.expectEqual(24, @sizeOf(sd.UnixDiagReq));
    try testing.expectEqual(4, @offsetOf(sd.UnixDiagReq, "states"));
    try testing.expectEqual(8, @offsetOf(sd.UnixDiagReq, "ino"));
    try testing.expectEqual(12, @offsetOf(sd.UnixDiagReq, "show"));
    try testing.expectEqual(16, @offsetOf(sd.UnixDiagReq, "cookie"));

    try testing.expectEqual(16, @sizeOf(sd.UnixDiagMsg));
    try testing.expectEqual(1, @offsetOf(sd.UnixDiagMsg, "type_"));
    try testing.expectEqual(2, @offsetOf(sd.UnixDiagMsg, "state"));
    try testing.expectEqual(4, @offsetOf(sd.UnixDiagMsg, "ino"));
    try testing.expectEqual(8, @offsetOf(sd.UnixDiagMsg, "cookie"));

    try testing.expectEqual(20, @sizeOf(sd.XdpDiagReq));
    try testing.expectEqual(4, @offsetOf(sd.XdpDiagReq, "ino"));
    try testing.expectEqual(8, @offsetOf(sd.XdpDiagReq, "show"));
    try testing.expectEqual(12, @offsetOf(sd.XdpDiagReq, "cookie"));

    try testing.expectEqual(16, @sizeOf(sd.XdpDiagMsg));
    try testing.expectEqual(4, @offsetOf(sd.XdpDiagMsg, "ino"));
    try testing.expectEqual(8, @offsetOf(sd.XdpDiagMsg, "cookie"));

    try testing.expectEqual(20, @sizeOf(sd.TcpBbrInfoWire));
    try testing.expectEqual(16, @sizeOf(sd.TCPVegasInfo));
    try testing.expectEqual(16, @sizeOf(sd.TCPDCTCPInfo));
    try testing.expectEqual(16, @sizeOf(sd.MemInfo));
    try testing.expectEqual(36, @sizeOf(sd.SkMemInfo));
    try testing.expectEqual(8, @sizeOf(sd.QueueInfo));
    try testing.expectEqual(8, @sizeOf(sd.UnixDiagVfs));

    try testing.expectEqual(40, @sizeOf(sd.XDPDiagUmem));
    try testing.expectEqual(8, @offsetOf(sd.XDPDiagUmem, "id"));
    try testing.expectEqual(36, @offsetOf(sd.XDPDiagUmem, "refs"));
    try testing.expectEqual(48, @sizeOf(sd.XDPDiagStats));
}

test "TCPInfo has the layout of struct tcp_info" {
    try testing.expectEqual(280, @sizeOf(sd.TCPInfo));
    try testing.expectEqual(6, @offsetOf(sd.TCPInfo, "wscale"));
    try testing.expectEqual(7, @offsetOf(sd.TCPInfo, "flags"));
    try testing.expectEqual(8, @offsetOf(sd.TCPInfo, "rto"));
    try testing.expectEqual(100, @offsetOf(sd.TCPInfo, "total_retrans"));
    try testing.expectEqual(104, @offsetOf(sd.TCPInfo, "pacing_rate"));
    try testing.expectEqual(136, @offsetOf(sd.TCPInfo, "segs_out"));
    try testing.expectEqual(160, @offsetOf(sd.TCPInfo, "delivery_rate"));
    try testing.expectEqual(192, @offsetOf(sd.TCPInfo, "delivered"));
    try testing.expectEqual(200, @offsetOf(sd.TCPInfo, "bytes_sent"));
    try testing.expectEqual(216, @offsetOf(sd.TCPInfo, "dsack_dups"));
    try testing.expectEqual(228, @offsetOf(sd.TCPInfo, "snd_wnd"));
    try testing.expectEqual(232, @offsetOf(sd.TCPInfo, "rcv_wnd"));
    try testing.expectEqual(236, @offsetOf(sd.TCPInfo, "rehash"));
    try testing.expectEqual(240, @offsetOf(sd.TCPInfo, "total_rto"));
    try testing.expectEqual(242, @offsetOf(sd.TCPInfo, "total_rto_recoveries"));
    try testing.expectEqual(244, @offsetOf(sd.TCPInfo, "total_rto_time"));
    try testing.expectEqual(248, @offsetOf(sd.TCPInfo, "received_ce"));
    try testing.expectEqual(272, @offsetOf(sd.TCPInfo, "received_ce_bytes"));
    try testing.expectEqual(276, @offsetOf(sd.TCPInfo, "ecn_bits"));
}

test "constants match the kernel headers" {
    try testing.expectEqual(4, sd.NETLINK_SOCK_DIAG);
    try testing.expectEqual(20, sd.SOCK_DIAG_BY_FAMILY);
    try testing.expectEqual(21, sd.SOCK_DESTROY);
    try testing.expectEqual(16, sd.INET_DIAG_BBRINFO);
    try testing.expectEqual(22, sd.INET_DIAG_SOCKOPT);
    try testing.expectEqual(7, sd.UNIX_DIAG_UID);
    try testing.expectEqual(9, sd.XDP_DIAG_STATS);
    try testing.expectEqual(10, sd.TCP_LISTEN);
    try testing.expectEqual(12, sd.TCP_NEW_SYN_RECV);
    try testing.expectEqual(44, sd.AF_XDP);
    try testing.expectEqual(0x02, sd.inetDiagExt(sd.INET_DIAG_INFO));
    try testing.expectEqual(0x80, sd.inetDiagExt(sd.INET_DIAG_SHUTDOWN));
    try testing.expectEqual(0x06, sd.tcp_info_ext);
    try testing.expectEqual(0x07, sd.udp_info_ext);
    try testing.expectEqual(0x15, sd.unix_info_show);
    try testing.expectEqual(0x17, sd.xdp_info_show);
}

// --- Requests ----------------------------------------------------------------

test "dump request by family is an inet_diag_req_v2" {
    try littleEndianOnly();
    var req = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try sd.buildInetDiagRequest(&req, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .ext = sd.tcp_info_ext,
        .states = sd.TCPF_ALL,
    });
    var out: [8192]u8 = undefined;
    const expected = [_]u8{
        72, 0, 0, 0, // length
        20, 0, // SOCK_DIAG_BY_FAMILY
        0x01, 0x03, // NLM_F_REQUEST | NLM_F_DUMP
        0, 0, 0, 0, // sequence
        0, 0, 0, 0, // port id
        2, 6, 0x06, 0, // family, protocol, extensions, pad
        0xff, 0x0f, 0, 0, // states
        0, 0, 0, 0, // ports
    } ++ rep(32, 0) ++ // addresses
        [_]u8{ 0, 0, 0, 0 } ++ // interface
        rep(8, 0xff); // cookie
    try testing.expectEqualSlices(u8, &expected, serialized(&req, &out));
}

test "request for one IPv4 socket carries big-endian ports and the addresses" {
    try littleEndianOnly();
    var r = sd.endpointsRequest(
        sd.IPPROTO_TCP,
        .{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .port = 0x1234 },
        .{ .ip = .{ .v4 = .{ 192, 168, 1, 2 } }, .port = 443 },
    );
    r.states = sd.ALL_STATES;
    r.id.interface = 7;
    r.id.cookie = .{ 0x11223344, 0x55667788 };
    try testing.expectEqual(sd.AF_INET, r.family);

    var req = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try sd.buildInetDiagRequest(&req, &r);
    const expected = [_]u8{
        2, 6, 0, 0, // family, protocol, extensions, pad
        0xff, 0xff, 0xff, 0xff, // states
        0x12, 0x34, // source port
        0x01, 0xbb, // destination port
        10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // source
        192, 168, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // destination
        7,    0,    0,    0, // interface
        0x44, 0x33, 0x22, 0x11,
        0x88, 0x77, 0x66, 0x55,
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "request for one IPv6 socket" {
    const lo6: [16]u8 = rep(15, 0) ++ [_]u8{1};
    const peer: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const r = sd.endpointsRequest(
        sd.IPPROTO_UDP,
        .{ .ip = .{ .v6 = lo6 }, .port = 53 },
        .{ .ip = .{ .v6 = peer }, .port = 40000 },
    );
    try testing.expectEqual(sd.AF_INET6, r.family);

    var req = nl.NetlinkRequest.init(sd.SOCK_DESTROY, nl.NLM_F_ACK);
    try sd.buildInetDiagRequest(&req, &r);
    try testing.expectEqual(56, req.data_len);
    const expected = [_]u8{ 10, 17, 0, 0, 0, 0, 0, 0, 0, 53, 0x9c, 0x40 } ++ lo6 ++ peer ++
        [_]u8{ 0, 0, 0, 0 } ++ rep(8, 0xff);
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);

    var out: [8192]u8 = undefined;
    const wire = serialized(&req, &out);
    try testing.expectEqual(sd.SOCK_DESTROY, nl.readUint16(wire[4..]));
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_ACK, nl.readUint16(wire[6..]));
}

test "v4-mapped endpoints select IPv4 and mixed endpoints select IPv6" {
    const v4: nl.Address = .{ .v4 = .{ 127, 0, 0, 1 } };
    const mapped = v4.toV4Mapped();
    const v6: nl.Address = .{ .v6 = rep(15, 0) ++ [_]u8{1} };

    const both_mapped = sd.endpointsRequest(sd.IPPROTO_TCP, .{ .ip = mapped, .port = 1 }, .{ .ip = v4, .port = 2 });
    try testing.expectEqual(sd.AF_INET, both_mapped.family);
    var req = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try sd.buildInetDiagRequest(&req, &both_mapped);
    try testing.expectEqualSlices(u8, &([_]u8{ 127, 0, 0, 1 } ++ rep(12, 0)), req.data_buf[12..28]);
    try testing.expectEqualSlices(u8, &([_]u8{ 127, 0, 0, 1 } ++ rep(12, 0)), req.data_buf[28..44]);

    // An IPv4 address in an IPv6 request is sent v4-mapped; the unspecified
    // IPv4 address is sent as the unspecified IPv6 address.
    const mixed = sd.endpointsRequest(sd.IPPROTO_TCP, .{ .ip = v4, .port = 1 }, .{ .ip = v6, .port = 2 });
    try testing.expectEqual(sd.AF_INET6, mixed.family);
    var req6 = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try sd.buildInetDiagRequest(&req6, &mixed);
    try testing.expectEqualSlices(u8, &mapped.v6, req6.data_buf[12..28]);
    try testing.expectEqualSlices(u8, &v6.v6, req6.data_buf[28..44]);

    var unspec = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try sd.buildInetDiagRequest(&unspec, &.{ .family = sd.AF_INET6, .protocol = sd.IPPROTO_TCP });
    try testing.expectEqualSlices(u8, &rep(32, 0), unspec.data_buf[12..44]);
}

test "an IPv6 address does not fit an IPv4 request" {
    const v6: nl.Address = .{ .v6 = rep(15, 0) ++ [_]u8{1} };
    var req = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try testing.expectError(error.FamilyMismatch, sd.buildInetDiagRequest(&req, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .id = .{ .source = v6 },
    }));
    var req2 = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try testing.expectError(error.FamilyMismatch, sd.buildInetDiagRequest(&req2, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .id = .{ .destination = v6 },
    }));
}

test "unix request is a unix_diag_req" {
    try littleEndianOnly();
    var req = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    sd.buildUnixDiagRequest(&req, &.{ .show = sd.unix_info_show });
    const expected = [_]u8{
        1, 0, 0, 0, // family, protocol, pad
        0xff, 0xff, 0xff, 0xff, // states
        0, 0, 0, 0, // inode
        0x15, 0, 0, 0, // show
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // cookie
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);

    var one = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, 0);
    sd.buildUnixDiagRequest(&one, &.{ .states = 0, .show = sd.UDIAG_SHOW_UID, .ino = 0x01020304, .cookie = .{ 5, 6 } });
    const expected_one = [_]u8{
        1,    0, 0, 0,
        0,    0, 0, 0,
        4,    3, 2, 1,
        0x40, 0, 0, 0,
        5,    0, 0, 0,
        6,    0, 0, 0,
    };
    try testing.expectEqualSlices(u8, &expected_one, one.data_buf[0..one.data_len]);
}

test "XDP request is an xdp_diag_req" {
    try littleEndianOnly();
    var req = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    sd.buildXDPDiagRequest(&req, &.{ .show = sd.xdp_info_show });
    const expected = [_]u8{
        44, 0, 0, 0, // family, protocol, pad
        0, 0, 0, 0, // inode
        0x17, 0, 0, 0, // show
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // cookie
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);

    var out: [8192]u8 = undefined;
    const wire = serialized(&req, &out);
    try testing.expectEqual(36, wire.len);
    try testing.expectEqual(sd.SOCK_DIAG_BY_FAMILY, nl.readUint16(wire[4..]));
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_DUMP, nl.readUint16(wire[6..]));
}

// --- tcp_info and congestion control -----------------------------------------

const tcp_info_data = [_]u8{
    1,   0,   0,   0,   0,   7,   120, 1,  96,  216, 3,   0,   64,
    156, 0,   0,   120, 5,   0,   0,   64, 3,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,  0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   236, 216, 0,  0,   0,   0,   0,   0,
    56,  216, 0,   0,   144, 39,  0,   0,  220, 5,   0,   0,   88,
    250, 0,   0,   79,  190, 0,   0,   7,  5,   0,   0,   255, 255,
    255, 127, 10,  0,   0,   0,   168, 5,  0,   0,   3,   0,   0,
    0,   0,   0,   0,   0,   144, 56,  0,  0,   0,   0,   0,   0,
    1,   197, 8,   0,   0,   0,   0,   0,  255, 255, 255, 255, 255,
    255, 255, 255, 157, 42,  0,   0,   0,  0,   0,   0,   148, 26,
    0,   0,   0,   0,   0,   0,   181, 0,  0,   0,   95,  0,   0,
    0,   0,   0,   0,   0,   93,  180, 0,  0,   61,  0,   0,   0,
    89,  0,   0,   0,   47,  216, 1,   0,  0,   0,   0,   0,   32,
    65,  23,  0,   0,   0,   0,   0,   0,  0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,  0,   0,   90,  0,   0,
    0,   0,   0,   0,   0,   156, 42,  0,  0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,  0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,  195, 1,   0,
};

// The decoded form of `tcp_info_data`.
const tcp_info_expected = sd.TCPInfo{
    .state = 1,
    .options = 7,
    .wscale = 0x78,
    .flags = 0x01,
    .rto = 252000,
    .ato = 40000,
    .snd_mss = 1400,
    .rcv_mss = 832,
    .last_data_sent = 55532,
    .last_data_recv = 55352,
    .last_ack_recv = 10128,
    .pmtu = 1500,
    .rcv_ssthresh = 64088,
    .rtt = 48719,
    .rttvar = 1287,
    .snd_ssthresh = 2147483647,
    .snd_cwnd = 10,
    .advmss = 1448,
    .reordering = 3,
    .rcv_space = 14480,
    .pacing_rate = 574721,
    .max_pacing_rate = 18446744073709551615,
    .bytes_acked = 10909,
    .bytes_received = 6804,
    .segs_out = 181,
    .segs_in = 95,
    .min_rtt = 46173,
    .data_segs_in = 61,
    .data_segs_out = 89,
    .delivery_rate = 120879,
    .busy_time = 1524000,
    .delivered = 90,
    .bytes_sent = 10908,
    .snd_wnd = 115456,
};

const bbr_info_data = [_]u8{
    100, 0, 0, 0, 0,   0, 0, 0,
    111, 0, 0, 0, 222, 0, 0, 0,
    123, 0, 0, 0,
};

const bbr_info_expected = sd.TCPBBRInfo{ .bw = 100, .min_rtt = 111, .pacing_gain = 222, .cwnd_gain = 123 };

test "tcp_info fixture decodes" {
    try littleEndianOnly();
    try testing.expectEqual(232, tcp_info_data.len);
    const info = sd.parseTCPInfo(&tcp_info_data);
    try testing.expectEqual(tcp_info_expected, info);
    // The window scales share one byte: send in the low half.
    try testing.expectEqual(8, info.sndWscale());
    try testing.expectEqual(7, info.rcvWscale());
    try testing.expect(info.deliveryRateAppLimited());
    try testing.expectEqual(0, info.fastopenClientFail());
}

test "tcp_info bit fields follow the C layout" {
    try littleEndianOnly();
    // Bytes produced by a C compiler for snd_wscale=8, rcv_wscale=7,
    // delivery_rate_app_limited=1, fastopen_client_fail=2, and ecn_mode=1,
    // accecn_opt_seen=2, accecn_fail_mode=3, options2=5.
    const info = sd.TCPInfo{ .wscale = 0x78, .flags = 0x05, .ecn_bits = 0x539 };
    try testing.expectEqual(8, info.sndWscale());
    try testing.expectEqual(7, info.rcvWscale());
    try testing.expect(info.deliveryRateAppLimited());
    try testing.expectEqual(2, info.fastopenClientFail());
    try testing.expectEqual(1, info.ecnMode());
    try testing.expectEqual(2, info.accecnOptSeen());
    try testing.expectEqual(3, info.accecnFailMode());
    try testing.expectEqual(5, info.options2());

    const none = sd.TCPInfo{ .flags = 0x02 };
    try testing.expect(!none.deliveryRateAppLimited());
    try testing.expectEqual(1, none.fastopenClientFail());
}

test "tcp_info from an older kernel leaves the missing fields zero" {
    try littleEndianOnly();
    // Linux 2.6 ends the structure after total_retrans.
    const old = sd.parseTCPInfo(tcp_info_data[0..104]);
    try testing.expectEqual(252000, old.rto);
    try testing.expectEqual(14480, old.rcv_space);
    try testing.expectEqual(0, old.pacing_rate);
    try testing.expectEqual(0, old.bytes_acked);
    try testing.expectEqual(0, old.snd_wnd);

    // A field cut in the middle is not decoded.
    const cut = sd.parseTCPInfo(tcp_info_data[0..110]);
    try testing.expectEqual(14480, cut.rcv_space);
    try testing.expectEqual(0, cut.pacing_rate);
    const cut32 = sd.parseTCPInfo(tcp_info_data[0..11]);
    try testing.expectEqual(7, cut32.options);
    try testing.expectEqual(0x78, cut32.wscale);
    try testing.expectEqual(0, cut32.rto);

    // Every prefix decodes the fields it holds completely and nothing else.
    for (0..tcp_info_data.len + 1) |len| {
        const part = sd.parseTCPInfo(tcp_info_data[0..len]);
        const got = std.mem.asBytes(&part);
        const fields = @typeInfo(sd.TCPInfo).@"struct";
        inline for (fields.field_names, fields.field_types) |name, FieldType| {
            const start = @offsetOf(sd.TCPInfo, name);
            const end = start + @sizeOf(FieldType);
            if (end <= len) {
                try testing.expectEqualSlices(u8, tcp_info_data[0..len][start..end], got[start..end]);
            } else {
                try testing.expect(std.mem.allEqual(u8, got[start..end], 0));
            }
        }
    }

    try testing.expectEqual(sd.TCPInfo{}, sd.parseTCPInfo(&.{}));
    try testing.expectEqual(sd.TCPInfo{ .state = 1 }, sd.parseTCPInfo(tcp_info_data[0..1]));
}

test "tcp_info longer than the structure is cut" {
    try littleEndianOnly();
    var long: [400]u8 = @splat(0xaa);
    @memcpy(long[0..tcp_info_data.len], &tcp_info_data);
    @memset(long[tcp_info_data.len..280], 0);
    try testing.expectEqual(tcp_info_expected, sd.parseTCPInfo(&long));

    var newest: [280]u8 = @splat(0);
    std.mem.writeInt(u32, newest[232..236], 65535, .little);
    std.mem.writeInt(u16, newest[240..242], 3, .little);
    std.mem.writeInt(u16, newest[242..244], 2, .little);
    std.mem.writeInt(u32, newest[244..248], 900, .little);
    std.mem.writeInt(u32, newest[276..280], 0x539, .little);
    const info = sd.parseTCPInfo(&newest);
    try testing.expectEqual(65535, info.rcv_wnd);
    try testing.expectEqual(3, info.total_rto);
    try testing.expectEqual(2, info.total_rto_recoveries);
    try testing.expectEqual(900, info.total_rto_time);
    try testing.expectEqual(3, info.accecnFailMode());
}

test "BBR info fixture decodes" {
    try littleEndianOnly();
    try testing.expectEqual(bbr_info_expected, sd.parseTCPBBRInfo(&bbr_info_data).?);

    // The bandwidth is split into two 32-bit halves.
    var wide = bbr_info_data;
    wide[4] = 2;
    try testing.expectEqual(0x2_0000_0064, sd.parseTCPBBRInfo(&wide).?.bw);

    try testing.expectEqual(null, sd.parseTCPBBRInfo(bbr_info_data[0..19]));
    try testing.expectEqual(null, sd.parseTCPBBRInfo(&.{}));
    const longer = bbr_info_data ++ [_]u8{ 9, 9, 9, 9 };
    try testing.expectEqual(bbr_info_expected, sd.parseTCPBBRInfo(&longer).?);
}

test "memory counters decode" {
    try littleEndianOnly();
    const data = [_]u8{ 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0 };
    try testing.expectEqual(sd.MemInfo{ .rmem = 1, .wmem = 2, .fmem = 3, .tmem = 4 }, sd.parseMemInfo(&data).?);
    try testing.expectEqual(null, sd.parseMemInfo(data[0..15]));

    var sk: [36]u8 = undefined;
    for (0..9) |i| std.mem.writeInt(u32, sk[i * 4 ..][0..4], @intCast(i + 10), .little);
    try testing.expectEqual(sd.SkMemInfo{
        .rmem_alloc = 10,
        .rcvbuf = 11,
        .wmem_alloc = 12,
        .sndbuf = 13,
        .fwd_alloc = 14,
        .wmem_queued = 15,
        .optmem = 16,
        .backlog = 17,
        .drops = 18,
    }, sd.parseSkMemInfo(&sk));
    // Kernels before 4.6 do not report drops, and before 3.6 no backlog.
    const seven = sd.parseSkMemInfo(sk[0..28]);
    try testing.expectEqual(16, seven.optmem);
    try testing.expectEqual(0, seven.backlog);
    try testing.expectEqual(0, seven.drops);
    try testing.expectEqual(0, sd.parseSkMemInfo(sk[0..30]).backlog);
}

// --- Inet socket messages ----------------------------------------------------

const inet4_msg = [_]u8{
    2, 1, 2, 3, // family, state, timer, retrans
    0x30, 0x39, // source port 12345
    0x01, 0xbb, // destination port 443
    10, 1, 2, 3, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, // source
    10, 9, 8, 7, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, // destination
    4,    0,    0,    0, // interface
    0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08, // cookie
    0x10, 0x27, 0, 0, // expires
    5, 0, 0, 0, // rqueue
    6, 0, 0, 0, // wqueue
    0xe8, 0x03, 0, 0, // uid
    0x78, 0x56, 0x34, 0x12, // inode
};

test "inet_diag_msg for IPv4 decodes" {
    try littleEndianOnly();
    try testing.expectEqual(72, inet4_msg.len);
    const s = sd.parseSocketMsg(&inet4_msg).?;
    try testing.expectEqual(sd.AF_INET, s.family);
    try testing.expectEqual(sd.TCP_ESTABLISHED, s.state);
    try testing.expectEqual(2, s.timer);
    try testing.expectEqual(3, s.retrans);
    try testing.expectEqual(12345, s.id.source_port);
    try testing.expectEqual(443, s.id.destination_port);
    try testing.expect(s.id.source.eql(.{ .v4 = .{ 10, 1, 2, 3 } }));
    try testing.expect(s.id.destination.eql(.{ .v4 = .{ 10, 9, 8, 7 } }));
    try testing.expectEqual(4, s.id.interface);
    try testing.expectEqual([2]u32{ 0x04030201, 0x08070605 }, s.id.cookie);
    try testing.expectEqual(0x0807060504030201, s.id.cookie64());
    try testing.expectEqual(10000, s.expires);
    try testing.expectEqual(5, s.rqueue);
    try testing.expectEqual(6, s.wqueue);
    try testing.expectEqual(1000, s.uid);
    try testing.expectEqual(0x12345678, s.inode);

    try testing.expect(sd.socketHasEndpoints(
        &s,
        .{ .ip = .{ .v4 = .{ 10, 1, 2, 3 } }, .port = 12345 },
        .{ .ip = .{ .v4 = .{ 10, 9, 8, 7 } }, .port = 443 },
    ));
    const mapped = (nl.Address{ .v4 = .{ 10, 1, 2, 3 } }).toV4Mapped();
    try testing.expect(sd.socketHasEndpoints(
        &s,
        .{ .ip = mapped, .port = 12345 },
        .{ .ip = .{ .v4 = .{ 10, 9, 8, 7 } }, .port = 443 },
    ));
    try testing.expect(!sd.socketHasEndpoints(
        &s,
        .{ .ip = .{ .v4 = .{ 10, 1, 2, 4 } }, .port = 12345 },
        .{ .ip = .{ .v4 = .{ 10, 9, 8, 7 } }, .port = 443 },
    ));
    try testing.expect(!sd.socketHasEndpoints(
        &s,
        .{ .ip = .{ .v4 = .{ 10, 1, 2, 3 } }, .port = 12345 },
        .{ .ip = .{ .v4 = .{ 10, 9, 8, 6 } }, .port = 443 },
    ));
    try testing.expect(!sd.socketHasEndpoints(
        &s,
        .{ .ip = .{ .v4 = .{ 10, 1, 2, 3 } }, .port = 12346 },
        .{ .ip = .{ .v4 = .{ 10, 9, 8, 7 } }, .port = 443 },
    ));
    try testing.expect(!sd.socketHasEndpoints(
        &s,
        .{ .ip = .{ .v4 = .{ 10, 1, 2, 3 } }, .port = 12345 },
        .{ .ip = .{ .v4 = .{ 10, 9, 8, 7 } }, .port = 444 },
    ));
}

test "inet_diag_msg for IPv6 decodes" {
    var msg = inet4_msg;
    msg[0] = sd.AF_INET6;
    msg[1] = sd.TCP_LISTEN;
    const src: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const dst: [16]u8 = rep(15, 0) ++ [_]u8{1};
    msg[8..24].* = src;
    msg[24..40].* = dst;
    const s = sd.parseSocketMsg(&msg).?;
    try testing.expectEqual(sd.AF_INET6, s.family);
    try testing.expectEqual(sd.TCP_LISTEN, s.state);
    try testing.expect(s.id.source.eql(.{ .v6 = src }));
    try testing.expect(s.id.destination.eql(.{ .v6 = dst }));
    try testing.expectEqual(12345, s.id.source_port);
}

test "truncated inet_diag_msg is rejected" {
    try testing.expectEqual(null, sd.parseSocketMsg(inet4_msg[0..71]));
    try testing.expectEqual(null, sd.parseSocketMsg(&.{}));
    try testing.expectEqual(null, sd.parseInetDiagMsg(inet4_msg[0..71]));
    // Trailing bytes after the header are not part of it.
    const longer = inet4_msg ++ [_]u8{ 1, 2, 3 };
    try testing.expectEqual(0x12345678, sd.parseSocketMsg(&longer).?.inode);
}

test "inet socket without attributes" {
    const info = sd.parseInetDiagMsg(&inet4_msg).?;
    try testing.expectEqual(443, info.inet_diag_msg.id.destination_port);
    try testing.expectEqual(null, info.tcp_info);
    try testing.expectEqual(0, info.tcp_info_len);
    try testing.expectEqual(null, info.tcp_bbr_info);
    try testing.expectEqual(null, info.memory);
    try testing.expectEqual(null, info.shutdown);
    try testing.expectEqualStrings("", info.getCong());
}

test "inet socket with tcp_info and BBR info in either order" {
    try littleEndianOnly();
    var only_bbr = MsgBuf{};
    only_bbr.bytes(&inet4_msg);
    only_bbr.attr(sd.INET_DIAG_BBRINFO, &bbr_info_data);
    const a = sd.parseInetDiagMsg(only_bbr.slice()).?;
    try testing.expectEqual(bbr_info_expected, a.tcp_bbr_info.?);
    try testing.expectEqual(null, a.tcp_info);

    var only_info = MsgBuf{};
    only_info.bytes(&inet4_msg);
    only_info.attr(sd.INET_DIAG_INFO, &tcp_info_data);
    const b = sd.parseInetDiagMsg(only_info.slice()).?;
    try testing.expectEqual(tcp_info_expected, b.tcp_info.?);
    try testing.expectEqual(232, b.tcp_info_len);
    try testing.expectEqual(null, b.tcp_bbr_info);

    var both = MsgBuf{};
    both.bytes(&inet4_msg);
    both.attr(sd.INET_DIAG_INFO, &tcp_info_data);
    both.attr(sd.INET_DIAG_BBRINFO, &bbr_info_data);
    const c = sd.parseInetDiagMsg(both.slice()).?;
    try testing.expectEqual(tcp_info_expected, c.tcp_info.?);
    try testing.expectEqual(bbr_info_expected, c.tcp_bbr_info.?);

    var reversed = MsgBuf{};
    reversed.bytes(&inet4_msg);
    reversed.attr(sd.INET_DIAG_BBRINFO, &bbr_info_data);
    reversed.attr(sd.INET_DIAG_INFO, &tcp_info_data);
    const d = sd.parseInetDiagMsg(reversed.slice()).?;
    try testing.expectEqual(tcp_info_expected, d.tcp_info.?);
    try testing.expectEqual(bbr_info_expected, d.tcp_bbr_info.?);
    try testing.expectEqual(0x12345678, d.inet_diag_msg.inode);
}

test "inet socket with every decoded attribute" {
    try littleEndianOnly();
    var m = MsgBuf{};
    m.bytes(&inet4_msg);
    m.attr(sd.INET_DIAG_MEMINFO, &[_]u8{ 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0 });
    m.attr(sd.INET_DIAG_VEGASINFO, &[_]u8{ 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0 });
    m.attr(sd.INET_DIAG_DCTCPINFO, &[_]u8{ 1, 0, 2, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0 });
    m.attr(sd.INET_DIAG_CONG, "cubic\x00");
    m.attr(sd.INET_DIAG_TOS, &[_]u8{0x10});
    m.attr(sd.INET_DIAG_TCLASS, &[_]u8{0x20});
    var sk: [36]u8 = @splat(0);
    sk[4] = 0x80; // rcvbuf
    sk[32] = 9; // drops
    m.attr(sd.INET_DIAG_SKMEMINFO, &sk);
    m.attr(sd.INET_DIAG_SHUTDOWN, &[_]u8{3});
    m.attr(sd.INET_DIAG_PROTOCOL, &[_]u8{6});
    m.attr(sd.INET_DIAG_SKV6ONLY, &[_]u8{1});
    m.attr(sd.INET_DIAG_MARK, &[_]u8{ 0x34, 0x12, 0, 0 });
    m.attr(sd.INET_DIAG_CLASS_ID, &[_]u8{ 1, 0, 0x10, 0 });
    m.attr(sd.INET_DIAG_CGROUP_ID, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 });
    m.attr(sd.INET_DIAG_SOCKOPT, &[_]u8{ 0x02, 0x04 });
    // Attributes that are not decoded are skipped.
    m.attr(sd.INET_DIAG_ULP_INFO, &[_]u8{ 1, 2, 3, 4, 5 });
    m.attr(99, &[_]u8{1});
    m.attr(sd.INET_DIAG_INFO, &tcp_info_data);

    const info = sd.parseInetDiagMsg(m.slice()).?;
    try testing.expectEqual(sd.MemInfo{ .rmem = 1, .wmem = 2, .fmem = 3, .tmem = 4 }, info.memory.?);
    try testing.expectEqual(sd.TCPVegasInfo{ .enabled = 1, .rttcnt = 2, .rtt = 3, .minrtt = 4 }, info.tcp_vegas_info.?);
    try testing.expectEqual(sd.TCPDCTCPInfo{ .enabled = 1, .ce_state = 2, .alpha = 3, .ab_ecn = 4, .ab_tot = 5 }, info.tcp_dctcp_info.?);
    try testing.expectEqualStrings("cubic", info.getCong());
    try testing.expectEqual(0x10, info.tos.?);
    try testing.expectEqual(0x20, info.tclass.?);
    try testing.expectEqual(0x80, info.sk_mem_info.?.rcvbuf);
    try testing.expectEqual(9, info.sk_mem_info.?.drops);
    try testing.expectEqual(sd.RCV_SHUTDOWN | sd.SEND_SHUTDOWN, info.shutdown.?);
    try testing.expectEqual(6, info.protocol.?);
    try testing.expectEqual(true, info.v6only.?);
    try testing.expectEqual(0x1234, info.mark.?);
    try testing.expectEqual(0x100001, info.class_id.?);
    try testing.expectEqual(0x0807060504030201, info.cgroup_id.?);
    try testing.expectEqual(sd.InetDiagSockopt{ .is_icsk = true, .defer_connect = true }, info.sockopt.?);
    try testing.expectEqual(tcp_info_expected, info.tcp_info.?);
}

test "inet attributes too short for their type stay unset" {
    try littleEndianOnly();
    var m = MsgBuf{};
    m.bytes(&inet4_msg);
    m.attr(sd.INET_DIAG_MEMINFO, &[_]u8{ 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0 });
    m.attr(sd.INET_DIAG_VEGASINFO, &[_]u8{ 1, 0, 0, 0 });
    m.attr(sd.INET_DIAG_DCTCPINFO, &[_]u8{ 1, 0, 0, 0 });
    m.attr(sd.INET_DIAG_BBRINFO, bbr_info_data[0..19]);
    m.attr(sd.INET_DIAG_TOS, &.{});
    m.attr(sd.INET_DIAG_TCLASS, &.{});
    m.attr(sd.INET_DIAG_SHUTDOWN, &.{});
    m.attr(sd.INET_DIAG_PROTOCOL, &.{});
    m.attr(sd.INET_DIAG_SKV6ONLY, &.{});
    m.attr(sd.INET_DIAG_MARK, &[_]u8{ 1, 2, 3 });
    m.attr(sd.INET_DIAG_CLASS_ID, &[_]u8{ 1, 2, 3 });
    m.attr(sd.INET_DIAG_CGROUP_ID, &[_]u8{ 1, 2, 3, 4, 5, 6, 7 });
    m.attr(sd.INET_DIAG_SOCKOPT, &[_]u8{1});
    m.attr(sd.INET_DIAG_CONG, &.{});
    // The attribute after the malformed ones is still decoded.
    m.attr(sd.INET_DIAG_INFO, tcp_info_data[0..8]);

    const info = sd.parseInetDiagMsg(m.slice()).?;
    try testing.expectEqual(null, info.memory);
    try testing.expectEqual(null, info.tcp_vegas_info);
    try testing.expectEqual(null, info.tcp_dctcp_info);
    try testing.expectEqual(null, info.tcp_bbr_info);
    try testing.expectEqual(null, info.tos);
    try testing.expectEqual(null, info.tclass);
    try testing.expectEqual(null, info.shutdown);
    try testing.expectEqual(null, info.protocol);
    try testing.expectEqual(null, info.v6only);
    try testing.expectEqual(null, info.mark);
    try testing.expectEqual(null, info.class_id);
    try testing.expectEqual(null, info.cgroup_id);
    try testing.expectEqual(null, info.sockopt);
    try testing.expectEqualStrings("", info.getCong());
    try testing.expectEqual(8, info.tcp_info_len);
    try testing.expectEqual(1, info.tcp_info.?.state);
    try testing.expectEqual(0, info.tcp_info.?.rto);
}

test "inet attribute with a bad length ends the attribute list" {
    try littleEndianOnly();
    var m = MsgBuf{};
    m.bytes(&inet4_msg);
    m.attr(sd.INET_DIAG_TOS, &[_]u8{0x10});
    // Claims 64 bytes but only 8 follow.
    m.bytes(&[_]u8{ 64, 0, sd.INET_DIAG_TCLASS, 0, 0x20, 0, 0, 0 });
    const info = sd.parseInetDiagMsg(m.slice()).?;
    try testing.expectEqual(0x10, info.tos.?);
    try testing.expectEqual(null, info.tclass);

    // A length below the attribute header.
    var z = MsgBuf{};
    z.bytes(&inet4_msg);
    z.bytes(&[_]u8{ 2, 0, sd.INET_DIAG_TOS, 0, 0x10, 0, 0, 0 });
    z.attr(sd.INET_DIAG_TCLASS, &[_]u8{0x20});
    const zi = sd.parseInetDiagMsg(z.slice()).?;
    try testing.expectEqual(null, zi.tos);
    try testing.expectEqual(null, zi.tclass);

    // A dangling partial attribute header.
    var p = MsgBuf{};
    p.bytes(&inet4_msg);
    p.bytes(&[_]u8{ 5, 0 });
    try testing.expectEqual(null, sd.parseInetDiagMsg(p.slice()).?.tos);
}

test "an over-long congestion control name is cut" {
    var m = MsgBuf{};
    m.bytes(&inet4_msg);
    m.attr(sd.INET_DIAG_CONG, "abcdefghijklmnopqrstuvwxyz");
    const info = sd.parseInetDiagMsg(m.slice()).?;
    try testing.expectEqualStrings("abcdefghijklmnop", info.getCong());

    var n = MsgBuf{};
    n.bytes(&inet4_msg);
    n.attr(sd.INET_DIAG_CONG, "bbr");
    try testing.expectEqualStrings("bbr", sd.parseInetDiagMsg(n.slice()).?.getCong());
}

// --- Unix socket messages ----------------------------------------------------

const unix_msg = [_]u8{
    1, 1, 10, 0, // family, type, state, pad
    0x39, 0x30, 0, 0, // inode 12345
    1,    0,    0, 0,
    2, 0, 0, 0, // cookie
};

test "unix_diag_msg decodes" {
    try littleEndianOnly();
    const u = sd.parseUnixSocketMsg(&unix_msg).?;
    try testing.expectEqual(sd.AF_UNIX, u.family);
    try testing.expectEqual(linux.SOCK.STREAM, u.type_);
    try testing.expectEqual(sd.TCP_LISTEN, u.state);
    try testing.expectEqual(12345, u.inode);
    try testing.expectEqual(0x2_0000_0001, u.cookie64());

    // The family comes first and the type second.
    var dgram = unix_msg;
    dgram[1] = linux.SOCK.DGRAM;
    dgram[2] = sd.TCP_CLOSE;
    const d = sd.parseUnixSocketMsg(&dgram).?;
    try testing.expectEqual(linux.SOCK.DGRAM, d.type_);
    try testing.expectEqual(sd.TCP_CLOSE, d.state);
}

test "unix messages that are short or of another family are rejected" {
    try testing.expectEqual(null, sd.parseUnixSocketMsg(unix_msg[0..15]));
    try testing.expectEqual(null, sd.parseUnixDiagMsg(unix_msg[0..15]));
    try testing.expectEqual(null, sd.parseUnixSocketMsg(&.{}));
    var inet = unix_msg;
    inet[0] = sd.AF_INET;
    try testing.expectEqual(null, sd.parseUnixSocketMsg(&inet));
    try testing.expectEqual(null, sd.parseUnixDiagMsg(&inet));
}

test "unix socket without attributes" {
    const info = sd.parseUnixDiagMsg(&unix_msg).?;
    try testing.expectEqual(12345, info.diag_msg.inode);
    try testing.expectEqual(null, info.getName());
    try testing.expectEqual(null, info.getIcons());
    try testing.expectEqual(null, info.peer);
    try testing.expectEqual(null, info.queue);
    try testing.expectEqual(null, info.vfs);
    try testing.expectEqual(null, info.mem_info);
    try testing.expectEqual(null, info.shutdown);
    try testing.expectEqual(null, info.uid);
}

test "unix socket with every attribute" {
    try littleEndianOnly();
    var m = MsgBuf{};
    m.bytes(&unix_msg);
    m.attr(sd.UNIX_DIAG_NAME, "/run/test.sock\x00");
    m.attr(sd.UNIX_DIAG_VFS, &[_]u8{ 0x11, 0x22, 0, 0, 0x19, 0, 0, 0 });
    m.attr(sd.UNIX_DIAG_PEER, &[_]u8{ 0x3a, 0x30, 0, 0 });
    m.attr(sd.UNIX_DIAG_ICONS, &[_]u8{ 7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0 });
    m.attr(sd.UNIX_DIAG_RQLEN, &[_]u8{ 3, 0, 0, 0, 128, 0, 0, 0 });
    var sk: [36]u8 = @splat(0);
    sk[12] = 0x40; // sndbuf
    m.attr(sd.UNIX_DIAG_MEMINFO, &sk);
    m.attr(sd.UNIX_DIAG_SHUTDOWN, &[_]u8{2});
    m.attr(sd.UNIX_DIAG_UID, &[_]u8{ 0xe8, 0x03, 0, 0 });
    m.attr(42, &[_]u8{ 1, 2 });

    const info = sd.parseUnixDiagMsg(m.slice()).?;
    try testing.expectEqualStrings("/run/test.sock", info.getName().?);
    try testing.expectEqual(sd.UnixDiagVfs{ .ino = 0x2211, .dev = 0x19 }, info.vfs.?);
    try testing.expectEqual(12346, info.peer.?);
    try testing.expectEqualSlices(u32, &.{ 7, 8, 9 }, info.getIcons().?);
    try testing.expectEqual(3, info.icons_total);
    try testing.expectEqual(sd.QueueInfo{ .rqueue = 3, .wqueue = 128 }, info.queue.?);
    try testing.expectEqual(0x40, info.mem_info.?.sndbuf);
    try testing.expectEqual(sd.SEND_SHUTDOWN, info.shutdown.?);
    try testing.expectEqual(1000, info.uid.?);
}

test "unix socket names" {
    // An abstract name keeps its leading NUL and any NUL inside it.
    var a = MsgBuf{};
    a.bytes(&unix_msg);
    a.attr(sd.UNIX_DIAG_NAME, "\x00abs\x00tract");
    try testing.expectEqualStrings("\x00abs\x00tract", sd.parseUnixDiagMsg(a.slice()).?.getName().?);

    // A path name without terminator is taken whole.
    var p = MsgBuf{};
    p.bytes(&unix_msg);
    p.attr(sd.UNIX_DIAG_NAME, "sock");
    try testing.expectEqualStrings("sock", sd.parseUnixDiagMsg(p.slice()).?.getName().?);

    // An empty name is a name.
    var e = MsgBuf{};
    e.bytes(&unix_msg);
    e.attr(sd.UNIX_DIAG_NAME, "");
    try testing.expectEqualStrings("", sd.parseUnixDiagMsg(e.slice()).?.getName().?);

    // The longest name fills sun_path.
    const full: [sd.UNIX_PATH_MAX]u8 = @splat('x');
    var f = MsgBuf{};
    f.bytes(&unix_msg);
    f.attr(sd.UNIX_DIAG_NAME, &full);
    try testing.expectEqualStrings(&full, sd.parseUnixDiagMsg(f.slice()).?.getName().?);

    // Anything longer is cut.
    const over: [sd.UNIX_PATH_MAX + 20]u8 = @splat('y');
    var o = MsgBuf{};
    o.bytes(&unix_msg);
    o.attr(sd.UNIX_DIAG_NAME, &over);
    try testing.expectEqual(sd.UNIX_PATH_MAX, sd.parseUnixDiagMsg(o.slice()).?.getName().?.len);
}

test "unix pending connections beyond the capacity are counted" {
    try littleEndianOnly();
    var icons: [(sd.max_unix_icons + 5) * 4]u8 = undefined;
    for (0..sd.max_unix_icons + 5) |i| std.mem.writeInt(u32, icons[i * 4 ..][0..4], @intCast(100 + i), .little);
    var m = MsgBuf{};
    m.bytes(&unix_msg);
    m.attr(sd.UNIX_DIAG_ICONS, &icons);
    const info = sd.parseUnixDiagMsg(m.slice()).?;
    const kept = info.getIcons().?;
    try testing.expectEqual(sd.max_unix_icons, kept.len);
    try testing.expectEqual(100, kept[0]);
    try testing.expectEqual(100 + sd.max_unix_icons - 1, kept[kept.len - 1]);
    try testing.expectEqual(sd.max_unix_icons + 5, info.icons_total);

    // A listener with nothing pending reports an empty list, and a trailing
    // partial entry is ignored.
    var e = MsgBuf{};
    e.bytes(&unix_msg);
    e.attr(sd.UNIX_DIAG_ICONS, &.{});
    try testing.expectEqual(0, sd.parseUnixDiagMsg(e.slice()).?.getIcons().?.len);
    var part = MsgBuf{};
    part.bytes(&unix_msg);
    part.attr(sd.UNIX_DIAG_ICONS, &[_]u8{ 7, 0, 0, 0, 8, 0 });
    try testing.expectEqualSlices(u32, &.{7}, sd.parseUnixDiagMsg(part.slice()).?.getIcons().?);
}

test "unix attributes too short for their type stay unset" {
    try littleEndianOnly();
    var m = MsgBuf{};
    m.bytes(&unix_msg);
    m.attr(sd.UNIX_DIAG_VFS, &[_]u8{ 1, 2, 3, 4, 5, 6, 7 });
    m.attr(sd.UNIX_DIAG_PEER, &[_]u8{ 1, 2, 3 });
    m.attr(sd.UNIX_DIAG_RQLEN, &[_]u8{ 1, 0, 0, 0 });
    m.attr(sd.UNIX_DIAG_SHUTDOWN, &.{});
    m.attr(sd.UNIX_DIAG_UID, &[_]u8{1});
    m.attr(sd.UNIX_DIAG_MEMINFO, &[_]u8{ 5, 0, 0, 0, 6, 0 });
    const info = sd.parseUnixDiagMsg(m.slice()).?;
    try testing.expectEqual(null, info.vfs);
    try testing.expectEqual(null, info.peer);
    try testing.expectEqual(null, info.queue);
    try testing.expectEqual(null, info.shutdown);
    try testing.expectEqual(null, info.uid);
    try testing.expectEqual(sd.SkMemInfo{ .rmem_alloc = 5 }, info.mem_info.?);
}

// --- XDP socket messages -----------------------------------------------------

const xdp_msg = [_]u8{
    44, 3, 0, 0, // family, type, pad
    0x39, 0x30, 0, 0, // inode 12345
    1,    0,    0, 0,
    2, 0, 0, 0, // cookie
};

test "xdp_diag_msg decodes" {
    try littleEndianOnly();
    const x = sd.parseXDPSocketMsg(&xdp_msg).?;
    try testing.expectEqual(sd.AF_XDP, x.family);
    try testing.expectEqual(linux.SOCK.RAW, x.type_);
    try testing.expectEqual(12345, x.ino);
    try testing.expectEqual(0x2_0000_0001, x.cookie64());
    try testing.expectEqual(null, sd.parseXDPSocketMsg(xdp_msg[0..15]));
    try testing.expectEqual(null, sd.parseXDPDiagMsg(xdp_msg[0..15]));

    const bare = sd.parseXDPDiagMsg(&xdp_msg).?;
    try testing.expectEqual(12345, bare.xdp_diag_msg.ino);
    try testing.expectEqual(sd.XDPInfo{}, bare.xdp_info);
}

test "XDP socket with every attribute" {
    try littleEndianOnly();
    var m = MsgBuf{};
    m.bytes(&xdp_msg);
    m.attr(sd.XDP_DIAG_INFO, &[_]u8{ 3, 0, 0, 0, 4, 0, 0, 0 });
    m.attr(sd.XDP_DIAG_UID, &[_]u8{ 0xe8, 0x03, 0, 0 });
    m.attr(sd.XDP_DIAG_RX_RING, &[_]u8{ 0, 1, 0, 0 });
    m.attr(sd.XDP_DIAG_TX_RING, &[_]u8{ 0, 2, 0, 0 });
    m.attr(sd.XDP_DIAG_UMEM_FILL_RING, &[_]u8{ 0, 4, 0, 0 });
    m.attr(sd.XDP_DIAG_UMEM_COMPLETION_RING, &[_]u8{ 0, 8, 0, 0 });
    m.attr(sd.XDP_DIAG_UMEM, &[_]u8{
        0, 0, 1, 0, 1, 0, 0, 0, // size
        5, 0, 0, 0, // id
        16, 0, 0, 0, // pages
        0, 0x10, 0, 0, // chunk size
        0, 1, 0, 0, // headroom
        3, 0, 0, 0, // ifindex
        4, 0, 0, 0, // queue
        1, 0, 0, 0, // flags
        2, 0, 0, 0, // refs
    });
    var stats: [48]u8 = @splat(0);
    for (0..6) |i| stats[i * 8] = @intCast(i + 1);
    stats[7] = 0x80;
    m.attr(sd.XDP_DIAG_STATS, &stats);
    var sk: [36]u8 = @splat(0);
    sk[4] = 0x80;
    m.attr(sd.XDP_DIAG_MEMINFO, &sk);
    m.attr(77, &[_]u8{1});

    const resp = sd.parseXDPDiagMsg(m.slice()).?;
    const info = resp.xdp_info;
    try testing.expectEqual(3, info.ifindex);
    try testing.expectEqual(4, info.queue_id);
    try testing.expectEqual(1000, info.uid);
    try testing.expectEqual(256, info.rx_ring_entries);
    try testing.expectEqual(512, info.tx_ring_entries);
    try testing.expectEqual(1024, info.umem_fill_ring_entries);
    try testing.expectEqual(2048, info.umem_completion_ring_entries);
    try testing.expectEqual(sd.XDPDiagUmem{
        .size = 0x1_0001_0000,
        .id = 5,
        .num_pages = 16,
        .chunk_size = 4096,
        .headroom = 256,
        .ifindex = 3,
        .queue_id = 4,
        .flags = sd.XDP_DU_F_ZEROCOPY,
        .refs = 2,
    }, info.umem.?);
    try testing.expectEqual(sd.XDPDiagStats{
        .rx_dropped = 0x8000_0000_0000_0001,
        .rx_invalid = 2,
        .rx_full = 3,
        .fill_ring_empty = 4,
        .tx_invalid = 5,
        .tx_ring_empty = 6,
    }, info.stats.?);
    try testing.expectEqual(0x80, info.mem_info.?.rcvbuf);
}

test "XDP attributes too short for their type stay unset" {
    try littleEndianOnly();
    var m = MsgBuf{};
    m.bytes(&xdp_msg);
    m.attr(sd.XDP_DIAG_INFO, &[_]u8{ 3, 0, 0, 0, 4, 0, 0 });
    m.attr(sd.XDP_DIAG_UID, &[_]u8{ 1, 2, 3 });
    m.attr(sd.XDP_DIAG_RX_RING, &[_]u8{1});
    m.attr(sd.XDP_DIAG_TX_RING, &.{});
    m.attr(sd.XDP_DIAG_UMEM_FILL_RING, &[_]u8{ 1, 2 });
    m.attr(sd.XDP_DIAG_UMEM_COMPLETION_RING, &[_]u8{ 1, 2, 3 });
    m.attr(sd.XDP_DIAG_UMEM, &rep(39, 1));
    m.attr(sd.XDP_DIAG_STATS, &rep(47, 1));
    const resp = sd.parseXDPDiagMsg(m.slice()).?;
    try testing.expectEqual(sd.XDPInfo{}, resp.xdp_info);
}

test "selecting an XDP socket by inode and cookie" {
    const all = [_]sd.XDPDiagInfoResp{
        .{ .xdp_diag_msg = .{ .ino = 10, .cookie = .{ 1, 0 } } },
        .{ .xdp_diag_msg = .{ .ino = 11, .cookie = .{ 2, 7 } } },
        .{ .xdp_diag_msg = .{ .ino = 11, .cookie = .{ 3, 0 } } },
    };
    try testing.expectEqual(1, (try sd.selectXDPSocket(&all, 10, sd.SOCK_ANY_COOKIE)).xdp_diag_msg.cookie[0]);
    try testing.expectEqual(1, (try sd.selectXDPSocket(&all, 10, 0)).xdp_diag_msg.cookie[0]);
    try testing.expectEqual(11, (try sd.selectXDPSocket(&all, 0, 0x7_0000_0002)).xdp_diag_msg.ino);
    try testing.expectEqual(3, (try sd.selectXDPSocket(&all, 11, 3)).xdp_diag_msg.cookie[0]);
    try testing.expectError(error.MultipleMatches, sd.selectXDPSocket(&all, 11, sd.SOCK_ANY_COOKIE));
    try testing.expectError(error.MultipleMatches, sd.selectXDPSocket(&all, 0, 0));
    try testing.expectError(error.NotFound, sd.selectXDPSocket(&all, 12, 0));
    try testing.expectError(error.NotFound, sd.selectXDPSocket(&all, 10, 2));
    try testing.expectError(error.NotFound, sd.selectXDPSocket(&.{}, 0, 0));
    try testing.expectEqual(10, (try sd.selectXDPSocket(all[0..1], 0, 0)).xdp_diag_msg.ino);
}

// --- Kernel tests ------------------------------------------------------------

const ENOENT = 2;
const EPERM = 1;
const EOPNOTSUPP = 95;
const ECONNABORTED = 103;

const loopback4: nl.Address = .{ .v4 = .{ 127, 0, 0, 1 } };
const loopback6: nl.Address = .{ .v6 = rep(15, 0) ++ [_]u8{1} };
const any4: nl.Address = .{ .v4 = .{ 0, 0, 0, 0 } };
const any6: nl.Address = .{ .v6 = @splat(0) };

fn sys(rc: usize) !usize {
    if (linux.errno(rc) != .SUCCESS) return error.SyscallFailed;
    return rc;
}

fn openDiag() !nl.NetlinkSocket {
    return nl.NetlinkSocket.open(sd.NETLINK_SOCK_DIAG) catch return error.SkipZigTest;
}

// Turns the failure of a request into a skip when the kernel has no diag
// module for the socket family.
fn unavailable(sock: *const nl.NetlinkSocket, err: anyerror) anyerror {
    if (err == error.NetlinkError and sock.last_errno == ENOENT) return error.SkipZigTest;
    return err;
}

fn inodeOf(fd: linux.fd_t) !u32 {
    var stx: linux.Statx = undefined;
    _ = try sys(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &stx));
    return @truncate(stx.ino);
}

fn inetSocket(v6: bool, sock_type: u32) !linux.fd_t {
    const rc = linux.socket(if (v6) linux.AF.INET6 else linux.AF.INET, sock_type | linux.SOCK.CLOEXEC, 0);
    // A kernel without IPv6.
    if (v6 and linux.errno(rc) == .AFNOSUPPORT) return error.SkipZigTest;
    return @intCast(try sys(rc));
}

const SockAddr = struct {
    storage: linux.sockaddr.storage,
    len: linux.socklen_t,

    fn of(ep: sd.Endpoint) SockAddr {
        var sa: SockAddr = .{ .storage = std.mem.zeroes(linux.sockaddr.storage), .len = 0 };
        switch (ep.ip) {
            .v4 => |a| {
                const in = linux.sockaddr.in{ .port = std.mem.nativeToBig(u16, ep.port), .addr = @bitCast(a) };
                @memcpy(std.mem.asBytes(&sa.storage)[0..@sizeOf(linux.sockaddr.in)], std.mem.asBytes(&in));
                sa.len = @sizeOf(linux.sockaddr.in);
            },
            .v6 => |a| {
                const in6 = linux.sockaddr.in6{ .port = std.mem.nativeToBig(u16, ep.port), .flowinfo = 0, .addr = a, .scope_id = 0 };
                @memcpy(std.mem.asBytes(&sa.storage)[0..@sizeOf(linux.sockaddr.in6)], std.mem.asBytes(&in6));
                sa.len = @sizeOf(linux.sockaddr.in6);
            },
        }
        return sa;
    }

    fn endpoint(self: *const SockAddr) sd.Endpoint {
        const raw = std.mem.asBytes(&self.storage);
        if (self.storage.family == linux.AF.INET6) {
            const in6 = nl.bytesAsValue(linux.sockaddr.in6, raw);
            return .{ .ip = .{ .v6 = in6.addr }, .port = std.mem.bigToNative(u16, in6.port) };
        }
        const in = nl.bytesAsValue(linux.sockaddr.in, raw);
        return .{ .ip = .{ .v4 = @bitCast(in.addr) }, .port = std.mem.bigToNative(u16, in.port) };
    }
};

fn bindTo(fd: linux.fd_t, ep: sd.Endpoint) !void {
    const sa = SockAddr.of(ep);
    const rc = linux.bind(fd, @ptrCast(&sa.storage), sa.len);
    // No IPv6 loopback address.
    if (ep.ip == .v6 and linux.errno(rc) == .ADDRNOTAVAIL) return error.SkipZigTest;
    _ = try sys(rc);
}

fn connectTo(fd: linux.fd_t, ep: sd.Endpoint) !void {
    const sa = SockAddr.of(ep);
    _ = try sys(linux.connect(fd, &sa.storage, sa.len));
}

fn localEndpoint(fd: linux.fd_t) !sd.Endpoint {
    var sa: SockAddr = .{ .storage = std.mem.zeroes(linux.sockaddr.storage), .len = @sizeOf(linux.sockaddr.storage) };
    _ = try sys(linux.getsockname(fd, @ptrCast(&sa.storage), &sa.len));
    return sa.endpoint();
}

fn waitReadable(fd: linux.fd_t) !void {
    var fds = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    const n = try sys(linux.poll(&fds, 1, 5000));
    if (n != 1) return error.Timeout;
}

fn setOpt(fd: linux.fd_t, level: i32, opt: u32, value: u32) !void {
    var v = value;
    _ = try sys(linux.setsockopt(fd, level, opt, @ptrCast(&v), @sizeOf(u32)));
}

fn getOpt(fd: linux.fd_t, level: i32, opt: u32) !u32 {
    var v: u32 = 0;
    var len: linux.socklen_t = @sizeOf(u32);
    _ = try sys(linux.getsockopt(fd, level, opt, @ptrCast(&v), &len));
    return v;
}

// A listening TCP socket on the loopback address with one established
// connection: `client` is the connecting end, `server` the accepted one.
const TcpPair = struct {
    listener: linux.fd_t,
    client: linux.fd_t,
    server: linux.fd_t,
    // Address of the listener, which is also the server end's.
    listen_ep: sd.Endpoint,
    client_ep: sd.Endpoint,

    fn open(v6: bool) !TcpPair {
        return openWith(v6, null);
    }

    // `prepare` runs on the client socket before it connects.
    fn openWith(v6: bool, prepare: ?*const fn (linux.fd_t) anyerror!void) !TcpPair {
        const listener = try inetSocket(v6, linux.SOCK.STREAM);
        errdefer _ = linux.close(listener);
        try bindTo(listener, .{ .ip = if (v6) loopback6 else loopback4, .port = 0 });
        _ = try sys(linux.listen(listener, 8));
        const listen_ep = try localEndpoint(listener);

        const client = try inetSocket(v6, linux.SOCK.STREAM);
        errdefer _ = linux.close(client);
        if (prepare) |f| try f(client);
        try connectTo(client, listen_ep);
        const client_ep = try localEndpoint(client);

        const server: linux.fd_t = @intCast(try sys(linux.accept4(listener, null, null, linux.SOCK.CLOEXEC)));
        return .{ .listener = listener, .client = client, .server = server, .listen_ep = listen_ep, .client_ep = client_ep };
    }

    fn close(self: *const TcpPair) void {
        _ = linux.close(self.client);
        _ = linux.close(self.server);
        _ = linux.close(self.listener);
    }
};

fn findSocket(list: []const sd.Socket, inode: u32) ?sd.Socket {
    for (list) |s| {
        if (s.inode == inode) return s;
    }
    return null;
}

fn findInfo(list: []const sd.InetDiagInfoResp, inode: u32) ?sd.InetDiagInfoResp {
    for (list) |s| {
        if (s.inet_diag_msg.inode == inode) return s;
    }
    return null;
}

fn findUnix(list: []const sd.UnixDiagInfoResp, inode: u32) ?sd.UnixDiagInfoResp {
    for (list) |s| {
        if (s.diag_msg.inode == inode) return s;
    }
    return null;
}

fn checkTcpDump(v6: bool) !void {
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(v6);
    defer pair.close();
    const family: u8 = if (v6) sd.AF_INET6 else sd.AF_INET;
    const loopback = if (v6) loopback6 else loopback4;

    const list = sd.socketDiagTCP(&sock, family, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(list);
    for (list) |s| try testing.expectEqual(family, s.family);

    const listener = findSocket(list, try inodeOf(pair.listener)).?;
    try testing.expectEqual(sd.TCP_LISTEN, listener.state);
    try testing.expectEqual(pair.listen_ep.port, listener.id.source_port);
    try testing.expectEqual(0, listener.id.destination_port);
    try testing.expect(listener.id.source.eql(loopback));
    try testing.expect(listener.id.destination.isZero());
    try testing.expectEqual(linux.getuid(), listener.uid);
    // The backlog given to listen().
    try testing.expectEqual(8, listener.wqueue);

    const client = findSocket(list, try inodeOf(pair.client)).?;
    try testing.expectEqual(sd.TCP_ESTABLISHED, client.state);
    try testing.expectEqual(pair.client_ep.port, client.id.source_port);
    try testing.expectEqual(pair.listen_ep.port, client.id.destination_port);
    try testing.expect(client.id.source.eql(loopback));
    try testing.expect(client.id.destination.eql(loopback));
    try testing.expectEqual(linux.getuid(), client.uid);
    try testing.expect(client.id.cookie64() != 0);

    const server = findSocket(list, try inodeOf(pair.server)).?;
    try testing.expectEqual(sd.TCP_ESTABLISHED, server.state);
    try testing.expectEqual(pair.listen_ep.port, server.id.source_port);
    try testing.expectEqual(pair.client_ep.port, server.id.destination_port);
    try testing.expect(server.id.cookie64() != client.id.cookie64());
}

test "kernel: TCP sockets over IPv4 are listed" {
    try checkTcpDump(false);
}

test "kernel: TCP sockets over IPv6 are listed" {
    try checkTcpDump(true);
}

fn checkSocketGetTcp(v6: bool) !void {
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(v6);
    defer pair.close();

    const client = sd.socketGet(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.listen_ep) catch |err| return unavailable(&sock, err);
    try testing.expectEqual(try inodeOf(pair.client), client.inode);
    try testing.expectEqual(sd.TCP_ESTABLISHED, client.state);
    try testing.expectEqual(pair.client_ep.port, client.id.source_port);
    try testing.expectEqual(pair.listen_ep.port, client.id.destination_port);
    try testing.expect(client.id.source.eql(pair.client_ep.ip));
    try testing.expect(client.id.destination.eql(pair.listen_ep.ip));
    try testing.expectEqual(linux.getuid(), client.uid);

    // The accepted end has the same endpoints the other way around.
    const server = try sd.socketGet(&sock, sd.IPPROTO_TCP, pair.listen_ep, pair.client_ep);
    try testing.expectEqual(try inodeOf(pair.server), server.inode);

    // The listener is the socket without a remote endpoint.
    const any = if (v6) any6 else any4;
    const listener = try sd.socketGet(&sock, sd.IPPROTO_TCP, pair.listen_ep, .{ .ip = any, .port = 0 });
    try testing.expectEqual(try inodeOf(pair.listener), listener.inode);
    try testing.expectEqual(sd.TCP_LISTEN, listener.state);

    // Same ports, other address: the kernel matches by port, the addresses
    // are compared in user space.
    const other = if (v6) any6 else nl.Address{ .v4 = .{ 127, 0, 0, 2 } };
    try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_TCP, .{ .ip = other, .port = pair.client_ep.port }, pair.listen_ep));
    try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_TCP, pair.client_ep, .{ .ip = other, .port = pair.listen_ep.port }));
    // No such connection.
    try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.client_ep));

    if (!v6) {
        const mapped = sd.Endpoint{ .ip = pair.client_ep.ip.toV4Mapped(), .port = pair.client_ep.port };
        const again = try sd.socketGet(&sock, sd.IPPROTO_TCP, mapped, pair.listen_ep);
        try testing.expectEqual(client.inode, again.inode);
    }
}

test "kernel: socketGet finds TCP sockets over IPv4" {
    try checkSocketGetTcp(false);
}

test "kernel: socketGet finds TCP sockets over IPv6" {
    try checkSocketGetTcp(true);
}

fn checkTcpInfo(v6: bool) !void {
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(v6);
    defer pair.close();
    const family: u8 = if (v6) sd.AF_INET6 else sd.AF_INET;

    const payload: [1000]u8 = @splat('x');
    try testing.expectEqual(payload.len, try sys(linux.write(pair.client, &payload, payload.len)));
    try waitReadable(pair.server);

    const list = sd.socketDiagTCPInfo(&sock, family, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(list);
    for (list) |s| try testing.expectEqual(family, s.inet_diag_msg.family);

    const client = findInfo(list, try inodeOf(pair.client)).?;
    const ci = client.tcp_info.?;
    try testing.expectEqual(sd.TCP_ESTABLISHED, ci.state);
    try testing.expectEqual(payload.len, ci.bytes_sent);
    try testing.expectEqual(0, ci.bytes_received);
    try testing.expect(ci.snd_mss > 0);
    try testing.expect(ci.snd_cwnd > 0);
    try testing.expect(ci.rto > 0);
    try testing.expectEqual(pair.listen_ep.port, client.inet_diag_msg.id.destination_port);

    // The socket option returns the same structure.
    var raw: [@sizeOf(sd.TCPInfo) + 64]u8 = undefined;
    var raw_len: linux.socklen_t = raw.len;
    _ = try sys(linux.getsockopt(pair.client, linux.IPPROTO.TCP, linux.TCP.INFO, &raw, &raw_len));
    const direct = sd.parseTCPInfo(raw[0..raw_len]);
    try testing.expectEqual(@min(raw_len, @sizeOf(sd.TCPInfo)), client.tcp_info_len);
    try testing.expectEqual(direct.options, ci.options);
    try testing.expectEqual(direct.wscale, ci.wscale);
    try testing.expectEqual(direct.snd_mss, ci.snd_mss);
    try testing.expectEqual(direct.advmss, ci.advmss);
    try testing.expectEqual(direct.pmtu, ci.pmtu);
    try testing.expectEqual(direct.bytes_sent, ci.bytes_sent);
    try testing.expectEqual(direct.snd_wnd, ci.snd_wnd);
    // Both ends use the same receive buffer defaults, hence the same scale.
    try testing.expect(ci.sndWscale() > 0);
    try testing.expectEqual(ci.sndWscale(), ci.rcvWscale());

    const server = findInfo(list, try inodeOf(pair.server)).?;
    try testing.expectEqual(payload.len, server.inet_diag_msg.rqueue);
    try testing.expectEqual(payload.len, server.tcp_info.?.bytes_received);
    try testing.expectEqual(0, server.tcp_info.?.bytes_sent);
    try testing.expectEqual(pair.listen_ep.port, server.inet_diag_msg.id.source_port);

    const listener = findInfo(list, try inodeOf(pair.listener)).?;
    try testing.expectEqual(sd.TCP_LISTEN, listener.tcp_info.?.state);
}

test "kernel: tcp_info of TCP sockets over IPv4" {
    try checkTcpInfo(false);
}

test "kernel: tcp_info of TCP sockets over IPv6" {
    try checkTcpInfo(true);
}

test "kernel: inet extensions over IPv4" {
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(false);
    defer pair.close();

    try setOpt(pair.client, linux.IPPROTO.IP, linux.IP.TOS, 0x10);
    _ = try sys(linux.shutdown(pair.client, linux.SHUT.WR));

    const ext = sd.inetDiagExt(sd.INET_DIAG_MEMINFO) | sd.inetDiagExt(sd.INET_DIAG_INFO) |
        sd.inetDiagExt(sd.INET_DIAG_CONG) | sd.inetDiagExt(sd.INET_DIAG_TOS) |
        sd.inetDiagExt(sd.INET_DIAG_SKMEMINFO);
    // The kernel reports only the sockets with this local port.
    const list = sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .ext = ext,
        .states = sd.ALL_STATES,
        .id = .{ .source_port = pair.client_ep.port },
    }, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(list);
    try testing.expect(list.len >= 1);
    for (list) |s| try testing.expectEqual(pair.client_ep.port, s.inet_diag_msg.id.source_port);

    const client = findInfo(list, try inodeOf(pair.client)).?;
    try testing.expectEqual(0x10, client.tos.?);
    try testing.expectEqual(null, client.tclass);
    try testing.expectEqual(sd.SEND_SHUTDOWN, client.shutdown.?);
    try testing.expect(client.memory != null);
    try testing.expect(client.tcp_info != null);
    try testing.expectEqual(try getOpt(pair.client, linux.SOL.SOCKET, linux.SO.RCVBUF), client.sk_mem_info.?.rcvbuf);
    try testing.expectEqual(try getOpt(pair.client, linux.SOL.SOCKET, linux.SO.SNDBUF), client.sk_mem_info.?.sndbuf);
    if (client.sockopt) |opt| try testing.expect(opt.is_icsk);

    var name: [sd.TCP_CA_NAME_MAX]u8 = @splat(0);
    var name_len: linux.socklen_t = name.len;
    _ = try sys(linux.getsockopt(pair.client, linux.IPPROTO.TCP, linux.TCP.CONGESTION, &name, &name_len));
    try testing.expect(client.getCong().len > 0);
    try testing.expectEqualStrings(std.mem.sliceTo(&name, 0), client.getCong());

    // Without extensions only the attributes the kernel always sends remain.
    const plain = try sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .states = sd.ALL_STATES,
        .id = .{ .source_port = pair.listen_ep.port, .destination_port = pair.client_ep.port },
    }, testing.allocator);
    defer testing.allocator.free(plain);
    try testing.expectEqual(1, plain.len);
    try testing.expectEqual(try inodeOf(pair.server), plain[0].inet_diag_msg.inode);
    try testing.expectEqual(null, plain[0].tcp_info);
    try testing.expectEqual(null, plain[0].tos);
    try testing.expectEqual(null, plain[0].memory);
    try testing.expectEqual(null, plain[0].sk_mem_info);
    try testing.expectEqualStrings("", plain[0].getCong());
    // The peer's shutdown has arrived.
    try waitReadable(pair.server);
    const after = try sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .states = @as(u32, 1) << sd.TCP_CLOSE_WAIT,
        .id = .{ .source_port = pair.listen_ep.port, .destination_port = pair.client_ep.port },
    }, testing.allocator);
    defer testing.allocator.free(after);
    try testing.expectEqual(1, after.len);
    try testing.expectEqual(sd.TCP_CLOSE_WAIT, after[0].inet_diag_msg.state);
    try testing.expectEqual(sd.RCV_SHUTDOWN, after[0].shutdown.?);

    // The state mask is applied by the kernel.
    const none = try sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .states = @as(u32, 1) << sd.TCP_LISTEN,
        .id = .{ .source_port = pair.listen_ep.port, .destination_port = pair.client_ep.port },
    }, testing.allocator);
    defer testing.allocator.free(none);
    try testing.expectEqual(0, none.len);
}

test "kernel: inet extensions over IPv6" {
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(true);
    defer pair.close();

    try setOpt(pair.client, linux.IPPROTO.IPV6, linux.IPV6.TCLASS, 0x20);

    const list = sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET6,
        .protocol = sd.IPPROTO_TCP,
        .ext = sd.inetDiagExt(sd.INET_DIAG_TCLASS),
        .states = sd.ALL_STATES,
        .id = .{ .source_port = pair.client_ep.port, .destination_port = pair.listen_ep.port },
    }, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(list);
    try testing.expectEqual(1, list.len);
    try testing.expectEqual(try inodeOf(pair.client), list[0].inet_diag_msg.inode);
    try testing.expectEqual(0x20, list[0].tclass.?);
    try testing.expectEqual(0, list[0].shutdown.?);
    try testing.expectEqual(null, list[0].tcp_info);
    // Only reported for sockets that are listening or closed.
    try testing.expectEqual(null, list[0].v6only);

    const listeners = try sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET6,
        .protocol = sd.IPPROTO_TCP,
        .ext = sd.inetDiagExt(sd.INET_DIAG_TCLASS),
        .states = @as(u32, 1) << sd.TCP_LISTEN,
        .id = .{ .source_port = pair.listen_ep.port },
    }, testing.allocator);
    defer testing.allocator.free(listeners);
    try testing.expectEqual(1, listeners.len);
    try testing.expectEqual(try inodeOf(pair.listener), listeners[0].inet_diag_msg.inode);
    try testing.expectEqual(0, listeners[0].tclass.?);
    const v6only = try getOpt(pair.listener, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY);
    try testing.expectEqual(v6only != 0, listeners[0].v6only.?);
}

// Two UDP sockets on the loopback address connected to each other.
const UdpPair = struct {
    a: linux.fd_t,
    b: linux.fd_t,
    a_ep: sd.Endpoint,
    b_ep: sd.Endpoint,

    fn open(v6: bool) !UdpPair {
        const loopback = if (v6) loopback6 else loopback4;
        const a = try inetSocket(v6, linux.SOCK.DGRAM);
        errdefer _ = linux.close(a);
        try bindTo(a, .{ .ip = loopback, .port = 0 });
        const b = try inetSocket(v6, linux.SOCK.DGRAM);
        errdefer _ = linux.close(b);
        try bindTo(b, .{ .ip = loopback, .port = 0 });
        const a_ep = try localEndpoint(a);
        const b_ep = try localEndpoint(b);
        try connectTo(a, b_ep);
        try connectTo(b, a_ep);
        return .{ .a = a, .b = b, .a_ep = a_ep, .b_ep = b_ep };
    }

    fn close(self: *const UdpPair) void {
        _ = linux.close(self.a);
        _ = linux.close(self.b);
    }
};

fn checkUdp(v6: bool) !void {
    var sock = try openDiag();
    defer sock.close();
    const pair = try UdpPair.open(v6);
    defer pair.close();
    const family: u8 = if (v6) sd.AF_INET6 else sd.AF_INET;

    const list = sd.socketDiagUDP(&sock, family, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(list);
    for (list) |s| try testing.expectEqual(family, s.family);

    const a = findSocket(list, try inodeOf(pair.a)).?;
    try testing.expectEqual(pair.a_ep.port, a.id.source_port);
    try testing.expectEqual(pair.b_ep.port, a.id.destination_port);
    try testing.expect(a.id.source.eql(pair.a_ep.ip));
    try testing.expect(a.id.destination.eql(pair.b_ep.ip));
    try testing.expectEqual(linux.getuid(), a.uid);
    try testing.expectEqual(0, a.rqueue);

    const got = try sd.socketGet(&sock, sd.IPPROTO_UDP, pair.b_ep, pair.a_ep);
    try testing.expectEqual(try inodeOf(pair.b), got.inode);
    try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_UDP, pair.b_ep, pair.b_ep));
    // The same ports name no TCP socket.
    try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_TCP, pair.b_ep, pair.a_ep));

    // A datagram waiting in b's receive queue.
    try testing.expectEqual(10, try sys(linux.write(pair.a, "0123456789", 10)));
    try waitReadable(pair.b);
    const infos = try sd.socketDiagUDPInfo(&sock, family, testing.allocator);
    defer testing.allocator.free(infos);
    for (infos) |s| try testing.expectEqual(family, s.inet_diag_msg.family);
    const b = findInfo(infos, try inodeOf(pair.b)).?;
    try testing.expect(b.inet_diag_msg.rqueue > 0);
    try testing.expectEqual(b.inet_diag_msg.rqueue, b.memory.?.rmem);
    try testing.expectEqual(null, b.tcp_info);
    const idle = findInfo(infos, try inodeOf(pair.a)).?;
    try testing.expectEqual(0, idle.memory.?.rmem);
}

test "kernel: UDP sockets over IPv4" {
    try checkUdp(false);
}

test "kernel: UDP sockets over IPv6" {
    try checkUdp(true);
}

// An IPv4 client connected to a listener on the IPv6 wildcard address: the
// accepted end is an IPv6 socket with v4-mapped addresses.
const DualStackPair = struct {
    listener: linux.fd_t,
    client: linux.fd_t,
    server: linux.fd_t,
    server_ep: sd.Endpoint,
    client_ep: sd.Endpoint,

    fn open() !DualStackPair {
        const listener = try inetSocket(true, linux.SOCK.STREAM);
        errdefer _ = linux.close(listener);
        try setOpt(listener, linux.IPPROTO.IPV6, IPV6_V6ONLY, 0);
        try bindTo(listener, .{ .ip = any6, .port = 0 });
        _ = try sys(linux.listen(listener, 8));
        const server_ep = sd.Endpoint{ .ip = loopback4, .port = (try localEndpoint(listener)).port };

        const client = try inetSocket(false, linux.SOCK.STREAM);
        errdefer _ = linux.close(client);
        try connectTo(client, server_ep);
        const client_ep = try localEndpoint(client);
        const server: linux.fd_t = @intCast(try sys(linux.accept4(listener, null, null, linux.SOCK.CLOEXEC)));
        return .{ .listener = listener, .client = client, .server = server, .server_ep = server_ep, .client_ep = client_ep };
    }

    fn close(self: *const DualStackPair) void {
        _ = linux.close(self.client);
        _ = linux.close(self.server);
        _ = linux.close(self.listener);
    }
};

const IPV6_V6ONLY = 26;

test "kernel: socketGet finds an IPv6 socket by its IPv4 endpoints" {
    var sock = try openDiag();
    defer sock.close();
    const pair = try DualStackPair.open();
    defer pair.close();

    const inode = try inodeOf(pair.server);
    const by_v4 = sd.socketGet(&sock, sd.IPPROTO_TCP, pair.server_ep, pair.client_ep) catch |err| return unavailable(&sock, err);
    try testing.expectEqual(inode, by_v4.inode);
    try testing.expectEqual(sd.AF_INET6, by_v4.family);

    const by_mapped = try sd.socketGet(
        &sock,
        sd.IPPROTO_TCP,
        .{ .ip = pair.server_ep.ip.toV4Mapped(), .port = pair.server_ep.port },
        .{ .ip = pair.client_ep.ip.toV4Mapped(), .port = pair.client_ep.port },
    );
    try testing.expectEqual(inode, by_mapped.inode);

    // The client end is an IPv4 socket.
    const client = try sd.socketGet(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.server_ep);
    try testing.expectEqual(try inodeOf(pair.client), client.inode);
}

test "kernel: destroying a socket needs privileges" {
    if (linux.getuid() == 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(false);
    defer pair.close();

    try testing.expectError(error.NetlinkError, sd.socketDestroy(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.listen_ep));
    try testing.expectEqual(EPERM, sock.last_errno);
    try testing.expectEqual(0, try getOpt(pair.client, linux.SOL.SOCKET, linux.SO.ERROR));
}

fn unixPair() ![2]linux.fd_t {
    var fds: [2]linux.fd_t = undefined;
    _ = try sys(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fds));
    return fds;
}

test "kernel: unix socket pair" {
    var sock = try openDiag();
    defer sock.close();
    const fds = try unixPair();
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const ino = [2]u32{ try inodeOf(fds[0]), try inodeOf(fds[1]) };
    try testing.expectEqual(5, try sys(linux.write(fds[0], "hello", 5)));

    const basic = sd.unixSocketDiag(&sock, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(basic);
    var seen: usize = 0;
    for (basic) |u| {
        try testing.expectEqual(sd.AF_UNIX, u.family);
        if (u.inode != ino[0] and u.inode != ino[1]) continue;
        seen += 1;
        try testing.expectEqual(linux.SOCK.STREAM, u.type_);
        try testing.expectEqual(sd.TCP_ESTABLISHED, u.state);
        try testing.expect(u.cookie64() != 0);
    }
    try testing.expectEqual(2, seen);

    const infos = try sd.unixSocketDiagInfo(&sock, testing.allocator);
    defer testing.allocator.free(infos);
    const a = findUnix(infos, ino[0]).?;
    const b = findUnix(infos, ino[1]).?;
    try testing.expectEqual(ino[1], a.peer.?);
    try testing.expectEqual(ino[0], b.peer.?);
    try testing.expectEqual(null, a.getName());
    try testing.expectEqual(0, a.queue.?.rqueue);
    try testing.expectEqual(5, b.queue.?.rqueue);
    try testing.expectEqual(0, a.shutdown.?);
    // Not requested.
    try testing.expectEqual(null, a.uid);
    try testing.expectEqual(null, a.mem_info);
    try testing.expectEqual(null, a.getIcons());

    _ = try sys(linux.shutdown(fds[0], linux.SHUT.WR));
    const all = try sd.unixSocketDiagShow(&sock, sd.UDIAG_SHOW_ALL, testing.allocator);
    defer testing.allocator.free(all);
    const a2 = findUnix(all, ino[0]).?;
    const b2 = findUnix(all, ino[1]).?;
    try testing.expectEqual(linux.getuid(), a2.uid.?);
    try testing.expectEqual(sd.SEND_SHUTDOWN, a2.shutdown.?);
    try testing.expectEqual(sd.RCV_SHUTDOWN, b2.shutdown.?);
    try testing.expectEqual(try getOpt(fds[0], linux.SOL.SOCKET, linux.SO.SNDBUF), a2.mem_info.?.sndbuf);
    try testing.expect(b2.mem_info.?.rmem_alloc > 0 or a2.mem_info.?.wmem_alloc > 0);
    try testing.expectEqual(null, a2.vfs);
    try testing.expectEqual(null, a2.getIcons());
}

fn unixAddress(name: []const u8) SockAddr {
    var un = linux.sockaddr.un{ .path = @splat(0) };
    @memcpy(un.path[0..name.len], name);
    var sa: SockAddr = .{ .storage = std.mem.zeroes(linux.sockaddr.storage), .len = @intCast(@offsetOf(linux.sockaddr.un, "path") + name.len) };
    @memcpy(std.mem.asBytes(&sa.storage)[0..@sizeOf(linux.sockaddr.un)], std.mem.asBytes(&un));
    return sa;
}

test "kernel: unix listener with an abstract name and a pending connection" {
    var sock = try openDiag();
    defer sock.close();

    var name_buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "\x00zig-sock-diag-test-{d}", .{linux.getpid()});
    const sa = unixAddress(name);

    const listener: linux.fd_t = @intCast(try sys(linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0)));
    defer _ = linux.close(listener);
    _ = try sys(linux.bind(listener, @ptrCast(&sa.storage), sa.len));
    _ = try sys(linux.listen(listener, 4));
    const client: linux.fd_t = @intCast(try sys(linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0)));
    defer _ = linux.close(client);
    _ = try sys(linux.connect(client, &sa.storage, sa.len));

    const all = sd.unixSocketDiagShow(&sock, sd.UDIAG_SHOW_ALL, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(all);

    const l = findUnix(all, try inodeOf(listener)).?;
    try testing.expectEqual(linux.SOCK.SEQPACKET, l.diag_msg.type_);
    try testing.expectEqual(sd.TCP_LISTEN, l.diag_msg.state);
    try testing.expectEqualSlices(u8, name, l.getName().?);
    try testing.expectEqual(1, l.getIcons().?.len);
    try testing.expectEqual(1, l.icons_total);
    try testing.expectEqual(sd.QueueInfo{ .rqueue = 1, .wqueue = 4 }, l.queue.?);
    try testing.expectEqual(linux.getuid(), l.uid.?);
    try testing.expectEqual(null, l.peer);
    // Not bound to a file.
    try testing.expectEqual(null, l.vfs);

    const c = findUnix(all, try inodeOf(client)).?;
    try testing.expectEqual(sd.TCP_ESTABLISHED, c.diag_msg.state);
    try testing.expectEqual(null, c.getName());
    try testing.expectEqual(null, c.getIcons());
    // The peer is the connection the listener has pending, which has no
    // inode of its own until it is accepted.
    try testing.expect(c.peer != null);

    // Only listeners.
    var req = nl.NetlinkRequest.init(sd.SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    sd.buildUnixDiagRequest(&req, &.{ .states = @as(u32, 1) << sd.TCP_LISTEN, .show = sd.UDIAG_SHOW_NAME });
    const msgs = try req.executeAlloc(&sock, testing.allocator);
    defer {
        for (msgs) |m| testing.allocator.free(m);
        testing.allocator.free(msgs);
    }
    var found = false;
    for (msgs) |m| {
        const u = sd.parseUnixDiagMsg(m).?;
        try testing.expectEqual(sd.TCP_LISTEN, u.diag_msg.state);
        if (u.getName()) |n| found = found or std.mem.eql(u8, n, name);
    }
    try testing.expect(found);
}

// --- Integration tests (root) ------------------------------------------------

test "integration: unix socket bound to a file reports the file" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();

    var path_buf: [64]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buf, "/tmp/zig-sock-diag-test-{d}.sock", .{linux.getpid()}, 0);
    const sa = unixAddress(path);
    const fd: linux.fd_t = @intCast(try sys(linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0)));
    defer _ = linux.close(fd);
    _ = try sys(linux.bind(fd, @ptrCast(&sa.storage), sa.len));
    defer _ = linux.unlink(path);

    var stx: linux.Statx = undefined;
    _ = try sys(linux.statx(linux.AT.FDCWD, path, 0, .{ .INO = true }, &stx));

    const all = sd.unixSocketDiagShow(&sock, sd.UDIAG_SHOW_NAME | sd.UDIAG_SHOW_VFS, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(all);
    const u = findUnix(all, try inodeOf(fd)).?;
    try testing.expectEqual(linux.SOCK.DGRAM, u.diag_msg.type_);
    try testing.expectEqual(sd.TCP_CLOSE, u.diag_msg.state);
    try testing.expectEqualStrings(path, u.getName().?);
    try testing.expectEqual(@as(u32, @truncate(stx.ino)), u.vfs.?.ino);
    try testing.expect(u.vfs.?.dev != 0);
    try testing.expectEqual(null, u.queue);
    try testing.expectEqual(null, u.peer);
}

test "integration: the socket mark is reported to root" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(false);
    defer pair.close();
    try setOpt(pair.client, linux.SOL.SOCKET, linux.SO.MARK, 0x1234);

    const list = sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .states = sd.ALL_STATES,
        .id = .{ .source_port = pair.client_ep.port, .destination_port = pair.listen_ep.port },
    }, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(list);
    try testing.expectEqual(1, list.len);
    try testing.expectEqual(0x1234, list[0].mark.?);
    try testing.expectEqual(0, list[0].inet_diag_msg.uid);
}

fn useBbr(fd: linux.fd_t) anyerror!void {
    const rc = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.CONGESTION, "bbr", 3);
    // The kernel has no BBR.
    if (linux.errno(rc) == .NOENT) return error.SkipZigTest;
    _ = try sys(rc);
}

test "integration: BBR state of a TCP socket" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.openWith(false, useBbr);
    defer pair.close();
    const payload: [4000]u8 = @splat('x');
    try testing.expectEqual(payload.len, try sys(linux.write(pair.client, &payload, payload.len)));
    try waitReadable(pair.server);

    const list = sd.socketDiagInet(&sock, &.{
        .family = sd.AF_INET,
        .protocol = sd.IPPROTO_TCP,
        .ext = sd.tcp_info_ext | sd.inetDiagExt(sd.INET_DIAG_CONG),
        .states = sd.TCPF_ALL,
        .id = .{ .source_port = pair.client_ep.port, .destination_port = pair.listen_ep.port },
    }, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(list);
    try testing.expectEqual(1, list.len);
    try testing.expectEqualStrings("bbr", list[0].getCong());
    const bbr = list[0].tcp_bbr_info.?;
    try testing.expect(bbr.pacing_gain > 0);
    try testing.expect(bbr.cwnd_gain > 0);
    try testing.expectEqual(null, list[0].tcp_vegas_info);
    try testing.expect(list[0].tcp_info != null);
}

fn checkDestroyTcp(v6: bool) !void {
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.open(v6);
    defer pair.close();

    sd.socketDestroy(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.listen_ep) catch |err| {
        // A kernel built without CONFIG_INET_DIAG_DESTROY.
        if (err == error.NetlinkError and sock.last_errno == EOPNOTSUPP) return error.SkipZigTest;
        return unavailable(&sock, err);
    };
    try testing.expectEqual(ECONNABORTED, try getOpt(pair.client, linux.SOL.SOCKET, linux.SO.ERROR));
    try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.listen_ep));

    // The peer was reset.
    try waitReadable(pair.server);
    var buf: [8]u8 = undefined;
    try testing.expectEqual(linux.E.CONNRESET, linux.errno(linux.read(pair.server, &buf, buf.len)));

    // The listener is untouched, and there is nothing left to destroy.
    const any = if (v6) any6 else any4;
    _ = try sd.socketGet(&sock, sd.IPPROTO_TCP, pair.listen_ep, .{ .ip = any, .port = 0 });
    try testing.expectError(error.NotFound, sd.socketDestroy(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.listen_ep));
}

test "integration: destroying a TCP socket over IPv4" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try checkDestroyTcp(false);
}

test "integration: destroying a TCP socket over IPv6" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try checkDestroyTcp(true);
}

fn checkDestroyUdp(v6: bool) !void {
    var sock = try openDiag();
    defer sock.close();
    const pair = try UdpPair.open(v6);
    defer pair.close();

    sd.socketDestroy(&sock, sd.IPPROTO_UDP, pair.a_ep, pair.b_ep) catch |err| {
        if (err == error.NetlinkError and sock.last_errno == EOPNOTSUPP) return error.SkipZigTest;
        return unavailable(&sock, err);
    };
    try testing.expectEqual(ECONNABORTED, try getOpt(pair.a, linux.SOL.SOCKET, linux.SO.ERROR));
    try testing.expectEqual(0, try getOpt(pair.b, linux.SOL.SOCKET, linux.SO.ERROR));
    // The destroyed socket is disconnected; the other one is untouched.
    try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_UDP, pair.a_ep, pair.b_ep));
    _ = try sd.socketGet(&sock, sd.IPPROTO_UDP, pair.b_ep, pair.a_ep);
}

test "integration: destroying a UDP socket over IPv4" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try checkDestroyUdp(false);
}

test "integration: destroying a UDP socket over IPv6" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try checkDestroyUdp(true);
}

// Runs socketDestroy; skips the test on a kernel built without
// CONFIG_INET_DIAG_DESTROY.
fn destroy(sock: *nl.NetlinkSocket, protocol: u8, local: sd.Endpoint, remote: sd.Endpoint) !void {
    sd.socketDestroy(sock, protocol, local, remote) catch |err| {
        if (err == error.NetlinkError and sock.last_errno == EOPNOTSUPP) return error.SkipZigTest;
        return err;
    };
}

test "integration: destroying an unknown connection spares the listener on its port" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();

    inline for (.{ false, true }) |v6| {
        const any: sd.Endpoint = .{ .ip = if (v6) any6 else any4, .port = 0 };
        const stranger: sd.Endpoint = .{ .ip = if (v6) loopback6 else loopback4, .port = 1 };

        const pair = try TcpPair.open(v6);
        defer pair.close();
        try testing.expectError(error.NotFound, destroy(&sock, sd.IPPROTO_TCP, pair.listen_ep, stranger));
        _ = try sd.socketGet(&sock, sd.IPPROTO_TCP, pair.listen_ep, any);
        // Named by its own endpoints, the listener is destroyed.
        try destroy(&sock, sd.IPPROTO_TCP, pair.listen_ep, any);
        try testing.expectError(error.NotFound, sd.socketGet(&sock, sd.IPPROTO_TCP, pair.listen_ep, any));

        const udp = try inetSocket(v6, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        try bindTo(udp, .{ .ip = stranger.ip, .port = 0 });
        const udp_ep = try localEndpoint(udp);
        try testing.expectError(error.NotFound, destroy(&sock, sd.IPPROTO_UDP, udp_ep, stranger));
        _ = try sd.socketGet(&sock, sd.IPPROTO_UDP, udp_ep, any);
        try testing.expectEqual(0, try getOpt(udp, linux.SOL.SOCKET, linux.SO.ERROR));
    }
}

test "integration: destroying an IPv6 socket by its IPv4 endpoints" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();
    const pair = try DualStackPair.open();
    defer pair.close();

    try destroy(&sock, sd.IPPROTO_TCP, pair.server_ep, pair.client_ep);
    try testing.expectEqual(ECONNABORTED, try getOpt(pair.server, linux.SOL.SOCKET, linux.SO.ERROR));
}

fn bindToLoopbackDevice(fd: linux.fd_t) anyerror!void {
    _ = try sys(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.BINDTODEVICE, "lo", 3));
}

test "integration: destroying a socket bound to a device" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();
    const pair = try TcpPair.openWith(false, bindToLoopbackDevice);
    defer pair.close();

    try destroy(&sock, sd.IPPROTO_TCP, pair.client_ep, pair.listen_ep);
    try testing.expectEqual(ECONNABORTED, try getOpt(pair.client, linux.SOL.SOCKET, linux.SO.ERROR));
}

test "integration: destroying refuses to choose between equal sockets" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();

    var fds: [2]linux.fd_t = undefined;
    var ep = sd.Endpoint{ .ip = loopback4, .port = 0 };
    for (&fds, 0..) |*fd, i| {
        errdefer for (fds[0..i]) |open_fd| {
            _ = linux.close(open_fd);
        };
        fd.* = try inetSocket(false, linux.SOCK.DGRAM);
        errdefer _ = linux.close(fd.*);
        try setOpt(fd.*, linux.SOL.SOCKET, linux.SO.REUSEPORT, 1);
        try bindTo(fd.*, ep);
        ep = try localEndpoint(fd.*);
    }
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };

    try testing.expectError(error.MultipleMatches, destroy(&sock, sd.IPPROTO_UDP, ep, .{ .ip = any4, .port = 0 }));
    for (fds) |fd| try testing.expectEqual(0, try getOpt(fd, linux.SOL.SOCKET, linux.SO.ERROR));
}

fn xdpSocket() !linux.fd_t {
    const rc = linux.socket(linux.AF.XDP, linux.SOCK.RAW | linux.SOCK.CLOEXEC, 0);
    // A kernel without AF_XDP sockets.
    if (linux.errno(rc) == .AFNOSUPPORT) return error.SkipZigTest;
    return @intCast(try sys(rc));
}

test "integration: unbound XDP socket" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();
    const fd = try xdpSocket();
    defer _ = linux.close(fd);
    const ino = try inodeOf(fd);

    const xsk = sd.socketXDPGetInfo(&sock, ino, sd.SOCK_ANY_COOKIE) catch |err| return unavailable(&sock, err);
    try testing.expectEqual(sd.AF_XDP, xsk.xdp_diag_msg.family);
    try testing.expectEqual(linux.SOCK.RAW, xsk.xdp_diag_msg.type_);
    try testing.expectEqual(ino, xsk.xdp_diag_msg.ino);
    try testing.expectEqual(0, xsk.xdp_info.ifindex);
    try testing.expectEqual(0, xsk.xdp_info.uid);
    try testing.expectEqual(0, xsk.xdp_info.rx_ring_entries);
    try testing.expectEqual(null, xsk.xdp_info.umem);
    try testing.expectEqual(sd.XDPDiagStats{}, xsk.xdp_info.stats.?);

    // By cookie alone, and by both.
    const cookie = xsk.xdp_diag_msg.cookie64();
    try testing.expect(cookie != 0);
    try testing.expectEqual(ino, (try sd.socketXDPGetInfo(&sock, 0, cookie)).xdp_diag_msg.ino);
    try testing.expectEqual(ino, (try sd.socketXDPGetInfo(&sock, ino, cookie)).xdp_diag_msg.ino);
    try testing.expectError(error.NotFound, sd.socketXDPGetInfo(&sock, ino, cookie + 1));
    try testing.expectError(error.NotFound, sd.socketXDPGetInfo(&sock, ino + 1, cookie));

    const fd2 = try xdpSocket();
    defer _ = linux.close(fd2);
    try testing.expectError(error.MultipleMatches, sd.socketXDPGetInfo(&sock, 0, sd.SOCK_ANY_COOKIE));
    const all = try sd.socketDiagXDP(&sock, testing.allocator);
    defer testing.allocator.free(all);
    try testing.expectEqual(2, all.len);
}

var umem_area: [16 * 4096]u8 align(4096) = undefined;

test "integration: XDP socket bound to the loopback interface" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var sock = try openDiag();
    defer sock.close();
    const fd = try xdpSocket();
    defer _ = linux.close(fd);

    const reg = linux.xdp_umem_reg{
        .addr = @intFromPtr(&umem_area),
        .len = umem_area.len,
        .chunk_size = 4096,
        .headroom = 0,
        .flags = 0,
    };
    _ = try sys(linux.setsockopt(fd, linux.SOL.XDP, linux.XDP.UMEM_REG, @ptrCast(&reg), @sizeOf(linux.xdp_umem_reg)));
    try setOpt(fd, linux.SOL.XDP, linux.XDP.UMEM_FILL_RING, 128);
    try setOpt(fd, linux.SOL.XDP, linux.XDP.UMEM_COMPLETION_RING, 256);
    try setOpt(fd, linux.SOL.XDP, linux.XDP.RX_RING, 64);
    try setOpt(fd, linux.SOL.XDP, linux.XDP.TX_RING, 32);
    // The loopback interface is always index 1.
    const sa = linux.sockaddr.xdp{ .flags = linux.XDP.COPY, .ifindex = 1, .queue_id = 0, .shared_umem_fd = 0 };
    _ = try sys(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.xdp)));

    const ino = try inodeOf(fd);
    const all = sd.socketDiagXDPShow(&sock, sd.xdp_info_show | sd.XDP_SHOW_MEMINFO, testing.allocator) catch |err| return unavailable(&sock, err);
    defer testing.allocator.free(all);
    const xsk = try sd.selectXDPSocket(all, ino, 0);
    const info = xsk.xdp_info;
    try testing.expectEqual(1, info.ifindex);
    try testing.expectEqual(0, info.queue_id);
    try testing.expectEqual(0, info.uid);
    try testing.expectEqual(64, info.rx_ring_entries);
    try testing.expectEqual(32, info.tx_ring_entries);
    try testing.expectEqual(128, info.umem_fill_ring_entries);
    try testing.expectEqual(256, info.umem_completion_ring_entries);
    const umem = info.umem.?;
    try testing.expectEqual(umem_area.len, umem.size);
    try testing.expectEqual(16, umem.num_pages);
    try testing.expectEqual(4096, umem.chunk_size);
    try testing.expectEqual(0, umem.headroom);
    try testing.expectEqual(1, umem.ifindex);
    try testing.expectEqual(0, umem.queue_id);
    try testing.expectEqual(0, umem.flags & sd.XDP_DU_F_ZEROCOPY);
    try testing.expectEqual(1, umem.refs);
    try testing.expectEqual(sd.XDPDiagStats{}, info.stats.?);
    try testing.expect(info.mem_info != null);

    // The default request leaves the memory counters out.
    const again = try sd.socketXDPGetInfo(&sock, ino, 0);
    try testing.expectEqual(64, again.xdp_info.rx_ring_entries);
    try testing.expectEqual(null, again.xdp_info.mem_info);
}
