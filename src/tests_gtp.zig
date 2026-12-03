const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const genl = @import("genl.zig");
const gtp = @import("gtp.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// An arbitrary family id for requests that are only built, never sent.
const fam: u16 = 31;

// =============================================================================
// Helpers
// =============================================================================

// One attribute as it appears on the wire: header, payload, padding.
fn attr(comptime type_: u16, comptime payload: []const u8) [nl.rtaAlign(4 + payload.len)]u8 {
    var out: [nl.rtaAlign(4 + payload.len)]u8 = @splat(0);
    std.mem.writeInt(u16, out[0..2], @intCast(4 + payload.len), native_endian);
    std.mem.writeInt(u16, out[2..4], type_, native_endian);
    @memcpy(out[4..][0..payload.len], payload);
    return out;
}

fn u64Bytes(comptime val: u64) [8]u8 {
    var out: [8]u8 = undefined;
    std.mem.writeInt(u64, &out, val, native_endian);
    return out;
}

fn genlHdr(comptime cmd: u8) [4]u8 {
    return .{ cmd, gtp.GTP_GENL_VERSION, 0, 0 };
}

fn expectRequest(req: *const nl.NetlinkRequest, flags: u16, payload: []const u8) !void {
    try testing.expect(!req.overflowed);
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | flags, req.hdr.flags);
    try testing.expectEqualSlices(u8, payload, req.data_buf[0..req.data_len]);
}

const peer4 = nl.Address{ .v4 = .{ 1, 1, 1, 1 } };
const ms4 = nl.Address{ .v4 = .{ 2, 2, 2, 2 } };
const peer6 = nl.Address{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0xaa, 0, 0, 0, 0, 0, 0, 0, 1 } };
// A /64 prefix: the interface identifier is zero.
const ms6 = nl.Address{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0 } };

const new_flags = nl.NLM_F_EXCL | nl.NLM_F_ACK;

// =============================================================================
// Constants
// =============================================================================

test "gtp constants match linux/gtp.h" {
    try testing.expectEqualStrings("gtp", gtp.GTP_GENL_NAME);
    try testing.expectEqual(0, gtp.GTP_CMD_NEWPDP);
    try testing.expectEqual(1, gtp.GTP_CMD_DELPDP);
    try testing.expectEqual(2, gtp.GTP_CMD_GETPDP);
    try testing.expectEqual(3, gtp.GTP_CMD_ECHOREQ);
    try testing.expectEqual(1, gtp.GTPA_LINK);
    try testing.expectEqual(9, gtp.GTPA_O_TEI);
    try testing.expectEqual(13, gtp.GTPA_FAMILY);
}

// =============================================================================
// Requests
// =============================================================================

test "buildPdpListRequest" {
    const req = gtp.buildPdpListRequest(fam);
    try expectRequest(&req, nl.NLM_F_DUMP, &genlHdr(gtp.GTP_CMD_GETPDP));
}

test "buildPdpGetByTidRequest" {
    const req = try gtp.buildPdpGetByTidRequest(fam, 5, nl.FAMILY_V4, 0x0102030405060708);
    try expectRequest(&req, 0, &(genlHdr(gtp.GTP_CMD_GETPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(0)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(5)) ++
        attr(gtp.GTPA_TID, &u64Bytes(0x0102030405060708))));

    // The same request spelled out byte by byte.
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &.{
            2,  0, 0, 0,
            8,  0, 2, 0,
            0,  0, 0, 0,
            8,  0, 1, 0,
            5,  0, 0, 0,
            12, 0, 3, 0,
            8,  7, 6, 5,
            4,  3, 2, 1,
        }, req.data_buf[0..req.data_len]);
    }
}

test "buildPdpGetByIteiRequest" {
    const req = try gtp.buildPdpGetByIteiRequest(fam, 5, nl.FAMILY_V4, 0xdeadbeef);
    try expectRequest(&req, 0, &(genlHdr(gtp.GTP_CMD_GETPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(5)) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(0xdeadbeef))));
}

test "PDP lookups by identifier name an IPv6 mobile station's family" {
    const tid = try gtp.buildPdpGetByTidRequest(fam, 5, nl.FAMILY_V6, 3);
    try expectRequest(&tid, 0, &(genlHdr(gtp.GTP_CMD_GETPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(0)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(5)) ++
        attr(gtp.GTPA_FAMILY, &.{10}) ++
        attr(gtp.GTPA_TID, &u64Bytes(3))));

    const itei = try gtp.buildPdpGetByIteiRequest(fam, 5, nl.FAMILY_V6, 3);
    try expectRequest(&itei, 0, &(genlHdr(gtp.GTP_CMD_GETPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(5)) ++
        attr(gtp.GTPA_FAMILY, &.{10}) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(3))));

    for ([_]u8{ nl.FAMILY_ALL, nl.FAMILY_MPLS, 255 }) |family| {
        try testing.expectError(error.InvalidPdp, gtp.buildPdpGetByTidRequest(fam, 5, family, 3));
        try testing.expectError(error.InvalidPdp, gtp.buildPdpGetByIteiRequest(fam, 5, family, 3));
    }
}

test "buildPdpGetByMsAddressRequest" {
    const v4 = try gtp.buildPdpGetByMsAddressRequest(fam, 5, ms4);
    try expectRequest(&v4, 0, &(genlHdr(gtp.GTP_CMD_GETPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(0)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(5)) ++
        attr(gtp.GTPA_MS_ADDRESS, &.{ 2, 2, 2, 2 })));

    const v6 = try gtp.buildPdpGetByMsAddressRequest(fam, 5, ms6);
    try expectRequest(&v6, 0, &(genlHdr(gtp.GTP_CMD_GETPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(0)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(5)) ++
        attr(gtp.GTPA_FAMILY, &.{10}) ++
        attr(gtp.GTPA_MS_ADDR6, &ms6.v6)));
}

test "buildPdpAddRequest: GTPv0" {
    const req = try gtp.buildPdpAddRequest(fam, 9, &.{
        .peer_address = peer4,
        .ms_address = ms4,
        .tid = 10,
        .flow = 0x1234,
        // GTPv1 identifiers are not sent for a GTPv0 context.
        .itei = 77,
        .otei = 88,
    });
    try expectRequest(&req, new_flags, &(genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(0)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(9)) ++
        attr(gtp.GTPA_PEER_ADDRESS, &.{ 1, 1, 1, 1 }) ++
        attr(gtp.GTPA_MS_ADDRESS, &.{ 2, 2, 2, 2 }) ++
        attr(gtp.GTPA_TID, &u64Bytes(10)) ++
        attr(gtp.GTPA_FLOW, &nl.uint16Attr(0x1234))));
}

test "buildPdpAddRequest: GTPv1" {
    const req = try gtp.buildPdpAddRequest(fam, 9, &.{
        .version = gtp.GTP_V1,
        .peer_address = peer4,
        .ms_address = ms4,
        .itei = 10,
        .otei = 20,
        // GTPv0 identifiers are not sent for a GTPv1 context.
        .tid = 99,
        .flow = 3,
    });
    try expectRequest(&req, new_flags, &(genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(9)) ++
        attr(gtp.GTPA_PEER_ADDRESS, &.{ 1, 1, 1, 1 }) ++
        attr(gtp.GTPA_MS_ADDRESS, &.{ 2, 2, 2, 2 }) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(10)) ++
        attr(gtp.GTPA_O_TEI, &nl.uint32Attr(20))));
}

test "buildPdpAddRequest: IPv6 addresses" {
    const req = try gtp.buildPdpAddRequest(fam, 9, &.{
        .version = gtp.GTP_V1,
        .peer_address = peer6,
        .ms_address = ms6,
        .itei = 10,
        .otei = 20,
    });
    try expectRequest(&req, new_flags, &(genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(9)) ++
        attr(gtp.GTPA_PEER_ADDR6, &peer6.v6) ++
        attr(gtp.GTPA_FAMILY, &.{10}) ++
        attr(gtp.GTPA_MS_ADDR6, &ms6.v6) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(10)) ++
        attr(gtp.GTPA_O_TEI, &nl.uint32Attr(20))));

    // An IPv6 mobile station behind an IPv4 peer.
    const mixed = try gtp.buildPdpAddRequest(fam, 9, &.{
        .version = gtp.GTP_V1,
        .peer_address = peer4,
        .ms_address = ms6,
        .itei = 10,
        .otei = 20,
    });
    try expectRequest(&mixed, new_flags, &(genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(9)) ++
        attr(gtp.GTPA_PEER_ADDRESS, &.{ 1, 1, 1, 1 }) ++
        attr(gtp.GTPA_FAMILY, &.{10}) ++
        attr(gtp.GTPA_MS_ADDR6, &ms6.v6) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(10)) ++
        attr(gtp.GTPA_O_TEI, &nl.uint32Attr(20))));
}

test "buildPdpDelRequest" {
    const v0 = try gtp.buildPdpDelRequest(fam, 9, &.{ .tid = 10, .itei = 77 });
    try expectRequest(&v0, new_flags, &(genlHdr(gtp.GTP_CMD_DELPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(0)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(9)) ++
        attr(gtp.GTPA_TID, &u64Bytes(10))));

    // An IPv4 MS address adds nothing: the identifier names the context.
    const v1 = try gtp.buildPdpDelRequest(fam, 9, &.{ .version = gtp.GTP_V1, .itei = 10, .tid = 99, .ms_address = ms4 });
    try expectRequest(&v1, new_flags, &(genlHdr(gtp.GTP_CMD_DELPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(9)) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(10))));

    // An IPv6 one names the family the identifier is looked up in.
    const v6 = try gtp.buildPdpDelRequest(fam, 9, &.{ .version = gtp.GTP_V1, .itei = 10, .ms_address = ms6 });
    try expectRequest(&v6, new_flags, &(genlHdr(gtp.GTP_CMD_DELPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(9)) ++
        attr(gtp.GTPA_FAMILY, &.{10}) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(10))));
}

test "gtp requests reject unusable arguments" {
    const good = gtp.Pdp{ .peer_address = peer4, .ms_address = ms4 };
    for ([_]i32{ 0, -1, std.math.minInt(i32) }) |ifindex| {
        try testing.expectError(error.InvalidIfIndex, gtp.buildPdpGetByTidRequest(fam, ifindex, nl.FAMILY_V4, 1));
        try testing.expectError(error.InvalidIfIndex, gtp.buildPdpGetByIteiRequest(fam, ifindex, nl.FAMILY_V4, 1));
        try testing.expectError(error.InvalidIfIndex, gtp.buildPdpGetByMsAddressRequest(fam, ifindex, ms4));
        try testing.expectError(error.InvalidIfIndex, gtp.buildPdpAddRequest(fam, ifindex, &good));
        try testing.expectError(error.InvalidIfIndex, gtp.buildPdpDelRequest(fam, ifindex, &good));
    }

    // Only GTPv0 and GTPv1 exist.
    try testing.expectError(error.InvalidPdp, gtp.buildPdpAddRequest(fam, 9, &.{
        .version = 2,
        .peer_address = peer4,
        .ms_address = ms4,
    }));
    try testing.expectError(error.InvalidPdp, gtp.buildPdpDelRequest(fam, 9, &.{ .version = 2 }));

    // A context needs both addresses.
    try testing.expectError(error.InvalidPdp, gtp.buildPdpAddRequest(fam, 9, &.{ .ms_address = ms4 }));
    try testing.expectError(error.InvalidPdp, gtp.buildPdpAddRequest(fam, 9, &.{ .peer_address = peer4 }));
}

// =============================================================================
// Replies
// =============================================================================

test "parsePdpMsg: GTPv0 context" {
    // The order the kernel uses; the tunnel id is padded with GTPA_PAD.
    const msg = genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(0)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(12)) ++
        attr(gtp.GTPA_FAMILY, &.{2}) ++
        attr(gtp.GTPA_PEER_ADDRESS, &.{ 1, 1, 1, 1 }) ++
        attr(gtp.GTPA_MS_ADDRESS, &.{ 2, 2, 2, 2 }) ++
        attr(gtp.GTPA_PAD, &.{}) ++
        attr(gtp.GTPA_TID, &u64Bytes(0x1122334455667788)) ++
        attr(gtp.GTPA_FLOW, &nl.uint16Attr(0xabcd));
    const pdp = try gtp.parsePdpMsg(&msg);
    try testing.expectEqual(gtp.GTP_V0, pdp.version);
    try testing.expectEqual(12, pdp.ifindex);
    try testing.expectEqual(0x1122334455667788, pdp.tid);
    try testing.expectEqual(0xabcd, pdp.flow);
    try testing.expect(pdp.peer_address.?.eql(peer4));
    try testing.expect(pdp.ms_address.?.eql(ms4));
    try testing.expectEqual(0, pdp.itei);
    try testing.expectEqual(0, pdp.otei);
    try testing.expectEqual(0, pdp.net_ns_fd);
}

test "parsePdpMsg: GTPv1 context" {
    const msg = genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_LINK, &nl.uint32Attr(12)) ++
        attr(gtp.GTPA_PEER_ADDRESS, &.{ 1, 1, 1, 1 }) ++
        attr(gtp.GTPA_MS_ADDRESS, &.{ 2, 2, 2, 2 }) ++
        attr(gtp.GTPA_I_TEI, &nl.uint32Attr(0x01020304)) ++
        attr(gtp.GTPA_O_TEI, &nl.uint32Attr(0x05060708)) ++
        attr(gtp.GTPA_NET_NS_FD, &nl.uint32Attr(6)) ++
        // Not an attribute the family has.
        attr(200, &.{ 1, 2, 3 });
    const pdp = try gtp.parsePdpMsg(&msg);
    try testing.expectEqual(gtp.GTP_V1, pdp.version);
    try testing.expectEqual(0x01020304, pdp.itei);
    try testing.expectEqual(0x05060708, pdp.otei);
    try testing.expectEqual(6, pdp.net_ns_fd);
    try testing.expectEqual(0, pdp.tid);
    try testing.expectEqual(0, pdp.flow);
    try testing.expect(pdp.peer_address.?.eql(peer4));
    try testing.expect(pdp.ms_address.?.eql(ms4));
}

test "parsePdpMsg: IPv6 addresses" {
    const msg = genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_FAMILY, &.{10}) ++
        attr(gtp.GTPA_PEER_ADDR6, &peer6.v6) ++
        attr(gtp.GTPA_MS_ADDR6, &ms6.v6);
    const pdp = try gtp.parsePdpMsg(&msg);
    try testing.expect(pdp.peer_address.?.eql(peer6));
    try testing.expect(pdp.ms_address.?.eql(ms6));
}

test "parsePdpMsg: header only" {
    const pdp = try gtp.parsePdpMsg(&genlHdr(gtp.GTP_CMD_NEWPDP));
    try testing.expectEqual(gtp.GTP_V0, pdp.version);
    try testing.expectEqual(null, pdp.peer_address);
    try testing.expectEqual(null, pdp.ms_address);
}

test "parsePdpMsg: truncated and malformed input" {
    try testing.expectError(error.InvalidMessage, gtp.parsePdpMsg(&.{}));
    try testing.expectError(error.InvalidMessage, gtp.parsePdpMsg(&.{ 0, 0, 0 }));

    const good = genlHdr(gtp.GTP_CMD_NEWPDP) ++
        attr(gtp.GTPA_VERSION, &nl.uint32Attr(1)) ++
        attr(gtp.GTPA_MS_ADDRESS, &.{ 2, 2, 2, 2 }) ++
        attr(gtp.GTPA_TID, &u64Bytes(10));
    _ = try gtp.parsePdpMsg(&good);

    // Every attribute here is a multiple of four bytes long, so only a cut
    // between attributes leaves a valid message.
    for (4..good.len) |len| {
        if (len == 4 or len == 12 or len == 20) {
            _ = try gtp.parsePdpMsg(good[0..len]);
        } else {
            try testing.expectError(error.InvalidMessage, gtp.parsePdpMsg(good[0..len]));
        }
    }

    // An attribute length below the header size.
    var bad_len = good;
    std.mem.writeInt(u16, bad_len[12..14], 2, native_endian);
    try testing.expectError(error.InvalidMessage, gtp.parsePdpMsg(&bad_len));

    // Known attributes of the wrong size.
    const wrong = [_][]const u8{
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_VERSION, &.{ 1, 0 })),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_VERSION, &u64Bytes(1))),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_LINK, &.{})),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_TID, &nl.uint32Attr(10))),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_PEER_ADDRESS, &.{ 1, 1, 1 })),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_PEER_ADDRESS, &peer6.v6)),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_PEER_ADDR6, &.{ 1, 1, 1, 1 })),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_MS_ADDRESS, &.{ 2, 2, 2, 2, 2 })),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_MS_ADDR6, &.{ 2, 2, 2, 2 })),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_FLOW, &.{1})),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_FLOW, &nl.uint32Attr(1))),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_NET_NS_FD, &.{ 1, 0 })),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_I_TEI, &.{ 1, 0, 0 })),
        &(genlHdr(gtp.GTP_CMD_NEWPDP) ++ attr(gtp.GTPA_O_TEI, &.{ 1, 0, 0, 0, 0 })),
    };
    for (wrong) |msg| try testing.expectError(error.InvalidMessage, gtp.parsePdpMsg(msg));
}

// =============================================================================
// Running kernel, root only
// =============================================================================

const IFLA_GTP_FD0: u16 = 1;
const IFLA_GTP_FD1: u16 = 2;
const IFLA_GTP_PDP_HASHSIZE: u16 = 3;
const IFLA_GTP_ROLE: u16 = 4;
const GTP_ROLE_GGSN: u32 = 0;

const EINVAL: u32 = 22;
const EOPNOTSUPP: u32 = 95;
const EAFNOSUPPORT: u32 = 97;

fn runAck(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) !void {
    const msgs = try req.executeAlloc(sock, testing.allocator);
    for (msgs) |item| testing.allocator.free(item);
    testing.allocator.free(msgs);
}

// A UDP socket bound to the given port on every address.
fn udpSocket(port: u16) !linux.fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, linux.IPPROTO.UDP);
    if (linux.errno(rc) != .SUCCESS) return error.SocketOpenFailed;
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    const sa = linux.sockaddr.in{ .port = std.mem.nativeToBig(u16, port), .addr = 0 };
    if (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    return fd;
}

// A gtp device made for one test, with the two UDP sockets it encapsulates on.
const GtpDevice = struct {
    rt: nl.NetlinkSocket,
    fd0: linux.fd_t,
    fd1: linux.fd_t,
    ifindex: i32,

    // Skips the test on a kernel that cannot make gtp devices.
    fn create(comptime name: []const u8, port0: u16, port1: u16) !GtpDevice {
        var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
        errdefer rt.close();
        const fd0 = try udpSocket(port0);
        errdefer _ = linux.close(fd0);
        const fd1 = try udpSocket(port1);
        errdefer _ = linux.close(fd1);

        var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
        req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL }));
        const w = genl.AttrWriter.init(&req);
        try w.putString(nl.IFLA_IFNAME, name);
        const info = try w.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
        try w.putString(nl.IFLA_INFO_KIND, "gtp");
        const data = try w.begin(nl.IFLA_INFO_DATA | nl.NLA_F_NESTED);
        try w.put(IFLA_GTP_FD0, &nl.uint32Attr(@intCast(fd0)));
        try w.put(IFLA_GTP_FD1, &nl.uint32Attr(@intCast(fd1)));
        try w.put(IFLA_GTP_PDP_HASHSIZE, &nl.uint32Attr(1024));
        try w.put(IFLA_GTP_ROLE, &nl.uint32Attr(GTP_ROLE_GGSN));
        try w.end(data);
        try w.end(info);
        runAck(&rt, &req) catch |err| {
            if (err == error.NetlinkError and rt.last_errno == EOPNOTSUPP) return error.SkipZigTest;
            return err;
        };
        errdefer deleteLink(&rt, name);

        return .{ .rt = rt, .fd0 = fd0, .fd1 = fd1, .ifindex = try linkIndex(&rt, name) };
    }

    fn destroy(self: *GtpDevice) void {
        var req = nl.NetlinkRequest.init(nl.RTM_DELLINK, nl.NLM_F_ACK);
        req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = self.ifindex }));
        runAck(&self.rt, &req) catch {};
        _ = linux.close(self.fd0);
        _ = linux.close(self.fd1);
        self.rt.close();
    }
};

fn deleteLink(rt: *nl.NetlinkSocket, name: []const u8) void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELLINK, nl.NLM_F_ACK);
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL }));
    genl.AttrWriter.init(&req).putString(nl.IFLA_IFNAME, name) catch return;
    runAck(rt, &req) catch {};
}

fn linkIndex(rt: *nl.NetlinkSocket, name: []const u8) !i32 {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL }));
    try genl.AttrWriter.init(&req).putString(nl.IFLA_IFNAME, name);
    const msgs = try req.executeAlloc(rt, testing.allocator);
    defer {
        for (msgs) |item| testing.allocator.free(item);
        testing.allocator.free(msgs);
    }
    if (msgs.len != 1 or msgs[0].len < @sizeOf(nl.IfInfoMsg)) return error.TestUnexpectedResult;
    return nl.bytesAsValue(nl.IfInfoMsg, msgs[0]).index;
}

const Generic = struct {
    sock: nl.NetlinkSocket,
    family_id: u16,

    // Skips the test on a kernel without the gtp module loaded.
    fn open() !Generic {
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
        errdefer sock.close();
        const family_id = gtp.gtpFamilyId(&sock) catch |err| switch (err) {
            error.FamilyNotFound => return error.SkipZigTest,
            else => return err,
        };
        return .{ .sock = sock, .family_id = family_id };
    }

    // How many of the listed contexts belong to the device.
    fn count(self: *Generic, ifindex: i32) !usize {
        const list = try gtp.gtpPdpList(&self.sock, self.family_id, testing.allocator);
        defer testing.allocator.free(list);
        var n: usize = 0;
        for (list) |pdp| {
            if (pdp.ifindex == ifindex) n += 1;
        }
        return n;
    }
};

test "gtpFamilyId agrees with the controller" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    const family = try genl.genlFamilyGet(&g.sock, gtp.GTP_GENL_NAME);
    try testing.expectEqual(family.id, g.family_id);
    try testing.expectEqual(gtp.GTP_GENL_VERSION, family.version);
    try testing.expect(family.findOp(gtp.GTP_CMD_NEWPDP) != null);
    try testing.expect(family.findOp(gtp.GTP_CMD_DELPDP) != null);
    try testing.expect(family.findOp(gtp.GTP_CMD_GETPDP) != null);
}

test "gtp PDP v0 add, get, list and delete" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    var dev = try GtpDevice.create("zt_gtp0", 23386, 22152);
    defer dev.destroy();

    const want = gtp.Pdp{
        .peer_address = peer4,
        .ms_address = ms4,
        .tid = 0x0000000a0000000b,
        .flow = 7,
    };
    try testing.expectEqual(0, try g.count(dev.ifindex));
    try gtp.gtpPdpAdd(&g.sock, g.family_id, dev.ifindex, &want);
    try testing.expectEqual(1, try g.count(dev.ifindex));

    {
        const list = try gtp.gtpPdpList(&g.sock, g.family_id, testing.allocator);
        defer testing.allocator.free(list);
        for (list) |pdp| {
            if (pdp.ifindex == dev.ifindex) try expectPdpV0(want, dev.ifindex, pdp);
        }
    }
    try expectPdpV0(want, dev.ifindex, try gtp.gtpPdpByMsAddress(&g.sock, g.family_id, dev.ifindex, ms4));
    try expectPdpV0(want, dev.ifindex, try gtp.gtpPdpByTid(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, want.tid));

    // Lookups that match nothing.
    try testing.expectError(error.NotFound, gtp.gtpPdpByTid(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, want.tid + 1));
    try testing.expectError(error.NotFound, gtp.gtpPdpByMsAddress(&g.sock, g.family_id, dev.ifindex, peer4));
    try testing.expectError(error.NotFound, gtp.gtpPdpByItei(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, 10));

    // NLM_F_EXCL makes adding the same context again fail.
    try testing.expectError(error.AlreadyExists, gtp.gtpPdpAdd(&g.sock, g.family_id, dev.ifindex, &want));
    try testing.expectEqual(1, try g.count(dev.ifindex));

    try gtp.gtpPdpDel(&g.sock, g.family_id, dev.ifindex, &.{ .tid = want.tid });
    try testing.expectEqual(0, try g.count(dev.ifindex));
    try testing.expectError(error.NotFound, gtp.gtpPdpByTid(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, want.tid));
    try testing.expectError(error.NotFound, gtp.gtpPdpDel(&g.sock, g.family_id, dev.ifindex, &.{ .tid = want.tid }));
}

fn expectPdpV0(want: gtp.Pdp, ifindex: i32, got: gtp.Pdp) !void {
    try testing.expectEqual(gtp.GTP_V0, got.version);
    try testing.expectEqual(@as(u32, @intCast(ifindex)), got.ifindex);
    try testing.expectEqual(want.tid, got.tid);
    try testing.expectEqual(want.flow, got.flow);
    try testing.expect(got.peer_address.?.eql(want.peer_address.?));
    try testing.expect(got.ms_address.?.eql(want.ms_address.?));
}

fn expectPdpV1(want: gtp.Pdp, ifindex: i32, got: gtp.Pdp) !void {
    try testing.expectEqual(gtp.GTP_V1, got.version);
    try testing.expectEqual(@as(u32, @intCast(ifindex)), got.ifindex);
    try testing.expectEqual(want.itei, got.itei);
    try testing.expectEqual(want.otei, got.otei);
    try testing.expect(got.peer_address.?.eql(want.peer_address.?));
    try testing.expect(got.ms_address.?.eql(want.ms_address.?));
}

test "gtp PDP v1 add, get, list and delete" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    var dev = try GtpDevice.create("zt_gtp1", 23387, 22153);
    defer dev.destroy();

    const want = gtp.Pdp{
        .version = gtp.GTP_V1,
        .peer_address = peer4,
        .ms_address = ms4,
        .itei = 10,
        .otei = 0x00c0ffee,
    };
    try gtp.gtpPdpAdd(&g.sock, g.family_id, dev.ifindex, &want);
    try testing.expectEqual(1, try g.count(dev.ifindex));

    {
        const list = try gtp.gtpPdpList(&g.sock, g.family_id, testing.allocator);
        defer testing.allocator.free(list);
        for (list) |pdp| {
            if (pdp.ifindex == dev.ifindex) try expectPdpV1(want, dev.ifindex, pdp);
        }
    }
    try expectPdpV1(want, dev.ifindex, try gtp.gtpPdpByMsAddress(&g.sock, g.family_id, dev.ifindex, ms4));
    try expectPdpV1(want, dev.ifindex, try gtp.gtpPdpByItei(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, want.itei));

    // The remote identifier does not find it, and neither does a GTPv0 lookup.
    try testing.expectError(error.NotFound, gtp.gtpPdpByItei(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, want.otei));
    try testing.expectError(error.NotFound, gtp.gtpPdpByTid(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, want.itei));

    try testing.expectError(error.AlreadyExists, gtp.gtpPdpAdd(&g.sock, g.family_id, dev.ifindex, &want));

    // A second context on the same device.
    const second = gtp.Pdp{
        .version = gtp.GTP_V1,
        .peer_address = peer4,
        .ms_address = .{ .v4 = .{ 2, 2, 2, 3 } },
        .itei = 11,
        .otei = 12,
    };
    try gtp.gtpPdpAdd(&g.sock, g.family_id, dev.ifindex, &second);
    try testing.expectEqual(2, try g.count(dev.ifindex));
    try expectPdpV1(second, dev.ifindex, try gtp.gtpPdpByItei(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, 11));

    try gtp.gtpPdpDel(&g.sock, g.family_id, dev.ifindex, &.{ .version = gtp.GTP_V1, .itei = want.itei });
    try testing.expectEqual(1, try g.count(dev.ifindex));
    try expectPdpV1(second, dev.ifindex, try gtp.gtpPdpByItei(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, 11));
    try gtp.gtpPdpDel(&g.sock, g.family_id, dev.ifindex, &.{ .version = gtp.GTP_V1, .itei = 11 });
    try testing.expectEqual(0, try g.count(dev.ifindex));
}

test "gtp PDP with an IPv6 mobile station" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();
    var dev = try GtpDevice.create("zt_gtp2", 23388, 22154);
    defer dev.destroy();

    const want = gtp.Pdp{
        .version = gtp.GTP_V1,
        .peer_address = peer4,
        .ms_address = ms6,
        .itei = 21,
        .otei = 22,
    };
    gtp.gtpPdpAdd(&g.sock, g.family_id, dev.ifindex, &want) catch |err| {
        // A kernel whose gtp driver predates IPv6 rejects the attributes.
        if (err == error.NetlinkError) switch (g.sock.last_errno) {
            EINVAL, EAFNOSUPPORT, EOPNOTSUPP => return error.SkipZigTest,
            else => {},
        };
        return err;
    };

    const got = try gtp.gtpPdpByItei(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V6, want.itei);
    try expectPdpV1(want, dev.ifindex, got);
    try expectPdpV1(want, dev.ifindex, try gtp.gtpPdpByMsAddress(&g.sock, g.family_id, dev.ifindex, ms6));

    // The identifier is not found among those of IPv4 mobile stations.
    try testing.expectError(error.NotFound, gtp.gtpPdpByItei(&g.sock, g.family_id, dev.ifindex, nl.FAMILY_V4, want.itei));
    try testing.expectError(error.NotFound, gtp.gtpPdpDel(&g.sock, g.family_id, dev.ifindex, &.{ .version = gtp.GTP_V1, .itei = want.itei }));
    try testing.expectEqual(1, try g.count(dev.ifindex));

    // The context as read back deletes it.
    try gtp.gtpPdpDel(&g.sock, g.family_id, dev.ifindex, &got);
    try testing.expectEqual(0, try g.count(dev.ifindex));
}

test "gtp requests on a device that is not a gtp device" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    // Interface 1 is the loopback device.
    const pdp = gtp.Pdp{ .version = gtp.GTP_V1, .peer_address = peer4, .ms_address = ms4, .itei = 1, .otei = 2 };
    try testing.expectError(error.NoDevice, gtp.gtpPdpAdd(&g.sock, g.family_id, 1, &pdp));
    try testing.expectError(error.NoDevice, gtp.gtpPdpByItei(&g.sock, g.family_id, 1, nl.FAMILY_V4, 1));
    try testing.expectError(error.NoDevice, gtp.gtpPdpDel(&g.sock, g.family_id, 1, &pdp));
}
