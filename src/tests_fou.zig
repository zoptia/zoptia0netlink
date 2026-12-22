const std = @import("std");
const testing = std.testing;
const nl = @import("nl.zig");
const genl = @import("genl.zig");
const fou = @import("fou.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// An arbitrary family id for requests that are only built, never sent.
const fam: u16 = 29;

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

fn genlHdr(comptime cmd: u8) [4]u8 {
    return .{ cmd, fou.FOU_GENL_VERSION, 0, 0 };
}

fn expectRequest(req: *const nl.NetlinkRequest, flags: u16, payload: []const u8) !void {
    try testing.expect(!req.overflowed);
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | flags, req.hdr.flags);
    try testing.expectEqualSlices(u8, payload, req.data_buf[0..req.data_len]);
}

const v6_local = nl.Address{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
const v6_peer = nl.Address{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } };

// =============================================================================
// Constants
// =============================================================================

test "fou constants match linux/fou.h" {
    try testing.expectEqualStrings("fou", fou.FOU_GENL_NAME);
    try testing.expectEqual(1, fou.FOU_GENL_VERSION);
    try testing.expectEqual(3, fou.FOU_CMD_MAX);
    try testing.expectEqual(11, fou.FOU_ATTR_MAX);
    try testing.expectEqual(2, fou.FOU_ENCAP_MAX);
}

// =============================================================================
// Requests
// =============================================================================

test "buildFouAddRequest: direct encapsulation" {
    const req = try fou.buildFouAddRequest(fam, &.{
        .family = nl.FAMILY_V4,
        .port = 5555,
        .protocol = 4,
        .encap_type = fou.FOU_ENCAP_DIRECT,
    });
    try expectRequest(&req, nl.NLM_F_ACK, &(genlHdr(fou.FOU_CMD_ADD) ++
        attr(fou.FOU_ATTR_PORT, &.{ 0x15, 0xb3 }) ++
        attr(fou.FOU_ATTR_AF, &.{2}) ++
        attr(fou.FOU_ATTR_TYPE, &.{1}) ++
        attr(fou.FOU_ATTR_IPPROTO, &.{4})));

    // The same request spelled out byte by byte.
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &.{
            1,    1,    0, 0,
            6,    0,    1, 0,
            0x15, 0xb3, 0, 0,
            5,    0,    2, 0,
            2,    0,    0, 0,
            5,    0,    4, 0,
            1,    0,    0, 0,
            5,    0,    3, 0,
            4,    0,    0, 0,
        }, req.data_buf[0..req.data_len]);
    }
}

test "buildFouAddRequest: GUE carries no protocol" {
    const req = try fou.buildFouAddRequest(fam, &.{
        .port = 5556,
        // Dropped rather than sent: the kernel answers ERANGE otherwise.
        .protocol = 47,
        .encap_type = fou.FOU_ENCAP_GUE,
    });
    try expectRequest(&req, nl.NLM_F_ACK, &(genlHdr(fou.FOU_CMD_ADD) ++
        attr(fou.FOU_ATTR_PORT, &.{ 0x15, 0xb4 }) ++
        attr(fou.FOU_ATTR_AF, &.{2}) ++
        attr(fou.FOU_ATTR_TYPE, &.{2})));
}

test "buildFouAddRequest: bound IPv4 port" {
    const req = try fou.buildFouAddRequest(fam, &.{
        .port = 11111,
        .protocol = 47,
        .encap_type = fou.FOU_ENCAP_DIRECT,
        .local = .{ .v4 = .{ 1, 2, 3, 4 } },
        .peer = .{ .v4 = .{ 5, 6, 7, 8 } },
        .peer_port = 22222,
        .ifindex = 7,
    });
    try expectRequest(&req, nl.NLM_F_ACK, &(genlHdr(fou.FOU_CMD_ADD) ++
        attr(fou.FOU_ATTR_PORT, &.{ 43, 103 }) ++
        attr(fou.FOU_ATTR_AF, &.{2}) ++
        attr(fou.FOU_ATTR_LOCAL_V4, &.{ 1, 2, 3, 4 }) ++
        attr(fou.FOU_ATTR_PEER_V4, &.{ 5, 6, 7, 8 }) ++
        attr(fou.FOU_ATTR_PEER_PORT, &.{ 86, 206 }) ++
        attr(fou.FOU_ATTR_IFINDEX, &nl.uint32Attr(7)) ++
        attr(fou.FOU_ATTR_TYPE, &.{1}) ++
        attr(fou.FOU_ATTR_IPPROTO, &.{47})));
}

test "buildFouAddRequest: bound IPv6 port" {
    const req = try fou.buildFouAddRequest(fam, &.{
        .family = nl.FAMILY_V6,
        .port = 5557,
        .protocol = 41,
        .encap_type = fou.FOU_ENCAP_DIRECT,
        .local = v6_local,
        .peer = v6_peer,
    });
    try expectRequest(&req, nl.NLM_F_ACK, &(genlHdr(fou.FOU_CMD_ADD) ++
        attr(fou.FOU_ATTR_PORT, &.{ 0x15, 0xb5 }) ++
        attr(fou.FOU_ATTR_AF, &.{10}) ++
        attr(fou.FOU_ATTR_LOCAL_V6, &v6_local.v6) ++
        attr(fou.FOU_ATTR_PEER_V6, &v6_peer.v6) ++
        attr(fou.FOU_ATTR_TYPE, &.{1}) ++
        attr(fou.FOU_ATTR_IPPROTO, &.{41})));
}

test "buildFouDelRequest: port and family only" {
    const req = try fou.buildFouDelRequest(fam, &.{
        .port = 5555,
        // Neither is part of what identifies a port.
        .protocol = 4,
        .encap_type = fou.FOU_ENCAP_DIRECT,
    });
    try expectRequest(&req, nl.NLM_F_ACK, &(genlHdr(fou.FOU_CMD_DEL) ++
        attr(fou.FOU_ATTR_PORT, &.{ 0x15, 0xb3 }) ++
        attr(fou.FOU_ATTR_AF, &.{2})));
}

test "buildFouDelRequest: names the binding" {
    const req = try fou.buildFouDelRequest(fam, &.{
        .family = nl.FAMILY_V6,
        .port = 5557,
        .local = v6_local,
        .peer = v6_peer,
        .peer_port = 5558,
        .ifindex = 3,
    });
    try expectRequest(&req, nl.NLM_F_ACK, &(genlHdr(fou.FOU_CMD_DEL) ++
        attr(fou.FOU_ATTR_PORT, &.{ 0x15, 0xb5 }) ++
        attr(fou.FOU_ATTR_AF, &.{10}) ++
        attr(fou.FOU_ATTR_LOCAL_V6, &v6_local.v6) ++
        attr(fou.FOU_ATTR_PEER_V6, &v6_peer.v6) ++
        attr(fou.FOU_ATTR_PEER_PORT, &.{ 0x15, 0xb6 }) ++
        attr(fou.FOU_ATTR_IFINDEX, &nl.uint32Attr(3))));
}

test "buildFouListRequest" {
    const req = try fou.buildFouListRequest(fam, nl.FAMILY_V6);
    try expectRequest(&req, nl.NLM_F_DUMP, &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_AF, &.{10})));

    const all = try fou.buildFouListRequest(fam, nl.FAMILY_ALL);
    try expectRequest(&all, nl.NLM_F_DUMP, &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_AF, &.{0})));
}

test "fou requests reject an unusable port description" {
    // Not an IP family.
    try testing.expectError(error.InvalidFou, fou.buildFouAddRequest(fam, &.{ .family = nl.FAMILY_ALL, .port = 1 }));
    try testing.expectError(error.InvalidFou, fou.buildFouDelRequest(fam, &.{ .family = nl.FAMILY_MPLS, .port = 1 }));
    // Addresses of the other family.
    try testing.expectError(error.InvalidFou, fou.buildFouAddRequest(fam, &.{ .port = 1, .local = v6_local }));
    try testing.expectError(error.InvalidFou, fou.buildFouAddRequest(fam, &.{ .port = 1, .peer = v6_peer }));
    try testing.expectError(error.InvalidFou, fou.buildFouDelRequest(fam, &.{
        .family = nl.FAMILY_V6,
        .port = 1,
        .local = .{ .v4 = .{ 127, 0, 0, 1 } },
    }));
    try testing.expectError(error.InvalidFou, fou.buildFouDelRequest(fam, &.{
        .family = nl.FAMILY_V6,
        .port = 1,
        .peer = .{ .v4 = .{ 127, 0, 0, 1 } },
    }));
    // A peer port without the peer address it belongs to.
    try testing.expectError(error.InvalidFou, fou.buildFouAddRequest(fam, &.{ .port = 1, .peer_port = 2 }));
    try testing.expectError(error.InvalidFou, fou.buildFouDelRequest(fam, &.{ .port = 1, .peer_port = 2 }));
}

test "the kernel ignores a peer port without a peer address" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    const port = fou.Fou{ .port = 15561, .protocol = 4, .encap_type = fou.FOU_ENCAP_DIRECT };
    var req = try fou.buildFouAddRequest(g.family_id, &port);
    try genl.AttrWriter.init(&req).put(fou.FOU_ATTR_PEER_PORT, &nl.uint16AttrBE(15562));
    try req.executeDiscard(&g.sock);
    defer fou.fouDel(&g.sock, g.family_id, &port) catch {};
    // This is why such a request is refused before it is sent.
    try testing.expectEqual(0, (try g.find(nl.FAMILY_V4, port.port)).?.peer_port);
}

// =============================================================================
// Replies
// =============================================================================

test "parseFouMsg: message of an old kernel" {
    if (native_endian != .little) return error.SkipZigTest;
    const msg = [_]u8{ 3, 1, 0, 0, 5, 0, 2, 0, 2, 0, 0, 0, 6, 0, 1, 0, 21, 179, 0, 0, 5, 0, 3, 0, 4, 0, 0, 0, 5, 0, 4, 0, 1, 0, 0, 0 };
    const f = try fou.parseFouMsg(&msg);
    try testing.expectEqual(nl.FAMILY_V4, f.family);
    try testing.expectEqual(5555, f.port);
    try testing.expectEqual(4, f.protocol);
    try testing.expectEqual(fou.FOU_ENCAP_DIRECT, f.encap_type);
    try testing.expectEqual(null, f.local);
    try testing.expectEqual(null, f.peer);
    try testing.expectEqual(0, f.peer_port);
    try testing.expectEqual(0, f.ifindex);
}

test "parseFouMsg: message of a kernel that reports the binding" {
    if (native_endian != .little) return error.SkipZigTest;
    const msg = [_]u8{ 3, 1, 0, 0, 5, 0, 2, 0, 2, 0, 0, 0, 6, 0, 1, 0, 43, 103, 0, 0, 6, 0, 10, 0, 86, 206, 0, 0, 5, 0, 3, 0, 0, 0, 0, 0, 5, 0, 4, 0, 2, 0, 0, 0, 8, 0, 11, 0, 0, 0, 0, 0, 8, 0, 6, 0, 1, 2, 3, 4, 8, 0, 8, 0, 5, 6, 7, 8 };
    const f = try fou.parseFouMsg(&msg);
    try testing.expectEqual(nl.FAMILY_V4, f.family);
    try testing.expectEqual(11111, f.port);
    try testing.expectEqual(0, f.protocol);
    try testing.expectEqual(0, f.ifindex);
    try testing.expectEqual(fou.FOU_ENCAP_GUE, f.encap_type);
    try testing.expect(f.local.?.eql(.{ .v4 = .{ 1, 2, 3, 4 } }));
    try testing.expect(f.peer.?.eql(.{ .v4 = .{ 5, 6, 7, 8 } }));
    try testing.expectEqual(22222, f.peer_port);
}

test "parseFouMsg: unknown attributes are skipped" {
    if (native_endian != .little) return error.SkipZigTest;
    // The last attribute is not padded, as at the end of a message.
    const msg = [_]u8{ 3, 1, 0, 0, 5, 0, 112, 0, 2, 0, 0, 0, 5, 0, 2, 0, 2, 0, 0 };
    const f = try fou.parseFouMsg(&msg);
    try testing.expectEqual(2, f.family);
}

test "parseFouMsg: IPv6 port bound to a device" {
    const msg = genlHdr(fou.FOU_CMD_GET) ++
        attr(fou.FOU_ATTR_AF, &.{10}) ++
        attr(fou.FOU_ATTR_PORT, &.{ 0x15, 0xb5 }) ++
        attr(fou.FOU_ATTR_IPPROTO, &.{41}) ++
        attr(fou.FOU_ATTR_TYPE, &.{1}) ++
        attr(fou.FOU_ATTR_IFINDEX, &nl.uint32Attr(0x00012345)) ++
        attr(fou.FOU_ATTR_LOCAL_V6, &v6_local.v6) ++
        attr(fou.FOU_ATTR_PEER_V6, &v6_peer.v6) ++
        attr(fou.FOU_ATTR_PEER_PORT, &.{ 0x15, 0xb6 });
    const f = try fou.parseFouMsg(&msg);
    try testing.expectEqual(nl.FAMILY_V6, f.family);
    try testing.expectEqual(5557, f.port);
    try testing.expectEqual(41, f.protocol);
    try testing.expectEqual(fou.FOU_ENCAP_DIRECT, f.encap_type);
    // All four bytes of the index are read.
    try testing.expectEqual(0x12345, f.ifindex);
    try testing.expect(f.local.?.eql(v6_local));
    try testing.expect(f.peer.?.eql(v6_peer));
    try testing.expectEqual(5558, f.peer_port);
}

test "parseFouMsg: an unbound side is null" {
    const zero16: [16]u8 = @splat(0);
    const v4 = genlHdr(fou.FOU_CMD_GET) ++
        attr(fou.FOU_ATTR_AF, &.{2}) ++
        attr(fou.FOU_ATTR_LOCAL_V4, &.{ 0, 0, 0, 0 }) ++
        attr(fou.FOU_ATTR_PEER_V4, &.{ 0, 0, 0, 0 });
    const f4 = try fou.parseFouMsg(&v4);
    try testing.expectEqual(null, f4.local);
    try testing.expectEqual(null, f4.peer);

    const v6 = genlHdr(fou.FOU_CMD_GET) ++
        attr(fou.FOU_ATTR_AF, &.{10}) ++
        attr(fou.FOU_ATTR_LOCAL_V6, &zero16) ++
        attr(fou.FOU_ATTR_PEER_V6, &v6_peer.v6);
    const f6 = try fou.parseFouMsg(&v6);
    try testing.expectEqual(null, f6.local);
    try testing.expect(f6.peer.?.eql(v6_peer));
}

test "parseFouMsg: header only" {
    const f = try fou.parseFouMsg(&genlHdr(fou.FOU_CMD_GET));
    try testing.expectEqual(nl.FAMILY_ALL, f.family);
    try testing.expectEqual(0, f.port);
}

test "parseFouMsg: truncated and malformed input" {
    try testing.expectError(error.InvalidMessage, fou.parseFouMsg(&.{}));
    try testing.expectError(error.InvalidMessage, fou.parseFouMsg(&.{ 3, 1, 0 }));

    const good = genlHdr(fou.FOU_CMD_GET) ++
        attr(fou.FOU_ATTR_AF, &.{2}) ++
        attr(fou.FOU_ATTR_PORT, &.{ 0x15, 0xb3 }) ++
        attr(fou.FOU_ATTR_LOCAL_V4, &.{ 1, 2, 3, 4 });
    _ = try fou.parseFouMsg(&good);

    // Cut inside an attribute, the message is refused. Losing only the
    // padding of the last attribute is fine.
    for (4..good.len) |len| {
        const ok = switch (len) {
            4 => true, // no attributes
            9...12 => true, // family
            18...20 => true, // family and port
            else => false,
        };
        if (ok) {
            _ = try fou.parseFouMsg(good[0..len]);
        } else {
            try testing.expectError(error.InvalidMessage, fou.parseFouMsg(good[0..len]));
        }
    }

    // An attribute length below the header size.
    var bad_len = good;
    std.mem.writeInt(u16, bad_len[4..6], 3, native_endian);
    try testing.expectError(error.InvalidMessage, fou.parseFouMsg(&bad_len));

    // An attribute length beyond the message.
    var long_len = good;
    std.mem.writeInt(u16, long_len[20..22], 9, native_endian);
    try testing.expectError(error.InvalidMessage, fou.parseFouMsg(&long_len));

    // Known attributes of the wrong size.
    const wrong = [_][]const u8{
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_AF, &.{})),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_AF, &.{ 2, 0 })),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_PORT, &.{0x15})),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_PORT, &.{ 0, 0, 0x15, 0xb3 })),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_IPPROTO, &.{ 4, 0, 0, 0 })),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_TYPE, &.{})),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_LOCAL_V4, &.{ 1, 2, 3 })),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_LOCAL_V4, &v6_local.v6)),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_LOCAL_V6, &.{ 1, 2, 3, 4 })),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_PEER_V4, &.{ 1, 2, 3, 4, 5 })),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_PEER_V6, &.{ 1, 2, 3, 4 })),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_PEER_PORT, &.{1})),
        &(genlHdr(fou.FOU_CMD_GET) ++ attr(fou.FOU_ATTR_IFINDEX, &.{ 1, 0 })),
    };
    for (wrong) |msg| try testing.expectError(error.InvalidMessage, fou.parseFouMsg(msg));
}

// =============================================================================
// Running kernel, root only
// =============================================================================

const EADDRINUSE: u32 = 98;

const Generic = struct {
    sock: nl.NetlinkSocket,
    family_id: u16,

    // Skips the test on a kernel without the fou module loaded.
    fn open() !Generic {
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
        errdefer sock.close();
        const family_id = fou.fouFamilyId(&sock) catch |err| switch (err) {
            error.FamilyNotFound => return error.SkipZigTest,
            else => return err,
        };
        return .{ .sock = sock, .family_id = family_id };
    }

    // The listed port with this number, or null.
    fn find(self: *Generic, family: u8, port: u16) !?fou.Fou {
        const list = try fou.fouList(&self.sock, self.family_id, family, testing.allocator);
        defer testing.allocator.free(list);
        var found: ?fou.Fou = null;
        for (list) |f| {
            if (family != nl.FAMILY_ALL) try testing.expectEqual(family, f.family);
            if (f.port != port) continue;
            try testing.expectEqual(null, found);
            found = f;
        }
        return found;
    }
};

test "fouFamilyId agrees with the controller" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    const family = try genl.genlFamilyGet(&g.sock, fou.FOU_GENL_NAME);
    try testing.expectEqual(family.id, g.family_id);
    try testing.expectEqual(fou.FOU_GENL_VERSION, family.version);
    try testing.expect(family.findOp(fou.FOU_CMD_ADD) != null);
    try testing.expect(family.findOp(fou.FOU_CMD_DEL) != null);
    try testing.expect(family.findOp(fou.FOU_CMD_GET) != null);
}

test "fou add, list and delete a direct port" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    const port = fou.Fou{
        .family = nl.FAMILY_V4,
        .port = 15555,
        .protocol = 4, // ipip
        .encap_type = fou.FOU_ENCAP_DIRECT,
    };
    const key = fou.Fou{ .family = port.family, .port = port.port };

    try testing.expectEqual(null, try g.find(nl.FAMILY_V4, port.port));
    try fou.fouAdd(&g.sock, g.family_id, &port);
    var added = true;
    defer if (added) fou.fouDel(&g.sock, g.family_id, &key) catch {};

    const listed = (try g.find(nl.FAMILY_V4, port.port)).?;
    try testing.expectEqual(port.family, listed.family);
    try testing.expectEqual(port.protocol, listed.protocol);
    try testing.expectEqual(port.encap_type, listed.encap_type);
    try testing.expectEqual(null, listed.local);
    try testing.expectEqual(null, listed.peer);
    try testing.expectEqual(0, listed.peer_port);
    try testing.expectEqual(0, listed.ifindex);

    // The port is taken now.
    try testing.expectError(error.NetlinkError, fou.fouAdd(&g.sock, g.family_id, &port));
    try testing.expectEqual(EADDRINUSE, g.sock.last_errno);

    try fou.fouDel(&g.sock, g.family_id, &key);
    added = false;
    try testing.expectEqual(null, try g.find(nl.FAMILY_V4, port.port));

    // Deleting it again fails.
    try testing.expectError(error.NetlinkError, fou.fouDel(&g.sock, g.family_id, &key));
}

test "fou add, list and delete a GUE port" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    const port = fou.Fou{
        .family = nl.FAMILY_V4,
        .port = 15556,
        .encap_type = fou.FOU_ENCAP_GUE,
    };

    try fou.fouAdd(&g.sock, g.family_id, &port);
    var added = true;
    defer if (added) fou.fouDel(&g.sock, g.family_id, &port) catch {};

    const listed = (try g.find(nl.FAMILY_V4, port.port)).?;
    try testing.expectEqual(fou.FOU_ENCAP_GUE, listed.encap_type);
    try testing.expectEqual(0, listed.protocol);

    try fou.fouDel(&g.sock, g.family_id, &port);
    added = false;
    try testing.expectEqual(null, try g.find(nl.FAMILY_V4, port.port));
}

test "fouList separates the address families" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    const v4 = fou.Fou{ .family = nl.FAMILY_V4, .port = 15557, .protocol = 47, .encap_type = fou.FOU_ENCAP_DIRECT };
    const v6 = fou.Fou{ .family = nl.FAMILY_V6, .port = 15558, .protocol = 41, .encap_type = fou.FOU_ENCAP_DIRECT };

    try fou.fouAdd(&g.sock, g.family_id, &v4);
    defer fou.fouDel(&g.sock, g.family_id, &v4) catch {};
    fou.fouAdd(&g.sock, g.family_id, &v6) catch |err| {
        // EAFNOSUPPORT: no IPv6 foo-over-UDP in this kernel.
        if (err == error.NetlinkError and g.sock.last_errno == 97) return error.SkipZigTest;
        return err;
    };
    defer fou.fouDel(&g.sock, g.family_id, &v6) catch {};

    try testing.expect(try g.find(nl.FAMILY_V4, v4.port) != null);
    try testing.expectEqual(null, try g.find(nl.FAMILY_V4, v6.port));

    const listed = (try g.find(nl.FAMILY_V6, v6.port)).?;
    try testing.expectEqual(nl.FAMILY_V6, listed.family);
    try testing.expectEqual(41, listed.protocol);
    try testing.expectEqual(null, try g.find(nl.FAMILY_V6, v4.port));

    try testing.expect(try g.find(nl.FAMILY_ALL, v4.port) != null);
    try testing.expect(try g.find(nl.FAMILY_ALL, v6.port) != null);
}

test "fou port bound to addresses, a peer port and a device" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open();
    defer g.sock.close();

    const port = fou.Fou{
        .family = nl.FAMILY_V4,
        .port = 15559,
        .protocol = 47, // gre
        .encap_type = fou.FOU_ENCAP_DIRECT,
        .local = .{ .v4 = .{ 127, 0, 0, 1 } },
        .peer = .{ .v4 = .{ 127, 0, 0, 2 } },
        .peer_port = 15560,
        .ifindex = 1, // lo
    };

    try fou.fouAdd(&g.sock, g.family_id, &port);
    var added = true;
    defer if (added) fou.fouDel(&g.sock, g.family_id, &port) catch {};

    const listed = (try g.find(nl.FAMILY_V4, port.port)).?;
    try testing.expectEqual(port.protocol, listed.protocol);
    try testing.expectEqual(port.encap_type, listed.encap_type);
    try testing.expect(listed.local.?.eql(port.local.?));
    try testing.expect(listed.peer.?.eql(port.peer.?));
    try testing.expectEqual(port.peer_port, listed.peer_port);
    try testing.expectEqual(port.ifindex, listed.ifindex);

    // The port number alone does not name a bound port.
    try testing.expectError(error.NetlinkError, fou.fouDel(&g.sock, g.family_id, &.{ .family = port.family, .port = port.port }));
    try testing.expect(try g.find(nl.FAMILY_V4, port.port) != null);

    // What the kernel listed deletes it.
    try fou.fouDel(&g.sock, g.family_id, &listed);
    added = false;
    try testing.expectEqual(null, try g.find(nl.FAMILY_V4, port.port));
}
