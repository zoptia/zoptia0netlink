const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const genl = @import("genl.zig");
const netdev = @import("netdev.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// An arbitrary family id for requests that are only built, never sent.
const fam: u16 = 33;

const nested = nl.NLA_F_NESTED;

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

fn u32Attr(comptime type_: u16, comptime val: u32) [8]u8 {
    return attr(type_, &nl.uint32Attr(val));
}

fn genlHdr(comptime cmd: u8) [4]u8 {
    return .{ cmd, netdev.NETDEV_FAMILY_VERSION, 0, 0 };
}

fn expectRequest(req: *const nl.NetlinkRequest, payload: []const u8) !void {
    try testing.expect(!req.overflowed);
    try testing.expectEqual(fam, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST, req.hdr.flags);
    try testing.expectEqualSlices(u8, payload, req.data_buf[0..req.data_len]);
}

// =============================================================================
// Constants
// =============================================================================

test "netdev constants match linux/netdev.h" {
    try testing.expectEqualStrings("netdev", netdev.NETDEV_FAMILY_NAME);
    try testing.expectEqual(1, netdev.NETDEV_FAMILY_VERSION);
    try testing.expectEqual(1, netdev.NETDEV_CMD_DEV_GET);
    try testing.expectEqual(10, netdev.NETDEV_CMD_QUEUE_GET);
    try testing.expectEqual(16, netdev.NETDEV_CMD_QUEUE_CREATE);
    try testing.expectEqual(8, netdev.NETDEV_A_QUEUE_LEASE);
    try testing.expectEqual(3, netdev.NETDEV_A_LEASE_NETNS_ID);
    try testing.expectEqual(0, @backingInt(netdev.NetDevQueueType.rx));
    try testing.expectEqual(1, @backingInt(netdev.NetDevQueueType.tx));
}

// =============================================================================
// Requests
// =============================================================================

test "buildQueueGetRequest" {
    const req = try netdev.buildQueueGetRequest(fam, 7, 3, .tx);
    try expectRequest(&req, &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 7) ++
        u32Attr(netdev.NETDEV_A_QUEUE_ID, 3) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 1)));

    // The same request spelled out byte by byte.
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &.{
            10, 1, 0, 0,
            8,  0, 2, 0,
            7,  0, 0, 0,
            8,  0, 1, 0,
            3,  0, 0, 0,
            8,  0, 3, 0,
            1,  0, 0, 0,
        }, req.data_buf[0..req.data_len]);
    }

    const rx = try netdev.buildQueueGetRequest(fam, 1, 0, .rx);
    try expectRequest(&rx, &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 1) ++
        u32Attr(netdev.NETDEV_A_QUEUE_ID, 0) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 0)));
}

test "buildQueueCreateRequest" {
    const req = try netdev.buildQueueCreateRequest(fam, &.{
        .ifindex = 12,
        .type = .rx,
        .lease = .{ .ifindex = 5, .queue = .{ .id = 1, .type = .rx } },
    });
    try expectRequest(&req, &(genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 12) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 0) ++
        attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &(u32Attr(netdev.NETDEV_A_LEASE_IFINDEX, 5) ++
            attr(netdev.NETDEV_A_LEASE_QUEUE | nested, &(u32Attr(netdev.NETDEV_A_QUEUE_ID, 1) ++
                u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 0)))))));

    // The same request spelled out byte by byte; both nests are flagged.
    if (native_endian == .little) {
        try testing.expectEqualSlices(u8, &.{
            16, 1, 0, 0,
            8,  0, 2, 0,
            12, 0, 0, 0,
            8,  0, 3, 0,
            0,  0, 0, 0,
            32, 0, 8, 0x80,
            8,  0, 1, 0,
            5,  0, 0, 0,
            20, 0, 2, 0x80,
            8,  0, 1, 0,
            1,  0, 0, 0,
            8,  0, 3, 0,
            0,  0, 0, 0,
        }, req.data_buf[0..req.data_len]);
    }
}

test "buildQueueCreateRequest: lease in another network namespace" {
    const req = try netdev.buildQueueCreateRequest(fam, &.{
        .ifindex = 12,
        .type = .tx,
        .lease = .{ .ifindex = 5, .queue = .{ .id = 9, .type = .tx }, .netns_id = 0x6f6f6f },
    });
    try expectRequest(&req, &(genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 12) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 1) ++
        attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &(u32Attr(netdev.NETDEV_A_LEASE_IFINDEX, 5) ++
            u32Attr(netdev.NETDEV_A_LEASE_NETNS_ID, 0x6f6f6f) ++
            attr(netdev.NETDEV_A_LEASE_QUEUE | nested, &(u32Attr(netdev.NETDEV_A_QUEUE_ID, 9) ++
                u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 1)))))));

    // Namespace id 0 is an id like any other and is sent.
    const zero = try netdev.buildQueueCreateRequest(fam, &.{ .ifindex = 12, .lease = .{ .ifindex = 5, .netns_id = 0 } });
    try expectRequest(&zero, &(genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 12) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 0) ++
        attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &(u32Attr(netdev.NETDEV_A_LEASE_IFINDEX, 5) ++
            u32Attr(netdev.NETDEV_A_LEASE_NETNS_ID, 0) ++
            attr(netdev.NETDEV_A_LEASE_QUEUE | nested, &(u32Attr(netdev.NETDEV_A_QUEUE_ID, 0) ++
                u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 0)))))));
}

test "netdev requests reject unusable arguments" {
    for ([_]i32{ 0, -1, std.math.minInt(i32) }) |ifindex| {
        try testing.expectError(error.InvalidIfIndex, netdev.buildQueueGetRequest(fam, ifindex, 0, .rx));
        try testing.expectError(error.InvalidIfIndex, netdev.buildQueueCreateRequest(fam, &.{ .ifindex = ifindex }));
    }
    for ([_]i32{ -1, std.math.minInt(i32) }) |netns_id| {
        try testing.expectError(error.InvalidNetNsId, netdev.buildQueueCreateRequest(fam, &.{
            .ifindex = 12,
            .lease = .{ .ifindex = 5, .netns_id = netns_id },
        }));
    }
}

// =============================================================================
// Replies
// =============================================================================

test "parseQueueMsg: plain queue" {
    const msg = genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++
        u32Attr(netdev.NETDEV_A_QUEUE_ID, 3) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 1) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 7) ++
        u32Attr(netdev.NETDEV_A_QUEUE_NAPI_ID, 8193) ++
        // Attributes this library does not decode.
        attr(netdev.NETDEV_A_QUEUE_XSK | nested, &.{}) ++
        attr(99, &.{ 1, 2, 3 });
    const q = try netdev.parseQueueMsg(&msg);
    try testing.expectEqual(7, q.ifindex);
    try testing.expectEqual(3, q.id);
    try testing.expectEqual(netdev.NetDevQueueType.tx, q.type);
    try testing.expectEqual(8193, q.napi_id);
    try testing.expectEqual(null, q.lease);
}

test "parseQueueMsg: leased queue" {
    const msg = genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++
        u32Attr(netdev.NETDEV_A_QUEUE_ID, 1) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 0) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 5) ++
        attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &(u32Attr(netdev.NETDEV_A_LEASE_IFINDEX, 12) ++
            attr(netdev.NETDEV_A_LEASE_QUEUE | nested, &(u32Attr(netdev.NETDEV_A_QUEUE_ID, 4) ++
                u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 1))) ++
            u32Attr(netdev.NETDEV_A_LEASE_NETNS_ID, 2)));
    const q = try netdev.parseQueueMsg(&msg);
    try testing.expectEqual(5, q.ifindex);
    try testing.expectEqual(1, q.id);
    try testing.expectEqual(netdev.NetDevQueueType.rx, q.type);
    try testing.expectEqual(0, q.napi_id);
    const lease = q.lease.?;
    try testing.expectEqual(12, lease.ifindex);
    try testing.expectEqual(4, lease.queue.id);
    try testing.expectEqual(netdev.NetDevQueueType.tx, lease.queue.type);
    try testing.expectEqual(2, lease.netns_id);
}

test "parseQueueMsg: lease without a namespace id, unknown queue type" {
    const msg = genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++
        u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 9) ++
        attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &u32Attr(netdev.NETDEV_A_LEASE_IFINDEX, 12));
    const q = try netdev.parseQueueMsg(&msg);
    try testing.expectEqual(9, @backingInt(q.type));
    const lease = q.lease.?;
    try testing.expectEqual(12, lease.ifindex);
    try testing.expectEqual(0, lease.queue.id);
    try testing.expectEqual(null, lease.netns_id);

    // An empty nest still marks the queue as leased.
    const empty = genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &.{});
    try testing.expect((try netdev.parseQueueMsg(&empty)).lease != null);
}

test "parseQueueMsg: truncated and malformed input" {
    try testing.expectError(error.InvalidMessage, netdev.parseQueueMsg(&.{}));
    try testing.expectError(error.InvalidMessage, netdev.parseQueueMsg(&.{ 10, 1, 0 }));
    _ = try netdev.parseQueueMsg(&genlHdr(netdev.NETDEV_CMD_QUEUE_GET));

    const good = genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++
        u32Attr(netdev.NETDEV_A_QUEUE_ID, 1) ++
        attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &(u32Attr(netdev.NETDEV_A_LEASE_IFINDEX, 12) ++
            attr(netdev.NETDEV_A_LEASE_QUEUE | nested, &(u32Attr(netdev.NETDEV_A_QUEUE_ID, 4) ++
                u32Attr(netdev.NETDEV_A_QUEUE_TYPE, 1)))));
    _ = try netdev.parseQueueMsg(&good);

    // Only a cut between top-level attributes leaves a valid message.
    for (4..good.len) |len| {
        if (len == 4 or len == 12) {
            _ = try netdev.parseQueueMsg(good[0..len]);
        } else {
            try testing.expectError(error.InvalidMessage, netdev.parseQueueMsg(good[0..len]));
        }
    }

    // A lease nest whose length cuts the attribute inside it short; the
    // message itself stays well formed.
    var short_lease = good;
    std.mem.writeInt(u16, short_lease[12..14], 4 + 6, native_endian);
    try testing.expectError(error.InvalidMessage, netdev.parseQueueMsg(short_lease[0..24]));

    // The same one level further down, in the queue nest of the lease.
    var short_queue = good;
    std.mem.writeInt(u16, short_queue[24..26], 4 + 8 + 5, native_endian);
    try testing.expectError(error.InvalidMessage, netdev.parseQueueMsg(&short_queue));

    // Known attributes of the wrong size, at each level.
    const wrong = [_][]const u8{
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_ID, &.{ 1, 0 })),
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_IFINDEX, &.{})),
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_TYPE, &.{1})),
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_NAPI_ID, &.{ 1, 0, 0, 0, 0, 0, 0, 0 })),
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &attr(netdev.NETDEV_A_LEASE_IFINDEX, &.{ 1, 0 }))),
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &attr(netdev.NETDEV_A_LEASE_NETNS_ID, &.{ 1, 0, 0 }))),
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &attr(netdev.NETDEV_A_LEASE_QUEUE | nested, &attr(netdev.NETDEV_A_QUEUE_ID, &.{1})))),
        &(genlHdr(netdev.NETDEV_CMD_QUEUE_GET) ++ attr(netdev.NETDEV_A_QUEUE_LEASE | nested, &attr(netdev.NETDEV_A_LEASE_QUEUE | nested, &attr(netdev.NETDEV_A_QUEUE_TYPE, &.{ 1, 0, 0, 0, 0 })))),
    };
    for (wrong) |msg| try testing.expectError(error.InvalidMessage, netdev.parseQueueMsg(msg));
}

test "parseQueueCreateReply" {
    const msg = genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++ u32Attr(netdev.NETDEV_A_QUEUE_ID, 0x01020304);
    try testing.expectEqual(0x01020304, try netdev.parseQueueCreateReply(&msg));

    // Other attributes around the id do not matter.
    const more = genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 12) ++
        u32Attr(netdev.NETDEV_A_QUEUE_ID, 2) ++
        attr(99, &.{1});
    try testing.expectEqual(2, try netdev.parseQueueCreateReply(&more));
}

test "parseQueueCreateReply: truncated and malformed input" {
    try testing.expectError(error.InvalidMessage, netdev.parseQueueCreateReply(&.{}));
    try testing.expectError(error.InvalidMessage, netdev.parseQueueCreateReply(&.{ 16, 1 }));
    // No queue id at all.
    try testing.expectError(error.InvalidMessage, netdev.parseQueueCreateReply(&genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE)));
    try testing.expectError(error.InvalidMessage, netdev.parseQueueCreateReply(&(genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++
        u32Attr(netdev.NETDEV_A_QUEUE_IFINDEX, 12))));
    // An id of the wrong size.
    try testing.expectError(error.InvalidMessage, netdev.parseQueueCreateReply(&(genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++
        attr(netdev.NETDEV_A_QUEUE_ID, &.{ 1, 0 }))));

    const good = genlHdr(netdev.NETDEV_CMD_QUEUE_CREATE) ++ u32Attr(netdev.NETDEV_A_QUEUE_ID, 2);
    for (0..good.len) |len| {
        try testing.expectError(error.InvalidMessage, netdev.parseQueueCreateReply(good[0..len]));
    }
    // Bytes after the id that do not form an attribute.
    try testing.expectError(error.InvalidMessage, netdev.parseQueueCreateReply(&(good ++ [_]u8{ 8, 0, 1 })));
}

// =============================================================================
// Running kernel
// =============================================================================

const ENOENT: u32 = 2;
const ENODEV: u32 = 19;
const ENONET: u32 = 64;
const EOPNOTSUPP: u32 = 95;

const Generic = struct {
    sock: nl.NetlinkSocket,
    family_id: u16,

    // Skips the test on a kernel without the netdev family or without one of
    // the commands the test needs.
    fn open(commands: []const u8) !Generic {
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_GENERIC);
        errdefer sock.close();
        const family = genl.genlFamilyGet(&sock, netdev.NETDEV_FAMILY_NAME) catch |err| switch (err) {
            error.FamilyNotFound => return error.SkipZigTest,
            else => return err,
        };
        for (commands) |cmd| {
            if (family.findOp(cmd) == null) return error.SkipZigTest;
        }
        return .{ .sock = sock, .family_id = family.id };
    }
};

// Interface 1 of a network namespace is its loopback device.
const lo: i32 = 1;

test "netdevFamilyId agrees with the controller" {
    var g = try Generic.open(&.{});
    defer g.sock.close();
    try testing.expectEqual(g.family_id, try netdev.netdevFamilyId(&g.sock));
    try testing.expect(g.family_id >= genl.GENL_MIN_ID);
}

test "netDevQueueGet reads the loopback queues" {
    var g = try Generic.open(&.{netdev.NETDEV_CMD_QUEUE_GET});
    defer g.sock.close();

    for ([_]netdev.NetDevQueueType{ .rx, .tx }) |queue_type| {
        const q = netdev.netDevQueueGet(&g.sock, g.family_id, lo, 0, queue_type) catch |err| {
            // The kernel only reports queues of a device that is up.
            if (err == error.NetlinkError and g.sock.last_errno == ENOENT) return error.SkipZigTest;
            return err;
        };
        try testing.expectEqual(1, q.ifindex);
        try testing.expectEqual(0, q.id);
        try testing.expectEqual(queue_type, q.type);
        // Loopback has no NAPI instance and nothing leases its queue.
        try testing.expectEqual(0, q.napi_id);
        try testing.expectEqual(null, q.lease);
    }
}

test "netDevQueueGet fails for a queue or device that does not exist" {
    var g = try Generic.open(&.{netdev.NETDEV_CMD_QUEUE_GET});
    defer g.sock.close();

    // Loopback has a single queue in each direction.
    try testing.expectError(error.NetlinkError, netdev.netDevQueueGet(&g.sock, g.family_id, lo, 4000, .rx));
    try testing.expect(g.sock.last_errno != 0);

    try testing.expectError(error.NetlinkError, netdev.netDevQueueGet(&g.sock, g.family_id, std.math.maxInt(i32), 0, .rx));
    try testing.expectEqual(ENODEV, g.sock.last_errno);

    // The socket is still usable.
    try testing.expectEqual(g.family_id, try netdev.netdevFamilyId(&g.sock));
}

// =============================================================================
// Running kernel, root only
// =============================================================================

const IFLA_NETKIT_PEER_INFO: u16 = 1;
const IFLA_NETKIT_POLICY: u16 = 3;
const IFLA_NETKIT_PEER_POLICY: u16 = 4;
const IFLA_NETKIT_MODE: u16 = 5;
const NETKIT_L3: u32 = 1;
const NETKIT_PASS: u32 = 0;

fn runAck(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) !void {
    const msgs = try req.executeAlloc(sock, testing.allocator);
    for (msgs) |item| testing.allocator.free(item);
    testing.allocator.free(msgs);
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

fn deleteLink(rt: *nl.NetlinkSocket, name: []const u8) void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELLINK, nl.NLM_F_ACK);
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL }));
    genl.AttrWriter.init(&req).putString(nl.IFLA_IFNAME, name) catch return;
    runAck(rt, &req) catch {};
}

fn setLinkUp(rt: *nl.NetlinkSocket, ifindex: i32) !void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = ifindex,
        .flags = nl.IFF_UP,
        .change = nl.IFF_UP,
    }));
    try runAck(rt, &req);
}

// Create an L3 netkit pair whose devices can each hold `rx_queues` receive
// queues. Skips the test on a kernel without netkit.
fn addNetkitPair(rt: *nl.NetlinkSocket, name: []const u8, peer: []const u8, rx_queues: u32) !void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL }));
    const w = genl.AttrWriter.init(&req);
    try w.putString(nl.IFLA_IFNAME, name);
    try w.put(nl.IFLA_NUM_RX_QUEUES, &nl.uint32Attr(rx_queues));
    const info = try w.begin(nl.IFLA_LINKINFO | nested);
    try w.putString(nl.IFLA_INFO_KIND, "netkit");
    const data = try w.begin(nl.IFLA_INFO_DATA | nested);
    try w.put(IFLA_NETKIT_MODE, &nl.uint32Attr(NETKIT_L3));
    try w.put(IFLA_NETKIT_POLICY, &nl.uint32Attr(NETKIT_PASS));
    try w.put(IFLA_NETKIT_PEER_POLICY, &nl.uint32Attr(NETKIT_PASS));
    const peer_info = try w.begin(IFLA_NETKIT_PEER_INFO | nested);
    // The peer is described like a link of its own: ifinfomsg, attributes.
    req.addData(std.mem.asBytes(&nl.IfInfoMsg{ .family = nl.FAMILY_ALL }));
    try w.putString(nl.IFLA_IFNAME, peer);
    try w.put(nl.IFLA_NUM_RX_QUEUES, &nl.uint32Attr(rx_queues));
    try w.end(peer_info);
    try w.end(data);
    try w.end(info);
    runAck(rt, &req) catch |err| {
        if (err == error.NetlinkError and (rt.last_errno == EOPNOTSUPP or rt.last_errno == ENOENT)) return error.SkipZigTest;
        return err;
    };
}

fn writeFile(path: [*:0]const u8, data: []const u8) !void {
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOENT => return error.FileNotFound,
        else => return error.OpenFailed,
    }
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    if (linux.errno(linux.write(fd, data.ptr, data.len)) != .SUCCESS) return error.WriteFailed;
}

// The name of the first entry of a directory other than "." and "..", or
// null while there is none.
fn firstEntry(path: [*:0]const u8, name_buf: []u8) ?[]const u8 {
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var buf: [1024]u8 align(@alignOf(linux.dirent64)) = undefined;
    const n = linux.getdents64(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    var off: usize = 0;
    const name_off = @offsetOf(linux.dirent64, "name");
    while (off + name_off < n) {
        const reclen = std.mem.readInt(u16, buf[off + @offsetOf(linux.dirent64, "reclen") ..][0..2], native_endian);
        if (reclen <= name_off or off + reclen > n) return null;
        const name = std.mem.sliceTo(buf[off + name_off .. off + reclen], 0);
        off += reclen;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        if (name.len > name_buf.len) return null;
        @memcpy(name_buf[0..name.len], name);
        return name_buf[0..name.len];
    }
    return null;
}

// A netdevsim device with one port, which stands in for a physical device
// with real queues.
const Netdevsim = struct {
    const id = "7351";

    ifindex: i32,

    // Skips the test where netdevsim is not available.
    fn create(rt: *nl.NetlinkSocket, comptime queues: []const u8) !Netdevsim {
        // "<id> <port count> <queue count>"
        writeFile("/sys/bus/netdevsim/new_device", id ++ " 1 " ++ queues) catch |err| switch (err) {
            error.FileNotFound => return error.SkipZigTest,
            else => return err,
        };
        errdefer destroy();

        // The port's network device appears a moment later.
        var name_buf: [16]u8 = undefined;
        var tries: usize = 0;
        const name = while (true) : (tries += 1) {
            if (firstEntry("/sys/bus/netdevsim/devices/netdevsim" ++ id ++ "/net", &name_buf)) |name| break name;
            if (tries == 150) return error.TestUnexpectedResult;
            _ = linux.nanosleep(&.{ .sec = 0, .nsec = 20 * std.time.ns_per_ms }, null);
        };

        const ifindex = try linkIndex(rt, name);
        // Queues are only reported once the device is up.
        try setLinkUp(rt, ifindex);
        return .{ .ifindex = ifindex };
    }

    fn destroy() void {
        writeFile("/sys/bus/netdevsim/del_device", id) catch {};
    }
};

test "netdev queue lease round trip" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open(&.{ netdev.NETDEV_CMD_QUEUE_CREATE, netdev.NETDEV_CMD_QUEUE_GET });
    defer g.sock.close();
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();

    // Two queues give the simulated device receive queues 0 and 1.
    const phys_queue: u32 = 1;
    const sim = try Netdevsim.create(&rt, "2");
    defer Netdevsim.destroy();

    // Only the peer device of a netkit pair may lease, and it needs room for
    // more receive queues than it starts with.
    try addNetkitPair(&rt, "zt_nk_a", "zt_nk_b", 4);
    defer deleteLink(&rt, "zt_nk_a");
    const peer = try linkIndex(&rt, "zt_nk_b");

    // Before the lease the physical queue is a plain queue.
    const before = try netdev.netDevQueueGet(&g.sock, g.family_id, sim.ifindex, phys_queue, .rx);
    try testing.expectEqual(@as(u32, @intCast(sim.ifindex)), before.ifindex);
    try testing.expectEqual(phys_queue, before.id);
    try testing.expectEqual(netdev.NetDevQueueType.rx, before.type);
    try testing.expect(before.napi_id != 0);
    try testing.expectEqual(null, before.lease);

    const new_id = try netdev.netDevQueueCreate(&g.sock, g.family_id, &.{
        .ifindex = peer,
        .type = .rx,
        .lease = .{
            .ifindex = @intCast(sim.ifindex),
            .queue = .{ .id = phys_queue, .type = .rx },
        },
    });
    // The peer started with one receive queue.
    try testing.expect(new_id >= 1 and new_id < 4);

    // The physical queue now reports the virtual queue that leases it.
    const q = try netdev.netDevQueueGet(&g.sock, g.family_id, sim.ifindex, phys_queue, .rx);
    try testing.expectEqual(@as(u32, @intCast(sim.ifindex)), q.ifindex);
    try testing.expectEqual(phys_queue, q.id);
    const lease = q.lease.?;
    try testing.expectEqual(@as(u32, @intCast(peer)), lease.ifindex);
    try testing.expectEqual(new_id, lease.queue.id);
    try testing.expectEqual(netdev.NetDevQueueType.rx, lease.queue.type);

    // The other physical queue is not leased.
    const other = try netdev.netDevQueueGet(&g.sock, g.family_id, sim.ifindex, 0, .rx);
    try testing.expectEqual(null, other.lease);

    // A physical queue is leased at most once.
    try testing.expectError(error.NetlinkError, netdev.netDevQueueCreate(&g.sock, g.family_id, &.{
        .ifindex = peer,
        .lease = .{ .ifindex = @intCast(sim.ifindex), .queue = .{ .id = phys_queue } },
    }));
}

test "netDevQueueCreate sends the lease's namespace id" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var g = try Generic.open(&.{netdev.NETDEV_CMD_QUEUE_CREATE});
    defer g.sock.close();
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();

    try addNetkitPair(&rt, "zt_nk_c", "zt_nk_d", 4);
    defer deleteLink(&rt, "zt_nk_c");
    const ifindex = try linkIndex(&rt, "zt_nk_c");

    // The kernel resolves the namespace id after it has validated the whole
    // nested lease and before it looks at the leased device, so an id that
    // names no namespace is answered with ENONET, and a malformed request
    // never gets that far.
    try testing.expectError(error.NetlinkError, netdev.netDevQueueCreate(&g.sock, g.family_id, &.{
        .ifindex = ifindex,
        .type = .rx,
        .lease = .{ .ifindex = 1, .queue = .{ .id = 0, .type = .rx }, .netns_id = 0x6f6f6f },
    }));
    try testing.expectEqual(ENONET, g.sock.last_errno);
}
