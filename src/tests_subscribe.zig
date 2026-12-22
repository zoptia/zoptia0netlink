const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const types = @import("types.zig");
const link = @import("link.zig");
const addr = @import("addr.zig");
const ethtool = @import("ethtool.zig");
const subscribe = @import("subscribe.zig");

// Append one netlink message (header, fixed struct, attributes) to `buf`.
fn putMsg(buf: []u8, at: *usize, msg_type: u16, payload: []const u8) void {
    const total: u32 = @intCast(@sizeOf(nl.NlMsgHdr) + payload.len);
    const hdr = nl.NlMsgHdr{ .len = total, .type_ = msg_type, .flags = 0, .seq = 0, .pid = 0 };
    @memcpy(buf[at.*..][0..@sizeOf(nl.NlMsgHdr)], std.mem.asBytes(&hdr));
    @memcpy(buf[at.* + @sizeOf(nl.NlMsgHdr) ..][0..payload.len], payload);
    const aligned = nl.nlmsgAlign(total);
    @memset(buf[at.* + total .. at.* + aligned], 0);
    at.* += aligned;
}

fn putAttr(buf: []u8, at: *usize, attr_type: u16, data: []const u8) void {
    const len: u16 = @intCast(4 + data.len);
    std.mem.writeInt(u16, buf[at.*..][0..2], len, .native);
    std.mem.writeInt(u16, buf[at.* + 2 ..][0..2], attr_type, .native);
    @memcpy(buf[at.* + 4 ..][0..data.len], data);
    const aligned = (len + 3) & ~@as(usize, 3);
    @memset(buf[at.* + len .. at.* + aligned], 0);
    at.* += aligned;
}

fn linkPayload(buf: []u8, index: i32, flags: u32, change: u32, name: []const u8) []u8 {
    const info = nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = index, .flags = flags, .change = change };
    var at: usize = @sizeOf(nl.IfInfoMsg);
    @memcpy(buf[0..at], std.mem.asBytes(&info));
    var name_z: [17]u8 = @splat(0);
    @memcpy(name_z[0..name.len], name);
    putAttr(buf, &at, nl.IFLA_IFNAME, name_z[0 .. name.len + 1]);
    return buf[0..at];
}

test "message iterator walks a datagram and stops at a bad length" {
    var buf: [256]u8 = undefined;
    var at: usize = 0;
    putMsg(&buf, &at, nl.RTM_NEWLINK, &.{ 1, 2, 3 }); // padded to 4
    putMsg(&buf, &at, nl.RTM_DELADDR, &.{});
    const good = at;
    putMsg(&buf, &at, nl.RTM_NEWROUTE, &.{ 9, 9, 9, 9 });

    var it = nl.messages(buf[0..at]);
    const first = it.next().?;
    try testing.expectEqual(nl.RTM_NEWLINK, first.type_);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, first.data);
    const second = it.next().?;
    try testing.expectEqual(nl.RTM_DELADDR, second.type_);
    try testing.expectEqual(@as(usize, 0), second.data.len);
    try testing.expectEqualSlices(u8, &.{ 9, 9, 9, 9 }, it.next().?.data);
    try testing.expect(it.next() == null);

    // A length that runs past the datagram ends the walk.
    it = nl.messages(buf[0 .. at - 1]);
    _ = it.next().?;
    _ = it.next().?;
    try testing.expect(it.next() == null);

    // So does a length below the header size, and a trailing partial header.
    std.mem.writeInt(u32, buf[good..][0..4], 8, .native);
    it = nl.messages(buf[0..at]);
    _ = it.next().?;
    _ = it.next().?;
    try testing.expect(it.next() == null);
    it = nl.messages(buf[0 .. good + 7]);
    _ = it.next().?;
    _ = it.next().?;
    try testing.expect(it.next() == null);
    it = nl.messages(&.{});
    try testing.expect(it.next() == null);
}

test "link events carry carrier state and the change mask" {
    var buf: [128]u8 = undefined;
    const up = nl.IFF_UP | nl.IFF_RUNNING | nl.IFF_LOWER_UP;
    const plugged = subscribe.parseEvent(nl.RTM_NEWLINK, linkPayload(&buf, 7, up, nl.IFF_RUNNING | nl.IFF_LOWER_UP, "eth0")).?;
    try testing.expect(!plugged.link.deleted);
    try testing.expectEqual(@as(i32, 7), plugged.link.attrs.index);
    try testing.expectEqualStrings("eth0", plugged.link.attrs.getName());
    try testing.expect(plugged.link.attrs.isUp());
    try testing.expect(plugged.link.attrs.hasCarrier());
    try testing.expectEqual(nl.IFF_RUNNING | nl.IFF_LOWER_UP, plugged.link.change);

    // Cable pulled: still administratively up, no carrier.
    const unplugged = subscribe.parseEvent(nl.RTM_NEWLINK, linkPayload(&buf, 7, nl.IFF_UP, nl.IFF_RUNNING | nl.IFF_LOWER_UP, "eth0")).?;
    try testing.expect(unplugged.link.attrs.isUp());
    try testing.expect(!unplugged.link.attrs.hasCarrier());

    const gone = subscribe.parseEvent(nl.RTM_DELLINK, linkPayload(&buf, 7, 0, 0xffffffff, "eth0")).?;
    try testing.expect(gone.link.deleted);
    try testing.expect(!gone.link.attrs.isUp());
}

test "address, route and neighbor events" {
    var buf: [128]u8 = undefined;

    const ifa = nl.IfAddrMsg{ .family = nl.FAMILY_V4, .prefixlen = 24, .index = 3 };
    var at: usize = @sizeOf(nl.IfAddrMsg);
    @memcpy(buf[0..at], std.mem.asBytes(&ifa));
    putAttr(&buf, &at, nl.IFA_LOCAL, &.{ 192, 0, 2, 10 });
    const added = subscribe.parseEvent(nl.RTM_NEWADDR, buf[0..at]).?;
    try testing.expect(!added.addr.deleted);
    try testing.expectEqual(@as(i32, 3), added.addr.addr.link_index);
    try testing.expectEqual(@as(u8, 24), added.addr.addr.prefix_len);
    try testing.expect(added.addr.addr.ip.eql(.{ .v4 = .{ 192, 0, 2, 10 } }));
    try testing.expect(subscribe.parseEvent(nl.RTM_DELADDR, buf[0..at]).?.addr.deleted);

    const rtm = nl.RtMsg{ .family = nl.FAMILY_V4, .dst_len = 0, .table = nl.RT_TABLE_MAIN };
    at = @sizeOf(nl.RtMsg);
    @memcpy(buf[0..at], std.mem.asBytes(&rtm));
    putAttr(&buf, &at, nl.RTA_GATEWAY, &.{ 192, 0, 2, 1 });
    const route_event = subscribe.parseEvent(nl.RTM_DELROUTE, buf[0..at]).?;
    try testing.expect(route_event.route.deleted);
    try testing.expect(route_event.route.route.gw.?.eql(.{ .v4 = .{ 192, 0, 2, 1 } }));

    const nd = nl.NdMsg{ .family = nl.FAMILY_V4, .ifindex = 3, .state = 2 };
    at = @sizeOf(nl.NdMsg);
    @memcpy(buf[0..at], std.mem.asBytes(&nd));
    const neigh_event = subscribe.parseEvent(nl.RTM_NEWNEIGH, buf[0..at]).?;
    try testing.expect(!neigh_event.neigh.deleted);
    try testing.expectEqual(@as(i32, 3), neigh_event.neigh.neigh.link_index);
}

test "short payloads are rejected and unknown types pass through" {
    const short: [3]u8 = @splat(0);
    for ([_]u16{ nl.RTM_NEWLINK, nl.RTM_DELLINK, nl.RTM_NEWADDR, nl.RTM_DELADDR, nl.RTM_NEWROUTE, nl.RTM_DELROUTE, nl.RTM_NEWNEIGH, nl.RTM_DELNEIGH }) |t| {
        try testing.expect(subscribe.parseEvent(t, &short) == null);
        try testing.expect(subscribe.parseEvent(t, &.{}) == null);
    }
    const other = subscribe.parseEvent(nl.RTM_NEWRULE, &short).?;
    try testing.expectEqual(nl.RTM_NEWRULE, other.other.type_);
    try testing.expectEqual(@as(usize, 3), other.other.data.len);
}

// --- Against the kernel, unprivileged ---------------------------------------

test "a subscription opens unprivileged and times out when nothing happens" {
    var sub = subscribe.Subscription.open(.{ .link = true, .addr_v4 = true, .addr_v6 = true, .route_v4 = true, .route_v6 = true, .neigh = true, .extra = &.{nl.RTNLGRP_NEXTHOP} }) catch return error.SkipZigTest;
    defer sub.close();
    try testing.expect(sub.fd() >= 0);
    // Other activity on the machine may produce events; only the bound on
    // the wait is checked.
    var polls: usize = 0;
    while (try sub.nextTimeout(0)) |_| : (polls += 1) {
        if (polls > 1000) break;
    }
}

test "group membership can be added and dropped" {
    var sock = try nl.NetlinkSocket.subscribe(nl.NETLINK_ROUTE, &.{nl.RTNLGRP_LINK});
    defer sock.close();
    try sock.addMembership(nl.RTNLGRP_IPV4_IFADDR);
    try sock.dropMembership(nl.RTNLGRP_LINK);
    try testing.expect(!try sock.waitReadable(0));
    // Group 0 is not a group.
    try testing.expectError(error.MembershipFailed, sock.addMembership(0));
}

test "receiveEvents reports a buffer that is too small" {
    // A socket that is its own notification source: a dump reply stands in
    // for a notification, since both arrive as datagrams from the kernel.
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    const info = nl.IfInfoMsg{ .family = nl.FAMILY_ALL };
    req.addData(std.mem.asBytes(&info));
    var out: [64]u8 = undefined;
    const hdr = nl.NlMsgHdr{ .len = @intCast(@sizeOf(nl.NlMsgHdr) + req.data_len), .type_ = nl.RTM_GETLINK, .flags = nl.NLM_F_REQUEST | nl.NLM_F_DUMP, .seq = 1, .pid = 0 };
    @memcpy(out[0..@sizeOf(nl.NlMsgHdr)], std.mem.asBytes(&hdr));
    @memcpy(out[@sizeOf(nl.NlMsgHdr)..][0..req.data_len], req.data_buf[0..req.data_len]);
    try sock.send(out[0..hdr.len]);

    try testing.expect(try sock.waitReadable(2000));
    var tiny: [32]u8 = undefined;
    try testing.expectError(error.MessageTruncated, sock.receiveEvents(&tiny));
}

// --- Integration (root) ------------------------------------------------------

fn isRoot() bool {
    return linux.getuid() == 0;
}

// Read events until `match` accepts one; fail after two seconds of silence.
fn expectEvent(sub: *subscribe.Subscription, ctx: anytype, comptime match: fn (@TypeOf(ctx), subscribe.Event) bool) !subscribe.Event {
    while (true) {
        const event = (try sub.nextTimeout(2000)) orelse return error.EventNotSeen;
        if (match(ctx, event)) return event;
    }
}

test "integration: link, carrier and address events" {
    if (!isRoot()) return error.SkipZigTest;
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    if (link.linkByName(&rt, "zt_sub_a")) |old| link.linkDel(&rt, old.index) catch {} else |_| {}

    var sub = try subscribe.Subscription.open(.{ .link = true, .addr_v4 = true });
    defer sub.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_sub_a");
    attrs.link_type = .veth;
    link.linkAdd(&rt, &attrs) catch return error.SkipZigTest;
    const a = try link.linkByName(&rt, "zt_sub_a");
    var a_deleted = false;
    defer if (!a_deleted) link.linkDel(&rt, a.index) catch {};
    const b_index = try ethtool.vethPeerIndex("zt_sub_a");

    const Match = struct {
        index: i32,
        fn created(self: @This(), e: subscribe.Event) bool {
            return e == .link and e.link.attrs.index == self.index and !e.link.deleted;
        }
        fn carrierOn(self: @This(), e: subscribe.Event) bool {
            return e == .link and e.link.attrs.index == self.index and e.link.attrs.hasCarrier();
        }
        fn carrierOff(self: @This(), e: subscribe.Event) bool {
            return e == .link and e.link.attrs.index == self.index and e.link.attrs.isUp() and !e.link.attrs.hasCarrier();
        }
        fn addrNew(self: @This(), e: subscribe.Event) bool {
            return e == .addr and e.addr.addr.link_index == self.index and !e.addr.deleted;
        }
        fn addrGone(self: @This(), e: subscribe.Event) bool {
            return e == .addr and e.addr.addr.link_index == self.index and e.addr.deleted;
        }
        fn deleted(self: @This(), e: subscribe.Event) bool {
            return e == .link and e.link.attrs.index == self.index and e.link.deleted;
        }
    };
    const m = Match{ .index = a.index };

    const created = try expectEvent(&sub, m, Match.created);
    try testing.expectEqualStrings("zt_sub_a", created.link.attrs.getName());
    try testing.expect(!created.link.attrs.hasCarrier());

    // Both ends up: the "cable" is plugged in.
    try link.linkSetUp(&rt, a.index);
    try link.linkSetUp(&rt, b_index);
    _ = try expectEvent(&sub, m, Match.carrierOn);

    const ip = types.Addr{ .ip = .{ .v4 = .{ 10, 217, 0, 1 } }, .prefix_len = 24 };
    try addr.addrAdd(&rt, a.index, &ip);
    const added = try expectEvent(&sub, m, Match.addrNew);
    try testing.expect(added.addr.addr.ip.eql(ip.ip));
    try testing.expectEqual(@as(u8, 24), added.addr.addr.prefix_len);

    // The peer going down is what pulling the cable looks like from this end.
    try link.linkSetDown(&rt, b_index);
    _ = try expectEvent(&sub, m, Match.carrierOff);

    try link.linkSetUp(&rt, b_index);
    _ = try expectEvent(&sub, m, Match.carrierOn);

    try addr.addrDel(&rt, a.index, &ip);
    _ = try expectEvent(&sub, m, Match.addrGone);

    try link.linkDel(&rt, a.index);
    a_deleted = true;
    _ = try expectEvent(&sub, m, Match.deleted);
}

test "integration: a flooded subscription reports an overrun and recovers" {
    if (!isRoot()) return error.SkipZigTest;
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();
    if (link.linkByName(&rt, "zt_sub_ovr")) |old| link.linkDel(&rt, old.index) catch {} else |_| {}

    var sub = try subscribe.Subscription.open(.{ .link = true });
    defer sub.close();
    // The smallest receive buffer the kernel allows, so a burst overflows it.
    var size: u32 = 1;
    _ = linux.setsockopt(sub.fd(), linux.SOL.SOCKET, linux.SO.RCVBUF, @ptrCast(&size), @sizeOf(u32));

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_sub_ovr");
    attrs.link_type = .dummy;
    try link.linkAdd(&rt, &attrs);
    const dev = try link.linkByName(&rt, "zt_sub_ovr");
    defer link.linkDel(&rt, dev.index) catch {};

    for (0..200) |_| {
        try link.linkSetUp(&rt, dev.index);
        try link.linkSetDown(&rt, dev.index);
    }

    var saw_overrun = false;
    var events: usize = 0;
    while (events < 2000) : (events += 1) {
        const event = sub.nextTimeout(0) catch |err| {
            try testing.expectEqual(error.Overrun, err);
            saw_overrun = true;
            continue;
        };
        if (event == null) break;
    }
    try testing.expect(saw_overrun);

    // Still usable afterwards.
    try link.linkSetUp(&rt, dev.index);
    const after = (try sub.nextTimeout(2000)) orelse return error.EventNotSeen;
    try testing.expect(after == .link);
}

test "link messages of one address family are not link updates" {
    // Sent when a port leaves its bridge; the link itself stays.
    const info = nl.IfInfoMsg{ .family = linux.AF.BRIDGE, .index = 7, .change = 0 };
    for ([_]u16{ nl.RTM_NEWLINK, nl.RTM_DELLINK }) |t| {
        const event = subscribe.parseEvent(t, std.mem.asBytes(&info)).?;
        try testing.expectEqual(t, event.other.type_);
        try testing.expectEqual(@as(usize, @sizeOf(nl.IfInfoMsg)), event.other.data.len);
    }
}

test "integration: a port leaving its bridge is not reported as a deleted link" {
    if (!isRoot()) return error.SkipZigTest;
    var rt = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer rt.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_sub_br");
    attrs.link_type = .bridge;
    link.linkAdd(&rt, &attrs) catch return error.SkipZigTest;
    const bridge = (try link.linkByName(&rt, "zt_sub_br")).index;
    defer link.linkDel(&rt, bridge) catch {};
    attrs = .{};
    attrs.setName("zt_sub_port");
    attrs.link_type = .dummy;
    try link.linkAdd(&rt, &attrs);
    const port = (try link.linkByName(&rt, "zt_sub_port")).index;
    defer link.linkDel(&rt, port) catch {};
    try link.linkSetMaster(&rt, port, bridge);

    var sub = try subscribe.Subscription.open(.{ .link = true });
    defer sub.close();
    try link.linkSetNoMaster(&rt, port);

    var saw_port_message = false;
    var saw_link = false;
    while (try sub.nextTimeout(200)) |event| switch (event) {
        .link => |l| {
            try testing.expect(!l.deleted);
            if (l.attrs.index == port) saw_link = true;
        },
        .other => |o| {
            if (o.type_ == nl.RTM_DELLINK) saw_port_message = true;
        },
        else => {},
    };
    try testing.expect(saw_link);
    try testing.expect(saw_port_message);
}
