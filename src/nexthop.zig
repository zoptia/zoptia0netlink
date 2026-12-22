const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");

pub const NexthopError = error{
    NetlinkError,
    SocketOpenFailed,
    BindFailed,
    SendFailed,
    RecvFailed,
    ShortRead,
    WrongSenderPid,
    InvalidMessage,
    GetSockNameFailed,
    OutOfMemory,
    SocketError,
    DumpInterrupted,
    // The request does not fit the request buffer and was not sent.
    RequestTooLarge,
    Unexpected,
    // The nexthop cannot be expressed as a valid request: resilient settings
    // without the resilient group type, or a group type without members.
    InvalidNexthop,
};

// Userspace clock ticks per second; resilient group timers are exchanged with
// the kernel in these units.
const user_hz = 100;

// nexthopAdd adds a nexthop object. An id of 0 lets the kernel pick one.
// Equivalent to: `ip nexthop add $nexthop`
pub fn nexthopAdd(sock: *nl.NetlinkSocket, nh: *const types.Nexthop) NexthopError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWNEXTHOP, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildNewNexthopRequest(&req, nh);
    return execute(sock, &req);
}

// nexthopReplace adds or replaces a nexthop object.
// Equivalent to: `ip nexthop replace $nexthop`
pub fn nexthopReplace(sock: *nl.NetlinkSocket, nh: *const types.Nexthop) NexthopError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWNEXTHOP, nl.NLM_F_CREATE | nl.NLM_F_REPLACE | nl.NLM_F_ACK);
    try buildNewNexthopRequest(&req, nh);
    return execute(sock, &req);
}

// nexthopDel removes a nexthop object, identified by its id.
// Equivalent to: `ip nexthop del id $id`
pub fn nexthopDel(sock: *nl.NetlinkSocket, nh: *const types.Nexthop) NexthopError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELNEXTHOP, nl.NLM_F_ACK);
    buildDelNexthopRequest(&req, nh);
    return execute(sock, &req);
}

// nexthopList gets all nexthop objects, groups included.
// Equivalent to: `ip nexthop show`
pub fn nexthopList(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) ![]types.Nexthop {
    var req = nl.NetlinkRequest.init(nl.RTM_GETNEXTHOP, nl.NLM_F_DUMP);

    var msg = nl.NhMsg{ .family = nl.FAMILY_ALL };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var nexthops: std.ArrayList(types.Nexthop) = .empty;
    errdefer nexthops.deinit(allocator);

    for (msgs) |data| {
        const nh = parseNexthopMsg(data) orelse continue;
        try nexthops.append(allocator, nh);
    }

    return try nexthops.toOwnedSlice(allocator);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) NexthopError!void {
    try req.executeDiscard(sock);
}

// A group spans address families; otherwise the family is the explicit one,
// or that of the gateway, or IPv4.
fn nexthopFamily(nh: *const types.Nexthop) u8 {
    if (nh.group_len > 0) return nl.FAMILY_ALL;
    if (nh.family != 0) return nh.family;
    if (nh.gateway) |gw| return nl.getIPFamily(gw);
    return nl.FAMILY_V4;
}

fn addAttr(req: *nl.NetlinkRequest, attr_type: u16, data: ?[]const u8) void {
    var attr = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer attr.deinit();
    req.addRtAttr(&attr);
}

// Fill `req` with the nhmsg and attributes of an RTM_NEWNEXTHOP request.
pub fn buildNewNexthopRequest(req: *nl.NetlinkRequest, nh: *const types.Nexthop) error{InvalidNexthop}!void {
    if (nh.resilient != null and nh.group_type != nl.NEXTHOP_GRP_TYPE_RES) return error.InvalidNexthop;
    if (nh.group_type != nl.NEXTHOP_GRP_TYPE_MPATH and nh.group_len == 0) return error.InvalidNexthop;

    var msg = nl.NhMsg{
        .family = nexthopFamily(nh),
        .protocol = @backingInt(nh.protocol),
    };
    req.addData(std.mem.asBytes(&msg));

    // NHA_ID is always sent: a zero id asks the kernel to allocate one.
    addAttr(req, nl.NHA_ID, &nl.uint32Attr(nh.id));

    if (nh.blackhole) addAttr(req, nl.NHA_BLACKHOLE, null);
    if (nh.oif > 0) addAttr(req, nl.NHA_OIF, &nl.uint32Attr(nh.oif));
    if (nh.gateway) |gw| addAttr(req, nl.NHA_GATEWAY, gw.toBytes());

    if (nh.group_len > 0) {
        var entries: [types.max_nexthop_group]nl.NexthopGrp = undefined;
        for (nh.getGroup(), 0..) |member, i| {
            // The kernel stores the weight minus one.
            const stored = @max(member.weight, 1) - 1;
            entries[i] = .{
                .id = member.id,
                .weight = @truncate(stored),
                .weight_high = @intCast(stored >> 8),
            };
        }
        addAttr(req, nl.NHA_GROUP, std.mem.sliceAsBytes(entries[0..nh.group_len]));
    }

    if (nh.group_type != nl.NEXTHOP_GRP_TYPE_MPATH) {
        addAttr(req, nl.NHA_GROUP_TYPE, &nl.uint16Attr(nh.group_type));
    }

    if (nh.resilient) |res| {
        var buf: [32]u8 = undefined;
        var off: u32 = 0;
        if (res.buckets > 0) {
            off = appendAttr(&buf, off, nl.NHA_RES_GROUP_BUCKETS, &nl.uint16Attr(res.buckets));
        }
        if (res.idle_timer > 0) {
            off = appendAttr(&buf, off, nl.NHA_RES_GROUP_IDLE_TIMER, &nl.uint32Attr(res.idle_timer *| user_hz));
        }
        if (res.unbalanced_timer > 0) {
            off = appendAttr(&buf, off, nl.NHA_RES_GROUP_UNBALANCED_TIMER, &nl.uint32Attr(res.unbalanced_timer *| user_hz));
        }
        // Strict netlink validation requires NLA_F_NESTED on nested attributes.
        addAttr(req, nl.NHA_RES_GROUP | nl.NLA_F_NESTED, buf[0..off]);
    }
}

// Fill `req` with the nhmsg and attributes of an RTM_DELNEXTHOP request.
pub fn buildDelNexthopRequest(req: *nl.NetlinkRequest, nh: *const types.Nexthop) void {
    var msg = nl.NhMsg{ .family = nexthopFamily(nh) };
    req.addData(std.mem.asBytes(&msg));
    if (nh.id > 0) addAttr(req, nl.NHA_ID, &nl.uint32Attr(nh.id));
}

fn appendAttr(buf: []u8, off: u32, attr_type: u16, data: []const u8) u32 {
    var a = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer a.deinit();
    return off + nl.rtaAlign(a.serialize(buf[off..]));
}

// Decode an RTM_NEWNEXTHOP payload (nhmsg followed by attributes). Returns
// null for a message too short to hold the header.
pub fn parseNexthopMsg(data: []const u8) ?types.Nexthop {
    if (data.len < @sizeOf(nl.NhMsg)) return null;
    const msg = nl.bytesAsValue(nl.NhMsg, data);

    var nh = types.Nexthop{ .family = msg.family, .protocol = @fromBackingInt(msg.protocol) };

    var iter = nl.parseAttrs(data[@sizeOf(nl.NhMsg)..]);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.NHA_ID => {
                if (attr.data.len >= 4) nh.id = nl.readUint32(attr.data);
            },
            nl.NHA_BLACKHOLE => nh.blackhole = true,
            nl.NHA_OIF => {
                if (attr.data.len >= 4) nh.oif = nl.readUint32(attr.data);
            },
            nl.NHA_GATEWAY => {
                nh.gateway = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.NHA_GROUP => {
                // Members beyond types.max_nexthop_group are dropped.
                nh.group_len = 0;
                var rest = attr.data;
                while (rest.len >= @sizeOf(nl.NexthopGrp) and nh.group_len < types.max_nexthop_group) {
                    const entry = nl.bytesAsValue(nl.NexthopGrp, rest);
                    const weight = @as(u16, entry.weight_high) << 8 | entry.weight;
                    nh.group[nh.group_len] = .{ .id = entry.id, .weight = weight +| 1 };
                    nh.group_len += 1;
                    rest = rest[@sizeOf(nl.NexthopGrp)..];
                }
            },
            nl.NHA_GROUP_TYPE => {
                if (attr.data.len >= 2) nh.group_type = nl.readUint16(attr.data);
            },
            nl.NHA_RES_GROUP => {
                var res = types.NexthopResilientGroup{};
                var nested = nl.parseAttrs(attr.data);
                while (nested.next()) |a| {
                    switch (a.type_) {
                        nl.NHA_RES_GROUP_BUCKETS => {
                            if (a.data.len >= 2) res.buckets = nl.readUint16(a.data);
                        },
                        nl.NHA_RES_GROUP_IDLE_TIMER => {
                            if (a.data.len >= 4) res.idle_timer = nl.readUint32(a.data) / user_hz;
                        },
                        nl.NHA_RES_GROUP_UNBALANCED_TIMER => {
                            if (a.data.len >= 4) res.unbalanced_timer = nl.readUint32(a.data) / user_hz;
                        },
                        nl.NHA_RES_GROUP_UNBALANCED_TIME => {
                            if (a.data.len >= 8) {
                                res.unbalanced_time = std.mem.readInt(u64, a.data[0..8], native_endian) / user_hz;
                            }
                        },
                        else => {},
                    }
                }
                nh.resilient = res;
            },
            else => {},
        }
    }
    return nh;
}

const native_endian = @import("builtin").target.cpu.arch.endian();
