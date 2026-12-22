const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");
const link = @import("link.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

// Encapsulation types and their encoders/decoders.
pub const encap = @import("route_encap.zig");
const AttrWriter = encap.AttrWriter;

// Route attributes beyond the ones in nl.zig.
pub const RTA_UID: u16 = 25;
pub const RTA_TTL_PROPAGATE: u16 = 26;
pub const RTA_IP_PROTO: u16 = 27;
pub const RTA_SPORT: u16 = 28;
pub const RTA_DPORT: u16 = 29;

// Route metrics, nested in RTA_METRICS.
pub const RTAX_LOCK: u16 = 1;
pub const RTAX_MTU: u16 = 2;
pub const RTAX_WINDOW: u16 = 3;
pub const RTAX_RTT: u16 = 4;
pub const RTAX_RTTVAR: u16 = 5;
pub const RTAX_SSTHRESH: u16 = 6;
pub const RTAX_CWND: u16 = 7;
pub const RTAX_ADVMSS: u16 = 8;
pub const RTAX_REORDERING: u16 = 9;
pub const RTAX_HOPLIMIT: u16 = 10;
pub const RTAX_INITCWND: u16 = 11;
pub const RTAX_FEATURES: u16 = 12;
pub const RTAX_RTO_MIN: u16 = 13;
pub const RTAX_INITRWND: u16 = 14;
pub const RTAX_QUICKACK: u16 = 15;
pub const RTAX_CC_ALGO: u16 = 16;
pub const RTAX_FASTOPEN_NO_COOKIE: u16 = 17;

// Bits of the RTAX_FEATURES metric.
pub const RTAX_FEATURE_ECN: u32 = 1 << 0;
pub const RTAX_FEATURE_TCP_USEC_TS: u32 = 1 << 4;

// Route header flags (rtm_flags), above the nexthop flags in the low byte.
pub const RTM_F_NOTIFY: u32 = 0x100;
pub const RTM_F_CLONED: u32 = 0x200;
pub const RTM_F_EQUALIZE: u32 = 0x400;
pub const RTM_F_PREFIX: u32 = 0x800;
pub const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
pub const RTM_F_FIB_MATCH: u32 = 0x2000;
pub const RTM_F_OFFLOAD: u32 = 0x4000;
pub const RTM_F_TRAP: u32 = 0x8000;
pub const RTM_F_OFFLOAD_FAILED: u32 = 0x20000000;

// Nexthop flags a route or a multipath nexthop can be given.
pub const FLAG_ONLINK = types.RTNH_F_ONLINK;
pub const FLAG_PERVASIVE = types.RTNH_F_PERVASIVE;

// Route types beyond the ones in nl.zig.
pub const RTN_ANYCAST: u8 = 4;
pub const RTN_MULTICAST: u8 = 5;
pub const RTN_THROW: u8 = 9;
pub const RTN_NAT: u8 = 10;
pub const RTN_XRESOLVE: u8 = 11;

// Route protocols beyond the ones in nl.zig (who installed the route).
pub const RTPROT_GATED: u8 = 8;
pub const RTPROT_RA: u8 = 9;
pub const RTPROT_MRT: u8 = 10;
pub const RTPROT_ZEBRA: u8 = 11;
pub const RTPROT_BIRD: u8 = 12;
pub const RTPROT_DNROUTED: u8 = 13;
pub const RTPROT_XORP: u8 = 14;
pub const RTPROT_NTK: u8 = 15;
pub const RTPROT_DHCP: u8 = 16;
pub const RTPROT_MROUTED: u8 = 17;
pub const RTPROT_KEEPALIVED: u8 = 18;
pub const RTPROT_BABEL: u8 = 42;
pub const RTPROT_OVN: u8 = 84;
pub const RTPROT_OPENR: u8 = 99;
pub const RTPROT_BGP: u8 = 186;
pub const RTPROT_ISIS: u8 = 187;
pub const RTPROT_OSPF: u8 = 188;
pub const RTPROT_RIP: u8 = 189;
pub const RTPROT_EIGRP: u8 = 192;

// The name `ip route` prints for a route protocol, or null for a value
// without one.
pub fn protocolName(protocol: types.RouteProtocol) ?[]const u8 {
    return switch (@backingInt(protocol)) {
        nl.RTPROT_UNSPEC => "unspec",
        nl.RTPROT_REDIRECT => "redirect",
        nl.RTPROT_KERNEL => "kernel",
        nl.RTPROT_BOOT => "boot",
        nl.RTPROT_STATIC => "static",
        RTPROT_GATED => "gated",
        RTPROT_RA => "ra",
        RTPROT_MRT => "mrt",
        RTPROT_ZEBRA => "zebra",
        RTPROT_BIRD => "bird",
        RTPROT_DNROUTED => "dnrouted",
        RTPROT_XORP => "xorp",
        RTPROT_NTK => "ntk",
        RTPROT_DHCP => "dhcp",
        RTPROT_MROUTED => "mrouted",
        RTPROT_KEEPALIVED => "keepalived",
        RTPROT_BABEL => "babel",
        RTPROT_OVN => "ovn",
        RTPROT_OPENR => "openr",
        RTPROT_BGP => "bgp",
        RTPROT_ISIS => "isis",
        RTPROT_OSPF => "ospf",
        RTPROT_RIP => "rip",
        RTPROT_EIGRP => "eigrp",
        else => null,
    };
}

// Bit length of the label that is the destination of an MPLS route.
const mpls_dst_len = 20;

pub const RouteError = error{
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
    Unexpected,
    // Destination, source and gateway are not all of the route's family, or
    // a label stack is given for a route that is not an MPLS route.
    FamilyMismatch,
    // The encapsulation of the route or of a nexthop cannot be sent.
    InvalidEncap,
    // The route does not fit a netlink request.
    RequestTooLarge,
};

// What can make a route impossible to express as a request.
pub const BuildError = error{ FamilyMismatch, InvalidEncap };

// routeAdd adds a new route.
// Equivalent to: `ip route add $route`
pub fn routeAdd(sock: *nl.NetlinkSocket, route: *const types.Route) RouteError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    return routeHandle(sock, route, &req);
}

// routeAppend adds a route next to existing routes to the same destination.
// Equivalent to: `ip route append $route`
pub fn routeAppend(sock: *nl.NetlinkSocket, route: *const types.Route) RouteError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, nl.NLM_F_CREATE | nl.NLM_F_APPEND | nl.NLM_F_ACK);
    return routeHandle(sock, route, &req);
}

// routeAddEcmp adds a route; for IPv6, a route to an existing destination
// becomes another nexthop of it.
pub fn routeAddEcmp(sock: *nl.NetlinkSocket, route: *const types.Route) RouteError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, nl.NLM_F_CREATE | nl.NLM_F_ACK);
    return routeHandle(sock, route, &req);
}

// routeChange changes an existing route and fails when there is none.
// Equivalent to: `ip route change $route`
pub fn routeChange(sock: *nl.NetlinkSocket, route: *const types.Route) RouteError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, nl.NLM_F_REPLACE | nl.NLM_F_ACK);
    return routeHandle(sock, route, &req);
}

// routeReplace adds or replaces a route.
// Equivalent to: `ip route replace $route`
pub fn routeReplace(sock: *nl.NetlinkSocket, route: *const types.Route) RouteError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWROUTE, nl.NLM_F_CREATE | nl.NLM_F_REPLACE | nl.NLM_F_ACK);
    return routeHandle(sock, route, &req);
}

// routeDel removes a route: the first one that agrees with `route` in its
// destination, table and all fields that are sent. The defaults of a Route are
// sent too, so a route found by its destination only needs a `protocol` of
// .unspec, a `scope` of .nowhere and a `type_` of 0, which match any.
// Equivalent to: `ip route del $route`
pub fn routeDel(sock: *nl.NetlinkSocket, route: *const types.Route) RouteError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELROUTE, nl.NLM_F_ACK);
    return routeHandle(sock, route, &req);
}

fn routeHandle(sock: *nl.NetlinkSocket, route: *const types.Route, req: *nl.NetlinkRequest) RouteError!void {
    if (route.nh_id == 0) {
        try buildRouteRequest(req, route);
    } else {
        // The nexthop is either described or named by id, never both.
        var by_id = route.*;
        by_id.family = routeFamily(route);
        by_id.gw = null;
        by_id.via = null;
        by_id.link_index = 0;
        by_id.multipath_len = 0;
        by_id.encap = null;
        by_id.encap_ip6 = null;
        try buildRouteRequest(req, &by_id);
    }
    if (req.overflowed) return error.RequestTooLarge;

    try req.executeDiscard(sock);
}

// The address family of a route request: the explicit `family` if set,
// otherwise that of the destination (AF_MPLS for a label), gateway, source
// or source prefix, in that order. A gateway-only route can therefore be pinned to
// IPv6 through `family`, which is how a v4-mapped gateway (::ffff:a.b.c.d)
// is requested.
pub fn routeFamily(route: *const types.Route) u8 {
    if (route.family != 0) return route.family;
    if (route.dst) |dst| return nl.getIPFamily(dst.ip);
    if (route.mpls_dst != null) return nl.FAMILY_MPLS;
    if (route.gw) |gw| return nl.getIPFamily(gw);
    for (route.getMultipath()) |nh| {
        if (nh.gw) |gw| return nl.getIPFamily(gw);
    }
    if (route.src) |src| return nl.getIPFamily(src);
    if (route.src_net) |net| return nl.getIPFamily(net.ip);
    return nl.FAMILY_V4;
}

// Encode an RTA_VIA payload: the address family as a native-endian u16
// followed by the address bytes (4 for IPv4, 16 for IPv6).
pub fn encodeVia(buf: *[18]u8, addr: nl.Address) []const u8 {
    std.mem.writeInt(u16, buf[0..2], nl.getIPFamily(addr), native_endian);
    const bytes = addr.toBytes();
    @memcpy(buf[2..][0..bytes.len], bytes);
    return buf[0 .. 2 + bytes.len];
}

// Decode an RTA_VIA payload. The kernel pads the attribute, so trailing bytes
// beyond the address are ignored.
pub fn decodeVia(data: []const u8) error{InvalidVia}!nl.Address {
    if (data.len < 6) return error.InvalidVia;
    const family = std.mem.readInt(u16, data[0..2], native_endian);
    if (family == nl.FAMILY_V4) return .{ .v4 = data[2..6].* };
    if (family == nl.FAMILY_V6) {
        if (data.len < 18) return error.InvalidVia;
        return .{ .v6 = data[2..18].* };
    }
    return error.InvalidVia;
}

// The u32 metrics of a route and the Route field each one lives in.
const metric_fields = [_]struct { u16, []const u8 }{
    .{ RTAX_MTU, "mtu" },
    .{ RTAX_WINDOW, "window" },
    .{ RTAX_RTT, "rtt" },
    .{ RTAX_RTTVAR, "rttvar" },
    .{ RTAX_SSTHRESH, "ssthresh" },
    .{ RTAX_CWND, "cwnd" },
    .{ RTAX_ADVMSS, "advmss" },
    .{ RTAX_REORDERING, "reordering" },
    .{ RTAX_HOPLIMIT, "hoplimit" },
    .{ RTAX_INITCWND, "initcwnd" },
    .{ RTAX_FEATURES, "features" },
    .{ RTAX_RTO_MIN, "rto_min" },
    .{ RTAX_INITRWND, "initrwnd" },
    .{ RTAX_QUICKACK, "quickack" },
    .{ RTAX_FASTOPEN_NO_COOKIE, "fastopen_no_cookie" },
};

// The RTAX_LOCK mask of a route: `metrics_lock` plus the bits of the two
// lock flags.
pub fn metricsLockMask(route: *const types.Route) u32 {
    var mask = route.metrics_lock;
    if (route.mtu_lock) mask |= @as(u32, 1) << RTAX_MTU;
    if (route.rto_min_lock) mask |= @as(u32, 1) << RTAX_RTO_MIN;
    return mask;
}

// RTA_METRICS: one nested attribute per metric that is set. Nothing is
// written for a route without metrics.
fn putMetrics(w: *AttrWriter, route: *const types.Route) void {
    const start = w.begin(nl.RTA_METRICS);
    const empty_len = w.len;

    const lock = metricsLockMask(route);
    if (lock != 0) w.put(RTAX_LOCK, &nl.uint32Attr(lock));
    inline for (metric_fields) |field| {
        const value = @field(route, field[1]);
        if (value > 0) w.put(field[0], &nl.uint32Attr(value));
    }
    if (route.congctl_len > 0) w.putString(RTAX_CC_ALGO, route.getCongctl());

    if (w.len == empty_len) {
        w.len = start;
    } else {
        w.end(start);
    }
}

fn parseMetrics(data: []const u8, route: *types.Route) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == RTAX_CC_ALGO) {
            const text_end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
            route.setCongctl(attr.data[0..@min(text_end, types.max_congctl_name)]) catch unreachable;
            continue;
        }
        if (attr.data.len < 4) continue;
        const value = nl.readUint32(attr.data);
        if (attr.type_ == RTAX_LOCK) {
            route.metrics_lock = value;
            route.mtu_lock = value & (@as(u32, 1) << RTAX_MTU) != 0;
            route.rto_min_lock = value & (@as(u32, 1) << RTAX_RTO_MIN) != 0;
            continue;
        }
        inline for (metric_fields) |field| {
            if (attr.type_ == field[0]) @field(route, field[1]) = value;
        }
    }
}

// RTA_ENCAP_TYPE followed by RTA_ENCAP holding the nested attributes of the
// encapsulation.
fn putEncap(w: *AttrWriter, value: *const types.Encap) encap.EncodeError!void {
    w.put(nl.RTA_ENCAP_TYPE, &nl.uint16Attr(value.encapType()));
    const start = w.begin(nl.RTA_ENCAP | nl.NLA_F_NESTED);
    try encap.encodeEncap(w, value);
    w.end(start);
}

fn putNewDst(w: *AttrWriter, stack: *const types.MplsStack) encap.EncodeError!void {
    if (stack.len == 0) return error.InvalidEncap;
    var buf: [encap.max_mpls_labels * 4]u8 = undefined;
    w.put(nl.RTA_NEWDST, try encap.encodeMplsStack(&buf, stack));
}

// Flags that report the state of a route or nexthop. The kernel sets them
// itself and refuses a request with some of them.
const nexthop_state_flags = types.RTNH_F_DEAD | types.RTNH_F_LINKDOWN | types.RTNH_F_OFFLOAD |
    types.RTNH_F_TRAP | types.RTNH_F_UNRESOLVED;
const route_state_flags = nexthop_state_flags | RTM_F_OFFLOAD | RTM_F_TRAP | RTM_F_OFFLOAD_FAILED;

// Fill `req` with the rtmsg and attributes describing `route`. A route too
// large for the request buffer leaves `req.overflowed` set.
pub fn buildRouteRequest(req: *nl.NetlinkRequest, route: *const types.Route) BuildError!void {
    const family = routeFamily(route);
    if (route.dst) |dst| if (nl.getIPFamily(dst.ip) != family) return error.FamilyMismatch;
    if (route.src) |src| if (nl.getIPFamily(src) != family) return error.FamilyMismatch;
    if (route.src_net) |net| if (nl.getIPFamily(net.ip) != family) return error.FamilyMismatch;
    if (route.gw) |gw| if (nl.getIPFamily(gw) != family) return error.FamilyMismatch;
    if (route.new_dst != null and family != nl.FAMILY_MPLS) return error.FamilyMismatch;
    for (route.getMultipath()) |nh| {
        if (nh.gw) |gw| if (nl.getIPFamily(gw) != family) return error.FamilyMismatch;
        if (nh.new_dst != null and family != nl.FAMILY_MPLS) return error.FamilyMismatch;
    }
    // The label is the destination only when there is no IP destination.
    const mpls_dst: ?u32 = if (route.dst == null) route.mpls_dst else null;

    var msg = nl.RtMsg{
        .family = family,
        .tos = route.tos,
        // Tables that do not fit the 8-bit header field go in RTA_TABLE.
        .table = if (route.table >= 256) nl.RT_TABLE_UNSPEC else @intCast(route.table),
        .protocol = @backingInt(route.protocol),
        .scope = @backingInt(route.scope),
        .type_ = route.type_,
        .flags = route.flags & ~route_state_flags,
        .src_len = if (route.src_net) |net| net.prefix_len else 0,
    };

    if (route.dst) |dst| {
        msg.dst_len = dst.prefix_len;
    } else if (mpls_dst != null) {
        msg.dst_len = mpls_dst_len;
    }

    req.addData(std.mem.asBytes(&msg));
    if (req.overflowed) return;

    // The attributes are written straight into the request buffer.
    var w = AttrWriter{ .buf = &req.data_buf, .len = req.data_len };
    defer {
        req.data_len = @intCast(w.len);
        if (w.overflowed) req.overflowed = true;
    }

    // RTA_DST, omitted for unreachable/blackhole/prohibit default routes.
    if (route.dst) |dst| {
        if (!skipDstAttr(route.type_, dst.prefix_len)) w.put(nl.RTA_DST, dst.ip.toBytes());
    } else if (mpls_dst) |label| {
        w.put(nl.RTA_DST, &(try encap.encodeMplsLabel(label, true)));
    }

    if (route.new_dst) |*stack| try putNewDst(&w, stack);

    if (route.src_net) |net| w.put(nl.RTA_SRC, net.ip.toBytes());
    if (route.src) |src| w.put(nl.RTA_PREFSRC, src.toBytes());
    if (route.gw) |gw| w.put(nl.RTA_GATEWAY, gw.toBytes());
    if (route.via) |via| {
        var via_buf: [18]u8 = undefined;
        w.put(nl.RTA_VIA, encodeVia(&via_buf, via));
    }

    // RTA_MULTIPATH: a sequence of rtnexthop headers, each followed by its
    // own attributes and covering them with its length.
    if (route.multipath_len > 0) {
        const mp_start = w.begin(nl.RTA_MULTIPATH);
        for (route.getMultipath()) |*nh| {
            const nh_start = w.len;
            const hdr = nl.RtNexthop{
                .flags = nh.flags & ~nexthop_state_flags,
                .hops = nh.hops,
                .ifindex = nh.link_index,
            };
            w.putRaw(std.mem.asBytes(&hdr));
            if (nh.gw) |gw| w.put(nl.RTA_GATEWAY, gw.toBytes());
            if (nh.new_dst) |*stack| try putNewDst(&w, stack);
            if (nh.encap) |*nh_encap| try putEncap(&w, nh_encap);
            if (nh.via) |via| {
                var via_buf: [18]u8 = undefined;
                w.put(nl.RTA_VIA, encodeVia(&via_buf, via));
            }
            if (!w.overflowed) {
                std.mem.writeInt(u16, w.buf[nh_start..][0..2], @intCast(w.len - nh_start), native_endian);
            }
        }
        w.end(mp_start);
    }

    if (route.nh_id != 0) w.put(nl.RTA_NH_ID, &nl.uint32Attr(route.nh_id));
    if (route.link_index != 0) w.put(nl.RTA_OIF, &nl.uint32Attr(@bitCast(route.link_index)));
    if (route.priority > 0) w.put(nl.RTA_PRIORITY, &nl.uint32Attr(route.priority));
    if (route.table >= 256) w.put(nl.RTA_TABLE, &nl.uint32Attr(route.table));
    if (route.realm > 0) w.put(nl.RTA_FLOW, &nl.uint32Attr(route.realm));
    if (route.pref) |pref| w.put(nl.RTA_PREF, &.{pref});
    if (route.expires) |expires| w.put(nl.RTA_EXPIRES, &nl.uint32Attr(expires));

    putMetrics(&w, route);

    if (route.getEncap()) |route_encap| try putEncap(&w, &route_encap);
}

// The encapsulation given by an RTA_ENCAP_TYPE and RTA_ENCAP pair. One that
// cannot be decoded is reported as `.unknown` with its type.
fn parseEncap(type_data: ?[]const u8, data: ?[]const u8) ?types.Encap {
    const t = type_data orelse return null;
    const d = data orelse return null;
    if (t.len < 2) return null;
    const encap_type = nl.readUint16(t);
    return encap.decodeEncap(encap_type, d) catch .{ .unknown = encap_type };
}

// Decode an RTA_MULTIPATH payload into the route's inline nexthop list.
// Nexthops beyond types.max_multipath are dropped.
fn parseMultipath(data: []const u8, family: u8, route: *types.Route) void {
    var rest = data;
    route.multipath_len = 0;
    while (rest.len >= @sizeOf(nl.RtNexthop) and route.multipath_len < types.max_multipath) {
        const hdr = nl.bytesAsValue(nl.RtNexthop, rest);
        if (hdr.len < @sizeOf(nl.RtNexthop) or hdr.len > rest.len) return;

        var info = types.NexthopInfo{
            .link_index = hdr.ifindex,
            .hops = hdr.hops,
            .flags = hdr.flags,
        };
        var encap_type: ?[]const u8 = null;
        var encap_data: ?[]const u8 = null;
        var iter = nl.parseAttrs(rest[@sizeOf(nl.RtNexthop)..hdr.len]);
        while (iter.next()) |attr| {
            switch (attr.type_) {
                nl.RTA_GATEWAY => info.gw = nl.Address.fromSlice(attr.data) catch null,
                nl.RTA_VIA => info.via = decodeVia(attr.data) catch null,
                nl.RTA_NEWDST => {
                    if (family == nl.FAMILY_MPLS) info.new_dst = encap.decodeMplsStack(attr.data) catch null;
                },
                nl.RTA_ENCAP_TYPE => encap_type = attr.data,
                nl.RTA_ENCAP => encap_data = attr.data,
                else => {},
            }
        }
        info.encap = parseEncap(encap_type, encap_data);
        route.multipath[route.multipath_len] = info;
        route.multipath_len += 1;

        const advance = nl.rtaAlign(hdr.len);
        if (advance >= rest.len) return;
        rest = rest[advance..];
    }
}

// Whether RTA_DST must be left out of a route request: a zero-length
// destination on an unreachable, blackhole or prohibit route.
pub fn skipDstAttr(route_type: u8, dst_len: u8) bool {
    return dst_len == 0 and (route_type == nl.RTN_UNREACHABLE or
        route_type == nl.RTN_BLACKHOLE or
        route_type == nl.RTN_PROHIBIT);
}

// routeList gets a list of routes.
// Equivalent to: `ip route show`
pub fn routeList(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) ![]types.Route {
    var req = nl.NetlinkRequest.init(nl.RTM_GETROUTE, nl.NLM_F_DUMP);

    var msg = nl.RtMsg{
        .family = family,
    };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var routes: std.ArrayList(types.Route) = .empty;
    errdefer routes.deinit(allocator);

    for (msgs) |data| {
        if (data.len < @sizeOf(nl.RtMsg)) continue;
        const route_val = parseRouteMsg(data);
        try routes.append(allocator, route_val);
    }

    return try routes.toOwnedSlice(allocator);
}

// routeListFiltered gets routes filtered by link index.
pub fn routeListFiltered(sock: *nl.NetlinkSocket, family: u8, link_index: i32, allocator: std.mem.Allocator) ![]types.Route {
    const all_routes = try routeList(sock, family, allocator);
    defer allocator.free(all_routes);

    var routes: std.ArrayList(types.Route) = .empty;
    errdefer routes.deinit(allocator);

    for (all_routes) |route_val| {
        if (link_index == 0 or route_val.link_index == link_index) {
            try routes.append(allocator, route_val);
        }
    }

    return try routes.toOwnedSlice(allocator);
}

// Which fields of the template routeListFilteredMask and
// routeListFilteredIter compare.
pub const RouteFilterMask = packed struct {
    protocol: bool = false,
    scope: bool = false,
    type_: bool = false,
    tos: bool = false,
    iif: bool = false,
    oif: bool = false,
    dst: bool = false,
    src: bool = false,
    gw: bool = false,
    // Also lifts the restriction to the main table; a template table of
    // RT_TABLE_UNSPEC then selects the routes of every table.
    table: bool = false,
    hoplimit: bool = false,
    priority: bool = false,
    realm: bool = false,
};

fn optAddressEql(a: ?nl.Address, b: ?nl.Address) bool {
    const x = a orelse return b == null;
    const y = b orelse return false;
    return x.eql(y);
}

// A missing destination and a zero-length prefix both mean the default
// route: the kernel omits the address of a /0 destination.
fn dstEql(a: ?types.IPNet, b: ?types.IPNet) bool {
    const a_default = a == null or a.?.prefix_len == 0;
    const b_default = b == null or b.?.prefix_len == 0;
    if (a_default or b_default) return a_default and b_default;
    return a.?.eql(&b.?);
}

// Whether `route` matches the fields of `filter` selected by `mask`.
pub fn routeMatches(route: *const types.Route, filter: *const types.Route, mask: RouteFilterMask) bool {
    if (mask.table and filter.table != nl.RT_TABLE_UNSPEC and route.table != filter.table) return false;
    if (mask.protocol and @backingInt(route.protocol) != @backingInt(filter.protocol)) return false;
    if (mask.scope and route.scope != filter.scope) return false;
    if (mask.type_ and route.type_ != filter.type_) return false;
    if (mask.tos and route.tos != filter.tos) return false;
    if (mask.realm and route.realm != filter.realm) return false;
    if (mask.oif and route.link_index != filter.link_index) return false;
    if (mask.iif and route.iif_index != filter.iif_index) return false;
    if (mask.gw and !optAddressEql(route.gw, filter.gw)) return false;
    if (mask.src and !optAddressEql(route.src, filter.src)) return false;
    if (mask.dst) {
        const same_label = filter.mpls_dst != null and std.meta.eql(filter.mpls_dst, route.mpls_dst);
        if (!same_label and (route.mpls_dst != null or !dstEql(route.dst, filter.dst))) return false;
    }
    if (mask.hoplimit and route.hoplimit != filter.hoplimit) return false;
    if (mask.priority and route.priority != filter.priority) return false;
    return true;
}

// Whether a listed route is passed on by routeListFilteredIter: cloned
// (cache) routes never are, routes outside the main table only when the
// mask selects on the table.
pub fn routeListed(route: *const types.Route, family: u8, filter: ?*const types.Route, mask: RouteFilterMask) bool {
    if (family != nl.FAMILY_ALL and route.family != family) return false;
    if (route.flags & RTM_F_CLONED != 0) return false;
    if (route.table != nl.RT_TABLE_MAIN and (filter == null or !mask.table)) return false;
    if (filter) |f| return routeMatches(route, f, mask);
    return true;
}

// routeListFilteredIter passes each route of the main table, or of the
// tables the filter selects, that matches the fields of `filter` selected by
// `mask` to `callback`, until it returns false. Routes are decoded one at a
// time, so walking a large table needs no memory per route beyond the
// kernel's messages.
pub fn routeListFilteredIter(
    sock: *nl.NetlinkSocket,
    family: u8,
    filter: ?*const types.Route,
    mask: RouteFilterMask,
    allocator: std.mem.Allocator,
    context: anytype,
    comptime callback: fn (@TypeOf(context), *const types.Route) bool,
) !void {
    var req = nl.NetlinkRequest.init(nl.RTM_GETROUTE, nl.NLM_F_DUMP);
    var msg = nl.RtMsg{ .family = family };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    for (msgs) |data| {
        if (data.len < @sizeOf(nl.RtMsg)) continue;
        const route_val = parseRouteMsg(data);
        if (!routeListed(&route_val, family, filter, mask)) continue;
        if (!callback(context, &route_val)) return;
    }
}

const RouteCollector = struct {
    routes: std.ArrayList(types.Route) = .empty,
    allocator: std.mem.Allocator,
    failed: bool = false,

    fn add(self: *RouteCollector, route: *const types.Route) bool {
        self.routes.append(self.allocator, route.*) catch {
            self.failed = true;
            return false;
        };
        return true;
    }
};

// routeListFilteredMask lists the routes of the main table, or of the tables
// the filter selects, that match the fields of `filter` selected by `mask`.
// The caller frees the slice.
// Equivalent to: `ip route show table ... proto ... scope ...`
pub fn routeListFilteredMask(
    sock: *nl.NetlinkSocket,
    family: u8,
    filter: ?*const types.Route,
    mask: RouteFilterMask,
    allocator: std.mem.Allocator,
) ![]types.Route {
    var collector = RouteCollector{ .allocator = allocator };
    errdefer collector.routes.deinit(allocator);
    try routeListFilteredIter(sock, family, filter, mask, allocator, &collector, RouteCollector.add);
    if (collector.failed) return error.OutOfMemory;
    return try collector.routes.toOwnedSlice(allocator);
}

// RouteGetOptions refines the lookup of routeGetWithOptions.
pub const RouteGetOptions = struct {
    // Interface the packet is received on, by name or by index; the name
    // wins when both are given.
    iif: []const u8 = "",
    iif_index: i32 = 0,
    // Interface the packet must leave through, by name or by index.
    oif: []const u8 = "",
    oif_index: i32 = 0,
    // VRF device to look the destination up in, by name or by index.
    vrf_name: []const u8 = "",
    vrf_index: i32 = 0,
    // Source address of the packet.
    src_addr: ?nl.Address = null,
    // Owner of the socket that sends the packet.
    uid: ?u32 = null,
    // Firewall mark of the packet; 0 = unset.
    mark: u32 = 0,
    // Return the matching route of the table instead of the lookup result.
    fib_match: bool = false,
    // Transport protocol and ports of the packet, for rules and multipath
    // hashing that depend on them; 0 = unset.
    ip_proto: u8 = 0,
    sport: u16 = 0,
    dport: u16 = 0,
};

// Fill `req` with an RTM_GETROUTE lookup of `destination`. Interfaces are
// taken from the index fields of `options` only.
pub fn buildRouteGetRequest(
    req: *nl.NetlinkRequest,
    destination: nl.Address,
    options: *const RouteGetOptions,
) error{FamilyMismatch}!void {
    const family = nl.getIPFamily(destination);
    const bit_len: u8 = if (family == nl.FAMILY_V4) 32 else 128;
    if (options.src_addr) |src| if (nl.getIPFamily(src) != family) return error.FamilyMismatch;

    var msg = nl.RtMsg{
        .family = family,
        .dst_len = bit_len,
        .src_len = if (options.src_addr != null) bit_len else 0,
        // IPv6 always reports the table of the result, and with strict
        // checking refuses the flag that asks IPv4 for it.
        .flags = (if (family == nl.FAMILY_V4) RTM_F_LOOKUP_TABLE else 0) |
            (if (options.fib_match) RTM_F_FIB_MATCH else 0),
    };
    req.addData(std.mem.asBytes(&msg));
    if (req.overflowed) return;

    var w = AttrWriter{ .buf = &req.data_buf, .len = req.data_len };
    defer {
        req.data_len = @intCast(w.len);
        if (w.overflowed) req.overflowed = true;
    }

    w.put(nl.RTA_DST, destination.toBytes());
    // A VRF is selected as the output interface; an explicit output
    // interface comes later and so takes precedence.
    if (options.vrf_index > 0) w.put(nl.RTA_OIF, &nl.uint32Attr(@bitCast(options.vrf_index)));
    if (options.iif_index > 0) w.put(nl.RTA_IIF, &nl.uint32Attr(@bitCast(options.iif_index)));
    if (options.oif_index > 0) w.put(nl.RTA_OIF, &nl.uint32Attr(@bitCast(options.oif_index)));
    if (options.src_addr) |src| w.put(nl.RTA_SRC, src.toBytes());
    if (options.uid) |uid| w.put(RTA_UID, &nl.uint32Attr(uid));
    if (options.mark > 0) w.put(nl.RTA_MARK, &nl.uint32Attr(options.mark));
    if (options.ip_proto > 0) w.put(RTA_IP_PROTO, &.{options.ip_proto});
    // Ports are in network byte order on the wire.
    if (options.sport > 0) w.put(RTA_SPORT, &nl.uint16AttrBE(options.sport));
    if (options.dport > 0) w.put(RTA_DPORT, &nl.uint16AttrBE(options.dport));
}

// routeGet asks the kernel which route a packet to `destination` takes. The
// caller frees the slice.
// Equivalent to: `ip route get $destination`
pub fn routeGet(sock: *nl.NetlinkSocket, destination: nl.Address, allocator: std.mem.Allocator) ![]types.Route {
    return routeGetWithOptions(sock, destination, &.{}, allocator);
}

// routeGetWithOptions asks the kernel which route a packet to `destination`
// with the given properties takes. The caller frees the slice.
// Equivalent to: `ip route get $destination from ... iif ... oif ... vrf ... mark ... uid ...`
pub fn routeGetWithOptions(
    sock: *nl.NetlinkSocket,
    destination: nl.Address,
    options: *const RouteGetOptions,
    allocator: std.mem.Allocator,
) ![]types.Route {
    var resolved = options.*;
    if (options.vrf_name.len > 0) resolved.vrf_index = (try link.linkByName(sock, options.vrf_name)).index;
    if (options.iif.len > 0) resolved.iif_index = (try link.linkByName(sock, options.iif)).index;
    if (options.oif.len > 0) resolved.oif_index = (try link.linkByName(sock, options.oif)).index;

    var req = nl.NetlinkRequest.init(nl.RTM_GETROUTE, 0);
    try buildRouteGetRequest(&req, destination, &resolved);

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var routes: std.ArrayList(types.Route) = .empty;
    errdefer routes.deinit(allocator);
    for (msgs) |data| {
        if (data.len < @sizeOf(nl.RtMsg)) continue;
        try routes.append(allocator, parseRouteMsg(data));
    }
    return try routes.toOwnedSlice(allocator);
}

// Decode an RTM_NEWROUTE payload (rtmsg followed by attributes). Attributes
// that are malformed are skipped.
pub fn parseRouteMsg(data: []const u8) types.Route {
    var route = types.Route{};

    if (data.len < @sizeOf(nl.RtMsg)) return route;

    const msg = nl.bytesAsValue(nl.RtMsg, data);
    route.scope = @fromBackingInt(@intCast(msg.scope));
    route.protocol = @fromBackingInt(@intCast(msg.protocol));
    route.type_ = msg.type_;
    route.tos = msg.tos;
    route.flags = msg.flags;
    route.table = msg.table;
    route.family = msg.family;

    var encap_type: ?[]const u8 = null;
    var encap_data: ?[]const u8 = null;

    var iter = nl.parseAttrs(data[@sizeOf(nl.RtMsg)..]);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.RTA_DST => {
                if (msg.family == nl.FAMILY_MPLS) {
                    // The destination of an MPLS route is a single label.
                    const stack = encap.decodeMplsStack(attr.data) catch continue;
                    if (stack.len == 1 and attr.data.len == 4) route.mpls_dst = stack.labels[0];
                } else {
                    const ip = nl.Address.fromSlice(attr.data) catch continue;
                    route.dst = .{ .ip = ip, .prefix_len = msg.dst_len };
                }
            },
            nl.RTA_SRC => {
                const ip = nl.Address.fromSlice(attr.data) catch continue;
                // IPv4 has no source-specific routes: there it is the source
                // address a lookup was made for.
                if (ip == .v4) {
                    route.src = ip;
                } else {
                    route.src_net = .{ .ip = ip, .prefix_len = msg.src_len };
                }
            },
            nl.RTA_PREFSRC => {
                route.src = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.RTA_GATEWAY => {
                route.gw = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.RTA_OIF => {
                if (attr.data.len >= 4) route.link_index = nl.readInt32(attr.data);
            },
            nl.RTA_IIF => {
                if (attr.data.len >= 4) route.iif_index = nl.readInt32(attr.data);
            },
            nl.RTA_PRIORITY => {
                if (attr.data.len >= 4) route.priority = nl.readUint32(attr.data);
            },
            nl.RTA_FLOW => {
                if (attr.data.len >= 4) route.realm = nl.readUint32(attr.data);
            },
            nl.RTA_TABLE => {
                if (attr.data.len >= 4) route.table = nl.readUint32(attr.data);
            },
            nl.RTA_PREF => {
                if (attr.data.len >= 1) route.pref = attr.data[0];
            },
            nl.RTA_EXPIRES => {
                if (attr.data.len >= 4) route.expires = nl.readUint32(attr.data);
            },
            nl.RTA_CACHEINFO => {
                if (attr.data.len < @sizeOf(types.RouteCacheInfo)) continue;
                const info = nl.bytesAsValue(types.RouteCacheInfo, attr.data);
                route.cache_info = info;
                // The remaining lifetime is reported in clock ticks: 0 for a
                // route without one, negative for an expired route that has
                // not been removed yet.
                if (info.expires != 0) route.expires = @as(u32, @intCast(@max(info.expires, 0))) / 100;
            },
            nl.RTA_VIA => {
                route.via = decodeVia(attr.data) catch null;
            },
            nl.RTA_NEWDST => {
                if (msg.family == nl.FAMILY_MPLS) route.new_dst = encap.decodeMplsStack(attr.data) catch null;
            },
            nl.RTA_NH_ID => {
                if (attr.data.len >= 4) route.nh_id = nl.readUint32(attr.data);
            },
            nl.RTA_MULTIPATH => parseMultipath(attr.data, msg.family, &route),
            nl.RTA_METRICS => parseMetrics(attr.data, &route),
            nl.RTA_ENCAP_TYPE => encap_type = attr.data,
            nl.RTA_ENCAP => encap_data = attr.data,
            else => {},
        }
    }

    route.encap = parseEncap(encap_type, encap_data);
    if (route.encap) |route_encap| switch (route_encap) {
        .ip6 => |ip6| route.encap_ip6 = ip6,
        else => {},
    };

    return route;
}
