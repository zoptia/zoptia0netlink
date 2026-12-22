const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");

// IFA_* attribute types not covered by nl.zig.
pub const IFA_RT_PRIORITY: u16 = 9;
pub const IFA_TARGET_NETNSID: u16 = 10;

// Address flags (IFA_F_*). Flags above 0xff only fit the IFA_FLAGS attribute.
pub const IFA_F_SECONDARY: u32 = 0x01;
pub const IFA_F_TEMPORARY: u32 = IFA_F_SECONDARY;
pub const IFA_F_NODAD: u32 = 0x02;
pub const IFA_F_OPTIMISTIC: u32 = 0x04;
pub const IFA_F_DADFAILED: u32 = 0x08;
pub const IFA_F_HOMEADDRESS: u32 = 0x10;
pub const IFA_F_DEPRECATED: u32 = 0x20;
pub const IFA_F_TENTATIVE: u32 = 0x40;
pub const IFA_F_PERMANENT: u32 = 0x80;
pub const IFA_F_MANAGETEMPADDR: u32 = 0x100;
pub const IFA_F_NOPREFIXROUTE: u32 = 0x200;
pub const IFA_F_MCAUTOJOIN: u32 = 0x400;
pub const IFA_F_STABLE_PRIVACY: u32 = 0x800;

// Address origin (the `protocol` of an address; IFA_PROTO).
pub const IFAPROT_UNSPEC: u8 = 0;
pub const IFAPROT_KERNEL_LO: u8 = 1;
pub const IFAPROT_KERNEL_RA: u8 = 2;
pub const IFAPROT_KERNEL_LL: u8 = 3;

// Lifetime value meaning "forever" in IFA_CACHEINFO.
pub const INFINITY_LIFE_TIME: u32 = 0xFFFFFFFF;

pub const AddrError = error{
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
    // The address label is longer than 15 bytes.
    LabelTooLong,
    // The request does not fit the request buffer and was not sent.
    RequestTooLarge,
    Unexpected,
};

// addrAdd adds an IP address to a link device. A `link_index` of 0 uses
// the address's own `link_index`.
// Equivalent to: `ip addr add $addr dev $link`
pub fn addrAdd(sock: *nl.NetlinkSocket, link_index: i32, addr: *const types.Addr) AddrError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWADDR, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    return executeFor(sock, &req, link_index, addr);
}

// addrReplace replaces (or adds if not present) an IP address on a link.
// Equivalent to: `ip addr replace $addr dev $link`
pub fn addrReplace(sock: *nl.NetlinkSocket, link_index: i32, addr: *const types.Addr) AddrError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWADDR, nl.NLM_F_CREATE | nl.NLM_F_REPLACE | nl.NLM_F_ACK);
    return executeFor(sock, &req, link_index, addr);
}

// addrDel deletes an IP address from a link device.
// Equivalent to: `ip addr del $addr dev $link`
pub fn addrDel(sock: *nl.NetlinkSocket, link_index: i32, addr: *const types.Addr) AddrError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELADDR, nl.NLM_F_ACK);
    return executeFor(sock, &req, link_index, addr);
}

fn executeFor(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest, link_index: i32, addr: *const types.Addr) AddrError!void {
    if (addr.label_truncated) return error.LabelTooLong;
    buildAddrRequest(req, link_index, addr);
    try req.executeDiscard(sock);
}

fn addAttr(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) void {
    var attr = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer attr.deinit();
    req.addRtAttr(&attr);
}

// Fill `req` with the ifaddrmsg and attributes describing `addr` on the link
// `link_index` (the address's own `link_index` when 0).
//
// With a peer, the prefix length is the peer's: `addr.ip` is then a single
// local address and the peer names the network on the other end. A peer of
// the other address family is ignored.
//
// An IPv4 address with a prefix shorter than /31 gets the broadcast address
// of its network unless one is given; a given broadcast of 0.0.0.0 asks for
// none. Labels are an IPv4 feature and are not sent for IPv6.
//
// Lifetimes are sent when either is non-zero. The kernel then reads a zero
// preferred lifetime as "deprecated" and rejects a zero valid lifetime, so
// set both (INFINITY_LIFE_TIME for no limit).
pub fn buildAddrRequest(req: *nl.NetlinkRequest, link_index: i32, addr: *const types.Addr) void {
    const family = nl.getIPFamily(addr.ip);
    const peer: ?types.IPNet = if (addr.peer) |p| (if (nl.getIPFamily(p.ip) == family) p else null) else null;
    const prefix_len = if (peer) |p| p.prefix_len else addr.prefix_len;

    var msg = nl.IfAddrMsg{
        .family = family,
        .prefixlen = prefix_len,
        .scope = addr.scope,
        .index = @bitCast(if (link_index != 0) link_index else addr.link_index),
    };
    // Flags that fit the header byte travel there; wider ones need IFA_FLAGS,
    // which replaces the header byte altogether.
    if (addr.flags <= 0xFF) msg.flags = @intCast(addr.flags);
    req.addData(std.mem.asBytes(&msg));

    const local_bytes = addr.ip.toBytes();
    addAttr(req, nl.IFA_LOCAL, local_bytes);
    addAttr(req, nl.IFA_ADDRESS, if (peer) |*p| p.ip.toBytes() else local_bytes);

    if (addr.flags > 0xFF) addAttr(req, nl.IFA_FLAGS, &nl.uint32Attr(addr.flags));

    switch (addr.ip) {
        .v4 => |v4| {
            var broadcast: ?[4]u8 = null;
            if (addr.broadcast) |b| {
                switch (b) {
                    .v4 => |given| broadcast = given,
                    .v6 => {},
                }
            } else if (prefix_len < 31) {
                broadcast = types.computeBroadcast(v4, prefix_len);
            }
            if (broadcast) |b| {
                if (!std.mem.eql(u8, &b, &.{ 0, 0, 0, 0 })) addAttr(req, nl.IFA_BROADCAST, &b);
            }

            // The label buffer always holds a terminating zero after the label.
            if (addr.label_len > 0) addAttr(req, nl.IFA_LABEL, addr.label[0 .. addr.label_len + 1]);
        },
        .v6 => {},
    }

    if (addr.valid_lft > 0 or addr.preferred_lft > 0) {
        const cache = nl.IfaCacheInfo{
            .prefered = addr.preferred_lft,
            .valid = addr.valid_lft,
        };
        addAttr(req, nl.IFA_CACHEINFO, std.mem.asBytes(&cache));
    }

    if (addr.metric != 0) addAttr(req, IFA_RT_PRIORITY, &nl.uint32Attr(addr.metric));
    if (addr.protocol != 0) addAttr(req, nl.IFA_PROTO, &nl.uint8Attr(addr.protocol));
}

// What addrListWithOptions lists.
pub const AddrListOptions = struct {
    // Only addresses of this link; 0 for every link.
    link_index: i32 = 0,
    // Only addresses of this family; nl.FAMILY_ALL for every family.
    family: u8 = nl.FAMILY_ALL,
    // List the addresses of the network namespace with this id (as seen from
    // the socket's namespace) instead of the socket's own.
    target_netnsid: ?i32 = null,
};

// addrList gets the IP addresses of a link (every link when `link_index` is
// 0) and family (nl.FAMILY_ALL for every family). The caller frees the slice.
// Equivalent to: `ip addr show`
pub fn addrList(sock: *nl.NetlinkSocket, link_index: i32, family: u8, allocator: std.mem.Allocator) ![]types.Addr {
    return addrListWithOptions(sock, .{ .link_index = link_index, .family = family }, allocator);
}

// addrListWithOptions gets the IP addresses selected by `options`. The
// caller frees the slice.
pub fn addrListWithOptions(sock: *nl.NetlinkSocket, options: AddrListOptions, allocator: std.mem.Allocator) ![]types.Addr {
    var req = nl.NetlinkRequest.init(nl.RTM_GETADDR, nl.NLM_F_DUMP);
    buildAddrListRequest(&req, options);

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var addrs: std.ArrayList(types.Addr) = .empty;
    errdefer addrs.deinit(allocator);

    for (msgs) |data| {
        const addr = parseAddrMsg(data) orelse continue;
        // The kernel only filters by link under strict checking, and answers
        // a family it does not know with every family.
        if (options.link_index != 0 and addr.link_index != options.link_index) continue;
        if (options.family != nl.FAMILY_ALL and data[0] != options.family) continue;
        try addrs.append(allocator, addr);
    }

    return try addrs.toOwnedSlice(allocator);
}

// Fill `req` with the header and attributes of an RTM_GETADDR dump.
pub fn buildAddrListRequest(req: *nl.NetlinkRequest, options: AddrListOptions) void {
    var msg = nl.IfAddrMsg{
        .family = options.family,
        .index = @bitCast(options.link_index),
    };
    req.addData(std.mem.asBytes(&msg));
    if (options.target_netnsid) |id| addAttr(req, IFA_TARGET_NETNSID, &nl.uint32Attr(@bitCast(id)));
}

// Decode one RTM_NEWADDR / RTM_DELADDR payload (ifaddrmsg plus attributes).
// Returns null if it is shorter than the ifaddrmsg header or names no
// address.
//
// The kernel reports an address without a peer as IFA_ADDRESS (IPv6) or as
// equal IFA_LOCAL and IFA_ADDRESS (IPv4); the result is that address with the
// message's prefix length. With a peer, IFA_LOCAL is the local address and
// IFA_ADDRESS the peer: the result is the local address as a host address
// (/32 or /128) and `peer` holds the peer with the message's prefix length.
pub fn parseAddrMsg(data: []const u8) ?types.Addr {
    if (data.len < @sizeOf(nl.IfAddrMsg)) return null;
    const msg = nl.bytesAsValue(nl.IfAddrMsg, data);

    var addr = types.Addr{
        .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
        .prefix_len = msg.prefixlen,
        .scope = msg.scope,
        .flags = msg.flags,
        .link_index = @bitCast(msg.index),
    };

    var local: ?nl.Address = null;
    var dst: ?nl.Address = null;

    var iter = nl.parseAttrs(data[@sizeOf(nl.IfAddrMsg)..]);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            nl.IFA_ADDRESS => dst = nl.Address.fromSlice(d) catch dst,
            nl.IFA_LOCAL => local = nl.Address.fromSlice(d) catch local,
            nl.IFA_LABEL => {
                const end = std.mem.indexOfScalar(u8, d, 0) orelse d.len;
                addr.setLabel(d[0..end]);
            },
            nl.IFA_BROADCAST => addr.broadcast = nl.Address.fromSlice(d) catch null,
            nl.IFA_CACHEINFO => {
                if (d.len >= @sizeOf(nl.IfaCacheInfo)) {
                    const cache = nl.bytesAsValue(nl.IfaCacheInfo, d);
                    addr.preferred_lft = cache.prefered;
                    addr.valid_lft = cache.valid;
                }
            },
            nl.IFA_FLAGS => {
                if (d.len >= 4) addr.flags = nl.readUint32(d);
            },
            IFA_RT_PRIORITY => {
                if (d.len >= 4) addr.metric = nl.readUint32(d);
            },
            nl.IFA_PROTO => {
                if (d.len >= 1) addr.protocol = d[0];
            },
            else => {},
        }
    }

    if (local) |l| {
        addr.ip = l;
        if (dst) |peer| {
            if (!peer.eql(l)) {
                addr.peer = .{ .ip = peer, .prefix_len = msg.prefixlen };
                addr.prefix_len = switch (l) {
                    .v4 => 32,
                    .v6 => 128,
                };
            }
        }
    } else {
        addr.ip = dst orelse return null;
    }

    return addr;
}

// parseAddr parses `$ip/$prefix_len` optionally followed by a space and a
// label, the form Addr prints as.
pub fn parseAddr(s: []const u8) !types.Addr {
    const space = std.mem.indexOfScalar(u8, s, ' ');
    const net = try types.parseIPNet(if (space) |i| s[0..i] else s);
    var addr = types.Addr{ .ip = net.ip, .prefix_len = net.prefix_len };
    if (space) |i| {
        const rest = s[i + 1 ..];
        const label = rest[0 .. std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len];
        if (label.len >= addr.label.len) return error.LabelTooLong;
        addr.setLabel(label);
    }
    return addr;
}
