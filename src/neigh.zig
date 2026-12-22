const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");

// Address family of bridge forwarding database (FDB) entries.
pub const AF_BRIDGE: u8 = std.os.linux.AF.BRIDGE;

// NDA_* attribute types not covered by nl.zig.
pub const NDA_LINK_NETNSID: u16 = 10;
pub const NDA_SRC_VNI: u16 = 11;
pub const NDA_PROTOCOL: u16 = 12;
pub const NDA_NH_ID: u16 = 13;
pub const NDA_FDB_EXT_ATTRS: u16 = 14;

// Neighbor flags (NTF_*) not covered by nl.zig.
pub const NTF_EXT_LEARNED: u8 = 0x10;
pub const NTF_OFFLOADED: u8 = 0x20;
pub const NTF_STICKY: u8 = 0x40;
pub const NTF_ROUTER: u8 = 0x80;

// Extended neighbor flags (the `flags_ext` of a neighbor; NDA_FLAGS_EXT).
pub const NTF_EXT_MANAGED: u32 = 0x1;
pub const NTF_EXT_LOCKED: u32 = 0x2;
pub const NTF_EXT_EXT_VALIDATED: u32 = 0x4;

// struct nda_cacheinfo: payload of NDA_CACHEINFO, times in clock ticks.
pub const NdaCacheInfo = extern struct {
    confirmed: u32 = 0,
    used: u32 = 0,
    updated: u32 = 0,
    refcnt: u32 = 0,
};

pub const NeighError = error{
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
};

// neighAdd adds an IP to MAC mapping to the ARP table, or an entry to a
// bridge or VXLAN forwarding database when the family is AF_BRIDGE.
// Equivalent to: `ip neigh add ...` / `bridge fdb add ...`
pub fn neighAdd(sock: *nl.NetlinkSocket, neigh: *const types.Neigh) NeighError!void {
    return neighModify(sock, neigh, nl.RTM_NEWNEIGH, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
}

// neighSet will add or replace an IP to MAC mapping.
// Equivalent to: `ip neigh replace ...`
pub fn neighSet(sock: *nl.NetlinkSocket, neigh: *const types.Neigh) NeighError!void {
    return neighModify(sock, neigh, nl.RTM_NEWNEIGH, nl.NLM_F_CREATE | nl.NLM_F_REPLACE | nl.NLM_F_ACK);
}

// neighAppend appends an entry to FDB.
// Equivalent to: `bridge fdb append ...`
pub fn neighAppend(sock: *nl.NetlinkSocket, neigh: *const types.Neigh) NeighError!void {
    return neighModify(sock, neigh, nl.RTM_NEWNEIGH, nl.NLM_F_CREATE | nl.NLM_F_APPEND | nl.NLM_F_ACK);
}

// neighDel deletes a neighbor, neighbor proxy or FDB entry.
// Equivalent to: `ip neigh del ...` / `bridge fdb del ...`
pub fn neighDel(sock: *nl.NetlinkSocket, neigh: *const types.Neigh) NeighError!void {
    return neighModify(sock, neigh, nl.RTM_DELNEIGH, nl.NLM_F_ACK);
}

fn neighModify(sock: *nl.NetlinkSocket, neigh: *const types.Neigh, msg_type: u16, flags: u16) NeighError!void {
    var req = nl.NetlinkRequest.init(msg_type, flags);
    buildNeighRequest(&req, neigh);
    try req.executeDiscard(sock);
}

fn addAttr(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) void {
    var attr = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer attr.deinit();
    req.addRtAttr(&attr);
}

// Fill `req` with the ndmsg and attributes describing `neigh`. The family is
// the neighbor's, or that of its address when 0. An FDB entry (family
// AF_BRIDGE) with an all-zero address carries no destination.
pub fn buildNeighRequest(req: *nl.NetlinkRequest, neigh: *const types.Neigh) void {
    const family = if (neigh.family != 0) neigh.family else nl.getIPFamily(neigh.ip);

    var msg = nl.NdMsg{
        .family = family,
        .ifindex = neigh.link_index,
        .state = neigh.state,
        .type_ = neigh.type_,
        .flags = neigh.flags,
    };
    req.addData(std.mem.asBytes(&msg));

    if (family != AF_BRIDGE or !neigh.ip.isZero()) addAttr(req, nl.NDA_DST, neigh.ip.toBytes());

    if (neigh.ll_ip_addr) |*ll| {
        addAttr(req, nl.NDA_LLADDR, ll.toBytes());
    } else if (neigh.hardware_addr) |*hw| {
        addAttr(req, nl.NDA_LLADDR, hw);
    }

    if (neigh.flags_ext != 0) addAttr(req, nl.NDA_FLAGS_EXT, &nl.uint32Attr(neigh.flags_ext));
    if (neigh.vlan != 0) addAttr(req, nl.NDA_VLAN, &nl.uint16Attr(neigh.vlan));
    if (neigh.vni != 0) addAttr(req, nl.NDA_VNI, &nl.uint32Attr(neigh.vni));
    if (neigh.master_index != 0) addAttr(req, nl.NDA_MASTER, &nl.uint32Attr(@bitCast(neigh.master_index)));
    // The port is the one attribute here in network byte order.
    if (neigh.port != 0) addAttr(req, nl.NDA_PORT, &nl.uint16AttrBE(neigh.port));
    if (neigh.via_index != 0) addAttr(req, nl.NDA_IFINDEX, &nl.uint32Attr(@bitCast(neigh.via_index)));
    if (neigh.src_vni != 0) addAttr(req, NDA_SRC_VNI, &nl.uint32Attr(neigh.src_vni));
    if (neigh.nh_id != 0) addAttr(req, NDA_NH_ID, &nl.uint32Attr(neigh.nh_id));
    if (neigh.protocol != 0) addAttr(req, NDA_PROTOCOL, &nl.uint8Attr(neigh.protocol));
}

// Which entries neighListExecute lists. A zero field does not filter.
pub const NeighFilter = struct {
    // nl.FAMILY_V4, nl.FAMILY_V6, or AF_BRIDGE for FDB entries.
    family: u8 = 0,
    link_index: i32 = 0,
    // NUD_* states; an entry matches when it is in any of them.
    state: u16 = 0,
    type_: u8 = 0,
    // NTF_* flags; an entry matches when it has all of them. NTF_PROXY
    // lists the neighbor proxies instead of the neighbors.
    flags: u8 = 0,
    // Entries of links enslaved to this bridge or other master. The kernel
    // applies this filter. IPv4 and IPv6 neighbors do not name their master
    // and are passed on as the kernel selected them; of the FDB entries only
    // those that name it are listed.
    master_index: i32 = 0,
    vlan: u16 = 0,
    vni: u32 = 0,

    pub fn matches(self: *const NeighFilter, neigh: *const types.Neigh) bool {
        if (self.family != 0 and neigh.family != self.family) return false;
        if (self.link_index != 0 and neigh.link_index != self.link_index) return false;
        if (self.state != 0 and neigh.state & self.state == 0) return false;
        if (self.type_ != 0 and neigh.type_ != self.type_) return false;
        if (self.flags != 0 and neigh.flags & self.flags != self.flags) return false;
        const names_master = neigh.family == AF_BRIDGE or neigh.master_index != 0;
        if (self.master_index != 0 and names_master and neigh.master_index != self.master_index) return false;
        if (self.vlan != 0 and neigh.vlan != self.vlan) return false;
        if (self.vni != 0 and neigh.vni != self.vni) return false;
        return true;
    }
};

// neighList gets the neighbor entries of a link (every link when 0) and
// family (0 for every family). The caller frees the slice.
// Equivalent to: `ip neigh show`
pub fn neighList(sock: *nl.NetlinkSocket, link_index: i32, family: u8, allocator: std.mem.Allocator) ![]types.Neigh {
    return neighListExecute(sock, .{ .link_index = link_index, .family = family }, allocator);
}

// neighProxyList gets the neighbor proxies of a link (every link when 0) and
// family (0 for every family). The caller frees the slice.
// Equivalent to: `ip neigh show proxy`
pub fn neighProxyList(sock: *nl.NetlinkSocket, link_index: i32, family: u8, allocator: std.mem.Allocator) ![]types.Neigh {
    return neighListExecute(sock, .{ .link_index = link_index, .family = family, .flags = nl.NTF_PROXY }, allocator);
}

// neighListExecute gets the neighbor, neighbor proxy or FDB entries that
// match `filter`. The caller frees the slice.
pub fn neighListExecute(sock: *nl.NetlinkSocket, filter: NeighFilter, allocator: std.mem.Allocator) ![]types.Neigh {
    var req = nl.NetlinkRequest.init(nl.RTM_GETNEIGH, nl.NLM_F_DUMP);
    buildNeighListRequest(&req, filter);

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var neighs: std.ArrayList(types.Neigh) = .empty;
    errdefer neighs.deinit(allocator);

    for (msgs) |data| {
        if (data.len < @sizeOf(nl.NdMsg)) continue;
        const entry = parseNeighMsg(data);
        // The kernel filters on few of these fields, and on none of them
        // before it supported filtered dumps.
        if (!filter.matches(&entry)) continue;
        try neighs.append(allocator, entry);
    }

    return try neighs.toOwnedSlice(allocator);
}

// Fill `req` with the header and attributes of an RTM_GETNEIGH dump.
//
// Only what the kernel accepts under strict checking is sent; the remaining
// fields of the filter are for the caller to apply to the answers. For
// neighbors that is the family, the proxy flag, and the link and master as
// attributes. For FDB entries it is the family, the port in the header and
// the master as an attribute.
pub fn buildNeighListRequest(req: *nl.NetlinkRequest, filter: NeighFilter) void {
    var msg = nl.NdMsg{ .family = filter.family };
    if (filter.family == AF_BRIDGE) {
        msg.ifindex = filter.link_index;
    } else {
        msg.flags = filter.flags & nl.NTF_PROXY;
    }
    req.addData(std.mem.asBytes(&msg));

    if (filter.family != AF_BRIDGE and filter.link_index != 0) {
        addAttr(req, nl.NDA_IFINDEX, &nl.uint32Attr(@bitCast(filter.link_index)));
    }
    if (filter.master_index != 0) {
        addAttr(req, nl.NDA_MASTER, &nl.uint32Attr(@bitCast(filter.master_index)));
    }
}

// Decode one RTM_NEWNEIGH / RTM_DELNEIGH payload (ndmsg plus attributes).
// A payload shorter than the ndmsg header decodes as an empty entry.
//
// A 6-byte link-layer address is a hardware address; a 4- or 16-byte one is
// an IP address, as on tunnel devices, and lands in `ll_ip_addr`. Other
// lengths are not represented.
pub fn parseNeighMsg(data: []const u8) types.Neigh {
    if (data.len < @sizeOf(nl.NdMsg)) return .{};
    const msg = nl.bytesAsValue(nl.NdMsg, data);

    var neigh = types.Neigh{
        .family = msg.family,
        .link_index = msg.ifindex,
        .state = msg.state,
        .type_ = msg.type_,
        .flags = msg.flags,
    };

    var iter = nl.parseAttrs(data[@sizeOf(nl.NdMsg)..]);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            nl.NDA_DST => neigh.ip = nl.Address.fromSlice(d) catch continue,
            nl.NDA_LLADDR => {
                if (d.len == 6) {
                    neigh.hardware_addr = d[0..6].*;
                } else {
                    neigh.ll_ip_addr = nl.Address.fromSlice(d) catch null;
                }
            },
            nl.NDA_CACHEINFO => {
                if (d.len >= @sizeOf(NdaCacheInfo)) {
                    const cache = nl.bytesAsValue(NdaCacheInfo, d);
                    neigh.confirmed = cache.confirmed;
                    neigh.used = cache.used;
                    neigh.updated = cache.updated;
                }
            },
            nl.NDA_VLAN => {
                if (d.len >= 2) neigh.vlan = nl.readUint16(d);
            },
            nl.NDA_PORT => {
                if (d.len >= 2) neigh.port = std.mem.readInt(u16, d[0..2], .big);
            },
            nl.NDA_VNI => {
                if (d.len >= 4) neigh.vni = nl.readUint32(d);
            },
            nl.NDA_IFINDEX => {
                if (d.len >= 4) neigh.via_index = nl.readInt32(d);
            },
            nl.NDA_MASTER => {
                if (d.len >= 4) neigh.master_index = nl.readInt32(d);
            },
            NDA_SRC_VNI => {
                if (d.len >= 4) neigh.src_vni = nl.readUint32(d);
            },
            NDA_PROTOCOL => {
                if (d.len >= 1) neigh.protocol = d[0];
            },
            NDA_NH_ID => {
                if (d.len >= 4) neigh.nh_id = nl.readUint32(d);
            },
            nl.NDA_FLAGS_EXT => {
                if (d.len >= 4) neigh.flags_ext = nl.readUint32(d);
            },
            else => {},
        }
    }

    return neigh;
}
