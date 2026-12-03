const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");
const linux = std.os.linux;
const posix = std.posix;
const native_endian = @import("builtin").target.cpu.arch.endian();

pub const LinkAddError = error{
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
    // The attributes cannot be expressed as a valid request.
    InvalidArgument,
    // An interface name longer than IFNAMSIZ-1 bytes.
    NameTooLong,
    // Opening /dev/net/tun failed (TUN/TAP creation).
    TunOpenFailed,
    // A TUN/TAP ioctl was rejected by the kernel.
    TunIoctlFailed,
    LinkNotFound,
};

pub const LinkError = LinkAddError;

// linkAdd adds a new link device.
// Equivalent to: `ip link add $link`
//
// TUN/TAP devices are not created over netlink: they go through
// linkAddTuntap, and the queue file descriptors are closed afterwards, so the
// device must be persistent. Call linkAddTuntap directly to keep the
// descriptors or to read back a kernel-chosen name.
pub fn linkAdd(sock: *nl.NetlinkSocket, attrs: *const types.LinkAttrs) LinkAddError!void {
    if (attrs.link_type == .tuntap) {
        var tuntap = attrs.*;
        try linkAddTuntap(&tuntap, null);
        if (attrs.mtu == 0 and attrs.master_index == 0) return;
        const created = try linkByName(sock, tuntap.getName());
        if (attrs.mtu > 0) try linkSetMTU(sock, created.index, attrs.mtu);
        if (attrs.master_index != 0) try linkSetMaster(sock, created.index, attrs.master_index);
        return;
    }

    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildLinkAddRequest(&req, attrs);

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// Fill `req` with the RTM_NEWLINK payload describing `attrs`.
pub fn buildLinkAddRequest(req: *nl.NetlinkRequest, attrs: *const types.LinkAttrs) LinkAddError!void {
    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
    };
    req.addData(std.mem.asBytes(&msg));

    // name attribute
    var name_buf: [17]u8 = @splat(0);
    const name = attrs.getName();
    @memcpy(name_buf[0..name.len], name);
    name_buf[name.len] = 0;
    var name_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_IFNAME, name_buf[0 .. name.len + 1]);
    defer name_attr.deinit();
    req.addRtAttr(&name_attr);

    // MTU
    if (attrs.mtu > 0) {
        const mtu_val = nl.uint32Attr(attrs.mtu);
        var mtu_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_MTU, &mtu_val);
        defer mtu_attr.deinit();
        req.addRtAttr(&mtu_attr);
    }

    // TX queue length
    if (attrs.tx_qlen >= 0) {
        const qlen_val = nl.uint32Attr(@bitCast(attrs.tx_qlen));
        var qlen_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_TXQLEN, &qlen_val);
        defer qlen_attr.deinit();
        req.addRtAttr(&qlen_attr);
    }

    // Num TX/RX queues
    if (attrs.num_tx_queues > 0) {
        const val = nl.uint32Attr(attrs.num_tx_queues);
        var attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_NUM_TX_QUEUES, &val);
        defer attr.deinit();
        req.addRtAttr(&attr);
    }
    if (attrs.num_rx_queues > 0) {
        const val = nl.uint32Attr(attrs.num_rx_queues);
        var attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_NUM_RX_QUEUES, &val);
        defer attr.deinit();
        req.addRtAttr(&attr);
    }

    // Hardware address
    if (attrs.hardware_addr) |hw| {
        var hw_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_ADDRESS, &hw);
        defer hw_attr.deinit();
        req.addRtAttr(&hw_attr);
    }

    // Group
    if (attrs.group > 0) {
        const val = nl.uint32Attr(attrs.group);
        var attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_GROUP, &val);
        defer attr.deinit();
        req.addRtAttr(&attr);
    }

    // Link info (type-specific)
    if (attrs.link_type != .device) {
        try addLinkInfo(req, attrs);
    }
}

// The kernel kind name for a link. GRE tunnels with an IPv6 endpoint use the
// separate ip6gre/ip6gretap kinds.
pub fn kindName(attrs: *const types.LinkAttrs) []const u8 {
    const v6 = isV6(attrs.gre_local) or isV6(attrs.gre_remote);
    return switch (attrs.link_type) {
        .gretap => if (v6) "ip6gretap" else "gretap",
        .gretun => if (v6) "ip6gre" else "gre",
        else => attrs.link_type.toString(),
    };
}

fn isV6(addr: ?nl.Address) bool {
    return if (addr) |a| a == .v6 else false;
}

fn addLinkInfo(req: *nl.NetlinkRequest, attrs: *const types.LinkAttrs) LinkAddError!void {
    const alloc = std.heap.page_allocator;
    const kind_name = kindName(attrs);

    // Compose IFLA_LINKINFO payload manually: IFLA_INFO_KIND followed by
    // an optional IFLA_INFO_DATA for type-specific attributes.
    var linkinfo_buf: [1024]u8 = undefined;
    var off: u32 = 0;

    var kind_attr = nl.RtAttr.init(alloc, nl.IFLA_INFO_KIND, kind_name);
    defer kind_attr.deinit();
    off += nl.rtaAlign(kind_attr.serialize(linkinfo_buf[off..]));

    var info_data_buf: [512]u8 = undefined;
    const info_data_len = try buildInfoData(&info_data_buf, attrs);
    if (info_data_len > 0) {
        var data_attr = nl.RtAttr.init(alloc, nl.IFLA_INFO_DATA | nl.NLA_F_NESTED, info_data_buf[0..info_data_len]);
        defer data_attr.deinit();
        off += nl.rtaAlign(data_attr.serialize(linkinfo_buf[off..]));
    }

    var li_attr = nl.RtAttr.init(alloc, nl.IFLA_LINKINFO | nl.NLA_F_NESTED, linkinfo_buf[0..off]);
    defer li_attr.deinit();
    req.addRtAttr(&li_attr);
}

// Build the IFLA_INFO_DATA payload (a sequence of type-specific rtattrs)
// for the link type in attrs. Returns the number of bytes written.
fn buildInfoData(buf: []u8, attrs: *const types.LinkAttrs) LinkAddError!u32 {
    return switch (attrs.link_type) {
        .vlan => buildVlanData(buf, attrs),
        .gretap, .gretun => buildGreData(buf, attrs),
        .vxlan => buildVxlanData(buf, attrs),
        .netkit => try buildNetkitData(buf, attrs),
        else => 0,
    };
}

fn appendAttr(buf: []u8, off: u32, attr_type: u16, data: []const u8) u32 {
    var a = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer a.deinit();
    return off + nl.rtaAlign(a.serialize(buf[off..]));
}

fn buildVlanData(buf: []u8, attrs: *const types.LinkAttrs) u32 {
    var off: u32 = 0;
    if (attrs.vlan_id > 0) {
        const val = nl.uint16Attr(attrs.vlan_id);
        off = appendAttr(buf, off, nl.IFLA_VLAN_ID, &val);
    }
    if (attrs.vlan_proto > 0) {
        // IFLA_VLAN_PROTOCOL is sent in network byte order.
        const val = nl.uint16AttrBE(attrs.vlan_proto);
        off = appendAttr(buf, off, nl.IFLA_VLAN_PROTOCOL, &val);
    }
    if (attrs.vlan_flags_mask != 0) {
        const payload = nl.VlanFlagsPayload{
            .flags = attrs.vlan_flags,
            .mask = attrs.vlan_flags_mask,
        };
        off = appendAttr(buf, off, nl.IFLA_VLAN_FLAGS, std.mem.asBytes(&payload));
    }
    return off;
}

fn buildGreData(buf: []u8, attrs: *const types.LinkAttrs) u32 {
    var off: u32 = 0;

    if (attrs.gre_flow_based) {
        // In flow based mode, no other attributes need to be configured.
        return appendAttr(buf, off, nl.IFLA_GRE_COLLECT_METADATA, &.{});
    }

    if (attrs.gre_local) |ip| off = appendAttr(buf, off, nl.IFLA_GRE_LOCAL, ip.toBytes());
    if (attrs.gre_remote) |ip| off = appendAttr(buf, off, nl.IFLA_GRE_REMOTE, ip.toBytes());

    // A non-zero key implies the GRE_KEY header flag in that direction.
    var iflags = attrs.gre_iflags;
    var oflags = attrs.gre_oflags;
    if (attrs.gre_ikey != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_IKEY, &nl.uint32AttrBE(attrs.gre_ikey));
        iflags |= nl.GRE_KEY;
    }
    if (attrs.gre_okey != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_OKEY, &nl.uint32AttrBE(attrs.gre_okey));
        oflags |= nl.GRE_KEY;
    }
    off = appendAttr(buf, off, nl.IFLA_GRE_IFLAGS, &nl.uint16AttrBE(iflags));
    off = appendAttr(buf, off, nl.IFLA_GRE_OFLAGS, &nl.uint16AttrBE(oflags));

    if (attrs.gre_link != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_LINK, &nl.uint32Attr(attrs.gre_link));
    }

    off = appendAttr(buf, off, nl.IFLA_GRE_PMTUDISC, &nl.uint8Attr(attrs.gre_pmtudisc));
    off = appendAttr(buf, off, nl.IFLA_GRE_TTL, &nl.uint8Attr(attrs.gre_ttl));
    off = appendAttr(buf, off, nl.IFLA_GRE_TOS, &nl.uint8Attr(attrs.gre_tos));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_TYPE, &nl.uint16Attr(attrs.gre_encap_type));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_FLAGS, &nl.uint16Attr(attrs.gre_encap_flags));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_SPORT, &nl.uint16AttrBE(attrs.gre_encap_sport));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_DPORT, &nl.uint16AttrBE(attrs.gre_encap_dport));
    if (attrs.gre_ignore_df) |ignore| {
        off = appendAttr(buf, off, nl.IFLA_GRE_IGNORE_DF, &nl.uint8Attr(@intFromBool(ignore)));
    }
    if (attrs.gre_flowinfo != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_FLOWINFO, &nl.uint32AttrBE(attrs.gre_flowinfo));
    }
    if (attrs.gre_tnl_flags != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_FLAGS, &nl.uint32Attr(attrs.gre_tnl_flags));
    }
    return off;
}

fn buildNetkitData(buf: []u8, attrs: *const types.LinkAttrs) LinkAddError!u32 {
    const peer: types.PeerAttrs = attrs.peer orelse .{};
    if (attrs.netkit_mode != .l2 and (attrs.hardware_addr != null or peer.hardware_addr != null)) {
        // netkit only allows setting an Ethernet address in L2 mode.
        return error.InvalidArgument;
    }

    var off: u32 = 0;
    off = appendAttr(buf, off, nl.IFLA_NETKIT_MODE, &nl.uint32Attr(@backingInt(attrs.netkit_mode)));
    off = appendAttr(buf, off, nl.IFLA_NETKIT_POLICY, &nl.uint32Attr(@backingInt(attrs.netkit_policy)));
    off = appendAttr(buf, off, nl.IFLA_NETKIT_PEER_POLICY, &nl.uint32Attr(@backingInt(attrs.netkit_peer_policy)));
    off = appendAttr(buf, off, nl.IFLA_NETKIT_SCRUB, &nl.uint32Attr(@backingInt(attrs.netkit_scrub)));
    off = appendAttr(buf, off, nl.IFLA_NETKIT_PEER_SCRUB, &nl.uint32Attr(@backingInt(attrs.netkit_peer_scrub)));

    // Headroom and tailroom set on the primary device are carried over to the
    // peer by the kernel.
    if (attrs.netkit_headroom > 0) {
        off = appendAttr(buf, off, nl.IFLA_NETKIT_HEADROOM, &nl.uint16Attr(attrs.netkit_headroom));
    }
    if (attrs.netkit_tailroom > 0) {
        off = appendAttr(buf, off, nl.IFLA_NETKIT_TAILROOM, &nl.uint16Attr(attrs.netkit_tailroom));
    }

    // IFLA_NETKIT_PEER_INFO: an ifinfomsg followed by the peer's attributes.
    var peer_buf: [160]u8 = undefined;
    var peer_off: u32 = @sizeOf(nl.IfInfoMsg);
    var peer_msg = nl.IfInfoMsg{ .family = nl.FAMILY_ALL };
    if (peer.up) {
        peer_msg.flags = nl.IFF_UP;
        peer_msg.change = nl.IFF_UP;
    }
    @memcpy(peer_buf[0..@sizeOf(nl.IfInfoMsg)], std.mem.asBytes(&peer_msg));

    if (peer.name_len > 0) {
        // The name buffer always holds a terminating zero after the name.
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_IFNAME, peer.name[0 .. peer.name_len + 1]);
    }
    if (peer.num_rx_queues > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_NUM_RX_QUEUES, &nl.uint32Attr(peer.num_rx_queues));
    }
    if (peer.num_tx_queues > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_NUM_TX_QUEUES, &nl.uint32Attr(peer.num_tx_queues));
    }
    if (peer.mtu > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_MTU, &nl.uint32Attr(peer.mtu));
    }
    if (peer.gso_max_segs > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_GSO_MAX_SEGS, &nl.uint32Attr(peer.gso_max_segs));
    }
    if (peer.gso_max_size > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_GSO_MAX_SIZE, &nl.uint32Attr(peer.gso_max_size));
    }
    if (peer.hardware_addr) |hw| {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_ADDRESS, &hw);
    }
    off = appendAttr(buf, off, nl.IFLA_NETKIT_PEER_INFO, peer_buf[0..peer_off]);
    return off;
}

const TunIfReq = extern struct {
    name: [nl.IFNAMSIZ]u8 = @splat(0),
    flags: u16 = 0,
    pad: [22]u8 = @splat(0),
};

const TUNSETIFF = linux.IOCTL.IOW('T', 202, c_int);
const TUNSETPERSIST = linux.IOCTL.IOW('T', 203, c_int);
const TUNSETOWNER = linux.IOCTL.IOW('T', 204, c_int);
const TUNSETGROUP = linux.IOCTL.IOW('T', 206, c_int);

// The TUNSETIFF flags for a TUN/TAP device: the caller's flags, or the
// single-queue / multi-queue defaults when none are given, plus the mode bit.
pub fn tuntapIfFlags(attrs: *const types.LinkAttrs) u16 {
    var flags = attrs.tuntap_flags;
    if (flags == 0) {
        flags = if (attrs.tuntap_queues == 0) nl.TUNTAP_DEFAULTS else nl.TUNTAP_MULTI_QUEUE_DEFAULTS;
    }
    return flags | @backingInt(attrs.tuntap_mode);
}

// linkAddTuntap creates a TUN/TAP device through /dev/net/tun.
// Equivalent to: `ip tuntap add $name mode $mode`
//
// One queue is opened per `tuntap_queues` (at least one). With `fds_out`, the
// queue file descriptors are stored there and belong to the caller; it must
// hold at least that many entries. Without it they are closed again, which
// only leaves a device behind if it is persistent.
//
// On success `attrs` holds the name the kernel gave the device, which differs
// from the requested one for an empty name or a template such as "tap%d".
pub fn linkAddTuntap(attrs: *types.LinkAttrs, fds_out: ?[]posix.fd_t) LinkAddError!void {
    const name = attrs.getName();
    if (name.len >= nl.IFNAMSIZ) return error.NameTooLong;

    const queues: usize = @max(attrs.tuntap_queues, 1);
    if (fds_out) |out| {
        if (out.len < queues) return error.InvalidArgument;
    } else if (attrs.tuntap_non_persist) {
        // The device would disappear as soon as the descriptors are closed.
        return error.InvalidArgument;
    }

    var req: TunIfReq = .{ .flags = tuntapIfFlags(attrs) };
    @memcpy(req.name[0..name.len], name);

    var local_fds: [8]posix.fd_t = undefined;
    const fds: []posix.fd_t = if (fds_out) |out| out[0..queues] else blk: {
        if (queues > local_fds.len) return error.InvalidArgument;
        break :blk local_fds[0..queues];
    };

    var opened: usize = 0;
    errdefer for (fds[0..opened]) |fd| {
        _ = linux.close(fd);
    };

    for (fds, 0..) |*slot, i| {
        const open_rc = linux.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(open_rc) != .SUCCESS) return error.TunOpenFailed;
        const fd: posix.fd_t = @intCast(open_rc);
        slot.* = fd;
        opened += 1;

        var iter_req = req;
        if (linux.errno(linux.ioctl(fd, TUNSETIFF, @intFromPtr(&iter_req))) != .SUCCESS) {
            return error.TunIoctlFailed;
        }
        if (attrs.tuntap_owner) |owner| {
            if (linux.errno(linux.ioctl(fd, TUNSETOWNER, owner)) != .SUCCESS) return error.TunIoctlFailed;
        }
        if (attrs.tuntap_group) |group| {
            if (linux.errno(linux.ioctl(fd, TUNSETGROUP, group)) != .SUCCESS) return error.TunIoctlFailed;
        }

        if (i == 0) {
            // Later queues must attach to the device the kernel actually
            // created, which is also the name reported back to the caller.
            req.name = iter_req.name;
        }
    }

    const persist: usize = @intFromBool(!attrs.tuntap_non_persist);
    if (linux.errno(linux.ioctl(fds[0], TUNSETPERSIST, persist)) != .SUCCESS) {
        return error.TunIoctlFailed;
    }

    const kernel_name = std.mem.sliceTo(&req.name, 0);
    attrs.setName(kernel_name);

    if (fds_out == null) {
        for (fds) |fd| _ = linux.close(fd);
    }
}

fn buildVxlanData(buf: []u8, attrs: *const types.LinkAttrs) u32 {
    var off: u32 = 0;
    if (attrs.vxlan_id > 0) {
        const val = nl.uint32Attr(attrs.vxlan_id);
        off = appendAttr(buf, off, nl.IFLA_VXLAN_ID, &val);
    }
    if (attrs.vxlan_vni_filter) |on| {
        const val = nl.uint8Attr(if (on) 1 else 0);
        off = appendAttr(buf, off, nl.IFLA_VXLAN_VNIFILTER, &val);
    }
    return off;
}

// linkDel removes a link device.
// Equivalent to: `ip link del $link`
pub fn linkDel(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkList retrieves all link devices.
// Equivalent to: `ip link show`
pub fn linkList(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) ![]types.LinkAttrs {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
    };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var links: std.ArrayList(types.LinkAttrs) = .empty;
    errdefer links.deinit(allocator);

    for (msgs) |data| {
        if (data.len < @sizeOf(nl.IfInfoMsg)) continue;
        const link_val = parseLinkMsg(data);
        try links.append(allocator, link_val);
    }

    return try links.toOwnedSlice(allocator);
}

// Decode an RTM_NEWLINK payload (ifinfomsg followed by attributes).
pub fn parseLinkMsg(data: []const u8) types.LinkAttrs {
    var attrs = types.LinkAttrs{};

    if (data.len < @sizeOf(nl.IfInfoMsg)) return attrs;

    var info: nl.IfInfoMsg = undefined;
    @memcpy(std.mem.asBytes(&info), data[0..@sizeOf(nl.IfInfoMsg)]);
    attrs.index = info.index;
    attrs.raw_flags = info.flags;
    attrs.flags = info.flags;

    // parse attributes
    const attr_data = data[@sizeOf(nl.IfInfoMsg)..];
    var iter = nl.parseAttrs(attr_data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_IFNAME => {
                const name_end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
                const len = @min(name_end, attrs.name.len - 1);
                @memcpy(attrs.name[0..len], attr.data[0..len]);
                attrs.name_len = @intCast(len);
            },
            nl.IFLA_MTU => {
                if (attr.data.len >= 4) attrs.mtu = nl.readUint32(attr.data);
            },
            nl.IFLA_TXQLEN => {
                if (attr.data.len >= 4) attrs.tx_qlen = nl.readInt32(attr.data);
            },
            nl.IFLA_MASTER => {
                if (attr.data.len >= 4) attrs.master_index = nl.readInt32(attr.data);
            },
            nl.IFLA_LINK => {
                if (attr.data.len >= 4) attrs.parent_index = nl.readInt32(attr.data);
            },
            nl.IFLA_OPERSTATE => {
                if (attr.data.len >= 1) attrs.oper_state = @fromBackingInt(@intCast(attr.data[0]));
            },
            nl.IFLA_ADDRESS => {
                if (attr.data.len == 6) {
                    attrs.hardware_addr = attr.data[0..6].*;
                }
            },
            nl.IFLA_GROUP => {
                if (attr.data.len >= 4) attrs.group = nl.readUint32(attr.data);
            },
            nl.IFLA_NUM_TX_QUEUES => {
                if (attr.data.len >= 4) attrs.num_tx_queues = nl.readUint32(attr.data);
            },
            nl.IFLA_NUM_RX_QUEUES => {
                if (attr.data.len >= 4) attrs.num_rx_queues = nl.readUint32(attr.data);
            },
            nl.IFLA_GSO_MAX_SEGS => {
                if (attr.data.len >= 4) attrs.gso_max_segs = nl.readUint32(attr.data);
            },
            nl.IFLA_GSO_MAX_SIZE => {
                if (attr.data.len >= 4) attrs.gso_max_size = nl.readUint32(attr.data);
            },
            nl.IFLA_GRO_MAX_SIZE => {
                if (attr.data.len >= 4) attrs.gro_max_size = nl.readUint32(attr.data);
            },
            nl.IFLA_PROMISCUITY => {
                if (attr.data.len >= 4) attrs.promisc = nl.readUint32(attr.data);
            },
            nl.IFLA_LINKINFO => {
                parseLinkInfo(attr.data, &attrs);
            },
            nl.IFLA_STATS64 => {
                if (attr.data.len >= @sizeOf(types.LinkStatistics64)) {
                    var stats: types.LinkStatistics64 = undefined;
                    @memcpy(std.mem.asBytes(&stats), attr.data[0..@sizeOf(types.LinkStatistics64)]);
                    attrs.statistics = stats;
                }
            },
            nl.IFLA_IFALIAS => {
                const end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
                const len = @min(end, attrs.alias.len - 1);
                @memcpy(attrs.alias[0..len], attr.data[0..len]);
                attrs.alias_len = @intCast(len);
            },
            nl.IFLA_XDP => {
                attrs.xdp = parseLinkXdp(attr.data);
            },
            nl.IFLA_HEADROOM => {
                if (attr.data.len >= 2) attrs.headroom = nl.readUint16(attr.data);
            },
            nl.IFLA_TAILROOM => {
                if (attr.data.len >= 2) attrs.tailroom = nl.readUint16(attr.data);
            },
            else => {},
        }
    }

    return attrs;
}

fn parseLinkXdp(data: []const u8) types.LinkXdp {
    var xdp = types.LinkXdp{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_XDP_ATTACHED => {
                if (attr.data.len >= 1) {
                    xdp.attach_mode = attr.data[0];
                    xdp.attached = attr.data[0] != 0;
                }
            },
            nl.IFLA_XDP_FLAGS => {
                if (attr.data.len >= 4) xdp.flags = nl.readUint32(attr.data);
            },
            nl.IFLA_XDP_PROG_ID => {
                if (attr.data.len >= 4) xdp.prog_id = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
    return xdp;
}

fn parseLinkInfo(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    var info_data: ?[]const u8 = null;
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_INFO_KIND => {
                const end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
                attrs.link_type = types.LinkType.fromString(attr.data[0..end]);
            },
            nl.IFLA_INFO_DATA => {
                info_data = attr.data;
            },
            else => {},
        }
    }

    if (info_data) |d| parseInfoData(d, attrs);
}

fn parseInfoData(data: []const u8, attrs: *types.LinkAttrs) void {
    switch (attrs.link_type) {
        .vlan => parseVlanData(data, attrs),
        .gretap, .gretun => parseGreData(data, attrs),
        .vxlan => parseVxlanData(data, attrs),
        .netkit => parseNetkitData(data, attrs),
        .tuntap => parseTuntapData(data, attrs),
        else => {},
    }
}

fn parseVlanData(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_VLAN_ID => {
                if (attr.data.len >= 2) attrs.vlan_id = nl.readUint16(attr.data);
            },
            nl.IFLA_VLAN_PROTOCOL => {
                // network byte order on the wire
                if (attr.data.len >= 2) {
                    attrs.vlan_proto = std.mem.readInt(u16, attr.data[0..2], .big);
                }
            },
            nl.IFLA_VLAN_FLAGS => {
                if (attr.data.len >= @sizeOf(nl.VlanFlagsPayload)) {
                    var payload: nl.VlanFlagsPayload = undefined;
                    @memcpy(std.mem.asBytes(&payload), attr.data[0..@sizeOf(nl.VlanFlagsPayload)]);
                    attrs.vlan_flags = payload.flags;
                    attrs.vlan_flags_mask = payload.mask;
                }
            },
            else => {},
        }
    }
}

fn parseGreData(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_GRE_LINK => {
                if (attr.data.len >= 4) attrs.gre_link = nl.readUint32(attr.data);
            },
            nl.IFLA_GRE_IKEY => {
                if (attr.data.len >= 4) attrs.gre_ikey = std.mem.readInt(u32, attr.data[0..4], .big);
            },
            nl.IFLA_GRE_OKEY => {
                if (attr.data.len >= 4) attrs.gre_okey = std.mem.readInt(u32, attr.data[0..4], .big);
            },
            nl.IFLA_GRE_LOCAL => {
                attrs.gre_local = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.IFLA_GRE_REMOTE => {
                attrs.gre_remote = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.IFLA_GRE_IFLAGS => {
                if (attr.data.len >= 2) attrs.gre_iflags = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_OFLAGS => {
                if (attr.data.len >= 2) attrs.gre_oflags = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_TTL => {
                if (attr.data.len >= 1) attrs.gre_ttl = attr.data[0];
            },
            nl.IFLA_GRE_TOS => {
                if (attr.data.len >= 1) attrs.gre_tos = attr.data[0];
            },
            nl.IFLA_GRE_PMTUDISC => {
                if (attr.data.len >= 1) attrs.gre_pmtudisc = attr.data[0];
            },
            nl.IFLA_GRE_ENCAP_TYPE => {
                if (attr.data.len >= 2) attrs.gre_encap_type = nl.readUint16(attr.data);
            },
            nl.IFLA_GRE_ENCAP_FLAGS => {
                if (attr.data.len >= 2) attrs.gre_encap_flags = nl.readUint16(attr.data);
            },
            nl.IFLA_GRE_ENCAP_SPORT => {
                if (attr.data.len >= 2) attrs.gre_encap_sport = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_ENCAP_DPORT => {
                if (attr.data.len >= 2) attrs.gre_encap_dport = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_COLLECT_METADATA => {
                attrs.gre_flow_based = true;
            },
            nl.IFLA_GRE_IGNORE_DF => {
                if (attr.data.len >= 1) attrs.gre_ignore_df = attr.data[0] != 0;
            },
            nl.IFLA_GRE_FLOWINFO => {
                if (attr.data.len >= 4) attrs.gre_flowinfo = std.mem.readInt(u32, attr.data[0..4], .big);
            },
            nl.IFLA_GRE_FLAGS => {
                if (attr.data.len >= 4) attrs.gre_tnl_flags = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
}

fn parseNetkitData(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_NETKIT_PRIMARY => {
                if (attr.data.len >= 1) attrs.netkit_primary = attr.data[0] != 0;
            },
            nl.IFLA_NETKIT_MODE => {
                if (attr.data.len >= 4) attrs.netkit_mode = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_POLICY => {
                if (attr.data.len >= 4) attrs.netkit_policy = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_PEER_POLICY => {
                if (attr.data.len >= 4) attrs.netkit_peer_policy = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_SCRUB => {
                if (attr.data.len >= 4) attrs.netkit_scrub = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_PEER_SCRUB => {
                if (attr.data.len >= 4) attrs.netkit_peer_scrub = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_HEADROOM => {
                if (attr.data.len >= 2) attrs.netkit_headroom = nl.readUint16(attr.data);
            },
            nl.IFLA_NETKIT_TAILROOM => {
                if (attr.data.len >= 2) attrs.netkit_tailroom = nl.readUint16(attr.data);
            },
            else => {},
        }
    }
}

fn parseTuntapData(data: []const u8, attrs: *types.LinkAttrs) void {
    var flags: u16 = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_TUN_OWNER => {
                if (attr.data.len >= 4) attrs.tuntap_owner = nl.readUint32(attr.data);
            },
            nl.IFLA_TUN_GROUP => {
                if (attr.data.len >= 4) attrs.tuntap_group = nl.readUint32(attr.data);
            },
            nl.IFLA_TUN_TYPE => {
                if (attr.data.len >= 1) attrs.tuntap_mode = @fromBackingInt(attr.data[0]);
            },
            nl.IFLA_TUN_PI => {
                // The attribute reports packet info as enabled; the flag
                // expresses its absence.
                if (attr.data.len >= 1 and attr.data[0] == 0) flags |= nl.IFF_NO_PI;
            },
            nl.IFLA_TUN_VNET_HDR => {
                if (attr.data.len >= 1 and attr.data[0] != 0) flags |= nl.IFF_VNET_HDR;
            },
            nl.IFLA_TUN_PERSIST => {
                if (attr.data.len >= 1) attrs.tuntap_non_persist = attr.data[0] == 0;
            },
            nl.IFLA_TUN_MULTI_QUEUE => {
                if (attr.data.len >= 1 and attr.data[0] != 0) flags |= nl.IFF_MULTI_QUEUE;
            },
            nl.IFLA_TUN_NUM_QUEUES => {
                if (attr.data.len >= 4) attrs.tuntap_queues = @truncate(nl.readUint32(attr.data));
            },
            else => {},
        }
    }
    attrs.tuntap_flags = flags;
}

fn parseVxlanData(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_VXLAN_ID => {
                if (attr.data.len >= 4) attrs.vxlan_id = nl.readUint32(attr.data);
            },
            nl.IFLA_VXLAN_VNIFILTER => {
                if (attr.data.len >= 1) attrs.vxlan_vni_filter = attr.data[0] != 0;
            },
            else => {},
        }
    }
}

// linkByName finds a link by name.
// Equivalent to: `ip link show $name`
pub fn linkByName(sock: *nl.NetlinkSocket, name: []const u8) LinkError!types.LinkAttrs {
    const links = linkList(sock, std.heap.page_allocator) catch return error.NetlinkError;
    defer std.heap.page_allocator.free(links);

    for (links) |link| {
        if (std.mem.eql(u8, link.getName(), name)) {
            return link;
        }
    }
    return error.LinkNotFound;
}

// linkByIndex finds a link by index.
pub fn linkByIndex(sock: *nl.NetlinkSocket, index: i32) LinkError!types.LinkAttrs {
    const links = linkList(sock, std.heap.page_allocator) catch return error.NetlinkError;
    defer std.heap.page_allocator.free(links);

    for (links) |link| {
        if (link.index == index) {
            return link;
        }
    }
    return error.LinkNotFound;
}

// linkSetXdpFd attaches an XDP program to a link. `fd` must refer to a
// program loaded with bpf(BPF_PROG_LOAD) of type BPF_PROG_TYPE_XDP; -1
// detaches the current program.
// Equivalent to: `ip link set $link xdp fd $fd`
pub fn linkSetXdpFd(sock: *nl.NetlinkSocket, index: i32, fd: i32) LinkAddError!void {
    return linkSetXdpFdWithFlags(sock, index, fd, 0);
}

// linkSetXdpFdWithFlags attaches an XDP program with XDP_FLAGS_* options,
// for example to pick driver or generic mode.
pub fn linkSetXdpFdWithFlags(sock: *nl.NetlinkSocket, index: i32, fd: i32, flags: u32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    buildSetXdpRequest(&req, index, fd, flags);

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// Fill `req` with the RTM_SETLINK payload that attaches an XDP program.
pub fn buildSetXdpRequest(req: *nl.NetlinkRequest, index: i32, fd: i32, flags: u32) void {
    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    var buf: [16]u8 = undefined;
    var off = appendAttr(&buf, 0, nl.IFLA_XDP_FD, &nl.uint32Attr(@bitCast(fd)));
    if (flags != 0) off = appendAttr(&buf, off, nl.IFLA_XDP_FLAGS, &nl.uint32Attr(flags));

    var xdp_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_XDP | nl.NLA_F_NESTED, buf[0..off]);
    defer xdp_attr.deinit();
    req.addRtAttr(&xdp_attr);
}

// linkSetUp brings a link up.
// Equivalent to: `ip link set $link up`
pub fn linkSetUp(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .flags = nl.IFF_UP,
        .change = nl.IFF_UP,
    };
    req.addData(std.mem.asBytes(&msg));

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetDown brings a link down.
// Equivalent to: `ip link set $link down`
pub fn linkSetDown(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .change = nl.IFF_UP,
    };
    req.addData(std.mem.asBytes(&msg));

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetMTU sets the MTU of a link.
// Equivalent to: `ip link set $link mtu $mtu`
pub fn linkSetMTU(sock: *nl.NetlinkSocket, index: i32, mtu: u32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    const mtu_val = nl.uint32Attr(mtu);
    var mtu_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_MTU, &mtu_val);
    defer mtu_attr.deinit();
    req.addRtAttr(&mtu_attr);

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetName renames a link.
// Equivalent to: `ip link set $link name $name`
pub fn linkSetName(sock: *nl.NetlinkSocket, index: i32, name: []const u8) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    var name_buf: [17]u8 = @splat(0);
    const len = @min(name.len, 15);
    @memcpy(name_buf[0..len], name[0..len]);
    name_buf[len] = 0;

    var name_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_IFNAME, name_buf[0 .. len + 1]);
    defer name_attr.deinit();
    req.addRtAttr(&name_attr);

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetMaster assigns a master device.
// Equivalent to: `ip link set $link master $master`
pub fn linkSetMaster(sock: *nl.NetlinkSocket, index: i32, master_index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    const val = nl.uint32Attr(@bitCast(master_index));
    var attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_MASTER, &val);
    defer attr.deinit();
    req.addRtAttr(&attr);

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetNoMaster removes the master device.
// Equivalent to: `ip link set $link nomaster`
pub fn linkSetNoMaster(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    return linkSetMaster(sock, index, 0);
}

// linkSetARPOff disables ARP on a link.
pub fn linkSetARPOff(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .flags = nl.IFF_NOARP,
        .change = nl.IFF_NOARP,
    };
    req.addData(std.mem.asBytes(&msg));

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetARPOn enables ARP on a link.
pub fn linkSetARPOn(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .change = nl.IFF_NOARP,
    };
    req.addData(std.mem.asBytes(&msg));

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetPromiscOn enables promiscuous mode.
pub fn linkSetPromiscOn(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .flags = nl.IFF_PROMISC,
        .change = nl.IFF_PROMISC,
    };
    req.addData(std.mem.asBytes(&msg));

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetPromiscOff disables promiscuous mode.
pub fn linkSetPromiscOff(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .change = nl.IFF_PROMISC,
    };
    req.addData(std.mem.asBytes(&msg));

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// linkSetHardwareAddr sets the hardware (MAC) address.
pub fn linkSetHardwareAddr(sock: *nl.NetlinkSocket, index: i32, hw_addr: [6]u8) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    var hw_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_ADDRESS, &hw_addr);
    defer hw_attr.deinit();
    req.addRtAttr(&hw_attr);

    const result = req.executeAlloc(sock, std.heap.page_allocator) catch return error.NetlinkError;
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}
