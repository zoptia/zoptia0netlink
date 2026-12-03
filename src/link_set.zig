// Operations that change an existing link: flags, generic attributes,
// alternative names, SR-IOV virtual function settings, network namespace
// moves, bridge port flags, bond slaves, and a few kind-specific options.
// The setters for administrative state, MTU, name, master, ARP, promiscuity,
// hardware address and XDP live in link.zig.

const std = @import("std");
const linux = std.os.linux;
const nl = @import("nl.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

pub const LinkSetError = error{
    NetlinkError,
    SendFailed,
    RecvFailed,
    ShortRead,
    WrongSenderPid,
    InvalidMessage,
    OutOfMemory,
    DumpInterrupted,
    // The request does not fit the request buffer.
    RequestTooLarge,
    // An alias or alternative name is empty where one is required, or longer
    // than the kernel accepts.
    InvalidName,
    // A hardware address is longer than the kernel's 32-byte limit.
    InvalidHardwareAddr,
};

pub const ProtinfoError = LinkSetError || error{
    // No bridge port with the given index.
    LinkNotFound,
};

pub const BondIoctlError = error{
    SocketOpenFailed,
    // An interface name does not fit IFNAMSIZ.
    NameTooLong,
    PermissionDenied,
    NoSuchDevice,
    // The master is not a bond.
    OperationNotSupported,
    InvalidArgument,
    DeviceBusy,
    Unexpected,
};

// Link property messages (alternative names).
pub const RTM_NEWLINKPROP: u16 = 108;
pub const RTM_DELLINKPROP: u16 = 109;

pub const IFLA_PROP_LIST: u16 = 52;

// Longest alias, and longest alternative name, without the trailing NUL
// (IFALIASZ - 1 and ALTIFNAMSIZ - 1).
pub const max_alias_len = 255;
pub const max_alt_name_len = 127;

// Longest hardware address the kernel handles (MAX_ADDR_LEN).
pub const max_addr_len = 32;

// Attribute nested in IFLA_AF_SPEC / AF_INET6.
pub const IFLA_INET6_ADDR_GEN_MODE: u16 = 8;

// IPv6 link-local address generation modes.
pub const IN6_ADDR_GEN_MODE_EUI64: u8 = 0;
pub const IN6_ADDR_GEN_MODE_NONE: u8 = 1;
pub const IN6_ADDR_GEN_MODE_STABLE_PRIVACY: u8 = 2;
pub const IN6_ADDR_GEN_MODE_RANDOM: u8 = 3;

// Entry of IFLA_VFINFO_LIST.
pub const IFLA_VF_INFO: u16 = 1;

// Attributes of one IFLA_VF_INFO.
pub const IFLA_VF_MAC: u16 = 1;
pub const IFLA_VF_VLAN: u16 = 2;
pub const IFLA_VF_TX_RATE: u16 = 3;
pub const IFLA_VF_SPOOFCHK: u16 = 4;
pub const IFLA_VF_LINK_STATE: u16 = 5;
pub const IFLA_VF_RATE: u16 = 6;
pub const IFLA_VF_RSS_QUERY_EN: u16 = 7;
pub const IFLA_VF_STATS: u16 = 8;
pub const IFLA_VF_TRUST: u16 = 9;
pub const IFLA_VF_IB_NODE_GUID: u16 = 10;
pub const IFLA_VF_IB_PORT_GUID: u16 = 11;
pub const IFLA_VF_VLAN_LIST: u16 = 12;

// Entry of IFLA_VF_VLAN_LIST.
pub const IFLA_VF_VLAN_INFO: u16 = 1;

// Link states of a virtual function.
pub const IFLA_VF_LINK_STATE_AUTO: u32 = 0;
pub const IFLA_VF_LINK_STATE_ENABLE: u32 = 1;
pub const IFLA_VF_LINK_STATE_DISABLE: u32 = 2;

// struct ifla_vf_mac
pub const VfMac = extern struct {
    vf: u32 = 0,
    mac: [max_addr_len]u8 = @splat(0),
};

// struct ifla_vf_vlan
pub const VfVlan = extern struct {
    vf: u32 = 0,
    // 0 - 4095; 0 disables VLAN filtering.
    vlan: u32 = 0,
    qos: u32 = 0,
};

// struct ifla_vf_vlan_info. vlan_proto is big-endian on the wire.
pub const VfVlanInfo = extern struct {
    vf: u32 = 0,
    vlan: u32 = 0,
    qos: u32 = 0,
    vlan_proto: u16 = 0,
    _pad: u16 = 0,
};

// struct ifla_vf_tx_rate
pub const VfTxRate = extern struct {
    vf: u32 = 0,
    // Maximum transmit rate in Mbit/s; 0 disables throttling.
    rate: u32 = 0,
};

// struct ifla_vf_rate, rates in Mbit/s.
pub const VfRate = extern struct {
    vf: u32 = 0,
    min_tx_rate: u32 = 0,
    max_tx_rate: u32 = 0,
};

// struct ifla_vf_spoofchk, ifla_vf_trust and ifla_vf_rss_query_en.
pub const VfToggle = extern struct {
    vf: u32 = 0,
    setting: u32 = 0,
};

// struct ifla_vf_link_state
pub const VfLinkState = extern struct {
    vf: u32 = 0,
    link_state: u32 = 0,
};

// struct ifla_vf_guid. The alignment of the 64-bit field, and with it the
// size of the struct, follows the C ABI of the target.
pub const VfGuid = extern struct {
    vf: u32 = 0,
    guid: u64 = 0,
};

// One setting of a virtual function.
pub const VfSetting = union(enum) {
    // Hardware address, at most `max_addr_len` bytes.
    hardware_addr: []const u8,
    // VLAN and priority; 802.1Q is implied.
    vlan: struct { vlan: u32, qos: u32 = 0 },
    // VLAN, priority and VLAN protocol (0x8100 or 0x88a8, host byte order).
    vlan_proto: struct { vlan: u32, qos: u32 = 0, proto: u16 },
    // Maximum transmit rate in Mbit/s (legacy form).
    tx_rate: u32,
    // Minimum and maximum transmit rate in Mbit/s.
    rate: struct { min: u32, max: u32 },
    // IFLA_VF_LINK_STATE_*.
    link_state: u32,
    spoofchk: bool,
    trust: bool,
    // InfiniBand GUIDs, as numbers: the address 00:11:22:33:44:55:66:77 is
    // the GUID 0x0011223344556677.
    node_guid: u64,
    port_guid: u64,
};

// Bridge port attributes nested in IFLA_PROTINFO.
pub const IFLA_BRPORT_MODE: u16 = 4;
pub const IFLA_BRPORT_GUARD: u16 = 5;
pub const IFLA_BRPORT_PROTECT: u16 = 6;
pub const IFLA_BRPORT_FAST_LEAVE: u16 = 7;
pub const IFLA_BRPORT_LEARNING: u16 = 8;
pub const IFLA_BRPORT_UNICAST_FLOOD: u16 = 9;
pub const IFLA_BRPORT_PROXYARP: u16 = 10;
pub const IFLA_BRPORT_PROXYARP_WIFI: u16 = 12;
pub const IFLA_BRPORT_VLAN_TUNNEL: u16 = 29;
pub const IFLA_BRPORT_GROUP_FWD_MASK: u16 = 31;
pub const IFLA_BRPORT_NEIGH_SUPPRESS: u16 = 32;
pub const IFLA_BRPORT_ISOLATED: u16 = 33;

// Bridge options nested in IFLA_INFO_DATA of kind "bridge".
pub const IFLA_BR_VLAN_FILTERING: u16 = 7;
pub const IFLA_BR_MCAST_SNOOPING: u16 = 23;
pub const IFLA_BR_VLAN_DEFAULT_PVID: u16 = 39;

// Bond slave option nested in IFLA_INFO_SLAVE_DATA.
pub const IFLA_BOND_SLAVE_QUEUE_ID: u16 = 5;

// Bond ioctls.
pub const SIOCBONDENSLAVE: u32 = 0x8990;
pub const SIOCBONDRELEASE: u32 = 0x8991;
pub const SIOCBONDCHANGEACTIVE: u32 = 0x8995;

// macvlan options nested in IFLA_INFO_DATA of kinds "macvlan" and "macvtap".
pub const IFLA_MACVLAN_MODE: u16 = 1;
pub const IFLA_MACVLAN_MACADDR_MODE: u16 = 3;
pub const IFLA_MACVLAN_MACADDR: u16 = 4;
pub const IFLA_MACVLAN_MACADDR_DATA: u16 = 5;
pub const IFLA_MACVLAN_MACADDR_COUNT: u16 = 6;

// Operations on the source MAC address list of a macvlan in source mode.
pub const MACVLAN_MACADDR_ADD: u32 = 0;
pub const MACVLAN_MACADDR_DEL: u32 = 1;
pub const MACVLAN_MACADDR_FLUSH: u32 = 2;
pub const MACVLAN_MACADDR_SET: u32 = 3;

pub const MacvlanKind = enum {
    macvlan,
    macvtap,
};

// The values are the kernel's MACVLAN_MODE_* bits.
pub const MacvlanMode = enum(u32) {
    private = 1,
    vepa = 2,
    bridge = 4,
    passthru = 8,
    source = 16,
};

// Flags of a bridge port, as reported in IFLA_PROTINFO.
pub const Protinfo = struct {
    hairpin: bool = false,
    guard: bool = false,
    fast_leave: bool = false,
    root_block: bool = false,
    learning: bool = false,
    flood: bool = false,
    proxy_arp: bool = false,
    proxy_arp_wifi: bool = false,
    isolated: bool = false,
    neigh_suppress: bool = false,
    vlan_tunnel: bool = false,

    // Prints the names of the enabled flags, separated by spaces.
    pub fn format(self: Protinfo, writer: anytype) !void {
        const names = [_]struct { bool, []const u8 }{
            .{ self.hairpin, "Hairpin" },
            .{ self.guard, "Guard" },
            .{ self.fast_leave, "FastLeave" },
            .{ self.root_block, "RootBlock" },
            .{ self.learning, "Learning" },
            .{ self.flood, "Flood" },
            .{ self.proxy_arp, "ProxyArp" },
            .{ self.proxy_arp_wifi, "ProxyArpWiFi" },
            .{ self.isolated, "Isolated" },
            .{ self.neigh_suppress, "NeighSuppress" },
            .{ self.vlan_tunnel, "VlanTunnel" },
        };
        var first = true;
        for (names) |entry| {
            if (!entry[0]) continue;
            if (!first) try writer.writeAll(" ");
            try writer.writeAll(entry[1]);
            first = false;
        }
    }
};

// A bridge port and its flags, as decoded from one message of a bridge link
// dump.
pub const PortProtinfo = struct {
    index: i32,
    info: Protinfo,
};

// --- Request plumbing -------------------------------------------------------

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) LinkSetError!void {
    const result = try req.executeAlloc(sock, std.heap.page_allocator);
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

fn addHeader(req: *nl.NetlinkRequest, family: u8, index: i32) void {
    const msg = nl.IfInfoMsg{ .family = family, .index = index };
    req.addData(std.mem.asBytes(&msg));
}

// Append one attribute to the request.
fn putAttr(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) void {
    const len = @sizeOf(nl.RtAttrHdr) + data.len;
    const space = req.data_buf.len - req.data_len;
    if (len > std.math.maxInt(u16) or nl.rtaAlign(len) > space) {
        req.overflowed = true;
        return;
    }
    const out = req.data_buf[req.data_len..][0..nl.rtaAlign(len)];
    @memset(out, 0);
    std.mem.writeInt(u16, out[0..2], @intCast(len), native_endian);
    std.mem.writeInt(u16, out[2..4], attr_type, native_endian);
    @memcpy(out[@sizeOf(nl.RtAttrHdr)..][0..data.len], data);
    req.data_len += @intCast(out.len);
}

// Open a nested attribute; everything appended until the matching `endNest`
// becomes its payload. Returns the offset to hand to `endNest`.
fn beginNest(req: *nl.NetlinkRequest, attr_type: u16) u32 {
    const start = req.data_len;
    putAttr(req, attr_type, &.{});
    return start;
}

fn endNest(req: *nl.NetlinkRequest, start: u32) void {
    if (req.overflowed) return;
    const len = req.data_len - start;
    if (len > std.math.maxInt(u16)) {
        req.overflowed = true;
        return;
    }
    std.mem.writeInt(u16, req.data_buf[start..][0..2], @intCast(len), native_endian);
}

// --- Interface flags --------------------------------------------------------

// Fill `req` with a header that sets the interface flags selected by `change`
// to their value in `flags` (IFF_*).
pub fn buildSetFlagsRequest(req: *nl.NetlinkRequest, index: i32, flags: u32, change: u32) void {
    const msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .flags = flags,
        .change = change,
    };
    req.addData(std.mem.asBytes(&msg));
}

fn setFlags(sock: *nl.NetlinkSocket, index: i32, flags: u32, change: u32) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    buildSetFlagsRequest(&req, index, flags, change);
    return execute(sock, &req);
}

// linkSetAllmulticastOn enables the reception of all hardware multicast
// packets.
// Equivalent to: `ip link set $link allmulticast on`
pub fn linkSetAllmulticastOn(sock: *nl.NetlinkSocket, index: i32) LinkSetError!void {
    return setFlags(sock, index, nl.IFF_ALLMULTI, nl.IFF_ALLMULTI);
}

// linkSetAllmulticastOff disables the reception of all hardware multicast
// packets.
// Equivalent to: `ip link set $link allmulticast off`
pub fn linkSetAllmulticastOff(sock: *nl.NetlinkSocket, index: i32) LinkSetError!void {
    return setFlags(sock, index, 0, nl.IFF_ALLMULTI);
}

// linkSetMulticastOn enables the reception of multicast packets.
// Equivalent to: `ip link set $link multicast on`
pub fn linkSetMulticastOn(sock: *nl.NetlinkSocket, index: i32) LinkSetError!void {
    return setFlags(sock, index, nl.IFF_MULTICAST, nl.IFF_MULTICAST);
}

// linkSetMulticastOff disables the reception of multicast packets.
// Equivalent to: `ip link set $link multicast off`
pub fn linkSetMulticastOff(sock: *nl.NetlinkSocket, index: i32) LinkSetError!void {
    return setFlags(sock, index, 0, nl.IFF_MULTICAST);
}

// --- Generic 32-bit attributes ----------------------------------------------

// Fill `req` with an RTM_SETLINK payload carrying one 32-bit attribute
// (IFLA_TXQLEN, IFLA_GROUP, IFLA_MASTER, IFLA_NET_NS_PID, ...).
pub fn buildSetU32Request(req: *nl.NetlinkRequest, index: i32, attr_type: u16, value: u32) void {
    addHeader(req, nl.FAMILY_ALL, index);
    putAttr(req, attr_type, &nl.uint32Attr(value));
}

fn setU32(sock: *nl.NetlinkSocket, index: i32, attr_type: u16, value: u32) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    buildSetU32Request(&req, index, attr_type, value);
    return execute(sock, &req);
}

// linkSetTxQLen sets the transmit queue length.
// Equivalent to: `ip link set $link txqlen $qlen`
pub fn linkSetTxQLen(sock: *nl.NetlinkSocket, index: i32, qlen: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_TXQLEN, qlen);
}

// linkSetGroup sets the group of a link.
// Equivalent to: `ip link set $link group $id`
pub fn linkSetGroup(sock: *nl.NetlinkSocket, index: i32, group: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_GROUP, group);
}

// linkSetGSOMaxSegs sets the maximum number of segments of a GSO packet.
// Equivalent to: `ip link set $link gso_max_segs $segs`
pub fn linkSetGSOMaxSegs(sock: *nl.NetlinkSocket, index: i32, max_segs: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_GSO_MAX_SEGS, max_segs);
}

// linkSetGSOMaxSize sets the maximum size of an IPv6 GSO packet.
// Equivalent to: `ip link set $link gso_max_size $size`
pub fn linkSetGSOMaxSize(sock: *nl.NetlinkSocket, index: i32, max_size: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_GSO_MAX_SIZE, max_size);
}

// linkSetGROMaxSize sets the maximum size of an IPv6 GRO packet.
// Equivalent to: `ip link set $link gro_max_size $size`
pub fn linkSetGROMaxSize(sock: *nl.NetlinkSocket, index: i32, max_size: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_GRO_MAX_SIZE, max_size);
}

// linkSetGSOIPv4MaxSize sets the maximum size of an IPv4 GSO packet.
// Equivalent to: `ip link set $link gso_ipv4_max_size $size`
pub fn linkSetGSOIPv4MaxSize(sock: *nl.NetlinkSocket, index: i32, max_size: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_GSO_IPV4_MAX_SIZE, max_size);
}

// linkSetGROIPv4MaxSize sets the maximum size of an IPv4 GRO packet.
// Equivalent to: `ip link set $link gro_ipv4_max_size $size`
pub fn linkSetGROIPv4MaxSize(sock: *nl.NetlinkSocket, index: i32, max_size: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_GRO_IPV4_MAX_SIZE, max_size);
}

// linkSetNsPid moves a link into the network namespace of a process.
// Equivalent to: `ip link set $link netns $pid`
pub fn linkSetNsPid(sock: *nl.NetlinkSocket, index: i32, pid: u32) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_NET_NS_PID, pid);
}

// linkSetNsFd moves a link into the network namespace `fd` refers to, such
// as an open /proc/$pid/ns/net or a file under /run/netns.
// Equivalent to: `ip link set $link netns $name`
pub fn linkSetNsFd(sock: *nl.NetlinkSocket, index: i32, fd: linux.fd_t) LinkSetError!void {
    return setU32(sock, index, nl.IFLA_NET_NS_FD, @bitCast(fd));
}

// --- Alias and alternative names --------------------------------------------

// Fill `req` with an RTM_SETLINK payload that sets the alias. An empty alias
// removes it.
pub fn buildSetAliasRequest(req: *nl.NetlinkRequest, index: i32, alias: []const u8) error{InvalidName}!void {
    if (alias.len > max_alias_len) return error.InvalidName;
    addHeader(req, nl.FAMILY_ALL, index);
    putAttr(req, nl.IFLA_IFALIAS, alias);
}

// linkSetAlias sets the alias of a link; an empty alias removes it.
// Equivalent to: `ip link set dev $link alias $name`
pub fn linkSetAlias(sock: *nl.NetlinkSocket, index: i32, alias: []const u8) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    try buildSetAliasRequest(&req, index, alias);
    return execute(sock, &req);
}

// Fill `req` with the payload of an RTM_NEWLINKPROP or RTM_DELLINKPROP
// request naming one alternative name.
pub fn buildAltNameRequest(req: *nl.NetlinkRequest, index: i32, name: []const u8) error{InvalidName}!void {
    if (name.len == 0 or name.len > max_alt_name_len) return error.InvalidName;
    addHeader(req, nl.FAMILY_ALL, index);
    const list = beginNest(req, IFLA_PROP_LIST | nl.NLA_F_NESTED);
    putAttr(req, nl.IFLA_ALT_IFNAME, name);
    endNest(req, list);
}

// linkAddAltName adds an alternative name to a link.
// Equivalent to: `ip link property add $link altname $name`
pub fn linkAddAltName(sock: *nl.NetlinkSocket, index: i32, name: []const u8) LinkSetError!void {
    var req = nl.NetlinkRequest.init(RTM_NEWLINKPROP, nl.NLM_F_ACK);
    try buildAltNameRequest(&req, index, name);
    return execute(sock, &req);
}

// linkDelAltName removes an alternative name from a link.
// Equivalent to: `ip link property del $link altname $name`
pub fn linkDelAltName(sock: *nl.NetlinkSocket, index: i32, name: []const u8) LinkSetError!void {
    var req = nl.NetlinkRequest.init(RTM_DELLINKPROP, nl.NLM_F_ACK);
    try buildAltNameRequest(&req, index, name);
    return execute(sock, &req);
}

// --- IPv6 address generation mode -------------------------------------------

// Fill `req` with an RTM_SETLINK payload that sets the IPv6 link-local
// address generation mode (IN6_ADDR_GEN_MODE_*).
pub fn buildSetIP6AddrGenModeRequest(req: *nl.NetlinkRequest, index: i32, mode: u8) void {
    addHeader(req, nl.FAMILY_ALL, index);
    const spec = beginNest(req, nl.IFLA_AF_SPEC);
    const inet6 = beginNest(req, nl.FAMILY_V6);
    putAttr(req, IFLA_INET6_ADDR_GEN_MODE, &nl.uint8Attr(mode));
    endNest(req, inet6);
    endNest(req, spec);
}

// linkSetIP6AddrGenMode sets how the IPv6 link-local address of a link is
// generated (IN6_ADDR_GEN_MODE_*).
// Equivalent to: `ip link set $link addrgenmode $mode`
pub fn linkSetIP6AddrGenMode(sock: *nl.NetlinkSocket, index: i32, mode: u8) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    buildSetIP6AddrGenModeRequest(&req, index, mode);
    return execute(sock, &req);
}

// --- SR-IOV virtual functions -----------------------------------------------

// Fill `req` with an RTM_SETLINK payload that changes one setting of virtual
// function `vf` of the physical function `index`.
pub fn buildSetVfRequest(req: *nl.NetlinkRequest, index: i32, vf: u32, setting: VfSetting) error{InvalidHardwareAddr}!void {
    if (setting == .hardware_addr and setting.hardware_addr.len > max_addr_len) return error.InvalidHardwareAddr;

    addHeader(req, nl.FAMILY_ALL, index);
    const list = beginNest(req, nl.IFLA_VFINFO_LIST);
    const info = beginNest(req, IFLA_VF_INFO);
    switch (setting) {
        .hardware_addr => |hw| {
            var msg = VfMac{ .vf = vf };
            @memcpy(msg.mac[0..hw.len], hw);
            putAttr(req, IFLA_VF_MAC, std.mem.asBytes(&msg));
        },
        .vlan => |v| {
            const msg = VfVlan{ .vf = vf, .vlan = v.vlan, .qos = v.qos };
            putAttr(req, IFLA_VF_VLAN, std.mem.asBytes(&msg));
        },
        .vlan_proto => |v| {
            const msg = VfVlanInfo{
                .vf = vf,
                .vlan = v.vlan,
                .qos = v.qos,
                .vlan_proto = std.mem.nativeToBig(u16, v.proto),
            };
            const vlans = beginNest(req, IFLA_VF_VLAN_LIST);
            putAttr(req, IFLA_VF_VLAN_INFO, std.mem.asBytes(&msg));
            endNest(req, vlans);
        },
        .tx_rate => |rate| {
            const msg = VfTxRate{ .vf = vf, .rate = rate };
            putAttr(req, IFLA_VF_TX_RATE, std.mem.asBytes(&msg));
        },
        .rate => |r| {
            const msg = VfRate{ .vf = vf, .min_tx_rate = r.min, .max_tx_rate = r.max };
            putAttr(req, IFLA_VF_RATE, std.mem.asBytes(&msg));
        },
        .link_state => |state| {
            const msg = VfLinkState{ .vf = vf, .link_state = state };
            putAttr(req, IFLA_VF_LINK_STATE, std.mem.asBytes(&msg));
        },
        .spoofchk => |on| {
            const msg = VfToggle{ .vf = vf, .setting = @intFromBool(on) };
            putAttr(req, IFLA_VF_SPOOFCHK, std.mem.asBytes(&msg));
        },
        .trust => |on| {
            const msg = VfToggle{ .vf = vf, .setting = @intFromBool(on) };
            putAttr(req, IFLA_VF_TRUST, std.mem.asBytes(&msg));
        },
        .node_guid => |guid| putAttr(req, IFLA_VF_IB_NODE_GUID, &vfGuidBytes(vf, guid)),
        .port_guid => |guid| putAttr(req, IFLA_VF_IB_PORT_GUID, &vfGuidBytes(vf, guid)),
    }
    endNest(req, info);
    endNest(req, list);
}

// struct ifla_vf_guid has padding between its fields on most targets; write
// the fields into zeroed bytes so no padding reaches the wire undefined.
fn vfGuidBytes(vf: u32, guid: u64) [@sizeOf(VfGuid)]u8 {
    var buf: [@sizeOf(VfGuid)]u8 = @splat(0);
    std.mem.writeInt(u32, buf[@offsetOf(VfGuid, "vf")..][0..4], vf, native_endian);
    std.mem.writeInt(u64, buf[@offsetOf(VfGuid, "guid")..][0..8], guid, native_endian);
    return buf;
}

// linkSetVf changes one setting of a virtual function.
pub fn linkSetVf(sock: *nl.NetlinkSocket, index: i32, vf: u32, setting: VfSetting) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    try buildSetVfRequest(&req, index, vf, setting);
    return execute(sock, &req);
}

// linkSetVfHardwareAddr sets the hardware address of a virtual function.
// Equivalent to: `ip link set $link vf $vf mac $hwaddr`
pub fn linkSetVfHardwareAddr(sock: *nl.NetlinkSocket, index: i32, vf: u32, hw_addr: []const u8) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .hardware_addr = hw_addr });
}

// linkSetVfVlan sets the VLAN of a virtual function; 0 disables VLAN
// filtering.
// Equivalent to: `ip link set $link vf $vf vlan $vlan`
pub fn linkSetVfVlan(sock: *nl.NetlinkSocket, index: i32, vf: u32, vlan: u32) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .vlan = .{ .vlan = vlan } });
}

// linkSetVfVlanQos sets the VLAN and priority of a virtual function.
// Equivalent to: `ip link set $link vf $vf vlan $vlan qos $qos`
pub fn linkSetVfVlanQos(sock: *nl.NetlinkSocket, index: i32, vf: u32, vlan: u32, qos: u32) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .vlan = .{ .vlan = vlan, .qos = qos } });
}

// linkSetVfVlanQosProto sets the VLAN, priority and VLAN protocol (0x8100 or
// 0x88a8) of a virtual function.
// Equivalent to: `ip link set $link vf $vf vlan $vlan qos $qos proto $proto`
pub fn linkSetVfVlanQosProto(sock: *nl.NetlinkSocket, index: i32, vf: u32, vlan: u32, qos: u32, proto: u16) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .vlan_proto = .{ .vlan = vlan, .qos = qos, .proto = proto } });
}

// linkSetVfTxRate sets the maximum transmit rate of a virtual function in
// Mbit/s; 0 disables throttling.
// Equivalent to: `ip link set $link vf $vf rate $rate`
pub fn linkSetVfTxRate(sock: *nl.NetlinkSocket, index: i32, vf: u32, rate: u32) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .tx_rate = rate });
}

// linkSetVfRate sets the minimum and maximum transmit rate of a virtual
// function in Mbit/s.
// Equivalent to: `ip link set $link vf $vf min_tx_rate $min max_tx_rate $max`
pub fn linkSetVfRate(sock: *nl.NetlinkSocket, index: i32, vf: u32, min_rate: u32, max_rate: u32) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .rate = .{ .min = min_rate, .max = max_rate } });
}

// linkSetVfState sets the link state of a virtual function
// (IFLA_VF_LINK_STATE_*).
// Equivalent to: `ip link set $link vf $vf state $state`
pub fn linkSetVfState(sock: *nl.NetlinkSocket, index: i32, vf: u32, state: u32) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .link_state = state });
}

// linkSetVfSpoofchk turns spoof checking of a virtual function on or off.
// Equivalent to: `ip link set $link vf $vf spoofchk $check`
pub fn linkSetVfSpoofchk(sock: *nl.NetlinkSocket, index: i32, vf: u32, check: bool) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .spoofchk = check });
}

// linkSetVfTrust turns the trust setting of a virtual function on or off.
// Equivalent to: `ip link set $link vf $vf trust $state`
pub fn linkSetVfTrust(sock: *nl.NetlinkSocket, index: i32, vf: u32, state: bool) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .trust = state });
}

// linkSetVfNodeGUID sets the InfiniBand node GUID of a virtual function.
// Equivalent to: `ip link set $link vf $vf node_guid $guid`
pub fn linkSetVfNodeGUID(sock: *nl.NetlinkSocket, index: i32, vf: u32, guid: u64) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .node_guid = guid });
}

// linkSetVfPortGUID sets the InfiniBand port GUID of a virtual function.
// Equivalent to: `ip link set $link vf $vf port_guid $guid`
pub fn linkSetVfPortGUID(sock: *nl.NetlinkSocket, index: i32, vf: u32, guid: u64) LinkSetError!void {
    return linkSetVf(sock, index, vf, .{ .port_guid = guid });
}

// --- Bridge ports -----------------------------------------------------------

// Fill `req` with an AF_BRIDGE RTM_SETLINK payload that sets one bridge port
// attribute (IFLA_BRPORT_*) to `value`.
pub fn buildSetProtinfoRequest(req: *nl.NetlinkRequest, index: i32, attr_type: u16, value: []const u8) void {
    addHeader(req, linux.AF.BRIDGE, index);
    const protinfo = beginNest(req, nl.IFLA_PROTINFO | nl.NLA_F_NESTED);
    putAttr(req, attr_type, value);
    endNest(req, protinfo);
}

fn setProtinfo(sock: *nl.NetlinkSocket, index: i32, attr_type: u16, value: []const u8) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    buildSetProtinfoRequest(&req, index, attr_type, value);
    return execute(sock, &req);
}

fn setProtinfoFlag(sock: *nl.NetlinkSocket, index: i32, attr_type: u16, on: bool) LinkSetError!void {
    return setProtinfo(sock, index, attr_type, &nl.uint8Attr(@intFromBool(on)));
}

// The setters below change one flag of a bridge port. The kernel answers
// EOPNOTSUPP for a link that is not attached to a bridge.

// linkSetHairpin lets frames leave through the port they arrived on.
// Equivalent to: `bridge link set dev $link hairpin $mode`
pub fn linkSetHairpin(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_MODE, mode);
}

// linkSetGuard sets BPDU guard.
// Equivalent to: `bridge link set dev $link guard $mode`
pub fn linkSetGuard(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_GUARD, mode);
}

// linkSetFastLeave sets multicast fast leave.
// Equivalent to: `bridge link set dev $link fastleave $mode`
pub fn linkSetFastLeave(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_FAST_LEAVE, mode);
}

// linkSetLearning sets MAC address learning.
// Equivalent to: `bridge link set dev $link learning $mode`
pub fn linkSetLearning(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_LEARNING, mode);
}

// linkSetVlanTunnel sets VLAN to tunnel mapping.
// Equivalent to: `bridge link set dev $link vlan_tunnel $mode`
pub fn linkSetVlanTunnel(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_VLAN_TUNNEL, mode);
}

// linkSetRootBlock sets root port protection.
// Equivalent to: `bridge link set dev $link root_block $mode`
pub fn linkSetRootBlock(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_PROTECT, mode);
}

// linkSetFlood sets flooding of unknown unicast traffic.
// Equivalent to: `bridge link set dev $link flood $mode`
pub fn linkSetFlood(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_UNICAST_FLOOD, mode);
}

// linkSetIsolated keeps the port from talking to other isolated ports.
// Equivalent to: `bridge link set dev $link isolated $mode`
pub fn linkSetIsolated(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_ISOLATED, mode);
}

// linkSetBrProxyArp sets proxy ARP.
// Equivalent to: `bridge link set dev $link proxy_arp $mode`
pub fn linkSetBrProxyArp(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_PROXYARP, mode);
}

// linkSetBrProxyArpWiFi sets proxy ARP for Wi-Fi.
// Equivalent to: `bridge link set dev $link proxy_arp_wifi $mode`
pub fn linkSetBrProxyArpWiFi(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_PROXYARP_WIFI, mode);
}

// linkSetBrNeighSuppress sets neighbor discovery suppression.
// Equivalent to: `bridge link set dev $link neigh_suppress $mode`
pub fn linkSetBrNeighSuppress(sock: *nl.NetlinkSocket, index: i32, mode: bool) LinkSetError!void {
    return setProtinfoFlag(sock, index, IFLA_BRPORT_NEIGH_SUPPRESS, mode);
}

// linkSetBRSlaveGroupFwdMask sets the mask of link-local group addresses the
// port forwards.
// Equivalent to: `ip link set $link type bridge_slave group_fwd_mask $mask`
pub fn linkSetBRSlaveGroupFwdMask(sock: *nl.NetlinkSocket, index: i32, mask: u16) LinkSetError!void {
    return setProtinfo(sock, index, IFLA_BRPORT_GROUP_FWD_MASK, &nl.uint16Attr(mask));
}

// Fill `req` with the payload of the AF_BRIDGE link dump that reports bridge
// ports.
pub fn buildGetProtinfoRequest(req: *nl.NetlinkRequest) void {
    addHeader(req, linux.AF.BRIDGE, 0);
}

// Decode the bridge port attributes nested in IFLA_PROTINFO.
pub fn parseProtinfo(data: []const u8) Protinfo {
    var pi = Protinfo{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.data.len < 1) continue;
        const on = attr.data[0] != 0;
        switch (attr.type_) {
            IFLA_BRPORT_MODE => pi.hairpin = on,
            IFLA_BRPORT_GUARD => pi.guard = on,
            IFLA_BRPORT_FAST_LEAVE => pi.fast_leave = on,
            IFLA_BRPORT_PROTECT => pi.root_block = on,
            IFLA_BRPORT_LEARNING => pi.learning = on,
            IFLA_BRPORT_UNICAST_FLOOD => pi.flood = on,
            IFLA_BRPORT_PROXYARP => pi.proxy_arp = on,
            IFLA_BRPORT_PROXYARP_WIFI => pi.proxy_arp_wifi = on,
            IFLA_BRPORT_ISOLATED => pi.isolated = on,
            IFLA_BRPORT_NEIGH_SUPPRESS => pi.neigh_suppress = on,
            IFLA_BRPORT_VLAN_TUNNEL => pi.vlan_tunnel = on,
            else => {},
        }
    }
    return pi;
}

// Decode one message of a bridge link dump (ifinfomsg followed by
// attributes). Returns null for a message too short to hold the header and
// for a link that carries no IFLA_PROTINFO, such as the bridge itself.
pub fn parseProtinfoMsg(data: []const u8) ?PortProtinfo {
    if (data.len < @sizeOf(nl.IfInfoMsg)) return null;
    const msg = nl.bytesAsValue(nl.IfInfoMsg, data);

    var iter = nl.parseAttrs(data[@sizeOf(nl.IfInfoMsg)..]);
    while (iter.next()) |attr| {
        if (attr.type_ == nl.IFLA_PROTINFO) {
            return .{ .index = msg.index, .info = parseProtinfo(attr.data) };
        }
    }
    return null;
}

// linkGetProtinfo reads the flags of a bridge port.
// Equivalent to: `bridge -d link show dev $link`
pub fn linkGetProtinfo(sock: *nl.NetlinkSocket, index: i32) ProtinfoError!Protinfo {
    const allocator = std.heap.page_allocator;
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    buildGetProtinfoRequest(&req);

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    for (msgs) |data| {
        const port = parseProtinfoMsg(data) orelse continue;
        if (port.index == index) return port.info;
    }
    return error.LinkNotFound;
}

// --- Bridge options ---------------------------------------------------------

// Fill `req` with an RTM_NEWLINK payload that changes one option
// (`attr_type` nested in IFLA_INFO_DATA) of an existing link of the given
// kind.
pub fn buildSetInfoDataRequest(req: *nl.NetlinkRequest, index: i32, kind: []const u8, attr_type: u16, value: []const u8) void {
    addHeader(req, nl.FAMILY_ALL, index);
    const info = beginNest(req, nl.IFLA_LINKINFO);
    putAttr(req, nl.IFLA_INFO_KIND, kind);
    const data = beginNest(req, nl.IFLA_INFO_DATA);
    putAttr(req, attr_type, value);
    endNest(req, data);
    endNest(req, info);
}

fn setInfoData(sock: *nl.NetlinkSocket, index: i32, kind: []const u8, attr_type: u16, value: []const u8) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    buildSetInfoDataRequest(&req, index, kind, attr_type, value);
    return execute(sock, &req);
}

// bridgeSetMcastSnoop turns multicast snooping of a bridge on or off.
// Equivalent to: `ip link set $link type bridge mcast_snooping $on`
pub fn bridgeSetMcastSnoop(sock: *nl.NetlinkSocket, index: i32, on: bool) LinkSetError!void {
    return setInfoData(sock, index, "bridge", IFLA_BR_MCAST_SNOOPING, &nl.uint8Attr(@intFromBool(on)));
}

// bridgeSetVlanFiltering turns VLAN filtering of a bridge on or off.
// Equivalent to: `ip link set $link type bridge vlan_filtering $on`
pub fn bridgeSetVlanFiltering(sock: *nl.NetlinkSocket, index: i32, on: bool) LinkSetError!void {
    return setInfoData(sock, index, "bridge", IFLA_BR_VLAN_FILTERING, &nl.uint8Attr(@intFromBool(on)));
}

// bridgeSetVlanDefaultPVID sets the default port VLAN id of a bridge; 0
// disables it.
// Equivalent to: `ip link set $link type bridge vlan_default_pvid $pvid`
pub fn bridgeSetVlanDefaultPVID(sock: *nl.NetlinkSocket, index: i32, pvid: u16) LinkSetError!void {
    return setInfoData(sock, index, "bridge", IFLA_BR_VLAN_DEFAULT_PVID, &nl.uint16Attr(pvid));
}

// --- macvlan and macvtap ----------------------------------------------------

// linkSetMacvlanMode sets the mode of a macvlan or macvtap link. The kernel
// refuses to switch to or from passthru mode.
// Equivalent to: `ip link set $link type (macvlan|macvtap) mode $mode`
pub fn linkSetMacvlanMode(sock: *nl.NetlinkSocket, index: i32, kind: MacvlanKind, mode: MacvlanMode) LinkSetError!void {
    return setInfoData(sock, index, @tagName(kind), IFLA_MACVLAN_MODE, &nl.uint32Attr(@backingInt(mode)));
}

// Fill `req` with an RTM_NEWLINK payload that changes the source MAC address
// list of a macvlan or macvtap link. `mode` is MACVLAN_MACADDR_*: ADD and DEL
// take exactly one address, SET takes the whole new list, FLUSH takes none;
// addresses the mode has no use for are not sent.
pub fn buildMacvlanMacAddrRequest(req: *nl.NetlinkRequest, index: i32, kind: MacvlanKind, mode: u32, addrs: []const [6]u8) void {
    addHeader(req, nl.FAMILY_ALL, index);
    const info = beginNest(req, nl.IFLA_LINKINFO);
    putAttr(req, nl.IFLA_INFO_KIND, @tagName(kind));
    const data = beginNest(req, nl.IFLA_INFO_DATA);
    putAttr(req, IFLA_MACVLAN_MACADDR_MODE, &nl.uint32Attr(mode));
    switch (mode) {
        MACVLAN_MACADDR_ADD, MACVLAN_MACADDR_DEL => {
            if (addrs.len == 1) putAttr(req, IFLA_MACVLAN_MACADDR, &addrs[0]);
        },
        MACVLAN_MACADDR_SET => {
            const list = beginNest(req, IFLA_MACVLAN_MACADDR_DATA);
            for (addrs) |*addr| putAttr(req, IFLA_MACVLAN_MACADDR, addr);
            endNest(req, list);
        },
        else => {},
    }
    endNest(req, data);
    endNest(req, info);
}

fn macvlanMacAddrChange(sock: *nl.NetlinkSocket, index: i32, kind: MacvlanKind, mode: u32, addrs: []const [6]u8) LinkSetError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    buildMacvlanMacAddrRequest(&req, index, kind, mode, addrs);
    return execute(sock, &req);
}

// The four operations below edit the list of source MAC addresses a macvlan
// or macvtap link in source mode accepts frames from.

// Equivalent to: `ip link set $link type macvlan macaddr add $addr`
pub fn macvlanMACAddrAdd(sock: *nl.NetlinkSocket, index: i32, kind: MacvlanKind, addr: [6]u8) LinkSetError!void {
    return macvlanMacAddrChange(sock, index, kind, MACVLAN_MACADDR_ADD, &.{addr});
}

// Equivalent to: `ip link set $link type macvlan macaddr del $addr`
pub fn macvlanMACAddrDel(sock: *nl.NetlinkSocket, index: i32, kind: MacvlanKind, addr: [6]u8) LinkSetError!void {
    return macvlanMacAddrChange(sock, index, kind, MACVLAN_MACADDR_DEL, &.{addr});
}

// Equivalent to: `ip link set $link type macvlan macaddr flush`
pub fn macvlanMACAddrFlush(sock: *nl.NetlinkSocket, index: i32, kind: MacvlanKind) LinkSetError!void {
    return macvlanMacAddrChange(sock, index, kind, MACVLAN_MACADDR_FLUSH, &.{});
}

// Replaces the whole list. A list too long for one request fails with
// error.RequestTooLarge; about 500 addresses fit.
// Equivalent to: `ip link set $link type macvlan macaddr set $addrs`
pub fn macvlanMACAddrSet(sock: *nl.NetlinkSocket, index: i32, kind: MacvlanKind, addrs: []const [6]u8) LinkSetError!void {
    return macvlanMacAddrChange(sock, index, kind, MACVLAN_MACADDR_SET, addrs);
}

// --- VXLAN ------------------------------------------------------------------

// linkSetVXLANGroup sets the remote (group) address of a VXLAN link. The
// kernel accepts a multicast group only on a link that has a VTEP device.
// Equivalent to: `ip link set $link type vxlan group $group`
pub fn linkSetVXLANGroup(sock: *nl.NetlinkSocket, index: i32, group: nl.Address) LinkSetError!void {
    const attr_type = switch (group) {
        .v4 => nl.IFLA_VXLAN_GROUP,
        .v6 => nl.IFLA_VXLAN_GROUP6,
    };
    return setInfoData(sock, index, "vxlan", attr_type, group.toBytes());
}

// linkSetVXLANVtepDevIndex sets the device a VXLAN link sends and receives
// tunnel traffic on.
// Equivalent to: `ip link set $link type vxlan dev $dev`
pub fn linkSetVXLANVtepDevIndex(sock: *nl.NetlinkSocket, index: i32, vtep_index: u32) LinkSetError!void {
    return setInfoData(sock, index, "vxlan", nl.IFLA_VXLAN_LINK, &nl.uint32Attr(vtep_index));
}

// --- Bond slaves ------------------------------------------------------------

// Fill `req` with an RTM_NEWLINK payload that sets the queue id of a bond
// slave.
pub fn buildSetBondSlaveQueueIdRequest(req: *nl.NetlinkRequest, index: i32, queue_id: u16) void {
    addHeader(req, nl.FAMILY_ALL, index);
    const info = beginNest(req, nl.IFLA_LINKINFO);
    const data = beginNest(req, nl.IFLA_INFO_SLAVE_DATA);
    putAttr(req, IFLA_BOND_SLAVE_QUEUE_ID, &nl.uint16Attr(queue_id));
    endNest(req, data);
    endNest(req, info);
}

// linkSetBondSlaveQueueId sets the transmit queue of the bond that is mapped
// to this slave.
// Equivalent to: `ip link set $link type bond_slave queue_id $id`
pub fn linkSetBondSlaveQueueId(sock: *nl.NetlinkSocket, index: i32, queue_id: u16) LinkSetError!void {
    // Slave options are only applied by RTM_NEWLINK; the kernel acknowledges
    // an RTM_SETLINK carrying them without acting on it.
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    buildSetBondSlaveQueueIdRequest(&req, index, queue_id);
    return execute(sock, &req);
}

// The argument of the bond ioctls: the bond's name in the name field and the
// slave's name in the request union.
pub fn bondSlaveIfreq(slave: []const u8, master: []const u8) error{NameTooLong}!linux.ifreq {
    if (slave.len >= nl.IFNAMSIZ or master.len >= nl.IFNAMSIZ) return error.NameTooLong;
    var ifr: linux.ifreq = undefined;
    @memset(std.mem.asBytes(&ifr), 0);
    @memcpy(ifr.ifrn.name[0..master.len], master);
    @memcpy(ifr.ifru.slave[0..slave.len], slave);
    return ifr;
}

fn ioctlBondSlave(cmd: u32, slave: []const u8, master: []const u8) BondIoctlError!void {
    var ifr = try bondSlaveIfreq(slave, master);

    const sock_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(sock_rc) != .SUCCESS) return error.SocketOpenFailed;
    const fd: linux.fd_t = @intCast(sock_rc);
    defer _ = linux.close(fd);

    return switch (linux.errno(linux.ioctl(fd, cmd, @intFromPtr(&ifr)))) {
        .SUCCESS => {},
        .PERM, .ACCES => error.PermissionDenied,
        .NODEV => error.NoSuchDevice,
        .OPNOTSUPP => error.OperationNotSupported,
        .INVAL => error.InvalidArgument,
        .BUSY => error.DeviceBusy,
        else => error.Unexpected,
    };
}

// The three operations below use the bonding driver's ioctl interface and
// identify both links by name, in the network namespace of the calling
// thread.

// linkSetBondSlave attaches a link to a bond.
// Equivalent to: `ifenslave $master $slave`
pub fn linkSetBondSlave(slave: []const u8, master: []const u8) BondIoctlError!void {
    return ioctlBondSlave(SIOCBONDENSLAVE, slave, master);
}

// linkDelBondSlave detaches a link from a bond.
// Equivalent to: `ifenslave -d $master $slave`
pub fn linkDelBondSlave(slave: []const u8, master: []const u8) BondIoctlError!void {
    return ioctlBondSlave(SIOCBONDRELEASE, slave, master);
}

// linkSetBondSlaveActive makes a slave the active one of an active-backup
// bond. Repeating the call changes nothing.
// Equivalent to: `ifenslave -c $master $slave`
pub fn linkSetBondSlaveActive(slave: []const u8, master: []const u8) BondIoctlError!void {
    return ioctlBondSlave(SIOCBONDCHANGEACTIVE, slave, master);
}
