// Bridge VLAN filtering, VLAN-to-tunnel mappings of bridge ports, and the
// VNI filter of VXLAN devices.

const std = @import("std");
const nl = @import("nl.zig");

pub const AF_BRIDGE: u8 = std.os.linux.AF.BRIDGE;

// Message types of the tunnel family (VXLAN VNI filter).
pub const RTM_NEWTUNNEL: u16 = 120;
pub const RTM_DELTUNNEL: u16 = 121;
pub const RTM_GETTUNNEL: u16 = 122;

// IFLA_EXT_MASK bits selecting what a link dump includes.
pub const RTEXT_FILTER_VF: u32 = 1 << 0;
pub const RTEXT_FILTER_BRVLAN: u32 = 1 << 1;
pub const RTEXT_FILTER_BRVLAN_COMPRESSED: u32 = 1 << 2;

// IFLA_BRIDGE_FLAGS bits: whether a command addresses the bridge the port
// is enslaved to (the default) or the device itself.
pub const BRIDGE_FLAGS_MASTER: u16 = 1;
pub const BRIDGE_FLAGS_SELF: u16 = 2;

// Attributes nested in IFLA_AF_SPEC of an AF_BRIDGE link message.
pub const IFLA_BRIDGE_FLAGS: u16 = 0;
pub const IFLA_BRIDGE_MODE: u16 = 1;
pub const IFLA_BRIDGE_VLAN_INFO: u16 = 2;
pub const IFLA_BRIDGE_VLAN_TUNNEL_INFO: u16 = 3;

// Attributes nested in IFLA_BRIDGE_VLAN_TUNNEL_INFO.
pub const IFLA_BRIDGE_VLAN_TUNNEL_ID: u16 = 1;
pub const IFLA_BRIDGE_VLAN_TUNNEL_VID: u16 = 2;
pub const IFLA_BRIDGE_VLAN_TUNNEL_FLAGS: u16 = 3;

// Flags of a bridge_vlan_info.
pub const BRIDGE_VLAN_INFO_MASTER: u16 = 1 << 0;
pub const BRIDGE_VLAN_INFO_PVID: u16 = 1 << 1;
pub const BRIDGE_VLAN_INFO_UNTAGGED: u16 = 1 << 2;
pub const BRIDGE_VLAN_INFO_RANGE_BEGIN: u16 = 1 << 3;
pub const BRIDGE_VLAN_INFO_RANGE_END: u16 = 1 << 4;
pub const BRIDGE_VLAN_INFO_BRENTRY: u16 = 1 << 5;

// Attributes of a tunnel message, and those nested in VXLAN_VNIFILTER_ENTRY.
pub const VXLAN_VNIFILTER_ENTRY: u16 = 1;
pub const VXLAN_VNIFILTER_ENTRY_START: u16 = 1;
pub const VXLAN_VNIFILTER_ENTRY_END: u16 = 2;

pub const BridgeError = error{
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

// struct bridge_vlan_info: one VLAN of a bridge or bridge port.
pub const BridgeVlanInfo = extern struct {
    flags: u16 = 0,
    vid: u16 = 0,

    // Whether untagged ingress traffic is assigned to this VLAN.
    pub fn portVid(self: BridgeVlanInfo) bool {
        return self.flags & BRIDGE_VLAN_INFO_PVID != 0;
    }

    // Whether the VLAN leaves the port untagged.
    pub fn egressUntag(self: BridgeVlanInfo) bool {
        return self.flags & BRIDGE_VLAN_INFO_UNTAGGED != 0;
    }

    // Prints `{Flags:6 Vid:1}`.
    pub fn format(self: BridgeVlanInfo, writer: anytype) !void {
        try writer.print("{{Flags:{d} Vid:{d}}}", .{ self.flags, self.vid });
    }
};

// struct tunnel_msg: fixed header of tunnel messages.
pub const TunnelMsg = extern struct {
    family: u8 = 0,
    flags: u8 = 0,
    reserved2: u16 = 0,
    ifindex: u32 = 0,
};

// A VLAN of a bridge or bridge port, as listed by bridgeVlanList.
pub const BridgeVlanEntry = struct {
    link_index: i32,
    info: BridgeVlanInfo,
};

// A VLAN-to-tunnel-id mapping of a bridge port.
pub const TunnelInfo = struct {
    link_index: i32 = 0,
    tun_id: u32 = 0,
    vid: u16 = 0,
};

// A VNI, or an inclusive range of VNIs when `vni_end` is not 0, that a VXLAN
// device with VNI filtering accepts.
pub const BridgeVniInfo = struct {
    link_index: i32 = 0,
    vni: u32 = 0,
    vni_end: u32 = 0,

    // Prints `{Vni:200 VniEnd:210}`.
    pub fn format(self: BridgeVniInfo, writer: anytype) !void {
        try writer.print("{{Vni:{d} VniEnd:{d}}}", .{ self.vni, self.vni_end });
    }
};

// Which device a VLAN command acts on. With neither set the kernel acts on
// the bridge the port is enslaved to, as with `master`; adding a VLAN to a
// bridge device itself needs `self`.
pub const BridgeTarget = struct {
    self: bool = false,
    master: bool = false,
};

pub const BridgeVlanOptions = struct {
    // Make this the VLAN untagged ingress traffic is assigned to.
    pvid: bool = false,
    // Send the VLAN's traffic out untagged.
    untagged: bool = false,
    self: bool = false,
    master: bool = false,
};

// A VLAN change of a bridge or bridge port: either a VLAN (or the range
// vid..vid_end when `vid_end` is not 0) with its flags, or, when `tun_id` is
// not null, the mapping of a VLAN to a tunnel id (of the ranges vid..vid_end
// to tun_id..tun_id_end when either end is not 0; the kernel refuses ranges of
// different lengths). 0 is a valid tunnel id.
pub const BridgeVlanChange = struct {
    vid: u16,
    vid_end: u16 = 0,
    tun_id: ?u32 = null,
    tun_id_end: u32 = 0,
    pvid: bool = false,
    untagged: bool = false,
    self: bool = false,
    master: bool = false,
};

// bridgeVlanAdd adds a VLAN to a bridge port, or to a bridge with `self`.
// Equivalent to: `bridge vlan add dev $link vid $vid [pvid] [untagged] [self] [master]`
pub fn bridgeVlanAdd(sock: *nl.NetlinkSocket, link_index: i32, vid: u16, options: BridgeVlanOptions) BridgeError!void {
    return bridgeVlanAddRange(sock, link_index, vid, 0, options);
}

// bridgeVlanAddRange adds the VLANs vid..vid_end.
// Equivalent to: `bridge vlan add dev $link vid $vid-$vid_end ...`
pub fn bridgeVlanAddRange(sock: *nl.NetlinkSocket, link_index: i32, vid: u16, vid_end: u16, options: BridgeVlanOptions) BridgeError!void {
    return vlanModify(sock, nl.RTM_SETLINK, link_index, vlanChange(vid, vid_end, options));
}

// bridgeVlanDel removes a VLAN from a bridge port, or from a bridge with
// `self`.
// Equivalent to: `bridge vlan del dev $link vid $vid [self] [master]`
pub fn bridgeVlanDel(sock: *nl.NetlinkSocket, link_index: i32, vid: u16, options: BridgeVlanOptions) BridgeError!void {
    return bridgeVlanDelRange(sock, link_index, vid, 0, options);
}

// bridgeVlanDelRange removes the VLANs vid..vid_end.
// Equivalent to: `bridge vlan del dev $link vid $vid-$vid_end ...`
pub fn bridgeVlanDelRange(sock: *nl.NetlinkSocket, link_index: i32, vid: u16, vid_end: u16, options: BridgeVlanOptions) BridgeError!void {
    return vlanModify(sock, nl.RTM_DELLINK, link_index, vlanChange(vid, vid_end, options));
}

// bridgeVlanAddTunnelInfo maps a VLAN of a bridge port to a tunnel id. The
// port must have VLAN tunnelling enabled and carry the VLAN.
// Equivalent to: `bridge vlan add dev $link vid $vid tunnel_info id $tun_id`
pub fn bridgeVlanAddTunnelInfo(sock: *nl.NetlinkSocket, link_index: i32, vid: u16, tun_id: u32, target: BridgeTarget) BridgeError!void {
    return bridgeVlanAddRangeTunnelInfoRange(sock, link_index, vid, 0, tun_id, 0, target);
}

// bridgeVlanAddRangeTunnelInfoRange maps the VLANs vid..vid_end to the
// tunnel ids tun_id..tun_id_end, one to one.
// Equivalent to: `bridge vlan add dev $link vid $vid-$vid_end tunnel_info id $tun_id-$tun_id_end`
pub fn bridgeVlanAddRangeTunnelInfoRange(
    sock: *nl.NetlinkSocket,
    link_index: i32,
    vid: u16,
    vid_end: u16,
    tun_id: u32,
    tun_id_end: u32,
    target: BridgeTarget,
) BridgeError!void {
    return vlanModify(sock, nl.RTM_SETLINK, link_index, tunnelChange(vid, vid_end, tun_id, tun_id_end, target));
}

// bridgeVlanDelTunnelInfo removes the mapping of a VLAN to a tunnel id.
// Equivalent to: `bridge vlan del dev $link vid $vid tunnel_info id $tun_id`
pub fn bridgeVlanDelTunnelInfo(sock: *nl.NetlinkSocket, link_index: i32, vid: u16, tun_id: u32, target: BridgeTarget) BridgeError!void {
    return bridgeVlanDelRangeTunnelInfoRange(sock, link_index, vid, 0, tun_id, 0, target);
}

// bridgeVlanDelRangeTunnelInfoRange removes the mappings of the VLANs
// vid..vid_end to the tunnel ids tun_id..tun_id_end.
// Equivalent to: `bridge vlan del dev $link vid $vid-$vid_end tunnel_info id $tun_id-$tun_id_end`
pub fn bridgeVlanDelRangeTunnelInfoRange(
    sock: *nl.NetlinkSocket,
    link_index: i32,
    vid: u16,
    vid_end: u16,
    tun_id: u32,
    tun_id_end: u32,
    target: BridgeTarget,
) BridgeError!void {
    return vlanModify(sock, nl.RTM_DELLINK, link_index, tunnelChange(vid, vid_end, tun_id, tun_id_end, target));
}

fn vlanChange(vid: u16, vid_end: u16, options: BridgeVlanOptions) BridgeVlanChange {
    return .{
        .vid = vid,
        .vid_end = vid_end,
        .pvid = options.pvid,
        .untagged = options.untagged,
        .self = options.self,
        .master = options.master,
    };
}

fn tunnelChange(vid: u16, vid_end: u16, tun_id: u32, tun_id_end: u32, target: BridgeTarget) BridgeVlanChange {
    return .{
        .vid = vid,
        .vid_end = vid_end,
        .tun_id = tun_id,
        .tun_id_end = tun_id_end,
        .self = target.self,
        .master = target.master,
    };
}

fn vlanModify(sock: *nl.NetlinkSocket, msg_type: u16, link_index: i32, change: BridgeVlanChange) BridgeError!void {
    var req = nl.NetlinkRequest.init(msg_type, nl.NLM_F_ACK);
    buildVlanModifyRequest(&req, link_index, change);
    return execute(sock, &req);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) BridgeError!void {
    try req.executeDiscard(sock);
}

// Append one attribute to `buf` at `off` and return the offset after it,
// padding included.
fn putAttr(buf: []u8, off: usize, attr_type: u16, data: []const u8) usize {
    const len = @sizeOf(nl.RtAttrHdr) + data.len;
    const end = off + nl.rtaAlign(len);
    @memset(buf[off..end], 0);
    buf[off..][0..2].* = nl.uint16Attr(@intCast(len));
    buf[off + 2 ..][0..2].* = nl.uint16Attr(attr_type);
    @memcpy(buf[off + 4 ..][0..data.len], data);
    return end;
}

fn putTunnelInfo(buf: []u8, off: usize, tun_id: u32, vid: u16, flags: u16) usize {
    var nested: [24]u8 = undefined;
    var n: usize = 0;
    n = putAttr(&nested, n, IFLA_BRIDGE_VLAN_TUNNEL_ID, &nl.uint32Attr(tun_id));
    n = putAttr(&nested, n, IFLA_BRIDGE_VLAN_TUNNEL_VID, &nl.uint16Attr(vid));
    n = putAttr(&nested, n, IFLA_BRIDGE_VLAN_TUNNEL_FLAGS, &nl.uint16Attr(flags));
    return putAttr(buf, off, IFLA_BRIDGE_VLAN_TUNNEL_INFO, nested[0..n]);
}

fn addAttr(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) void {
    var attr = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer attr.deinit();
    req.addRtAttr(&attr);
}

// Fill `req` (RTM_SETLINK to add, RTM_DELLINK to remove) with the AF_BRIDGE
// link header and the IFLA_AF_SPEC attribute describing `change`.
pub fn buildVlanModifyRequest(req: *nl.NetlinkRequest, link_index: i32, change: BridgeVlanChange) void {
    var msg = nl.IfInfoMsg{ .family = AF_BRIDGE, .index = link_index };
    req.addData(std.mem.asBytes(&msg));

    var spec: [72]u8 = undefined;
    var n: usize = 0;

    var flags: u16 = 0;
    if (change.self) flags |= BRIDGE_FLAGS_SELF;
    if (change.master) flags |= BRIDGE_FLAGS_MASTER;
    if (flags != 0) n = putAttr(&spec, n, IFLA_BRIDGE_FLAGS, &nl.uint16Attr(flags));

    if (change.tun_id) |tun_id| {
        if (change.vid_end != 0 or change.tun_id_end != 0) {
            n = putTunnelInfo(&spec, n, tun_id, change.vid, BRIDGE_VLAN_INFO_RANGE_BEGIN);
            n = putTunnelInfo(&spec, n, change.tun_id_end, change.vid_end, BRIDGE_VLAN_INFO_RANGE_END);
        } else {
            n = putTunnelInfo(&spec, n, tun_id, change.vid, 0);
        }
    } else {
        var info = BridgeVlanInfo{ .vid = change.vid };
        if (change.pvid) info.flags |= BRIDGE_VLAN_INFO_PVID;
        if (change.untagged) info.flags |= BRIDGE_VLAN_INFO_UNTAGGED;

        if (change.vid_end != 0) {
            var end = BridgeVlanInfo{ .vid = change.vid_end, .flags = info.flags | BRIDGE_VLAN_INFO_RANGE_END };
            info.flags |= BRIDGE_VLAN_INFO_RANGE_BEGIN;
            n = putAttr(&spec, n, IFLA_BRIDGE_VLAN_INFO, std.mem.asBytes(&info));
            n = putAttr(&spec, n, IFLA_BRIDGE_VLAN_INFO, std.mem.asBytes(&end));
        } else {
            n = putAttr(&spec, n, IFLA_BRIDGE_VLAN_INFO, std.mem.asBytes(&info));
        }
    }

    addAttr(req, nl.IFLA_AF_SPEC, spec[0..n]);
}

// Fill `req` with an AF_BRIDGE link dump that includes each link's VLANs,
// one entry per VLAN.
pub fn buildVlanDumpRequest(req: *nl.NetlinkRequest) void {
    var msg = nl.IfInfoMsg{ .family = AF_BRIDGE };
    req.addData(std.mem.asBytes(&msg));
    addAttr(req, nl.IFLA_EXT_MASK, &nl.uint32Attr(RTEXT_FILTER_BRVLAN));
}

// The bridge part of one link of an AF_BRIDGE link dump.
pub const BridgeLinkMsg = struct {
    link_index: i32,
    // Payload of IFLA_AF_SPEC; empty when the link has none.
    af_spec: []const u8,

    // Iterates over the link's VLANs.
    pub fn vlans(self: *const BridgeLinkMsg) VlanIterator {
        return .{ .attrs = nl.parseAttrs(self.af_spec) };
    }

    // Iterates over the link's VLAN-to-tunnel-id mappings.
    pub fn tunnels(self: *const BridgeLinkMsg) TunnelIterator {
        return .{ .attrs = nl.parseAttrs(self.af_spec), .link_index = self.link_index };
    }
};

pub const VlanIterator = struct {
    attrs: nl.AttrIterator,

    pub fn next(self: *VlanIterator) ?BridgeVlanInfo {
        while (self.attrs.next()) |attr| {
            if (attr.type_ != IFLA_BRIDGE_VLAN_INFO) continue;
            if (attr.data.len < @sizeOf(BridgeVlanInfo)) continue;
            return nl.bytesAsValue(BridgeVlanInfo, attr.data);
        }
        return null;
    }
};

// Yields one mapping per VLAN: the kernel reports consecutive mappings as
// the two ends of a range, and the mappings in between are filled in.
pub const TunnelIterator = struct {
    attrs: nl.AttrIterator,
    link_index: i32,
    // The mapping returned last.
    last: ?TunnelInfo = null,
    // The end of the range being filled in.
    range_end: ?TunnelInfo = null,

    pub fn next(self: *TunnelIterator) ?TunnelInfo {
        if (self.range_end) |end| {
            const last = self.last.?;
            if (last.vid +| 1 < end.vid) {
                self.last = .{ .link_index = self.link_index, .tun_id = last.tun_id +% 1, .vid = last.vid + 1 };
            } else {
                self.last = end;
                self.range_end = null;
            }
            return self.last;
        }

        while (self.attrs.next()) |attr| {
            if (attr.type_ != IFLA_BRIDGE_VLAN_TUNNEL_INFO) continue;

            var info = TunnelInfo{ .link_index = self.link_index };
            var flags: u16 = 0;
            var nested = nl.parseAttrs(attr.data);
            while (nested.next()) |a| {
                switch (a.type_) {
                    IFLA_BRIDGE_VLAN_TUNNEL_ID => {
                        if (a.data.len >= 4) info.tun_id = nl.readUint32(a.data);
                    },
                    IFLA_BRIDGE_VLAN_TUNNEL_VID => {
                        if (a.data.len >= 2) info.vid = nl.readUint16(a.data);
                    },
                    IFLA_BRIDGE_VLAN_TUNNEL_FLAGS => {
                        if (a.data.len >= 2) flags = nl.readUint16(a.data);
                    },
                    else => {},
                }
            }

            if (flags & BRIDGE_VLAN_INFO_RANGE_END != 0 and self.last != null) {
                self.range_end = info;
                return self.next();
            }
            self.last = info;
            return info;
        }
        return null;
    }
};

// Decode one RTM_NEWLINK payload of an AF_BRIDGE link dump (ifinfomsg plus
// attributes). Returns null if it is shorter than the ifinfomsg header.
pub fn parseBridgeLinkMsg(data: []const u8) ?BridgeLinkMsg {
    if (data.len < @sizeOf(nl.IfInfoMsg)) return null;
    const msg = nl.bytesAsValue(nl.IfInfoMsg, data);

    var result = BridgeLinkMsg{ .link_index = msg.index, .af_spec = &.{} };
    var iter = nl.parseAttrs(data[@sizeOf(nl.IfInfoMsg)..]);
    while (iter.next()) |attr| {
        if (attr.type_ == nl.IFLA_AF_SPEC) result.af_spec = attr.data;
    }
    return result;
}

fn vlanDump(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) ![][]u8 {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);
    buildVlanDumpRequest(&req);
    return req.executeAlloc(sock, allocator);
}

// bridgeVlanList gets the VLANs of every bridge and bridge port, or of the
// link `link_index` when it is not 0, one entry per VLAN and in the kernel's
// order. The caller frees the slice.
// Equivalent to: `bridge vlan show`
pub fn bridgeVlanList(sock: *nl.NetlinkSocket, link_index: i32, allocator: std.mem.Allocator) ![]BridgeVlanEntry {
    const msgs = try vlanDump(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var entries: std.ArrayList(BridgeVlanEntry) = .empty;
    errdefer entries.deinit(allocator);

    for (msgs) |data| {
        const msg = parseBridgeLinkMsg(data) orelse continue;
        if (link_index != 0 and msg.link_index != link_index) continue;
        var iter = msg.vlans();
        while (iter.next()) |info| {
            try entries.append(allocator, .{ .link_index = msg.link_index, .info = info });
        }
    }
    return try entries.toOwnedSlice(allocator);
}

// bridgeVlanTunnelShow gets the VLAN-to-tunnel-id mappings of every bridge
// port, or of the link `link_index` when it is not 0, one entry per VLAN.
// The caller frees the slice.
// Equivalent to: `bridge vlan tunnelshow`
pub fn bridgeVlanTunnelShow(sock: *nl.NetlinkSocket, link_index: i32, allocator: std.mem.Allocator) ![]TunnelInfo {
    const msgs = try vlanDump(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var entries: std.ArrayList(TunnelInfo) = .empty;
    errdefer entries.deinit(allocator);

    for (msgs) |data| {
        const msg = parseBridgeLinkMsg(data) orelse continue;
        if (link_index != 0 and msg.link_index != link_index) continue;
        var iter = msg.tunnels();
        while (iter.next()) |info| try entries.append(allocator, info);
    }
    return try entries.toOwnedSlice(allocator);
}

// bridgeVniAdd lets a VXLAN device with VNI filtering accept a VNI.
// Equivalent to: `bridge vni add dev $link vni $vni`
pub fn bridgeVniAdd(sock: *nl.NetlinkSocket, link_index: i32, vni: u32) BridgeError!void {
    return bridgeVniAddRange(sock, link_index, vni, 0);
}

// bridgeVniAddRange lets a VXLAN device with VNI filtering accept the VNIs
// vni_start..vni_end.
// Equivalent to: `bridge vni add dev $link vni $vni_start-$vni_end`
pub fn bridgeVniAddRange(sock: *nl.NetlinkSocket, link_index: i32, vni_start: u32, vni_end: u32) BridgeError!void {
    var req = nl.NetlinkRequest.init(RTM_NEWTUNNEL, nl.NLM_F_ACK);
    buildVniModifyRequest(&req, link_index, vni_start, vni_end);
    return execute(sock, &req);
}

// bridgeVniDel removes a VNI from the VNI filter of a VXLAN device.
// Equivalent to: `bridge vni del dev $link vni $vni`
pub fn bridgeVniDel(sock: *nl.NetlinkSocket, link_index: i32, vni: u32) BridgeError!void {
    return bridgeVniDelRange(sock, link_index, vni, 0);
}

// bridgeVniDelRange removes the VNIs vni_start..vni_end from the VNI filter
// of a VXLAN device.
// Equivalent to: `bridge vni del dev $link vni $vni_start-$vni_end`
pub fn bridgeVniDelRange(sock: *nl.NetlinkSocket, link_index: i32, vni_start: u32, vni_end: u32) BridgeError!void {
    var req = nl.NetlinkRequest.init(RTM_DELTUNNEL, nl.NLM_F_ACK);
    buildVniModifyRequest(&req, link_index, vni_start, vni_end);
    return execute(sock, &req);
}

// Fill `req` (RTM_NEWTUNNEL or RTM_DELTUNNEL) with the tunnel header and one
// VNI filter entry: a single VNI, or a range when `vni_end` is not 0.
pub fn buildVniModifyRequest(req: *nl.NetlinkRequest, link_index: i32, vni_start: u32, vni_end: u32) void {
    var msg = TunnelMsg{ .family = AF_BRIDGE, .ifindex = @bitCast(link_index) };
    req.addData(std.mem.asBytes(&msg));

    var entry: [16]u8 = undefined;
    var n: usize = 0;
    n = putAttr(&entry, n, VXLAN_VNIFILTER_ENTRY_START, &nl.uint32Attr(vni_start));
    if (vni_end != 0) n = putAttr(&entry, n, VXLAN_VNIFILTER_ENTRY_END, &nl.uint32Attr(vni_end));
    // Strict netlink validation requires NLA_F_NESTED on nested attributes.
    addAttr(req, VXLAN_VNIFILTER_ENTRY | nl.NLA_F_NESTED, entry[0..n]);
}

// Fill `req` with an RTM_GETTUNNEL dump of the VNI filters of every VXLAN
// device, or of the link `link_index` when it is not 0.
pub fn buildVniDumpRequest(req: *nl.NetlinkRequest, link_index: i32) void {
    var msg = TunnelMsg{ .family = AF_BRIDGE, .ifindex = @bitCast(link_index) };
    req.addData(std.mem.asBytes(&msg));
}

// The VNI filter entries of one link in an RTM_NEWTUNNEL message.
pub const BridgeVniMsg = struct {
    link_index: i32,
    attrs: nl.AttrIterator,

    pub fn next(self: *BridgeVniMsg) ?BridgeVniInfo {
        while (self.attrs.next()) |attr| {
            if (attr.type_ != VXLAN_VNIFILTER_ENTRY) continue;
            var info = BridgeVniInfo{ .link_index = self.link_index };
            var nested = nl.parseAttrs(attr.data);
            while (nested.next()) |a| {
                switch (a.type_) {
                    VXLAN_VNIFILTER_ENTRY_START => {
                        if (a.data.len >= 4) info.vni = nl.readUint32(a.data);
                    },
                    VXLAN_VNIFILTER_ENTRY_END => {
                        if (a.data.len >= 4) info.vni_end = nl.readUint32(a.data);
                    },
                    else => {},
                }
            }
            return info;
        }
        return null;
    }
};

// Decode one RTM_NEWTUNNEL payload (tunnel_msg plus attributes) into an
// iterator over its VNI filter entries. Returns null if it is shorter than
// the tunnel_msg header.
pub fn parseBridgeVniMsg(data: []const u8) ?BridgeVniMsg {
    if (data.len < @sizeOf(TunnelMsg)) return null;
    const msg = nl.bytesAsValue(TunnelMsg, data);
    return .{
        .link_index = @bitCast(msg.ifindex),
        .attrs = nl.parseAttrs(data[@sizeOf(TunnelMsg)..]),
    };
}

// bridgeVniList gets the VNI filter entries of every VXLAN device, or of the
// link `link_index` when it is not 0. The caller frees the slice.
// Equivalent to: `bridge vni show`
pub fn bridgeVniList(sock: *nl.NetlinkSocket, link_index: i32, allocator: std.mem.Allocator) ![]BridgeVniInfo {
    var req = nl.NetlinkRequest.init(RTM_GETTUNNEL, nl.NLM_F_DUMP);
    buildVniDumpRequest(&req, link_index);

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var entries: std.ArrayList(BridgeVniInfo) = .empty;
    errdefer entries.deinit(allocator);

    for (msgs) |data| {
        var msg = parseBridgeVniMsg(data) orelse continue;
        if (link_index != 0 and msg.link_index != link_index) continue;
        while (msg.next()) |info| try entries.append(allocator, info);
    }
    return try entries.toOwnedSlice(allocator);
}
