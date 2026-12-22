const std = @import("std");
const nl = @import("nl.zig");
const genl = @import("genl.zig");

pub const FouError = error{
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
    NameTooLong,
    // The kernel has no "fou" generic netlink family (the fou module is not
    // loaded).
    FamilyNotFound,
    // The request does not fit in the netlink request buffer.
    RequestTooLarge,
    // A receive port that cannot be expressed as a valid request: an address
    // family other than IPv4 or IPv6, an address of the other family, or a
    // peer port without a peer address.
    InvalidFou,
};

// =============================================================================
// fou generic netlink family (linux/fou.h)
// =============================================================================

pub const FOU_GENL_NAME = "fou";
pub const FOU_GENL_VERSION: u8 = 1;

pub const FOU_CMD_UNSPEC: u8 = 0;
pub const FOU_CMD_ADD: u8 = 1;
pub const FOU_CMD_DEL: u8 = 2;
pub const FOU_CMD_GET: u8 = 3;
pub const FOU_CMD_MAX: u8 = FOU_CMD_GET;

pub const FOU_ATTR_UNSPEC: u16 = 0;
pub const FOU_ATTR_PORT: u16 = 1;
pub const FOU_ATTR_AF: u16 = 2;
pub const FOU_ATTR_IPPROTO: u16 = 3;
pub const FOU_ATTR_TYPE: u16 = 4;
pub const FOU_ATTR_REMCSUM_NOPARTIAL: u16 = 5;
pub const FOU_ATTR_LOCAL_V4: u16 = 6;
pub const FOU_ATTR_LOCAL_V6: u16 = 7;
pub const FOU_ATTR_PEER_V4: u16 = 8;
pub const FOU_ATTR_PEER_V6: u16 = 9;
pub const FOU_ATTR_PEER_PORT: u16 = 10;
pub const FOU_ATTR_IFINDEX: u16 = 11;
pub const FOU_ATTR_MAX: u16 = FOU_ATTR_IFINDEX;

pub const FOU_ENCAP_UNSPEC: u8 = 0;
pub const FOU_ENCAP_DIRECT: u8 = 1;
pub const FOU_ENCAP_GUE: u8 = 2;
pub const FOU_ENCAP_MAX: u8 = FOU_ENCAP_GUE;

// A foo-over-UDP receive port: UDP datagrams arriving on `port` are
// decapsulated and handed to the handler of IP protocol `protocol` (direct
// encapsulation), or to the one named by the GUE header.
pub const Fou = struct {
    // nl.FAMILY_V4 or nl.FAMILY_V6.
    family: u8 = nl.FAMILY_V4,
    // UDP port, in host byte order.
    port: u16 = 0,
    // Inner IP protocol number. Unused with GUE, which carries its own.
    protocol: u8 = 0,
    // FOU_ENCAP_DIRECT or FOU_ENCAP_GUE.
    encap_type: u8 = FOU_ENCAP_UNSPEC,
    // Local address the port is bound to; null for any.
    local: ?nl.Address = null,
    // Peer address the port is connected to; null for any.
    peer: ?nl.Address = null,
    // Peer UDP port, in host byte order; 0 for any. Only valid with `peer`.
    peer_port: u16 = 0,
    // Device the port is bound to; 0 for none.
    ifindex: i32 = 0,
};

// fouFamilyId resolves the id of the "fou" generic netlink family on a
// NETLINK_GENERIC socket. The id is stable while the module stays loaded, so
// resolve it once and pass it to the operations below.
pub fn fouFamilyId(sock: *nl.NetlinkSocket) FouError!u16 {
    const family = try genl.genlFamilyGet(sock, FOU_GENL_NAME);
    return family.id;
}

// fouAdd opens a foo-over-UDP receive port.
// Equivalent to: `ip fou add port $port ipproto $protocol` (or `gue`)
pub fn fouAdd(sock: *nl.NetlinkSocket, family_id: u16, fou: *const Fou) FouError!void {
    var req = try buildFouAddRequest(family_id, fou);
    return execute(sock, &req);
}

// fouDel closes a receive port. The kernel matches on the family, the port
// and whatever local address, peer address, peer port and device the port was
// added with, so those must be given again.
// Equivalent to: `ip fou del port $port`
pub fn fouDel(sock: *nl.NetlinkSocket, family_id: u16, fou: *const Fou) FouError!void {
    var req = try buildFouDelRequest(family_id, fou);
    return execute(sock, &req);
}

// fouList gets the receive ports of one address family, or of both with
// nl.FAMILY_ALL. The caller frees the returned slice.
// Equivalent to: `ip fou show`
pub fn fouList(sock: *nl.NetlinkSocket, family_id: u16, family: u8, allocator: std.mem.Allocator) FouError![]Fou {
    var req = try buildFouListRequest(family_id, family);

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var fous: std.ArrayList(Fou) = .empty;
    errdefer fous.deinit(allocator);

    for (msgs) |data| {
        const fou = try parseFouMsg(data);
        // The kernel dumps every port whatever FOU_ATTR_AF asks for.
        if (family != nl.FAMILY_ALL and fou.family != family) continue;
        try fous.append(allocator, fou);
    }

    return try fous.toOwnedSlice(allocator);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) FouError!void {
    const allocator = std.heap.page_allocator;
    const msgs = try req.executeAlloc(sock, allocator);
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// Append what identifies a port: family, port and the optional binding.
fn putKey(w: genl.AttrWriter, fou: *const Fou) error{ InvalidFou, RequestTooLarge }!void {
    if (fou.family != nl.FAMILY_V4 and fou.family != nl.FAMILY_V6) return error.InvalidFou;
    const v6 = fou.family == nl.FAMILY_V6;

    try w.put(FOU_ATTR_PORT, &nl.uint16AttrBE(fou.port));
    try w.put(FOU_ATTR_AF, &.{fou.family});

    if (fou.local) |*addr| {
        if (nl.getIPFamily(addr.*) != fou.family) return error.InvalidFou;
        try w.put(if (v6) FOU_ATTR_LOCAL_V6 else FOU_ATTR_LOCAL_V4, addr.toBytes());
    }
    if (fou.peer) |*addr| {
        if (nl.getIPFamily(addr.*) != fou.family) return error.InvalidFou;
        try w.put(if (v6) FOU_ATTR_PEER_V6 else FOU_ATTR_PEER_V4, addr.toBytes());
    }
    // The kernel ignores a peer port that comes without a peer address, which
    // would open the port to every peer.
    if (fou.peer_port != 0 and fou.peer == null) return error.InvalidFou;
    if (fou.peer_port != 0) try w.put(FOU_ATTR_PEER_PORT, &nl.uint16AttrBE(fou.peer_port));
    if (fou.ifindex != 0) try w.put(FOU_ATTR_IFINDEX, &nl.uint32Attr(@bitCast(fou.ifindex)));
}

// Build the FOU_CMD_ADD request for a receive port.
pub fn buildFouAddRequest(family_id: u16, fou: *const Fou) error{ InvalidFou, RequestTooLarge }!nl.NetlinkRequest {
    var req = genl.genlRequest(family_id, FOU_CMD_ADD, FOU_GENL_VERSION, nl.NLM_F_ACK);
    const w = genl.AttrWriter.init(&req);
    try putKey(w, fou);
    try w.put(FOU_ATTR_TYPE, &.{fou.encap_type});
    // GUE names the inner protocol in its own header, and the kernel rejects
    // the 0 that a GUE port would have here.
    if (fou.encap_type != FOU_ENCAP_GUE) try w.put(FOU_ATTR_IPPROTO, &.{fou.protocol});
    return req;
}

// Build the FOU_CMD_DEL request for a receive port.
pub fn buildFouDelRequest(family_id: u16, fou: *const Fou) error{ InvalidFou, RequestTooLarge }!nl.NetlinkRequest {
    var req = genl.genlRequest(family_id, FOU_CMD_DEL, FOU_GENL_VERSION, nl.NLM_F_ACK);
    try putKey(genl.AttrWriter.init(&req), fou);
    return req;
}

// Build the FOU_CMD_GET dump request.
pub fn buildFouListRequest(family_id: u16, family: u8) error{RequestTooLarge}!nl.NetlinkRequest {
    var req = genl.genlRequest(family_id, FOU_CMD_GET, FOU_GENL_VERSION, nl.NLM_F_DUMP);
    try genl.AttrWriter.init(&req).put(FOU_ATTR_AF, &.{family});
    return req;
}

// Decode a FOU_CMD_GET reply payload (genlmsghdr followed by attributes).
// Unknown attributes are skipped; a known attribute of the wrong size, or
// bytes that do not form an attribute, fail with error.InvalidMessage.
pub fn parseFouMsg(data: []const u8) error{InvalidMessage}!Fou {
    if (data.len < genl.GENL_HDRLEN) return error.InvalidMessage;
    const attrs = data[genl.GENL_HDRLEN..];

    // The family defaults to unspecified here: it is whatever the kernel says.
    var fou = Fou{ .family = nl.FAMILY_ALL };
    var iter = nl.parseAttrs(attrs);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            FOU_ATTR_AF => fou.family = try readU8(attr.data),
            FOU_ATTR_PORT => fou.port = try readPort(attr.data),
            FOU_ATTR_IPPROTO => fou.protocol = try readU8(attr.data),
            FOU_ATTR_TYPE => fou.encap_type = try readU8(attr.data),
            FOU_ATTR_LOCAL_V4 => fou.local = try readAddress(attr.data, 4),
            FOU_ATTR_LOCAL_V6 => fou.local = try readAddress(attr.data, 16),
            FOU_ATTR_PEER_V4 => fou.peer = try readAddress(attr.data, 4),
            FOU_ATTR_PEER_V6 => fou.peer = try readAddress(attr.data, 16),
            FOU_ATTR_PEER_PORT => fou.peer_port = try readPort(attr.data),
            FOU_ATTR_IFINDEX => {
                if (attr.data.len != 4) return error.InvalidMessage;
                fou.ifindex = nl.readInt32(attr.data);
            },
            else => {},
        }
    }
    // The iterator stops quietly at an attribute that overruns the message.
    if (iter.offset < attrs.len) return error.InvalidMessage;
    return fou;
}

fn readU8(data: []const u8) error{InvalidMessage}!u8 {
    if (data.len != 1) return error.InvalidMessage;
    return data[0];
}

// Ports travel in network byte order.
fn readPort(data: []const u8) error{InvalidMessage}!u16 {
    if (data.len != 2) return error.InvalidMessage;
    return std.mem.readInt(u16, data[0..2], .big);
}

// The kernel reports an unbound side as the all-zero address, which is null
// here.
fn readAddress(data: []const u8, len: usize) error{InvalidMessage}!?nl.Address {
    if (data.len != len) return error.InvalidMessage;
    const addr = nl.Address.fromSlice(data) catch return error.InvalidMessage;
    return if (addr.isZero()) null else addr;
}
