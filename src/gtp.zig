const std = @import("std");
const nl = @import("nl.zig");
const genl = @import("genl.zig");

pub const GtpError = error{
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
    // The kernel has no "gtp" generic netlink family (the gtp module is not
    // loaded).
    FamilyNotFound,
    // The request does not fit in the netlink request buffer.
    RequestTooLarge,
    // An interface index that is zero or negative.
    InvalidIfIndex,
    // A PDP context that cannot be expressed as a valid request: a GTP
    // version other than 0 or 1, a missing peer or MS address, or an MS
    // address family other than IPv4 or IPv6.
    InvalidPdp,
    // ENOENT: no PDP context matches.
    NotFound,
    // EEXIST: a PDP context with that identifier or MS address exists.
    AlreadyExists,
    // ENODEV: the interface does not exist or is not a gtp device.
    NoDevice,
};

// =============================================================================
// gtp generic netlink family (linux/gtp.h)
// =============================================================================

pub const GTP_GENL_NAME = "gtp";
pub const GTP_GENL_VERSION: u8 = 0;
pub const GTP_GENL_MCGRP_NAME = "gtp";

pub const GTP_CMD_NEWPDP: u8 = 0;
pub const GTP_CMD_DELPDP: u8 = 1;
pub const GTP_CMD_GETPDP: u8 = 2;
pub const GTP_CMD_ECHOREQ: u8 = 3;

pub const GTP_V0: u32 = 0;
pub const GTP_V1: u32 = 1;

pub const GTPA_UNSPEC: u16 = 0;
pub const GTPA_LINK: u16 = 1;
pub const GTPA_VERSION: u16 = 2;
pub const GTPA_TID: u16 = 3;
pub const GTPA_PEER_ADDRESS: u16 = 4;
pub const GTPA_MS_ADDRESS: u16 = 5;
pub const GTPA_FLOW: u16 = 6;
pub const GTPA_NET_NS_FD: u16 = 7;
pub const GTPA_I_TEI: u16 = 8;
pub const GTPA_O_TEI: u16 = 9;
pub const GTPA_PAD: u16 = 10;
pub const GTPA_PEER_ADDR6: u16 = 11;
pub const GTPA_MS_ADDR6: u16 = 12;
pub const GTPA_FAMILY: u16 = 13;

const ENOENT: u32 = 2;
const EEXIST: u32 = 17;
const ENODEV: u32 = 19;

// A PDP context: the tunnel of one mobile station on a gtp device.
pub const Pdp = struct {
    // GTP_V0 or GTP_V1.
    version: u32 = GTP_V0,
    // Tunnel identifier (GTPv0 only).
    tid: u64 = 0,
    // Address of the peer GSN the tunnel leads to.
    peer_address: ?nl.Address = null,
    // Address of the mobile station. An IPv6 address is a /64 prefix.
    ms_address: ?nl.Address = null,
    // Flow label (GTPv0 only).
    flow: u16 = 0,
    // GTPA_NET_NS_FD when a message carries it. The kernel does not report
    // it, and it is not sent.
    net_ns_fd: u32 = 0,
    // Local tunnel endpoint identifier (GTPv1 only).
    itei: u32 = 0,
    // Remote tunnel endpoint identifier (GTPv1 only).
    otei: u32 = 0,
    // The gtp device the context belongs to, as reported by the kernel. Not
    // sent: requests name the device with their own argument.
    ifindex: u32 = 0,
};

// gtpFamilyId resolves the id of the "gtp" generic netlink family on a
// NETLINK_GENERIC socket. The id is stable while the module stays loaded, so
// resolve it once and pass it to the operations below.
pub fn gtpFamilyId(sock: *nl.NetlinkSocket) GtpError!u16 {
    const family = try genl.genlFamilyGet(sock, GTP_GENL_NAME);
    return family.id;
}

// gtpPdpList gets the PDP contexts of every gtp device. The caller frees the
// returned slice.
// Equivalent to: `gtp-tunnel list`
pub fn gtpPdpList(sock: *nl.NetlinkSocket, family_id: u16, allocator: std.mem.Allocator) GtpError![]Pdp {
    var req = buildPdpListRequest(family_id);

    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    var pdps: std.ArrayList(Pdp) = .empty;
    errdefer pdps.deinit(allocator);

    for (msgs) |data| try pdps.append(allocator, try parsePdpMsg(data));

    return try pdps.toOwnedSlice(allocator);
}

// gtpPdpByTid gets the GTPv0 context with the given tunnel identifier.
// `ms_family` is the address family of its mobile station, nl.FAMILY_V4 or
// nl.FAMILY_V6: the kernel keeps the identifiers of the two apart.
pub fn gtpPdpByTid(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, ms_family: u8, tid: u64) GtpError!Pdp {
    var req = try buildPdpGetByTidRequest(family_id, ifindex, ms_family, tid);
    return pdpGet(sock, &req);
}

// gtpPdpByItei gets the GTPv1 context with the given local tunnel endpoint
// identifier. `ms_family` is the address family of its mobile station,
// nl.FAMILY_V4 or nl.FAMILY_V6.
pub fn gtpPdpByItei(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, ms_family: u8, itei: u32) GtpError!Pdp {
    var req = try buildPdpGetByIteiRequest(family_id, ifindex, ms_family, itei);
    return pdpGet(sock, &req);
}

// gtpPdpByMsAddress gets the context of a mobile station, of either GTP
// version, by its address.
pub fn gtpPdpByMsAddress(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, addr: nl.Address) GtpError!Pdp {
    var req = try buildPdpGetByMsAddressRequest(family_id, ifindex, addr);
    return pdpGet(sock, &req);
}

// gtpPdpAdd adds a PDP context to a gtp device. It fails with
// error.AlreadyExists if the device has a context with the same identifier
// or MS address.
// Equivalent to: `gtp-tunnel add $dev v1 $itei $otei $ms_address $peer_address`
pub fn gtpPdpAdd(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, pdp: *const Pdp) GtpError!void {
    const allocator = std.heap.page_allocator;
    var req = try buildPdpAddRequest(family_id, ifindex, pdp);
    freeMsgs(allocator, try execute(sock, &req, allocator));
}

// gtpPdpDel removes a PDP context, identified by its version and its tunnel
// identifier (GTPv0) or local tunnel endpoint identifier (GTPv1). A context
// of an IPv6 mobile station is only found with `ms_address` set to an IPv6
// address, as in a context read back from the kernel.
// Equivalent to: `gtp-tunnel delete $dev v1 $itei`
pub fn gtpPdpDel(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, pdp: *const Pdp) GtpError!void {
    const allocator = std.heap.page_allocator;
    var req = try buildPdpDelRequest(family_id, ifindex, pdp);
    freeMsgs(allocator, try execute(sock, &req, allocator));
}

fn pdpGet(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) GtpError!Pdp {
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parsePdpMsg(msgs[0]);
}

// Run a request and translate the errno values gtp commonly answers with.
fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest, allocator: std.mem.Allocator) GtpError![][]u8 {
    return req.executeAlloc(sock, allocator) catch |err| switch (err) {
        error.NetlinkError => switch (sock.last_errno) {
            ENOENT => error.NotFound,
            EEXIST => error.AlreadyExists,
            ENODEV => error.NoDevice,
            else => error.NetlinkError,
        },
        else => |e| e,
    };
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// Start a request about one device: genlmsghdr, version and link.
fn newRequest(family_id: u16, cmd: u8, flags: u16, version: u32, ifindex: i32) error{ InvalidIfIndex, RequestTooLarge }!nl.NetlinkRequest {
    if (ifindex <= 0) return error.InvalidIfIndex;
    var req = genl.genlRequest(family_id, cmd, GTP_GENL_VERSION, flags);
    const w = genl.AttrWriter.init(&req);
    try w.put(GTPA_VERSION, &nl.uint32Attr(version));
    try w.put(GTPA_LINK, &nl.uint32Attr(@intCast(ifindex)));
    return req;
}

fn uint64Attr(val: u64) [8]u8 {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, val, native_endian);
    return buf;
}

// Build the GTP_CMD_GETPDP dump request.
pub fn buildPdpListRequest(family_id: u16) nl.NetlinkRequest {
    return genl.genlRequest(family_id, GTP_CMD_GETPDP, GTP_GENL_VERSION, nl.NLM_F_DUMP);
}

// Build the GTP_CMD_GETPDP request that looks a GTPv0 context up by its
// tunnel identifier.
pub fn buildPdpGetByTidRequest(family_id: u16, ifindex: i32, ms_family: u8, tid: u64) error{ InvalidIfIndex, InvalidPdp, RequestTooLarge }!nl.NetlinkRequest {
    var req = try newRequest(family_id, GTP_CMD_GETPDP, 0, GTP_V0, ifindex);
    const w = genl.AttrWriter.init(&req);
    try putMsFamily(w, ms_family);
    try w.put(GTPA_TID, &uint64Attr(tid));
    return req;
}

// Build the GTP_CMD_GETPDP request that looks a GTPv1 context up by its
// local tunnel endpoint identifier.
pub fn buildPdpGetByIteiRequest(family_id: u16, ifindex: i32, ms_family: u8, itei: u32) error{ InvalidIfIndex, InvalidPdp, RequestTooLarge }!nl.NetlinkRequest {
    var req = try newRequest(family_id, GTP_CMD_GETPDP, 0, GTP_V1, ifindex);
    const w = genl.AttrWriter.init(&req);
    try putMsFamily(w, ms_family);
    try w.put(GTPA_I_TEI, &nl.uint32Attr(itei));
    return req;
}

// Build the GTP_CMD_GETPDP request that looks a context up by MS address.
// The kernel requires a version attribute but ignores its value when an
// address is given.
pub fn buildPdpGetByMsAddressRequest(family_id: u16, ifindex: i32, addr: nl.Address) error{ InvalidIfIndex, RequestTooLarge }!nl.NetlinkRequest {
    var req = try newRequest(family_id, GTP_CMD_GETPDP, 0, GTP_V0, ifindex);
    try putMsAddress(genl.AttrWriter.init(&req), addr);
    return req;
}

// Build the GTP_CMD_NEWPDP request for a context.
pub fn buildPdpAddRequest(family_id: u16, ifindex: i32, pdp: *const Pdp) error{ InvalidIfIndex, InvalidPdp, RequestTooLarge }!nl.NetlinkRequest {
    if (pdp.version != GTP_V0 and pdp.version != GTP_V1) return error.InvalidPdp;
    const peer = pdp.peer_address orelse return error.InvalidPdp;
    const ms = pdp.ms_address orelse return error.InvalidPdp;

    var req = try newRequest(family_id, GTP_CMD_NEWPDP, nl.NLM_F_EXCL | nl.NLM_F_ACK, pdp.version, ifindex);
    const w = genl.AttrWriter.init(&req);
    switch (peer) {
        .v4 => |a| try w.put(GTPA_PEER_ADDRESS, &a),
        .v6 => |a| try w.put(GTPA_PEER_ADDR6, &a),
    }
    try putMsAddress(w, ms);

    if (pdp.version == GTP_V0) {
        try w.put(GTPA_TID, &uint64Attr(pdp.tid));
        try w.put(GTPA_FLOW, &nl.uint16Attr(pdp.flow));
    } else {
        try w.put(GTPA_I_TEI, &nl.uint32Attr(pdp.itei));
        try w.put(GTPA_O_TEI, &nl.uint32Attr(pdp.otei));
    }
    return req;
}

// Build the GTP_CMD_DELPDP request for a context.
pub fn buildPdpDelRequest(family_id: u16, ifindex: i32, pdp: *const Pdp) error{ InvalidIfIndex, InvalidPdp, RequestTooLarge }!nl.NetlinkRequest {
    if (pdp.version != GTP_V0 and pdp.version != GTP_V1) return error.InvalidPdp;

    var req = try newRequest(family_id, GTP_CMD_DELPDP, nl.NLM_F_EXCL | nl.NLM_F_ACK, pdp.version, ifindex);
    const w = genl.AttrWriter.init(&req);
    // The address itself is left out, so the identifier decides.
    if (pdp.ms_address) |ms| try putMsFamily(w, nl.getIPFamily(ms));
    if (pdp.version == GTP_V0) {
        try w.put(GTPA_TID, &uint64Attr(pdp.tid));
    } else {
        try w.put(GTPA_I_TEI, &nl.uint32Attr(pdp.itei));
    }
    return req;
}

// IPv4 is what the kernel assumes without a family attribute, and leaving it
// out keeps the request valid for kernels that predate IPv6 support.
fn putMsFamily(w: genl.AttrWriter, ms_family: u8) error{ InvalidPdp, RequestTooLarge }!void {
    switch (ms_family) {
        nl.FAMILY_V4 => {},
        nl.FAMILY_V6 => try w.put(GTPA_FAMILY, &.{nl.FAMILY_V6}),
        else => return error.InvalidPdp,
    }
}

fn putMsAddress(w: genl.AttrWriter, addr: nl.Address) error{RequestTooLarge}!void {
    switch (addr) {
        .v4 => |a| try w.put(GTPA_MS_ADDRESS, &a),
        .v6 => |a| {
            try w.put(GTPA_FAMILY, &.{nl.FAMILY_V6});
            try w.put(GTPA_MS_ADDR6, &a);
        },
    }
}

// Decode a GTP_CMD_GETPDP reply payload (genlmsghdr followed by attributes).
// Unknown attributes are skipped; a known attribute of the wrong size, or
// bytes that do not form an attribute, fail with error.InvalidMessage.
pub fn parsePdpMsg(data: []const u8) error{InvalidMessage}!Pdp {
    if (data.len < genl.GENL_HDRLEN) return error.InvalidMessage;
    const attrs = data[genl.GENL_HDRLEN..];

    var pdp = Pdp{};
    var iter = nl.parseAttrs(attrs);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            GTPA_VERSION => pdp.version = try readU32(attr.data),
            GTPA_LINK => pdp.ifindex = try readU32(attr.data),
            GTPA_TID => {
                if (attr.data.len != 8) return error.InvalidMessage;
                pdp.tid = std.mem.readInt(u64, attr.data[0..8], native_endian);
            },
            GTPA_PEER_ADDRESS => pdp.peer_address = try readAddress(attr.data, 4),
            GTPA_PEER_ADDR6 => pdp.peer_address = try readAddress(attr.data, 16),
            GTPA_MS_ADDRESS => pdp.ms_address = try readAddress(attr.data, 4),
            GTPA_MS_ADDR6 => pdp.ms_address = try readAddress(attr.data, 16),
            GTPA_FLOW => {
                if (attr.data.len != 2) return error.InvalidMessage;
                pdp.flow = nl.readUint16(attr.data);
            },
            GTPA_NET_NS_FD => pdp.net_ns_fd = try readU32(attr.data),
            GTPA_I_TEI => pdp.itei = try readU32(attr.data),
            GTPA_O_TEI => pdp.otei = try readU32(attr.data),
            else => {},
        }
    }
    // The iterator stops quietly at an attribute that overruns the message.
    if (iter.offset < attrs.len) return error.InvalidMessage;
    return pdp;
}

fn readU32(data: []const u8) error{InvalidMessage}!u32 {
    if (data.len != 4) return error.InvalidMessage;
    return nl.readUint32(data);
}

fn readAddress(data: []const u8, len: usize) error{InvalidMessage}!nl.Address {
    if (data.len != len) return error.InvalidMessage;
    return nl.Address.fromSlice(data) catch error.InvalidMessage;
}

const native_endian = @import("builtin").target.cpu.arch.endian();
