const std = @import("std");
const nl = @import("nl.zig");
const genl = @import("genl.zig");

pub const NetDevError = error{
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
    // The kernel has no "netdev" generic netlink family.
    FamilyNotFound,
    // The request does not fit in the netlink request buffer.
    RequestTooLarge,
    // An interface index that is zero or negative.
    InvalidIfIndex,
    // A negative network namespace id in a lease.
    InvalidNetNsId,
};

// =============================================================================
// netdev generic netlink family (linux/netdev.h)
// =============================================================================

pub const NETDEV_FAMILY_NAME = "netdev";
pub const NETDEV_FAMILY_VERSION: u8 = 1;

pub const NETDEV_QUEUE_TYPE_RX: u32 = 0;
pub const NETDEV_QUEUE_TYPE_TX: u32 = 1;

pub const NETDEV_CMD_DEV_GET: u8 = 1;
pub const NETDEV_CMD_DEV_ADD_NTF: u8 = 2;
pub const NETDEV_CMD_DEV_DEL_NTF: u8 = 3;
pub const NETDEV_CMD_DEV_CHANGE_NTF: u8 = 4;
pub const NETDEV_CMD_PAGE_POOL_GET: u8 = 5;
pub const NETDEV_CMD_PAGE_POOL_ADD_NTF: u8 = 6;
pub const NETDEV_CMD_PAGE_POOL_DEL_NTF: u8 = 7;
pub const NETDEV_CMD_PAGE_POOL_CHANGE_NTF: u8 = 8;
pub const NETDEV_CMD_PAGE_POOL_STATS_GET: u8 = 9;
pub const NETDEV_CMD_QUEUE_GET: u8 = 10;
pub const NETDEV_CMD_NAPI_GET: u8 = 11;
pub const NETDEV_CMD_QSTATS_GET: u8 = 12;
pub const NETDEV_CMD_BIND_RX: u8 = 13;
pub const NETDEV_CMD_NAPI_SET: u8 = 14;
pub const NETDEV_CMD_BIND_TX: u8 = 15;
pub const NETDEV_CMD_QUEUE_CREATE: u8 = 16;

pub const NETDEV_A_QUEUE_ID: u16 = 1;
pub const NETDEV_A_QUEUE_IFINDEX: u16 = 2;
pub const NETDEV_A_QUEUE_TYPE: u16 = 3;
pub const NETDEV_A_QUEUE_NAPI_ID: u16 = 4;
pub const NETDEV_A_QUEUE_DMABUF: u16 = 5;
pub const NETDEV_A_QUEUE_IO_URING: u16 = 6;
pub const NETDEV_A_QUEUE_XSK: u16 = 7;
pub const NETDEV_A_QUEUE_LEASE: u16 = 8;

pub const NETDEV_A_LEASE_IFINDEX: u16 = 1;
pub const NETDEV_A_LEASE_QUEUE: u16 = 2;
pub const NETDEV_A_LEASE_NETNS_ID: u16 = 3;

// The direction of a queue.
pub const NetDevQueueType = enum(u32) {
    rx = NETDEV_QUEUE_TYPE_RX,
    tx = NETDEV_QUEUE_TYPE_TX,
    _,
};

// One queue of a device, by id and direction.
pub const NetDevQueueId = struct {
    id: u32 = 0,
    type: NetDevQueueType = .rx,
};

// The other end of a queue lease. In a NetDevQueueCreateRequest it names the
// physical queue to lease from; in a NetDevQueue read back from the kernel it
// names the virtual queue that leases the queried physical queue.
pub const NetDevQueueLease = struct {
    // The peer device.
    ifindex: u32 = 0,
    // The peer queue on that device.
    queue: NetDevQueueId = .{},
    // Network namespace id of the peer device, relative to the caller's
    // namespace; null for the caller's own.
    netns_id: ?i32 = null,
};

// A queue as reported by the kernel.
pub const NetDevQueue = struct {
    ifindex: u32 = 0,
    id: u32 = 0,
    type: NetDevQueueType = .rx,
    // The NAPI instance servicing the queue; 0 for none.
    napi_id: u32 = 0,
    // Set when a virtual queue leases this physical queue.
    lease: ?NetDevQueueLease = null,
};

// Creates a queue on a virtual device and leases it to a queue of a physical
// device.
pub const NetDevQueueCreateRequest = struct {
    // The virtual device that gets the new queue.
    ifindex: i32 = 0,
    // Only receive queues can be leased.
    type: NetDevQueueType = .rx,
    // The physical device and queue to lease.
    lease: NetDevQueueLease = .{},
};

// netdevFamilyId resolves the id of the "netdev" generic netlink family on a
// NETLINK_GENERIC socket. The id is stable while the kernel runs, so resolve
// it once and pass it to the operations below.
pub fn netdevFamilyId(sock: *nl.NetlinkSocket) NetDevError!u16 {
    const family = try genl.genlFamilyGet(sock, NETDEV_FAMILY_NAME);
    return family.id;
}

// netDevQueueGet returns one queue of a device, with its lease if it has one.
// The device must be up.
// Equivalent to: `ynl --family netdev --do queue-get --json '{"ifindex": $ifindex, "id": $id, "type": "rx"}'`
pub fn netDevQueueGet(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, id: u32, queue_type: NetDevQueueType) NetDevError!NetDevQueue {
    const allocator = std.heap.page_allocator;
    var req = try buildQueueGetRequest(family_id, ifindex, id, queue_type);
    const msgs = try req.executeAlloc(sock, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseQueueMsg(msgs[0]);
}

// netDevQueueCreate creates a queue on a virtual device, leases it to a queue
// of a physical device and returns the id of the new queue. Needs
// CAP_NET_ADMIN.
// Equivalent to: `ynl --family netdev --do queue-create --json '{"ifindex": $ifindex, "type": "rx", "lease": {"ifindex": $phys, "queue": {"id": $id, "type": "rx"}}}'`
pub fn netDevQueueCreate(sock: *nl.NetlinkSocket, family_id: u16, request: *const NetDevQueueCreateRequest) NetDevError!u32 {
    const allocator = std.heap.page_allocator;
    var req = try buildQueueCreateRequest(family_id, request);
    const msgs = try req.executeAlloc(sock, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseQueueCreateReply(msgs[0]);
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// Build the NETDEV_CMD_QUEUE_GET request for one queue.
pub fn buildQueueGetRequest(family_id: u16, ifindex: i32, id: u32, queue_type: NetDevQueueType) error{ InvalidIfIndex, RequestTooLarge }!nl.NetlinkRequest {
    if (ifindex <= 0) return error.InvalidIfIndex;
    var req = genl.genlRequest(family_id, NETDEV_CMD_QUEUE_GET, NETDEV_FAMILY_VERSION, 0);
    const w = genl.AttrWriter.init(&req);
    try w.put(NETDEV_A_QUEUE_IFINDEX, &nl.uint32Attr(@intCast(ifindex)));
    try w.put(NETDEV_A_QUEUE_ID, &nl.uint32Attr(id));
    try w.put(NETDEV_A_QUEUE_TYPE, &nl.uint32Attr(@backingInt(queue_type)));
    return req;
}

// Build the NETDEV_CMD_QUEUE_CREATE request. The family validates strictly,
// so the nests carry NLA_F_NESTED.
pub fn buildQueueCreateRequest(family_id: u16, request: *const NetDevQueueCreateRequest) error{ InvalidIfIndex, InvalidNetNsId, RequestTooLarge }!nl.NetlinkRequest {
    if (request.ifindex <= 0) return error.InvalidIfIndex;
    const netns_id = request.lease.netns_id;
    if (netns_id != null and netns_id.? < 0) return error.InvalidNetNsId;

    var req = genl.genlRequest(family_id, NETDEV_CMD_QUEUE_CREATE, NETDEV_FAMILY_VERSION, 0);
    const w = genl.AttrWriter.init(&req);
    try w.put(NETDEV_A_QUEUE_IFINDEX, &nl.uint32Attr(@intCast(request.ifindex)));
    try w.put(NETDEV_A_QUEUE_TYPE, &nl.uint32Attr(@backingInt(request.type)));

    const lease = try w.begin(NETDEV_A_QUEUE_LEASE | nl.NLA_F_NESTED);
    try w.put(NETDEV_A_LEASE_IFINDEX, &nl.uint32Attr(request.lease.ifindex));
    if (netns_id) |id| try w.put(NETDEV_A_LEASE_NETNS_ID, &nl.uint32Attr(@intCast(id)));
    const queue = try w.begin(NETDEV_A_LEASE_QUEUE | nl.NLA_F_NESTED);
    try w.put(NETDEV_A_QUEUE_ID, &nl.uint32Attr(request.lease.queue.id));
    try w.put(NETDEV_A_QUEUE_TYPE, &nl.uint32Attr(@backingInt(request.lease.queue.type)));
    try w.end(queue);
    try w.end(lease);
    return req;
}

// Decode a NETDEV_CMD_QUEUE_GET reply payload (genlmsghdr followed by
// attributes). Unknown attributes are skipped; a known attribute of the wrong
// size, or bytes that do not form an attribute, fail with
// error.InvalidMessage.
pub fn parseQueueMsg(data: []const u8) error{InvalidMessage}!NetDevQueue {
    var queue = NetDevQueue{};
    var iter = try replyAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            NETDEV_A_QUEUE_IFINDEX => queue.ifindex = try readU32(attr.data),
            NETDEV_A_QUEUE_ID => queue.id = try readU32(attr.data),
            NETDEV_A_QUEUE_TYPE => queue.type = @fromBackingInt(try readU32(attr.data)),
            NETDEV_A_QUEUE_NAPI_ID => queue.napi_id = try readU32(attr.data),
            NETDEV_A_QUEUE_LEASE => queue.lease = try parseLease(attr.data),
            else => {},
        }
    }
    try expectConsumed(&iter);
    return queue;
}

// Decode a NETDEV_CMD_QUEUE_CREATE reply payload and return the id of the new
// queue.
pub fn parseQueueCreateReply(data: []const u8) error{InvalidMessage}!u32 {
    var id: ?u32 = null;
    var iter = try replyAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == NETDEV_A_QUEUE_ID) id = try readU32(attr.data);
    }
    try expectConsumed(&iter);
    return id orelse error.InvalidMessage;
}

fn parseLease(data: []const u8) error{InvalidMessage}!NetDevQueueLease {
    var lease = NetDevQueueLease{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            NETDEV_A_LEASE_IFINDEX => lease.ifindex = try readU32(attr.data),
            NETDEV_A_LEASE_QUEUE => lease.queue = try parseQueueId(attr.data),
            NETDEV_A_LEASE_NETNS_ID => lease.netns_id = @bitCast(try readU32(attr.data)),
            else => {},
        }
    }
    try expectConsumed(&iter);
    return lease;
}

fn parseQueueId(data: []const u8) error{InvalidMessage}!NetDevQueueId {
    var queue = NetDevQueueId{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            NETDEV_A_QUEUE_ID => queue.id = try readU32(attr.data),
            NETDEV_A_QUEUE_TYPE => queue.type = @fromBackingInt(try readU32(attr.data)),
            else => {},
        }
    }
    try expectConsumed(&iter);
    return queue;
}

// The attributes of a reply payload, after its genlmsghdr.
fn replyAttrs(data: []const u8) error{InvalidMessage}!nl.AttrIterator {
    if (data.len < genl.GENL_HDRLEN) return error.InvalidMessage;
    return nl.parseAttrs(data[genl.GENL_HDRLEN..]);
}

// The iterator stops quietly at an attribute that overruns its container;
// bytes left over mean the container is malformed.
fn expectConsumed(iter: *const nl.AttrIterator) error{InvalidMessage}!void {
    if (iter.offset < iter.data.len) return error.InvalidMessage;
}

fn readU32(data: []const u8) error{InvalidMessage}!u32 {
    if (data.len != 4) return error.InvalidMessage;
    return nl.readUint32(data);
}
