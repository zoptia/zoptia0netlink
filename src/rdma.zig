const std = @import("std");
const linux = std.os.linux;
const nl = @import("nl.zig");
const genl = @import("genl.zig");

// RDMA device management over NETLINK_RDMA (the "nldev" client): what the
// `rdma` tool of iproute2 does. Every operation takes a socket opened with
// `nl.NetlinkSocket.open(rdma.NETLINK_RDMA)`.

pub const RdmaError = error{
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
    // A device name of 64 bytes or more, or a link type or network device
    // name of 16 bytes or more.
    NameTooLong,
    // An empty name, or one holding a NUL byte.
    InvalidName,
    // A namespace mode other than exclusive or shared.
    InvalidMode,
    // A negative file descriptor.
    InvalidFd,
    // The request does not fit in the netlink request buffer.
    RequestTooLarge,
    // No RDMA device has the requested name.
    NotFound,
    // ENODEV: no such network device, or the RDMA device is not in the
    // caller's network namespace. An unknown device index is answered with
    // EINVAL instead, which surfaces as NetlinkError.
    NoDevice,
    // EEXIST: the name is already taken.
    AlreadyExists,
    // EOPNOTSUPP: the device or driver does not implement the operation.
    NotSupported,
    // EPERM: the operation needs CAP_NET_ADMIN.
    PermissionDenied,
};

// =============================================================================
// Constants (include/uapi/rdma/rdma_netlink.h)
// =============================================================================

// The netlink protocol number of the RDMA subsystem.
pub const NETLINK_RDMA: u32 = 20;

// The netlink message type is the client in the high bits and the client's
// operation in the low ten.
pub const RDMA_NL_GET_CLIENT_SHIFT: u4 = 10;

pub const RDMA_NL_IWCM: u16 = 2;
pub const RDMA_NL_RSVD: u16 = 3;
pub const RDMA_NL_LS: u16 = 4;
pub const RDMA_NL_NLDEV: u16 = 5;

pub const RDMA_NLDEV_CMD_UNSPEC: u16 = 0;
pub const RDMA_NLDEV_CMD_GET: u16 = 1;
pub const RDMA_NLDEV_CMD_SET: u16 = 2;
pub const RDMA_NLDEV_CMD_NEWLINK: u16 = 3;
pub const RDMA_NLDEV_CMD_DELLINK: u16 = 4;
pub const RDMA_NLDEV_CMD_PORT_GET: u16 = 5;
pub const RDMA_NLDEV_CMD_SYS_GET: u16 = 6;
pub const RDMA_NLDEV_CMD_SYS_SET: u16 = 7;
pub const RDMA_NLDEV_CMD_RES_GET: u16 = 9;
pub const RDMA_NLDEV_CMD_STAT_SET: u16 = 16;
pub const RDMA_NLDEV_CMD_STAT_GET: u16 = 17;

pub const RDMA_NLDEV_ATTR_UNSPEC: u16 = 0;
pub const RDMA_NLDEV_ATTR_PAD: u16 = 0;
pub const RDMA_NLDEV_ATTR_DEV_INDEX: u16 = 1;
pub const RDMA_NLDEV_ATTR_DEV_NAME: u16 = 2;
pub const RDMA_NLDEV_ATTR_PORT_INDEX: u16 = 3;
pub const RDMA_NLDEV_ATTR_CAP_FLAGS: u16 = 4;
pub const RDMA_NLDEV_ATTR_FW_VERSION: u16 = 5;
pub const RDMA_NLDEV_ATTR_NODE_GUID: u16 = 6;
pub const RDMA_NLDEV_ATTR_SYS_IMAGE_GUID: u16 = 7;
pub const RDMA_NLDEV_ATTR_SUBNET_PREFIX: u16 = 8;
pub const RDMA_NLDEV_ATTR_LID: u16 = 9;
pub const RDMA_NLDEV_ATTR_SM_LID: u16 = 10;
pub const RDMA_NLDEV_ATTR_LMC: u16 = 11;
pub const RDMA_NLDEV_ATTR_PORT_STATE: u16 = 12;
pub const RDMA_NLDEV_ATTR_PORT_PHYS_STATE: u16 = 13;
pub const RDMA_NLDEV_ATTR_DEV_NODE_TYPE: u16 = 14;
pub const RDMA_NLDEV_ATTR_RES_SUMMARY: u16 = 15;
pub const RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY: u16 = 16;
pub const RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_NAME: u16 = 17;
pub const RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR: u16 = 18;
pub const RDMA_NLDEV_ATTR_NDEV_INDEX: u16 = 50;
pub const RDMA_NLDEV_ATTR_NDEV_NAME: u16 = 51;
pub const RDMA_NLDEV_ATTR_LINK_TYPE: u16 = 65;
pub const RDMA_NLDEV_SYS_ATTR_NETNS_MODE: u16 = 66;
pub const RDMA_NLDEV_ATTR_DEV_PROTOCOL: u16 = 67;
pub const RDMA_NLDEV_NET_NS_FD: u16 = 68;
pub const RDMA_NLDEV_ATTR_STAT_HWCOUNTERS: u16 = 80;
pub const RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY: u16 = 81;
pub const RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_NAME: u16 = 82;
pub const RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_VALUE: u16 = 83;
pub const RDMA_NLDEV_ATTR_DEV_DIM: u16 = 84;

// Length of an RDMA device name, including the terminator.
pub const IB_DEVICE_NAME_MAX: usize = 64;
// Length of a network device name or a link type, including the terminator.
pub const IFNAMSIZ: usize = 16;

// Resource summary entries kept per device; any beyond this are dropped when
// parsing. The kernel tracks fewer than ten resource types.
pub const max_resource_entries: usize = 16;

const EPERM: u32 = 1;
const EEXIST: u32 = 17;
const ENODEV: u32 = 19;
const EOPNOTSUPP: u32 = 95;

// =============================================================================
// Types
// =============================================================================

// An RDMA device. Everything is stored inline, so the value owns no memory.
pub const RdmaLink = struct {
    index: u32 = 0,
    name: [IB_DEVICE_NAME_MAX]u8 = @splat(0),
    name_len: u8 = 0,
    firmware_version: [64]u8 = @splat(0),
    firmware_version_len: u8 = 0,
    // GUIDs as host-order integers; see `guidString`.
    node_guid: u64 = 0,
    sys_image_guid: u64 = 0,
    // The number of ports; port indexes run from 1 to this value.
    num_ports: u32 = 0,
    // Device capability bits (IB_DEVICE_*).
    cap_flags: u64 = 0,
    // RDMA_NODE_*: 1 is a channel adapter, 4 an RNIC, and so on.
    node_type: u8 = 0,
    // "roce", "iw", "ib", "opa" or "usnic"; empty on kernels before 5.3.
    protocol: [16]u8 = @splat(0),
    protocol_len: u8 = 0,
    // Whether adaptive interrupt moderation of completion queues is on.
    // Null when the kernel did not report it.
    adaptive_moderation: ?bool = null,

    pub fn getName(self: *const RdmaLink) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn getFirmwareVersion(self: *const RdmaLink) []const u8 {
        return self.firmware_version[0..self.firmware_version_len];
    }

    pub fn getProtocol(self: *const RdmaLink) []const u8 {
        return self.protocol[0..self.protocol_len];
    }
};

// Format a GUID as eight colon-separated bytes, least significant first:
// 0x0011223344556677 becomes "77:66:55:44:33:22:11:00".
pub fn guidString(guid: u64) [23]u8 {
    const digits = "0123456789abcdef";
    var out: [23]u8 = @splat(':');
    for (0..8) |i| {
        const byte: u8 = @truncate(guid >> @intCast(8 * i));
        out[3 * i] = digits[byte >> 4];
        out[3 * i + 1] = digits[byte & 0x0f];
    }
    return out;
}

// How RDMA devices relate to network namespaces.
pub const RdmaNetnsMode = enum(u8) {
    // A device is visible in exactly one network namespace.
    exclusive = 0,
    // Every device is visible in every network namespace.
    shared = 1,
    _,

    pub fn toString(self: RdmaNetnsMode) []const u8 {
        return switch (self) {
            .exclusive => "exclusive",
            .shared => "shared",
            _ => "unknown",
        };
    }

    pub fn fromString(s: []const u8) ?RdmaNetnsMode {
        if (std.mem.eql(u8, s, "exclusive")) return .exclusive;
        if (std.mem.eql(u8, s, "shared")) return .shared;
        return null;
    }
};

// One resource type of a device and how many of it are in use.
pub const RdmaResourceEntry = struct {
    name: [16]u8 = @splat(0),
    name_len: u8 = 0,
    value: u64 = 0,

    pub fn getName(self: *const RdmaResourceEntry) []const u8 {
        return self.name[0..self.name_len];
    }
};

// The resource tracking summary of one device: protection domains, queue
// pairs and so on. Everything is stored inline.
pub const RdmaResource = struct {
    index: u32 = 0,
    name: [IB_DEVICE_NAME_MAX]u8 = @splat(0),
    name_len: u8 = 0,
    entries: [max_resource_entries]RdmaResourceEntry = @splat(.{}),
    entries_len: u8 = 0,

    pub fn getName(self: *const RdmaResource) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn getEntries(self: *const RdmaResource) []const RdmaResourceEntry {
        return self.entries[0..self.entries_len];
    }

    // The number of resources of the type called `name` ("qp", "cq", ...),
    // or null if the device did not report that type.
    pub fn get(self: *const RdmaResource, name: []const u8) ?u64 {
        for (self.getEntries()) |*entry| {
            if (std.mem.eql(u8, entry.getName(), name)) return entry.value;
        }
        return null;
    }
};

pub const RdmaCounter = struct {
    // Points into the statistic that holds this counter.
    name: []const u8,
    value: u64,
};

// The hardware counters of one port. Owns its memory; release with `deinit`.
pub const RdmaPortStatistic = struct {
    port_index: u32 = 0,
    counters: []RdmaCounter = &.{},
    // The reply the counter names point into.
    raw: []u8 = &.{},

    pub fn deinit(self: *RdmaPortStatistic, allocator: std.mem.Allocator) void {
        allocator.free(self.counters);
        allocator.free(self.raw);
        self.* = .{};
    }

    // The value of the counter called `name`, or null if the port has none.
    pub fn get(self: *const RdmaPortStatistic, name: []const u8) ?u64 {
        for (self.counters) |counter| {
            if (std.mem.eql(u8, counter.name, name)) return counter.value;
        }
        return null;
    }
};

// The hardware counters of every port of a device, in port order. Owns its
// memory; release with `deinit`.
pub const RdmaDeviceStatistic = struct {
    ports: []RdmaPortStatistic = &.{},

    pub fn deinit(self: *RdmaDeviceStatistic, allocator: std.mem.Allocator) void {
        for (self.ports) |*port| port.deinit(allocator);
        allocator.free(self.ports);
        self.* = .{};
    }
};

// =============================================================================
// Operations
// =============================================================================

// rdmaLinkList gets every RDMA device. The caller frees the returned slice.
// Equivalent to: `rdma dev show`
pub fn rdmaLinkList(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) RdmaError![]RdmaLink {
    var req = buildLinkListRequest();
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    const links = try allocator.alloc(RdmaLink, msgs.len);
    errdefer allocator.free(links);
    for (msgs, links) |data, *out| out.* = try parseLinkMsg(data);
    return links;
}

// rdmaLinkByName finds the RDMA device called `name`.
// Equivalent to: `rdma dev show $name`
pub fn rdmaLinkByName(sock: *nl.NetlinkSocket, name: []const u8) RdmaError!RdmaLink {
    try checkName(name, IB_DEVICE_NAME_MAX);
    var req = buildLinkListRequest();
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    for (msgs) |data| {
        const found = try parseLinkMsg(data);
        if (std.mem.eql(u8, found.getName(), name)) return found;
    }
    return error.NotFound;
}

// rdmaLinkSetName renames the RDMA device with the given index.
// Equivalent to: `rdma dev set $old_name name $name`
pub fn rdmaLinkSetName(sock: *nl.NetlinkSocket, index: u32, name: []const u8) RdmaError!void {
    var req = try buildLinkSetNameRequest(index, name);
    return executeAck(sock, &req);
}

// rdmaLinkSetNsFd moves the RDMA device into the network namespace that `fd`
// refers to. This needs the exclusive namespace mode and a driver that
// supports it, and the calling thread must itself be in the namespace the
// device is in now.
// Equivalent to: `rdma dev set $dev netns $ns`
pub fn rdmaLinkSetNsFd(sock: *nl.NetlinkSocket, index: u32, fd: linux.fd_t) RdmaError!void {
    var req = try buildLinkSetNsFdRequest(index, fd);
    return executeAck(sock, &req);
}

// rdmaLinkSetAdaptiveModeration switches adaptive interrupt moderation of the
// device's completion queues on or off.
// Equivalent to: `rdma dev set $dev adaptive-moderation { on | off }`
pub fn rdmaLinkSetAdaptiveModeration(sock: *nl.NetlinkSocket, index: u32, enable: bool) RdmaError!void {
    var req = try buildLinkSetAdaptiveModerationRequest(index, enable);
    return executeAck(sock, &req);
}

// rdmaSystemGetNetnsMode gets the network namespace mode of the RDMA
// subsystem.
// Equivalent to: `rdma system show netns`
pub fn rdmaSystemGetNetnsMode(sock: *nl.NetlinkSocket) RdmaError!RdmaNetnsMode {
    var req = buildSystemGetRequest();
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    if (msgs.len != 1) return error.InvalidMessage;
    return parseNetnsModeMsg(msgs[0]);
}

// rdmaSystemSetNetnsMode sets the network namespace mode of the RDMA
// subsystem.
// Equivalent to: `rdma system set netns { shared | exclusive }`
pub fn rdmaSystemSetNetnsMode(sock: *nl.NetlinkSocket, mode: RdmaNetnsMode) RdmaError!void {
    var req = try buildSystemSetNetnsModeRequest(mode);
    return executeAck(sock, &req);
}

// rdmaLinkAdd creates a software RDMA device on top of a network device.
// `link_type` is "rxe" (soft RoCE) or "siw" (soft iWARP).
// Equivalent to: `rdma link add $name type $link_type netdev $netdev`
pub fn rdmaLinkAdd(sock: *nl.NetlinkSocket, name: []const u8, link_type: []const u8, netdev: []const u8) RdmaError!void {
    var req = try buildLinkAddRequest(name, link_type, netdev);
    return executeAck(sock, &req);
}

// rdmaLinkDel removes the software RDMA device called `name`.
// Equivalent to: `rdma link delete $name`
pub fn rdmaLinkDel(sock: *nl.NetlinkSocket, name: []const u8) RdmaError!void {
    const found = try rdmaLinkByName(sock, name);
    return rdmaLinkDelByIndex(sock, found.index);
}

// rdmaLinkDelByIndex removes the software RDMA device with the given index.
pub fn rdmaLinkDelByIndex(sock: *nl.NetlinkSocket, index: u32) RdmaError!void {
    var req = try buildLinkDelRequest(index);
    return executeAck(sock, &req);
}

// rdmaResourceList gets the resource tracking summary of every RDMA device.
// The caller frees the returned slice.
// Equivalent to: `rdma resource`
pub fn rdmaResourceList(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) RdmaError![]RdmaResource {
    var req = buildResourceListRequest();
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    const resources = try allocator.alloc(RdmaResource, msgs.len);
    errdefer allocator.free(resources);
    for (msgs, resources) |data, *out| out.* = try parseResourceMsg(data);
    return resources;
}

// rdmaPortStatisticList gets the hardware counters of one port of the device
// with the given index. Ports are numbered from 1.
// Equivalent to: `rdma statistic show link $dev/$port`
pub fn rdmaPortStatisticList(sock: *nl.NetlinkSocket, index: u32, port: u32, allocator: std.mem.Allocator) RdmaError!RdmaPortStatistic {
    var req = try buildPortStatisticRequest(index, port);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    if (msgs.len != 1) return error.InvalidMessage;
    return parsePortStatisticMsg(allocator, msgs[0]);
}

// rdmaStatistic gets the hardware counters of every port of a device.
// Equivalent to: `rdma statistic show link $dev`
pub fn rdmaStatistic(sock: *nl.NetlinkSocket, link: *const RdmaLink, allocator: std.mem.Allocator) RdmaError!RdmaDeviceStatistic {
    var ports: std.ArrayList(RdmaPortStatistic) = .empty;
    errdefer {
        for (ports.items) |*port| port.deinit(allocator);
        ports.deinit(allocator);
    }

    var port: u32 = 1;
    while (port <= link.num_ports) : (port += 1) {
        try ports.ensureUnusedCapacity(allocator, 1);
        ports.appendAssumeCapacity(try rdmaPortStatisticList(sock, link.index, port, allocator));
    }
    return .{ .ports = try ports.toOwnedSlice(allocator) };
}

// Run a request and translate the errno values the RDMA core answers with.
fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest, allocator: std.mem.Allocator) RdmaError![][]u8 {
    return req.executeAlloc(sock, allocator) catch |err| switch (err) {
        error.NetlinkError => switch (sock.last_errno) {
            EPERM => error.PermissionDenied,
            EEXIST => error.AlreadyExists,
            ENODEV => error.NoDevice,
            EOPNOTSUPP => error.NotSupported,
            else => error.NetlinkError,
        },
        else => |e| e,
    };
}

// Run a request that is only acknowledged.
fn executeAck(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) RdmaError!void {
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, req, allocator);
    freeMsgs(allocator, msgs);
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// =============================================================================
// Request encoding
// =============================================================================

// The netlink message type of an nldev operation.
pub fn nldevMsgType(cmd: u16) u16 {
    return (RDMA_NL_NLDEV << RDMA_NL_GET_CLIENT_SHIFT) | cmd;
}

// A name the kernel copies into a buffer of `size` bytes.
fn checkName(name: []const u8, size: usize) error{ NameTooLong, InvalidName }!void {
    if (name.len == 0) return error.InvalidName;
    if (std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidName;
    if (name.len >= size) return error.NameTooLong;
}

// Start an RDMA_NLDEV_CMD_SET request naming the device by index.
fn newSetRequest(index: u32) error{RequestTooLarge}!nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_SET), nl.NLM_F_ACK);
    try genl.AttrWriter.init(&req).put(RDMA_NLDEV_ATTR_DEV_INDEX, &nl.uint32Attr(index));
    return req;
}

// Build the RDMA_NLDEV_CMD_GET dump request.
pub fn buildLinkListRequest() nl.NetlinkRequest {
    return nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_GET), nl.NLM_F_DUMP);
}

// Build the RDMA_NLDEV_CMD_SET request that renames a device.
pub fn buildLinkSetNameRequest(index: u32, name: []const u8) error{ NameTooLong, InvalidName, RequestTooLarge }!nl.NetlinkRequest {
    try checkName(name, IB_DEVICE_NAME_MAX);
    var req = try newSetRequest(index);
    try genl.AttrWriter.init(&req).putString(RDMA_NLDEV_ATTR_DEV_NAME, name);
    return req;
}

// Build the RDMA_NLDEV_CMD_SET request that moves a device to the network
// namespace behind a file descriptor.
pub fn buildLinkSetNsFdRequest(index: u32, fd: linux.fd_t) error{ InvalidFd, RequestTooLarge }!nl.NetlinkRequest {
    if (fd < 0) return error.InvalidFd;
    var req = try newSetRequest(index);
    try genl.AttrWriter.init(&req).put(RDMA_NLDEV_NET_NS_FD, &nl.uint32Attr(@intCast(fd)));
    return req;
}

// Build the RDMA_NLDEV_CMD_SET request that switches adaptive moderation.
pub fn buildLinkSetAdaptiveModerationRequest(index: u32, enable: bool) error{RequestTooLarge}!nl.NetlinkRequest {
    var req = try newSetRequest(index);
    try genl.AttrWriter.init(&req).put(RDMA_NLDEV_ATTR_DEV_DIM, &.{@intFromBool(enable)});
    return req;
}

// Build the RDMA_NLDEV_CMD_SYS_GET request.
pub fn buildSystemGetRequest() nl.NetlinkRequest {
    return nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_SYS_GET), 0);
}

// Build the RDMA_NLDEV_CMD_SYS_SET request that sets the namespace mode.
pub fn buildSystemSetNetnsModeRequest(mode: RdmaNetnsMode) error{ InvalidMode, RequestTooLarge }!nl.NetlinkRequest {
    const value: u8 = switch (mode) {
        .exclusive => 0,
        .shared => 1,
        _ => return error.InvalidMode,
    };
    var req = nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_SYS_SET), nl.NLM_F_ACK);
    try genl.AttrWriter.init(&req).put(RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &.{value});
    return req;
}

// Build the RDMA_NLDEV_CMD_NEWLINK request.
pub fn buildLinkAddRequest(name: []const u8, link_type: []const u8, netdev: []const u8) error{ NameTooLong, InvalidName, RequestTooLarge }!nl.NetlinkRequest {
    try checkName(name, IB_DEVICE_NAME_MAX);
    try checkName(link_type, IFNAMSIZ);
    try checkName(netdev, IFNAMSIZ);
    var req = nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_NEWLINK), nl.NLM_F_ACK);
    const w = genl.AttrWriter.init(&req);
    try w.putString(RDMA_NLDEV_ATTR_DEV_NAME, name);
    try w.putString(RDMA_NLDEV_ATTR_LINK_TYPE, link_type);
    try w.putString(RDMA_NLDEV_ATTR_NDEV_NAME, netdev);
    return req;
}

// Build the RDMA_NLDEV_CMD_DELLINK request.
pub fn buildLinkDelRequest(index: u32) error{RequestTooLarge}!nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_DELLINK), nl.NLM_F_ACK);
    try genl.AttrWriter.init(&req).put(RDMA_NLDEV_ATTR_DEV_INDEX, &nl.uint32Attr(index));
    return req;
}

// Build the RDMA_NLDEV_CMD_RES_GET dump request.
pub fn buildResourceListRequest() nl.NetlinkRequest {
    return nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_RES_GET), nl.NLM_F_DUMP);
}

// Build the RDMA_NLDEV_CMD_STAT_GET request for the counters of one port.
pub fn buildPortStatisticRequest(index: u32, port: u32) error{RequestTooLarge}!nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nldevMsgType(RDMA_NLDEV_CMD_STAT_GET), 0);
    const w = genl.AttrWriter.init(&req);
    try w.put(RDMA_NLDEV_ATTR_DEV_INDEX, &nl.uint32Attr(index));
    try w.put(RDMA_NLDEV_ATTR_PORT_INDEX, &nl.uint32Attr(port));
    return req;
}

// =============================================================================
// Message decoding
// =============================================================================

// Walks attributes like nl.parseAttrs, but reports a malformed or truncated
// attribute instead of stopping quietly.
const AttrReader = struct {
    data: []const u8,
    offset: usize = 0,

    fn next(self: *AttrReader) error{InvalidMessage}!?nl.ParsedAttr {
        const rest = self.data[self.offset..];
        if (rest.len == 0) return null;
        if (rest.len < @sizeOf(nl.RtAttrHdr)) return error.InvalidMessage;
        const hdr = nl.bytesAsValue(nl.RtAttrHdr, rest);
        if (hdr.len < @sizeOf(nl.RtAttrHdr) or hdr.len > rest.len) return error.InvalidMessage;
        // The last attribute may come without its padding.
        self.offset += @min(nl.rtaAlign(hdr.len), rest.len);
        return .{
            .type_ = hdr.type_ & ~@as(u16, nl.NLA_F_NESTED | nl.NLA_F_NET_BYTEORDER),
            .data = rest[@sizeOf(nl.RtAttrHdr)..hdr.len],
        };
    }
};

fn readU8(data: []const u8) error{InvalidMessage}!u8 {
    if (data.len != 1) return error.InvalidMessage;
    return data[0];
}

fn readU32(data: []const u8) error{InvalidMessage}!u32 {
    if (data.len != 4) return error.InvalidMessage;
    return nl.readUint32(data);
}

fn readU64(data: []const u8) error{InvalidMessage}!u64 {
    if (data.len != 8) return error.InvalidMessage;
    return std.mem.readInt(u64, data[0..8], native_endian);
}

// Copy a possibly NUL-terminated string, cut to what `dst` holds along with a
// terminator. Returns the length copied.
fn copyString(dst: []u8, src: []const u8) u8 {
    const text = std.mem.sliceTo(src, 0);
    const len = @min(text.len, dst.len - 1);
    @memset(dst, 0);
    @memcpy(dst[0..len], text[0..len]);
    return @intCast(len);
}

// Decode one device from an RDMA_NLDEV_CMD_GET reply (attributes only; nldev
// messages have no fixed header).
pub fn parseLinkMsg(data: []const u8) error{InvalidMessage}!RdmaLink {
    var link = RdmaLink{};
    var iter = AttrReader{ .data = data };
    while (try iter.next()) |attr| {
        switch (attr.type_) {
            RDMA_NLDEV_ATTR_DEV_INDEX => link.index = try readU32(attr.data),
            RDMA_NLDEV_ATTR_DEV_NAME => link.name_len = copyString(&link.name, attr.data),
            RDMA_NLDEV_ATTR_FW_VERSION => link.firmware_version_len = copyString(&link.firmware_version, attr.data),
            RDMA_NLDEV_ATTR_NODE_GUID => link.node_guid = try readU64(attr.data),
            RDMA_NLDEV_ATTR_SYS_IMAGE_GUID => link.sys_image_guid = try readU64(attr.data),
            // In a device reply the port index is the number of ports.
            RDMA_NLDEV_ATTR_PORT_INDEX => link.num_ports = try readU32(attr.data),
            RDMA_NLDEV_ATTR_CAP_FLAGS => link.cap_flags = try readU64(attr.data),
            RDMA_NLDEV_ATTR_DEV_NODE_TYPE => link.node_type = try readU8(attr.data),
            RDMA_NLDEV_ATTR_DEV_PROTOCOL => link.protocol_len = copyString(&link.protocol, attr.data),
            RDMA_NLDEV_ATTR_DEV_DIM => link.adaptive_moderation = try readU8(attr.data) != 0,
            else => {},
        }
    }
    return link;
}

// Decode the namespace mode from an RDMA_NLDEV_CMD_SYS_GET reply.
pub fn parseNetnsModeMsg(data: []const u8) error{InvalidMessage}!RdmaNetnsMode {
    var mode: ?RdmaNetnsMode = null;
    var iter = AttrReader{ .data = data };
    while (try iter.next()) |attr| {
        if (attr.type_ == RDMA_NLDEV_SYS_ATTR_NETNS_MODE) mode = @fromBackingInt(try readU8(attr.data));
    }
    return mode orelse error.InvalidMessage;
}

// One name and value pair of a counter table.
const CounterEntry = struct {
    name: []const u8,
    value: u64,
};

// Walks a table of nested entries, each holding a name string and a 64-bit
// value: the layout of both the resource summary and the hardware counters.
const CounterIterator = struct {
    entries: AttrReader,
    entry_type: u16,
    name_type: u16,
    value_type: u16,

    fn next(self: *CounterIterator) error{InvalidMessage}!?CounterEntry {
        const entry = try self.entries.next() orelse return null;
        if (entry.type_ != self.entry_type) return error.InvalidMessage;

        var name: ?[]const u8 = null;
        var value: ?u64 = null;
        var fields = AttrReader{ .data = entry.data };
        while (try fields.next()) |field| {
            // Anything else, such as 64-bit alignment padding, is skipped.
            if (field.type_ == self.name_type) {
                name = std.mem.sliceTo(field.data, 0);
            } else if (field.type_ == self.value_type) {
                value = try readU64(field.data);
            }
        }
        return .{
            .name = name orelse return error.InvalidMessage,
            .value = value orelse return error.InvalidMessage,
        };
    }
};

// Decode one device from an RDMA_NLDEV_CMD_RES_GET reply.
pub fn parseResourceMsg(data: []const u8) error{InvalidMessage}!RdmaResource {
    var res = RdmaResource{};
    var iter = AttrReader{ .data = data };
    while (try iter.next()) |attr| {
        switch (attr.type_) {
            RDMA_NLDEV_ATTR_DEV_INDEX => res.index = try readU32(attr.data),
            RDMA_NLDEV_ATTR_DEV_NAME => res.name_len = copyString(&res.name, attr.data),
            RDMA_NLDEV_ATTR_RES_SUMMARY => {
                res.entries_len = 0;
                var entries = CounterIterator{
                    .entries = .{ .data = attr.data },
                    .entry_type = RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY,
                    .name_type = RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_NAME,
                    .value_type = RDMA_NLDEV_ATTR_RES_SUMMARY_ENTRY_CURR,
                };
                while (try entries.next()) |entry| {
                    if (res.entries_len == max_resource_entries) continue;
                    const out = &res.entries[res.entries_len];
                    out.name_len = copyString(&out.name, entry.name);
                    out.value = entry.value;
                    res.entries_len += 1;
                }
            },
            else => {},
        }
    }
    return res;
}

// Decode the counters of one port from an RDMA_NLDEV_CMD_STAT_GET reply. The
// result keeps its own copy of the message.
pub fn parsePortStatisticMsg(allocator: std.mem.Allocator, data: []const u8) error{ InvalidMessage, OutOfMemory }!RdmaPortStatistic {
    const raw = try allocator.dupe(u8, data);
    errdefer allocator.free(raw);

    var counters: std.ArrayList(RdmaCounter) = .empty;
    errdefer counters.deinit(allocator);

    var port_index: u32 = 0;
    var iter = AttrReader{ .data = raw };
    while (try iter.next()) |attr| {
        switch (attr.type_) {
            RDMA_NLDEV_ATTR_PORT_INDEX => port_index = try readU32(attr.data),
            RDMA_NLDEV_ATTR_STAT_HWCOUNTERS => {
                counters.clearRetainingCapacity();
                var entries = CounterIterator{
                    .entries = .{ .data = attr.data },
                    .entry_type = RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY,
                    .name_type = RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_NAME,
                    .value_type = RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_VALUE,
                };
                while (try entries.next()) |entry| {
                    try counters.append(allocator, .{ .name = entry.name, .value = entry.value });
                }
            },
            else => {},
        }
    }

    return .{
        .port_index = port_index,
        .counters = try counters.toOwnedSlice(allocator),
        .raw = raw,
    };
}

const native_endian = @import("builtin").target.cpu.arch.endian();
