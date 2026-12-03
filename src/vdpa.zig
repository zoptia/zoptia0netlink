const std = @import("std");
const nl = @import("nl.zig");
const genl = @import("genl.zig");

// vDPA (virtio data path acceleration) device management over the "vdpa"
// generic netlink family: what the `vdpa` tool of iproute2 does. Every
// operation takes a socket opened with
// `nl.NetlinkSocket.open(nl.NETLINK_GENERIC)` and the family id resolved once
// with `vdpaFamilyId`.

pub const VdpaError = error{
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
    // The kernel has no "vdpa" generic netlink family.
    FamilyNotFound,
    // A device, management device or bus name of 256 bytes or more.
    NameTooLong,
    // An empty name, or one holding a NUL byte.
    InvalidName,
    // The request does not fit in the netlink request buffer.
    RequestTooLarge,
    // The kernel answered a request for one object with no object.
    NotFound,
    // ENODEV: no such device or management device.
    NoDevice,
    // EEXIST: a device of that name already exists.
    AlreadyExists,
    // EOPNOTSUPP: the management device does not support the operation or
    // one of the given parameters.
    NotSupported,
    // EPERM: the operation needs CAP_NET_ADMIN.
    PermissionDenied,
};

// =============================================================================
// Constants (include/uapi/linux/vdpa.h)
// =============================================================================

pub const VDPA_GENL_NAME = "vdpa";
pub const VDPA_GENL_VERSION: u8 = 1;

pub const VDPA_CMD_UNSPEC: u8 = 0;
pub const VDPA_CMD_MGMTDEV_NEW: u8 = 1;
pub const VDPA_CMD_MGMTDEV_GET: u8 = 2;
pub const VDPA_CMD_DEV_NEW: u8 = 3;
pub const VDPA_CMD_DEV_DEL: u8 = 4;
pub const VDPA_CMD_DEV_GET: u8 = 5;
pub const VDPA_CMD_DEV_CONFIG_GET: u8 = 6;
pub const VDPA_CMD_DEV_VSTATS_GET: u8 = 7;
pub const VDPA_CMD_DEV_ATTR_SET: u8 = 8;

pub const VDPA_ATTR_UNSPEC: u16 = 0;
pub const VDPA_ATTR_PAD: u16 = 0;
pub const VDPA_ATTR_MGMTDEV_BUS_NAME: u16 = 1;
pub const VDPA_ATTR_MGMTDEV_DEV_NAME: u16 = 2;
pub const VDPA_ATTR_MGMTDEV_SUPPORTED_CLASSES: u16 = 3;
pub const VDPA_ATTR_DEV_NAME: u16 = 4;
pub const VDPA_ATTR_DEV_ID: u16 = 5;
pub const VDPA_ATTR_DEV_VENDOR_ID: u16 = 6;
pub const VDPA_ATTR_DEV_MAX_VQS: u16 = 7;
pub const VDPA_ATTR_DEV_MAX_VQ_SIZE: u16 = 8;
pub const VDPA_ATTR_DEV_MIN_VQ_SIZE: u16 = 9;
pub const VDPA_ATTR_DEV_NET_CFG_MACADDR: u16 = 10;
pub const VDPA_ATTR_DEV_NET_STATUS: u16 = 11;
pub const VDPA_ATTR_DEV_NET_CFG_MAX_VQP: u16 = 12;
pub const VDPA_ATTR_DEV_NET_CFG_MTU: u16 = 13;
pub const VDPA_ATTR_DEV_NEGOTIATED_FEATURES: u16 = 14;
pub const VDPA_ATTR_DEV_MGMTDEV_MAX_VQS: u16 = 15;
pub const VDPA_ATTR_DEV_SUPPORTED_FEATURES: u16 = 16;
pub const VDPA_ATTR_DEV_QUEUE_INDEX: u16 = 17;
pub const VDPA_ATTR_DEV_VENDOR_ATTR_NAME: u16 = 18;
pub const VDPA_ATTR_DEV_VENDOR_ATTR_VALUE: u16 = 19;
pub const VDPA_ATTR_DEV_FEATURES: u16 = 20;

// Length of a device, management device or bus name, including the
// terminator. These are sysfs directory names, which the kernel caps at 255
// bytes.
pub const VDPA_NAME_SIZE: usize = 256;

// -----------------------------------------------------------------------------
// virtio (include/uapi/linux/virtio_net.h, virtio_config.h, virtio_ids.h)
// -----------------------------------------------------------------------------

// Feature bit positions of a virtio network device, for `setBits` and
// `isBitSet`.
pub const VIRTIO_NET_F_CSUM: u6 = 0;
pub const VIRTIO_NET_F_GUEST_CSUM: u6 = 1;
pub const VIRTIO_NET_F_CTRL_GUEST_OFFLOADS: u6 = 2;
pub const VIRTIO_NET_F_MTU: u6 = 3;
pub const VIRTIO_NET_F_MAC: u6 = 5;
pub const VIRTIO_NET_F_GSO: u6 = 6;
pub const VIRTIO_NET_F_GUEST_TSO4: u6 = 7;
pub const VIRTIO_NET_F_GUEST_TSO6: u6 = 8;
pub const VIRTIO_NET_F_GUEST_ECN: u6 = 9;
pub const VIRTIO_NET_F_GUEST_UFO: u6 = 10;
pub const VIRTIO_NET_F_HOST_TSO4: u6 = 11;
pub const VIRTIO_NET_F_HOST_TSO6: u6 = 12;
pub const VIRTIO_NET_F_HOST_ECN: u6 = 13;
pub const VIRTIO_NET_F_HOST_UFO: u6 = 14;
pub const VIRTIO_NET_F_MRG_RXBUF: u6 = 15;
pub const VIRTIO_NET_F_STATUS: u6 = 16;
pub const VIRTIO_NET_F_CTRL_VQ: u6 = 17;
pub const VIRTIO_NET_F_CTRL_RX: u6 = 18;
pub const VIRTIO_NET_F_CTRL_VLAN: u6 = 19;
pub const VIRTIO_NET_F_CTRL_RX_EXTRA: u6 = 20;
pub const VIRTIO_NET_F_GUEST_ANNOUNCE: u6 = 21;
pub const VIRTIO_NET_F_MQ: u6 = 22;
pub const VIRTIO_NET_F_CTRL_MAC_ADDR: u6 = 23;
pub const VIRTIO_NET_F_VQ_NOTF_COAL: u6 = 52;
pub const VIRTIO_NET_F_NOTF_COAL: u6 = 53;
pub const VIRTIO_NET_F_GUEST_USO4: u6 = 54;
pub const VIRTIO_NET_F_GUEST_USO6: u6 = 55;
pub const VIRTIO_NET_F_HOST_USO: u6 = 56;
pub const VIRTIO_NET_F_HASH_REPORT: u6 = 57;
pub const VIRTIO_NET_F_GUEST_HDRLEN: u6 = 59;
pub const VIRTIO_NET_F_RSS: u6 = 60;
pub const VIRTIO_NET_F_RSC_EXT: u6 = 61;
pub const VIRTIO_NET_F_STANDBY: u6 = 62;
pub const VIRTIO_NET_F_SPEED_DUPLEX: u6 = 63;

// Bits of the virtio network status word.
pub const VIRTIO_NET_S_LINK_UP: u16 = 1;
pub const VIRTIO_NET_S_ANNOUNCE: u16 = 2;

// Transport feature bit positions common to all virtio devices.
pub const VIRTIO_F_NOTIFY_ON_EMPTY: u6 = 24;
pub const VIRTIO_F_ANY_LAYOUT: u6 = 27;
pub const VIRTIO_F_VERSION_1: u6 = 32;
pub const VIRTIO_F_ACCESS_PLATFORM: u6 = 33;
pub const VIRTIO_F_IOMMU_PLATFORM: u6 = VIRTIO_F_ACCESS_PLATFORM;
pub const VIRTIO_F_RING_PACKED: u6 = 34;
pub const VIRTIO_F_IN_ORDER: u6 = 35;
pub const VIRTIO_F_ORDER_PLATFORM: u6 = 36;
pub const VIRTIO_F_SR_IOV: u6 = 37;
pub const VIRTIO_F_NOTIFICATION_DATA: u6 = 38;
pub const VIRTIO_F_NOTIF_CONFIG_DATA: u6 = 39;
pub const VIRTIO_F_RING_RESET: u6 = 40;

// virtio device ids. A device reports one as its `id`; a management device
// reports the ones it can create as bit positions of `supported_classes`.
pub const VIRTIO_ID_NET: u32 = 1;
pub const VIRTIO_ID_BLOCK: u32 = 2;
pub const VIRTIO_ID_CONSOLE: u32 = 3;
pub const VIRTIO_ID_RNG: u32 = 4;
pub const VIRTIO_ID_BALLOON: u32 = 5;
pub const VIRTIO_ID_IOMEM: u32 = 6;
pub const VIRTIO_ID_RPMSG: u32 = 7;
pub const VIRTIO_ID_SCSI: u32 = 8;
pub const VIRTIO_ID_9P: u32 = 9;
pub const VIRTIO_ID_MAC80211_WLAN: u32 = 10;
pub const VIRTIO_ID_RPROC_SERIAL: u32 = 11;
pub const VIRTIO_ID_CAIF: u32 = 12;
pub const VIRTIO_ID_MEMORY_BALLOON: u32 = 13;
pub const VIRTIO_ID_GPU: u32 = 16;
pub const VIRTIO_ID_CLOCK: u32 = 17;
pub const VIRTIO_ID_INPUT: u32 = 18;
pub const VIRTIO_ID_VSOCK: u32 = 19;
pub const VIRTIO_ID_CRYPTO: u32 = 20;
pub const VIRTIO_ID_SIGNAL_DIST: u32 = 21;
pub const VIRTIO_ID_PSTORE: u32 = 22;
pub const VIRTIO_ID_IOMMU: u32 = 23;
pub const VIRTIO_ID_MEM: u32 = 24;
pub const VIRTIO_ID_SOUND: u32 = 25;
pub const VIRTIO_ID_FS: u32 = 26;
pub const VIRTIO_ID_PMEM: u32 = 27;
pub const VIRTIO_ID_RPMB: u32 = 28;
pub const VIRTIO_ID_MAC80211_HWSIM: u32 = 29;
pub const VIRTIO_ID_VIDEO_ENCODER: u32 = 30;
pub const VIRTIO_ID_VIDEO_DECODER: u32 = 31;
pub const VIRTIO_ID_SCMI: u32 = 32;
pub const VIRTIO_ID_NITRO_SEC_MOD: u32 = 33;
pub const VIRTIO_ID_I2C_ADAPTER: u32 = 34;
pub const VIRTIO_ID_WATCHDOG: u32 = 35;
pub const VIRTIO_ID_CAN: u32 = 36;
pub const VIRTIO_ID_DMABUF: u32 = 37;
pub const VIRTIO_ID_PARAM_SERV: u32 = 38;
pub const VIRTIO_ID_AUDIO_POLICY: u32 = 39;
pub const VIRTIO_ID_BT: u32 = 40;
pub const VIRTIO_ID_GPIO: u32 = 41;

pub const VIRTIO_TRANS_ID_NET: u32 = 0x1000;
pub const VIRTIO_TRANS_ID_BLOCK: u32 = 0x1001;
pub const VIRTIO_TRANS_ID_BALLOON: u32 = 0x1002;
pub const VIRTIO_TRANS_ID_CONSOLE: u32 = 0x1003;
pub const VIRTIO_TRANS_ID_SCSI: u32 = 0x1004;
pub const VIRTIO_TRANS_ID_RNG: u32 = 0x1005;
pub const VIRTIO_TRANS_ID_9P: u32 = 0x1009;

const EPERM: u32 = 1;
const EEXIST: u32 = 17;
const ENODEV: u32 = 19;
const EOPNOTSUPP: u32 = 95;

// Return `input` with the bits at the given positions set, for example
// `setBits(0, &.{ VIRTIO_NET_F_MTU, VIRTIO_NET_F_CTRL_MAC_ADDR })`.
pub fn setBits(input: u64, positions: []const u6) u64 {
    var out = input;
    for (positions) |pos| out |= @as(u64, 1) << pos;
    return out;
}

// Whether the bit at `pos` is set, for example
// `isBitSet(mgmt.supported_classes, VIRTIO_ID_NET)`.
pub fn isBitSet(input: u64, pos: u6) bool {
    return input & (@as(u64, 1) << pos) != 0;
}

// =============================================================================
// Types
// =============================================================================

// A name stored inline.
pub const VdpaName = struct {
    buf: [VDPA_NAME_SIZE]u8 = @splat(0),
    len: u8 = 0,

    pub fn get(self: *const VdpaName) []const u8 {
        return self.buf[0..self.len];
    }

    // Store a possibly NUL-terminated string, cut to 255 bytes.
    fn set(self: *VdpaName, src: []const u8) void {
        const text = std.mem.sliceTo(src, 0);
        const len = @min(text.len, VDPA_NAME_SIZE - 1);
        self.buf = @splat(0);
        @memcpy(self.buf[0..len], text[0..len]);
        self.len = @intCast(len);
    }
};

// A vDPA device. Everything is stored inline, so the value owns no memory.
pub const VdpaDev = struct {
    name: VdpaName = .{},
    // The virtio device id (VIRTIO_ID_*).
    id: u32 = 0,
    vendor_id: u32 = 0,
    max_vqs: u32 = 0,
    max_vq_size: u16 = 0,
    min_vq_size: u16 = 0,

    pub fn getName(self: *const VdpaDev) []const u8 {
        return self.name.get();
    }
};

pub const VdpaDevConfigNetStatus = struct {
    link_up: bool = false,
    announce: bool = false,
};

pub const VdpaDevConfigNetCfg = struct {
    // Null when the device did not report a MAC address.
    mac: ?[6]u8 = null,
    // Maximum number of virtqueue pairs.
    max_vqp: u16 = 0,
    mtu: u16 = 0,
};

pub const VdpaDevConfigNet = struct {
    status: VdpaDevConfigNetStatus = .{},
    cfg: VdpaDevConfigNetCfg = .{},
};

// The configuration of a vDPA device. Everything is stored inline.
pub const VdpaDevConfig = struct {
    name: VdpaName = .{},
    id: u32 = 0,
    // The virtio features provisioned to the device.
    features: u64 = 0,
    // The features the driver negotiated; 0 before a driver has bound.
    negotiated_features: u64 = 0,
    net: VdpaDevConfigNet = .{},

    pub fn getName(self: *const VdpaDevConfig) []const u8 {
        return self.name.get();
    }
};

// One vendor specific statistic of a virtqueue.
pub const VdpaDevVStatsVendor = struct {
    // Points into the statistics that hold this entry.
    name: []const u8,
    value: u64,
};

// The statistics of one virtqueue. Owns its memory; release with `deinit`.
pub const VdpaDevVStats = struct {
    name: VdpaName = .{},
    id: u32 = 0,
    queue_index: u32 = 0,
    negotiated_features: u64 = 0,
    vendor: []VdpaDevVStatsVendor = &.{},
    // The reply the vendor statistic names point into.
    raw: []u8 = &.{},

    pub fn deinit(self: *VdpaDevVStats, allocator: std.mem.Allocator) void {
        allocator.free(self.vendor);
        allocator.free(self.raw);
        self.* = .{};
    }

    pub fn getName(self: *const VdpaDevVStats) []const u8 {
        return self.name.get();
    }

    // The value of the vendor statistic called `name`, or null.
    pub fn get(self: *const VdpaDevVStats, name: []const u8) ?u64 {
        for (self.vendor) |entry| {
            if (std.mem.eql(u8, entry.name, name)) return entry.value;
        }
        return null;
    }
};

// A management device: the parent that vDPA devices are created on. It is
// identified by its name and, for all but the simulators, a bus name.
pub const VdpaMgmtDev = struct {
    bus_name: VdpaName = .{},
    dev_name: VdpaName = .{},
    // One bit per virtio device id (VIRTIO_ID_*) it can create.
    supported_classes: u64 = 0,
    // The virtio features its devices can be provisioned with.
    supported_features: u64 = 0,
    max_vqs: u32 = 0,

    pub fn getBusName(self: *const VdpaMgmtDev) []const u8 {
        return self.bus_name.get();
    }

    pub fn getDevName(self: *const VdpaMgmtDev) []const u8 {
        return self.dev_name.get();
    }
};

// Optional settings of a new vDPA device. A management device rejects the
// ones it does not support.
pub const VdpaNewDevParams = struct {
    mac: ?[6]u8 = null,
    // Maximum number of virtqueue pairs.
    max_vqp: ?u16 = null,
    mtu: ?u16 = null,
    // The virtio features to provision; build the value with `setBits`.
    features: ?u64 = null,
};

// =============================================================================
// Operations
// =============================================================================

// vdpaFamilyId resolves the id of the "vdpa" generic netlink family on a
// NETLINK_GENERIC socket. The id is stable while the vdpa module stays
// loaded, so resolve it once and pass it to the operations below.
pub fn vdpaFamilyId(sock: *nl.NetlinkSocket) VdpaError!u16 {
    const family = try genl.genlFamilyGet(sock, VDPA_GENL_NAME);
    return family.id;
}

// vdpaNewDev creates a vDPA device on a management device. `mgmt_bus` is null
// or empty for a management device without a bus.
// Equivalent to: `vdpa dev add name $name mgmtdev $mgmt_bus/$mgmt_name [params]`
pub fn vdpaNewDev(
    sock: *nl.NetlinkSocket,
    family_id: u16,
    name: []const u8,
    mgmt_bus: ?[]const u8,
    mgmt_name: []const u8,
    params: VdpaNewDevParams,
) VdpaError!void {
    var req = try buildNewDevRequest(family_id, name, mgmt_bus, mgmt_name, params);
    return executeAck(sock, &req);
}

// vdpaDelDev removes a vDPA device.
// Equivalent to: `vdpa dev del $name`
pub fn vdpaDelDev(sock: *nl.NetlinkSocket, family_id: u16, name: []const u8) VdpaError!void {
    var req = try buildDelDevRequest(family_id, name);
    return executeAck(sock, &req);
}

// vdpaGetDevList gets every vDPA device. The caller frees the returned slice.
// Equivalent to: `vdpa dev show`
pub fn vdpaGetDevList(sock: *nl.NetlinkSocket, family_id: u16, allocator: std.mem.Allocator) VdpaError![]VdpaDev {
    var req = try buildDevGetRequest(family_id, null);
    return executeList(VdpaDev, parseDevMsg, sock, &req, allocator);
}

// vdpaGetDevByName gets one vDPA device.
// Equivalent to: `vdpa dev show $name`
pub fn vdpaGetDevByName(sock: *nl.NetlinkSocket, family_id: u16, name: []const u8) VdpaError!VdpaDev {
    var req = try buildDevGetRequest(family_id, name);
    return executeOne(VdpaDev, parseDevMsg, sock, &req);
}

// vdpaGetDevConfigList gets the configuration of every vDPA device. The
// caller frees the returned slice.
// Equivalent to: `vdpa dev config show`
pub fn vdpaGetDevConfigList(sock: *nl.NetlinkSocket, family_id: u16, allocator: std.mem.Allocator) VdpaError![]VdpaDevConfig {
    var req = try buildDevConfigGetRequest(family_id, null);
    return executeList(VdpaDevConfig, parseDevConfigMsg, sock, &req, allocator);
}

// vdpaGetDevConfigByName gets the configuration of one vDPA device.
// Equivalent to: `vdpa dev config show $name`
pub fn vdpaGetDevConfigByName(sock: *nl.NetlinkSocket, family_id: u16, name: []const u8) VdpaError!VdpaDevConfig {
    var req = try buildDevConfigGetRequest(family_id, name);
    return executeOne(VdpaDevConfig, parseDevConfigMsg, sock, &req);
}

// vdpaGetDevVStats gets the statistics of one virtqueue of a vDPA device.
// Release the result with `deinit`.
// Equivalent to: `vdpa dev vstats show $name qidx $queue_index`
pub fn vdpaGetDevVStats(
    sock: *nl.NetlinkSocket,
    family_id: u16,
    name: []const u8,
    queue_index: u32,
    allocator: std.mem.Allocator,
) VdpaError!VdpaDevVStats {
    var req = try buildDevVStatsGetRequest(family_id, name, queue_index);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    if (msgs.len == 0) return error.NotFound;
    return parseDevVStatsMsg(allocator, msgs[0]);
}

// vdpaGetMgmtDevList gets every management device. The caller frees the
// returned slice.
// Equivalent to: `vdpa mgmtdev show`
pub fn vdpaGetMgmtDevList(sock: *nl.NetlinkSocket, family_id: u16, allocator: std.mem.Allocator) VdpaError![]VdpaMgmtDev {
    var req = try buildMgmtDevGetRequest(family_id, null, null);
    return executeList(VdpaMgmtDev, parseMgmtDevMsg, sock, &req, allocator);
}

// vdpaGetMgmtDevByBusAndName gets one management device. `bus` is null or
// empty for a management device without a bus.
// Equivalent to: `vdpa mgmtdev show $bus/$name`
pub fn vdpaGetMgmtDevByBusAndName(sock: *nl.NetlinkSocket, family_id: u16, bus: ?[]const u8, name: []const u8) VdpaError!VdpaMgmtDev {
    var req = try buildMgmtDevGetRequest(family_id, bus, name);
    return executeOne(VdpaMgmtDev, parseMgmtDevMsg, sock, &req);
}

// Run a request and translate the errno values the vdpa core answers with.
fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest, allocator: std.mem.Allocator) VdpaError![][]u8 {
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
fn executeAck(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) VdpaError!void {
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, req, allocator);
    freeMsgs(allocator, msgs);
}

// Run a dump and decode every reply with `parse`.
fn executeList(
    comptime T: type,
    comptime parse: fn ([]const u8) error{InvalidMessage}!T,
    sock: *nl.NetlinkSocket,
    req: *nl.NetlinkRequest,
    allocator: std.mem.Allocator,
) VdpaError![]T {
    const msgs = try execute(sock, req, allocator);
    defer freeMsgs(allocator, msgs);

    const items = try allocator.alloc(T, msgs.len);
    errdefer allocator.free(items);
    for (msgs, items) |data, *out| out.* = try parse(data);
    return items;
}

// Run a request for one object and decode its reply with `parse`.
fn executeOne(
    comptime T: type,
    comptime parse: fn ([]const u8) error{InvalidMessage}!T,
    sock: *nl.NetlinkSocket,
    req: *nl.NetlinkRequest,
) VdpaError!T {
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, req, allocator);
    defer freeMsgs(allocator, msgs);

    if (msgs.len == 0) return error.NotFound;
    return parse(msgs[0]);
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// =============================================================================
// Request encoding
// =============================================================================

pub const BuildError = error{ NameTooLong, InvalidName, RequestTooLarge };

fn checkName(name: []const u8) error{ NameTooLong, InvalidName }!void {
    if (name.len == 0) return error.InvalidName;
    if (std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidName;
    if (name.len >= VDPA_NAME_SIZE) return error.NameTooLong;
}

fn putName(w: genl.AttrWriter, attr_type: u16, name: []const u8) BuildError!void {
    try checkName(name);
    try w.putString(attr_type, name);
}

// A request that names one object, or dumps all of them when `name` is null.
fn getRequest(family_id: u16, cmd: u8, attr_type: u16, name: ?[]const u8) BuildError!nl.NetlinkRequest {
    const dev = name orelse return genl.genlRequest(family_id, cmd, VDPA_GENL_VERSION, nl.NLM_F_DUMP);
    var req = genl.genlRequest(family_id, cmd, VDPA_GENL_VERSION, 0);
    try putName(genl.AttrWriter.init(&req), attr_type, dev);
    return req;
}

// Build the VDPA_CMD_DEV_NEW request.
pub fn buildNewDevRequest(
    family_id: u16,
    name: []const u8,
    mgmt_bus: ?[]const u8,
    mgmt_name: []const u8,
    params: VdpaNewDevParams,
) BuildError!nl.NetlinkRequest {
    var req = genl.genlRequest(family_id, VDPA_CMD_DEV_NEW, VDPA_GENL_VERSION, nl.NLM_F_ACK);
    const w = genl.AttrWriter.init(&req);
    try putName(w, VDPA_ATTR_DEV_NAME, name);
    try putName(w, VDPA_ATTR_MGMTDEV_DEV_NAME, mgmt_name);
    if (mgmt_bus) |bus| {
        if (bus.len != 0) try putName(w, VDPA_ATTR_MGMTDEV_BUS_NAME, bus);
    }
    if (params.mac) |mac| try w.put(VDPA_ATTR_DEV_NET_CFG_MACADDR, &mac);
    if (params.max_vqp) |v| try w.put(VDPA_ATTR_DEV_NET_CFG_MAX_VQP, &nl.uint16Attr(v));
    if (params.mtu) |v| try w.put(VDPA_ATTR_DEV_NET_CFG_MTU, &nl.uint16Attr(v));
    if (params.features) |v| try w.put(VDPA_ATTR_DEV_FEATURES, &uint64Attr(v));
    return req;
}

// Build the VDPA_CMD_DEV_DEL request.
pub fn buildDelDevRequest(family_id: u16, name: []const u8) BuildError!nl.NetlinkRequest {
    var req = genl.genlRequest(family_id, VDPA_CMD_DEV_DEL, VDPA_GENL_VERSION, nl.NLM_F_ACK);
    try putName(genl.AttrWriter.init(&req), VDPA_ATTR_DEV_NAME, name);
    return req;
}

// Build the VDPA_CMD_DEV_GET request: for one device, or a dump of all
// devices when `name` is null.
pub fn buildDevGetRequest(family_id: u16, name: ?[]const u8) BuildError!nl.NetlinkRequest {
    return getRequest(family_id, VDPA_CMD_DEV_GET, VDPA_ATTR_DEV_NAME, name);
}

// Build the VDPA_CMD_DEV_CONFIG_GET request: for one device, or a dump of
// all devices when `name` is null.
pub fn buildDevConfigGetRequest(family_id: u16, name: ?[]const u8) BuildError!nl.NetlinkRequest {
    return getRequest(family_id, VDPA_CMD_DEV_CONFIG_GET, VDPA_ATTR_DEV_NAME, name);
}

// Build the VDPA_CMD_DEV_VSTATS_GET request for one virtqueue.
pub fn buildDevVStatsGetRequest(family_id: u16, name: []const u8, queue_index: u32) BuildError!nl.NetlinkRequest {
    var req = genl.genlRequest(family_id, VDPA_CMD_DEV_VSTATS_GET, VDPA_GENL_VERSION, 0);
    const w = genl.AttrWriter.init(&req);
    try putName(w, VDPA_ATTR_DEV_NAME, name);
    try w.put(VDPA_ATTR_DEV_QUEUE_INDEX, &nl.uint32Attr(queue_index));
    return req;
}

// Build the VDPA_CMD_MGMTDEV_GET request: for one management device, or a
// dump of all of them when `name` is null. The bus is only sent along with a
// name, and only when it is not empty.
pub fn buildMgmtDevGetRequest(family_id: u16, bus: ?[]const u8, name: ?[]const u8) BuildError!nl.NetlinkRequest {
    var req = try getRequest(family_id, VDPA_CMD_MGMTDEV_GET, VDPA_ATTR_MGMTDEV_DEV_NAME, name);
    if (name == null) return req;
    if (bus) |b| {
        if (b.len != 0) try putName(genl.AttrWriter.init(&req), VDPA_ATTR_MGMTDEV_BUS_NAME, b);
    }
    return req;
}

fn uint64Attr(val: u64) [8]u8 {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, val, native_endian);
    return buf;
}

// =============================================================================
// Message decoding
// =============================================================================

// Walks attributes like nl.parseAttrs, but reports a malformed or truncated
// attribute instead of stopping quietly.
const AttrReader = struct {
    data: []const u8,
    offset: usize = 0,

    // The attributes of a reply payload, after its genlmsghdr.
    fn init(msg: []const u8) error{InvalidMessage}!AttrReader {
        if (msg.len < genl.GENL_HDRLEN) return error.InvalidMessage;
        return .{ .data = msg[genl.GENL_HDRLEN..] };
    }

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

fn readU16(data: []const u8) error{InvalidMessage}!u16 {
    if (data.len != 2) return error.InvalidMessage;
    return nl.readUint16(data);
}

fn readU32(data: []const u8) error{InvalidMessage}!u32 {
    if (data.len != 4) return error.InvalidMessage;
    return nl.readUint32(data);
}

fn readU64(data: []const u8) error{InvalidMessage}!u64 {
    if (data.len != 8) return error.InvalidMessage;
    return std.mem.readInt(u64, data[0..8], native_endian);
}

// Decode a VDPA_CMD_DEV_GET reply (genlmsghdr followed by attributes).
pub fn parseDevMsg(msg: []const u8) error{InvalidMessage}!VdpaDev {
    var dev = VdpaDev{};
    var iter = try AttrReader.init(msg);
    while (try iter.next()) |attr| {
        switch (attr.type_) {
            VDPA_ATTR_DEV_NAME => dev.name.set(attr.data),
            VDPA_ATTR_DEV_ID => dev.id = try readU32(attr.data),
            VDPA_ATTR_DEV_VENDOR_ID => dev.vendor_id = try readU32(attr.data),
            VDPA_ATTR_DEV_MAX_VQS => dev.max_vqs = try readU32(attr.data),
            VDPA_ATTR_DEV_MAX_VQ_SIZE => dev.max_vq_size = try readU16(attr.data),
            VDPA_ATTR_DEV_MIN_VQ_SIZE => dev.min_vq_size = try readU16(attr.data),
            else => {},
        }
    }
    return dev;
}

// Decode a VDPA_CMD_DEV_CONFIG_GET reply.
pub fn parseDevConfigMsg(msg: []const u8) error{InvalidMessage}!VdpaDevConfig {
    var config = VdpaDevConfig{};
    var iter = try AttrReader.init(msg);
    while (try iter.next()) |attr| {
        switch (attr.type_) {
            VDPA_ATTR_DEV_NAME => config.name.set(attr.data),
            VDPA_ATTR_DEV_ID => config.id = try readU32(attr.data),
            VDPA_ATTR_DEV_NET_CFG_MACADDR => {
                if (attr.data.len != 6) return error.InvalidMessage;
                config.net.cfg.mac = attr.data[0..6].*;
            },
            VDPA_ATTR_DEV_NET_STATUS => {
                // The header documents one byte; the kernel sends two.
                const status: u16 = switch (attr.data.len) {
                    1 => attr.data[0],
                    2 => nl.readUint16(attr.data),
                    else => return error.InvalidMessage,
                };
                config.net.status = .{
                    .link_up = status & VIRTIO_NET_S_LINK_UP != 0,
                    .announce = status & VIRTIO_NET_S_ANNOUNCE != 0,
                };
            },
            VDPA_ATTR_DEV_NET_CFG_MAX_VQP => config.net.cfg.max_vqp = try readU16(attr.data),
            VDPA_ATTR_DEV_NET_CFG_MTU => config.net.cfg.mtu = try readU16(attr.data),
            VDPA_ATTR_DEV_FEATURES => config.features = try readU64(attr.data),
            VDPA_ATTR_DEV_NEGOTIATED_FEATURES => config.negotiated_features = try readU64(attr.data),
            else => {},
        }
    }
    return config;
}

// Decode a VDPA_CMD_DEV_VSTATS_GET reply. The vendor statistics come as a
// flat run of name and value attributes; a value belongs to the name before
// it. The result keeps its own copy of the message.
pub fn parseDevVStatsMsg(allocator: std.mem.Allocator, msg: []const u8) error{ InvalidMessage, OutOfMemory }!VdpaDevVStats {
    const raw = try allocator.dupe(u8, msg);
    errdefer allocator.free(raw);

    var vendor: std.ArrayList(VdpaDevVStatsVendor) = .empty;
    errdefer vendor.deinit(allocator);

    var stats = VdpaDevVStats{};
    var iter = try AttrReader.init(raw);
    while (try iter.next()) |attr| {
        switch (attr.type_) {
            VDPA_ATTR_DEV_NAME => stats.name.set(attr.data),
            VDPA_ATTR_DEV_ID => stats.id = try readU32(attr.data),
            VDPA_ATTR_DEV_QUEUE_INDEX => stats.queue_index = try readU32(attr.data),
            VDPA_ATTR_DEV_VENDOR_ATTR_NAME => {
                try vendor.append(allocator, .{ .name = std.mem.sliceTo(attr.data, 0), .value = 0 });
            },
            VDPA_ATTR_DEV_VENDOR_ATTR_VALUE => {
                const value = try readU64(attr.data);
                if (vendor.items.len != 0) vendor.items[vendor.items.len - 1].value = value;
            },
            VDPA_ATTR_DEV_NEGOTIATED_FEATURES => stats.negotiated_features = try readU64(attr.data),
            else => {},
        }
    }

    stats.vendor = try vendor.toOwnedSlice(allocator);
    stats.raw = raw;
    return stats;
}

// Decode a VDPA_CMD_MGMTDEV_GET reply.
pub fn parseMgmtDevMsg(msg: []const u8) error{InvalidMessage}!VdpaMgmtDev {
    var dev = VdpaMgmtDev{};
    var iter = try AttrReader.init(msg);
    while (try iter.next()) |attr| {
        switch (attr.type_) {
            VDPA_ATTR_MGMTDEV_BUS_NAME => dev.bus_name.set(attr.data),
            VDPA_ATTR_MGMTDEV_DEV_NAME => dev.dev_name.set(attr.data),
            VDPA_ATTR_MGMTDEV_SUPPORTED_CLASSES => dev.supported_classes = try readU64(attr.data),
            VDPA_ATTR_DEV_SUPPORTED_FEATURES => dev.supported_features = try readU64(attr.data),
            VDPA_ATTR_DEV_MGMTDEV_MAX_VQS => dev.max_vqs = try readU32(attr.data),
            else => {},
        }
    }
    return dev;
}

const native_endian = @import("builtin").target.cpu.arch.endian();
