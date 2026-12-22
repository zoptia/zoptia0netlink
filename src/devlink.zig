const std = @import("std");
const nl = @import("nl.zig");
const genl = @import("genl.zig");

pub const DevlinkError = error{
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
    // The kernel has no "devlink" generic netlink family.
    FamilyNotFound,
    // A bus, device or parameter name longer than max_name_len.
    NameTooLong,
    // An empty name, or one holding a NUL byte.
    InvalidName,
    // A request that names nothing to change.
    InvalidConfig,
    // The request does not fit in the netlink request buffer.
    RequestTooLarge,
    // The device or driver does not implement the operation (EOPNOTSUPP).
    NotSupported,
    // EPERM: the operation needs CAP_NET_ADMIN.
    PermissionDenied,
    // ENODEV: no such devlink device or port.
    NoDevice,
    // ENOENT: for example no parameter of that name.
    NotFound,
    // The value given for a parameter is not of the parameter's type.
    ParamTypeMismatch,
    // The parameter has a type this library cannot encode.
    UnsupportedParamType,
};

// =============================================================================
// devlink generic netlink family
// =============================================================================

pub const DEVLINK_GENL_NAME = "devlink";
pub const DEVLINK_GENL_VERSION: u8 = 1;

pub const DEVLINK_CMD_GET: u8 = 1;
pub const DEVLINK_CMD_PORT_GET: u8 = 5;
pub const DEVLINK_CMD_PORT_SET: u8 = 6;
pub const DEVLINK_CMD_PORT_NEW: u8 = 7;
pub const DEVLINK_CMD_PORT_DEL: u8 = 8;
pub const DEVLINK_CMD_PORT_SPLIT: u8 = 9;
pub const DEVLINK_CMD_PORT_UNSPLIT: u8 = 10;
pub const DEVLINK_CMD_ESWITCH_GET: u8 = 29;
pub const DEVLINK_CMD_ESWITCH_SET: u8 = 30;
pub const DEVLINK_CMD_RESOURCE_DUMP: u8 = 36;
pub const DEVLINK_CMD_PARAM_GET: u8 = 38;
pub const DEVLINK_CMD_PARAM_SET: u8 = 39;
pub const DEVLINK_CMD_INFO_GET: u8 = 51;

pub const DEVLINK_ATTR_BUS_NAME: u16 = 1;
pub const DEVLINK_ATTR_DEV_NAME: u16 = 2;
pub const DEVLINK_ATTR_PORT_INDEX: u16 = 3;
pub const DEVLINK_ATTR_PORT_TYPE: u16 = 4;
pub const DEVLINK_ATTR_PORT_NETDEV_IFINDEX: u16 = 6;
pub const DEVLINK_ATTR_PORT_NETDEV_NAME: u16 = 7;
pub const DEVLINK_ATTR_PORT_IBDEV_NAME: u16 = 8;
pub const DEVLINK_ATTR_PORT_SPLIT_COUNT: u16 = 9;
pub const DEVLINK_ATTR_ESWITCH_MODE: u16 = 25;
pub const DEVLINK_ATTR_ESWITCH_INLINE_MODE: u16 = 26;
pub const DEVLINK_ATTR_ESWITCH_ENCAP_MODE: u16 = 62;
pub const DEVLINK_ATTR_RESOURCE_LIST: u16 = 63;
pub const DEVLINK_ATTR_RESOURCE: u16 = 64;
pub const DEVLINK_ATTR_RESOURCE_NAME: u16 = 65;
pub const DEVLINK_ATTR_RESOURCE_ID: u16 = 66;
pub const DEVLINK_ATTR_RESOURCE_SIZE: u16 = 67;
pub const DEVLINK_ATTR_RESOURCE_SIZE_NEW: u16 = 68;
pub const DEVLINK_ATTR_RESOURCE_SIZE_VALID: u16 = 69;
pub const DEVLINK_ATTR_RESOURCE_SIZE_MIN: u16 = 70;
pub const DEVLINK_ATTR_RESOURCE_SIZE_MAX: u16 = 71;
pub const DEVLINK_ATTR_RESOURCE_SIZE_GRAN: u16 = 72;
pub const DEVLINK_ATTR_RESOURCE_UNIT: u16 = 73;
pub const DEVLINK_ATTR_RESOURCE_OCC: u16 = 74;
pub const DEVLINK_ATTR_DPIPE_TABLE_RESOURCE_ID: u16 = 75;
pub const DEVLINK_ATTR_DPIPE_TABLE_RESOURCE_UNITS: u16 = 76;
pub const DEVLINK_ATTR_PORT_FLAVOUR: u16 = 77;
pub const DEVLINK_ATTR_PORT_NUMBER: u16 = 78;
pub const DEVLINK_ATTR_PARAM: u16 = 80;
pub const DEVLINK_ATTR_PARAM_NAME: u16 = 81;
pub const DEVLINK_ATTR_PARAM_GENERIC: u16 = 82;
pub const DEVLINK_ATTR_PARAM_TYPE: u16 = 83;
pub const DEVLINK_ATTR_PARAM_VALUES_LIST: u16 = 84;
pub const DEVLINK_ATTR_PARAM_VALUE: u16 = 85;
pub const DEVLINK_ATTR_PARAM_VALUE_DATA: u16 = 86;
pub const DEVLINK_ATTR_PARAM_VALUE_CMODE: u16 = 87;
pub const DEVLINK_ATTR_INFO_DRIVER_NAME: u16 = 98;
pub const DEVLINK_ATTR_INFO_SERIAL_NUMBER: u16 = 99;
pub const DEVLINK_ATTR_INFO_VERSION_FIXED: u16 = 100;
pub const DEVLINK_ATTR_INFO_VERSION_RUNNING: u16 = 101;
pub const DEVLINK_ATTR_INFO_VERSION_STORED: u16 = 102;
pub const DEVLINK_ATTR_INFO_VERSION_NAME: u16 = 103;
pub const DEVLINK_ATTR_INFO_VERSION_VALUE: u16 = 104;
pub const DEVLINK_ATTR_PORT_PCI_PF_NUMBER: u16 = 127;
pub const DEVLINK_ATTR_PORT_PCI_VF_NUMBER: u16 = 128;
pub const DEVLINK_ATTR_PORT_FUNCTION: u16 = 145;
pub const DEVLINK_ATTR_PORT_EXTERNAL: u16 = 149;
pub const DEVLINK_ATTR_PORT_CONTROLLER_NUMBER: u16 = 150;
pub const DEVLINK_ATTR_PORT_PCI_SF_NUMBER: u16 = 164;

pub const DEVLINK_ESWITCH_MODE_LEGACY: u16 = 0;
pub const DEVLINK_ESWITCH_MODE_SWITCHDEV: u16 = 1;
pub const DEVLINK_ESWITCH_MODE_SWITCHDEV_INACTIVE: u16 = 2;

pub const DEVLINK_ESWITCH_INLINE_MODE_NONE: u8 = 0;
pub const DEVLINK_ESWITCH_INLINE_MODE_LINK: u8 = 1;
pub const DEVLINK_ESWITCH_INLINE_MODE_NETWORK: u8 = 2;
pub const DEVLINK_ESWITCH_INLINE_MODE_TRANSPORT: u8 = 3;

pub const DEVLINK_ESWITCH_ENCAP_MODE_NONE: u8 = 0;
pub const DEVLINK_ESWITCH_ENCAP_MODE_BASIC: u8 = 1;

pub const DEVLINK_PORT_FLAVOUR_PHYSICAL: u16 = 0;
pub const DEVLINK_PORT_FLAVOUR_CPU: u16 = 1;
pub const DEVLINK_PORT_FLAVOUR_DSA: u16 = 2;
pub const DEVLINK_PORT_FLAVOUR_PCI_PF: u16 = 3;
pub const DEVLINK_PORT_FLAVOUR_PCI_VF: u16 = 4;
pub const DEVLINK_PORT_FLAVOUR_VIRTUAL: u16 = 5;
pub const DEVLINK_PORT_FLAVOUR_UNUSED: u16 = 6;
pub const DEVLINK_PORT_FLAVOUR_PCI_SF: u16 = 7;

pub const DEVLINK_PORT_TYPE_NOTSET: u16 = 0;
pub const DEVLINK_PORT_TYPE_AUTO: u16 = 1;
pub const DEVLINK_PORT_TYPE_ETH: u16 = 2;
pub const DEVLINK_PORT_TYPE_IB: u16 = 3;

pub const DEVLINK_PORT_FUNCTION_ATTR_HW_ADDR: u16 = 1;
pub const DEVLINK_PORT_FN_ATTR_STATE: u16 = 2;
pub const DEVLINK_PORT_FN_ATTR_OPSTATE: u16 = 3;
pub const DEVLINK_PORT_FN_ATTR_CAPS: u16 = 4;

pub const DEVLINK_PORT_FN_STATE_INACTIVE: u8 = 0;
pub const DEVLINK_PORT_FN_STATE_ACTIVE: u8 = 1;

pub const DEVLINK_PORT_FN_OPSTATE_DETACHED: u8 = 0;
pub const DEVLINK_PORT_FN_OPSTATE_ATTACHED: u8 = 1;

// Capability bits of a port function, as used in DevlinkPortFnCaps.
pub const DEVLINK_PORT_FN_CAP_ROCE: u32 = 1 << 0;
pub const DEVLINK_PORT_FN_CAP_MIGRATABLE: u32 = 1 << 1;
pub const DEVLINK_PORT_FN_CAP_IPSEC_CRYPTO: u32 = 1 << 2;
pub const DEVLINK_PORT_FN_CAP_IPSEC_PACKET: u32 = 1 << 3;

pub const DEVLINK_RESOURCE_UNIT_ENTRY: u8 = 0;

// Parameter types. The values are those of enum devlink_var_attr_type.
pub const DEVLINK_PARAM_TYPE_U8: u8 = 1;
pub const DEVLINK_PARAM_TYPE_U16: u8 = 2;
pub const DEVLINK_PARAM_TYPE_U32: u8 = 3;
pub const DEVLINK_PARAM_TYPE_U64: u8 = 4;
pub const DEVLINK_PARAM_TYPE_STRING: u8 = 5;
pub const DEVLINK_PARAM_TYPE_BOOL: u8 = 6;

pub const DEVLINK_PARAM_CMODE_RUNTIME: u8 = 0;
pub const DEVLINK_PARAM_CMODE_DRIVERINIT: u8 = 1;
pub const DEVLINK_PARAM_CMODE_PERMANENT: u8 = 2;

// Longest bus, device or parameter name this library handles.
pub const max_name_len: usize = 127;
// Longest hardware address of a port function (MAX_ADDR_LEN).
pub const max_hw_addr_len: usize = 32;
// Values kept per parameter, one per configuration mode; any beyond this are
// dropped when parsing.
pub const max_param_values: usize = 8;
// Deepest resource nesting accepted from the kernel.
pub const max_resource_depth: usize = 32;

const IFNAMSIZ: usize = 16;
const IB_DEVICE_NAME_MAX: usize = 64;

const EPERM: u32 = 1;
const ENOENT: u32 = 2;
const ENODEV: u32 = 19;
const EOPNOTSUPP: u32 = 95;

// devlinkFamilyId resolves the id of the "devlink" generic netlink family on
// a NETLINK_GENERIC socket. The id is stable while the kernel runs, so resolve
// it once and pass it to the operations below.
pub fn devlinkFamilyId(sock: *nl.NetlinkSocket) DevlinkError!u16 {
    const family = try genl.genlFamilyGet(sock, DEVLINK_GENL_NAME);
    return family.id;
}

// Run a request and translate the errno values devlink commonly answers with.
fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest, allocator: std.mem.Allocator) DevlinkError![][]u8 {
    return req.executeAlloc(sock, allocator) catch |err| switch (err) {
        error.NetlinkError => switch (sock.last_errno) {
            EOPNOTSUPP => error.NotSupported,
            ENODEV => error.NoDevice,
            ENOENT => error.NotFound,
            EPERM => error.PermissionDenied,
            else => error.NetlinkError,
        },
        else => |e| e,
    };
}

// Run a request that changes something and answers with a bare acknowledgement.
fn executeAck(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) DevlinkError!void {
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, req, allocator);
    freeMsgs(allocator, msgs);
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// Walks attributes like nl.AttrIterator, but reports bytes that do not form a
// whole attribute instead of stopping quietly.
const Attrs = struct {
    iter: nl.AttrIterator,

    fn init(data: []const u8) Attrs {
        return .{ .iter = nl.parseAttrs(data) };
    }

    fn next(self: *Attrs) error{InvalidMessage}!?nl.ParsedAttr {
        if (self.iter.next()) |attr| return attr;
        if (self.iter.offset < self.iter.data.len) return error.InvalidMessage;
        return null;
    }
};

// The attributes of a reply payload, after its genlmsghdr.
fn replyAttrs(data: []const u8) error{InvalidMessage}!Attrs {
    if (data.len < genl.GENL_HDRLEN) return error.InvalidMessage;
    return Attrs.init(data[genl.GENL_HDRLEN..]);
}

fn readU8(data: []const u8) error{InvalidMessage}!u8 {
    if (data.len != 1) return error.InvalidMessage;
    return data[0];
}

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

// The text of a string attribute, without its terminator.
fn stringOf(data: []const u8) []const u8 {
    return std.mem.sliceTo(data, 0);
}

// Copy a string attribute into an inline buffer, keeping room for a
// terminator. Text that does not fit is an error rather than being cut, since
// a shortened name would no longer identify its object.
fn copyString(dst: []u8, src: []const u8) error{InvalidMessage}!u8 {
    const text = stringOf(src);
    if (text.len >= dst.len) return error.InvalidMessage;
    @memset(dst, 0);
    @memcpy(dst[0..text.len], text);
    return @intCast(text.len);
}

fn checkName(name: []const u8) error{ NameTooLong, InvalidName }!void {
    if (name.len == 0) return error.InvalidName;
    if (name.len > max_name_len) return error.NameTooLong;
    if (std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidName;
}

// What building a request addressed to a device can fail with.
pub const RequestError = error{ NameTooLong, InvalidName, RequestTooLarge };

// Start a devlink request addressed to one device: genlmsghdr, bus name and
// device name.
fn newRequest(family_id: u16, cmd: u8, flags: u16, bus: []const u8, device: []const u8) RequestError!nl.NetlinkRequest {
    try checkName(bus);
    try checkName(device);
    var req = genl.genlRequest(family_id, cmd, DEVLINK_GENL_VERSION, flags);
    const w = genl.AttrWriter.init(&req);
    try w.putString(DEVLINK_ATTR_BUS_NAME, bus);
    try w.putString(DEVLINK_ATTR_DEV_NAME, device);
    return req;
}

// Start a request addressed to one port of a device.
fn newPortRequest(family_id: u16, cmd: u8, flags: u16, bus: []const u8, device: []const u8, port_index: u32) RequestError!nl.NetlinkRequest {
    var req = try newRequest(family_id, cmd, flags, bus, device);
    try genl.AttrWriter.init(&req).put(DEVLINK_ATTR_PORT_INDEX, &nl.uint32Attr(port_index));
    return req;
}

// Whether a reply payload (genlmsghdr followed by attributes) is about the
// device `bus`/`device`.
pub fn msgIsForDevice(data: []const u8, bus: []const u8, device: []const u8) error{InvalidMessage}!bool {
    var bus_ok = false;
    var device_ok = false;
    var attrs = try replyAttrs(data);
    while (try attrs.next()) |attr| {
        switch (attr.type_) {
            DEVLINK_ATTR_BUS_NAME => bus_ok = std.mem.eql(u8, stringOf(attr.data), bus),
            DEVLINK_ATTR_DEV_NAME => device_ok = std.mem.eql(u8, stringOf(attr.data), device),
            else => {},
        }
    }
    return bus_ok and device_ok;
}

// -----------------------------------------------------------------------------
// Devices and their eswitch
// -----------------------------------------------------------------------------

pub const DevlinkEswitchMode = enum(u16) {
    legacy = DEVLINK_ESWITCH_MODE_LEGACY,
    switchdev = DEVLINK_ESWITCH_MODE_SWITCHDEV,
    switchdev_inactive = DEVLINK_ESWITCH_MODE_SWITCHDEV_INACTIVE,
    _,

    // The name `devlink dev eswitch` uses, or "unknown".
    pub fn name(self: DevlinkEswitchMode) []const u8 {
        return switch (self) {
            .legacy => "legacy",
            .switchdev => "switchdev",
            .switchdev_inactive => "switchdev_inactive",
            _ => "unknown",
        };
    }

    // The mode called `text`, or null.
    pub fn fromName(text: []const u8) ?DevlinkEswitchMode {
        for ([_]DevlinkEswitchMode{ .legacy, .switchdev, .switchdev_inactive }) |mode| {
            if (std.mem.eql(u8, mode.name(), text)) return mode;
        }
        return null;
    }
};

pub const DevlinkEswitchInlineMode = enum(u8) {
    none = DEVLINK_ESWITCH_INLINE_MODE_NONE,
    link = DEVLINK_ESWITCH_INLINE_MODE_LINK,
    network = DEVLINK_ESWITCH_INLINE_MODE_NETWORK,
    transport = DEVLINK_ESWITCH_INLINE_MODE_TRANSPORT,
    _,

    pub fn name(self: DevlinkEswitchInlineMode) []const u8 {
        return switch (self) {
            .none => "none",
            .link => "link",
            .network => "network",
            .transport => "transport",
            _ => "unknown",
        };
    }
};

pub const DevlinkEswitchEncapMode = enum(u8) {
    none = DEVLINK_ESWITCH_ENCAP_MODE_NONE,
    basic = DEVLINK_ESWITCH_ENCAP_MODE_BASIC,
    _,

    pub fn name(self: DevlinkEswitchEncapMode) []const u8 {
        return switch (self) {
            .none => "disable",
            .basic => "enable",
            _ => "unknown",
        };
    }
};

// The eswitch attributes of a device. A field the device did not report is
// null.
pub const DevlinkEswitchAttrs = struct {
    mode: ?DevlinkEswitchMode = null,
    inline_mode: ?DevlinkEswitchInlineMode = null,
    encap_mode: ?DevlinkEswitchEncapMode = null,
};

// A partial eswitch update. Null fields are left unchanged.
pub const DevlinkEswitchConfig = struct {
    mode: ?DevlinkEswitchMode = null,
    inline_mode: ?DevlinkEswitchInlineMode = null,
    encap_mode: ?DevlinkEswitchEncapMode = null,
};

// A devlink device. Everything is stored inline, so the value owns no memory.
pub const DevlinkDevice = struct {
    bus_name: [max_name_len + 1]u8 = @splat(0),
    bus_name_len: u8 = 0,
    device_name: [max_name_len + 1]u8 = @splat(0),
    device_name_len: u8 = 0,
    eswitch: DevlinkEswitchAttrs = .{},

    pub fn getBusName(self: *const DevlinkDevice) []const u8 {
        return self.bus_name[0..self.bus_name_len];
    }

    pub fn getDeviceName(self: *const DevlinkDevice) []const u8 {
        return self.device_name[0..self.device_name_len];
    }
};

// devlinkGetDeviceList returns every devlink device together with its eswitch
// attributes. The caller frees the returned slice.
// Equivalent to: `devlink dev show`
pub fn devlinkGetDeviceList(sock: *nl.NetlinkSocket, family_id: u16, allocator: std.mem.Allocator) DevlinkError![]DevlinkDevice {
    var req = buildDeviceListRequest(family_id);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    const devices = try allocator.alloc(DevlinkDevice, msgs.len);
    errdefer allocator.free(devices);
    for (devices, msgs) |*dev, data| dev.* = try parseDeviceMsg(data);
    for (devices) |*dev| try fillEswitch(sock, family_id, dev);
    return devices;
}

// devlinkGetDeviceByName returns one devlink device together with its eswitch
// attributes.
// Equivalent to: `devlink dev show $bus/$device`
pub fn devlinkGetDeviceByName(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8) DevlinkError!DevlinkDevice {
    const allocator = std.heap.page_allocator;
    var req = try buildDeviceGetRequest(family_id, bus, device);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;

    var dev = try parseDeviceMsg(msgs[0]);
    try fillEswitch(sock, family_id, &dev);
    return dev;
}

// Add the eswitch attributes to a device. Many devices have no eswitch and
// reading one needs privileges, so a refusal from the kernel leaves the
// attributes unset instead of failing the lookup.
fn fillEswitch(sock: *nl.NetlinkSocket, family_id: u16, dev: *DevlinkDevice) DevlinkError!void {
    dev.eswitch = devlinkGetEswitch(sock, family_id, dev.getBusName(), dev.getDeviceName()) catch |err| switch (err) {
        error.NetlinkError,
        error.NotSupported,
        error.NoDevice,
        error.NotFound,
        error.PermissionDenied,
        error.InvalidMessage,
        => return,
        else => |e| return e,
    };
}

// devlinkGetEswitch returns the eswitch attributes of a device.
// Equivalent to: `devlink dev eswitch show $bus/$device`
pub fn devlinkGetEswitch(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8) DevlinkError!DevlinkEswitchAttrs {
    const allocator = std.heap.page_allocator;
    var req = try buildEswitchGetRequest(family_id, bus, device);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseEswitchMsg(msgs[0]);
}

// devlinkSetEswitch applies a partial eswitch update to a device.
// Equivalent to: `devlink dev eswitch set $bus/$device [mode M] [inline-mode I] [encap-mode E]`
pub fn devlinkSetEswitch(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, config: DevlinkEswitchConfig) DevlinkError!void {
    var req = try buildEswitchSetRequest(family_id, bus, device, config);
    return executeAck(sock, &req);
}

// devlinkSetEswitchMode sets the eswitch mode of a device.
// Equivalent to: `devlink dev eswitch set $bus/$device mode legacy|switchdev`
pub fn devlinkSetEswitchMode(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, mode: DevlinkEswitchMode) DevlinkError!void {
    return devlinkSetEswitch(sock, family_id, bus, device, .{ .mode = mode });
}

// devlinkSetEswitchInlineMode sets how much of each packet a device inlines.
// Equivalent to: `devlink dev eswitch set $bus/$device inline-mode none|link|network|transport`
pub fn devlinkSetEswitchInlineMode(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, mode: DevlinkEswitchInlineMode) DevlinkError!void {
    return devlinkSetEswitch(sock, family_id, bus, device, .{ .inline_mode = mode });
}

// devlinkSetEswitchEncapMode turns encapsulation offload of a device on or off.
// Equivalent to: `devlink dev eswitch set $bus/$device encap-mode none|basic`
pub fn devlinkSetEswitchEncapMode(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, mode: DevlinkEswitchEncapMode) DevlinkError!void {
    return devlinkSetEswitch(sock, family_id, bus, device, .{ .encap_mode = mode });
}

// Build the DEVLINK_CMD_GET dump request.
pub fn buildDeviceListRequest(family_id: u16) nl.NetlinkRequest {
    return genl.genlRequest(family_id, DEVLINK_CMD_GET, DEVLINK_GENL_VERSION, nl.NLM_F_DUMP);
}

// Build the DEVLINK_CMD_GET request for one device.
pub fn buildDeviceGetRequest(family_id: u16, bus: []const u8, device: []const u8) RequestError!nl.NetlinkRequest {
    return newRequest(family_id, DEVLINK_CMD_GET, 0, bus, device);
}

pub fn buildEswitchGetRequest(family_id: u16, bus: []const u8, device: []const u8) RequestError!nl.NetlinkRequest {
    return newRequest(family_id, DEVLINK_CMD_ESWITCH_GET, 0, bus, device);
}

// Build a DEVLINK_CMD_ESWITCH_SET request carrying the non-null fields of
// `config`: the mode as a u16, the inline and encapsulation modes as u8.
pub fn buildEswitchSetRequest(
    family_id: u16,
    bus: []const u8,
    device: []const u8,
    config: DevlinkEswitchConfig,
) (RequestError || error{InvalidConfig})!nl.NetlinkRequest {
    var req = try newRequest(family_id, DEVLINK_CMD_ESWITCH_SET, nl.NLM_F_ACK, bus, device);
    if (config.mode == null and config.inline_mode == null and config.encap_mode == null) return error.InvalidConfig;

    const w = genl.AttrWriter.init(&req);
    if (config.mode) |v| try w.put(DEVLINK_ATTR_ESWITCH_MODE, &nl.uint16Attr(@backingInt(v)));
    if (config.inline_mode) |v| try w.put(DEVLINK_ATTR_ESWITCH_INLINE_MODE, &nl.uint8Attr(@backingInt(v)));
    if (config.encap_mode) |v| try w.put(DEVLINK_ATTR_ESWITCH_ENCAP_MODE, &nl.uint8Attr(@backingInt(v)));
    return req;
}

// Decode a DEVLINK_CMD_NEW payload (genlmsghdr followed by attributes).
// Eswitch attributes are taken too when the message carries them.
pub fn parseDeviceMsg(data: []const u8) error{InvalidMessage}!DevlinkDevice {
    var dev = DevlinkDevice{};
    var attrs = try replyAttrs(data);
    while (try attrs.next()) |attr| {
        switch (attr.type_) {
            DEVLINK_ATTR_BUS_NAME => dev.bus_name_len = try copyString(&dev.bus_name, attr.data),
            DEVLINK_ATTR_DEV_NAME => dev.device_name_len = try copyString(&dev.device_name, attr.data),
            else => try parseEswitchAttr(&dev.eswitch, attr),
        }
    }
    if (dev.bus_name_len == 0 or dev.device_name_len == 0) return error.InvalidMessage;
    return dev;
}

// Decode a DEVLINK_CMD_ESWITCH_GET reply payload.
pub fn parseEswitchMsg(data: []const u8) error{InvalidMessage}!DevlinkEswitchAttrs {
    var eswitch = DevlinkEswitchAttrs{};
    var attrs = try replyAttrs(data);
    while (try attrs.next()) |attr| try parseEswitchAttr(&eswitch, attr);
    return eswitch;
}

fn parseEswitchAttr(eswitch: *DevlinkEswitchAttrs, attr: nl.ParsedAttr) error{InvalidMessage}!void {
    switch (attr.type_) {
        DEVLINK_ATTR_ESWITCH_MODE => eswitch.mode = @fromBackingInt(try readU16(attr.data)),
        DEVLINK_ATTR_ESWITCH_INLINE_MODE => eswitch.inline_mode = @fromBackingInt(try readU8(attr.data)),
        DEVLINK_ATTR_ESWITCH_ENCAP_MODE => eswitch.encap_mode = @fromBackingInt(try readU8(attr.data)),
        else => {},
    }
}

// -----------------------------------------------------------------------------
// Ports
// -----------------------------------------------------------------------------

// The capabilities of a port function as a bitfield of DEVLINK_PORT_FN_CAP_*:
// `selector` names the bits that are meaningful, `value` gives their state.
pub const DevlinkPortFnCaps = struct {
    value: u32 = 0,
    selector: u32 = 0,

    // Whether the capability bit `cap` is reported and enabled.
    pub fn enabled(self: DevlinkPortFnCaps, cap: u32) bool {
        return self.selector & self.value & cap != 0;
    }
};

// The function behind a port, for example a virtual or sub-function.
pub const DevlinkPortFn = struct {
    hw_addr: [max_hw_addr_len]u8 = @splat(0),
    hw_addr_len: u8 = 0,
    // DEVLINK_PORT_FN_STATE_*
    state: u8 = 0,
    // DEVLINK_PORT_FN_OPSTATE_*
    op_state: u8 = 0,
    // Null when the device does not report capabilities.
    caps: ?DevlinkPortFnCaps = null,

    pub fn getHwAddr(self: *const DevlinkPortFn) []const u8 {
        return self.hw_addr[0..self.hw_addr_len];
    }
};

// The function attributes to change. Null fields are left unchanged.
pub const DevlinkPortFnSetAttrs = struct {
    hw_addr: ?[]const u8 = null,
    // DEVLINK_PORT_FN_STATE_*
    state: ?u8 = null,
    // The capabilities named by `selector` are set to their bit in `value`.
    caps: ?DevlinkPortFnCaps = null,
};

// A devlink port. Everything is stored inline, so the value owns no memory.
pub const DevlinkPort = struct {
    bus_name: [max_name_len + 1]u8 = @splat(0),
    bus_name_len: u8 = 0,
    device_name: [max_name_len + 1]u8 = @splat(0),
    device_name_len: u8 = 0,
    port_index: u32 = 0,
    // DEVLINK_PORT_TYPE_*
    port_type: u16 = 0,
    netdev_name: [IFNAMSIZ]u8 = @splat(0),
    netdev_name_len: u8 = 0,
    netdev_ifindex: u32 = 0,
    rdma_device_name: [IB_DEVICE_NAME_MAX]u8 = @splat(0),
    rdma_device_name_len: u8 = 0,
    // DEVLINK_PORT_FLAVOUR_*
    port_flavour: u16 = 0,
    // The remaining fields are null when the kernel did not report them.
    function: ?DevlinkPortFn = null,
    port_number: ?u32 = null,
    pf_number: ?u16 = null,
    vf_number: ?u16 = null,
    sf_number: ?u32 = null,
    controller_number: ?u32 = null,
    external: ?bool = null,

    pub fn getBusName(self: *const DevlinkPort) []const u8 {
        return self.bus_name[0..self.bus_name_len];
    }

    pub fn getDeviceName(self: *const DevlinkPort) []const u8 {
        return self.device_name[0..self.device_name_len];
    }

    pub fn getNetdevName(self: *const DevlinkPort) []const u8 {
        return self.netdev_name[0..self.netdev_name_len];
    }

    pub fn getRdmaDeviceName(self: *const DevlinkPort) []const u8 {
        return self.rdma_device_name[0..self.rdma_device_name_len];
    }
};

// What to create with devlinkPortAdd. Null fields are left to the device.
pub const DevlinkPortAddAttrs = struct {
    // The PCI physical function the port belongs to.
    pf_number: u16 = 0,
    // Sent only for the DEVLINK_PORT_FLAVOUR_PCI_SF flavour.
    sf_number: ?u32 = null,
    port_index: ?u32 = null,
    controller: ?u32 = null,
};

// devlinkGetAllPortList returns the ports of every devlink device. The caller
// frees the returned slice.
// Equivalent to: `devlink port show`
pub fn devlinkGetAllPortList(sock: *nl.NetlinkSocket, family_id: u16, allocator: std.mem.Allocator) DevlinkError![]DevlinkPort {
    var req = buildPortListRequest(family_id);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    const ports = try allocator.alloc(DevlinkPort, msgs.len);
    errdefer allocator.free(ports);
    for (ports, msgs) |*port, data| port.* = try parsePortMsg(data);
    return ports;
}

// devlinkGetPortByIndex returns one port of a device.
// Equivalent to: `devlink port show $bus/$device/$port_index`
pub fn devlinkGetPortByIndex(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, port_index: u32) DevlinkError!DevlinkPort {
    var req = try buildPortGetRequest(family_id, bus, device, port_index);
    return executePort(sock, &req);
}

// devlinkPortAdd creates a port of the given flavour (DEVLINK_PORT_FLAVOUR_*)
// and returns it.
// Equivalent to: `devlink port add $bus/$device flavour $flavour pfnum $pf [sfnum $sf] [controller $c]`
pub fn devlinkPortAdd(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, flavour: u16, attrs: DevlinkPortAddAttrs) DevlinkError!DevlinkPort {
    var req = try buildPortAddRequest(family_id, bus, device, flavour, attrs);
    return executePort(sock, &req);
}

fn executePort(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) DevlinkError!DevlinkPort {
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parsePortMsg(msgs[0]);
}

// devlinkPortDel deletes a port created with devlinkPortAdd.
// Equivalent to: `devlink port del $bus/$device/$port_index`
pub fn devlinkPortDel(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, port_index: u32) DevlinkError!void {
    var req = try buildPortDelRequest(family_id, bus, device, port_index);
    return executeAck(sock, &req);
}

// devlinkPortFnSet changes attributes of the function behind a port.
// Equivalent to: `devlink port function set $bus/$device/$port_index [hw_addr A] [state S] [roce R] ...`
pub fn devlinkPortFnSet(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, port_index: u32, attrs: DevlinkPortFnSetAttrs) DevlinkError!void {
    var req = try buildPortFnSetRequest(family_id, bus, device, port_index, attrs);
    return executeAck(sock, &req);
}

// devlinkSplitPort splits a port into `count` ports.
// Equivalent to: `devlink port split $bus/$device/$port_index count $count`
pub fn devlinkSplitPort(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, port_index: u32, count: u32) DevlinkError!void {
    var req = try buildPortSplitRequest(family_id, bus, device, port_index, count);
    return executeAck(sock, &req);
}

// devlinkUnsplitPort undoes devlinkSplitPort.
// Equivalent to: `devlink port unsplit $bus/$device/$port_index`
pub fn devlinkUnsplitPort(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, port_index: u32) DevlinkError!void {
    var req = try buildPortUnsplitRequest(family_id, bus, device, port_index);
    return executeAck(sock, &req);
}

// Build the DEVLINK_CMD_PORT_GET dump request.
pub fn buildPortListRequest(family_id: u16) nl.NetlinkRequest {
    return genl.genlRequest(family_id, DEVLINK_CMD_PORT_GET, DEVLINK_GENL_VERSION, nl.NLM_F_DUMP);
}

pub fn buildPortGetRequest(family_id: u16, bus: []const u8, device: []const u8, port_index: u32) RequestError!nl.NetlinkRequest {
    return newPortRequest(family_id, DEVLINK_CMD_PORT_GET, 0, bus, device, port_index);
}

// Build a DEVLINK_CMD_PORT_NEW request. The kernel answers with the new port
// and, because the request asks for it, an acknowledgement; the latter keeps a
// kernel that sends no port from leaving the caller waiting.
pub fn buildPortAddRequest(
    family_id: u16,
    bus: []const u8,
    device: []const u8,
    flavour: u16,
    attrs: DevlinkPortAddAttrs,
) RequestError!nl.NetlinkRequest {
    var req = try newRequest(family_id, DEVLINK_CMD_PORT_NEW, nl.NLM_F_ACK, bus, device);
    const w = genl.AttrWriter.init(&req);
    try w.put(DEVLINK_ATTR_PORT_FLAVOUR, &nl.uint16Attr(flavour));
    try w.put(DEVLINK_ATTR_PORT_PCI_PF_NUMBER, &nl.uint16Attr(attrs.pf_number));
    if (flavour == DEVLINK_PORT_FLAVOUR_PCI_SF) {
        if (attrs.sf_number) |v| try w.put(DEVLINK_ATTR_PORT_PCI_SF_NUMBER, &nl.uint32Attr(v));
    }
    if (attrs.port_index) |v| try w.put(DEVLINK_ATTR_PORT_INDEX, &nl.uint32Attr(v));
    if (attrs.controller) |v| try w.put(DEVLINK_ATTR_PORT_CONTROLLER_NUMBER, &nl.uint32Attr(v));
    return req;
}

pub fn buildPortDelRequest(family_id: u16, bus: []const u8, device: []const u8, port_index: u32) RequestError!nl.NetlinkRequest {
    return newPortRequest(family_id, DEVLINK_CMD_PORT_DEL, nl.NLM_F_ACK, bus, device, port_index);
}

// Build a DEVLINK_CMD_PORT_SET request whose nested function attribute holds
// the non-null fields of `attrs`. Capabilities travel as a bitfield32: value,
// then selector.
pub fn buildPortFnSetRequest(
    family_id: u16,
    bus: []const u8,
    device: []const u8,
    port_index: u32,
    attrs: DevlinkPortFnSetAttrs,
) (RequestError || error{InvalidConfig})!nl.NetlinkRequest {
    var req = try newPortRequest(family_id, DEVLINK_CMD_PORT_SET, nl.NLM_F_ACK, bus, device, port_index);
    if (attrs.hw_addr == null and attrs.state == null and attrs.caps == null) return error.InvalidConfig;

    const w = genl.AttrWriter.init(&req);
    const function = try w.begin(DEVLINK_ATTR_PORT_FUNCTION | nl.NLA_F_NESTED);
    if (attrs.hw_addr) |v| try w.put(DEVLINK_PORT_FUNCTION_ATTR_HW_ADDR, v);
    if (attrs.state) |v| try w.put(DEVLINK_PORT_FN_ATTR_STATE, &nl.uint8Attr(v));
    if (attrs.caps) |v| {
        var bits: [8]u8 = undefined;
        bits[0..4].* = nl.uint32Attr(v.value);
        bits[4..8].* = nl.uint32Attr(v.selector);
        try w.put(DEVLINK_PORT_FN_ATTR_CAPS, &bits);
    }
    try w.end(function);
    return req;
}

pub fn buildPortSplitRequest(family_id: u16, bus: []const u8, device: []const u8, port_index: u32, count: u32) RequestError!nl.NetlinkRequest {
    var req = try newPortRequest(family_id, DEVLINK_CMD_PORT_SPLIT, nl.NLM_F_ACK, bus, device, port_index);
    try genl.AttrWriter.init(&req).put(DEVLINK_ATTR_PORT_SPLIT_COUNT, &nl.uint32Attr(count));
    return req;
}

pub fn buildPortUnsplitRequest(family_id: u16, bus: []const u8, device: []const u8, port_index: u32) RequestError!nl.NetlinkRequest {
    return newPortRequest(family_id, DEVLINK_CMD_PORT_UNSPLIT, nl.NLM_F_ACK, bus, device, port_index);
}

// Decode a DEVLINK_CMD_PORT_NEW payload (genlmsghdr followed by attributes).
pub fn parsePortMsg(data: []const u8) error{InvalidMessage}!DevlinkPort {
    var port = DevlinkPort{};
    var attrs = try replyAttrs(data);
    while (try attrs.next()) |attr| {
        switch (attr.type_) {
            DEVLINK_ATTR_BUS_NAME => port.bus_name_len = try copyString(&port.bus_name, attr.data),
            DEVLINK_ATTR_DEV_NAME => port.device_name_len = try copyString(&port.device_name, attr.data),
            DEVLINK_ATTR_PORT_INDEX => port.port_index = try readU32(attr.data),
            DEVLINK_ATTR_PORT_TYPE => port.port_type = try readU16(attr.data),
            DEVLINK_ATTR_PORT_NETDEV_NAME => port.netdev_name_len = try copyString(&port.netdev_name, attr.data),
            DEVLINK_ATTR_PORT_NETDEV_IFINDEX => port.netdev_ifindex = try readU32(attr.data),
            DEVLINK_ATTR_PORT_IBDEV_NAME => port.rdma_device_name_len = try copyString(&port.rdma_device_name, attr.data),
            DEVLINK_ATTR_PORT_FLAVOUR => port.port_flavour = try readU16(attr.data),
            DEVLINK_ATTR_PORT_FUNCTION => port.function = try parsePortFn(attr.data),
            DEVLINK_ATTR_PORT_NUMBER => port.port_number = try readU32(attr.data),
            DEVLINK_ATTR_PORT_PCI_PF_NUMBER => port.pf_number = try readU16(attr.data),
            DEVLINK_ATTR_PORT_PCI_VF_NUMBER => port.vf_number = try readU16(attr.data),
            DEVLINK_ATTR_PORT_PCI_SF_NUMBER => port.sf_number = try readU32(attr.data),
            DEVLINK_ATTR_PORT_CONTROLLER_NUMBER => port.controller_number = try readU32(attr.data),
            DEVLINK_ATTR_PORT_EXTERNAL => port.external = try readU8(attr.data) != 0,
            else => {},
        }
    }
    return port;
}

fn parsePortFn(data: []const u8) error{InvalidMessage}!DevlinkPortFn {
    var function = DevlinkPortFn{};
    var attrs = Attrs.init(data);
    while (try attrs.next()) |attr| {
        switch (attr.type_) {
            DEVLINK_PORT_FUNCTION_ATTR_HW_ADDR => {
                if (attr.data.len > max_hw_addr_len) return error.InvalidMessage;
                function.hw_addr = @splat(0);
                @memcpy(function.hw_addr[0..attr.data.len], attr.data);
                function.hw_addr_len = @intCast(attr.data.len);
            },
            DEVLINK_PORT_FN_ATTR_STATE => function.state = try readU8(attr.data),
            DEVLINK_PORT_FN_ATTR_OPSTATE => function.op_state = try readU8(attr.data),
            DEVLINK_PORT_FN_ATTR_CAPS => {
                if (attr.data.len != 8) return error.InvalidMessage;
                function.caps = .{
                    .value = nl.readUint32(attr.data[0..4]),
                    .selector = nl.readUint32(attr.data[4..8]),
                };
            },
            else => {},
        }
    }
    return function;
}

// -----------------------------------------------------------------------------
// Device information
// -----------------------------------------------------------------------------

// Where an information entry comes from.
pub const DevlinkInfoKind = enum {
    // The driver name, under the key "driver".
    driver,
    // The serial number, under the key "serialNumber".
    serial_number,
    // A version that cannot change, for example of the board.
    fixed,
    // A version of what is running.
    running,
    // A version of what is stored and runs after the next reset.
    stored,
};

pub const DevlinkInfoEntry = struct {
    kind: DevlinkInfoKind,
    key: []const u8,
    value: []const u8,
};

// The information a device reports, as key and value pairs in the order the
// kernel sent them. Owns its memory; release with `deinit`.
pub const DevlinkInfoMap = struct {
    entries: []DevlinkInfoEntry,
    // Backs the keys and values of `entries`.
    text: []u8,

    pub fn deinit(self: *DevlinkInfoMap, allocator: std.mem.Allocator) void {
        allocator.free(self.entries);
        allocator.free(self.text);
        self.entries = &.{};
        self.text = &.{};
    }

    // The value stored under `key`, or null. A version reported both as
    // running and as stored yields the entry sent last; use `getKind` to tell
    // them apart.
    pub fn get(self: *const DevlinkInfoMap, key: []const u8) ?[]const u8 {
        var i = self.entries.len;
        while (i > 0) {
            i -= 1;
            if (std.mem.eql(u8, self.entries[i].key, key)) return self.entries[i].value;
        }
        return null;
    }

    // The value of the given kind stored under `key`, or null.
    pub fn getKind(self: *const DevlinkInfoMap, kind: DevlinkInfoKind, key: []const u8) ?[]const u8 {
        var i = self.entries.len;
        while (i > 0) {
            i -= 1;
            const entry = self.entries[i];
            if (entry.kind == kind and std.mem.eql(u8, entry.key, key)) return entry.value;
        }
        return null;
    }
};

// The well-known information fields of a device; a field the device did not
// report is empty. Owns `map`, which backs every field and holds whatever
// else the device reported; release with `deinit`.
pub const DevlinkDeviceInfo = struct {
    driver: []const u8 = "",
    serial_number: []const u8 = "",
    board_id: []const u8 = "",
    fw_app: []const u8 = "",
    fw_app_bundle_id: []const u8 = "",
    fw_app_name: []const u8 = "",
    fw_bundle_id: []const u8 = "",
    fw_mgmt: []const u8 = "",
    fw_mgmt_api: []const u8 = "",
    fw_mgmt_build: []const u8 = "",
    fw_netlist: []const u8 = "",
    fw_netlist_build: []const u8 = "",
    fw_psid_api: []const u8 = "",
    fw_undi: []const u8 = "",
    map: DevlinkInfoMap,

    // Pick the well-known fields out of `map`, taking ownership of it.
    pub fn fromMap(map: DevlinkInfoMap) DevlinkDeviceInfo {
        var info = DevlinkDeviceInfo{ .map = map };
        const fields = .{
            .{ "driver", "driver" },
            .{ "serial_number", "serialNumber" },
            .{ "board_id", "board.id" },
            .{ "fw_app", "fw.app" },
            .{ "fw_app_bundle_id", "fw.app.bundle_id" },
            .{ "fw_app_name", "fw.app.name" },
            .{ "fw_bundle_id", "fw.bundle_id" },
            .{ "fw_mgmt", "fw.mgmt" },
            .{ "fw_mgmt_api", "fw.mgmt.api" },
            .{ "fw_mgmt_build", "fw.mgmt.build" },
            .{ "fw_netlist", "fw.netlist" },
            .{ "fw_netlist_build", "fw.netlist.build" },
            .{ "fw_psid_api", "fw.psid.api" },
            .{ "fw_undi", "fw.undi" },
        };
        inline for (fields) |field| {
            if (map.get(field[1])) |value| @field(info, field[0]) = value;
        }
        return info;
    }

    pub fn deinit(self: *DevlinkDeviceInfo, allocator: std.mem.Allocator) void {
        self.map.deinit(allocator);
        self.* = .{ .map = self.map };
    }
};

// devlinkGetDeviceInfoByNameAsMap returns everything a device reports about
// itself. The caller owns the result and releases it with `deinit(allocator)`.
// Equivalent to: `devlink dev info $bus/$device`
pub fn devlinkGetDeviceInfoByNameAsMap(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, allocator: std.mem.Allocator) DevlinkError!DevlinkInfoMap {
    var req = try buildInfoGetRequest(family_id, bus, device);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseInfoMsg(allocator, msgs[0]);
}

// devlinkGetDeviceInfoByName returns the well-known information fields of a
// device. The caller owns the result and releases it with `deinit(allocator)`.
// Equivalent to: `devlink dev info $bus/$device`
pub fn devlinkGetDeviceInfoByName(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, allocator: std.mem.Allocator) DevlinkError!DevlinkDeviceInfo {
    const map = try devlinkGetDeviceInfoByNameAsMap(sock, family_id, bus, device, allocator);
    return DevlinkDeviceInfo.fromMap(map);
}

pub fn buildInfoGetRequest(family_id: u16, bus: []const u8, device: []const u8) RequestError!nl.NetlinkRequest {
    return newRequest(family_id, DEVLINK_CMD_INFO_GET, 0, bus, device);
}

// A value as devlink info reports it: cut at the terminator, without
// surrounding white space.
fn infoValue(data: []const u8) []const u8 {
    return std.mem.trim(u8, stringOf(data), " \t\r\n");
}

// Decode a DEVLINK_CMD_INFO_GET reply payload (genlmsghdr followed by
// attributes). A reply carrying no information at all is an error. The caller
// owns the result.
pub fn parseInfoMsg(allocator: std.mem.Allocator, data: []const u8) error{ InvalidMessage, OutOfMemory }!DevlinkInfoMap {
    // Entries that still point into `data`.
    var list: std.ArrayList(DevlinkInfoEntry) = .empty;
    defer list.deinit(allocator);
    var text_len: usize = 0;

    var attrs = try replyAttrs(data);
    while (try attrs.next()) |attr| {
        const entry: DevlinkInfoEntry = switch (attr.type_) {
            DEVLINK_ATTR_INFO_DRIVER_NAME => .{ .kind = .driver, .key = "driver", .value = infoValue(attr.data) },
            DEVLINK_ATTR_INFO_SERIAL_NUMBER => .{ .kind = .serial_number, .key = "serialNumber", .value = infoValue(attr.data) },
            DEVLINK_ATTR_INFO_VERSION_FIXED => try parseInfoVersion(.fixed, attr.data),
            DEVLINK_ATTR_INFO_VERSION_RUNNING => try parseInfoVersion(.running, attr.data),
            DEVLINK_ATTR_INFO_VERSION_STORED => try parseInfoVersion(.stored, attr.data),
            else => continue,
        };
        text_len += entry.key.len + entry.value.len;
        try list.append(allocator, entry);
    }
    if (list.items.len == 0) return error.InvalidMessage;

    const text = try allocator.alloc(u8, text_len);
    errdefer allocator.free(text);
    const entries = try allocator.alloc(DevlinkInfoEntry, list.items.len);

    var used: usize = 0;
    for (entries, list.items) |*dst, src| {
        dst.kind = src.kind;
        inline for (.{ "key", "value" }) |field| {
            const from = @field(src, field);
            @memcpy(text[used..][0..from.len], from);
            @field(dst, field) = text[used..][0..from.len];
            used += from.len;
        }
    }
    return .{ .entries = entries, .text = text };
}

// A version is a nest holding its name and its value.
fn parseInfoVersion(kind: DevlinkInfoKind, data: []const u8) error{InvalidMessage}!DevlinkInfoEntry {
    var key: ?[]const u8 = null;
    var value: ?[]const u8 = null;
    var attrs = Attrs.init(data);
    while (try attrs.next()) |attr| {
        switch (attr.type_) {
            DEVLINK_ATTR_INFO_VERSION_NAME => key = infoValue(attr.data),
            DEVLINK_ATTR_INFO_VERSION_VALUE => value = infoValue(attr.data),
            else => {},
        }
    }
    const k = key orelse return error.InvalidMessage;
    if (k.len == 0) return error.InvalidMessage;
    return .{ .kind = kind, .key = k, .value = value orelse return error.InvalidMessage };
}

// -----------------------------------------------------------------------------
// Resources
// -----------------------------------------------------------------------------

// One resource of a device, for example a table and how full it is.
pub const DevlinkResource = struct {
    name: []const u8 = "",
    id: u64 = 0,
    size: u64 = 0,
    // The size in effect after the next reload; equals `size` unless a change
    // is pending.
    size_new: u64 = 0,
    size_min: u64 = 0,
    size_max: u64 = 0,
    size_granularity: u64 = 0,
    pending_change: bool = false,
    // DEVLINK_RESOURCE_UNIT_*
    unit: u8 = 0,
    size_valid: bool = false,
    // Whether the device reports the occupancy in `occ_size`.
    occ_valid: bool = false,
    occ_size: u64 = 0,
    // The resource this one is part of, or null at the top level.
    parent: ?*const DevlinkResource = null,
    children: []DevlinkResource = &.{},
};

// The resource tree of a device. Owns everything reachable from it; release
// with `deinit`.
pub const DevlinkResources = struct {
    arena: std.heap.ArenaAllocator,
    bus: []const u8 = "",
    device: []const u8 = "",
    // The top-level resources.
    resources: []DevlinkResource = &.{},

    pub fn deinit(self: *DevlinkResources) void {
        self.arena.deinit();
        self.* = undefined;
    }

    // The top-level resource called `name`, or null.
    pub fn find(self: *const DevlinkResources, name: []const u8) ?*const DevlinkResource {
        return findResource(self.resources, name);
    }
};

// The resource called `name` among `resources`, or null.
pub fn findResource(resources: []const DevlinkResource, name: []const u8) ?*const DevlinkResource {
    for (resources) |*resource| {
        if (std.mem.eql(u8, resource.name, name)) return resource;
    }
    return null;
}

// devlinkGetDeviceResources returns the resource tree of a device. The caller
// owns the result and releases it with `deinit()`.
// Equivalent to: `devlink resource show $bus/$device`
pub fn devlinkGetDeviceResources(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, allocator: std.mem.Allocator) DevlinkError!DevlinkResources {
    var req = try buildResourceDumpRequest(family_id, bus, device);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    return parseResourcesMsgs(allocator, msgs);
}

pub fn buildResourceDumpRequest(family_id: u16, bus: []const u8, device: []const u8) RequestError!nl.NetlinkRequest {
    return newRequest(family_id, DEVLINK_CMD_RESOURCE_DUMP, 0, bus, device);
}

// Decode the payloads of a DEVLINK_CMD_RESOURCE_DUMP reply (each a genlmsghdr
// followed by attributes). The kernel spreads a long top-level list over
// several messages, each naming the device again. The caller owns the result.
pub fn parseResourcesMsgs(allocator: std.mem.Allocator, msgs: []const []const u8) error{ InvalidMessage, OutOfMemory }!DevlinkResources {
    if (msgs.len == 0) return error.InvalidMessage;

    var result = DevlinkResources{ .arena = std.heap.ArenaAllocator.init(allocator) };
    errdefer result.arena.deinit();
    const arena = result.arena.allocator();

    // Parents are referred to by address, so the top level is sized before
    // anything is decoded into it.
    var total: usize = 0;
    for (msgs, 0..) |data, i| {
        var bus: ?[]const u8 = null;
        var device: ?[]const u8 = null;
        var list: ?[]const u8 = null;
        var attrs = try replyAttrs(data);
        while (try attrs.next()) |attr| {
            switch (attr.type_) {
                DEVLINK_ATTR_BUS_NAME => bus = stringOf(attr.data),
                DEVLINK_ATTR_DEV_NAME => device = stringOf(attr.data),
                DEVLINK_ATTR_RESOURCE_LIST => {
                    // The decoding pass below walks every list, so each one
                    // has to be counted; the kernel sends one per message.
                    if (list != null) return error.InvalidMessage;
                    list = attr.data;
                },
                else => {},
            }
        }
        const bus_name = bus orelse return error.InvalidMessage;
        const device_name = device orelse return error.InvalidMessage;
        if (i == 0) {
            result.bus = try arena.dupe(u8, bus_name);
            result.device = try arena.dupe(u8, device_name);
        } else if (!std.mem.eql(u8, result.bus, bus_name) or !std.mem.eql(u8, result.device, device_name)) {
            return error.InvalidMessage;
        }
        total += try countAttrs(list orelse return error.InvalidMessage);
    }

    result.resources = try arena.alloc(DevlinkResource, total);
    var filled: usize = 0;
    for (msgs) |data| {
        var attrs = try replyAttrs(data);
        while (try attrs.next()) |attr| {
            if (attr.type_ != DEVLINK_ATTR_RESOURCE_LIST) continue;
            var entries = Attrs.init(attr.data);
            while (try entries.next()) |entry| {
                try parseResource(arena, &result.resources[filled], entry.data, null, 0);
                filled += 1;
            }
        }
    }
    return result;
}

fn countAttrs(data: []const u8) error{InvalidMessage}!usize {
    var n: usize = 0;
    var attrs = Attrs.init(data);
    while (try attrs.next()) |_| n += 1;
    return n;
}

// Decode one resource nest into `out`, which already sits at its final
// address, and its children below it.
fn parseResource(
    arena: std.mem.Allocator,
    out: *DevlinkResource,
    data: []const u8,
    parent: ?*const DevlinkResource,
    depth: usize,
) error{ InvalidMessage, OutOfMemory }!void {
    if (depth == max_resource_depth) return error.InvalidMessage;

    const Seen = packed struct { name: bool = false, id: bool = false, size: bool = false, gran: bool = false, unit: bool = false, min: bool = false, max: bool = false };
    var seen = Seen{};
    var size_new: ?u64 = null;
    var children: ?[]const u8 = null;

    out.* = .{ .parent = parent };
    var attrs = Attrs.init(data);
    while (try attrs.next()) |attr| {
        switch (attr.type_) {
            DEVLINK_ATTR_RESOURCE_NAME => {
                out.name = try arena.dupe(u8, stringOf(attr.data));
                seen.name = true;
            },
            DEVLINK_ATTR_RESOURCE_ID => {
                out.id = try readU64(attr.data);
                seen.id = true;
            },
            DEVLINK_ATTR_RESOURCE_SIZE => {
                out.size = try readU64(attr.data);
                seen.size = true;
            },
            DEVLINK_ATTR_RESOURCE_SIZE_GRAN => {
                out.size_granularity = try readU64(attr.data);
                seen.gran = true;
            },
            DEVLINK_ATTR_RESOURCE_UNIT => {
                out.unit = try readU8(attr.data);
                seen.unit = true;
            },
            DEVLINK_ATTR_RESOURCE_SIZE_MIN => {
                out.size_min = try readU64(attr.data);
                seen.min = true;
            },
            DEVLINK_ATTR_RESOURCE_SIZE_MAX => {
                out.size_max = try readU64(attr.data);
                seen.max = true;
            },
            DEVLINK_ATTR_RESOURCE_OCC => {
                out.occ_size = try readU64(attr.data);
                out.occ_valid = true;
            },
            DEVLINK_ATTR_RESOURCE_SIZE_VALID => out.size_valid = try readU8(attr.data) != 0,
            DEVLINK_ATTR_RESOURCE_SIZE_NEW => size_new = try readU64(attr.data),
            DEVLINK_ATTR_RESOURCE_LIST => children = attr.data,
            else => {},
        }
    }
    // The kernel always sends these.
    if (!(seen.name and seen.id and seen.size and seen.gran and seen.unit and seen.min and seen.max)) return error.InvalidMessage;

    out.size_new = size_new orelse out.size;
    out.pending_change = out.size != out.size_new;

    if (children) |list| {
        out.children = try arena.alloc(DevlinkResource, try countAttrs(list));
        var entries = Attrs.init(list);
        var i: usize = 0;
        while (try entries.next()) |entry| : (i += 1) {
            try parseResource(arena, &out.children[i], entry.data, out, depth + 1);
        }
    }
}

// -----------------------------------------------------------------------------
// Parameters
// -----------------------------------------------------------------------------

// Longest string value of a parameter this library decodes.
pub const max_param_string_len: usize = 127;

pub const DevlinkParamString = struct {
    buf: [max_param_string_len + 1]u8 = @splat(0),
    len: u8 = 0,

    pub fn get(self: *const DevlinkParamString) []const u8 {
        return self.buf[0..self.len];
    }
};

// A parameter value as the kernel reported it; the active field follows the
// parameter's type.
pub const DevlinkParamData = union(enum) {
    u8: u8,
    u16: u16,
    u32: u32,
    u64: u64,
    string: DevlinkParamString,
    bool: bool,
    // A value of a type this library does not know.
    unknown,
};

// The value a parameter has in one configuration mode.
pub const DevlinkParamValue = struct {
    // DEVLINK_PARAM_CMODE_*
    cmode: u8 = 0,
    data: DevlinkParamData = .unknown,
};

// A value to give a parameter; the active field must match the parameter's
// type.
pub const DevlinkParamSetValue = union(enum) {
    u8: u8,
    u16: u16,
    u32: u32,
    u64: u64,
    string: []const u8,
    bool: bool,

    // The DEVLINK_PARAM_TYPE_* this value is sent as.
    pub fn paramType(self: DevlinkParamSetValue) u8 {
        return switch (self) {
            .u8 => DEVLINK_PARAM_TYPE_U8,
            .u16 => DEVLINK_PARAM_TYPE_U16,
            .u32 => DEVLINK_PARAM_TYPE_U32,
            .u64 => DEVLINK_PARAM_TYPE_U64,
            .string => DEVLINK_PARAM_TYPE_STRING,
            .bool => DEVLINK_PARAM_TYPE_BOOL,
        };
    }
};

// A configuration parameter of a device. Everything is stored inline, so the
// value owns no memory.
pub const DevlinkParam = struct {
    name: [max_name_len + 1]u8 = @splat(0),
    name_len: u8 = 0,
    // Whether the parameter is one of the generic ones devlink defines, as
    // opposed to a driver-specific one.
    is_generic: bool = false,
    // DEVLINK_PARAM_TYPE_*
    type_: u8 = 0,
    values: [max_param_values]DevlinkParamValue = @splat(.{}),
    values_len: u8 = 0,

    pub fn getName(self: *const DevlinkParam) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn getValues(self: *const DevlinkParam) []const DevlinkParamValue {
        return self.values[0..self.values_len];
    }

    // The value in configuration mode `cmode`, or null.
    pub fn valueFor(self: *const DevlinkParam, cmode: u8) ?DevlinkParamData {
        for (self.getValues()) |value| {
            if (value.cmode == cmode) return value.data;
        }
        return null;
    }
};

// devlinkGetDeviceParams returns the parameters of a device. The caller frees
// the returned slice. Depending on the kernel, a device that does not exist
// yields an empty list or error.NoDevice.
// Equivalent to: `devlink dev param show $bus/$device`
pub fn devlinkGetDeviceParams(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, allocator: std.mem.Allocator) DevlinkError![]DevlinkParam {
    var req = try buildParamListRequest(family_id, bus, device);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    var params: std.ArrayList(DevlinkParam) = .empty;
    errdefer params.deinit(allocator);
    for (msgs) |data| {
        // Kernels that cannot filter a dump answer with every device.
        if (!try msgIsForDevice(data, bus, device)) continue;
        try params.append(allocator, try parseParamMsg(data));
    }
    return try params.toOwnedSlice(allocator);
}

// devlinkGetDeviceParamByName returns one parameter of a device.
// Equivalent to: `devlink dev param show $bus/$device name $name`
pub fn devlinkGetDeviceParamByName(sock: *nl.NetlinkSocket, family_id: u16, bus: []const u8, device: []const u8, name: []const u8) DevlinkError!DevlinkParam {
    const allocator = std.heap.page_allocator;
    var req = try buildParamGetRequest(family_id, bus, device, name);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseParamMsg(msgs[0]);
}

// devlinkSetDeviceParam sets a parameter of a device in the configuration
// mode `cmode` (DEVLINK_PARAM_CMODE_*). The parameter is looked up first, and
// a value of another type than the parameter's fails with
// error.ParamTypeMismatch without being sent.
// Equivalent to: `devlink dev param set $bus/$device name $name cmode $cmode value $value`
pub fn devlinkSetDeviceParam(
    sock: *nl.NetlinkSocket,
    family_id: u16,
    bus: []const u8,
    device: []const u8,
    name: []const u8,
    cmode: u8,
    value: DevlinkParamSetValue,
) DevlinkError!void {
    const param = try devlinkGetDeviceParamByName(sock, family_id, bus, device, name);
    switch (param.type_) {
        DEVLINK_PARAM_TYPE_U8,
        DEVLINK_PARAM_TYPE_U16,
        DEVLINK_PARAM_TYPE_U32,
        DEVLINK_PARAM_TYPE_U64,
        DEVLINK_PARAM_TYPE_STRING,
        DEVLINK_PARAM_TYPE_BOOL,
        => {},
        else => return error.UnsupportedParamType,
    }
    if (param.type_ != value.paramType()) return error.ParamTypeMismatch;

    var req = try buildParamSetRequest(family_id, bus, device, name, cmode, value);
    return executeAck(sock, &req);
}

// Build the DEVLINK_CMD_PARAM_GET dump request for the parameters of one
// device.
pub fn buildParamListRequest(family_id: u16, bus: []const u8, device: []const u8) RequestError!nl.NetlinkRequest {
    return newRequest(family_id, DEVLINK_CMD_PARAM_GET, nl.NLM_F_DUMP, bus, device);
}

pub fn buildParamGetRequest(family_id: u16, bus: []const u8, device: []const u8, name: []const u8) RequestError!nl.NetlinkRequest {
    try checkName(name);
    var req = try newRequest(family_id, DEVLINK_CMD_PARAM_GET, 0, bus, device);
    try genl.AttrWriter.init(&req).putString(DEVLINK_ATTR_PARAM_NAME, name);
    return req;
}

// Build a DEVLINK_CMD_PARAM_SET request: type, name, configuration mode and
// the value. The type is that of `value`. Integers are sent in their own
// width, a string with its terminator, and a boolean as a flag that is
// present when true and left out when false.
pub fn buildParamSetRequest(
    family_id: u16,
    bus: []const u8,
    device: []const u8,
    name: []const u8,
    cmode: u8,
    value: DevlinkParamSetValue,
) RequestError!nl.NetlinkRequest {
    try checkName(name);
    var req = try newRequest(family_id, DEVLINK_CMD_PARAM_SET, nl.NLM_F_ACK, bus, device);
    const w = genl.AttrWriter.init(&req);
    try w.put(DEVLINK_ATTR_PARAM_TYPE, &nl.uint8Attr(value.paramType()));
    try w.putString(DEVLINK_ATTR_PARAM_NAME, name);
    try w.put(DEVLINK_ATTR_PARAM_VALUE_CMODE, &nl.uint8Attr(cmode));
    switch (value) {
        .u8 => |v| try w.put(DEVLINK_ATTR_PARAM_VALUE_DATA, &nl.uint8Attr(v)),
        .u16 => |v| try w.put(DEVLINK_ATTR_PARAM_VALUE_DATA, &nl.uint16Attr(v)),
        .u32 => |v| try w.put(DEVLINK_ATTR_PARAM_VALUE_DATA, &nl.uint32Attr(v)),
        .u64 => |v| try w.put(DEVLINK_ATTR_PARAM_VALUE_DATA, std.mem.asBytes(&v)),
        .string => |v| {
            if (std.mem.indexOfScalar(u8, v, 0) != null) return error.InvalidName;
            try w.putString(DEVLINK_ATTR_PARAM_VALUE_DATA, v);
        },
        .bool => |v| if (v) try w.put(DEVLINK_ATTR_PARAM_VALUE_DATA, &.{}),
    }
    return req;
}

// Decode a DEVLINK_CMD_PARAM_GET reply payload (genlmsghdr followed by
// attributes): a parameter nest holding the name, the type, and one value
// nest for each configuration mode the parameter supports.
pub fn parseParamMsg(data: []const u8) error{InvalidMessage}!DevlinkParam {
    var param = DevlinkParam{};
    var values_list: ?[]const u8 = null;
    var type_seen = false;

    var attrs = try replyAttrs(data);
    while (try attrs.next()) |attr| {
        if (attr.type_ != DEVLINK_ATTR_PARAM) continue;
        var fields = Attrs.init(attr.data);
        while (try fields.next()) |field| {
            switch (field.type_) {
                DEVLINK_ATTR_PARAM_NAME => param.name_len = try copyString(&param.name, field.data),
                DEVLINK_ATTR_PARAM_GENERIC => param.is_generic = true,
                DEVLINK_ATTR_PARAM_TYPE => {
                    param.type_ = try readU8(field.data);
                    type_seen = true;
                },
                DEVLINK_ATTR_PARAM_VALUES_LIST => values_list = field.data,
                else => {},
            }
        }
    }
    if (param.name_len == 0 or !type_seen) return error.InvalidMessage;

    // Decoded last: a value cannot be read before the type is known.
    var entries = Attrs.init(values_list orelse return param);
    while (try entries.next()) |entry| {
        if (entry.type_ != DEVLINK_ATTR_PARAM_VALUE) continue;
        const value = try parseParamValue(entry.data, param.type_);
        if (param.values_len == max_param_values) continue;
        param.values[param.values_len] = value;
        param.values_len += 1;
    }
    return param;
}

fn parseParamValue(data: []const u8, param_type: u8) error{InvalidMessage}!DevlinkParamValue {
    var value = DevlinkParamValue{};
    var raw: ?[]const u8 = null;
    var cmode_seen = false;

    var attrs = Attrs.init(data);
    while (try attrs.next()) |attr| {
        switch (attr.type_) {
            DEVLINK_ATTR_PARAM_VALUE_DATA => raw = attr.data,
            DEVLINK_ATTR_PARAM_VALUE_CMODE => {
                value.cmode = try readU8(attr.data);
                cmode_seen = true;
            },
            else => {},
        }
    }
    if (!cmode_seen) return error.InvalidMessage;

    value.data = switch (param_type) {
        // A flag: present when true, absent when false.
        DEVLINK_PARAM_TYPE_BOOL => .{ .bool = raw != null },
        DEVLINK_PARAM_TYPE_U8 => .{ .u8 = try readU8(raw orelse return error.InvalidMessage) },
        DEVLINK_PARAM_TYPE_U16 => .{ .u16 = try readU16(raw orelse return error.InvalidMessage) },
        DEVLINK_PARAM_TYPE_U32 => .{ .u32 = try readU32(raw orelse return error.InvalidMessage) },
        DEVLINK_PARAM_TYPE_U64 => .{ .u64 = try readU64(raw orelse return error.InvalidMessage) },
        DEVLINK_PARAM_TYPE_STRING => blk: {
            var string = DevlinkParamString{};
            string.len = try copyString(&string.buf, raw orelse return error.InvalidMessage);
            break :blk .{ .string = string };
        },
        else => .unknown,
    };
    return value;
}

const native_endian = @import("builtin").target.cpu.arch.endian();
