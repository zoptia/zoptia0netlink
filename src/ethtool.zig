const std = @import("std");
const linux = std.os.linux;
const nl = @import("nl.zig");
const genl = @import("genl.zig");

pub const EthtoolError = error{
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
    // The kernel has no "ethtool" generic netlink family.
    FamilyNotFound,
    // An interface name of 16 bytes or more.
    NameTooLong,
    // An empty interface name, or one holding a NUL byte.
    InvalidName,
    // An interface index that is zero or negative.
    InvalidIfIndex,
    // A configuration the kernel would reject, caught before sending.
    InvalidConfig,
    // The request does not fit in the netlink request buffer.
    RequestTooLarge,
    // The device or driver does not implement the operation (EOPNOTSUPP).
    NotSupported,
    // EPERM: the operation needs CAP_NET_ADMIN.
    PermissionDenied,
    // ENODEV: no such interface.
    NoDevice,
    // ENOENT: for example no rule at the requested location.
    NotFound,
    // EINVAL from the SIOCETHTOOL ioctl.
    InvalidArgument,
    // EMSGSIZE: the rule table grew between counting and listing. Also when
    // the number of statistics kept changing while they were read.
    MessageTooLarge,
    // Any other SIOCETHTOOL failure.
    IoctlFailed,
    // The kernel accepted a feature request but did not apply all of it.
    FeaturesNotApplied,
    // A rule or action this library cannot represent.
    NotImplemented,
};

// =============================================================================
// ethtool generic netlink family
// =============================================================================

pub const ETHTOOL_GENL_NAME = "ethtool";
pub const ETHTOOL_GENL_VERSION: u8 = 1;

pub const ETHTOOL_MSG_FEATURES_GET: u8 = 11;
pub const ETHTOOL_MSG_FEATURES_SET: u8 = 12;
pub const ETHTOOL_MSG_RINGS_GET: u8 = 15;
pub const ETHTOOL_MSG_RINGS_SET: u8 = 16;
pub const ETHTOOL_MSG_RSS_GET: u8 = 38;
pub const ETHTOOL_MSG_RSS_SET: u8 = 48;

pub const ETHTOOL_A_HEADER_UNSPEC: u16 = 0;
pub const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
pub const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
pub const ETHTOOL_A_HEADER_FLAGS: u16 = 3;
pub const ETHTOOL_A_HEADER_PHY_INDEX: u16 = 4;

pub const ETHTOOL_A_BITSET_UNSPEC: u16 = 0;
pub const ETHTOOL_A_BITSET_NOMASK: u16 = 1;
pub const ETHTOOL_A_BITSET_SIZE: u16 = 2;
pub const ETHTOOL_A_BITSET_BITS: u16 = 3;
pub const ETHTOOL_A_BITSET_VALUE: u16 = 4;
pub const ETHTOOL_A_BITSET_MASK: u16 = 5;

pub const ETHTOOL_A_BITSET_BITS_UNSPEC: u16 = 0;
pub const ETHTOOL_A_BITSET_BITS_BIT: u16 = 1;

pub const ETHTOOL_A_BITSET_BIT_UNSPEC: u16 = 0;
pub const ETHTOOL_A_BITSET_BIT_INDEX: u16 = 1;
pub const ETHTOOL_A_BITSET_BIT_NAME: u16 = 2;
pub const ETHTOOL_A_BITSET_BIT_VALUE: u16 = 3;

pub const ETHTOOL_A_FEATURES_UNSPEC: u16 = 0;
pub const ETHTOOL_A_FEATURES_HEADER: u16 = 1;
pub const ETHTOOL_A_FEATURES_HW: u16 = 2;
pub const ETHTOOL_A_FEATURES_WANTED: u16 = 3;
pub const ETHTOOL_A_FEATURES_ACTIVE: u16 = 4;
pub const ETHTOOL_A_FEATURES_NOCHANGE: u16 = 5;

pub const ETHTOOL_A_RINGS_UNSPEC: u16 = 0;
pub const ETHTOOL_A_RINGS_HEADER: u16 = 1;
pub const ETHTOOL_A_RINGS_RX_MAX: u16 = 2;
pub const ETHTOOL_A_RINGS_RX_MINI_MAX: u16 = 3;
pub const ETHTOOL_A_RINGS_RX_JUMBO_MAX: u16 = 4;
pub const ETHTOOL_A_RINGS_TX_MAX: u16 = 5;
pub const ETHTOOL_A_RINGS_RX: u16 = 6;
pub const ETHTOOL_A_RINGS_RX_MINI: u16 = 7;
pub const ETHTOOL_A_RINGS_RX_JUMBO: u16 = 8;
pub const ETHTOOL_A_RINGS_TX: u16 = 9;
pub const ETHTOOL_A_RINGS_RX_BUF_LEN: u16 = 10;
pub const ETHTOOL_A_RINGS_TCP_DATA_SPLIT: u16 = 11;
pub const ETHTOOL_A_RINGS_CQE_SIZE: u16 = 12;
pub const ETHTOOL_A_RINGS_TX_PUSH: u16 = 13;
pub const ETHTOOL_A_RINGS_RX_PUSH: u16 = 14;
pub const ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN: u16 = 15;
pub const ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN_MAX: u16 = 16;
pub const ETHTOOL_A_RINGS_HDS_THRESH: u16 = 17;
pub const ETHTOOL_A_RINGS_HDS_THRESH_MAX: u16 = 18;

pub const ETHTOOL_A_RSS_UNSPEC: u16 = 0;
pub const ETHTOOL_A_RSS_HEADER: u16 = 1;
pub const ETHTOOL_A_RSS_CONTEXT: u16 = 2;
pub const ETHTOOL_A_RSS_HFUNC: u16 = 3;
pub const ETHTOOL_A_RSS_INDIR: u16 = 4;
pub const ETHTOOL_A_RSS_HKEY: u16 = 5;
pub const ETHTOOL_A_RSS_INPUT_XFRM: u16 = 6;
pub const ETHTOOL_A_RSS_START_CONTEXT: u16 = 7;
pub const ETHTOOL_A_RSS_FLOW_HASH: u16 = 8;

// Length of an ethtool string, such as a feature name, with its terminator.
pub const ETH_GSTRING_LEN: usize = 32;

const EPERM: u32 = 1;
const ENODEV: u32 = 19;
const EOPNOTSUPP: u32 = 95;

// ethtoolFamilyId resolves the id of the "ethtool" generic netlink family on
// a NETLINK_GENERIC socket. The id is stable while the kernel runs, so resolve
// it once and pass it to the netlink operations below.
pub fn ethtoolFamilyId(sock: *nl.NetlinkSocket) EthtoolError!u16 {
    const family = try genl.genlFamilyGet(sock, ETHTOOL_GENL_NAME);
    return family.id;
}

// Run a request and translate the errno values ethtool commonly answers with.
fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest, allocator: std.mem.Allocator) EthtoolError![][]u8 {
    return req.executeAlloc(sock, allocator) catch |err| switch (err) {
        error.NetlinkError => switch (sock.last_errno) {
            EOPNOTSUPP => error.NotSupported,
            ENODEV => error.NoDevice,
            EPERM => error.PermissionDenied,
            else => error.NetlinkError,
        },
        else => |e| e,
    };
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// The attributes of a reply payload, after its genlmsghdr.
fn replyAttrs(data: []const u8) error{InvalidMessage}![]const u8 {
    if (data.len < genl.GENL_HDRLEN) return error.InvalidMessage;
    return data[genl.GENL_HDRLEN..];
}

// Start an ethtool request: genlmsghdr, then the nested request header naming
// the device by index. ethtool validates strictly, so the nest carries
// NLA_F_NESTED.
fn newRequest(family_id: u16, cmd: u8, flags: u16, header_type: u16, ifindex: i32) error{ InvalidIfIndex, RequestTooLarge }!nl.NetlinkRequest {
    if (ifindex <= 0) return error.InvalidIfIndex;
    var req = genl.genlRequest(family_id, cmd, ETHTOOL_GENL_VERSION, flags);
    const w = genl.AttrWriter.init(&req);
    const header = try w.begin(header_type | nl.NLA_F_NESTED);
    try w.put(ETHTOOL_A_HEADER_DEV_INDEX, &nl.uint32Attr(@intCast(ifindex)));
    try w.end(header);
    return req;
}

fn readU32(data: []const u8) error{InvalidMessage}!u32 {
    if (data.len != 4) return error.InvalidMessage;
    return nl.readUint32(data);
}

fn readU8(data: []const u8) error{InvalidMessage}!u8 {
    if (data.len != 1) return error.InvalidMessage;
    return data[0];
}

// -----------------------------------------------------------------------------
// Features
// -----------------------------------------------------------------------------

// The state of one netdevice feature.
pub const NetDevFeature = struct {
    // The device can toggle the feature.
    hardware: bool = false,
    // The feature was requested.
    wanted: bool = false,
    // The feature is in effect.
    active: bool = false,
    // The feature can never be changed.
    no_change: bool = false,
};

pub const NetDevFeatureEntry = struct {
    name: [ETH_GSTRING_LEN]u8 = @splat(0),
    name_len: u8 = 0,
    feature: NetDevFeature = .{},

    pub fn getName(self: *const NetDevFeatureEntry) []const u8 {
        return self.name[0..self.name_len];
    }
};

// The named features of a device. Owns `entries`; release with `deinit`.
pub const NetDevFeatures = struct {
    entries: []NetDevFeatureEntry,

    pub fn deinit(self: *NetDevFeatures, allocator: std.mem.Allocator) void {
        allocator.free(self.entries);
        self.entries = &.{};
    }

    // The state of the feature called `name`, or null if the device did not
    // report it.
    pub fn get(self: *const NetDevFeatures, name: []const u8) ?NetDevFeature {
        for (self.entries) |*entry| {
            if (std.mem.eql(u8, entry.getName(), name)) return entry.feature;
        }
        return null;
    }
};

// One requested feature change, for example .{ .name = "rx-gro", .enable = false }.
pub const NetDevFeatureSetting = struct {
    name: []const u8,
    enable: bool,
};

const BitsetBit = struct {
    name: []const u8,
    value: bool,
};

// Walks the named bits of a verbose ethtool bitset. In a bitset without a
// mask only the set bits are listed, so every listed bit is true; with a mask
// the value flag decides.
const BitsetIterator = struct {
    no_mask: bool,
    entries: nl.AttrIterator,

    fn init(bitset: []const u8) error{InvalidMessage}!BitsetIterator {
        var no_mask = false;
        var bits: ?[]const u8 = null;
        var iter = nl.parseAttrs(bitset);
        while (iter.next()) |attr| {
            switch (attr.type_) {
                ETHTOOL_A_BITSET_NOMASK => {
                    if (attr.data.len != 0) return error.InvalidMessage;
                    no_mask = true;
                },
                ETHTOOL_A_BITSET_BITS => bits = attr.data,
                // The compact form carries no names and is never requested.
                ETHTOOL_A_BITSET_VALUE, ETHTOOL_A_BITSET_MASK => return error.InvalidMessage,
                else => {},
            }
        }
        return .{
            .no_mask = no_mask,
            .entries = nl.parseAttrs(bits orelse return error.InvalidMessage),
        };
    }

    fn next(self: *BitsetIterator) error{InvalidMessage}!?BitsetBit {
        while (self.entries.next()) |entry| {
            if (entry.type_ != ETHTOOL_A_BITSET_BITS_BIT) continue;

            var name: ?[]const u8 = null;
            var value = self.no_mask;
            var fields = nl.parseAttrs(entry.data);
            while (fields.next()) |field| {
                switch (field.type_) {
                    ETHTOOL_A_BITSET_BIT_NAME => {
                        var text = field.data;
                        if (text.len != 0 and text[text.len - 1] == 0) text = text[0 .. text.len - 1];
                        if (std.mem.indexOfScalar(u8, text, 0) != null) return error.InvalidMessage;
                        name = text;
                    },
                    ETHTOOL_A_BITSET_BIT_VALUE => {
                        if (field.data.len != 0) return error.InvalidMessage;
                        value = true;
                    },
                    else => {},
                }
            }
            const text = name orelse return error.InvalidMessage;
            // Bits the kernel has no name for are of no use to a caller.
            if (text.len == 0) continue;
            return .{ .name = text, .value = value };
        }
        return null;
    }
};

// netDevFeaturesGet returns the named feature states of a device. The caller
// owns the result and releases it with `deinit(allocator)`.
// Equivalent to: `ethtool -k $dev`
pub fn netDevFeaturesGet(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, allocator: std.mem.Allocator) EthtoolError!NetDevFeatures {
    var req = try buildFeaturesGetRequest(family_id, ifindex);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseFeaturesMsg(allocator, msgs[0]);
}

// netDevFeaturesSet applies named feature changes to a device and fails with
// error.FeaturesNotApplied if any requested state did not take effect.
// Features not named in `config` are left unchanged.
// Equivalent to: `ethtool -K $dev $name on|off ...`
pub fn netDevFeaturesSet(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, config: []const NetDevFeatureSetting) EthtoolError!void {
    const allocator = std.heap.page_allocator;
    var req = try buildFeaturesSetRequest(family_id, ifindex, config);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);

    switch (msgs.len) {
        0 => {
            // Older kernels omit the reply when the wanted bitmap is
            // unchanged, so read the features back to verify.
            var features = try netDevFeaturesGet(sock, family_id, ifindex, allocator);
            defer features.deinit(allocator);
            return verifyFeatureStates(config, &features);
        },
        1 => return parseFeaturesSetReply(msgs[0]),
        else => return error.InvalidMessage,
    }
}

pub fn buildFeaturesGetRequest(family_id: u16, ifindex: i32) error{ InvalidIfIndex, RequestTooLarge }!nl.NetlinkRequest {
    return newRequest(family_id, ETHTOOL_MSG_FEATURES_GET, 0, ETHTOOL_A_FEATURES_HEADER, ifindex);
}

// Build an ETHTOOL_MSG_FEATURES_SET request: the wanted features as a verbose
// bitset in which each named bit is in the mask and its value flag gives the
// requested state. Bits are sent in the order given.
pub fn buildFeaturesSetRequest(
    family_id: u16,
    ifindex: i32,
    config: []const NetDevFeatureSetting,
) error{ InvalidIfIndex, InvalidConfig, RequestTooLarge }!nl.NetlinkRequest {
    var req = try newRequest(family_id, ETHTOOL_MSG_FEATURES_SET, nl.NLM_F_ACK, ETHTOOL_A_FEATURES_HEADER, ifindex);
    if (config.len == 0) return error.InvalidConfig;
    for (config, 0..) |setting, i| {
        if (setting.name.len == 0 or setting.name.len >= ETH_GSTRING_LEN) return error.InvalidConfig;
        if (std.mem.indexOfScalar(u8, setting.name, 0) != null) return error.InvalidConfig;
        for (config[0..i]) |earlier| {
            if (std.mem.eql(u8, earlier.name, setting.name)) return error.InvalidConfig;
        }
    }

    const w = genl.AttrWriter.init(&req);
    const wanted = try w.begin(ETHTOOL_A_FEATURES_WANTED | nl.NLA_F_NESTED);
    const bits = try w.begin(ETHTOOL_A_BITSET_BITS | nl.NLA_F_NESTED);
    for (config) |setting| {
        const bit = try w.begin(ETHTOOL_A_BITSET_BITS_BIT | nl.NLA_F_NESTED);
        try w.putString(ETHTOOL_A_BITSET_BIT_NAME, setting.name);
        if (setting.enable) try w.put(ETHTOOL_A_BITSET_BIT_VALUE, &.{});
        try w.end(bit);
    }
    try w.end(bits);
    try w.end(wanted);
    return req;
}

// Decode an ETHTOOL_MSG_FEATURES_GET_REPLY payload (genlmsghdr followed by
// attributes). The caller owns the result.
pub fn parseFeaturesMsg(allocator: std.mem.Allocator, data: []const u8) error{ InvalidMessage, OutOfMemory }!NetDevFeatures {
    const SeenEntry = struct {
        entry: NetDevFeatureEntry,
        // Which of the four bitsets already named this feature.
        seen: u8 = 0,
    };
    var list: std.ArrayList(SeenEntry) = .empty;
    defer list.deinit(allocator);

    var iter = nl.parseAttrs(try replyAttrs(data));
    while (iter.next()) |attr| {
        if (attr.type_ < ETHTOOL_A_FEATURES_HW or attr.type_ > ETHTOOL_A_FEATURES_NOCHANGE) continue;
        const set_bit = @as(u8, 1) << @intCast(attr.type_ - ETHTOOL_A_FEATURES_HW);

        var bits = try BitsetIterator.init(attr.data);
        while (try bits.next()) |bit| {
            if (bit.name.len >= ETH_GSTRING_LEN) return error.InvalidMessage;

            const slot = for (list.items) |*item| {
                if (std.mem.eql(u8, item.entry.getName(), bit.name)) break item;
            } else blk: {
                var entry = NetDevFeatureEntry{ .name_len = @intCast(bit.name.len) };
                @memcpy(entry.name[0..bit.name.len], bit.name);
                try list.append(allocator, .{ .entry = entry });
                break :blk &list.items[list.items.len - 1];
            };

            // A name listed twice in one bitset.
            if (slot.seen & set_bit != 0) return error.InvalidMessage;
            slot.seen |= set_bit;

            const feature = &slot.entry.feature;
            switch (attr.type_) {
                ETHTOOL_A_FEATURES_HW => feature.hardware = bit.value,
                ETHTOOL_A_FEATURES_WANTED => feature.wanted = bit.value,
                ETHTOOL_A_FEATURES_ACTIVE => feature.active = bit.value,
                ETHTOOL_A_FEATURES_NOCHANGE => feature.no_change = bit.value,
                else => unreachable,
            }
        }
    }

    const entries = try allocator.alloc(NetDevFeatureEntry, list.items.len);
    for (entries, list.items) |*dst, src| dst.* = src.entry;
    return .{ .entries = entries };
}

// Check an ETHTOOL_MSG_FEATURES_SET_REPLY payload. Its wanted bitset names the
// requested features whose state differs from the request, so any named bit
// there means the request was not fully applied.
pub fn parseFeaturesSetReply(data: []const u8) error{ InvalidMessage, FeaturesNotApplied }!void {
    var unapplied: usize = 0;
    var wanted_seen = false;
    var active_seen = false;

    var iter = nl.parseAttrs(try replyAttrs(data));
    while (iter.next()) |attr| {
        switch (attr.type_) {
            ETHTOOL_A_FEATURES_WANTED => {
                if (wanted_seen) return error.InvalidMessage;
                wanted_seen = true;
                var bits = try BitsetIterator.init(attr.data);
                while (try bits.next()) |_| unapplied += 1;
            },
            ETHTOOL_A_FEATURES_ACTIVE => {
                if (active_seen) return error.InvalidMessage;
                active_seen = true;
                var bits = try BitsetIterator.init(attr.data);
                while (try bits.next()) |_| {}
            },
            else => {},
        }
    }
    if (!wanted_seen or !active_seen) return error.InvalidMessage;
    if (unapplied != 0) return error.FeaturesNotApplied;
}

// Compare requested feature states with what a device reports as active.
pub fn verifyFeatureStates(config: []const NetDevFeatureSetting, features: *const NetDevFeatures) error{FeaturesNotApplied}!void {
    for (config) |setting| {
        const feature = features.get(setting.name) orelse return error.FeaturesNotApplied;
        if (feature.active != setting.enable) return error.FeaturesNotApplied;
    }
}

// -----------------------------------------------------------------------------
// Ring parameters
// -----------------------------------------------------------------------------

// Whether a device places TCP headers and payload in separate receive buffers.
pub const NetDevTcpDataSplit = enum(u8) {
    unknown = 0,
    disabled = 1,
    enabled = 2,
    _,
};

// The ring parameters reported by a netdevice.
pub const NetDevRings = struct {
    rx_max: u32 = 0,
    rx_mini_max: u32 = 0,
    rx_jumbo_max: u32 = 0,
    tx_max: u32 = 0,
    rx: u32 = 0,
    rx_mini: u32 = 0,
    rx_jumbo: u32 = 0,
    tx: u32 = 0,

    rx_buf_len: u32 = 0,
    tcp_data_split: NetDevTcpDataSplit = .unknown,
    cqe_size: u32 = 0,
    tx_push: bool = false,
    rx_push: bool = false,
    tx_push_buf_len: u32 = 0,
    tx_push_buf_len_max: u32 = 0,
    hds_threshold: u32 = 0,
    hds_threshold_max: u32 = 0,
};

// A partial ring-parameter update. Null fields are left unchanged.
pub const NetDevRingsConfig = struct {
    rx: ?u32 = null,
    rx_mini: ?u32 = null,
    rx_jumbo: ?u32 = null,
    tx: ?u32 = null,
    rx_buf_len: ?u32 = null,

    tcp_data_split: ?NetDevTcpDataSplit = null,
    cqe_size: ?u32 = null,
    tx_push: ?bool = null,
    rx_push: ?bool = null,
    tx_push_buf_len: ?u32 = null,
    hds_threshold: ?u32 = null,
};

// netDevRingsGet returns the ring parameters of a device.
// Equivalent to: `ethtool -g $dev`
pub fn netDevRingsGet(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32) EthtoolError!NetDevRings {
    const allocator = std.heap.page_allocator;
    var req = try buildRingsGetRequest(family_id, ifindex);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseRingsMsg(msgs[0]);
}

// netDevRingsSet applies a partial ring-parameter update to a device.
// Equivalent to: `ethtool -G $dev ...`
pub fn netDevRingsSet(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, config: NetDevRingsConfig) EthtoolError!void {
    const allocator = std.heap.page_allocator;
    var req = try buildRingsSetRequest(family_id, ifindex, config);
    freeMsgs(allocator, try execute(sock, &req, allocator));
}

pub fn buildRingsGetRequest(family_id: u16, ifindex: i32) error{ InvalidIfIndex, RequestTooLarge }!nl.NetlinkRequest {
    return newRequest(family_id, ETHTOOL_MSG_RINGS_GET, 0, ETHTOOL_A_RINGS_HEADER, ifindex);
}

pub fn buildRingsSetRequest(
    family_id: u16,
    ifindex: i32,
    config: NetDevRingsConfig,
) error{ InvalidIfIndex, InvalidConfig, RequestTooLarge }!nl.NetlinkRequest {
    var req = try newRequest(family_id, ETHTOOL_MSG_RINGS_SET, nl.NLM_F_ACK, ETHTOOL_A_RINGS_HEADER, ifindex);
    const w = genl.AttrWriter.init(&req);

    if (config.rx_buf_len) |v| if (v == 0) return error.InvalidConfig;
    if (config.cqe_size) |v| if (v == 0) return error.InvalidConfig;

    if (config.rx) |v| try w.put(ETHTOOL_A_RINGS_RX, &nl.uint32Attr(v));
    if (config.rx_mini) |v| try w.put(ETHTOOL_A_RINGS_RX_MINI, &nl.uint32Attr(v));
    if (config.rx_jumbo) |v| try w.put(ETHTOOL_A_RINGS_RX_JUMBO, &nl.uint32Attr(v));
    if (config.tx) |v| try w.put(ETHTOOL_A_RINGS_TX, &nl.uint32Attr(v));
    if (config.rx_buf_len) |v| try w.put(ETHTOOL_A_RINGS_RX_BUF_LEN, &nl.uint32Attr(v));
    if (config.tcp_data_split) |v| {
        if (@backingInt(v) > @backingInt(NetDevTcpDataSplit.enabled)) return error.InvalidConfig;
        try w.put(ETHTOOL_A_RINGS_TCP_DATA_SPLIT, &nl.uint8Attr(@backingInt(v)));
    }
    if (config.cqe_size) |v| try w.put(ETHTOOL_A_RINGS_CQE_SIZE, &nl.uint32Attr(v));
    if (config.tx_push) |v| try w.put(ETHTOOL_A_RINGS_TX_PUSH, &nl.uint8Attr(@intFromBool(v)));
    if (config.rx_push) |v| try w.put(ETHTOOL_A_RINGS_RX_PUSH, &nl.uint8Attr(@intFromBool(v)));
    if (config.tx_push_buf_len) |v| try w.put(ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN, &nl.uint32Attr(v));
    if (config.hds_threshold) |v| try w.put(ETHTOOL_A_RINGS_HDS_THRESH, &nl.uint32Attr(v));
    return req;
}

// Decode an ETHTOOL_MSG_RINGS_GET_REPLY payload (genlmsghdr followed by
// attributes).
pub fn parseRingsMsg(data: []const u8) error{InvalidMessage}!NetDevRings {
    var rings = NetDevRings{};
    var iter = nl.parseAttrs(try replyAttrs(data));
    while (iter.next()) |attr| {
        switch (attr.type_) {
            ETHTOOL_A_RINGS_RX_MAX => rings.rx_max = try readU32(attr.data),
            ETHTOOL_A_RINGS_RX_MINI_MAX => rings.rx_mini_max = try readU32(attr.data),
            ETHTOOL_A_RINGS_RX_JUMBO_MAX => rings.rx_jumbo_max = try readU32(attr.data),
            ETHTOOL_A_RINGS_TX_MAX => rings.tx_max = try readU32(attr.data),
            ETHTOOL_A_RINGS_RX => rings.rx = try readU32(attr.data),
            ETHTOOL_A_RINGS_RX_MINI => rings.rx_mini = try readU32(attr.data),
            ETHTOOL_A_RINGS_RX_JUMBO => rings.rx_jumbo = try readU32(attr.data),
            ETHTOOL_A_RINGS_TX => rings.tx = try readU32(attr.data),
            ETHTOOL_A_RINGS_RX_BUF_LEN => rings.rx_buf_len = try readU32(attr.data),
            ETHTOOL_A_RINGS_TCP_DATA_SPLIT => rings.tcp_data_split = @fromBackingInt(try readU8(attr.data)),
            ETHTOOL_A_RINGS_CQE_SIZE => rings.cqe_size = try readU32(attr.data),
            ETHTOOL_A_RINGS_TX_PUSH => rings.tx_push = try readU8(attr.data) != 0,
            ETHTOOL_A_RINGS_RX_PUSH => rings.rx_push = try readU8(attr.data) != 0,
            ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN => rings.tx_push_buf_len = try readU32(attr.data),
            ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN_MAX => rings.tx_push_buf_len_max = try readU32(attr.data),
            ETHTOOL_A_RINGS_HDS_THRESH => rings.hds_threshold = try readU32(attr.data),
            ETHTOOL_A_RINGS_HDS_THRESH_MAX => rings.hds_threshold_max = try readU32(attr.data),
            else => {},
        }
    }
    return rings;
}

// -----------------------------------------------------------------------------
// Receive-side scaling
// -----------------------------------------------------------------------------

// An RSS hash function (ETH_RSS_HASH_*).
pub const NetDevRssHashFunction = enum(u32) {
    toeplitz = 1 << 0,
    xor = 1 << 1,
    crc32 = 1 << 2,
    _,
};

// A transformation applied to the RSS input fields before hashing
// (RXH_XFRM_*).
pub const NetDevRssInputTransformation = enum(u32) {
    none = 0,
    symmetric_xor = 1,
    symmetric_or_xor = 2,
    _,
};

// The RSS configuration of one context; context zero is the main one used
// for normal receive-side scaling. Owns the indirection table and hash key;
// release with `deinit`.
pub const NetDevRss = struct {
    context: u32 = 0,
    hash_function: NetDevRssHashFunction = @fromBackingInt(0),
    indirection_table: []u32 = &.{},
    hash_key: []u8 = &.{},
    input_transformation: NetDevRssInputTransformation = .none,

    pub fn deinit(self: *NetDevRss, allocator: std.mem.Allocator) void {
        allocator.free(self.indirection_table);
        allocator.free(self.hash_key);
        self.indirection_table = &.{};
        self.hash_key = &.{};
    }
};

// A partial update to an existing RSS context. Null fields are left
// unchanged. An empty, non-null indirection table resets the main context's
// table to its default; the kernel does not allow that for other contexts.
pub const NetDevRssConfig = struct {
    hash_function: ?NetDevRssHashFunction = null,
    indirection_table: ?[]const u32 = null,
    hash_key: ?[]const u8 = null,
    input_transformation: ?NetDevRssInputTransformation = null,
};

// netDevRssGet returns the RSS configuration of an existing context. The
// caller owns the result and releases it with `deinit(allocator)`.
// Equivalent to: `ethtool -x $dev [context $context]`
pub fn netDevRssGet(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, context: u32, allocator: std.mem.Allocator) EthtoolError!NetDevRss {
    var req = try buildRssGetRequest(family_id, ifindex, context);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    if (msgs.len != 1) return error.InvalidMessage;
    return parseRssMsg(allocator, msgs[0], context);
}

// netDevRssSet applies a partial update to an existing RSS context. The
// indirection table and hash key must fit in one request buffer together;
// error.RequestTooLarge is returned otherwise.
// Equivalent to: `ethtool -X $dev [context $context] ...`
pub fn netDevRssSet(sock: *nl.NetlinkSocket, family_id: u16, ifindex: i32, context: u32, config: NetDevRssConfig) EthtoolError!void {
    const allocator = std.heap.page_allocator;
    var req = try buildRssSetRequest(family_id, ifindex, context, config);
    freeMsgs(allocator, try execute(sock, &req, allocator));
}

pub fn buildRssGetRequest(family_id: u16, ifindex: i32, context: u32) error{ InvalidIfIndex, RequestTooLarge }!nl.NetlinkRequest {
    var req = try newRequest(family_id, ETHTOOL_MSG_RSS_GET, 0, ETHTOOL_A_RSS_HEADER, ifindex);
    if (context != 0) try genl.AttrWriter.init(&req).put(ETHTOOL_A_RSS_CONTEXT, &nl.uint32Attr(context));
    return req;
}

pub fn buildRssSetRequest(
    family_id: u16,
    ifindex: i32,
    context: u32,
    config: NetDevRssConfig,
) error{ InvalidIfIndex, InvalidConfig, RequestTooLarge }!nl.NetlinkRequest {
    var req = try newRequest(family_id, ETHTOOL_MSG_RSS_SET, nl.NLM_F_ACK, ETHTOOL_A_RSS_HEADER, ifindex);
    const w = genl.AttrWriter.init(&req);

    if (context != 0) try w.put(ETHTOOL_A_RSS_CONTEXT, &nl.uint32Attr(context));
    if (config.hash_function) |func| {
        switch (func) {
            .toeplitz, .xor, .crc32 => {},
            _ => return error.InvalidConfig,
        }
        try w.put(ETHTOOL_A_RSS_HFUNC, &nl.uint32Attr(@backingInt(func)));
    }
    if (config.indirection_table) |table| {
        if (context != 0 and table.len == 0) return error.InvalidConfig;
        try w.put(ETHTOOL_A_RSS_INDIR, std.mem.sliceAsBytes(table));
    }
    if (config.hash_key) |key| {
        if (key.len == 0) return error.InvalidConfig;
        try w.put(ETHTOOL_A_RSS_HKEY, key);
    }
    if (config.input_transformation) |xfrm| {
        if (@backingInt(xfrm) > @backingInt(NetDevRssInputTransformation.symmetric_or_xor)) return error.InvalidConfig;
        try w.put(ETHTOOL_A_RSS_INPUT_XFRM, &nl.uint32Attr(@backingInt(xfrm)));
    }
    return req;
}

// Decode an ETHTOOL_MSG_RSS_GET_REPLY payload (genlmsghdr followed by
// attributes) for the context that was asked for. The caller owns the result.
pub fn parseRssMsg(allocator: std.mem.Allocator, data: []const u8, context: u32) error{ InvalidMessage, OutOfMemory }!NetDevRss {
    var rss = NetDevRss{ .context = context };
    errdefer rss.deinit(allocator);

    var iter = nl.parseAttrs(try replyAttrs(data));
    while (iter.next()) |attr| {
        switch (attr.type_) {
            ETHTOOL_A_RSS_CONTEXT => {
                if (try readU32(attr.data) != context) return error.InvalidMessage;
            },
            ETHTOOL_A_RSS_HFUNC => rss.hash_function = @fromBackingInt(try readU32(attr.data)),
            ETHTOOL_A_RSS_INPUT_XFRM => rss.input_transformation = @fromBackingInt(try readU32(attr.data)),
            ETHTOOL_A_RSS_INDIR => {
                if (attr.data.len % 4 != 0) return error.InvalidMessage;
                const table = try allocator.alloc(u32, attr.data.len / 4);
                @memcpy(std.mem.sliceAsBytes(table), attr.data);
                allocator.free(rss.indirection_table);
                rss.indirection_table = table;
            },
            ETHTOOL_A_RSS_HKEY => {
                const key = try allocator.dupe(u8, attr.data);
                allocator.free(rss.hash_key);
                rss.hash_key = key;
            },
            else => {},
        }
    }
    return rss;
}

// =============================================================================
// SIOCETHTOOL ioctl
// =============================================================================

pub const SIOCETHTOOL: u32 = 0x8946;

pub const ETHTOOL_GSTRINGS: u32 = 0x0000001b;
pub const ETHTOOL_GSTATS: u32 = 0x0000001d;
pub const ETHTOOL_GSSET_INFO: u32 = 0x00000037;

// RX flow classification (n-tuple) commands. The kernel does not expose these
// over ethtool netlink.
pub const ETHTOOL_GRXCLSRLCNT: u32 = 0x0000002e;
pub const ETHTOOL_GRXCLSRULE: u32 = 0x0000002f;
pub const ETHTOOL_GRXCLSRLALL: u32 = 0x00000030;
pub const ETHTOOL_SRXCLSRLDEL: u32 = 0x00000031;
pub const ETHTOOL_SRXCLSRLINS: u32 = 0x00000032;

// String set ids.
pub const ETH_SS_TEST: u32 = 0;
pub const ETH_SS_STATS: u32 = 1;
pub const ETH_SS_PRIV_FLAGS: u32 = 2;
pub const ETH_SS_NTUPLE_FILTERS: u32 = 3;
pub const ETH_SS_FEATURES: u32 = 4;
pub const ETH_SS_RSS_HASH_FUNCS: u32 = 5;

// Flow types of an ethtool_rx_flow_spec (the subset this library encodes).
pub const TCP_V4_FLOW: u32 = 0x01;
pub const UDP_V4_FLOW: u32 = 0x02;
pub const TCP_V6_FLOW: u32 = 0x05;
pub const UDP_V6_FLOW: u32 = 0x06;
pub const ETHER_FLOW: u32 = 0x12;

// Flags ORed into the flow type.
pub const FLOW_EXT: u32 = 0x80000000;
pub const FLOW_MAC_EXT: u32 = 0x40000000;
pub const FLOW_RSS: u32 = 0x20000000;

// Special rule insertion locations. Drivers that pick locations themselves
// report RX_CLS_LOC_SPECIAL.
pub const RX_CLS_LOC_SPECIAL: u32 = 0x80000000;
pub const RX_CLS_LOC_ANY: u32 = 0xffffffff;
pub const RX_CLS_LOC_FIRST: u32 = 0xfffffffe;
pub const RX_CLS_LOC_LAST: u32 = 0xfffffffd;

// ring_cookie: the low 32 bits hold the queue, bits 32-39 an optional VF.
pub const ETHTOOL_RX_FLOW_SPEC_RING: u64 = 0x00000000FFFFFFFF;
pub const ETHTOOL_RX_FLOW_SPEC_RING_VF: u64 = 0x000000FF00000000;
pub const ETHTOOL_RX_FLOW_SPEC_RING_VF_OFF: u6 = 32;
// Special ring_cookie values: discard, and wake the system.
pub const RX_CLS_FLOW_DISC: u64 = 0xffffffffffffffff;
pub const RX_CLS_FLOW_WAKE: u64 = 0xfffffffffffffffe;

// struct ethtool_sset_info with room for the count of one string set.
pub const EthtoolSsetInfo = extern struct {
    cmd: u32 = ETHTOOL_GSSET_INFO,
    reserved: u32 = 0,
    sset_mask: u64 = 0,
    data: [1]u32 = .{0},
};

// struct ethtool_stats without its trailing u64 array.
pub const EthtoolStatsHdr = extern struct {
    cmd: u32 = ETHTOOL_GSTATS,
    n_stats: u32 = 0,
};

// struct ethtool_tcpip4_spec. Addresses and ports are big-endian.
pub const EthtoolTcpip4Spec = extern struct {
    ip4src: u32 = 0,
    ip4dst: u32 = 0,
    psrc: u16 = 0,
    pdst: u16 = 0,
    tos: u8 = 0,
};

// struct ethtool_tcpip6_spec. Addresses and ports are big-endian.
pub const EthtoolTcpip6Spec = extern struct {
    ip6src: [4]u32 = @splat(0),
    ip6dst: [4]u32 = @splat(0),
    psrc: u16 = 0,
    pdst: u16 = 0,
    tclass: u8 = 0,
};

// struct ethhdr, which is packed. h_proto is big-endian.
pub const EthHdr = extern struct {
    h_dest: [6]u8 = @splat(0),
    h_source: [6]u8 = @splat(0),
    h_proto: u16 align(1) = 0,
};

// union ethtool_flow_union, limited to the members this library uses. hdata
// spans the whole union.
pub const EthtoolFlowUnion = extern union {
    tcp_ip4_spec: EthtoolTcpip4Spec,
    udp_ip4_spec: EthtoolTcpip4Spec,
    tcp_ip6_spec: EthtoolTcpip6Spec,
    udp_ip6_spec: EthtoolTcpip6Spec,
    ether_spec: EthHdr,
    hdata: [52]u8,
};

// struct ethtool_flow_ext. vlan_etype, vlan_tci and data are only meaningful
// with FLOW_EXT, h_dest with FLOW_MAC_EXT.
pub const EthtoolFlowExt = extern struct {
    padding: [2]u8 = @splat(0),
    h_dest: [6]u8 = @splat(0),
    vlan_etype: u16 = 0,
    vlan_tci: u16 = 0,
    data: [2]u32 = @splat(0),
};

// struct ethtool_rx_flow_spec.
pub const EthtoolRxFlowSpec = extern struct {
    flow_type: u32 = 0,
    h_u: EthtoolFlowUnion = .{ .hdata = @splat(0) },
    h_ext: EthtoolFlowExt = .{},
    m_u: EthtoolFlowUnion = .{ .hdata = @splat(0) },
    m_ext: EthtoolFlowExt = .{},
    ring_cookie: u64 = 0,
    location: u32 = 0,
};

// struct ethtool_rxnfc without its trailing rule_locs array, which starts at
// rxnfc_rule_locs_offset. rule_cnt doubles as rss_context.
pub const EthtoolRxnfc = extern struct {
    cmd: u32 = 0,
    flow_type: u32 = 0,
    data: u64 = 0,
    fs: EthtoolRxFlowSpec = .{},
    rule_cnt: u32 = 0,
};

pub const rxnfc_rule_locs_offset: usize = @offsetOf(EthtoolRxnfc, "rule_cnt") + @sizeOf(u32);

// Translate the errno of a failed SIOCETHTOOL.
pub fn ioctlError(errno: linux.E) EthtoolError {
    return switch (errno) {
        .OPNOTSUPP => error.NotSupported,
        .PERM => error.PermissionDenied,
        .NODEV => error.NoDevice,
        .NOENT => error.NotFound,
        .INVAL => error.InvalidArgument,
        .MSGSIZE => error.MessageTooLarge,
        .NOMEM => error.OutOfMemory,
        else => error.IoctlFailed,
    };
}

pub fn validateDevName(dev: []const u8) error{ InvalidName, NameTooLong }!void {
    if (dev.len == 0) return error.InvalidName;
    if (std.mem.indexOfScalar(u8, dev, 0) != null) return error.InvalidName;
    if (dev.len >= nl.IFNAMSIZ) return error.NameTooLong;
}

// Issue SIOCETHTOOL on `dev`. `data` points at an ethtool command struct,
// whose first u32 is the command, with whatever room that command needs.
fn ethtoolIoctl(dev: []const u8, data: *anyopaque) EthtoolError!void {
    const errno = try ethtoolIoctlErrno(dev, data);
    if (errno != .SUCCESS) return ioctlError(errno);
}

// Like ethtoolIoctl, but hands back the errno of the ioctl itself.
fn ethtoolIoctlErrno(dev: []const u8, data: *anyopaque) error{ InvalidName, NameTooLong, SocketOpenFailed }!linux.E {
    try validateDevName(dev);

    const sock_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(sock_rc) != .SUCCESS) return error.SocketOpenFailed;
    const fd: linux.fd_t = @intCast(sock_rc);
    defer _ = linux.close(fd);

    var ifr = std.mem.zeroes(linux.ifreq);
    @memcpy(ifr.ifrn.name[0..dev.len], dev);
    ifr.ifru.data = @ptrCast(data);

    return linux.errno(linux.ioctl(fd, SIOCETHTOOL, @intFromPtr(&ifr)));
}

// ethtoolStringSetCount returns the number of strings in one of a device's
// string sets (ETH_SS_*); for ETH_SS_STATS that is the number of statistics.
// A set the driver does not have is error.NotSupported.
pub fn ethtoolStringSetCount(dev: []const u8, string_set: u32) EthtoolError!u32 {
    if (string_set >= 64) return error.InvalidArgument;
    const bit = @as(u64, 1) << @intCast(string_set);
    var info = EthtoolSsetInfo{ .sset_mask = bit };
    try ethtoolIoctl(dev, &info);
    // The kernel clears the bit of a set it could not count.
    if (info.sset_mask & bit == 0) return error.NotSupported;
    return info.data[0];
}

// ethtoolStats returns a device's driver-specific statistics, in the order of
// its ETH_SS_STATS strings. The caller frees the returned slice.
// Equivalent to the values of: `ethtool -S $dev`
pub fn ethtoolStats(allocator: std.mem.Allocator, dev: []const u8) EthtoolError![]u64 {
    const Ctx = struct {
        dev: []const u8,

        pub fn count(self: @This()) EthtoolError!u32 {
            return ethtoolStringSetCount(self.dev, ETH_SS_STATS);
        }

        pub fn ioctl(self: @This(), data: *anyopaque) EthtoolError!linux.E {
            return ethtoolIoctlErrno(self.dev, data);
        }
    };
    return ethtoolStatsWith(allocator, Ctx{ .dev = dev });
}

// How often ethtoolStatsWith starts over when the count changes under it.
const max_stats_attempts = 10;

// The command sequence behind ethtoolStats. `ctx.count()` returns the number
// of statistics and `ctx.ioctl(data)` runs ETHTOOL_GSTATS on a struct
// ethtool_stats and returns its errno.
//
// The number of statistics can change between the two, for example with the
// number of queues. Older kernels then write as many values as there are now,
// whatever room the caller has, so the buffer ends at an inaccessible page:
// the excess fails with EFAULT instead of overwriting memory. Newer kernels
// report no statistics at all when the count they are given is not current.
// Both cases start over with a new count.
pub fn ethtoolStatsWith(allocator: std.mem.Allocator, ctx: anytype) EthtoolError![]u64 {
    for (0..max_stats_attempts) |_| {
        const count = try ctx.count();
        if (count == 0) return allocator.alloc(u64, 0);

        const size = std.math.mul(usize, count, @sizeOf(u64)) catch return error.OutOfMemory;
        const guarded = try GuardedBuffer.init(std.math.add(usize, size, @sizeOf(EthtoolStatsHdr)) catch return error.OutOfMemory);
        defer guarded.deinit();
        const buf = guarded.data;
        const hdr = EthtoolStatsHdr{ .n_stats = count };
        @memcpy(buf[0..@sizeOf(EthtoolStatsHdr)], std.mem.asBytes(&hdr));

        switch (try ctx.ioctl(buf.ptr)) {
            .SUCCESS => {},
            .FAULT => continue,
            else => |errno| return ioctlError(errno),
        }
        if (nl.bytesAsValue(EthtoolStatsHdr, buf).n_stats != count) continue;

        const stats = try allocator.alloc(u64, count);
        @memcpy(std.mem.sliceAsBytes(stats), buf[@sizeOf(EthtoolStatsHdr)..]);
        return stats;
    }
    return error.MessageTooLarge;
}

// Zeroed memory that ends right before an inaccessible page.
const GuardedBuffer = struct {
    mapping: []u8,
    data: []u8,

    fn init(len: usize) error{OutOfMemory}!GuardedBuffer {
        const page = std.heap.pageSize();
        if (len > std.math.maxInt(usize) - 2 * page) return error.OutOfMemory;
        const usable = std.mem.alignForward(usize, len, page);

        const rc = linux.mmap(null, usable + page, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (linux.errno(rc) != .SUCCESS) return error.OutOfMemory;
        const mapping = @as([*]u8, @ptrFromInt(rc))[0 .. usable + page];
        const self = GuardedBuffer{ .mapping = mapping, .data = mapping[usable - len .. usable] };
        errdefer self.deinit();
        if (linux.errno(linux.mprotect(mapping.ptr + usable, page, .{})) != .SUCCESS) return error.OutOfMemory;
        return self;
    }

    fn deinit(self: GuardedBuffer) void {
        _ = linux.munmap(self.mapping.ptr, self.mapping.len);
    }
};

// vethPeerIndex returns the interface index of the other end of a veth pair.
// veth reports it as its first statistic; the device type is not checked, so
// only call this on veth devices.
pub fn vethPeerIndex(dev: []const u8) EthtoolError!i32 {
    const allocator = std.heap.page_allocator;
    const stats = try ethtoolStats(allocator, dev);
    defer allocator.free(stats);
    return parseVethPeerIndex(stats);
}

pub fn parseVethPeerIndex(stats: []const u64) error{ NotSupported, InvalidMessage }!i32 {
    if (stats.len == 0) return error.NotSupported;
    return std.math.cast(i32, stats[0]) orelse error.InvalidMessage;
}

// -----------------------------------------------------------------------------
// RX flow steering (n-tuple) rules
// -----------------------------------------------------------------------------

// Matches on Ethernet header fields (ETHER_FLOW). In a mask, a zero bit means
// "don't care" and an all-ones field means "must match exactly".
pub const EtherFlow = struct {
    src_mac: [6]u8 = @splat(0),
    src_mac_mask: [6]u8 = @splat(0),
    dst_mac: [6]u8 = @splat(0),
    dst_mac_mask: [6]u8 = @splat(0),
    // EtherType, in host byte order.
    eth_proto: u16 = 0,
    proto_mask: u16 = 0,
};

// IPv4 TCP/UDP match fields. Addresses are in network order as written
// (10.0.0.1 is .{ 10, 0, 0, 1 }); ports are in host byte order.
pub const TcpIp4Fields = struct {
    src_ip: [4]u8 = @splat(0),
    src_ip_mask: [4]u8 = @splat(0),
    dst_ip: [4]u8 = @splat(0),
    dst_ip_mask: [4]u8 = @splat(0),
    src_port: u16 = 0,
    src_port_mask: u16 = 0,
    dst_port: u16 = 0,
    dst_port_mask: u16 = 0,
};

// IPv6 TCP/UDP match fields. Address masks are passed to the kernel as given,
// so prefix masks work where the driver can offload them.
pub const TcpIp6Fields = struct {
    src_ip: [16]u8 = @splat(0),
    src_ip_mask: [16]u8 = @splat(0),
    dst_ip: [16]u8 = @splat(0),
    dst_ip_mask: [16]u8 = @splat(0),
    src_port: u16 = 0,
    src_port_mask: u16 = 0,
    dst_port: u16 = 0,
    dst_port_mask: u16 = 0,
};

// What a rule matches; the active member selects the ethtool flow type.
pub const NetDevRxFlowMatch = union(enum) {
    ether: EtherFlow,
    tcp4: TcpIp4Fields,
    udp4: TcpIp4Fields,
    tcp6: TcpIp6Fields,
    udp6: TcpIp6Fields,

    pub fn flowType(self: NetDevRxFlowMatch) u32 {
        return switch (self) {
            .ether => ETHER_FLOW,
            .tcp4 => TCP_V4_FLOW,
            .udp4 => UDP_V4_FLOW,
            .tcp6 => TCP_V6_FLOW,
            .udp6 => UDP_V6_FLOW,
        };
    }
};

// What a rule does with the packets it matches.
pub const NetDevRxFlowAction = struct {
    // Matching packets are discarded.
    drop: bool = false,
    // Matching packets wake the system.
    wake_on_lan: bool = false,
    // Zero to deliver to the device itself, otherwise one more than the index
    // of the virtual function that receives matching packets.
    vf: u8 = 0,
    // The receive queue, within the VF if `vf` is nonzero. With
    // `uses_rss_context` it is added to the queue the RSS context selects.
    queue: u32 = 0,
    // Matching packets are spread over the queues of `rss_context`.
    uses_rss_context: bool = false,
    rss_context: u32 = 0,
};

// An RX flow steering rule.
pub const NetDevRxFlow = struct {
    match: NetDevRxFlowMatch,
    action: NetDevRxFlowAction = .{},
    // The rule slot. RX_CLS_LOC_ANY lets the driver pick one.
    location: u32 = 0,
};

// The RX flow steering rule table of a device.
pub const NetDevRxFlowTable = struct {
    // Number of rules installed.
    rules: u32 = 0,
    // Number of rule locations, or zero if unavailable.
    size: u32 = 0,
    // The driver picks a location for RX_CLS_LOC_ANY, and may reject explicit
    // locations. Otherwise callers must choose locations themselves.
    special_locations: bool = false,
};

pub const RxFlowSpecData = struct {
    flow_type: u32,
    val: [52]u8,
    mask: [52]u8,
};

// Encode a match as the flow type and the value (h_u) and mask (m_u) halves of
// an ethtool_rx_flow_spec.
pub fn serializeRxFlowMatch(match: NetDevRxFlowMatch) RxFlowSpecData {
    var out = RxFlowSpecData{ .flow_type = match.flowType(), .val = @splat(0), .mask = @splat(0) };
    switch (match) {
        .ether => |f| {
            // struct ethhdr: destination, source, EtherType.
            out.val[0..6].* = f.dst_mac;
            out.val[6..12].* = f.src_mac;
            std.mem.writeInt(u16, out.val[12..14], f.eth_proto, .big);
            out.mask[0..6].* = f.dst_mac_mask;
            out.mask[6..12].* = f.src_mac_mask;
            std.mem.writeInt(u16, out.mask[12..14], f.proto_mask, .big);
        },
        .tcp4, .udp4 => |f| {
            out.val[0..4].* = f.src_ip;
            out.val[4..8].* = f.dst_ip;
            std.mem.writeInt(u16, out.val[8..10], f.src_port, .big);
            std.mem.writeInt(u16, out.val[10..12], f.dst_port, .big);
            out.mask[0..4].* = f.src_ip_mask;
            out.mask[4..8].* = f.dst_ip_mask;
            std.mem.writeInt(u16, out.mask[8..10], f.src_port_mask, .big);
            std.mem.writeInt(u16, out.mask[10..12], f.dst_port_mask, .big);
        },
        .tcp6, .udp6 => |f| {
            out.val[0..16].* = f.src_ip;
            out.val[16..32].* = f.dst_ip;
            std.mem.writeInt(u16, out.val[32..34], f.src_port, .big);
            std.mem.writeInt(u16, out.val[34..36], f.dst_port, .big);
            out.mask[0..16].* = f.src_ip_mask;
            out.mask[16..32].* = f.dst_ip_mask;
            std.mem.writeInt(u16, out.mask[32..34], f.src_port_mask, .big);
            std.mem.writeInt(u16, out.mask[34..36], f.dst_port_mask, .big);
        },
    }
    return out;
}

fn parseTcpIp4Fields(val: *const [52]u8, mask: *const [52]u8) TcpIp4Fields {
    return .{
        .src_ip = val[0..4].*,
        .dst_ip = val[4..8].*,
        .src_port = std.mem.readInt(u16, val[8..10], .big),
        .dst_port = std.mem.readInt(u16, val[10..12], .big),
        .src_ip_mask = mask[0..4].*,
        .dst_ip_mask = mask[4..8].*,
        .src_port_mask = std.mem.readInt(u16, mask[8..10], .big),
        .dst_port_mask = std.mem.readInt(u16, mask[10..12], .big),
    };
}

fn parseTcpIp6Fields(val: *const [52]u8, mask: *const [52]u8) TcpIp6Fields {
    return .{
        .src_ip = val[0..16].*,
        .dst_ip = val[16..32].*,
        .src_port = std.mem.readInt(u16, val[32..34], .big),
        .dst_port = std.mem.readInt(u16, val[34..36], .big),
        .src_ip_mask = mask[0..16].*,
        .dst_ip_mask = mask[16..32].*,
        .src_port_mask = std.mem.readInt(u16, mask[32..34], .big),
        .dst_port_mask = std.mem.readInt(u16, mask[34..36], .big),
    };
}

// Build the ETHTOOL_SRXCLSRLINS command for a rule. Only delivery to a queue
// of the device itself can be requested; any other action is
// error.NotImplemented.
pub fn buildRxFlowInsert(flow: NetDevRxFlow) error{NotImplemented}!EthtoolRxnfc {
    if (!std.meta.eql(flow.action, NetDevRxFlowAction{ .queue = flow.action.queue })) return error.NotImplemented;

    const spec = serializeRxFlowMatch(flow.match);
    var nfc = EthtoolRxnfc{ .cmd = ETHTOOL_SRXCLSRLINS };
    nfc.fs.flow_type = spec.flow_type;
    nfc.fs.h_u = .{ .hdata = spec.val };
    nfc.fs.m_u = .{ .hdata = spec.mask };
    nfc.fs.ring_cookie = flow.action.queue;
    nfc.fs.location = flow.location;
    return nfc;
}

fn allZero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

// Decode the rule in an ethtool_rx_flow_spec. A rule that targets an RSS
// context, does not deliver to a plain queue, uses flow extensions, has a flow
// type outside NetDevRxFlowMatch, or matches a field the typed matcher lacks
// (such as the IPv4 TOS) is error.NotImplemented; netDevRxFlowActionGet still
// decodes the action of such a rule.
pub fn parseRxFlow(fs: *const EthtoolRxFlowSpec) error{NotImplemented}!NetDevRxFlow {
    if (fs.flow_type & FLOW_RSS != 0) return error.NotImplemented;
    // Drop, wake-on-LAN and VF actions set bits above the queue index.
    if (fs.ring_cookie & ~ETHTOOL_RX_FLOW_SPEC_RING != 0) return error.NotImplemented;
    // Only the masks enabled by their extension flag take part in the match:
    // h_dest with FLOW_MAC_EXT, the VLAN fields and data with FLOW_EXT.
    const m_ext = std.mem.asBytes(&fs.m_ext);
    if (fs.flow_type & FLOW_MAC_EXT != 0 and !allZero(m_ext[2..8])) return error.NotImplemented;
    if (fs.flow_type & FLOW_EXT != 0 and !allZero(m_ext[8..20])) return error.NotImplemented;

    const val = &fs.h_u.hdata;
    const mask = &fs.m_u.hdata;
    const match: NetDevRxFlowMatch = switch (fs.flow_type & ~(FLOW_EXT | FLOW_MAC_EXT)) {
        ETHER_FLOW => .{ .ether = .{
            .dst_mac = val[0..6].*,
            .src_mac = val[6..12].*,
            .eth_proto = std.mem.readInt(u16, val[12..14], .big),
            .dst_mac_mask = mask[0..6].*,
            .src_mac_mask = mask[6..12].*,
            .proto_mask = std.mem.readInt(u16, mask[12..14], .big),
        } },
        TCP_V4_FLOW => .{ .tcp4 = parseTcpIp4Fields(val, mask) },
        UDP_V4_FLOW => .{ .udp4 = parseTcpIp4Fields(val, mask) },
        TCP_V6_FLOW => .{ .tcp6 = parseTcpIp6Fields(val, mask) },
        UDP_V6_FLOW => .{ .udp6 = parseTcpIp6Fields(val, mask) },
        else => return error.NotImplemented,
    };

    // Re-encoding the decoded mask reproduces the kernel's mask only if no
    // field outside the typed matcher takes part in the match.
    if (!std.mem.eql(u8, &serializeRxFlowMatch(match).mask, mask)) return error.NotImplemented;

    return .{
        .match = match,
        .action = .{ .queue = @truncate(fs.ring_cookie) },
        .location = fs.location,
    };
}

// Decode the action of the rule in an ETHTOOL_GRXCLSRULE reply. A ring cookie
// using bits above the VF field (some drivers encode private actions there)
// is error.NotImplemented.
pub fn parseRxFlowAction(nfc: *const EthtoolRxnfc) error{NotImplemented}!NetDevRxFlowAction {
    const cookie = nfc.fs.ring_cookie;
    if (cookie == RX_CLS_FLOW_DISC) return .{ .drop = true };
    if (cookie == RX_CLS_FLOW_WAKE) return .{ .wake_on_lan = true };
    if (cookie >> 40 != 0) return error.NotImplemented;

    var action = NetDevRxFlowAction{
        .vf = @truncate(cookie >> ETHTOOL_RX_FLOW_SPEC_RING_VF_OFF),
        .queue = @truncate(cookie & ETHTOOL_RX_FLOW_SPEC_RING),
    };
    if (nfc.fs.flow_type & FLOW_RSS != 0) {
        action.uses_rss_context = true;
        action.rss_context = nfc.rule_cnt;
    }
    return action;
}

// Decode the table description in an ETHTOOL_GRXCLSRLCNT or
// ETHTOOL_GRXCLSRLALL reply: the low 32 bits of `data` hold the table size
// and the special-location flag.
pub fn parseRxFlowTable(nfc: *const EthtoolRxnfc) NetDevRxFlowTable {
    const data: u32 = @truncate(nfc.data);
    return .{
        .rules = nfc.rule_cnt,
        .size = data & ~RX_CLS_LOC_SPECIAL,
        .special_locations = data & RX_CLS_LOC_SPECIAL != 0,
    };
}

// The size of the buffer the kernel may write for an ethtool_rxnfc command.
// ETHTOOL_GRXCLSRLALL fills in up to `rule_cnt` rule locations after the
// struct; every other command touches the struct alone.
pub fn rxnfcBufferLen(cmd: u32, rule_cnt: u32) error{RequestTooLarge}!usize {
    var len: u64 = @sizeOf(EthtoolRxnfc);
    if (cmd == ETHTOOL_GRXCLSRLALL) {
        len = @max(len, rxnfc_rule_locs_offset + @as(u64, rule_cnt) * 4);
    }
    return std.math.cast(usize, len) orelse error.RequestTooLarge;
}

// Lay an ethtool_rxnfc command out in a zeroed buffer sized for it. The
// caller frees the result.
pub fn serializeRxnfc(allocator: std.mem.Allocator, nfc: *const EthtoolRxnfc) error{ RequestTooLarge, OutOfMemory }![]u32 {
    const len = try rxnfcBufferLen(nfc.cmd, nfc.rule_cnt);
    const buf = try allocator.alloc(u32, std.math.divCeil(usize, len, 4) catch unreachable);
    @memset(buf, 0);
    @memcpy(std.mem.sliceAsBytes(buf)[0..@sizeOf(EthtoolRxnfc)], std.mem.asBytes(nfc));
    return buf;
}

// Read the rule locations out of an ETHTOOL_GRXCLSRLALL reply buffer that had
// room for `capacity` of them. The caller frees the result.
pub fn parseRxFlowLocations(allocator: std.mem.Allocator, buf: []const u8, capacity: u32) error{ InvalidMessage, OutOfMemory }![]u32 {
    if (buf.len < @sizeOf(EthtoolRxnfc)) return error.InvalidMessage;
    const nfc = nl.bytesAsValue(EthtoolRxnfc, buf);
    const n = nfc.rule_cnt;
    if (n > capacity) return error.InvalidMessage;
    if (n > (buf.len - rxnfc_rule_locs_offset) / 4) return error.InvalidMessage;

    const locs = try allocator.alloc(u32, n);
    @memcpy(std.mem.sliceAsBytes(locs), buf[rxnfc_rule_locs_offset..][0 .. @as(usize, n) * 4]);
    return locs;
}

// Run one ethtool_rxnfc command, giving the kernel a buffer sized from the
// command and copying the struct back.
fn rxnfcIoctl(allocator: std.mem.Allocator, dev: []const u8, nfc: *EthtoolRxnfc) EthtoolError!void {
    if (try rxnfcBufferLen(nfc.cmd, nfc.rule_cnt) == @sizeOf(EthtoolRxnfc)) {
        return ethtoolIoctl(dev, nfc);
    }
    const buf = try serializeRxnfc(allocator, nfc);
    defer allocator.free(buf);
    try ethtoolIoctl(dev, buf.ptr);
    nfc.* = nl.bytesAsValue(EthtoolRxnfc, std.mem.sliceAsBytes(buf));
}

// netDevRxFlowInsert inserts or updates an RX flow steering rule that directs
// matching packets to the queue `flow.action.queue`, and returns the location
// the rule ended up at. Needs CAP_NET_ADMIN.
// Equivalent to: `ethtool -N $dev flow-type ... action $queue [loc $location]`
pub fn netDevRxFlowInsert(dev: []const u8, flow: NetDevRxFlow) EthtoolError!u32 {
    var nfc = try buildRxFlowInsert(flow);
    try ethtoolIoctl(dev, &nfc);
    // With RX_CLS_LOC_ANY the kernel writes back the location it chose.
    return nfc.fs.location;
}

// netDevRxFlowDelete removes the rule at `location`. Needs CAP_NET_ADMIN.
// Equivalent to: `ethtool -N $dev delete $location`
pub fn netDevRxFlowDelete(dev: []const u8, location: u32) EthtoolError!void {
    var nfc = EthtoolRxnfc{ .cmd = ETHTOOL_SRXCLSRLDEL };
    nfc.fs.location = location;
    return ethtoolIoctl(dev, &nfc);
}

// netDevRxFlowList returns the locations of all rules on a device. The caller
// frees the returned slice.
pub fn netDevRxFlowList(allocator: std.mem.Allocator, dev: []const u8) EthtoolError![]u32 {
    var count = EthtoolRxnfc{ .cmd = ETHTOOL_GRXCLSRLCNT };
    try ethtoolIoctl(dev, &count);
    const n = count.rule_cnt;
    if (n == 0) return allocator.alloc(u32, 0);

    const nfc = EthtoolRxnfc{ .cmd = ETHTOOL_GRXCLSRLALL, .rule_cnt = n };
    const buf = try serializeRxnfc(allocator, &nfc);
    defer allocator.free(buf);
    try ethtoolIoctl(dev, buf.ptr);
    return parseRxFlowLocations(allocator, std.mem.sliceAsBytes(buf), n);
}

// netDevRxFlowTableGet describes the rule table of a device.
pub fn netDevRxFlowTableGet(dev: []const u8) EthtoolError!NetDevRxFlowTable {
    const Ctx = struct {
        dev: []const u8,

        pub fn ioctl(self: @This(), nfc: *EthtoolRxnfc) EthtoolError!void {
            return rxnfcIoctl(std.heap.page_allocator, self.dev, nfc);
        }
    };
    return rxFlowTableGetWith(Ctx{ .dev = dev });
}

// The command sequence behind netDevRxFlowTableGet. `ctx.ioctl(nfc)` runs one
// ethtool_rxnfc command and updates `nfc` with the reply.
pub fn rxFlowTableGetWith(ctx: anytype) !NetDevRxFlowTable {
    var nfc = EthtoolRxnfc{ .cmd = ETHTOOL_GRXCLSRLCNT };
    try ctx.ioctl(&nfc);
    const table = parseRxFlowTable(&nfc);
    if (table.size != 0) return table;

    // Some drivers report the size only with GRXCLSRLALL, even for an empty
    // table.
    nfc = EthtoolRxnfc{ .cmd = ETHTOOL_GRXCLSRLALL, .rule_cnt = table.rules };
    try ctx.ioctl(&nfc);
    var result = parseRxFlowTable(&nfc);
    result.special_locations = table.special_locations;
    return result;
}

// netDevRxFlowGet returns the rule at `location`. Rules this library cannot
// represent are error.NotImplemented; see parseRxFlow.
// Equivalent to: `ethtool -n $dev rule $location`
pub fn netDevRxFlowGet(dev: []const u8, location: u32) EthtoolError!NetDevRxFlow {
    var nfc = EthtoolRxnfc{ .cmd = ETHTOOL_GRXCLSRULE };
    nfc.fs.location = location;
    try ethtoolIoctl(dev, &nfc);
    return parseRxFlow(&nfc.fs);
}

// netDevRxFlowActionGet returns the action of the rule at `location`, even if
// netDevRxFlowGet cannot represent what the rule matches.
pub fn netDevRxFlowActionGet(dev: []const u8, location: u32) EthtoolError!NetDevRxFlowAction {
    var nfc = EthtoolRxnfc{ .cmd = ETHTOOL_GRXCLSRULE };
    nfc.fs.location = location;
    try ethtoolIoctl(dev, &nfc);
    return parseRxFlowAction(&nfc);
}
