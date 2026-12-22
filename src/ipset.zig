const std = @import("std");
const nl = @import("nl.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

// =============================================================================
// Constants (linux/netfilter/nfnetlink.h, linux/netfilter/ipset/ip_set.h)
// =============================================================================

pub const NFNL_SUBSYS_IPSET: u16 = 6;
pub const NFNETLINK_V0: u8 = 0;

// Newest and oldest protocol versions the kernel speaks. Requests are sent
// with IPSET_PROTOCOL_MIN, which every kernel accepts.
pub const IPSET_PROTOCOL: u8 = 7;
pub const IPSET_PROTOCOL_MIN: u8 = 6;

// Maximum length of set and type names, terminating NUL included.
pub const IPSET_MAXNAMELEN: usize = 32;
// Maximum comment length, terminating NUL excluded.
pub const IPSET_MAX_COMMENT_SIZE: usize = 255;
// IFNAMSIZ: maximum interface name length, terminating NUL included.
pub const IPSET_IFNAMSIZ: usize = 16;

pub const IPSET_CMD_NONE: u8 = 0;
pub const IPSET_CMD_PROTOCOL: u8 = 1;
pub const IPSET_CMD_CREATE: u8 = 2;
pub const IPSET_CMD_DESTROY: u8 = 3;
pub const IPSET_CMD_FLUSH: u8 = 4;
pub const IPSET_CMD_RENAME: u8 = 5;
pub const IPSET_CMD_SWAP: u8 = 6;
pub const IPSET_CMD_LIST: u8 = 7;
pub const IPSET_CMD_SAVE: u8 = 8;
pub const IPSET_CMD_ADD: u8 = 9;
pub const IPSET_CMD_DEL: u8 = 10;
pub const IPSET_CMD_TEST: u8 = 11;
pub const IPSET_CMD_HEADER: u8 = 12;
pub const IPSET_CMD_TYPE: u8 = 13;
pub const IPSET_CMD_GET_BYNAME: u8 = 14;
pub const IPSET_CMD_GET_BYINDEX: u8 = 15;

// Attributes at command level.
pub const IPSET_ATTR_UNSPEC: u16 = 0;
pub const IPSET_ATTR_PROTOCOL: u16 = 1;
pub const IPSET_ATTR_SETNAME: u16 = 2;
pub const IPSET_ATTR_TYPENAME: u16 = 3;
pub const IPSET_ATTR_SETNAME2: u16 = IPSET_ATTR_TYPENAME;
pub const IPSET_ATTR_REVISION: u16 = 4;
pub const IPSET_ATTR_FAMILY: u16 = 5;
pub const IPSET_ATTR_FLAGS: u16 = 6;
pub const IPSET_ATTR_DATA: u16 = 7;
pub const IPSET_ATTR_ADT: u16 = 8;
pub const IPSET_ATTR_LINENO: u16 = 9;
pub const IPSET_ATTR_PROTOCOL_MIN: u16 = 10;
pub const IPSET_ATTR_REVISION_MIN: u16 = IPSET_ATTR_PROTOCOL_MIN;
pub const IPSET_ATTR_INDEX: u16 = 11;

// Attributes shared by create, add, del and test (inside IPSET_ATTR_DATA).
pub const IPSET_ATTR_IP: u16 = 1;
pub const IPSET_ATTR_IP_FROM: u16 = IPSET_ATTR_IP;
pub const IPSET_ATTR_IP_TO: u16 = 2;
pub const IPSET_ATTR_CIDR: u16 = 3;
pub const IPSET_ATTR_PORT: u16 = 4;
pub const IPSET_ATTR_PORT_FROM: u16 = IPSET_ATTR_PORT;
pub const IPSET_ATTR_PORT_TO: u16 = 5;
pub const IPSET_ATTR_TIMEOUT: u16 = 6;
pub const IPSET_ATTR_PROTO: u16 = 7;
pub const IPSET_ATTR_CADT_FLAGS: u16 = 8;
pub const IPSET_ATTR_CADT_LINENO: u16 = IPSET_ATTR_LINENO;
pub const IPSET_ATTR_MARK: u16 = 10;
pub const IPSET_ATTR_MARKMASK: u16 = 11;
pub const IPSET_ATTR_BITMASK: u16 = 12;
pub const IPSET_ATTR_CADT_MAX: u16 = 16;

// Create-only attributes. They share their numbers with the entry-only
// attributes below; which meaning applies depends on the command.
pub const IPSET_ATTR_INITVAL: u16 = 17;
pub const IPSET_ATTR_HASHSIZE: u16 = 18;
pub const IPSET_ATTR_MAXELEM: u16 = 19;
pub const IPSET_ATTR_NETMASK: u16 = 20;
pub const IPSET_ATTR_BUCKETSIZE: u16 = 21;
pub const IPSET_ATTR_RESIZE: u16 = 22;
pub const IPSET_ATTR_SIZE: u16 = 23;
// Reported by the kernel only.
pub const IPSET_ATTR_ELEMENTS: u16 = 24;
pub const IPSET_ATTR_REFERENCES: u16 = 25;
pub const IPSET_ATTR_MEMSIZE: u16 = 26;

// Entry-only (add/del/test) attributes.
pub const IPSET_ATTR_ETHER: u16 = 17;
pub const IPSET_ATTR_NAME: u16 = 18;
pub const IPSET_ATTR_NAMEREF: u16 = 19;
pub const IPSET_ATTR_IP2: u16 = 20;
pub const IPSET_ATTR_CIDR2: u16 = 21;
pub const IPSET_ATTR_IP2_TO: u16 = 22;
pub const IPSET_ATTR_IFACE: u16 = 23;
pub const IPSET_ATTR_BYTES: u16 = 24;
pub const IPSET_ATTR_PACKETS: u16 = 25;
pub const IPSET_ATTR_COMMENT: u16 = 26;
pub const IPSET_ATTR_SKBMARK: u16 = 27;
pub const IPSET_ATTR_SKBPRIO: u16 = 28;
pub const IPSET_ATTR_SKBQUEUE: u16 = 29;
pub const IPSET_ATTR_PAD: u16 = 30;

// Attributes inside a nested IP address attribute.
pub const IPSET_ATTR_IPADDR_IPV4: u16 = 1;
pub const IPSET_ATTR_IPADDR_IPV6: u16 = 2;

// Flags carried in IPSET_ATTR_CADT_FLAGS.
pub const IPSET_FLAG_BEFORE: u32 = 1 << 0;
pub const IPSET_FLAG_PHYSDEV: u32 = 1 << 1;
pub const IPSET_FLAG_NOMATCH: u32 = 1 << 2;
pub const IPSET_FLAG_WITH_COUNTERS: u32 = 1 << 3;
pub const IPSET_FLAG_WITH_COMMENT: u32 = 1 << 4;
pub const IPSET_FLAG_WITH_FORCEADD: u32 = 1 << 5;
pub const IPSET_FLAG_WITH_SKBINFO: u32 = 1 << 6;
pub const IPSET_FLAG_IFACE_WILDCARD: u32 = 1 << 7;

// Error codes private to ipset, returned by the kernel in place of an errno.
pub const IPSET_ERR_PRIVATE: u32 = 4096;
pub const IPSET_ERR_PROTOCOL: u32 = 4097;
pub const IPSET_ERR_FIND_TYPE: u32 = 4098;
pub const IPSET_ERR_MAX_SETS: u32 = 4099;
pub const IPSET_ERR_BUSY: u32 = 4100;
pub const IPSET_ERR_EXIST_SETNAME2: u32 = 4101;
pub const IPSET_ERR_TYPE_MISMATCH: u32 = 4102;
pub const IPSET_ERR_EXIST: u32 = 4103;
pub const IPSET_ERR_INVALID_CIDR: u32 = 4104;
pub const IPSET_ERR_INVALID_NETMASK: u32 = 4105;
pub const IPSET_ERR_INVALID_FAMILY: u32 = 4106;
pub const IPSET_ERR_TIMEOUT: u32 = 4107;
pub const IPSET_ERR_REFERENCED: u32 = 4108;
pub const IPSET_ERR_IPADDR_IPV4: u32 = 4109;
pub const IPSET_ERR_IPADDR_IPV6: u32 = 4110;
pub const IPSET_ERR_COUNTER: u32 = 4111;
pub const IPSET_ERR_COMMENT: u32 = 4112;
pub const IPSET_ERR_INVALID_MARKMASK: u32 = 4113;
pub const IPSET_ERR_SKBINFO: u32 = 4114;
pub const IPSET_ERR_BITMASK_NETMASK_EXCL: u32 = 4115;
// Codes from here on are defined per set type and overlap between types.
pub const IPSET_ERR_TYPE_SPECIFIC: u32 = 4352;

// =============================================================================
// Errors
// =============================================================================

// The ipset-private error codes as Zig errors. The numeric code stays
// available in `sock.last_errno`.
pub const IpsetKernelError = error{
    // A private code without a name of its own (4096, or unassigned).
    IpsetPrivate,
    IpsetProtocol,
    IpsetFindType,
    IpsetMaxSets,
    IpsetBusy,
    IpsetExistSetname2,
    IpsetTypeMismatch,
    // Create: the set exists. Add: the entry exists. Del and test: the entry
    // does not exist.
    IpsetExist,
    IpsetInvalidCidr,
    IpsetInvalidNetmask,
    IpsetInvalidFamily,
    IpsetTimeout,
    IpsetReferenced,
    IpsetIpaddrIpv4,
    IpsetIpaddrIpv6,
    IpsetCounter,
    IpsetComment,
    IpsetInvalidMarkmask,
    IpsetSkbinfo,
    IpsetBitmaskNetmaskExcl,
    // A code at or above IPSET_ERR_TYPE_SPECIFIC; its meaning depends on the
    // set type (for hash types 4352 means the set is full).
    IpsetTypeSpecific,
};

// The request cannot be encoded.
pub const BuildError = error{
    // A set, type or interface name does not fit the kernel's fixed buffer.
    NameTooLong,
    // A name or comment contains a NUL byte.
    InvalidName,
    CommentTooLong,
    RequestTooLarge,
};

pub const ParseError = error{ InvalidMessage, OutOfMemory };

pub const IpsetError = IpsetKernelError || BuildError || error{
    // The kernel rejected the request with an ordinary errno, available in
    // `sock.last_errno`.
    NetlinkError,
    SendFailed,
    RecvFailed,
    ShortRead,
    WrongSenderPid,
    InvalidMessage,
    OutOfMemory,
    DumpInterrupted,
};

// Map an errno reported by the kernel to its ipset error. Returns null for
// ordinary errno values (below IPSET_ERR_PRIVATE).
pub fn ipsetErrorFromErrno(errno: u32) ?IpsetKernelError {
    if (errno < IPSET_ERR_PRIVATE) return null;
    if (errno >= IPSET_ERR_TYPE_SPECIFIC) return error.IpsetTypeSpecific;
    return switch (errno) {
        IPSET_ERR_PROTOCOL => error.IpsetProtocol,
        IPSET_ERR_FIND_TYPE => error.IpsetFindType,
        IPSET_ERR_MAX_SETS => error.IpsetMaxSets,
        IPSET_ERR_BUSY => error.IpsetBusy,
        IPSET_ERR_EXIST_SETNAME2 => error.IpsetExistSetname2,
        IPSET_ERR_TYPE_MISMATCH => error.IpsetTypeMismatch,
        IPSET_ERR_EXIST => error.IpsetExist,
        IPSET_ERR_INVALID_CIDR => error.IpsetInvalidCidr,
        IPSET_ERR_INVALID_NETMASK => error.IpsetInvalidNetmask,
        IPSET_ERR_INVALID_FAMILY => error.IpsetInvalidFamily,
        IPSET_ERR_TIMEOUT => error.IpsetTimeout,
        IPSET_ERR_REFERENCED => error.IpsetReferenced,
        IPSET_ERR_IPADDR_IPV4 => error.IpsetIpaddrIpv4,
        IPSET_ERR_IPADDR_IPV6 => error.IpsetIpaddrIpv6,
        IPSET_ERR_COUNTER => error.IpsetCounter,
        IPSET_ERR_COMMENT => error.IpsetComment,
        IPSET_ERR_INVALID_MARKMASK => error.IpsetInvalidMarkmask,
        IPSET_ERR_SKBINFO => error.IpsetSkbinfo,
        IPSET_ERR_BITMASK_NETMASK_EXCL => error.IpsetBitmaskNetmaskExcl,
        else => error.IpsetPrivate,
    };
}

// =============================================================================
// Types
// =============================================================================

// IPSetEntry is one element of a set, used for adding, testing, deleting and
// listing. Which fields are meaningful depends on the set type.
pub const IPSetEntry = struct {
    comment: [IPSET_MAX_COMMENT_SIZE]u8 = @splat(0),
    comment_len: u8 = 0,
    mac: ?[6]u8 = null,
    ip: ?nl.Address = null,
    // Prefix length of `ip`; 0 means not set.
    cidr: u8 = 0,
    // Seconds until the entry expires.
    timeout: ?u32 = null,
    // Counters. Add: the initial values, which only a set created with
    // counters accepts. Ignored by del and test.
    packets: ?u64 = null,
    bytes: ?u64 = null,
    // IP protocol number (e.g. 6 for TCP). Required together with `port` by
    // the hash:*,port types and must stay unset for bitmap:port.
    protocol: ?u8 = null,
    port: ?u16 = null,
    ip2: ?nl.Address = null,
    cidr2: u8 = 0,
    iface: [IPSET_IFNAMSIZ]u8 = @splat(0),
    iface_len: u8 = 0,
    mark: ?u32 = null,

    // Add: overwrite an existing entry instead of failing with IpsetExist.
    // Del: do not fail when the entry is missing.
    replace: bool = false,

    pub fn getComment(self: *const IPSetEntry) []const u8 {
        return self.comment[0..self.comment_len];
    }

    pub fn setComment(self: *IPSetEntry, comment: []const u8) error{CommentTooLong}!void {
        if (comment.len > IPSET_MAX_COMMENT_SIZE) return error.CommentTooLong;
        @memcpy(self.comment[0..comment.len], comment);
        self.comment_len = @intCast(comment.len);
    }

    pub fn getIface(self: *const IPSetEntry) []const u8 {
        return self.iface[0..@min(self.iface_len, self.iface.len)];
    }

    pub fn setIface(self: *IPSetEntry, name: []const u8) error{NameTooLong}!void {
        if (name.len >= IPSET_IFNAMSIZ) return error.NameTooLong;
        @memcpy(self.iface[0..name.len], name);
        self.iface_len = @intCast(name.len);
    }
};

// IPSetResult is a listed set: its header and its entries. `entries` is
// allocated; release it with `deinit`.
pub const IPSetResult = struct {
    nfgenmsg: nl.NfGenMsg = .{},
    protocol: u8 = 0,
    protocol_min_version: u8 = 0,
    revision: u8 = 0,
    family: u8 = 0,
    flags: u8 = 0,
    set_name: [IPSET_MAXNAMELEN]u8 = @splat(0),
    set_name_len: u8 = 0,
    type_name: [IPSET_MAXNAMELEN]u8 = @splat(0),
    type_name_len: u8 = 0,
    mark_mask: u32 = 0,

    // Range of the bitmap types.
    ip_from: ?nl.Address = null,
    ip_to: ?nl.Address = null,
    port_from: u16 = 0,
    port_to: u16 = 0,

    hash_size: u32 = 0,
    num_entries: u32 = 0,
    max_elements: u32 = 0,
    references: u32 = 0,
    size_in_memory: u32 = 0,
    // IPSET_FLAG_WITH_* bits the set was created with.
    cadt_flags: u32 = 0,
    // Default timeout of the set, null when it has none.
    timeout: ?u32 = null,
    line_no: u32 = 0,

    entries: []IPSetEntry = &.{},

    pub fn getSetName(self: *const IPSetResult) []const u8 {
        return self.set_name[0..self.set_name_len];
    }

    pub fn getTypeName(self: *const IPSetResult) []const u8 {
        return self.type_name[0..self.type_name_len];
    }

    // Free `entries`. `allocator` must be the one the result was listed with.
    pub fn deinit(self: *IPSetResult, allocator: std.mem.Allocator) void {
        allocator.free(self.entries);
        self.entries = &.{};
    }
};

// Free a slice returned by ipsetListAll, entries included.
pub fn freeIpsetResults(allocator: std.mem.Allocator, results: []IPSetResult) void {
    for (results) |*r| r.deinit(allocator);
    allocator.free(results);
}

// IpsetCreateOptions are the options for creating a set.
pub const IpsetCreateOptions = struct {
    // Do not fail when a set of the same name and type already exists.
    replace: bool = false,
    // Default timeout of entries in seconds; null creates a set without
    // timeout support.
    timeout: ?u32 = null,
    counters: bool = false,
    comments: bool = false,
    skbinfo: bool = false,

    // Address family; 0 selects IPv4. Ignored by hash:mac and bitmap:port.
    family: u8 = 0,
    // Set type revision; 0 picks the lowest revision supporting the requested
    // options (see ipsetDefaultRevision).
    revision: u8 = 0,
    // Address range of bitmap:ip style sets.
    ip_from: ?nl.Address = null,
    ip_to: ?nl.Address = null,
    // Port range of bitmap:port sets.
    port_from: u16 = 0,
    port_to: u16 = 0,
    // 0 leaves the kernel default (65536). The kernel divides the limit over
    // the regions of the hash table and refuses an entry once both its region
    // and the whole set are full, so a set whose table has grown large takes
    // slightly more entries than this.
    max_elements: u32 = 0,
    // Initial hash size of hash types; 0 leaves the kernel default (1024).
    hash_size: u32 = 0,
};

pub const IpsetProtocolVersion = struct {
    protocol: u8,
    // 0 when the kernel does not report a minimum (protocol 6 only kernels).
    min_protocol: u8,
};

// =============================================================================
// Operations
// =============================================================================

// ipsetProtocol returns the ipset protocol versions the kernel supports.
pub fn ipsetProtocol(sock: *nl.NetlinkSocket) IpsetError!IpsetProtocolVersion {
    var req = newIpsetRequest(IPSET_CMD_PROTOCOL);
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    return parseIpsetProtocolMsgs(msgs);
}

// ipsetCreate creates a new set.
// Equivalent to: `ipset create $name $type_name ...`
pub fn ipsetCreate(sock: *nl.NetlinkSocket, name: []const u8, type_name: []const u8, options: IpsetCreateOptions) IpsetError!void {
    var req = newIpsetRequest(IPSET_CMD_CREATE);
    try buildIpsetCreateRequest(&req, name, type_name, options);
    return executeAck(sock, &req) catch |err| {
        // For a set name that is taken the kernel answers with plain EEXIST,
        // not with one of its ipset error codes.
        if (err == error.NetlinkError and sock.last_errno == @backingInt(std.os.linux.E.EXIST)) return error.IpsetExist;
        return err;
    };
}

// ipsetDestroy destroys a set.
// Equivalent to: `ipset destroy $name`
pub fn ipsetDestroy(sock: *nl.NetlinkSocket, name: []const u8) IpsetError!void {
    var req = newIpsetRequest(IPSET_CMD_DESTROY);
    try buildIpsetNameRequest(&req, name);
    return executeAck(sock, &req);
}

// ipsetFlush removes all entries of a set.
// Equivalent to: `ipset flush $name`
pub fn ipsetFlush(sock: *nl.NetlinkSocket, name: []const u8) IpsetError!void {
    var req = newIpsetRequest(IPSET_CMD_FLUSH);
    try buildIpsetNameRequest(&req, name);
    return executeAck(sock, &req);
}

// ipsetSwap exchanges the contents of two sets of the same type.
// Equivalent to: `ipset swap $name $other_name`
pub fn ipsetSwap(sock: *nl.NetlinkSocket, name: []const u8, other_name: []const u8) IpsetError!void {
    var req = newIpsetRequest(IPSET_CMD_SWAP);
    try buildIpsetSwapRequest(&req, name, other_name);
    return executeAck(sock, &req);
}

// ipsetList dumps one set. The caller owns the result and must call
// `deinit(allocator)` on it.
// Equivalent to: `ipset list $name`
pub fn ipsetList(sock: *nl.NetlinkSocket, name: []const u8, allocator: std.mem.Allocator) IpsetError!IPSetResult {
    var req = newIpsetRequest(IPSET_CMD_LIST);
    try buildIpsetNameRequest(&req, name);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    // An existing set always yields at least its header message.
    if (msgs.len == 0) return error.InvalidMessage;
    return parseIpsetMsgs(allocator, msgs);
}

// ipsetListAll dumps every set. The caller owns the result and releases it
// with `freeIpsetResults(allocator, results)`.
// Equivalent to: `ipset list`
pub fn ipsetListAll(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) IpsetError![]IPSetResult {
    var req = newIpsetRequest(IPSET_CMD_LIST);
    const msgs = try execute(sock, &req, allocator);
    defer freeMsgs(allocator, msgs);
    return parseIpsetListAll(allocator, msgs);
}

// ipsetAdd adds an entry to a set.
// Equivalent to: `ipset add $name $entry`
pub fn ipsetAdd(sock: *nl.NetlinkSocket, name: []const u8, entry: *const IPSetEntry) IpsetError!void {
    var req = newIpsetRequest(IPSET_CMD_ADD);
    try buildIpsetEntryRequest(&req, IPSET_CMD_ADD, name, entry);
    return executeAck(sock, &req);
}

// ipsetDel deletes an entry from a set.
// Equivalent to: `ipset del $name $entry`
pub fn ipsetDel(sock: *nl.NetlinkSocket, name: []const u8, entry: *const IPSetEntry) IpsetError!void {
    var req = newIpsetRequest(IPSET_CMD_DEL);
    try buildIpsetEntryRequest(&req, IPSET_CMD_DEL, name, entry);
    return executeAck(sock, &req);
}

// ipsetTest reports whether an entry is in a set.
// Equivalent to: `ipset test $name $entry`
pub fn ipsetTest(sock: *nl.NetlinkSocket, name: []const u8, entry: *const IPSetEntry) IpsetError!bool {
    var req = newIpsetRequest(IPSET_CMD_TEST);
    try buildIpsetEntryRequest(&req, IPSET_CMD_TEST, name, entry);
    executeAck(sock, &req) catch |err| switch (err) {
        // The kernel answers a failed membership test with IPSET_ERR_EXIST.
        error.IpsetExist => return false,
        else => return err,
    };
    return true;
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest, allocator: std.mem.Allocator) IpsetError![][]u8 {
    return req.executeAlloc(sock, allocator) catch |err| switch (err) {
        // Only a kernel rejection carries an errno; `last_errno` is stale
        // for every other failure and must not be interpreted.
        error.NetlinkError => return ipsetErrorFromErrno(sock.last_errno) orelse error.NetlinkError,
        else => |e| return e,
    };
}

fn executeAck(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) IpsetError!void {
    const allocator = std.heap.page_allocator;
    const msgs = try execute(sock, req, allocator);
    freeMsgs(allocator, msgs);
}

// =============================================================================
// Request encoding
// =============================================================================

// The netlink flags (besides NLM_F_REQUEST) each command is sent with.
pub fn ipsetFlags(cmd: u8) u16 {
    return switch (cmd) {
        IPSET_CMD_CREATE => nl.NLM_F_ACK | nl.NLM_F_CREATE,
        IPSET_CMD_DESTROY,
        IPSET_CMD_FLUSH,
        IPSET_CMD_RENAME,
        IPSET_CMD_SWAP,
        IPSET_CMD_TEST,
        IPSET_CMD_ADD,
        IPSET_CMD_DEL,
        => nl.NLM_F_ACK,
        IPSET_CMD_LIST, IPSET_CMD_SAVE => nl.NLM_F_ACK | nl.NLM_F_DUMP,
        else => 0,
    };
}

// Start a request for `cmd`: the nfgenmsg header followed by the protocol
// version attribute every ipset command begins with.
pub fn newIpsetRequest(cmd: u8) nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init((NFNL_SUBSYS_IPSET << 8) | @as(u16, cmd), ipsetFlags(cmd));
    const msg = nl.NfGenMsg{
        .family = std.os.linux.AF.NETLINK,
        .version = NFNETLINK_V0,
        .res_id = 0,
    };
    req.addData(std.mem.asBytes(&msg));
    // Cannot fail: the buffer is empty apart from the 4-byte header.
    putAttr(&req, IPSET_ATTR_PROTOCOL, &.{IPSET_PROTOCOL_MIN}) catch unreachable;
    return req;
}

// Append one attribute, padded to 4 bytes, checking the remaining space.
fn putAttrZ(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8, nul_terminate: bool) error{RequestTooLarge}!void {
    const hdr_len = @sizeOf(nl.RtAttrHdr);
    const len = hdr_len + data.len + @intFromBool(nul_terminate);
    if (len > std.math.maxInt(u16)) return error.RequestTooLarge;
    const aligned: usize = nl.rtaAlign(len);
    if (req.data_buf.len - req.data_len < aligned) return error.RequestTooLarge;

    const buf = req.data_buf[req.data_len..][0..aligned];
    @memset(buf, 0);
    std.mem.writeInt(u16, buf[0..2], @intCast(len), native_endian);
    std.mem.writeInt(u16, buf[2..4], attr_type, native_endian);
    @memcpy(buf[hdr_len..][0..data.len], data);
    req.data_len += @intCast(aligned);
}

fn putAttr(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) error{RequestTooLarge}!void {
    return putAttrZ(req, attr_type, data, false);
}

// Open a nested attribute; returns the offset to pass to nestEnd.
fn nestBegin(req: *nl.NetlinkRequest, attr_type: u16) error{RequestTooLarge}!u32 {
    const start = req.data_len;
    try putAttr(req, attr_type | nl.NLA_F_NESTED, &.{});
    return start;
}

fn nestEnd(req: *nl.NetlinkRequest, start: u32) error{RequestTooLarge}!void {
    const len = req.data_len - start;
    if (len > std.math.maxInt(u16)) return error.RequestTooLarge;
    std.mem.writeInt(u16, req.data_buf[start..][0..2], @intCast(len), native_endian);
}

// Append a NUL-terminated set, type or interface name. `max_len` is the size
// of the kernel buffer including the NUL.
fn putName(req: *nl.NetlinkRequest, attr_type: u16, name: []const u8, max_len: usize) BuildError!void {
    if (name.len >= max_len) return error.NameTooLong;
    if (std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidName;
    try putAttrZ(req, attr_type, name, true);
}

fn putU32BE(req: *nl.NetlinkRequest, attr_type: u16, value: u32) error{RequestTooLarge}!void {
    try putAttr(req, attr_type | nl.NLA_F_NET_BYTEORDER, &nl.uint32AttrBE(value));
}

fn putU64BE(req: *nl.NetlinkRequest, attr_type: u16, value: u64) error{RequestTooLarge}!void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .big);
    try putAttr(req, attr_type | nl.NLA_F_NET_BYTEORDER, &buf);
}

// An address travels as a nested attribute holding one IPv4 or IPv6 child.
fn putAddress(req: *nl.NetlinkRequest, attr_type: u16, addr: nl.Address) error{RequestTooLarge}!void {
    const nest = try nestBegin(req, attr_type);
    const inner: u16 = switch (addr) {
        .v4 => IPSET_ATTR_IPADDR_IPV4,
        .v6 => IPSET_ATTR_IPADDR_IPV6,
    };
    try putAttr(req, inner | nl.NLA_F_NET_BYTEORDER, addr.toBytes());
    try nestEnd(req, nest);
}

fn createOptionFlags(options: IpsetCreateOptions) u32 {
    var flags: u32 = 0;
    if (options.comments) flags |= IPSET_FLAG_WITH_COMMENT;
    if (options.counters) flags |= IPSET_FLAG_WITH_COUNTERS;
    if (options.skbinfo) flags |= IPSET_FLAG_WITH_SKBINFO;
    return flags;
}

// The lowest revision of a set type that supports the given
// IPSET_FLAG_WITH_* features. The revision numbers differ per type and only
// the types listed here are known; every other type gets revision 0, with
// which the kernel accepts these features too.
pub fn ipsetDefaultRevision(type_name: []const u8, feature_flags: u32) u8 {
    const eql = std.mem.eql;
    if (eql(u8, type_name, "hash:ip,port") or eql(u8, type_name, "hash:ip,port,ip")) {
        if (feature_flags & IPSET_FLAG_WITH_SKBINFO != 0) return 5;
        if (feature_flags & IPSET_FLAG_WITH_FORCEADD != 0) return 4;
        if (feature_flags & IPSET_FLAG_WITH_COMMENT != 0) return 3;
        if (feature_flags & IPSET_FLAG_WITH_COUNTERS != 0) return 2;
        return 1;
    }
    if (eql(u8, type_name, "hash:ip,port,net") or eql(u8, type_name, "hash:net,port")) {
        if (feature_flags & IPSET_FLAG_WITH_SKBINFO != 0) return 7;
        if (feature_flags & IPSET_FLAG_WITH_FORCEADD != 0) return 6;
        if (feature_flags & IPSET_FLAG_WITH_COMMENT != 0) return 5;
        if (feature_flags & IPSET_FLAG_WITH_COUNTERS != 0) return 4;
        if (feature_flags & IPSET_FLAG_NOMATCH != 0) return 3;
        return 2;
    }
    if (eql(u8, type_name, "hash:ip")) {
        if (feature_flags & IPSET_FLAG_WITH_SKBINFO != 0) return 4;
        if (feature_flags & IPSET_FLAG_WITH_FORCEADD != 0) return 3;
        if (feature_flags & IPSET_FLAG_WITH_COMMENT != 0) return 2;
        return 1;
    }
    return 0;
}

// Complete an IPSET_CMD_CREATE request started with newIpsetRequest.
pub fn buildIpsetCreateRequest(req: *nl.NetlinkRequest, name: []const u8, type_name: []const u8, options: IpsetCreateOptions) BuildError!void {
    // Without NLM_F_EXCL the kernel accepts an existing identical set.
    if (!options.replace) req.hdr.flags |= nl.NLM_F_EXCL;

    try putName(req, IPSET_ATTR_SETNAME, name, IPSET_MAXNAMELEN);
    try putName(req, IPSET_ATTR_TYPENAME, type_name, IPSET_MAXNAMELEN);

    const cadt_flags = createOptionFlags(options);
    const revision = if (options.revision != 0) options.revision else ipsetDefaultRevision(type_name, cadt_flags);
    try putAttr(req, IPSET_ATTR_REVISION, &.{revision});

    const is_bitmap_port = std.mem.eql(u8, type_name, "bitmap:port");
    // hash:mac and bitmap:port are family independent and must say so.
    const family: u8 = if (is_bitmap_port or std.mem.eql(u8, type_name, "hash:mac"))
        nl.FAMILY_ALL
    else if (options.family != 0)
        options.family
    else
        nl.FAMILY_V4;
    try putAttr(req, IPSET_ATTR_FAMILY, &.{family});

    const data = try nestBegin(req, IPSET_ATTR_DATA);
    if (options.ip_from) |ip| try putAddress(req, IPSET_ATTR_IP_FROM, ip);
    if (options.ip_to) |ip| try putAddress(req, IPSET_ATTR_IP_TO, ip);
    if (is_bitmap_port) {
        try putAttr(req, IPSET_ATTR_PORT_FROM | nl.NLA_F_NET_BYTEORDER, &nl.uint16AttrBE(options.port_from));
        try putAttr(req, IPSET_ATTR_PORT_TO | nl.NLA_F_NET_BYTEORDER, &nl.uint16AttrBE(options.port_to));
    }
    if (options.hash_size != 0) try putU32BE(req, IPSET_ATTR_HASHSIZE, options.hash_size);
    if (options.max_elements != 0) try putU32BE(req, IPSET_ATTR_MAXELEM, options.max_elements);
    if (options.timeout) |timeout| try putU32BE(req, IPSET_ATTR_TIMEOUT, timeout);
    if (cadt_flags != 0) try putU32BE(req, IPSET_ATTR_CADT_FLAGS, cadt_flags);
    try nestEnd(req, data);
}

// Complete a request that names a single set: destroy, flush, or list.
pub fn buildIpsetNameRequest(req: *nl.NetlinkRequest, name: []const u8) BuildError!void {
    try putName(req, IPSET_ATTR_SETNAME, name, IPSET_MAXNAMELEN);
}

// Complete an IPSET_CMD_SWAP request.
pub fn buildIpsetSwapRequest(req: *nl.NetlinkRequest, name: []const u8, other_name: []const u8) BuildError!void {
    try putName(req, IPSET_ATTR_SETNAME, name, IPSET_MAXNAMELEN);
    try putName(req, IPSET_ATTR_SETNAME2, other_name, IPSET_MAXNAMELEN);
}

// Complete an IPSET_CMD_ADD, IPSET_CMD_DEL or IPSET_CMD_TEST request.
pub fn buildIpsetEntryRequest(req: *nl.NetlinkRequest, cmd: u8, name: []const u8, entry: *const IPSetEntry) BuildError!void {
    try putName(req, IPSET_ATTR_SETNAME, name, IPSET_MAXNAMELEN);
    if (!entry.replace) req.hdr.flags |= nl.NLM_F_EXCL;

    const data = try nestBegin(req, IPSET_ATTR_DATA);

    if (entry.comment_len > 0) {
        const comment = entry.getComment();
        if (std.mem.indexOfScalar(u8, comment, 0) != null) return error.InvalidName;
        try putAttrZ(req, IPSET_ATTR_COMMENT, comment, true);
    }
    if (entry.timeout) |timeout| try putU32BE(req, IPSET_ATTR_TIMEOUT, timeout);
    if (entry.ip) |ip| try putAddress(req, IPSET_ATTR_IP, ip);
    if (entry.mac) |mac| try putAttr(req, IPSET_ATTR_ETHER, &mac);
    if (entry.cidr != 0) try putAttr(req, IPSET_ATTR_CIDR, &.{entry.cidr});
    if (entry.ip2) |ip| try putAddress(req, IPSET_ATTR_IP2, ip);
    if (entry.cidr2 != 0) try putAttr(req, IPSET_ATTR_CIDR2, &.{entry.cidr2});
    // The protocol is sent only when asked for: bitmap:port takes a bare
    // port and rejects a request that carries a protocol.
    if (entry.protocol) |proto| try putAttr(req, IPSET_ATTR_PROTO, &.{proto});
    if (entry.port) |port| try putAttr(req, IPSET_ATTR_PORT | nl.NLA_F_NET_BYTEORDER, &nl.uint16AttrBE(port));
    if (entry.iface_len > 0) {
        if (entry.iface_len >= IPSET_IFNAMSIZ) return error.NameTooLong;
        try putName(req, IPSET_ATTR_IFACE, entry.getIface(), IPSET_IFNAMSIZ);
    }
    if (entry.mark) |mark| try putU32BE(req, IPSET_ATTR_MARK, mark);
    // A test request that carries counters would add them to the entry's.
    if (cmd == IPSET_CMD_ADD) {
        if (entry.packets) |packets| try putU64BE(req, IPSET_ATTR_PACKETS, packets);
        if (entry.bytes) |bytes| try putU64BE(req, IPSET_ATTR_BYTES, bytes);
    }
    if (cmd != IPSET_CMD_TEST) try putU32BE(req, IPSET_ATTR_LINENO, 0);

    try nestEnd(req, data);
}

// =============================================================================
// Message decoding
// =============================================================================

const attr_flag_mask: u16 = nl.NLA_F_NESTED | nl.NLA_F_NET_BYTEORDER;

const Attr = struct {
    raw_type: u16,
    data: []const u8,

    fn id(self: Attr) u16 {
        return self.raw_type & ~attr_flag_mask;
    }

    fn readU8(self: Attr) error{InvalidMessage}!u8 {
        if (self.data.len < 1) return error.InvalidMessage;
        return self.data[0];
    }

    fn readU16BE(self: Attr) error{InvalidMessage}!u16 {
        if (self.data.len < 2) return error.InvalidMessage;
        return std.mem.readInt(u16, self.data[0..2], .big);
    }

    // The attribute's own flag says whether the integer is big-endian.
    fn endian(self: Attr) std.builtin.Endian {
        return if (self.raw_type & nl.NLA_F_NET_BYTEORDER != 0) .big else native_endian;
    }

    fn readU32(self: Attr) error{InvalidMessage}!u32 {
        if (self.data.len < 4) return error.InvalidMessage;
        return std.mem.readInt(u32, self.data[0..4], self.endian());
    }

    fn readU64(self: Attr) error{InvalidMessage}!u64 {
        if (self.data.len < 8) return error.InvalidMessage;
        return std.mem.readInt(u64, self.data[0..8], self.endian());
    }

    // Copy a NUL-terminated string into a fixed buffer.
    fn readString(self: Attr, buf: []u8, len: *u8) error{InvalidMessage}!void {
        const end = std.mem.indexOfScalar(u8, self.data, 0) orelse self.data.len;
        if (end > buf.len) return error.InvalidMessage;
        @memcpy(buf[0..end], self.data[0..end]);
        len.* = @intCast(end);
    }

    // Decode a nested address attribute; null when it holds no address.
    fn readAddress(self: Attr) error{InvalidMessage}!?nl.Address {
        var addr: ?nl.Address = null;
        var iter = AttrIterator{ .data = self.data };
        while (try iter.next()) |a| {
            switch (a.id()) {
                IPSET_ATTR_IPADDR_IPV4 => {
                    if (a.data.len != 4) return error.InvalidMessage;
                    addr = .{ .v4 = a.data[0..4].* };
                },
                IPSET_ATTR_IPADDR_IPV6 => {
                    if (a.data.len != 16) return error.InvalidMessage;
                    addr = .{ .v6 = a.data[0..16].* };
                },
                else => {},
            }
        }
        return addr;
    }
};

// Unlike nl.parseAttrs this iterator keeps the flag bits of the type and
// reports an attribute that overruns the buffer instead of ending silently.
const AttrIterator = struct {
    data: []const u8,
    offset: usize = 0,

    fn next(self: *AttrIterator) error{InvalidMessage}!?Attr {
        const rest = self.data[self.offset..];
        if (rest.len == 0) return null;
        const hdr_len = @sizeOf(nl.RtAttrHdr);
        if (rest.len < hdr_len) return error.InvalidMessage;

        const len = std.mem.readInt(u16, rest[0..2], native_endian);
        const raw_type = std.mem.readInt(u16, rest[2..4], native_endian);
        if (len < hdr_len or len > rest.len) return error.InvalidMessage;

        self.offset += @min(nl.rtaAlign(len), rest.len);
        return .{ .raw_type = raw_type, .data = rest[hdr_len..len] };
    }
};

// Decode the reply to IPSET_CMD_PROTOCOL.
pub fn parseIpsetProtocolMsgs(msgs: []const []const u8) error{InvalidMessage}!IpsetProtocolVersion {
    var version: ?u8 = null;
    var min_version: u8 = 0;
    for (msgs) |msg| {
        if (msg.len < @sizeOf(nl.NfGenMsg)) return error.InvalidMessage;
        var iter = AttrIterator{ .data = msg[@sizeOf(nl.NfGenMsg)..] };
        while (try iter.next()) |attr| {
            switch (attr.id()) {
                IPSET_ATTR_PROTOCOL => version = try attr.readU8(),
                IPSET_ATTR_PROTOCOL_MIN => min_version = try attr.readU8(),
                else => {},
            }
        }
    }
    return .{
        .protocol = version orelse return error.InvalidMessage,
        .min_protocol = min_version,
    };
}

// Decode one IPSET_CMD_LIST message (nfgenmsg followed by attributes) into
// `result`, appending the entries it carries to `entries`. Fields the message
// does not mention keep their value, so the continuation messages of a large
// set can be folded into the same result.
pub fn parseIpsetMsg(allocator: std.mem.Allocator, result: *IPSetResult, entries: *std.ArrayList(IPSetEntry), msg: []const u8) ParseError!void {
    if (msg.len < @sizeOf(nl.NfGenMsg)) return error.InvalidMessage;
    result.nfgenmsg = nl.bytesAsValue(nl.NfGenMsg, msg);

    var iter = AttrIterator{ .data = msg[@sizeOf(nl.NfGenMsg)..] };
    while (try iter.next()) |attr| {
        switch (attr.id()) {
            IPSET_ATTR_PROTOCOL => result.protocol = try attr.readU8(),
            IPSET_ATTR_SETNAME => try attr.readString(result.set_name[0 .. IPSET_MAXNAMELEN - 1], &result.set_name_len),
            IPSET_ATTR_TYPENAME => try attr.readString(result.type_name[0 .. IPSET_MAXNAMELEN - 1], &result.type_name_len),
            IPSET_ATTR_REVISION => result.revision = try attr.readU8(),
            IPSET_ATTR_FAMILY => result.family = try attr.readU8(),
            IPSET_ATTR_FLAGS => result.flags = try attr.readU8(),
            IPSET_ATTR_DATA => try parseHeaderData(result, attr.data),
            IPSET_ATTR_ADT => {
                var adt = AttrIterator{ .data = attr.data };
                while (try adt.next()) |item| {
                    if (item.id() != IPSET_ATTR_DATA) continue;
                    try entries.append(allocator, try parseIpsetEntry(item.data));
                }
            },
            IPSET_ATTR_PROTOCOL_MIN => result.protocol_min_version = try attr.readU8(),
            else => {},
        }
    }
}

// The set header: the create-time parameters and the kernel's statistics.
fn parseHeaderData(result: *IPSetResult, data: []const u8) error{InvalidMessage}!void {
    var iter = AttrIterator{ .data = data };
    while (try iter.next()) |attr| {
        switch (attr.id()) {
            IPSET_ATTR_HASHSIZE => result.hash_size = try attr.readU32(),
            IPSET_ATTR_MAXELEM => result.max_elements = try attr.readU32(),
            IPSET_ATTR_TIMEOUT => result.timeout = try attr.readU32(),
            IPSET_ATTR_ELEMENTS => result.num_entries = try attr.readU32(),
            IPSET_ATTR_REFERENCES => result.references = try attr.readU32(),
            IPSET_ATTR_MEMSIZE => result.size_in_memory = try attr.readU32(),
            IPSET_ATTR_CADT_FLAGS => result.cadt_flags = try attr.readU32(),
            IPSET_ATTR_IP_FROM => {
                if (try attr.readAddress()) |ip| result.ip_from = ip;
            },
            IPSET_ATTR_IP_TO => {
                if (try attr.readAddress()) |ip| result.ip_to = ip;
            },
            IPSET_ATTR_PORT_FROM => result.port_from = try attr.readU16BE(),
            IPSET_ATTR_PORT_TO => result.port_to = try attr.readU16BE(),
            IPSET_ATTR_CADT_LINENO => result.line_no = try attr.readU32(),
            IPSET_ATTR_MARKMASK => result.mark_mask = try attr.readU32(),
            else => {},
        }
    }
}

// Decode the attributes of one listed entry (the payload of an
// IPSET_ATTR_DATA nested in IPSET_ATTR_ADT).
pub fn parseIpsetEntry(data: []const u8) error{InvalidMessage}!IPSetEntry {
    var entry = IPSetEntry{};
    var iter = AttrIterator{ .data = data };
    while (try iter.next()) |attr| {
        switch (attr.id()) {
            IPSET_ATTR_TIMEOUT => entry.timeout = try attr.readU32(),
            IPSET_ATTR_BYTES => entry.bytes = try attr.readU64(),
            IPSET_ATTR_PACKETS => entry.packets = try attr.readU64(),
            IPSET_ATTR_ETHER => {
                if (attr.data.len < 6) return error.InvalidMessage;
                entry.mac = attr.data[0..6].*;
            },
            IPSET_ATTR_COMMENT => try attr.readString(&entry.comment, &entry.comment_len),
            IPSET_ATTR_IP => {
                if (try attr.readAddress()) |ip| entry.ip = ip;
            },
            IPSET_ATTR_IP2 => {
                if (try attr.readAddress()) |ip| entry.ip2 = ip;
            },
            IPSET_ATTR_CIDR => entry.cidr = try attr.readU8(),
            IPSET_ATTR_CIDR2 => entry.cidr2 = try attr.readU8(),
            IPSET_ATTR_PORT => entry.port = try attr.readU16BE(),
            IPSET_ATTR_PROTO => entry.protocol = try attr.readU8(),
            IPSET_ATTR_IFACE => {
                // The buffer keeps room for a NUL, as the kernel's does.
                try attr.readString(entry.iface[0 .. IPSET_IFNAMSIZ - 1], &entry.iface_len);
            },
            IPSET_ATTR_MARK => entry.mark = try attr.readU32(),
            else => {},
        }
    }
    return entry;
}

// Fold all messages of a single-set dump into one result. The caller owns
// the result and must call `deinit(allocator)` on it.
pub fn parseIpsetMsgs(allocator: std.mem.Allocator, msgs: []const []const u8) ParseError!IPSetResult {
    var result = IPSetResult{};
    var entries: std.ArrayList(IPSetEntry) = .empty;
    errdefer entries.deinit(allocator);
    for (msgs) |msg| try parseIpsetMsg(allocator, &result, &entries, msg);
    result.entries = try entries.toOwnedSlice(allocator);
    return result;
}

// Whether `msg` opens a new set in a dump of all sets. The kernel splits a
// large set over several messages; only the first carries the type name.
fn startsNewSet(msg: []const u8, current: *const IPSetResult) error{InvalidMessage}!bool {
    if (msg.len < @sizeOf(nl.NfGenMsg)) return error.InvalidMessage;
    var same_name = false;
    var iter = AttrIterator{ .data = msg[@sizeOf(nl.NfGenMsg)..] };
    while (try iter.next()) |attr| {
        switch (attr.id()) {
            IPSET_ATTR_TYPENAME => return true,
            IPSET_ATTR_SETNAME => {
                const end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
                same_name = std.mem.eql(u8, attr.data[0..end], current.getSetName());
            },
            else => {},
        }
    }
    return !same_name;
}

// Decode the messages of a dump of all sets into one result per set. Release
// the returned slice with `freeIpsetResults`.
pub fn parseIpsetListAll(allocator: std.mem.Allocator, msgs: []const []const u8) ParseError![]IPSetResult {
    var results: std.ArrayList(IPSetResult) = .empty;
    errdefer {
        for (results.items) |*r| r.deinit(allocator);
        results.deinit(allocator);
    }

    var current = IPSetResult{};
    var entries: std.ArrayList(IPSetEntry) = .empty;
    errdefer entries.deinit(allocator);
    var open = false;

    for (msgs) |msg| {
        if (open and try startsNewSet(msg, &current)) {
            try results.ensureUnusedCapacity(allocator, 1);
            current.entries = try entries.toOwnedSlice(allocator);
            results.appendAssumeCapacity(current);
            current = .{};
        }
        open = true;
        try parseIpsetMsg(allocator, &current, &entries, msg);
    }
    if (open) {
        try results.ensureUnusedCapacity(allocator, 1);
        current.entries = try entries.toOwnedSlice(allocator);
        results.appendAssumeCapacity(current);
    }

    return try results.toOwnedSlice(allocator);
}
