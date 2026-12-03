const std = @import("std");
const nl = @import("nl.zig");

pub const GenlError = error{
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
    // The family name does not fit in GENL_NAMSIZ including its terminator.
    NameTooLong,
    // The kernel has no generic netlink family of that name.
    FamilyNotFound,
    // The attributes do not fit in the request buffer.
    RequestTooLarge,
};

// Length of a family or multicast group name, including the terminator.
pub const GENL_NAMSIZ: usize = 16;
pub const GENL_HDRLEN: usize = @sizeOf(nl.GenlMsgHdr);

pub const GENL_MIN_ID: u16 = 0x10;
pub const GENL_MAX_ID: u16 = 1023;

// The controller family, which is how every other family is resolved.
pub const GENL_ID_CTRL: u16 = 0x10;
pub const GENL_CTRL_VERSION: u8 = 2;
pub const GENL_CTRL_NAME = "nlctrl";

pub const CTRL_CMD_UNSPEC: u8 = 0;
pub const CTRL_CMD_NEWFAMILY: u8 = 1;
pub const CTRL_CMD_DELFAMILY: u8 = 2;
pub const CTRL_CMD_GETFAMILY: u8 = 3;

pub const CTRL_ATTR_UNSPEC: u16 = 0;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub const CTRL_ATTR_VERSION: u16 = 3;
pub const CTRL_ATTR_HDRSIZE: u16 = 4;
pub const CTRL_ATTR_MAXATTR: u16 = 5;
pub const CTRL_ATTR_OPS: u16 = 6;
pub const CTRL_ATTR_MCAST_GROUPS: u16 = 7;

pub const CTRL_ATTR_OP_UNSPEC: u16 = 0;
pub const CTRL_ATTR_OP_ID: u16 = 1;
pub const CTRL_ATTR_OP_FLAGS: u16 = 2;

pub const CTRL_ATTR_MCAST_GRP_UNSPEC: u16 = 0;
pub const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
pub const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

// Operation flags reported in GenlOp.flags.
pub const GENL_ADMIN_PERM: u32 = 0x01;
pub const GENL_CMD_CAP_DO: u32 = 0x02;
pub const GENL_CMD_CAP_DUMP: u32 = 0x04;
pub const GENL_CMD_CAP_HASPOL: u32 = 0x08;
pub const GENL_UNS_ADMIN_PERM: u32 = 0x10;

// A command is one byte, so a family cannot have more operations than this.
pub const max_genl_ops: usize = 256;
// Multicast groups kept per family; any beyond this are dropped when parsing.
pub const max_genl_groups: usize = 32;

const ENOENT: u32 = 2;

pub const GenlOp = struct {
    id: u32 = 0,
    flags: u32 = 0,
};

pub const GenlMulticastGroup = struct {
    id: u32 = 0,
    name: [GENL_NAMSIZ]u8 = @splat(0),
    name_len: u8 = 0,

    pub fn getName(self: *const GenlMulticastGroup) []const u8 {
        return self.name[0..self.name_len];
    }
};

// A generic netlink family as described by the controller. Everything is
// stored inline, so the value owns no memory.
pub const GenlFamily = struct {
    id: u16 = 0,
    hdr_size: u32 = 0,
    name: [GENL_NAMSIZ]u8 = @splat(0),
    name_len: u8 = 0,
    version: u32 = 0,
    max_attr: u32 = 0,
    ops: [max_genl_ops]GenlOp = @splat(.{}),
    ops_len: u16 = 0,
    groups: [max_genl_groups]GenlMulticastGroup = @splat(.{}),
    groups_len: u8 = 0,

    pub fn getName(self: *const GenlFamily) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn getOps(self: *const GenlFamily) []const GenlOp {
        return self.ops[0..self.ops_len];
    }

    pub fn getGroups(self: *const GenlFamily) []const GenlMulticastGroup {
        return self.groups[0..self.groups_len];
    }

    // The operation with the given command id, or null.
    pub fn findOp(self: *const GenlFamily, id: u32) ?GenlOp {
        for (self.getOps()) |op| {
            if (op.id == id) return op;
        }
        return null;
    }

    // The multicast group with the given name, or null.
    pub fn findGroup(self: *const GenlFamily, name: []const u8) ?GenlMulticastGroup {
        for (self.getGroups()) |*group| {
            if (std.mem.eql(u8, group.getName(), name)) return group.*;
        }
        return null;
    }
};

// Start a generic netlink request: `family_id` is the netlink message type and
// the genlmsghdr, with its reserved field zeroed, is the first payload.
pub fn genlRequest(family_id: u16, cmd: u8, version: u8, flags: u16) nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(family_id, flags);
    const hdr = nl.GenlMsgHdr{ .cmd = cmd, .version = version, .reserved = 0 };
    req.addData(std.mem.asBytes(&hdr));
    return req;
}

// Appends attributes to a request with bounds checks, without allocating.
// Nested attributes are opened with `begin` and closed with `end`.
pub const AttrWriter = struct {
    req: *nl.NetlinkRequest,

    pub fn init(req: *nl.NetlinkRequest) AttrWriter {
        return .{ .req = req };
    }

    // Append one attribute; the payload is padded to four bytes.
    pub fn put(self: AttrWriter, attr_type: u16, data: []const u8) error{RequestTooLarge}!void {
        const start = try self.begin(attr_type);
        const req = self.req;
        const padded = nl.rtaAlign(data.len);
        if (padded > req.data_buf.len - req.data_len) {
            req.data_len = start;
            return error.RequestTooLarge;
        }
        @memcpy(req.data_buf[req.data_len..][0..data.len], data);
        @memset(req.data_buf[req.data_len + data.len ..][0 .. padded - data.len], 0);
        req.data_len += padded;
        // The length field excludes the padding.
        writeLen(req, start, @sizeOf(nl.RtAttrHdr) + data.len);
    }

    // Append a NUL-terminated string attribute.
    pub fn putString(self: AttrWriter, attr_type: u16, s: []const u8) error{RequestTooLarge}!void {
        const start = try self.begin(attr_type);
        const req = self.req;
        const padded = nl.rtaAlign(s.len + 1);
        if (padded > req.data_buf.len - req.data_len) {
            req.data_len = start;
            return error.RequestTooLarge;
        }
        @memcpy(req.data_buf[req.data_len..][0..s.len], s);
        @memset(req.data_buf[req.data_len + s.len ..][0 .. padded - s.len], 0);
        req.data_len += padded;
        writeLen(req, start, @sizeOf(nl.RtAttrHdr) + s.len + 1);
    }

    // Open an attribute and return its position for `end`. Pass the type with
    // nl.NLA_F_NESTED set where the family validates strictly.
    pub fn begin(self: AttrWriter, attr_type: u16) error{RequestTooLarge}!u32 {
        const req = self.req;
        if (@sizeOf(nl.RtAttrHdr) > req.data_buf.len - req.data_len) return error.RequestTooLarge;
        const start = req.data_len;
        std.mem.writeInt(u16, req.data_buf[start..][0..2], @sizeOf(nl.RtAttrHdr), native_endian);
        std.mem.writeInt(u16, req.data_buf[start + 2 ..][0..2], attr_type, native_endian);
        req.data_len += @sizeOf(nl.RtAttrHdr);
        return start;
    }

    // Close the attribute opened at `start`, fixing up its length.
    pub fn end(self: AttrWriter, start: u32) error{RequestTooLarge}!void {
        const len = self.req.data_len - start;
        if (len > std.math.maxInt(u16)) return error.RequestTooLarge;
        writeLen(self.req, start, len);
    }

    fn writeLen(req: *nl.NetlinkRequest, start: u32, len: usize) void {
        std.mem.writeInt(u16, req.data_buf[start..][0..2], @intCast(len), native_endian);
    }
};

// genlFamilyGet resolves one generic netlink family by name.
// Equivalent to: `genl ctrl get name $name`
pub fn genlFamilyGet(sock: *nl.NetlinkSocket, name: []const u8) GenlError!GenlFamily {
    var req = try buildFamilyGetRequest(name);

    const allocator = std.heap.page_allocator;
    const msgs = req.executeAlloc(sock, allocator) catch |err| {
        if (err == error.NetlinkError and sock.last_errno == ENOENT) return error.FamilyNotFound;
        return err;
    };
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    if (msgs.len != 1) return error.InvalidMessage;
    return parseFamilyMsg(msgs[0]) orelse error.InvalidMessage;
}

// genlFamilyList gets every generic netlink family the kernel has registered.
// The caller frees the returned slice.
// Equivalent to: `genl ctrl list`
pub fn genlFamilyList(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) GenlError![]GenlFamily {
    var req = buildFamilyListRequest();

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var families: std.ArrayList(GenlFamily) = .empty;
    errdefer families.deinit(allocator);

    for (msgs) |data| {
        const family = parseFamilyMsg(data) orelse return error.InvalidMessage;
        try families.append(allocator, family);
    }

    return try families.toOwnedSlice(allocator);
}

// Build the CTRL_CMD_GETFAMILY request that looks one family up by name.
pub fn buildFamilyGetRequest(name: []const u8) error{ NameTooLong, RequestTooLarge }!nl.NetlinkRequest {
    if (name.len >= GENL_NAMSIZ) return error.NameTooLong;
    var req = genlRequest(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, GENL_CTRL_VERSION, 0);
    try AttrWriter.init(&req).putString(CTRL_ATTR_FAMILY_NAME, name);
    return req;
}

// Build the CTRL_CMD_GETFAMILY dump request.
pub fn buildFamilyListRequest() nl.NetlinkRequest {
    return genlRequest(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, GENL_CTRL_VERSION, nl.NLM_F_DUMP);
}

// Decode a CTRL_CMD_NEWFAMILY payload (genlmsghdr followed by attributes).
// Returns null for a message too short to hold the header.
pub fn parseFamilyMsg(data: []const u8) ?GenlFamily {
    if (data.len < GENL_HDRLEN) return null;

    var family = GenlFamily{};
    var iter = nl.parseAttrs(data[GENL_HDRLEN..]);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            CTRL_ATTR_FAMILY_NAME => family.name_len = copyName(&family.name, attr.data),
            CTRL_ATTR_FAMILY_ID => {
                if (attr.data.len >= 2) family.id = nl.readUint16(attr.data);
            },
            CTRL_ATTR_VERSION => {
                if (attr.data.len >= 4) family.version = nl.readUint32(attr.data);
            },
            CTRL_ATTR_HDRSIZE => {
                if (attr.data.len >= 4) family.hdr_size = nl.readUint32(attr.data);
            },
            CTRL_ATTR_MAXATTR => {
                if (attr.data.len >= 4) family.max_attr = nl.readUint32(attr.data);
            },
            CTRL_ATTR_OPS => parseOps(&family, attr.data),
            CTRL_ATTR_MCAST_GROUPS => parseGroups(&family, attr.data),
            else => {},
        }
    }
    return family;
}

// Each entry of CTRL_ATTR_OPS is a nest holding the id and flags of one
// operation; the entry's own type is just its position in the list.
fn parseOps(family: *GenlFamily, data: []const u8) void {
    family.ops_len = 0;
    var entries = nl.parseAttrs(data);
    while (entries.next()) |entry| {
        if (family.ops_len == max_genl_ops) return;
        var op = GenlOp{};
        var fields = nl.parseAttrs(entry.data);
        while (fields.next()) |field| {
            if (field.data.len < 4) continue;
            switch (field.type_) {
                CTRL_ATTR_OP_ID => op.id = nl.readUint32(field.data),
                CTRL_ATTR_OP_FLAGS => op.flags = nl.readUint32(field.data),
                else => {},
            }
        }
        family.ops[family.ops_len] = op;
        family.ops_len += 1;
    }
}

fn parseGroups(family: *GenlFamily, data: []const u8) void {
    family.groups_len = 0;
    var entries = nl.parseAttrs(data);
    while (entries.next()) |entry| {
        if (family.groups_len == max_genl_groups) return;
        var group = GenlMulticastGroup{};
        var fields = nl.parseAttrs(entry.data);
        while (fields.next()) |field| {
            switch (field.type_) {
                CTRL_ATTR_MCAST_GRP_NAME => group.name_len = copyName(&group.name, field.data),
                CTRL_ATTR_MCAST_GRP_ID => {
                    if (field.data.len >= 4) group.id = nl.readUint32(field.data);
                },
                else => {},
            }
        }
        family.groups[family.groups_len] = group;
        family.groups_len += 1;
    }
}

// Copy a possibly NUL-terminated name, cut to what the kernel allows.
fn copyName(dst: *[GENL_NAMSIZ]u8, src: []const u8) u8 {
    const text = std.mem.sliceTo(src, 0);
    const len = @min(text.len, GENL_NAMSIZ - 1);
    dst.* = @splat(0);
    @memcpy(dst[0..len], text[0..len]);
    return @intCast(len);
}

const native_endian = @import("builtin").target.cpu.arch.endian();
