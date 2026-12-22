const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");

// FRA_* attribute types of policy routing rule messages.
pub const FRA_UNSPEC: u16 = 0;
pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_GOTO: u16 = 4;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_FLOW: u16 = 11;
pub const FRA_TUN_ID: u16 = 12;
pub const FRA_SUPPRESS_IFGROUP: u16 = 13;
pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;
pub const FRA_L3MDEV: u16 = 19;
pub const FRA_UID_RANGE: u16 = 20;
pub const FRA_PROTOCOL: u16 = 21;
pub const FRA_IP_PROTO: u16 = 22;
pub const FRA_SPORT_RANGE: u16 = 23;
pub const FRA_DPORT_RANGE: u16 = 24;

// Rule actions (the `type_` of a rule; the header's action field).
pub const FR_ACT_UNSPEC: u8 = 0;
pub const FR_ACT_TO_TBL: u8 = 1;
pub const FR_ACT_GOTO: u8 = 2;
pub const FR_ACT_NOP: u8 = 3;
pub const FR_ACT_BLACKHOLE: u8 = 6;
pub const FR_ACT_UNREACHABLE: u8 = 7;
pub const FR_ACT_PROHIBIT: u8 = 8;

// Header flag: match everything the selector does not.
pub const FIB_RULE_INVERT: u32 = 0x2;

pub const RuleError = error{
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
    // Source and destination are not of the same address family.
    FamilyMismatch,
};

pub const RulePortRange = struct {
    start: u16,
    end: u16,
};

pub const RuleUidRange = struct {
    start: u32,
    end: u32,
};

// Rule represents a policy routing rule (`ip rule`). Optional fields are
// only sent, and only reported, when set.
pub const Rule = struct {
    // null lets the kernel pick a priority on add. Listed rules always carry
    // one (0 for the kernel's default rule).
    priority: ?u32 = null,
    // Address family; derived from src/dst when 0, IPv4 if neither is set.
    family: u8 = 0,
    table: u32 = 0,
    mark: u32 = 0,
    mask: ?u32 = null,
    tos: u8 = 0,
    tun_id: u64 = 0,
    // Priority of the rule to jump to; makes this a goto rule.
    goto: ?u32 = null,
    src: ?types.IPNet = null,
    dst: ?types.IPNet = null,
    flow: ?u32 = null,
    iif_name: [nl.IFNAMSIZ]u8 = @splat(0),
    iif_name_len: u8 = 0,
    oif_name: [nl.IFNAMSIZ]u8 = @splat(0),
    oif_name_len: u8 = 0,
    suppress_ifgroup: ?u32 = null,
    suppress_prefixlen: ?u32 = null,
    invert: bool = false,
    dport: ?RulePortRange = null,
    sport: ?RulePortRange = null,
    ip_proto: u8 = 0,
    uid_range: ?RuleUidRange = null,
    // Look up the table of the VRF the packet belongs to (`ip rule add
    // l3mdev`); such a rule has no table of its own.
    l3mdev: bool = false,
    // Originator of the rule (RTPROT_*).
    protocol: u8 = 0,
    // Rule action (FR_ACT_*); 0 means "look up the table".
    type_: u8 = 0,

    pub fn getIifName(self: *const Rule) []const u8 {
        return self.iif_name[0..self.iif_name_len];
    }

    pub fn getOifName(self: *const Rule) []const u8 {
        return self.oif_name[0..self.oif_name_len];
    }

    pub fn setIifName(self: *Rule, name: []const u8) error{NameTooLong}!void {
        if (name.len >= nl.IFNAMSIZ) return error.NameTooLong;
        self.iif_name = @splat(0);
        @memcpy(self.iif_name[0..name.len], name);
        self.iif_name_len = @intCast(name.len);
    }

    pub fn setOifName(self: *Rule, name: []const u8) error{NameTooLong}!void {
        if (name.len >= nl.IFNAMSIZ) return error.NameTooLong;
        self.oif_name = @splat(0);
        @memcpy(self.oif_name[0..name.len], name);
        self.oif_name_len = @intCast(name.len);
    }

    // Whether two rules describe the same rule. An unset mask and an
    // all-ones mask are the same thing for a non-zero mark, because that is
    // the mask the kernel applies by default; an unset action is a table
    // lookup.
    pub fn eql(self: *const Rule, other: *const Rule) bool {
        return self.table == other.table and
            optIPNetEql(self.src, other.src) and
            optIPNetEql(self.dst, other.dst) and
            std.mem.eql(u8, self.getOifName(), other.getOifName()) and
            std.mem.eql(u8, self.getIifName(), other.getIifName()) and
            std.meta.eql(self.priority, other.priority) and
            self.family == other.family and
            self.invert == other.invert and
            self.l3mdev == other.l3mdev and
            self.tos == other.tos and
            normalizedAction(self.type_) == normalizedAction(other.type_) and
            self.ip_proto == other.ip_proto and
            self.protocol == other.protocol and
            self.mark == other.mark and
            maskEql(self.mark, self.mask, other.mask) and
            self.tun_id == other.tun_id and
            std.meta.eql(self.goto, other.goto) and
            std.meta.eql(self.flow, other.flow) and
            std.meta.eql(self.suppress_ifgroup, other.suppress_ifgroup) and
            std.meta.eql(self.suppress_prefixlen, other.suppress_prefixlen) and
            std.meta.eql(self.dport, other.dport) and
            std.meta.eql(self.sport, other.sport) and
            std.meta.eql(self.uid_range, other.uid_range);
    }

    // The action keyword `ip rule` prints for this rule, empty for a plain
    // table lookup.
    pub fn typeString(self: *const Rule) []const u8 {
        return switch (self.type_) {
            FR_ACT_UNSPEC, FR_ACT_TO_TBL => "",
            FR_ACT_GOTO => "goto",
            FR_ACT_NOP => "nop",
            FR_ACT_BLACKHOLE => "blackhole",
            FR_ACT_UNREACHABLE => "unreachable",
            FR_ACT_PROHIBIT => "prohibit",
            else => "unknown",
        };
    }

    // Prints like `ip rule 100: from 10.0.0.0/8 to all table 254`.
    pub fn format(self: Rule, writer: anytype) !void {
        try writer.print("ip rule {d}: from ", .{self.priority orelse 0});
        try writeIPNet(writer, self.src);
        try writer.writeAll(" to ");
        try writeIPNet(writer, self.dst);
        try writer.print(" table {d}", .{self.table});
        const action = self.typeString();
        if (action.len > 0) try writer.print(" {s}", .{action});
    }
};

fn writeIPNet(writer: anytype, net: ?types.IPNet) !void {
    if (net) |n| {
        try n.ip.format(writer);
        try writer.print("/{d}", .{n.prefix_len});
    } else {
        try writer.writeAll("all");
    }
}

fn normalizedAction(action: u8) u8 {
    return if (action == FR_ACT_UNSPEC) FR_ACT_TO_TBL else action;
}

fn optIPNetEql(a: ?types.IPNet, b: ?types.IPNet) bool {
    const x = a orelse return b == null;
    const y = b orelse return false;
    return x.eql(&y);
}

fn maskEql(mark: u32, a: ?u32, b: ?u32) bool {
    if (std.meta.eql(a, b)) return true;
    if (mark == 0) return false;
    const full: u32 = 0xFFFFFFFF;
    return (a == null and b.? == full) or (b == null and a.? == full);
}

// Which fields of the template ruleListFiltered compares.
pub const RuleFilterMask = packed struct {
    src: bool = false,
    dst: bool = false,
    table: bool = false,
    tos: bool = false,
    priority: bool = false,
    mark: bool = false,
    mask: bool = false,
};

// ruleAdd adds a policy routing rule.
// Equivalent to: `ip rule add`
pub fn ruleAdd(sock: *nl.NetlinkSocket, rule: *const Rule) RuleError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWRULE, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildRuleRequest(&req, rule);
    return execute(sock, &req);
}

// ruleDel deletes a policy routing rule.
// Equivalent to: `ip rule del`
pub fn ruleDel(sock: *nl.NetlinkSocket, rule: *const Rule) RuleError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELRULE, nl.NLM_F_ACK);
    try buildRuleRequest(&req, rule);
    return execute(sock, &req);
}

// ruleList lists the rules of an address family (nl.FAMILY_ALL for every
// family). The caller frees the slice.
// Equivalent to: `ip rule list`
pub fn ruleList(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) ![]Rule {
    return ruleListFiltered(sock, family, null, .{}, allocator);
}

// ruleListFiltered lists the rules that match the fields of `filter`
// selected by `mask`. The caller frees the slice.
pub fn ruleListFiltered(
    sock: *nl.NetlinkSocket,
    family: u8,
    filter: ?*const Rule,
    mask: RuleFilterMask,
    allocator: std.mem.Allocator,
) ![]Rule {
    var req = nl.NetlinkRequest.init(nl.RTM_GETRULE, nl.NLM_F_DUMP);
    // The dump header is a fib_rule_hdr, which has the layout of rtmsg; the
    // kernel's strict checking rejects anything longer.
    var msg = nl.RtMsg{ .family = family };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var rules: std.ArrayList(Rule) = .empty;
    errdefer rules.deinit(allocator);

    for (msgs) |data| {
        const rule = parseRuleMsg(data) orelse continue;
        if (filter) |f| {
            if (!ruleMatches(&rule, f, mask)) continue;
        }
        try rules.append(allocator, rule);
    }
    return try rules.toOwnedSlice(allocator);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) RuleError!void {
    try req.executeDiscard(sock);
}

// A missing prefix and a zero-length prefix both mean "all": the kernel
// omits the address of a /0 selector, whatever address it was given.
fn selectorEql(a: ?types.IPNet, b: ?types.IPNet) bool {
    const a_all = a == null or a.?.prefix_len == 0;
    const b_all = b == null or b.?.prefix_len == 0;
    if (a_all or b_all) return a_all and b_all;
    return a.?.eql(&b.?);
}

// Whether `rule` matches the fields of `filter` selected by `mask`.
pub fn ruleMatches(rule: *const Rule, filter: *const Rule, mask: RuleFilterMask) bool {
    if (mask.src and !selectorEql(rule.src, filter.src)) return false;
    if (mask.dst and !selectorEql(rule.dst, filter.dst)) return false;
    if (mask.table and filter.table != nl.RT_TABLE_UNSPEC and rule.table != filter.table) return false;
    if (mask.tos and rule.tos != filter.tos) return false;
    if (mask.priority and !std.meta.eql(rule.priority, filter.priority)) return false;
    if (mask.mark and rule.mark != filter.mark) return false;
    if (mask.mask and !std.meta.eql(rule.mask, filter.mask)) return false;
    return true;
}

fn addAttr(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) void {
    var attr = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer attr.deinit();
    req.addRtAttr(&attr);
}

// Fill `req` with the rule header and attributes describing `rule`. Whether
// the request creates a rule is read from the request's flags: only then
// does an unset action default to a table lookup.
pub fn buildRuleRequest(req: *nl.NetlinkRequest, rule: *const Rule) error{FamilyMismatch}!void {
    var family: u8 = if (rule.family != 0) rule.family else nl.FAMILY_V4;
    if (rule.dst) |dst| family = nl.getIPFamily(dst.ip);
    if (rule.src) |src| {
        const src_family = nl.getIPFamily(src.ip);
        if (rule.dst != null and src_family != family) return error.FamilyMismatch;
        family = src_family;
    }

    var action = rule.type_;
    if (action == FR_ACT_UNSPEC and req.hdr.flags & nl.NLM_F_CREATE != 0) action = FR_ACT_TO_TBL;
    if (rule.goto != null) action = FR_ACT_GOTO;

    // fib_rule_hdr shares the layout of rtmsg: protocol and scope are its
    // reserved bytes, type is the action.
    var msg = nl.RtMsg{
        .family = family,
        .dst_len = if (rule.dst) |dst| dst.prefix_len else 0,
        .src_len = if (rule.src) |src| src.prefix_len else 0,
        .tos = rule.tos,
        .table = if (rule.table < 256) @intCast(rule.table) else nl.RT_TABLE_UNSPEC,
        .type_ = action,
        .flags = if (rule.invert) FIB_RULE_INVERT else 0,
    };
    req.addData(std.mem.asBytes(&msg));

    if (rule.dst) |dst| addAttr(req, FRA_DST, dst.ip.toBytes());
    if (rule.src) |src| addAttr(req, FRA_SRC, src.ip.toBytes());

    if (rule.priority) |priority| addAttr(req, FRA_PRIORITY, &nl.uint32Attr(priority));
    if (rule.mark != 0 or rule.mask != null) addAttr(req, FRA_FWMARK, &nl.uint32Attr(rule.mark));
    if (rule.mask) |mask| addAttr(req, FRA_FWMASK, &nl.uint32Attr(mask));
    if (rule.flow) |flow| addAttr(req, FRA_FLOW, &nl.uint32Attr(flow));
    if (rule.tun_id > 0) {
        // The tunnel id is a big-endian 64-bit value on the wire.
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, rule.tun_id, .big);
        addAttr(req, FRA_TUN_ID, &buf);
    }
    if (rule.table >= 256) addAttr(req, FRA_TABLE, &nl.uint32Attr(rule.table));
    if (rule.suppress_prefixlen) |len| addAttr(req, FRA_SUPPRESS_PREFIXLEN, &nl.uint32Attr(len));
    if (rule.suppress_ifgroup) |group| addAttr(req, FRA_SUPPRESS_IFGROUP, &nl.uint32Attr(group));
    if (rule.l3mdev) addAttr(req, FRA_L3MDEV, &nl.uint8Attr(1));
    // The name buffers always hold a terminating zero after the name.
    if (rule.iif_name_len > 0) addAttr(req, FRA_IIFNAME, rule.iif_name[0 .. rule.iif_name_len + 1]);
    if (rule.oif_name_len > 0) addAttr(req, FRA_OIFNAME, rule.oif_name[0 .. rule.oif_name_len + 1]);
    if (rule.goto) |target| addAttr(req, FRA_GOTO, &nl.uint32Attr(target));
    if (rule.ip_proto > 0) addAttr(req, FRA_IP_PROTO, &nl.uint8Attr(rule.ip_proto));
    if (rule.dport) |range| addAttr(req, FRA_DPORT_RANGE, &portRangeBytes(range));
    if (rule.sport) |range| addAttr(req, FRA_SPORT_RANGE, &portRangeBytes(range));
    if (rule.uid_range) |range| {
        var buf: [8]u8 = undefined;
        buf[0..4].* = nl.uint32Attr(range.start);
        buf[4..8].* = nl.uint32Attr(range.end);
        addAttr(req, FRA_UID_RANGE, &buf);
    }
    if (rule.protocol > 0) addAttr(req, FRA_PROTOCOL, &nl.uint8Attr(rule.protocol));
}

fn portRangeBytes(range: RulePortRange) [4]u8 {
    var buf: [4]u8 = undefined;
    buf[0..2].* = nl.uint16Attr(range.start);
    buf[2..4].* = nl.uint16Attr(range.end);
    return buf;
}

fn copyName(dst: *[nl.IFNAMSIZ]u8, len: *u8, data: []const u8) void {
    const end = std.mem.indexOfScalar(u8, data, 0) orelse data.len;
    const n = @min(end, nl.IFNAMSIZ - 1);
    dst.* = @splat(0);
    @memcpy(dst[0..n], data[0..n]);
    len.* = @intCast(n);
}

// Decode an RTM_NEWRULE payload (rule header followed by attributes).
// Returns null for a message too short to hold the header.
pub fn parseRuleMsg(data: []const u8) ?Rule {
    if (data.len < @sizeOf(nl.RtMsg)) return null;
    const msg = nl.bytesAsValue(nl.RtMsg, data);

    var rule = Rule{
        // The kernel's default rule has priority 0 and omits the attribute.
        .priority = 0,
        .family = msg.family,
        .tos = msg.tos,
        .table = msg.table,
        .type_ = msg.type_,
        .invert = msg.flags & FIB_RULE_INVERT != 0,
    };

    var iter = nl.parseAttrs(data[@sizeOf(nl.RtMsg)..]);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            FRA_TABLE => {
                if (d.len >= 4) rule.table = nl.readUint32(d);
            },
            FRA_SRC => {
                if (nl.Address.fromSlice(d)) |ip| {
                    rule.src = .{ .ip = ip, .prefix_len = msg.src_len };
                } else |_| {}
            },
            FRA_DST => {
                if (nl.Address.fromSlice(d)) |ip| {
                    rule.dst = .{ .ip = ip, .prefix_len = msg.dst_len };
                } else |_| {}
            },
            FRA_FWMARK => {
                if (d.len >= 4) rule.mark = nl.readUint32(d);
            },
            FRA_FWMASK => {
                if (d.len >= 4) rule.mask = nl.readUint32(d);
            },
            FRA_TUN_ID => {
                if (d.len >= 8) rule.tun_id = std.mem.readInt(u64, d[0..8], .big);
            },
            FRA_IIFNAME => copyName(&rule.iif_name, &rule.iif_name_len, d),
            FRA_OIFNAME => copyName(&rule.oif_name, &rule.oif_name_len, d),
            FRA_SUPPRESS_PREFIXLEN => {
                // All ones is how the kernel reports "not set".
                if (d.len >= 4 and nl.readUint32(d) != 0xFFFFFFFF) rule.suppress_prefixlen = nl.readUint32(d);
            },
            FRA_SUPPRESS_IFGROUP => {
                if (d.len >= 4 and nl.readUint32(d) != 0xFFFFFFFF) rule.suppress_ifgroup = nl.readUint32(d);
            },
            FRA_FLOW => {
                if (d.len >= 4) rule.flow = nl.readUint32(d);
            },
            FRA_GOTO => {
                if (d.len >= 4) rule.goto = nl.readUint32(d);
            },
            FRA_PRIORITY => {
                if (d.len >= 4) rule.priority = nl.readUint32(d);
            },
            FRA_IP_PROTO => {
                if (d.len >= 1) rule.ip_proto = d[0];
            },
            FRA_DPORT_RANGE => {
                if (d.len >= 4) rule.dport = .{ .start = nl.readUint16(d), .end = nl.readUint16(d[2..]) };
            },
            FRA_SPORT_RANGE => {
                if (d.len >= 4) rule.sport = .{ .start = nl.readUint16(d), .end = nl.readUint16(d[2..]) };
            },
            FRA_UID_RANGE => {
                if (d.len >= 8) rule.uid_range = .{ .start = nl.readUint32(d), .end = nl.readUint32(d[4..]) };
            },
            FRA_L3MDEV => {
                if (d.len >= 1) rule.l3mdev = d[0] != 0;
            },
            FRA_PROTOCOL => {
                if (d.len >= 1) rule.protocol = d[0];
            },
            else => {},
        }
    }
    return rule;
}
