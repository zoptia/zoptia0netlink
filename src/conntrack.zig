const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");

pub const ConntrackError = error{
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
    // The flow cannot be expressed as a request: the family is neither IPv4
    // nor IPv6, or a tuple address is missing or of the other family.
    InvalidFlow,
    // Only TCP and SCTP protocol details can be sent to the kernel.
    UnsupportedProtoInfo,
    // Zone listing only exists for the conntrack table.
    UnsupportedTable,
    // conntrackDeleteFilters: the kernel refused to delete at least one
    // matching flow. The other matching flows were still deleted.
    DeleteFailed,
};

// nfnetlink subsystems (linux/netfilter/nfnetlink.h). The netlink message
// type of a netfilter request is `(subsystem << 8) | message`.
pub const NFNL_SUBSYS_NONE: u8 = 0;
pub const NFNL_SUBSYS_CTNETLINK: u8 = 1;
pub const NFNL_SUBSYS_CTNETLINK_EXP: u8 = 2;
pub const NFNL_SUBSYS_QUEUE: u8 = 3;
pub const NFNL_SUBSYS_ULOG: u8 = 4;
pub const NFNL_SUBSYS_OSF: u8 = 5;
pub const NFNL_SUBSYS_IPSET: u8 = 6;
pub const NFNL_SUBSYS_ACCT: u8 = 7;
pub const NFNL_SUBSYS_CTNETLINK_TIMEOUT: u8 = 8;
pub const NFNL_SUBSYS_CTHELPER: u8 = 9;
pub const NFNL_SUBSYS_NFTABLES: u8 = 10;
pub const NFNL_SUBSYS_NFT_COMPAT: u8 = 11;
pub const NFNL_SUBSYS_HOOK: u8 = 12;

pub const NFNETLINK_V0: u8 = 0;

// enum cntl_msg_types
pub const IPCTNL_MSG_CT_NEW: u8 = 0;
pub const IPCTNL_MSG_CT_GET: u8 = 1;
pub const IPCTNL_MSG_CT_DELETE: u8 = 2;
pub const IPCTNL_MSG_CT_GET_CTRZERO: u8 = 3;
pub const IPCTNL_MSG_CT_GET_STATS_CPU: u8 = 4;
pub const IPCTNL_MSG_CT_GET_STATS: u8 = 5;
pub const IPCTNL_MSG_CT_GET_DYING: u8 = 6;
pub const IPCTNL_MSG_CT_GET_UNCONFIRMED: u8 = 7;

// enum ctattr_type
pub const CTA_UNSPEC: u16 = 0;
pub const CTA_TUPLE_ORIG: u16 = 1;
pub const CTA_TUPLE_REPLY: u16 = 2;
pub const CTA_STATUS: u16 = 3;
pub const CTA_PROTOINFO: u16 = 4;
pub const CTA_HELP: u16 = 5;
pub const CTA_NAT_SRC: u16 = 6;
pub const CTA_TIMEOUT: u16 = 7;
pub const CTA_MARK: u16 = 8;
pub const CTA_COUNTERS_ORIG: u16 = 9;
pub const CTA_COUNTERS_REPLY: u16 = 10;
pub const CTA_USE: u16 = 11;
pub const CTA_ID: u16 = 12;
pub const CTA_NAT_DST: u16 = 13;
pub const CTA_TUPLE_MASTER: u16 = 14;
pub const CTA_SEQ_ADJ_ORIG: u16 = 15;
pub const CTA_SEQ_ADJ_REPLY: u16 = 16;
pub const CTA_SECMARK: u16 = 17;
pub const CTA_ZONE: u16 = 18;
pub const CTA_SECCTX: u16 = 19;
pub const CTA_TIMESTAMP: u16 = 20;
pub const CTA_MARK_MASK: u16 = 21;
pub const CTA_LABELS: u16 = 22;
pub const CTA_LABELS_MASK: u16 = 23;
pub const CTA_SYNPROXY: u16 = 24;
pub const CTA_FILTER: u16 = 25;
pub const CTA_STATUS_MASK: u16 = 26;
pub const CTA_TIMESTAMP_EVENT: u16 = 27;

// enum ctattr_expect: the attributes of the expect table, which has a
// numbering of its own.
pub const CTA_EXPECT_MASTER: u16 = 1;
pub const CTA_EXPECT_TUPLE: u16 = 2;
pub const CTA_EXPECT_MASK: u16 = 3;
pub const CTA_EXPECT_TIMEOUT: u16 = 4;
pub const CTA_EXPECT_ID: u16 = 5;
pub const CTA_EXPECT_HELP_NAME: u16 = 6;
pub const CTA_EXPECT_ZONE: u16 = 7;
pub const CTA_EXPECT_FLAGS: u16 = 8;
pub const CTA_EXPECT_CLASS: u16 = 9;
pub const CTA_EXPECT_NAT: u16 = 10;
pub const CTA_EXPECT_FN: u16 = 11;

// enum ctattr_tuple
pub const CTA_TUPLE_IP: u16 = 1;
pub const CTA_TUPLE_PROTO: u16 = 2;
pub const CTA_TUPLE_ZONE: u16 = 3;

// enum ctattr_ip
pub const CTA_IP_V4_SRC: u16 = 1;
pub const CTA_IP_V4_DST: u16 = 2;
pub const CTA_IP_V6_SRC: u16 = 3;
pub const CTA_IP_V6_DST: u16 = 4;

// enum ctattr_l4proto
pub const CTA_PROTO_NUM: u16 = 1;
pub const CTA_PROTO_SRC_PORT: u16 = 2;
pub const CTA_PROTO_DST_PORT: u16 = 3;
pub const CTA_PROTO_ICMP_ID: u16 = 4;
pub const CTA_PROTO_ICMP_TYPE: u16 = 5;
pub const CTA_PROTO_ICMP_CODE: u16 = 6;
pub const CTA_PROTO_ICMPV6_ID: u16 = 7;
pub const CTA_PROTO_ICMPV6_TYPE: u16 = 8;
pub const CTA_PROTO_ICMPV6_CODE: u16 = 9;

// enum ctattr_protoinfo
pub const CTA_PROTOINFO_TCP: u16 = 1;
pub const CTA_PROTOINFO_DCCP: u16 = 2;
pub const CTA_PROTOINFO_SCTP: u16 = 3;

// enum ctattr_protoinfo_tcp
pub const CTA_PROTOINFO_TCP_STATE: u16 = 1;
pub const CTA_PROTOINFO_TCP_WSCALE_ORIGINAL: u16 = 2;
pub const CTA_PROTOINFO_TCP_WSCALE_REPLY: u16 = 3;
pub const CTA_PROTOINFO_TCP_FLAGS_ORIGINAL: u16 = 4;
pub const CTA_PROTOINFO_TCP_FLAGS_REPLY: u16 = 5;

// enum ctattr_protoinfo_dccp
pub const CTA_PROTOINFO_DCCP_STATE: u16 = 1;
pub const CTA_PROTOINFO_DCCP_ROLE: u16 = 2;
pub const CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ: u16 = 3;

// enum ctattr_protoinfo_sctp
pub const CTA_PROTOINFO_SCTP_STATE: u16 = 1;
pub const CTA_PROTOINFO_SCTP_VTAG_ORIGINAL: u16 = 2;
pub const CTA_PROTOINFO_SCTP_VTAG_REPLY: u16 = 3;

// enum ctattr_counters
pub const CTA_COUNTERS_PACKETS: u16 = 1;
pub const CTA_COUNTERS_BYTES: u16 = 2;

// enum ctattr_tstamp
pub const CTA_TIMESTAMP_START: u16 = 1;
pub const CTA_TIMESTAMP_STOP: u16 = 2;

// enum ip_conntrack_status: bits of ConntrackFlow.status.
pub const IPS_EXPECTED: u32 = 1 << 0;
pub const IPS_SEEN_REPLY: u32 = 1 << 1;
pub const IPS_ASSURED: u32 = 1 << 2;
pub const IPS_CONFIRMED: u32 = 1 << 3;
pub const IPS_SRC_NAT: u32 = 1 << 4;
pub const IPS_DST_NAT: u32 = 1 << 5;
pub const IPS_NAT_MASK: u32 = IPS_DST_NAT | IPS_SRC_NAT;
pub const IPS_SEQ_ADJUST: u32 = 1 << 6;
pub const IPS_SRC_NAT_DONE: u32 = 1 << 7;
pub const IPS_DST_NAT_DONE: u32 = 1 << 8;
pub const IPS_NAT_DONE_MASK: u32 = IPS_DST_NAT_DONE | IPS_SRC_NAT_DONE;
pub const IPS_DYING: u32 = 1 << 9;
pub const IPS_FIXED_TIMEOUT: u32 = 1 << 10;
pub const IPS_TEMPLATE: u32 = 1 << 11;
pub const IPS_UNTRACKED: u32 = 1 << 12;
// The kernel reuses the retired "untracked" bit to mark NAT clash entries.
pub const IPS_NAT_CLASH: u32 = IPS_UNTRACKED;
pub const IPS_HELPER: u32 = 1 << 13;
pub const IPS_OFFLOAD: u32 = 1 << 14;
pub const IPS_HW_OFFLOAD: u32 = 1 << 15;

// enum tcp_conntrack: values of ProtoInfoTCP.state.
pub const TCP_CONNTRACK_NONE: u8 = 0;
pub const TCP_CONNTRACK_SYN_SENT: u8 = 1;
pub const TCP_CONNTRACK_SYN_RECV: u8 = 2;
pub const TCP_CONNTRACK_ESTABLISHED: u8 = 3;
pub const TCP_CONNTRACK_FIN_WAIT: u8 = 4;
pub const TCP_CONNTRACK_CLOSE_WAIT: u8 = 5;
pub const TCP_CONNTRACK_LAST_ACK: u8 = 6;
pub const TCP_CONNTRACK_TIME_WAIT: u8 = 7;
pub const TCP_CONNTRACK_CLOSE: u8 = 8;
pub const TCP_CONNTRACK_LISTEN: u8 = 9;
pub const TCP_CONNTRACK_SYN_SENT2: u8 = TCP_CONNTRACK_LISTEN;
pub const TCP_CONNTRACK_MAX: u8 = 10;
pub const TCP_CONNTRACK_IGNORE: u8 = 11;

// enum sctp_conntrack: values of ProtoInfoSCTP.state.
pub const SCTP_CONNTRACK_NONE: u8 = 0;
pub const SCTP_CONNTRACK_CLOSED: u8 = 1;
pub const SCTP_CONNTRACK_COOKIE_WAIT: u8 = 2;
pub const SCTP_CONNTRACK_COOKIE_ECHOED: u8 = 3;
pub const SCTP_CONNTRACK_ESTABLISHED: u8 = 4;
pub const SCTP_CONNTRACK_SHUTDOWN_SENT: u8 = 5;
pub const SCTP_CONNTRACK_SHUTDOWN_RECD: u8 = 6;
pub const SCTP_CONNTRACK_SHUTDOWN_ACK_SENT: u8 = 7;
pub const SCTP_CONNTRACK_HEARTBEAT_SENT: u8 = 8;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_DCCP: u8 = 33;
pub const IPPROTO_SCTP: u8 = 132;
pub const IPPROTO_UDPLITE: u8 = 136;

const EOPNOTSUPP: u32 = 95;
const ENOENT: u32 = 2;

// The table a request applies to; the value is the nfnetlink subsystem id.
pub const ConntrackTableType = enum(u8) {
    conntrack = NFNL_SUBSYS_CTNETLINK,
    expect = NFNL_SUBSYS_CTNETLINK_EXP,
};

pub const ProtoInfoTCP = struct {
    state: u8 = TCP_CONNTRACK_NONE,
};

pub const ProtoInfoSCTP = struct {
    state: u8 = SCTP_CONNTRACK_NONE,
    vtag_original: u32 = 0,
    vtag_reply: u32 = 0,
};

pub const ProtoInfoDCCP = struct {
    state: u8 = 0,
};

// Layer 4 state the kernel keeps per flow. UDP flows carry none.
pub const ProtoInfo = union(enum) {
    tcp: ProtoInfoTCP,
    sctp: ProtoInfoSCTP,
    dccp: ProtoInfoDCCP,

    pub fn protocol(self: ProtoInfo) []const u8 {
        return @tagName(self);
    }
};

// One direction of a flow.
pub const IPTuple = struct {
    src_ip: ?nl.Address = null,
    dst_ip: ?nl.Address = null,
    src_port: u16 = 0,
    dst_port: u16 = 0,
    protocol: u8 = 0,
    packets: u64 = 0,
    bytes: u64 = 0,
    // Zone of this direction only; set instead of ConntrackFlow.zone when the
    // zone does not apply to both directions.
    zone: u16 = 0,

    pub fn eql(self: IPTuple, other: IPTuple) bool {
        return addrEql(self.src_ip, other.src_ip) and
            addrEql(self.dst_ip, other.dst_ip) and
            self.src_port == other.src_port and
            self.dst_port == other.dst_port and
            self.protocol == other.protocol and
            self.packets == other.packets and
            self.bytes == other.bytes and
            self.zone == other.zone;
    }
};

fn addrEql(a: ?nl.Address, b: ?nl.Address) bool {
    const x = a orelse return b == null;
    const y = b orelse return false;
    return x.eql(y);
}

pub const labels_len = 16;

pub const ConntrackFlow = struct {
    family: u8 = 0,
    forward: IPTuple = .{},
    reverse: IPTuple = .{},
    mark: u32 = 0,
    zone: u16 = 0,
    // Nanoseconds since the Unix epoch; zero when the kernel reports none.
    time_start: u64 = 0,
    time_stop: u64 = 0,
    // Seconds.
    timeout: u32 = 0,
    // IPS_* bits.
    status: u32 = 0,
    // In a request: null leaves the labels alone, all zero clears them.
    labels: ?[labels_len]u8 = null,
    proto_info: ?ProtoInfo = null,

    // The zone of the flow whichever direction it applies to. A flow has a
    // single zone, set either for both directions or for one.
    pub fn zoneId(self: *const ConntrackFlow) u16 {
        if (self.zone != 0) return self.zone;
        if (self.forward.zone != 0) return self.forward.zone;
        return self.reverse.zone;
    }

    // Prints the flow on one line in the layout of the `conntrack` tool, e.g.
    // "udp\t17 src=.. dst=.. sport=.. dport=.. packets=.. bytes=.. [UNREPLIED]
    // src=.. .. [status=0b1010, ASSURED] mark=0x0 labels=0x.. zone=1 start=..
    // stop=.. timeout=30(sec)". Timestamps are printed in UTC.
    pub fn format(self: ConntrackFlow, writer: anytype) !void {
        try writer.print("{s}\t{d} ", .{ l4ProtoName(self.forward.protocol), self.forward.protocol });
        try writeTuple(writer, self.forward);
        if (self.status & IPS_SEEN_REPLY == 0) try writer.writeAll("[UNREPLIED] ");
        try writeTuple(writer, self.reverse);

        const annotation = if (self.status & IPS_HW_OFFLOAD != 0)
            ", HW_OFFLOAD"
        else if (self.status & IPS_OFFLOAD != 0)
            ", OFFLOAD"
        else if (self.status & IPS_ASSURED != 0)
            ", ASSURED"
        else
            "";
        try writer.print("[status=0b{b}{s}] mark=0x{x} ", .{ self.status, annotation, self.mark });

        if (self.labels) |labels| {
            try writer.writeAll("labels=0x");
            for (labels) |b| try writer.print("{x:0>2}", .{b});
            try writer.writeAll(" ");
        }
        if (self.zone != 0) try writer.print("zone={d} ", .{self.zone});

        try writer.writeAll("start=");
        try writeTimestamp(writer, self.time_start);
        try writer.writeAll(" stop=");
        try writeTimestamp(writer, self.time_stop);
        try writer.print(" timeout={d}(sec)", .{@as(i32, @bitCast(self.timeout))});
    }
};

fn l4ProtoName(protocol: u8) []const u8 {
    return switch (protocol) {
        IPPROTO_TCP => "tcp",
        IPPROTO_UDP => "udp",
        else => "",
    };
}

fn writeTuple(writer: anytype, t: IPTuple) !void {
    try writer.writeAll("src=");
    try writeIP(writer, t.src_ip);
    try writer.writeAll(" dst=");
    try writeIP(writer, t.dst_ip);
    try writer.print(" sport={d} dport={d} packets={d} bytes={d} ", .{ t.src_port, t.dst_port, t.packets, t.bytes });
}

// Prints an address in its canonical text form: dotted quad for IPv4 and
// v4-mapped addresses, otherwise IPv6 with the longest run of zero groups
// (two or more) collapsed to "::".
fn writeIP(writer: anytype, addr: ?nl.Address) !void {
    const a = (addr orelse return writer.writeAll("<nil>")).unmapV4();
    switch (a) {
        .v4 => |b| try writer.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }),
        .v6 => |b| {
            var groups: [8]u16 = undefined;
            for (&groups, 0..) |*g, i| g.* = std.mem.readInt(u16, b[i * 2 ..][0..2], .big);

            var best_start: usize = 8;
            var best_len: usize = 1;
            var i: usize = 0;
            while (i < 8) {
                var j = i;
                while (j < 8 and groups[j] == 0) j += 1;
                if (j - i > best_len) {
                    best_start = i;
                    best_len = j - i;
                }
                i = j + 1;
            }

            i = 0;
            while (i < 8) {
                if (i == best_start) {
                    try writer.writeAll("::");
                    i += best_len;
                    continue;
                }
                if (i > 0 and i != best_start + best_len) try writer.writeAll(":");
                try writer.print("{x}", .{groups[i]});
                i += 1;
            }
        },
    }
}

// Prints nanoseconds since the epoch as "2021-06-07 13:41:30.39632247 +0000
// UTC": trailing zeros of the fraction are dropped, and so is a zero fraction.
fn writeTimestamp(writer: anytype, ns: u64) !void {
    const total: i64 = @bitCast(ns);
    const secs = @divFloor(total, std.time.ns_per_s);
    const frac: u32 = @intCast(@mod(total, std.time.ns_per_s));
    const days = @divFloor(secs, std.time.s_per_day);
    const day_secs: u32 = @intCast(@mod(secs, std.time.s_per_day));

    // Days since 1970-01-01 to a proleptic Gregorian date; the era starts on
    // March 1st so that the leap day is the last day of the year.
    const z = days + 719468;
    const era = @divFloor(z, 146097);
    const doe: u32 = @intCast(z - era * 146097);
    const yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp = (5 * doy + 2) / 153;
    const day = doy - (153 * mp + 2) / 5 + 1;
    const month = if (mp < 10) mp + 3 else mp - 9;
    const year = era * 400 + yoe + @as(i64, if (month <= 2) 1 else 0);

    try writer.print("{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{
        @as(u64, @intCast(@max(year, 0))), month,                day,
        day_secs / 3600,                   (day_secs / 60) % 60, day_secs % 60,
    });
    if (frac != 0) {
        var digits: [9]u8 = undefined;
        _ = std.fmt.bufPrint(&digits, "{d:0>9}", .{frac}) catch unreachable;
        const trimmed = std.mem.trimEnd(u8, &digits, "0");
        try writer.print(".{s}", .{trimmed});
    }
    try writer.writeAll(" +0000 UTC");
}

// conntrackTableList returns the flows of a table for one address family
// (nl.FAMILY_ALL lists every family). An entry of the expect table has the
// original tuple of its master flow in `forward`, the expected tuple in
// `reverse`, and a timeout. The caller frees the slice.
// Equivalent to: `conntrack -L [table] -f $family`
pub fn conntrackTableList(
    sock: *nl.NetlinkSocket,
    table: ConntrackTableType,
    family: u8,
    allocator: std.mem.Allocator,
) ![]ConntrackFlow {
    var req = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_GET), nl.NLM_F_DUMP);
    buildDumpRequest(&req, family, null);
    return dumpFlows(sock, &req, allocator, table, null);
}

// conntrackTableListByZone returns the flows of the conntrack table that are
// in the given zone, whether the zone applies to both directions or to one.
// The caller frees the slice.
// Equivalent to: `conntrack -L -w $zone`
pub fn conntrackTableListByZone(
    sock: *nl.NetlinkSocket,
    table: ConntrackTableType,
    zone: u16,
    allocator: std.mem.Allocator,
) ![]ConntrackFlow {
    if (table != .conntrack) return error.UnsupportedTable;

    var req = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_GET), nl.NLM_F_DUMP);
    buildDumpRequest(&req, nl.FAMILY_ALL, zone);

    // Kernels before 6.8 accept CTA_ZONE in a dump but ignore it and return
    // the whole table, so the result is always filtered again here.
    return dumpFlows(sock, &req, allocator, table, zone) catch |err| {
        // Kernels built without conntrack zones reject CTA_ZONE. Every flow
        // is in zone 0 there: dump everything and rely on the filter.
        if (err != error.NetlinkError or sock.last_errno != EOPNOTSUPP) return err;
        var full = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_GET), nl.NLM_F_DUMP);
        buildDumpRequest(&full, nl.FAMILY_ALL, null);
        return dumpFlows(sock, &full, allocator, table, zone);
    };
}

// conntrackTableFlush removes every flow of a table, whatever its family.
// Equivalent to: `conntrack -F [table]`
pub fn conntrackTableFlush(sock: *nl.NetlinkSocket, table: ConntrackTableType) ConntrackError!void {
    var req = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_DELETE), nl.NLM_F_ACK);
    buildFlushRequest(&req);
    return execute(sock, &req);
}

// conntrackCreate inserts a flow. A flow with the same original tuple and
// zone that already exists is updated instead.
// Equivalent to: `conntrack -I [table] ...`
pub fn conntrackCreate(
    sock: *nl.NetlinkSocket,
    table: ConntrackTableType,
    family: u8,
    flow: *const ConntrackFlow,
) ConntrackError!void {
    var req = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_NEW), nl.NLM_F_ACK | nl.NLM_F_CREATE);
    try buildFlowRequest(&req, family, flow);
    return execute(sock, &req);
}

// conntrackUpdate changes an existing flow, found by its tuples and zone.
// Equivalent to: `conntrack -U [table] ...`
pub fn conntrackUpdate(
    sock: *nl.NetlinkSocket,
    table: ConntrackTableType,
    family: u8,
    flow: *const ConntrackFlow,
) ConntrackError!void {
    var req = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_NEW), nl.NLM_F_ACK | nl.NLM_F_REPLACE);
    try buildFlowRequest(&req, family, flow);
    return execute(sock, &req);
}

// conntrackDelete removes one flow, found by its tuples and zone.
// Equivalent to: `conntrack -D [table] ...`
pub fn conntrackDelete(
    sock: *nl.NetlinkSocket,
    table: ConntrackTableType,
    family: u8,
    flow: *const ConntrackFlow,
) ConntrackError!void {
    var req = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_DELETE), nl.NLM_F_ACK);
    try buildFlowRequest(&req, family, flow);
    return execute(sock, &req);
}

// conntrackDeleteFilters deletes the flows of a table that match any of the
// filters and returns how many were deleted. A flow that vanished between the
// listing and its deletion counts as deleted. If the kernel refuses to delete
// some matching flows, the rest are still deleted and error.DeleteFailed is
// returned.
// Equivalent to: `conntrack -D [table] parameters`
pub fn conntrackDeleteFilters(
    sock: *nl.NetlinkSocket,
    table: ConntrackTableType,
    family: u8,
    filters: []const ConntrackFilter,
    allocator: std.mem.Allocator,
) !usize {
    var dump = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_GET), nl.NLM_F_DUMP);
    buildDumpRequest(&dump, family, null);

    const msgs = try dump.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var deleted: usize = 0;
    var failed: usize = 0;
    for (msgs) |data| {
        const flow = parseTableMsg(table, data) orelse continue;
        if (!matchesAny(filters, &flow)) continue;

        var req = nl.NetlinkRequest.init(msgType(table, IPCTNL_MSG_CT_DELETE), nl.NLM_F_ACK);
        if (!buildDeleteFromDumpRequest(&req, data)) {
            failed += 1;
            continue;
        }
        // Only a kernel reply updates last_errno; do not read a stale value.
        sock.last_errno = 0;
        if (execute(sock, &req)) |_| {
            deleted += 1;
        } else |_| {
            if (sock.last_errno == ENOENT) deleted += 1 else failed += 1;
        }
    }

    if (failed > 0) return error.DeleteFailed;
    return deleted;
}

fn matchesAny(filters: []const ConntrackFilter, flow: *const ConntrackFlow) bool {
    for (filters) |*filter| {
        if (filter.matchConntrackFlow(flow)) return true;
    }
    return false;
}

fn dumpFlows(
    sock: *nl.NetlinkSocket,
    req: *nl.NetlinkRequest,
    allocator: std.mem.Allocator,
    table: ConntrackTableType,
    zone: ?u16,
) ![]ConntrackFlow {
    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var flows: std.ArrayList(ConntrackFlow) = .empty;
    errdefer flows.deinit(allocator);

    for (msgs) |data| {
        const flow = parseTableMsg(table, data) orelse continue;
        if (zone) |z| {
            if (flow.zoneId() != z) continue;
        }
        try flows.append(allocator, flow);
    }

    return try flows.toOwnedSlice(allocator);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) ConntrackError!void {
    try req.executeDiscard(sock);
}

// The netlink message type of a conntrack operation on a table.
pub fn msgType(table: ConntrackTableType, operation: u8) u16 {
    return (@as(u16, @backingInt(table)) << 8) | operation;
}

fn addHeader(req: *nl.NetlinkRequest, family: u8) void {
    var msg = nl.NfGenMsg{ .family = family, .version = NFNETLINK_V0, .res_id = 0 };
    req.addData(std.mem.asBytes(&msg));
}

// Fill `req` with an IPCTNL_MSG_CT_GET dump request. A zone asks the kernel
// to return only the flows of that zone.
pub fn buildDumpRequest(req: *nl.NetlinkRequest, family: u8, zone: ?u16) void {
    addHeader(req, family);
    if (zone) |z| {
        var buf: [8]u8 = undefined;
        var w = AttrWriter{ .buf = &buf };
        w.put(CTA_ZONE, &nl.uint16AttrBE(z));
        req.addData(w.written());
    }
}

// Fill `req` with an IPCTNL_MSG_CT_DELETE request that carries no tuple,
// which empties the table. The kernel only narrows a flush to the header's
// family when the header version is non-zero, so every family is flushed.
pub fn buildFlushRequest(req: *nl.NetlinkRequest) void {
    addHeader(req, nl.FAMILY_V4);
}

// Fill `req` with the nfgenmsg and attributes describing `flow`, as used by
// create, update and delete. The tuple addresses are encoded according to
// flow.family; `family` only goes into the header.
pub fn buildFlowRequest(
    req: *nl.NetlinkRequest,
    family: u8,
    flow: *const ConntrackFlow,
) error{ InvalidFlow, UnsupportedProtoInfo }!void {
    // Two IPv6 tuples with zones plus every other attribute take 252 bytes.
    var buf: [320]u8 = undefined;
    var w = AttrWriter{ .buf = &buf };

    try putTuple(&w, CTA_TUPLE_ORIG, flow.family, &flow.forward);
    try putTuple(&w, CTA_TUPLE_REPLY, flow.family, &flow.reverse);
    w.put(CTA_MARK, &nl.uint32AttrBE(flow.mark));
    w.put(CTA_TIMEOUT, &nl.uint32AttrBE(flow.timeout));
    if (flow.status != 0) w.put(CTA_STATUS, &nl.uint32AttrBE(flow.status));
    if (flow.labels) |*labels| w.put(CTA_LABELS, labels);

    if (flow.proto_info) |info| {
        const outer = w.begin(CTA_PROTOINFO);
        switch (info) {
            .tcp => |tcp| {
                const inner = w.begin(CTA_PROTOINFO_TCP);
                w.put(CTA_PROTOINFO_TCP_STATE, &nl.uint8Attr(tcp.state));
                w.end(inner);
            },
            // The kernel requires the state and both verification tags.
            .sctp => |sctp| {
                const inner = w.begin(CTA_PROTOINFO_SCTP);
                w.put(CTA_PROTOINFO_SCTP_STATE, &nl.uint8Attr(sctp.state));
                w.put(CTA_PROTOINFO_SCTP_VTAG_ORIGINAL, &nl.uint32AttrBE(sctp.vtag_original));
                w.put(CTA_PROTOINFO_SCTP_VTAG_REPLY, &nl.uint32AttrBE(sctp.vtag_reply));
                w.end(inner);
            },
            .dccp => return error.UnsupportedProtoInfo,
        }
        w.end(outer);
    }

    if (flow.zone != 0) w.put(CTA_ZONE, &nl.uint16AttrBE(flow.zone));

    addHeader(req, family);
    req.addData(w.written());
}

// Fill `req` with a delete request that replays the attributes of a dumped
// flow message (`data` is the message as returned by a dump, nfgenmsg
// included). The replay carries the flow id, so a flow that reused the same
// tuples in the meantime is left alone. The header takes the family of the
// dumped flow, which the kernel needs to decode the tuples even when the
// dump itself covered every family. Returns false, leaving `req` untouched,
// if the message does not fit in a request.
pub fn buildDeleteFromDumpRequest(req: *nl.NetlinkRequest, data: []const u8) bool {
    if (data.len < @sizeOf(nl.NfGenMsg)) return false;
    const attrs = data[@sizeOf(nl.NfGenMsg)..];
    if (req.data_len + @sizeOf(nl.NfGenMsg) + attrs.len > req.data_buf.len) return false;
    addHeader(req, data[0]);
    req.addData(attrs);
    return true;
}

fn putTuple(
    w: *AttrWriter,
    attr_type: u16,
    family: u8,
    t: *const IPTuple,
) error{InvalidFlow}!void {
    const src = t.src_ip orelse return error.InvalidFlow;
    const dst = t.dst_ip orelse return error.InvalidFlow;
    if (nl.getIPFamily(src) != family or nl.getIPFamily(dst) != family) return error.InvalidFlow;
    const v6 = switch (family) {
        nl.FAMILY_V4 => false,
        nl.FAMILY_V6 => true,
        else => return error.InvalidFlow,
    };

    const tuple = w.begin(attr_type);

    const ip = w.begin(CTA_TUPLE_IP);
    w.put(if (v6) CTA_IP_V6_SRC else CTA_IP_V4_SRC, src.toBytes());
    w.put(if (v6) CTA_IP_V6_DST else CTA_IP_V4_DST, dst.toBytes());
    w.end(ip);

    const proto = w.begin(CTA_TUPLE_PROTO);
    w.put(CTA_PROTO_NUM, &nl.uint8Attr(t.protocol));
    w.put(CTA_PROTO_SRC_PORT, &nl.uint16AttrBE(t.src_port));
    w.put(CTA_PROTO_DST_PORT, &nl.uint16AttrBE(t.dst_port));
    w.end(proto);

    if (t.zone != 0) w.put(CTA_TUPLE_ZONE, &nl.uint16AttrBE(t.zone));

    w.end(tuple);
}

// Writes netlink attributes into a fixed buffer. The callers size the buffer
// for the largest message they can produce.
const AttrWriter = struct {
    buf: []u8,
    len: usize = 0,

    fn header(self: *AttrWriter, at: usize, attr_len: usize, attr_type: u16) void {
        std.mem.writeInt(u16, self.buf[at..][0..2], @intCast(attr_len), native_endian);
        std.mem.writeInt(u16, self.buf[at + 2 ..][0..2], attr_type, native_endian);
    }

    fn put(self: *AttrWriter, attr_type: u16, data: []const u8) void {
        const attr_len = @sizeOf(nl.RtAttrHdr) + data.len;
        const aligned = nl.rtaAlign(attr_len);
        @memset(self.buf[self.len..][0..aligned], 0);
        self.header(self.len, attr_len, attr_type);
        @memcpy(self.buf[self.len + @sizeOf(nl.RtAttrHdr) ..][0..data.len], data);
        self.len += aligned;
    }

    // Opens a nested attribute and returns the offset to pass to `end`.
    fn begin(self: *AttrWriter, attr_type: u16) usize {
        const at = self.len;
        self.header(at, 0, attr_type | nl.NLA_F_NESTED);
        self.len += @sizeOf(nl.RtAttrHdr);
        return at;
    }

    fn end(self: *AttrWriter, at: usize) void {
        std.mem.writeInt(u16, self.buf[at..][0..2], @intCast(self.len - at), native_endian);
    }

    fn written(self: *const AttrWriter) []const u8 {
        return self.buf[0..self.len];
    }
};

// Decode a conntrack message (nfgenmsg followed by attributes), as returned
// by a dump. Returns null for a message too short to hold the header.
// Unknown attributes are ignored.
pub fn parseFlowMsg(data: []const u8) ?ConntrackFlow {
    if (data.len < @sizeOf(nl.NfGenMsg)) return null;
    const msg = nl.bytesAsValue(nl.NfGenMsg, data);

    var flow = ConntrackFlow{ .family = msg.family };

    var iter = nl.parseAttrs(data[@sizeOf(nl.NfGenMsg)..]);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            CTA_TUPLE_ORIG => parseTuple(attr.data, &flow.forward),
            CTA_TUPLE_REPLY => parseTuple(attr.data, &flow.reverse),
            CTA_COUNTERS_ORIG => parseCounters(attr.data, &flow.forward),
            CTA_COUNTERS_REPLY => parseCounters(attr.data, &flow.reverse),
            CTA_TIMESTAMP => {
                var nested = nl.parseAttrs(attr.data);
                while (nested.next()) |a| {
                    switch (a.type_) {
                        CTA_TIMESTAMP_START => flow.time_start = readBE(u64, a.data) orelse continue,
                        CTA_TIMESTAMP_STOP => flow.time_stop = readBE(u64, a.data) orelse continue,
                        else => {},
                    }
                }
            },
            CTA_PROTOINFO => {
                if (parseProtoInfo(attr.data)) |info| flow.proto_info = info;
            },
            CTA_MARK => flow.mark = readBE(u32, attr.data) orelse continue,
            CTA_TIMEOUT => flow.timeout = readBE(u32, attr.data) orelse continue,
            CTA_STATUS => flow.status = readBE(u32, attr.data) orelse continue,
            CTA_ZONE => flow.zone = readBE(u16, attr.data) orelse continue,
            CTA_LABELS => {
                var labels: [labels_len]u8 = @splat(0);
                const n = @min(attr.data.len, labels_len);
                @memcpy(labels[0..n], attr.data[0..n]);
                flow.labels = labels;
            },
            else => {},
        }
    }
    return flow;
}

fn parseTableMsg(table: ConntrackTableType, data: []const u8) ?ConntrackFlow {
    return switch (table) {
        .conntrack => parseFlowMsg(data),
        .expect => parseExpectMsg(data),
    };
}

// Decode a message of the expect table (nfgenmsg followed by attributes):
// the master's original tuple into `forward`, the expected tuple into
// `reverse`, the timeout and the zone. Everything else keeps its default.
// Returns null for a message too short to hold the header.
pub fn parseExpectMsg(data: []const u8) ?ConntrackFlow {
    if (data.len < @sizeOf(nl.NfGenMsg)) return null;
    const msg = nl.bytesAsValue(nl.NfGenMsg, data);

    var flow = ConntrackFlow{ .family = msg.family };

    var iter = nl.parseAttrs(data[@sizeOf(nl.NfGenMsg)..]);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            CTA_EXPECT_MASTER => parseTuple(attr.data, &flow.forward),
            CTA_EXPECT_TUPLE => parseTuple(attr.data, &flow.reverse),
            CTA_EXPECT_TIMEOUT => flow.timeout = readBE(u32, attr.data) orelse continue,
            CTA_EXPECT_ZONE => flow.zone = readBE(u16, attr.data) orelse continue,
            else => {},
        }
    }
    return flow;
}

fn readBE(comptime T: type, data: []const u8) ?T {
    if (data.len < @sizeOf(T)) return null;
    return std.mem.readInt(T, data[0..@sizeOf(T)], .big);
}

fn parseTuple(data: []const u8, t: *IPTuple) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            CTA_TUPLE_IP => {
                var nested = nl.parseAttrs(attr.data);
                while (nested.next()) |a| {
                    switch (a.type_) {
                        CTA_IP_V4_SRC, CTA_IP_V6_SRC => t.src_ip = nl.Address.fromSlice(a.data) catch null,
                        CTA_IP_V4_DST, CTA_IP_V6_DST => t.dst_ip = nl.Address.fromSlice(a.data) catch null,
                        else => {},
                    }
                }
            },
            CTA_TUPLE_PROTO => {
                var nested = nl.parseAttrs(attr.data);
                while (nested.next()) |a| {
                    switch (a.type_) {
                        CTA_PROTO_NUM => t.protocol = readBE(u8, a.data) orelse continue,
                        CTA_PROTO_SRC_PORT => t.src_port = readBE(u16, a.data) orelse continue,
                        CTA_PROTO_DST_PORT => t.dst_port = readBE(u16, a.data) orelse continue,
                        else => {},
                    }
                }
            },
            CTA_TUPLE_ZONE => t.zone = readBE(u16, attr.data) orelse continue,
            else => {},
        }
    }
}

fn parseCounters(data: []const u8, t: *IPTuple) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            CTA_COUNTERS_PACKETS => t.packets = readBE(u64, attr.data) orelse continue,
            CTA_COUNTERS_BYTES => t.bytes = readBE(u64, attr.data) orelse continue,
            else => {},
        }
    }
}

fn parseProtoInfo(data: []const u8) ?ProtoInfo {
    var info: ?ProtoInfo = null;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        var nested = nl.parseAttrs(attr.data);
        switch (attr.type_) {
            CTA_PROTOINFO_TCP => {
                var tcp = ProtoInfoTCP{};
                while (nested.next()) |a| {
                    if (a.type_ == CTA_PROTOINFO_TCP_STATE) tcp.state = readBE(u8, a.data) orelse continue;
                }
                info = .{ .tcp = tcp };
            },
            CTA_PROTOINFO_SCTP => {
                var sctp = ProtoInfoSCTP{};
                while (nested.next()) |a| {
                    switch (a.type_) {
                        CTA_PROTOINFO_SCTP_STATE => sctp.state = readBE(u8, a.data) orelse continue,
                        CTA_PROTOINFO_SCTP_VTAG_ORIGINAL => sctp.vtag_original = readBE(u32, a.data) orelse continue,
                        CTA_PROTOINFO_SCTP_VTAG_REPLY => sctp.vtag_reply = readBE(u32, a.data) orelse continue,
                        else => {},
                    }
                }
                info = .{ .sctp = sctp };
            },
            CTA_PROTOINFO_DCCP => {
                var dccp = ProtoInfoDCCP{};
                while (nested.next()) |a| {
                    if (a.type_ == CTA_PROTOINFO_DCCP_STATE) dccp.state = readBE(u8, a.data) orelse continue;
                }
                info = .{ .dccp = dccp };
            },
            else => {},
        }
    }
    return info;
}

pub const ConntrackFilterType = enum {
    orig_src_ip,
    orig_dst_ip,
    reply_src_ip,
    reply_dst_ip,
    // Source or destination address of the reply direction.
    reply_any_ip,
    orig_src_port,
    orig_dst_port,
    match_labels,
    unmatch_labels,
    match_status,
    unmatch_status,
};

pub const FilterError = error{
    FilterAttributeAlreadyPresent,
    InvalidFilterType,
    // Ports can only be filtered once a protocol that has ports is set.
    ProtocolRequired,
    EmptyLabels,
};

// Selects flows. Every criterion that is set must hold for a flow to match;
// a filter with no criterion, or with nothing but an empty label list, matches
// nothing. The fields may be set directly or through the add* methods, which
// reject duplicates.
pub const ConntrackFilter = struct {
    orig_src_ip: ?types.IPNet = null,
    orig_dst_ip: ?types.IPNet = null,
    reply_src_ip: ?types.IPNet = null,
    reply_dst_ip: ?types.IPNet = null,
    reply_any_ip: ?types.IPNet = null,
    orig_src_port: ?u16 = null,
    orig_dst_port: ?u16 = null,
    // Layer 4 protocol of the original direction; 0 matches any.
    protocol: u8 = 0,
    // IPS_* bits that must all be set, and bits that must all be clear.
    status: u32 = 0,
    unstatus: u32 = 0,
    // Byte strings that must all occur, or must all be absent, somewhere in
    // the flow's labels. Flows without labels match neither. The slices are
    // borrowed and must outlive the filter.
    match_labels: ?[]const []const u8 = null,
    unmatch_labels: ?[]const []const u8 = null,
    // Compared with ConntrackFlow.zone only, not with per-direction zones.
    zone: ?u16 = null,

    pub fn addIPNet(self: *ConntrackFilter, tp: ConntrackFilterType, net: types.IPNet) FilterError!void {
        const slot = switch (tp) {
            .orig_src_ip => &self.orig_src_ip,
            .orig_dst_ip => &self.orig_dst_ip,
            .reply_src_ip => &self.reply_src_ip,
            .reply_dst_ip => &self.reply_dst_ip,
            .reply_any_ip => &self.reply_any_ip,
            else => return error.InvalidFilterType,
        };
        if (slot.* != null) return error.FilterAttributeAlreadyPresent;
        slot.* = net;
    }

    pub fn addIP(self: *ConntrackFilter, tp: ConntrackFilterType, ip: nl.Address) FilterError!void {
        return self.addIPNet(tp, types.newIPNet(ip));
    }

    pub fn addPort(self: *ConntrackFilter, tp: ConntrackFilterType, port: u16) FilterError!void {
        switch (self.protocol) {
            IPPROTO_TCP, IPPROTO_UDP, IPPROTO_DCCP, IPPROTO_SCTP, IPPROTO_UDPLITE => {},
            else => return error.ProtocolRequired,
        }
        const slot = switch (tp) {
            .orig_src_port => &self.orig_src_port,
            .orig_dst_port => &self.orig_dst_port,
            else => return error.InvalidFilterType,
        };
        if (slot.* != null) return error.FilterAttributeAlreadyPresent;
        slot.* = port;
    }

    pub fn addProtocol(self: *ConntrackFilter, proto: u8) FilterError!void {
        if (self.protocol != 0) return error.FilterAttributeAlreadyPresent;
        self.protocol = proto;
    }

    // Bits accumulate over calls.
    pub fn addStatus(self: *ConntrackFilter, tp: ConntrackFilterType, status: u32) FilterError!void {
        switch (tp) {
            .match_status => self.status |= status,
            .unmatch_status => self.unstatus |= status,
            else => return error.InvalidFilterType,
        }
    }

    pub fn addLabels(self: *ConntrackFilter, tp: ConntrackFilterType, labels: []const []const u8) FilterError!void {
        if (labels.len == 0) return error.EmptyLabels;
        const slot = switch (tp) {
            .match_labels => &self.match_labels,
            .unmatch_labels => &self.unmatch_labels,
            else => return error.InvalidFilterType,
        };
        if (slot.* != null) return error.FilterAttributeAlreadyPresent;
        slot.* = labels;
    }

    pub fn addZone(self: *ConntrackFilter, zone: u16) FilterError!void {
        if (self.zone != null) return error.FilterAttributeAlreadyPresent;
        self.zone = zone;
    }

    fn isEmpty(self: *const ConntrackFilter) bool {
        return self.orig_src_ip == null and self.orig_dst_ip == null and
            self.reply_src_ip == null and self.reply_dst_ip == null and
            self.reply_any_ip == null and
            self.orig_src_port == null and self.orig_dst_port == null and
            self.protocol == 0 and self.status == 0 and self.unstatus == 0 and
            isEmptyList(self.match_labels) and isEmptyList(self.unmatch_labels) and
            self.zone == null;
    }

    fn isEmptyList(labels: ?[]const []const u8) bool {
        return if (labels) |l| l.len == 0 else true;
    }

    pub fn matchConntrackFlow(self: *const ConntrackFilter, flow: *const ConntrackFlow) bool {
        if (self.isEmpty()) return false;

        if (self.protocol != 0 and flow.forward.protocol != self.protocol) return false;
        if (self.zone) |zone| {
            if (zone != flow.zone) return false;
        }
        if (self.status != 0 and flow.status & self.status != self.status) return false;
        if (self.unstatus != 0 and flow.status & self.unstatus != 0) return false;

        if (self.orig_src_ip) |net| {
            if (!ipNetContains(net, flow.forward.src_ip)) return false;
        }
        if (self.orig_dst_ip) |net| {
            if (!ipNetContains(net, flow.forward.dst_ip)) return false;
        }
        if (self.reply_src_ip) |net| {
            if (!ipNetContains(net, flow.reverse.src_ip)) return false;
        }
        if (self.reply_dst_ip) |net| {
            if (!ipNetContains(net, flow.reverse.dst_ip)) return false;
        }
        if (self.reply_any_ip) |net| {
            if (!ipNetContains(net, flow.reverse.src_ip) and
                !ipNetContains(net, flow.reverse.dst_ip)) return false;
        }

        if (self.orig_src_port) |port| {
            if (port != flow.forward.src_port) return false;
        }
        if (self.orig_dst_port) |port| {
            if (port != flow.forward.dst_port) return false;
        }

        if (self.match_labels != null or self.unmatch_labels != null) {
            const labels = flow.labels orelse return false;
            if (self.match_labels) |wanted| {
                for (wanted) |label| {
                    if (std.mem.indexOf(u8, &labels, label) == null) return false;
                }
            }
            if (self.unmatch_labels) |unwanted| {
                for (unwanted) |label| {
                    if (std.mem.indexOf(u8, &labels, label) != null) return false;
                }
            }
        }

        return true;
    }
};

// Whether the network contains the address. An IPv4 network and a v4-mapped
// IPv6 address (or the reverse) are compared as IPv4. A prefix longer than
// the address is treated as a full-length prefix.
fn ipNetContains(net: types.IPNet, addr: ?nl.Address) bool {
    const a = (addr orelse return false).unmapV4();
    const n = net.ip.unmapV4();
    const net_bytes = n.toBytes();
    const addr_bytes = a.toBytes();
    if (net_bytes.len != addr_bytes.len) return false;

    // A prefix given for the v4-mapped form counts from the IPv6 start.
    var prefix: usize = net.prefix_len;
    if (net.ip == .v6 and n == .v4) prefix -|= 96;
    prefix = @min(prefix, net_bytes.len * 8);

    const full = prefix / 8;
    if (!std.mem.eql(u8, net_bytes[0..full], addr_bytes[0..full])) return false;
    const rem: u4 = @intCast(prefix % 8);
    if (rem == 0) return true;
    const mask: u8 = @truncate(@as(u16, 0xff00) >> rem);
    return (net_bytes[full] & mask) == (addr_bytes[full] & mask);
}

const native_endian = @import("builtin").target.cpu.arch.endian();
