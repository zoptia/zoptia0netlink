const std = @import("std");
const nl = @import("nl.zig");
const qdisc = @import("qdisc.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

pub const FilterError = error{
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
} || BuildError;

// Errors of the pure request builders.
pub const BuildError = error{
    // The filter cannot be expressed as a valid request, for example a u32
    // divisor that is not a power of two or an address mask of the wrong
    // family.
    InvalidFilter,
    // One of the filter's actions cannot be expressed as a valid request.
    InvalidAction,
    // The encoded request does not fit the request buffer.
    RequestTooLarge,
};

// Capacity limits of the inline arrays used by the value types below.
pub const max_actions = 8;
pub const max_u32_keys = 32;
pub const max_name_len = 63;

// =============================================================================
// Constants
// =============================================================================

// Traffic-control handles.
// Handles are shared with the qdisc module.
pub const HANDLE_NONE = qdisc.HANDLE_NONE;
pub const HANDLE_ROOT = qdisc.HANDLE_ROOT;
pub const HANDLE_INGRESS = qdisc.HANDLE_INGRESS;
pub const HANDLE_CLSACT = qdisc.HANDLE_CLSACT;
// Parents of the ingress and egress filter hooks of a clsact qdisc.
pub const HANDLE_MIN_INGRESS = qdisc.HANDLE_MIN_INGRESS;
pub const HANDLE_MIN_EGRESS = qdisc.HANDLE_MIN_EGRESS;
pub const makeHandle = qdisc.makeHandle;
pub const majorMinor = qdisc.majorMinor;

// Ethernet protocols commonly used as the filter protocol (host byte order).
pub const ETH_P_ALL: u16 = 0x0003;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const ETH_P_8021AD: u16 = 0x88A8;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_SCTP: u8 = 132;

// Top-level traffic-control attributes.
pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;
pub const TCA_STATS: u16 = 3;
pub const TCA_XSTATS: u16 = 4;
pub const TCA_RATE: u16 = 5;
pub const TCA_FCNT: u16 = 6;
pub const TCA_STATS2: u16 = 7;
pub const TCA_STAB: u16 = 8;
pub const TCA_CHAIN: u16 = 11;

// Attributes of one action inside an action table.
pub const TCA_ACT_KIND: u16 = 1;
pub const TCA_ACT_OPTIONS: u16 = 2;
pub const TCA_ACT_INDEX: u16 = 3;
pub const TCA_ACT_STATS: u16 = 4;
// Index of the first entry of an action table.
pub const TCA_ACT_TAB: u16 = 1;
pub const TCA_ACT_MAX_PRIO: u16 = 32;

// Action verdicts (the `action` member of tc_gen).
pub const TC_ACT_UNSPEC: i32 = -1;
pub const TC_ACT_OK: i32 = 0;
pub const TC_ACT_RECLASSIFY: i32 = 1;
pub const TC_ACT_SHOT: i32 = 2;
pub const TC_ACT_PIPE: i32 = 3;
pub const TC_ACT_STOLEN: i32 = 4;
pub const TC_ACT_QUEUED: i32 = 5;
pub const TC_ACT_REPEAT: i32 = 6;
pub const TC_ACT_REDIRECT: i32 = 7;
pub const TC_ACT_TRAP: i32 = 8;
// Extended verdicts carry an opcode in the top nibble and a value below it.
pub const TC_ACT_EXT_SHIFT: u5 = 28;
pub const TC_ACT_EXT_VAL_MASK: i32 = (1 << TC_ACT_EXT_SHIFT) - 1;
pub const TC_ACT_JUMP: i32 = 1 << TC_ACT_EXT_SHIFT;
pub const TC_ACT_GOTO_CHAIN: i32 = 2 << TC_ACT_EXT_SHIFT;

pub const TC_POLICE_UNSPEC: i32 = TC_ACT_UNSPEC;
pub const TC_POLICE_OK: i32 = TC_ACT_OK;
pub const TC_POLICE_RECLASSIFY: i32 = TC_ACT_RECLASSIFY;
pub const TC_POLICE_SHOT: i32 = TC_ACT_SHOT;
pub const TC_POLICE_PIPE: i32 = TC_ACT_PIPE;

// Classifier flags (TCA_FLOWER_FLAGS and friends).
pub const TCA_CLS_FLAGS_SKIP_HW: u32 = 1 << 0;
pub const TCA_CLS_FLAGS_SKIP_SW: u32 = 1 << 1;
pub const TCA_CLS_FLAGS_IN_HW: u32 = 1 << 2;
pub const TCA_CLS_FLAGS_NOT_IN_HW: u32 = 1 << 3;
pub const TCA_CLS_FLAGS_VERBOSE: u32 = 1 << 4;

// u32 classifier.
pub const TCA_U32_CLASSID: u16 = 1;
pub const TCA_U32_HASH: u16 = 2;
pub const TCA_U32_LINK: u16 = 3;
pub const TCA_U32_DIVISOR: u16 = 4;
pub const TCA_U32_SEL: u16 = 5;
pub const TCA_U32_POLICE: u16 = 6;
pub const TCA_U32_ACT: u16 = 7;
pub const TCA_U32_INDEV: u16 = 8;
pub const TCA_U32_PCNT: u16 = 9;
pub const TCA_U32_MARK: u16 = 10;
pub const TCA_U32_FLAGS: u16 = 11;

// Selector flags (U32Sel.flags).
pub const TC_U32_TERMINAL: u8 = 1;
pub const TC_U32_OFFSET: u8 = 2;
pub const TC_U32_VAROFFSET: u8 = 4;
pub const TC_U32_EAT: u8 = 8;

// fw classifier.
pub const TCA_FW_CLASSID: u16 = 1;
pub const TCA_FW_POLICE: u16 = 2;
pub const TCA_FW_INDEV: u16 = 3;
pub const TCA_FW_ACT: u16 = 4;
pub const TCA_FW_MASK: u16 = 5;

// matchall classifier.
pub const TCA_MATCHALL_CLASSID: u16 = 1;
pub const TCA_MATCHALL_ACT: u16 = 2;
pub const TCA_MATCHALL_FLAGS: u16 = 3;

// bpf classifier.
pub const TCA_BPF_ACT: u16 = 1;
pub const TCA_BPF_POLICE: u16 = 2;
pub const TCA_BPF_CLASSID: u16 = 3;
pub const TCA_BPF_OPS_LEN: u16 = 4;
pub const TCA_BPF_OPS: u16 = 5;
pub const TCA_BPF_FD: u16 = 6;
pub const TCA_BPF_NAME: u16 = 7;
pub const TCA_BPF_FLAGS: u16 = 8;
pub const TCA_BPF_FLAGS_GEN: u16 = 9;
pub const TCA_BPF_TAG: u16 = 10;
pub const TCA_BPF_ID: u16 = 11;
pub const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1 << 0;

// flower classifier.
pub const TCA_FLOWER_CLASSID: u16 = 1;
pub const TCA_FLOWER_INDEV: u16 = 2;
pub const TCA_FLOWER_ACT: u16 = 3;
pub const TCA_FLOWER_KEY_ETH_DST: u16 = 4;
pub const TCA_FLOWER_KEY_ETH_DST_MASK: u16 = 5;
pub const TCA_FLOWER_KEY_ETH_SRC: u16 = 6;
pub const TCA_FLOWER_KEY_ETH_SRC_MASK: u16 = 7;
pub const TCA_FLOWER_KEY_ETH_TYPE: u16 = 8;
pub const TCA_FLOWER_KEY_IP_PROTO: u16 = 9;
pub const TCA_FLOWER_KEY_IPV4_SRC: u16 = 10;
pub const TCA_FLOWER_KEY_IPV4_SRC_MASK: u16 = 11;
pub const TCA_FLOWER_KEY_IPV4_DST: u16 = 12;
pub const TCA_FLOWER_KEY_IPV4_DST_MASK: u16 = 13;
pub const TCA_FLOWER_KEY_IPV6_SRC: u16 = 14;
pub const TCA_FLOWER_KEY_IPV6_SRC_MASK: u16 = 15;
pub const TCA_FLOWER_KEY_IPV6_DST: u16 = 16;
pub const TCA_FLOWER_KEY_IPV6_DST_MASK: u16 = 17;
pub const TCA_FLOWER_KEY_TCP_SRC: u16 = 18;
pub const TCA_FLOWER_KEY_TCP_DST: u16 = 19;
pub const TCA_FLOWER_KEY_UDP_SRC: u16 = 20;
pub const TCA_FLOWER_KEY_UDP_DST: u16 = 21;
pub const TCA_FLOWER_FLAGS: u16 = 22;
pub const TCA_FLOWER_KEY_VLAN_ID: u16 = 23;
pub const TCA_FLOWER_KEY_VLAN_PRIO: u16 = 24;
pub const TCA_FLOWER_KEY_VLAN_ETH_TYPE: u16 = 25;
pub const TCA_FLOWER_KEY_ENC_KEY_ID: u16 = 26;
pub const TCA_FLOWER_KEY_ENC_IPV4_SRC: u16 = 27;
pub const TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK: u16 = 28;
pub const TCA_FLOWER_KEY_ENC_IPV4_DST: u16 = 29;
pub const TCA_FLOWER_KEY_ENC_IPV4_DST_MASK: u16 = 30;
pub const TCA_FLOWER_KEY_ENC_IPV6_SRC: u16 = 31;
pub const TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK: u16 = 32;
pub const TCA_FLOWER_KEY_ENC_IPV6_DST: u16 = 33;
pub const TCA_FLOWER_KEY_ENC_IPV6_DST_MASK: u16 = 34;
pub const TCA_FLOWER_KEY_SCTP_SRC: u16 = 41;
pub const TCA_FLOWER_KEY_SCTP_DST: u16 = 42;
pub const TCA_FLOWER_KEY_ENC_UDP_SRC_PORT: u16 = 43;
pub const TCA_FLOWER_KEY_ENC_UDP_SRC_PORT_MASK: u16 = 44;
pub const TCA_FLOWER_KEY_ENC_UDP_DST_PORT: u16 = 45;
pub const TCA_FLOWER_KEY_ENC_UDP_DST_PORT_MASK: u16 = 46;
pub const TCA_FLOWER_KEY_PORT_SRC_MIN: u16 = 87;
pub const TCA_FLOWER_KEY_PORT_SRC_MAX: u16 = 88;
pub const TCA_FLOWER_KEY_PORT_DST_MIN: u16 = 89;
pub const TCA_FLOWER_KEY_PORT_DST_MAX: u16 = 90;

// police action (also used directly by the u32 and fw classifiers).
pub const TCA_POLICE_TBF: u16 = 1;
pub const TCA_POLICE_RATE: u16 = 2;
pub const TCA_POLICE_PEAKRATE: u16 = 3;
pub const TCA_POLICE_AVRATE: u16 = 4;
pub const TCA_POLICE_RESULT: u16 = 5;
pub const TCA_POLICE_TM: u16 = 6;

pub const TC_LINKLAYER_UNAWARE: u8 = 0;
pub const TC_LINKLAYER_ETHERNET: u8 = 1;
pub const TC_LINKLAYER_ATM: u8 = 2;
pub const TC_LINKLAYER_MASK: u8 = 0x0F;
// Size in bytes of a rate table attribute (256 native u32 entries).
pub const TC_RTAB_SIZE: usize = 1024;

// gact action.
pub const TCA_GACT_TM: u16 = 1;
pub const TCA_GACT_PARMS: u16 = 2;
pub const TCA_GACT_PROB: u16 = 3;

// mirred action.
pub const TCA_MIRRED_TM: u16 = 1;
pub const TCA_MIRRED_PARMS: u16 = 2;
pub const TCA_EGRESS_REDIR: i32 = 1;
pub const TCA_EGRESS_MIRROR: i32 = 2;
pub const TCA_INGRESS_REDIR: i32 = 3;
pub const TCA_INGRESS_MIRROR: i32 = 4;

// bpf action.
pub const TCA_ACT_BPF_TM: u16 = 1;
pub const TCA_ACT_BPF_PARMS: u16 = 2;
pub const TCA_ACT_BPF_OPS_LEN: u16 = 3;
pub const TCA_ACT_BPF_OPS: u16 = 4;
pub const TCA_ACT_BPF_FD: u16 = 5;
pub const TCA_ACT_BPF_NAME: u16 = 6;
pub const TCA_ACT_BPF_TAG: u16 = 8;
pub const TCA_ACT_BPF_ID: u16 = 9;

// skbedit action.
pub const TCA_SKBEDIT_TM: u16 = 1;
pub const TCA_SKBEDIT_PARMS: u16 = 2;
pub const TCA_SKBEDIT_PRIORITY: u16 = 3;
pub const TCA_SKBEDIT_QUEUE_MAPPING: u16 = 4;
pub const TCA_SKBEDIT_MARK: u16 = 5;
pub const TCA_SKBEDIT_PTYPE: u16 = 7;
pub const TCA_SKBEDIT_MASK: u16 = 8;

// tunnel_key action.
pub const TCA_TUNNEL_KEY_TM: u16 = 1;
pub const TCA_TUNNEL_KEY_PARMS: u16 = 2;
pub const TCA_TUNNEL_KEY_ENC_IPV4_SRC: u16 = 3;
pub const TCA_TUNNEL_KEY_ENC_IPV4_DST: u16 = 4;
pub const TCA_TUNNEL_KEY_ENC_IPV6_SRC: u16 = 5;
pub const TCA_TUNNEL_KEY_ENC_IPV6_DST: u16 = 6;
pub const TCA_TUNNEL_KEY_ENC_KEY_ID: u16 = 7;
pub const TCA_TUNNEL_KEY_ENC_DST_PORT: u16 = 9;
pub const TCA_TUNNEL_KEY_ACT_SET: i32 = 1;
pub const TCA_TUNNEL_KEY_ACT_RELEASE: i32 = 2;

// connmark action.
pub const TCA_CONNMARK_PARMS: u16 = 1;
pub const TCA_CONNMARK_TM: u16 = 2;

// csum action.
pub const TCA_CSUM_PARMS: u16 = 1;
pub const TCA_CSUM_TM: u16 = 2;
pub const TCA_CSUM_UPDATE_FLAG_IPV4HDR: u32 = 1;
pub const TCA_CSUM_UPDATE_FLAG_ICMP: u32 = 2;
pub const TCA_CSUM_UPDATE_FLAG_IGMP: u32 = 4;
pub const TCA_CSUM_UPDATE_FLAG_TCP: u32 = 8;
pub const TCA_CSUM_UPDATE_FLAG_UDP: u32 = 16;
pub const TCA_CSUM_UPDATE_FLAG_UDPLITE: u32 = 32;
pub const TCA_CSUM_UPDATE_FLAG_SCTP: u32 = 64;

// vlan action.
pub const TCA_VLAN_TM: u16 = 1;
pub const TCA_VLAN_PARMS: u16 = 2;
pub const TCA_VLAN_PUSH_VLAN_ID: u16 = 3;
pub const TCA_VLAN_PUSH_VLAN_PROTOCOL: u16 = 4;
pub const TCA_VLAN_PUSH_VLAN_PRIORITY: u16 = 6;
pub const TCA_VLAN_ACT_POP: i32 = 1;
pub const TCA_VLAN_ACT_PUSH: i32 = 2;

// pedit action.
pub const TCA_PEDIT_TM: u16 = 1;
pub const TCA_PEDIT_PARMS: u16 = 2;
pub const TCA_PEDIT_PARMS_EX: u16 = 4;
pub const TCA_PEDIT_KEYS_EX: u16 = 5;
pub const TCA_PEDIT_KEY_EX: u16 = 6;
pub const TCA_PEDIT_KEY_EX_HTYPE: u16 = 1;
pub const TCA_PEDIT_KEY_EX_CMD: u16 = 2;
pub const TCA_PEDIT_KEY_EX_HDR_TYPE_NETWORK: u16 = 0;
pub const TCA_PEDIT_KEY_EX_HDR_TYPE_ETH: u16 = 1;
pub const TCA_PEDIT_KEY_EX_HDR_TYPE_IP4: u16 = 2;
pub const TCA_PEDIT_KEY_EX_HDR_TYPE_IP6: u16 = 3;
pub const TCA_PEDIT_KEY_EX_HDR_TYPE_TCP: u16 = 4;
pub const TCA_PEDIT_KEY_EX_HDR_TYPE_UDP: u16 = 5;
pub const TCA_PEDIT_KEY_EX_CMD_SET: u16 = 0;
pub const TCA_PEDIT_KEY_EX_CMD_ADD: u16 = 1;

// sample action.
pub const TCA_SAMPLE_TM: u16 = 1;
pub const TCA_SAMPLE_PARMS: u16 = 2;
pub const TCA_SAMPLE_RATE: u16 = 3;
pub const TCA_SAMPLE_TRUNC_SIZE: u16 = 4;
pub const TCA_SAMPLE_PSAMPLE_GROUP: u16 = 5;

// Nested attributes of TCA_ACT_STATS.
pub const TCA_STATS_BASIC: u16 = 1;
pub const TCA_STATS_RATE_EST: u16 = 2;
pub const TCA_STATS_QUEUE: u16 = 3;
pub const TCA_STATS_BASIC_HW: u16 = 7;

// =============================================================================
// Kernel structures
// =============================================================================

// The tc_gen members shared by every action's parameter struct.
pub const TcGen = extern struct {
    index: u32 = 0,
    capab: u32 = 0,
    action: i32 = 0,
    refcnt: i32 = 0,
    bindcnt: i32 = 0,
};

pub const TcMirred = extern struct {
    gen: TcGen = .{},
    eaction: i32 = 0,
    ifindex: u32 = 0,
};

pub const TcConnmark = extern struct {
    gen: TcGen = .{},
    zone: u16 = 0,
    pad: u16 = 0,
};

pub const TcCsum = extern struct {
    gen: TcGen = .{},
    update_flags: u32 = 0,
};

pub const TcVlan = extern struct {
    gen: TcGen = .{},
    v_action: i32 = 0,
};

pub const TcTunnelKey = extern struct {
    gen: TcGen = .{},
    t_action: i32 = 0,
};

pub const TcRateSpec = qdisc.TcRateSpec;

pub const TcPolice = extern struct {
    index: u32 = 0,
    action: i32 = 0,
    limit: u32 = 0,
    burst: u32 = 0,
    mtu: u32 = 0,
    rate: TcRateSpec = .{},
    peakrate: TcRateSpec = .{},
    refcnt: i32 = 0,
    bindcnt: i32 = 0,
    capab: u32 = 0,
};

// struct tc_u32_sel without its trailing keys. offmask and hmask are
// big-endian on the wire.
pub const TcU32SelHdr = extern struct {
    flags: u8 = 0,
    offshift: u8 = 0,
    nkeys: u8 = 0,
    pad: u8 = 0,
    offmask: u16 = 0,
    off: u16 = 0,
    offoff: i16 = 0,
    hoff: i16 = 0,
    hmask: u32 = 0,
};

// struct tc_u32_key. mask and val are big-endian on the wire.
pub const TcU32Key = extern struct {
    mask: u32 = 0,
    val: u32 = 0,
    off: i32 = 0,
    offmask: i32 = 0,
};

pub const TcPeditKey = extern struct {
    mask: u32 = 0,
    val: u32 = 0,
    off: u32 = 0,
    at: u32 = 0,
    offmask: u32 = 0,
    shift: u32 = 0,
};

// struct tc_pedit_sel without its trailing keys.
pub const TcPeditSel = extern struct {
    gen: TcGen = .{},
    nkeys: u8 = 0,
    flags: u8 = 0,
    pad: u16 = 0,
};

// struct tcf_t: action timestamps, in clock ticks.
pub const Tcf = extern struct {
    install: u64 = 0,
    lastuse: u64 = 0,
    expires: u64 = 0,
    firstuse: u64 = 0,
};

// =============================================================================
// Handles and clock
// =============================================================================

// The verdict that continues classification in the given chain.
pub fn gotoChain(chain: u32) i32 {
    return TC_ACT_GOTO_CHAIN | @as(i32, @intCast(chain & @as(u32, @intCast(TC_ACT_EXT_VAL_MASK))));
}

pub fn isGotoChain(action: i32) bool {
    return action & ~TC_ACT_EXT_VAL_MASK == TC_ACT_GOTO_CHAIN;
}

// The kernel's packet scheduler clock, needed to convert the police action's
// burst between bytes and clock ticks.
pub const PschedClock = struct {
    tick_in_usec: f64 = 15.625,
    clock_factor: f64 = 1,

    fn fromClock(c: qdisc.Clock) PschedClock {
        return .{ .tick_in_usec = c.tick_in_usec, .clock_factor = c.clock_factor };
    }

    fn toClock(self: PschedClock) qdisc.Clock {
        return .{ .tick_in_usec = self.tick_in_usec, .clock_factor = self.clock_factor, .hz = qdisc.Clock.default.hz };
    }
};

// Decode the contents of /proc/net/psched (four hexadecimal words).
pub fn parsePsched(text: []const u8) ?PschedClock {
    return .fromClock(qdisc.parsePsched(text) orelse return null);
}

// The scheduler clock of the running kernel, as cached by qdisc.clock.
pub fn pschedClock() PschedClock {
    return .fromClock(qdisc.clock());
}

// A clock that is only read from the kernel when a police action needs it.
const ClockSource = struct {
    clock: ?PschedClock,

    fn get(self: *ClockSource) PschedClock {
        if (self.clock == null) self.clock = pschedClock();
        return self.clock.?;
    }
};

// Clock ticks needed to send `size` bytes at `rate` bytes per second.
pub fn xmitTime(clock: PschedClock, rate: u64, size: u32) u32 {
    return clock.toClock().xmitTime(rate, size);
}

// Bytes sent in `ticks` clock ticks at `rate` bytes per second.
pub fn xmitSize(clock: PschedClock, rate: u64, ticks: u32) u32 {
    return clock.toClock().xmitSize(rate, ticks);
}

// Fill a rate table for `rate` and complete the rate spec. A negative
// cell_log derives the cell size from the MTU. Returns the cell log used.
pub fn calcRtable(
    clock: PschedClock,
    rate: *TcRateSpec,
    rtab: *[256]u32,
    cell_log: i32,
    mtu: u32,
    link_layer: u8,
) error{InvalidCellLog}!u8 {
    if (cell_log > 31) return error.InvalidCellLog;
    const log: ?u8 = if (cell_log < 0) null else @intCast(cell_log);
    return qdisc.calcRtable(clock.toClock(), rate, rtab, log, mtu, link_layer);
}

// =============================================================================
// Types
// =============================================================================

// A short string stored inline (program names, device names, filter kinds).
pub const Name = struct {
    buf: [max_name_len]u8 = @splat(0),
    len: u8 = 0,

    pub fn init(s: []const u8) error{NameTooLong}!Name {
        var n = Name{};
        try n.set(s);
        return n;
    }

    pub fn set(self: *Name, s: []const u8) error{NameTooLong}!void {
        if (s.len > max_name_len) return error.NameTooLong;
        self.buf = @splat(0);
        @memcpy(self.buf[0..s.len], s);
        self.len = @intCast(s.len);
    }

    pub fn get(self: *const Name) []const u8 {
        return self.buf[0..self.len];
    }

    // Take a NUL-terminated attribute payload; longer names are truncated.
    fn fromAttr(data: []const u8) Name {
        const end = std.mem.indexOfScalar(u8, data, 0) orelse data.len;
        var n = Name{};
        n.len = @intCast(@min(end, max_name_len));
        @memcpy(n.buf[0..n.len], data[0..n.len]);
        return n;
    }
};

pub const GnetStatsBasic = struct {
    bytes: u64 = 0,
    packets: u32 = 0,
};

pub const GnetStatsQueue = struct {
    qlen: u32 = 0,
    backlog: u32 = 0,
    drops: u32 = 0,
    requeues: u32 = 0,
    overlimits: u32 = 0,
};

pub const GnetStatsRateEst = struct {
    bps: u32 = 0,
    pps: u32 = 0,
};

pub const ActionStatistics = struct {
    basic: GnetStatsBasic = .{},
    queue: GnetStatsQueue = .{},
    rate_est: GnetStatsRateEst = .{},
    basic_hw: GnetStatsBasic = .{},
};

// Action timestamps as reported by the kernel, in clock ticks.
pub const ActionTimestamp = struct {
    installed: u64 = 0,
    last_used: u64 = 0,
    expires: u64 = 0,
    first_used: u64 = 0,
};

// The settings every action has. `action` is the verdict (TC_ACT_*).
// statistics and timestamp are filled by the kernel and ignored in requests.
//
// An index of 0 lets the kernel allocate one. The index of an action that
// already exists attaches that action, shared, and the kernel ignores every
// other setting. Actions from filterList carry their index: clear it to add
// an independent copy or to change a setting.
pub const ActionAttrs = struct {
    index: u32 = 0,
    capab: u32 = 0,
    action: i32 = TC_ACT_OK,
    refcnt: i32 = 0,
    bindcnt: i32 = 0,
    statistics: ?ActionStatistics = null,
    timestamp: ?ActionTimestamp = null,
};

// Generic action: just a verdict. To jump to a chain set the verdict to
// gotoChain(n); when listing, `chain` holds the target of such a verdict.
pub const GenericAction = struct {
    chain: u32 = 0,
};

pub const MirredAction = struct {
    // One of TCA_EGRESS_REDIR, TCA_EGRESS_MIRROR, TCA_INGRESS_REDIR,
    // TCA_INGRESS_MIRROR.
    mirred_action: i32 = TCA_EGRESS_REDIR,
    ifindex: i32 = 0,
};

// Runs an already loaded BPF program, passed as a file descriptor.
pub const BpfAction = struct {
    fd: i32 = -1,
    name: Name = .{},
};

// Rate limiter. Rates are in bytes per second, burst in bytes. The verdict
// in ActionAttrs is unused: exceed_action and not_exceed_action (TC_POLICE_*)
// decide. Negative cell logs derive the cell size from the MTU.
pub const PoliceAction = struct {
    rate: u32 = 0,
    burst: u32 = 0,
    rcell_log: i32 = -1,
    mtu: u32 = 0,
    mpu: u16 = 0,
    peak_rate: u32 = 0,
    pcell_log: i32 = -1,
    av_rate: u32 = 0,
    overhead: u16 = 0,
    link_layer: u8 = TC_LINKLAYER_ETHERNET,
    exceed_action: i32 = TC_POLICE_RECLASSIFY,
    not_exceed_action: i32 = TC_POLICE_OK,
};

// A police attached directly to a u32 or fw filter rather than through the
// action table.
pub const DirectPolice = struct {
    attrs: ActionAttrs = .{},
    police: PoliceAction = .{},
};

pub const SkbEditAction = struct {
    queue_mapping: ?u16 = null,
    ptype: ?u16 = null,
    priority: ?u32 = null,
    mark: ?u32 = null,
    mask: ?u32 = null,
};

// Sets (TCA_TUNNEL_KEY_ACT_SET) or releases (TCA_TUNNEL_KEY_ACT_RELEASE)
// tunnel metadata. Setting requires both addresses. key_id and dest_port are
// in host byte order.
pub const TunnelKeyAction = struct {
    action: i32 = 0,
    src_addr: ?nl.Address = null,
    dst_addr: ?nl.Address = null,
    key_id: u32 = 0,
    dest_port: u16 = 0,
};

pub const ConnmarkAction = struct {
    zone: u16 = 0,
};

pub const CsumAction = struct {
    // Bitwise or of TCA_CSUM_UPDATE_FLAG_*.
    update_flags: u32 = 0,
};

// Pops (TCA_VLAN_ACT_POP) or pushes (TCA_VLAN_ACT_PUSH) a VLAN tag. Pushing
// requires a vlan_id.
pub const VlanAction = struct {
    action: i32 = 0,
    vlan_id: u16 = 0,
};

// Rewrites header fields. Ports need `proto` to be IPPROTO_TCP or
// IPPROTO_UDP and are in host byte order.
pub const PeditAction = struct {
    proto: u8 = 0,
    src_mac: ?[6]u8 = null,
    dst_mac: ?[6]u8 = null,
    src_ip: ?nl.Address = null,
    dst_ip: ?nl.Address = null,
    src_port: u16 = 0,
    dst_port: u16 = 0,
};

// Samples one in `rate` packets to the psample group. A trunc_size of zero
// leaves sampled packets untruncated.
pub const SampleAction = struct {
    group: u32 = 0,
    rate: u32 = 0,
    trunc_size: u32 = 0,
};

pub const ActionKind = union(enum) {
    gact: GenericAction,
    mirred: MirredAction,
    bpf: BpfAction,
    police: PoliceAction,
    skbedit: SkbEditAction,
    tunnel_key: TunnelKeyAction,
    connmark: ConnmarkAction,
    csum: CsumAction,
    vlan: VlanAction,
    pedit: PeditAction,
    sample: SampleAction,
};

pub const Action = struct {
    attrs: ActionAttrs = .{},
    kind: ActionKind = .{ .gact = .{} },

    // An action with the verdict customary for its kind: mirred steals the
    // packet, gact, bpf and police keep TC_ACT_OK, everything else pipes to
    // the next action.
    pub fn init(kind: ActionKind) Action {
        const verdict: i32 = switch (kind) {
            .mirred => TC_ACT_STOLEN,
            .gact, .bpf, .police => TC_ACT_OK,
            else => TC_ACT_PIPE,
        };
        return .{ .attrs = .{ .action = verdict }, .kind = kind };
    }

    // A generic action with the given verdict, for example TC_ACT_SHOT.
    pub fn generic(verdict: i32) Action {
        return .{ .attrs = .{ .action = verdict }, .kind = .{ .gact = .{} } };
    }

    // Redirect packets to the egress of the given link.
    pub fn redirect(ifindex: i32) Action {
        return init(.{ .mirred = .{ .mirred_action = TCA_EGRESS_REDIR, .ifindex = ifindex } });
    }
};

// The actions of a filter, run in order.
pub const ActionList = struct {
    items: [max_actions]Action = @splat(.{}),
    len: u8 = 0,
    // Set when decoding dropped actions: there were more than max_actions, or
    // one of a kind this library does not know. Such a list is refused in
    // requests, as the filter would lose those actions.
    incomplete: bool = false,

    pub fn append(self: *ActionList, action: Action) error{TooManyActions}!void {
        if (self.len >= max_actions) return error.TooManyActions;
        self.items[self.len] = action;
        self.len += 1;
    }

    pub fn slice(self: *const ActionList) []const Action {
        return self.items[0..self.len];
    }
};

pub const FilterAttrs = struct {
    link_index: i32 = 0,
    handle: u32 = 0,
    parent: u32 = 0,
    // Lower is higher priority.
    priority: u16 = 0,
    // ETH_P_* in host byte order.
    protocol: u16 = 0,
    chain: ?u32 = null,
};

// One u32 match: the 32-bit word at `off`, masked, must equal `val`. mask
// and val are in host byte order (0x0a000001 matches 10.0.0.1).
pub const U32Key = struct {
    mask: u32 = 0,
    val: u32 = 0,
    off: i32 = 0,
    offmask: i32 = 0,
};

// The u32 selector. offmask and hmask are in host byte order.
pub const U32Sel = struct {
    flags: u8 = 0,
    offshift: u8 = 0,
    offmask: u16 = 0,
    off: u16 = 0,
    offoff: i16 = 0,
    hoff: i16 = 0,
    hmask: u32 = 0,
    keys: [max_u32_keys]U32Key = @splat(.{}),
    keys_len: u8 = 0,
    // Set when decoding dropped keys beyond max_u32_keys. Such a selector is
    // refused in requests, as it would match more packets.
    incomplete: bool = false,

    pub fn addKey(self: *U32Sel, key: U32Key) error{TooManyKeys}!void {
        if (self.keys_len >= max_u32_keys) return error.TooManyKeys;
        self.keys[self.keys_len] = key;
        self.keys_len += 1;
    }

    pub fn getKeys(self: *const U32Sel) []const U32Key {
        return self.keys[0..self.keys_len];
    }
};

pub const U32 = struct {
    class_id: u32 = 0,
    // Must be a power of two.
    divisor: u32 = 0,
    hash: u32 = 0,
    link: u32 = 0,
    // Shorthand for a leading redirect action to this link. When listing it
    // holds the link of the last mirred action, so it adds nothing to a
    // request whose actions already hold a mirred to this link.
    redir_index: i32 = 0,
    // Without a selector the filter matches every packet.
    sel: ?U32Sel = null,
    actions: ActionList = .{},
    // Cannot be combined with actions or redir_index.
    police: ?DirectPolice = null,
};

pub const Fw = struct {
    class_id: u32 = 0,
    in_dev: Name = .{},
    mask: u32 = 0,
    // Cannot be combined with actions.
    police: ?DirectPolice = null,
    actions: ActionList = .{},
};

pub const MatchAll = struct {
    class_id: u32 = 0,
    actions: ActionList = .{},
};

// Flower matches. An address without a mask matches exactly; a mask must be
// of the same family as its address. Ports, eth_type, vlan_id and enc_key_id
// are in host byte order. Ports and port ranges need ip_proto to be TCP, UDP
// or SCTP; a range needs a minimum below its maximum. ip_proto needs eth_type
// to be IPv4 or IPv6 and vlan_id needs a VLAN eth_type; left at 0, eth_type is
// taken from the filter's protocol or set to 802.1Q respectively.
pub const Flower = struct {
    class_id: u32 = 0,
    dest_ip: ?nl.Address = null,
    dest_ip_mask: ?nl.Address = null,
    src_ip: ?nl.Address = null,
    src_ip_mask: ?nl.Address = null,
    eth_type: u16 = 0,
    enc_dest_ip: ?nl.Address = null,
    enc_dest_ip_mask: ?nl.Address = null,
    enc_src_ip: ?nl.Address = null,
    enc_src_ip_mask: ?nl.Address = null,
    enc_dest_port: u16 = 0,
    enc_key_id: u32 = 0,
    src_mac: ?[6]u8 = null,
    dest_mac: ?[6]u8 = null,
    vlan_id: u16 = 0,
    skip_hw: bool = false,
    skip_sw: bool = false,
    ip_proto: ?u8 = null,
    dest_port: u16 = 0,
    src_port: u16 = 0,
    src_port_range_min: u16 = 0,
    src_port_range_max: u16 = 0,
    dst_port_range_min: u16 = 0,
    dst_port_range_max: u16 = 0,
    actions: ActionList = .{},
};

// Attaches an already loaded BPF program, passed as a file descriptor. id
// and tag are reported by the kernel when listing.
pub const Bpf = struct {
    class_id: u32 = 0,
    fd: i32 = -1,
    name: Name = .{},
    direct_action: bool = false,
    id: u32 = 0,
    tag: ?[8]u8 = null,
};

// A filter of a kind this library does not decode.
pub const Generic = struct {
    kind: Name = .{},
};

pub const FilterKind = union(enum) {
    u32: U32,
    fw: Fw,
    matchall: MatchAll,
    flower: Flower,
    bpf: Bpf,
    generic: Generic,
};

pub const Filter = struct {
    attrs: FilterAttrs = .{},
    kind: FilterKind,

    // The kernel's name of the filter kind.
    pub fn kindName(self: *const Filter) []const u8 {
        return switch (self.kind) {
            .u32 => "u32",
            .fw => "fw",
            .matchall => "matchall",
            .flower => "flower",
            .bpf => "bpf",
            .generic => |*g| g.kind.get(),
        };
    }
};

pub const Chain = struct {
    parent: u32 = 0,
    chain: u32 = 0,
};

// =============================================================================
// Operations
// =============================================================================

// filterAdd adds a filter.
// Equivalent to: `tc filter add $filter`
pub fn filterAdd(sock: *nl.NetlinkSocket, filter: *const Filter) FilterError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTFILTER, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildFilterRequest(&req, filter);
    return execute(sock, &req);
}

// filterReplace adds a filter or replaces the one with the same identity.
// Equivalent to: `tc filter replace $filter`
pub fn filterReplace(sock: *nl.NetlinkSocket, filter: *const Filter) FilterError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTFILTER, nl.NLM_F_CREATE | nl.NLM_F_ACK);
    try buildFilterRequest(&req, filter);
    return execute(sock, &req);
}

// filterDel deletes a filter, identified by link, parent, priority, protocol,
// chain, kind and handle. Without a handle all filters of that priority go.
// Equivalent to: `tc filter del $filter`
pub fn filterDel(sock: *nl.NetlinkSocket, filter: *const Filter) FilterError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELTFILTER, nl.NLM_F_ACK);
    try buildFilterDelRequest(&req, filter);
    return execute(sock, &req);
}

// filterList gets the filters attached to `parent` on a link. The kernel
// generally returns nothing unless both are given.
// Equivalent to: `tc filter show dev $link parent $parent`
pub fn filterList(sock: *nl.NetlinkSocket, link_index: i32, parent: u32, allocator: std.mem.Allocator) ![]Filter {
    var req = nl.NetlinkRequest.init(nl.RTM_GETTFILTER, nl.NLM_F_DUMP);
    var msg = nl.TcMsg{ .family = nl.FAMILY_ALL, .ifindex = link_index, .parent = parent };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var filters: std.ArrayList(Filter) = .empty;
    errdefer filters.deinit(allocator);

    var clock = ClockSource{ .clock = null };
    for (msgs) |data| {
        const f = parseFilter(data, &clock) orelse continue;
        try filters.append(allocator, f);
    }
    return try filters.toOwnedSlice(allocator);
}

// chainAdd adds a filter chain to the block at `chain.parent` on a link.
// Equivalent to: `tc chain add dev $link parent $parent chain $chain`
pub fn chainAdd(sock: *nl.NetlinkSocket, link_index: i32, chain: Chain) FilterError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWCHAIN, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    buildChainRequest(&req, link_index, chain);
    return execute(sock, &req);
}

// chainDel deletes a filter chain.
// Equivalent to: `tc chain del dev $link parent $parent chain $chain`
pub fn chainDel(sock: *nl.NetlinkSocket, link_index: i32, chain: Chain) FilterError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELCHAIN, nl.NLM_F_ACK);
    buildChainRequest(&req, link_index, chain);
    return execute(sock, &req);
}

// chainList gets the filter chains of the block at `parent` on a link. A
// link index of 0 does not filter by link.
// Equivalent to: `tc chain show dev $link parent $parent`
pub fn chainList(sock: *nl.NetlinkSocket, link_index: i32, parent: u32, allocator: std.mem.Allocator) ![]Chain {
    var req = nl.NetlinkRequest.init(nl.RTM_GETCHAIN, nl.NLM_F_DUMP);
    var msg = nl.TcMsg{ .family = nl.FAMILY_ALL, .ifindex = link_index, .parent = parent };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var chains: std.ArrayList(Chain) = .empty;
    errdefer chains.deinit(allocator);

    for (msgs) |data| {
        const parsed = parseChainMsg(data) orelse continue;
        if (link_index != 0 and parsed.link_index != link_index) continue;
        // The kernel reports the handle of the owning qdisc; callers expect
        // the parent they asked for.
        try chains.append(allocator, .{ .parent = parent, .chain = parsed.chain });
    }
    return try chains.toOwnedSlice(allocator);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) FilterError!void {
    try req.executeDiscard(sock);
}

// =============================================================================
// Request encoding
// =============================================================================

// Appends attributes to a request, refusing to run past its buffer.
const AttrWriter = struct {
    req: *nl.NetlinkRequest,

    // Append an attribute header followed by `len` zeroed payload bytes and
    // return the payload for the caller to fill.
    fn reserve(self: AttrWriter, attr_type: u16, len: usize) error{RequestTooLarge}![]u8 {
        const off: usize = self.req.data_len;
        const buf = &self.req.data_buf;
        const total = @sizeOf(nl.RtAttrHdr) + len;
        const aligned = (total + nl.RTA_ALIGNTO - 1) & ~@as(usize, nl.RTA_ALIGNTO - 1);
        if (aligned > buf.len - off) return error.RequestTooLarge;
        std.mem.writeInt(u16, buf[off..][0..2], @intCast(total), native_endian);
        std.mem.writeInt(u16, buf[off + 2 ..][0..2], attr_type, native_endian);
        @memset(buf[off + @sizeOf(nl.RtAttrHdr) .. off + aligned], 0);
        self.req.data_len = @intCast(off + aligned);
        return buf[off + @sizeOf(nl.RtAttrHdr) ..][0..len];
    }

    fn put(self: AttrWriter, attr_type: u16, payload: []const u8) error{RequestTooLarge}!void {
        const dst = try self.reserve(attr_type, payload.len);
        @memcpy(dst, payload);
    }

    // Append a string attribute with its terminating NUL.
    fn putStr(self: AttrWriter, attr_type: u16, s: []const u8) error{RequestTooLarge}!void {
        const dst = try self.reserve(attr_type, s.len + 1);
        @memcpy(dst[0..s.len], s);
    }

    fn putValue(self: AttrWriter, attr_type: u16, value: anytype) error{RequestTooLarge}!void {
        return self.put(attr_type, std.mem.asBytes(&value));
    }

    // Open a nested attribute; pass the result to `end` once its children
    // are written.
    fn begin(self: AttrWriter, attr_type: u16) error{RequestTooLarge}!u32 {
        const start = self.req.data_len;
        _ = try self.reserve(attr_type, 0);
        return start;
    }

    fn end(self: AttrWriter, start: u32) void {
        const len: u16 = @intCast(self.req.data_len - start);
        std.mem.writeInt(u16, self.req.data_buf[start..][0..2], len, native_endian);
    }
};

// Fill `req` with the tcmsg and attributes of an RTM_NEWTFILTER request. On
// error the request is left as it was. A police action uses the scheduler
// clock (see qdisc.clock); use buildFilterRequestClock to supply another.
pub fn buildFilterRequest(req: *nl.NetlinkRequest, filter: *const Filter) BuildError!void {
    var clock = ClockSource{ .clock = null };
    return buildFilter(req, filter, &clock);
}

// Like buildFilterRequest, with an explicit scheduler clock.
pub fn buildFilterRequestClock(req: *nl.NetlinkRequest, filter: *const Filter, clock: PschedClock) BuildError!void {
    var source = ClockSource{ .clock = clock };
    return buildFilter(req, filter, &source);
}

// Fill `req` with the tcmsg and attributes of an RTM_DELTFILTER request. The
// kernel does not look at the options, so none are sent and any filter that
// can be listed can be deleted. On error the request is left as it was.
pub fn buildFilterDelRequest(req: *nl.NetlinkRequest, filter: *const Filter) BuildError!void {
    const saved_len = req.data_len;
    errdefer req.data_len = saved_len;

    if (req.data_buf.len - req.data_len < @sizeOf(nl.TcMsg)) return error.RequestTooLarge;
    const base = &filter.attrs;
    var msg = nl.TcMsg{
        .family = nl.FAMILY_ALL,
        .ifindex = base.link_index,
        .handle = base.handle,
        .parent = base.parent,
        // Priority in the upper half, protocol in network byte order below.
        .info = makeHandle(base.priority, std.mem.nativeToBig(u16, base.protocol)),
    };
    req.addData(std.mem.asBytes(&msg));

    const w = AttrWriter{ .req = req };
    if (base.chain) |chain| try w.put(TCA_CHAIN, &nl.uint32Attr(chain));
    const kind = filter.kindName();
    if (kind.len == 0) return error.InvalidFilter;
    try w.putStr(TCA_KIND, kind);
}

fn buildFilter(req: *nl.NetlinkRequest, filter: *const Filter, clock: *ClockSource) BuildError!void {
    const saved_len = req.data_len;
    errdefer req.data_len = saved_len;

    try buildFilterDelRequest(req, filter);
    const w = AttrWriter{ .req = req };
    const options = try w.begin(TCA_OPTIONS);
    switch (filter.kind) {
        .u32 => |*f| try encodeU32(w, f, clock),
        .fw => |*f| try encodeFw(w, f, clock),
        .matchall => |*f| {
            const acts = try w.begin(TCA_MATCHALL_ACT);
            try encodeActionList(w, &f.actions, TCA_ACT_TAB, clock);
            w.end(acts);
            if (f.class_id != 0) try w.put(TCA_MATCHALL_CLASSID, &nl.uint32Attr(f.class_id));
        },
        .flower => |*f| try encodeFlower(w, f, filter.attrs.protocol, clock),
        .bpf => |*f| {
            if (f.class_id != 0) try w.put(TCA_BPF_CLASSID, &nl.uint32Attr(f.class_id));
            if (f.fd >= 0) try w.put(TCA_BPF_FD, &nl.uint32Attr(@intCast(f.fd)));
            if (f.name.len > 0) try w.putStr(TCA_BPF_NAME, f.name.get());
            const flags: u32 = if (f.direct_action) TCA_BPF_FLAG_ACT_DIRECT else 0;
            try w.put(TCA_BPF_FLAGS, &nl.uint32Attr(flags));
        },
        .generic => {},
    }
    w.end(options);
}

fn encodeU32(w: AttrWriter, f: *const U32, clock: *ClockSource) BuildError!void {
    // Without a selector, one all-zero key matches everything.
    const match_all = U32Sel{ .flags = TC_U32_TERMINAL, .keys_len = 1 };
    const sel = if (f.sel) |*s| s else &match_all;
    if (sel.keys_len > max_u32_keys or sel.incomplete) return error.InvalidFilter;

    const keys = sel.getKeys();
    const dst = try w.reserve(TCA_U32_SEL, @sizeOf(TcU32SelHdr) + keys.len * @sizeOf(TcU32Key));
    const hdr = TcU32SelHdr{
        .flags = sel.flags,
        .offshift = sel.offshift,
        .nkeys = @intCast(keys.len),
        .offmask = std.mem.nativeToBig(u16, sel.offmask),
        .off = sel.off,
        .offoff = sel.offoff,
        .hoff = sel.hoff,
        .hmask = std.mem.nativeToBig(u32, sel.hmask),
    };
    @memcpy(dst[0..@sizeOf(TcU32SelHdr)], std.mem.asBytes(&hdr));
    for (keys, 0..) |key, i| {
        const wire = TcU32Key{
            .mask = std.mem.nativeToBig(u32, key.mask),
            .val = std.mem.nativeToBig(u32, key.val),
            .off = key.off,
            .offmask = key.offmask,
        };
        @memcpy(dst[@sizeOf(TcU32SelHdr) + i * @sizeOf(TcU32Key) ..][0..@sizeOf(TcU32Key)], std.mem.asBytes(&wire));
    }

    if (f.class_id != 0) try w.put(TCA_U32_CLASSID, &nl.uint32Attr(f.class_id));
    if (f.divisor != 0) {
        if (f.divisor & (f.divisor - 1) != 0) return error.InvalidFilter;
        try w.put(TCA_U32_DIVISOR, &nl.uint32Attr(f.divisor));
    }
    if (f.hash != 0) try w.put(TCA_U32_HASH, &nl.uint32Attr(f.hash));
    if (f.link != 0) try w.put(TCA_U32_LINK, &nl.uint32Attr(f.link));
    if (f.police) |*p| {
        // The kernel ignores the action table next to a police.
        if (f.redir_index != 0 or f.actions.len != 0) return error.InvalidFilter;
        const police = try w.begin(TCA_U32_POLICE);
        encodePolice(w, &p.attrs, &p.police, clock) catch |err| return directPoliceError(err);
        w.end(police);
    }

    const acts = try w.begin(TCA_U32_ACT);
    var index: u16 = TCA_ACT_TAB;
    const redirected = for (f.actions.slice()) |action| {
        if (action.kind == .mirred and action.kind.mirred.ifindex == f.redir_index) break true;
    } else false;
    if (f.redir_index != 0 and !redirected) {
        try encodeActions(w, &.{Action.redirect(f.redir_index)}, index, clock);
        index += 1;
    }
    try encodeActionList(w, &f.actions, index, clock);
    w.end(acts);
}

fn encodeFw(w: AttrWriter, f: *const Fw, clock: *ClockSource) BuildError!void {
    if (f.mask != 0) try w.put(TCA_FW_MASK, &nl.uint32Attr(f.mask));
    if (f.in_dev.len > 0) {
        if (f.in_dev.len >= nl.IFNAMSIZ) return error.InvalidFilter;
        try w.putStr(TCA_FW_INDEV, f.in_dev.get());
    }
    if (f.police) |*p| {
        // The kernel ignores the action table next to a police.
        if (f.actions.len != 0) return error.InvalidFilter;
        const police = try w.begin(TCA_FW_POLICE);
        encodePolice(w, &p.attrs, &p.police, clock) catch |err| return directPoliceError(err);
        w.end(police);
    }
    if (f.class_id != 0) try w.put(TCA_FW_CLASSID, &nl.uint32Attr(f.class_id));
    const acts = try w.begin(TCA_FW_ACT);
    try encodeActionList(w, &f.actions, TCA_ACT_TAB, clock);
    w.end(acts);
}

// A bad police attached directly to a filter makes the filter invalid.
fn directPoliceError(err: BuildError) BuildError {
    return if (err == error.InvalidAction) error.InvalidFilter else err;
}

fn encodeFlowerIP(
    w: AttrWriter,
    ip: nl.Address,
    mask: ?nl.Address,
    v4_type: u16,
    v6_type: u16,
    v4_mask_type: u16,
    v6_mask_type: u16,
) BuildError!void {
    // A v4-mapped address is matched as IPv4.
    const addr = ip.unmapV4();
    switch (addr) {
        .v4 => |a| {
            const m: [4]u8 = if (mask) |given| switch (given) {
                .v4 => |bytes| bytes,
                .v6 => return error.InvalidFilter,
            } else @splat(0xff);
            try w.put(v4_type, &a);
            try w.put(v4_mask_type, &m);
        },
        .v6 => |a| {
            const m: [16]u8 = if (mask) |given| switch (given) {
                .v4 => return error.InvalidFilter,
                .v6 => |bytes| bytes,
            } else @splat(0xff);
            try w.put(v6_type, &a);
            try w.put(v6_mask_type, &m);
        },
    }
}

// The Ethernet type a flower filter has to match. The kernel silently ignores
// matches that do not belong to it: the filter would then apply to packets it
// was meant to leave alone, so such combinations are refused.
fn flowerEthType(f: *const Flower, protocol: u16) error{InvalidFilter}!u16 {
    const has_ports = f.src_port != 0 or f.dest_port != 0 or
        f.src_port_range_min != 0 or f.src_port_range_max != 0 or
        f.dst_port_range_min != 0 or f.dst_port_range_max != 0;
    if (has_ports) switch (f.ip_proto orelse return error.InvalidFilter) {
        IPPROTO_TCP, IPPROTO_UDP, IPPROTO_SCTP => {},
        else => return error.InvalidFilter,
    };

    var eth_type = f.eth_type;
    if (f.vlan_id != 0) {
        if (eth_type == 0) eth_type = ETH_P_8021Q;
        // The VLAN id has 12 bits.
        if (f.vlan_id > 0xfff) return error.InvalidFilter;
        if (eth_type != ETH_P_8021Q and eth_type != ETH_P_8021AD) return error.InvalidFilter;
    }
    if (f.ip_proto != null) {
        if (eth_type == 0) eth_type = protocol;
        if (eth_type != ETH_P_IP and eth_type != ETH_P_IPV6) return error.InvalidFilter;
    }
    return eth_type;
}

fn encodeFlower(w: AttrWriter, f: *const Flower, protocol: u16, clock: *ClockSource) BuildError!void {
    const eth_type = try flowerEthType(f, protocol);
    if (eth_type != 0) try w.put(TCA_FLOWER_KEY_ETH_TYPE, &nl.uint16AttrBE(eth_type));
    if (f.src_ip) |ip| {
        try encodeFlowerIP(w, ip, f.src_ip_mask, TCA_FLOWER_KEY_IPV4_SRC, TCA_FLOWER_KEY_IPV6_SRC, TCA_FLOWER_KEY_IPV4_SRC_MASK, TCA_FLOWER_KEY_IPV6_SRC_MASK);
    }
    if (f.dest_ip) |ip| {
        try encodeFlowerIP(w, ip, f.dest_ip_mask, TCA_FLOWER_KEY_IPV4_DST, TCA_FLOWER_KEY_IPV6_DST, TCA_FLOWER_KEY_IPV4_DST_MASK, TCA_FLOWER_KEY_IPV6_DST_MASK);
    }
    if (f.enc_src_ip) |ip| {
        try encodeFlowerIP(w, ip, f.enc_src_ip_mask, TCA_FLOWER_KEY_ENC_IPV4_SRC, TCA_FLOWER_KEY_ENC_IPV6_SRC, TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK, TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK);
    }
    if (f.enc_dest_ip) |ip| {
        try encodeFlowerIP(w, ip, f.enc_dest_ip_mask, TCA_FLOWER_KEY_ENC_IPV4_DST, TCA_FLOWER_KEY_ENC_IPV6_DST, TCA_FLOWER_KEY_ENC_IPV4_DST_MASK, TCA_FLOWER_KEY_ENC_IPV6_DST_MASK);
    }
    if (f.enc_dest_port != 0) try w.put(TCA_FLOWER_KEY_ENC_UDP_DST_PORT, &nl.uint16AttrBE(f.enc_dest_port));
    if (f.enc_key_id != 0) try w.put(TCA_FLOWER_KEY_ENC_KEY_ID, &nl.uint32AttrBE(f.enc_key_id));
    if (f.src_mac) |mac| try w.put(TCA_FLOWER_KEY_ETH_SRC, &mac);
    if (f.dest_mac) |mac| try w.put(TCA_FLOWER_KEY_ETH_DST, &mac);
    if (f.vlan_id != 0) try w.put(TCA_FLOWER_KEY_VLAN_ID, &nl.uint16Attr(f.vlan_id));
    if (f.ip_proto) |proto| {
        try w.put(TCA_FLOWER_KEY_IP_PROTO, &nl.uint8Attr(proto));
        if (f.src_port != 0) {
            const attr_type: u16 = switch (proto) {
                IPPROTO_TCP => TCA_FLOWER_KEY_TCP_SRC,
                IPPROTO_UDP => TCA_FLOWER_KEY_UDP_SRC,
                IPPROTO_SCTP => TCA_FLOWER_KEY_SCTP_SRC,
                else => return error.InvalidFilter,
            };
            try w.put(attr_type, &nl.uint16AttrBE(f.src_port));
        }
        if (f.dest_port != 0) {
            const attr_type: u16 = switch (proto) {
                IPPROTO_TCP => TCA_FLOWER_KEY_TCP_DST,
                IPPROTO_UDP => TCA_FLOWER_KEY_UDP_DST,
                IPPROTO_SCTP => TCA_FLOWER_KEY_SCTP_DST,
                else => return error.InvalidFilter,
            };
            try w.put(attr_type, &nl.uint16AttrBE(f.dest_port));
        }
    }
    if (f.src_port_range_min != 0 or f.src_port_range_max != 0) {
        try w.put(TCA_FLOWER_KEY_PORT_SRC_MIN, &nl.uint16AttrBE(f.src_port_range_min));
        try w.put(TCA_FLOWER_KEY_PORT_SRC_MAX, &nl.uint16AttrBE(f.src_port_range_max));
    }
    if (f.dst_port_range_min != 0 or f.dst_port_range_max != 0) {
        try w.put(TCA_FLOWER_KEY_PORT_DST_MIN, &nl.uint16AttrBE(f.dst_port_range_min));
        try w.put(TCA_FLOWER_KEY_PORT_DST_MAX, &nl.uint16AttrBE(f.dst_port_range_max));
    }
    if (f.class_id != 0) try w.put(TCA_FLOWER_CLASSID, &nl.uint32Attr(f.class_id));

    var flags: u32 = 0;
    if (f.skip_hw) flags |= TCA_CLS_FLAGS_SKIP_HW;
    if (f.skip_sw) flags |= TCA_CLS_FLAGS_SKIP_SW;
    try w.put(TCA_FLOWER_FLAGS, &nl.uint32Attr(flags));

    const acts = try w.begin(TCA_FLOWER_ACT);
    try encodeActionList(w, &f.actions, TCA_ACT_TAB, clock);
    w.end(acts);
}

fn toTcGen(attrs: *const ActionAttrs) TcGen {
    return .{
        .index = attrs.index,
        .capab = attrs.capab,
        .action = attrs.action,
        .refcnt = attrs.refcnt,
        .bindcnt = attrs.bindcnt,
    };
}

fn encodePolice(w: AttrWriter, attrs: *const ActionAttrs, p: *const PoliceAction, clock: *ClockSource) BuildError!void {
    var police = TcPolice{
        .index = attrs.index,
        .action = p.exceed_action,
        .mtu = p.mtu,
        .refcnt = attrs.refcnt,
        .bindcnt = attrs.bindcnt,
        .capab = attrs.capab,
    };
    police.rate.rate = p.rate;
    police.peakrate.rate = p.peak_rate;

    // The kernel refuses rate tables with a cell log of 0, which is what a
    // tiny MTU would derive.
    const min_log = p.mtu != 0 and p.mtu <= 255;
    const rcell_log = if (min_log and p.rcell_log < 0) 1 else p.rcell_log;
    const pcell_log = if (min_log and p.pcell_log < 0) 1 else p.pcell_log;

    var rtab: [256]u32 = undefined;
    var ptab: [256]u32 = undefined;
    if (p.rate != 0) {
        police.rate.mpu = p.mpu;
        police.rate.overhead = p.overhead;
        _ = calcRtable(clock.get(), &police.rate, &rtab, rcell_log, p.mtu, p.link_layer) catch return error.InvalidAction;
        police.burst = xmitTime(clock.get(), p.rate, p.burst);
    }
    if (p.peak_rate != 0) {
        police.peakrate.mpu = p.mpu;
        police.peakrate.overhead = p.overhead;
        _ = calcRtable(clock.get(), &police.peakrate, &ptab, pcell_log, p.mtu, p.link_layer) catch return error.InvalidAction;
    }

    try w.putValue(TCA_POLICE_TBF, police);
    if (p.rate != 0) try w.put(TCA_POLICE_RATE, std.mem.asBytes(&rtab));
    if (p.peak_rate != 0) try w.put(TCA_POLICE_PEAKRATE, std.mem.asBytes(&ptab));
    if (p.av_rate != 0) try w.put(TCA_POLICE_AVRATE, &nl.uint32Attr(p.av_rate));
    if (p.not_exceed_action != 0) {
        try w.put(TCA_POLICE_RESULT, &nl.uint32Attr(@bitCast(p.not_exceed_action)));
    }
}

// Capacity for a pedit rewriting both MACs, both IPv6 addresses and both
// ports.
const max_pedit_keys = 14;

const PeditKeys = struct {
    keys: [max_pedit_keys]TcPeditKey = @splat(.{}),
    htypes: [max_pedit_keys]u16 = @splat(0),
    len: u8 = 0,

    // mask and val are given as the bytes of the 32-bit packet word at
    // `off`: the kernel keeps the masked bytes and xors in val.
    fn add(self: *PeditKeys, htype: u16, off: u32, mask: [4]u8, val: [4]u8) void {
        self.keys[self.len] = .{
            .mask = std.mem.readInt(u32, &mask, native_endian),
            .val = std.mem.readInt(u32, &val, native_endian),
            .off = off,
        };
        self.htypes[self.len] = htype;
        self.len += 1;
    }

    fn addAddress(self: *PeditKeys, ip: nl.Address, v4_off: u32, v6_off: u32) void {
        switch (ip.unmapV4()) {
            .v4 => |a| self.add(TCA_PEDIT_KEY_EX_HDR_TYPE_IP4, v4_off, @splat(0), a),
            .v6 => |a| {
                var i: u32 = 0;
                while (i < 4) : (i += 1) {
                    self.add(TCA_PEDIT_KEY_EX_HDR_TYPE_IP6, v6_off + i * 4, @splat(0), a[i * 4 ..][0..4].*);
                }
            },
        }
    }
};

const keep_low_half = [4]u8{ 0xff, 0xff, 0, 0 };
const keep_high_half = [4]u8{ 0, 0, 0xff, 0xff };

fn encodePedit(w: AttrWriter, attrs: *const ActionAttrs, p: *const PeditAction) BuildError!void {
    var keys = PeditKeys{};
    const eth = TCA_PEDIT_KEY_EX_HDR_TYPE_ETH;
    if (p.src_mac) |mac| {
        // The source MAC occupies bytes 6..12 of the Ethernet header.
        keys.add(eth, 4, keep_low_half, .{ 0, 0, mac[0], mac[1] });
        keys.add(eth, 8, @splat(0), mac[2..6].*);
    }
    if (p.dst_mac) |mac| {
        keys.add(eth, 0, @splat(0), mac[0..4].*);
        keys.add(eth, 4, keep_high_half, .{ mac[4], mac[5], 0, 0 });
    }
    if (p.src_ip) |ip| keys.addAddress(ip, 12, 8);
    if (p.dst_ip) |ip| keys.addAddress(ip, 16, 24);
    if (p.src_port != 0 or p.dst_port != 0) {
        const l4: u16 = switch (p.proto) {
            IPPROTO_TCP => TCA_PEDIT_KEY_EX_HDR_TYPE_TCP,
            IPPROTO_UDP => TCA_PEDIT_KEY_EX_HDR_TYPE_UDP,
            else => return error.InvalidAction,
        };
        if (p.src_port != 0) {
            const port = nl.uint16AttrBE(p.src_port);
            keys.add(l4, 0, keep_high_half, .{ port[0], port[1], 0, 0 });
        }
        if (p.dst_port != 0) {
            const port = nl.uint16AttrBE(p.dst_port);
            keys.add(l4, 0, keep_low_half, .{ 0, 0, port[0], port[1] });
        }
    }
    // The kernel rejects a pedit that edits nothing.
    if (keys.len == 0) return error.InvalidAction;

    const parms = try w.reserve(TCA_PEDIT_PARMS_EX, @sizeOf(TcPeditSel) + @as(usize, keys.len) * @sizeOf(TcPeditKey));
    const sel = TcPeditSel{ .gen = toTcGen(attrs), .nkeys = keys.len };
    @memcpy(parms[0..@sizeOf(TcPeditSel)], std.mem.asBytes(&sel));
    @memcpy(parms[@sizeOf(TcPeditSel)..], std.mem.sliceAsBytes(keys.keys[0..keys.len]));

    const keys_ex = try w.begin(TCA_PEDIT_KEYS_EX | nl.NLA_F_NESTED);
    for (keys.htypes[0..keys.len]) |htype| {
        const key_ex = try w.begin(TCA_PEDIT_KEY_EX | nl.NLA_F_NESTED);
        try w.put(TCA_PEDIT_KEY_EX_HTYPE, &nl.uint16Attr(htype));
        try w.put(TCA_PEDIT_KEY_EX_CMD, &nl.uint16Attr(TCA_PEDIT_KEY_EX_CMD_SET));
        w.end(key_ex);
    }
    w.end(keys_ex);
}

// The union tags are the kernel's action kind names.
fn actionKindName(kind: ActionKind) []const u8 {
    return @tagName(kind);
}

fn encodeActionList(w: AttrWriter, list: *const ActionList, first_index: u16, clock: *ClockSource) BuildError!void {
    if (list.incomplete) return error.InvalidAction;
    return encodeActions(w, list.slice(), first_index, clock);
}

// Write `actions` as consecutive entries of an action table, the first one
// numbered `first_index`.
fn encodeActions(w: AttrWriter, actions: []const Action, first_index: u16, clock: *ClockSource) BuildError!void {
    for (actions, 0..) |*action, i| {
        const attrs = &action.attrs;
        const gen = toTcGen(attrs);

        const table = try w.begin(first_index + @as(u16, @intCast(i)));
        try w.putStr(TCA_ACT_KIND, actionKindName(action.kind));
        const opts = try w.begin(TCA_ACT_OPTIONS);
        switch (action.kind) {
            .gact => try w.putValue(TCA_GACT_PARMS, gen),
            .mirred => |m| {
                if (m.ifindex < 0) return error.InvalidAction;
                try w.putValue(TCA_MIRRED_PARMS, TcMirred{
                    .gen = gen,
                    .eaction = m.mirred_action,
                    .ifindex = @intCast(m.ifindex),
                });
            },
            .bpf => |*b| {
                if (b.fd < 0) return error.InvalidAction;
                try w.putValue(TCA_ACT_BPF_PARMS, gen);
                try w.put(TCA_ACT_BPF_FD, &nl.uint32Attr(@intCast(b.fd)));
                try w.putStr(TCA_ACT_BPF_NAME, b.name.get());
            },
            .police => |*p| try encodePolice(w, attrs, p, clock),
            .skbedit => |s| {
                try w.putValue(TCA_SKBEDIT_PARMS, gen);
                if (s.queue_mapping) |v| try w.put(TCA_SKBEDIT_QUEUE_MAPPING, &nl.uint16Attr(v));
                if (s.priority) |v| try w.put(TCA_SKBEDIT_PRIORITY, &nl.uint32Attr(v));
                if (s.ptype) |v| try w.put(TCA_SKBEDIT_PTYPE, &nl.uint16Attr(v));
                if (s.mark) |v| try w.put(TCA_SKBEDIT_MARK, &nl.uint32Attr(v));
                if (s.mask) |v| try w.put(TCA_SKBEDIT_MASK, &nl.uint32Attr(v));
            },
            .tunnel_key => |t| {
                try w.putValue(TCA_TUNNEL_KEY_PARMS, TcTunnelKey{ .gen = gen, .t_action = t.action });
                if (t.action == TCA_TUNNEL_KEY_ACT_SET) {
                    try w.put(TCA_TUNNEL_KEY_ENC_KEY_ID, &nl.uint32AttrBE(t.key_id));
                    const src = (t.src_addr orelse return error.InvalidAction).unmapV4();
                    const dst = (t.dst_addr orelse return error.InvalidAction).unmapV4();
                    switch (src) {
                        .v4 => |a| try w.put(TCA_TUNNEL_KEY_ENC_IPV4_SRC, &a),
                        .v6 => |a| try w.put(TCA_TUNNEL_KEY_ENC_IPV6_SRC, &a),
                    }
                    switch (dst) {
                        .v4 => |a| try w.put(TCA_TUNNEL_KEY_ENC_IPV4_DST, &a),
                        .v6 => |a| try w.put(TCA_TUNNEL_KEY_ENC_IPV6_DST, &a),
                    }
                    if (t.dest_port != 0) try w.put(TCA_TUNNEL_KEY_ENC_DST_PORT, &nl.uint16AttrBE(t.dest_port));
                }
            },
            .connmark => |c| try w.putValue(TCA_CONNMARK_PARMS, TcConnmark{ .gen = gen, .zone = c.zone }),
            .csum => |c| try w.putValue(TCA_CSUM_PARMS, TcCsum{ .gen = gen, .update_flags = c.update_flags }),
            .vlan => |v| {
                if (v.action == TCA_VLAN_ACT_PUSH and v.vlan_id == 0) return error.InvalidAction;
                try w.putValue(TCA_VLAN_PARMS, TcVlan{ .gen = gen, .v_action = v.action });
                if (v.vlan_id != 0) try w.put(TCA_VLAN_PUSH_VLAN_ID, &nl.uint16Attr(v.vlan_id));
            },
            .pedit => |*p| try encodePedit(w, attrs, p),
            .sample => |s| {
                try w.putValue(TCA_SAMPLE_PARMS, gen);
                try w.put(TCA_SAMPLE_RATE, &nl.uint32Attr(s.rate));
                try w.put(TCA_SAMPLE_PSAMPLE_GROUP, &nl.uint32Attr(s.group));
                if (s.trunc_size != 0) try w.put(TCA_SAMPLE_TRUNC_SIZE, &nl.uint32Attr(s.trunc_size));
            },
        }
        w.end(opts);
        w.end(table);
    }
}

// Fill `req` with the tcmsg and attributes of a chain request (new or
// delete).
pub fn buildChainRequest(req: *nl.NetlinkRequest, link_index: i32, chain: Chain) void {
    var msg = nl.TcMsg{ .family = nl.FAMILY_ALL, .ifindex = link_index, .parent = chain.parent };
    req.addData(std.mem.asBytes(&msg));
    const w = AttrWriter{ .req = req };
    // A fresh request always has room for these 28 bytes.
    w.put(TCA_CHAIN, &nl.uint32Attr(chain.chain)) catch unreachable;
}

// =============================================================================
// Message decoding
// =============================================================================

fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

fn readU16BE(data: []const u8) u16 {
    return std.mem.readInt(u16, data[0..2], .big);
}

fn readU32BE(data: []const u8) u32 {
    return std.mem.readInt(u32, data[0..4], .big);
}

fn readU64(data: []const u8) u64 {
    return std.mem.readInt(u64, data[0..8], native_endian);
}

pub const ParsedChain = struct {
    link_index: i32,
    // The parent as reported by the kernel (the handle of the owning qdisc).
    parent: u32,
    chain: u32,
};

// Decode an RTM_NEWCHAIN payload (tcmsg followed by attributes). Returns
// null for a message too short to hold the header.
pub fn parseChainMsg(data: []const u8) ?ParsedChain {
    if (data.len < @sizeOf(nl.TcMsg)) return null;
    const msg = nl.bytesAsValue(nl.TcMsg, data);
    var parsed = ParsedChain{ .link_index = msg.ifindex, .parent = msg.parent, .chain = 0 };
    if (findAttr(data[@sizeOf(nl.TcMsg)..], TCA_CHAIN)) |value| {
        if (value.len >= 4) parsed.chain = nl.readUint32(value);
    }
    return parsed;
}

// Decode an RTM_NEWTFILTER payload (tcmsg followed by attributes). Returns
// null for a message too short to hold the header and for entries that do
// not describe a complete filter (such as u32 hash table nodes). Actions of
// unknown kinds and actions beyond max_actions are dropped, which
// ActionList.incomplete records. A police action uses the scheduler clock (see
// qdisc.clock); use parseFilterMsgClock to supply another.
pub fn parseFilterMsg(data: []const u8) ?Filter {
    var clock = ClockSource{ .clock = null };
    return parseFilter(data, &clock);
}

// Like parseFilterMsg, with an explicit scheduler clock.
pub fn parseFilterMsgClock(data: []const u8, clock: PschedClock) ?Filter {
    var source = ClockSource{ .clock = clock };
    return parseFilter(data, &source);
}

fn parseFilter(data: []const u8, clock: *ClockSource) ?Filter {
    if (data.len < @sizeOf(nl.TcMsg)) return null;
    const msg = nl.bytesAsValue(nl.TcMsg, data);
    const attrs = data[@sizeOf(nl.TcMsg)..];

    const info = majorMinor(msg.info);
    var base = FilterAttrs{
        .link_index = msg.ifindex,
        .handle = msg.handle,
        .parent = msg.parent,
        .priority = info.major,
        .protocol = std.mem.bigToNative(u16, info.minor),
    };
    if (findAttr(attrs, TCA_CHAIN)) |value| {
        if (value.len >= 4) base.chain = nl.readUint32(value);
    }

    const kind_attr = findAttr(attrs, TCA_KIND) orelse return null;
    const kind = kind_attr[0 .. std.mem.indexOfScalar(u8, kind_attr, 0) orelse kind_attr.len];
    // A fw filter with neither class nor actions is listed without options.
    // So is the entry that stands for a whole priority, with a zero handle.
    const options = findAttr(attrs, TCA_OPTIONS) orelse
        if (msg.handle != 0 and std.mem.eql(u8, kind, "fw")) &.{} else return null;

    var filter = Filter{ .attrs = base, .kind = undefined };
    if (std.mem.eql(u8, kind, "u32")) {
        filter.kind = .{ .u32 = parseU32(options, clock) orelse return null };
    } else if (std.mem.eql(u8, kind, "fw")) {
        filter.kind = .{ .fw = parseFw(options, clock) };
    } else if (std.mem.eql(u8, kind, "bpf")) {
        filter.kind = .{ .bpf = parseBpf(options) };
    } else if (std.mem.eql(u8, kind, "matchall")) {
        var f = MatchAll{};
        var iter = nl.parseAttrs(options);
        while (iter.next()) |attr| {
            switch (attr.type_) {
                TCA_MATCHALL_CLASSID => {
                    if (attr.data.len >= 4) f.class_id = nl.readUint32(attr.data);
                },
                TCA_MATCHALL_ACT => f.actions = parseActions(attr.data, clock),
                else => {},
            }
        }
        filter.kind = .{ .matchall = f };
    } else if (std.mem.eql(u8, kind, "flower")) {
        filter.kind = .{ .flower = parseFlower(options, clock) };
    } else {
        filter.kind = .{ .generic = .{ .kind = Name.fromAttr(kind) } };
    }
    return filter;
}

// A u32 entry without a selector is a hash table node, not a filter.
fn parseU32(options: []const u8, clock: *ClockSource) ?U32 {
    var f = U32{};
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_U32_SEL => {
                if (attr.data.len < @sizeOf(TcU32SelHdr)) continue;
                const hdr = nl.bytesAsValue(TcU32SelHdr, attr.data);
                var sel = U32Sel{
                    .flags = hdr.flags,
                    .offshift = hdr.offshift,
                    .offmask = std.mem.bigToNative(u16, hdr.offmask),
                    .off = hdr.off,
                    .offoff = hdr.offoff,
                    .hoff = hdr.hoff,
                    .hmask = std.mem.bigToNative(u32, hdr.hmask),
                };
                // Keys beyond max_u32_keys are dropped.
                var rest = attr.data[@sizeOf(TcU32SelHdr)..];
                while (sel.keys_len < hdr.nkeys and sel.keys_len < max_u32_keys and rest.len >= @sizeOf(TcU32Key)) {
                    const key = nl.bytesAsValue(TcU32Key, rest);
                    sel.keys[sel.keys_len] = .{
                        .mask = std.mem.bigToNative(u32, key.mask),
                        .val = std.mem.bigToNative(u32, key.val),
                        .off = key.off,
                        .offmask = key.offmask,
                    };
                    sel.keys_len += 1;
                    rest = rest[@sizeOf(TcU32Key)..];
                }
                sel.incomplete = sel.keys_len < hdr.nkeys;
                f.sel = sel;
            },
            TCA_U32_ACT => {
                f.actions = parseActions(attr.data, clock);
                for (f.actions.slice()) |action| {
                    if (action.kind == .mirred) f.redir_index = action.kind.mirred.ifindex;
                }
            },
            TCA_U32_POLICE => f.police = parseDirectPolice(attr.data, clock),
            TCA_U32_CLASSID => {
                if (attr.data.len >= 4) f.class_id = nl.readUint32(attr.data);
            },
            TCA_U32_DIVISOR => {
                if (attr.data.len >= 4) f.divisor = nl.readUint32(attr.data);
            },
            TCA_U32_HASH => {
                if (attr.data.len >= 4) f.hash = nl.readUint32(attr.data);
            },
            TCA_U32_LINK => {
                if (attr.data.len >= 4) f.link = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
    if (f.sel == null) return null;
    return f;
}

fn parseFw(options: []const u8, clock: *ClockSource) Fw {
    var f = Fw{};
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_FW_MASK => {
                if (attr.data.len >= 4) f.mask = nl.readUint32(attr.data);
            },
            TCA_FW_CLASSID => {
                if (attr.data.len >= 4) f.class_id = nl.readUint32(attr.data);
            },
            TCA_FW_INDEV => f.in_dev = Name.fromAttr(attr.data),
            TCA_FW_POLICE => f.police = parseDirectPolice(attr.data, clock),
            TCA_FW_ACT => f.actions = parseActions(attr.data, clock),
            else => {},
        }
    }
    return f;
}

fn parseBpf(options: []const u8) Bpf {
    var f = Bpf{};
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_BPF_FD => {
                if (attr.data.len >= 4) f.fd = @bitCast(nl.readUint32(attr.data));
            },
            TCA_BPF_NAME => f.name = Name.fromAttr(attr.data),
            TCA_BPF_CLASSID => {
                if (attr.data.len >= 4) f.class_id = nl.readUint32(attr.data);
            },
            TCA_BPF_FLAGS => {
                if (attr.data.len >= 4) f.direct_action = nl.readUint32(attr.data) & TCA_BPF_FLAG_ACT_DIRECT != 0;
            },
            TCA_BPF_ID => {
                if (attr.data.len >= 4) f.id = nl.readUint32(attr.data);
            },
            TCA_BPF_TAG => {
                if (attr.data.len >= 8) f.tag = attr.data[0..8].*;
            },
            else => {},
        }
    }
    return f;
}

fn parseAddress(data: []const u8) ?nl.Address {
    return nl.Address.fromSlice(data) catch null;
}

fn parseMac(data: []const u8) ?[6]u8 {
    return if (data.len >= 6) data[0..6].* else null;
}

fn parseFlower(options: []const u8, clock: *ClockSource) Flower {
    var f = Flower{};
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            TCA_FLOWER_KEY_ETH_TYPE => {
                if (d.len >= 2) f.eth_type = readU16BE(d);
            },
            TCA_FLOWER_KEY_IPV4_SRC, TCA_FLOWER_KEY_IPV6_SRC => f.src_ip = parseAddress(d),
            TCA_FLOWER_KEY_IPV4_SRC_MASK, TCA_FLOWER_KEY_IPV6_SRC_MASK => f.src_ip_mask = parseAddress(d),
            TCA_FLOWER_KEY_IPV4_DST, TCA_FLOWER_KEY_IPV6_DST => f.dest_ip = parseAddress(d),
            TCA_FLOWER_KEY_IPV4_DST_MASK, TCA_FLOWER_KEY_IPV6_DST_MASK => f.dest_ip_mask = parseAddress(d),
            TCA_FLOWER_KEY_ENC_IPV4_SRC, TCA_FLOWER_KEY_ENC_IPV6_SRC => f.enc_src_ip = parseAddress(d),
            TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK, TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK => f.enc_src_ip_mask = parseAddress(d),
            TCA_FLOWER_KEY_ENC_IPV4_DST, TCA_FLOWER_KEY_ENC_IPV6_DST => f.enc_dest_ip = parseAddress(d),
            TCA_FLOWER_KEY_ENC_IPV4_DST_MASK, TCA_FLOWER_KEY_ENC_IPV6_DST_MASK => f.enc_dest_ip_mask = parseAddress(d),
            TCA_FLOWER_KEY_ENC_UDP_DST_PORT => {
                if (d.len >= 2) f.enc_dest_port = readU16BE(d);
            },
            TCA_FLOWER_KEY_ENC_KEY_ID => {
                if (d.len >= 4) f.enc_key_id = readU32BE(d);
            },
            TCA_FLOWER_KEY_ETH_SRC => f.src_mac = parseMac(d),
            TCA_FLOWER_KEY_ETH_DST => f.dest_mac = parseMac(d),
            TCA_FLOWER_KEY_VLAN_ID => {
                if (d.len >= 2) {
                    f.vlan_id = nl.readUint16(d);
                    f.eth_type = ETH_P_8021Q;
                }
            },
            TCA_FLOWER_KEY_IP_PROTO => {
                if (d.len >= 1) f.ip_proto = d[0];
            },
            TCA_FLOWER_KEY_TCP_SRC, TCA_FLOWER_KEY_UDP_SRC, TCA_FLOWER_KEY_SCTP_SRC => {
                if (d.len >= 2) f.src_port = readU16BE(d);
            },
            TCA_FLOWER_KEY_TCP_DST, TCA_FLOWER_KEY_UDP_DST, TCA_FLOWER_KEY_SCTP_DST => {
                if (d.len >= 2) f.dest_port = readU16BE(d);
            },
            TCA_FLOWER_ACT => f.actions = parseActions(d, clock),
            TCA_FLOWER_FLAGS => {
                if (d.len >= 4) {
                    const flags = nl.readUint32(d);
                    f.skip_sw = flags & TCA_CLS_FLAGS_SKIP_SW != 0;
                    f.skip_hw = flags & TCA_CLS_FLAGS_SKIP_HW != 0;
                }
            },
            TCA_FLOWER_KEY_PORT_SRC_MIN => {
                if (d.len >= 2) f.src_port_range_min = readU16BE(d);
            },
            TCA_FLOWER_KEY_PORT_SRC_MAX => {
                if (d.len >= 2) f.src_port_range_max = readU16BE(d);
            },
            TCA_FLOWER_KEY_PORT_DST_MIN => {
                if (d.len >= 2) f.dst_port_range_min = readU16BE(d);
            },
            TCA_FLOWER_KEY_PORT_DST_MAX => {
                if (d.len >= 2) f.dst_port_range_max = readU16BE(d);
            },
            TCA_FLOWER_CLASSID => {
                if (d.len >= 4) f.class_id = nl.readUint32(d);
            },
            else => {},
        }
    }
    return f;
}

fn fromTcGen(gen: TcGen, attrs: *ActionAttrs) void {
    attrs.index = gen.index;
    attrs.capab = gen.capab;
    attrs.action = gen.action;
    attrs.refcnt = gen.refcnt;
    attrs.bindcnt = gen.bindcnt;
}

// Read the leading tc_gen of an action's parameter struct of type T.
fn parseParms(comptime T: type, data: []const u8, attrs: *ActionAttrs) ?T {
    if (data.len < @sizeOf(T)) return null;
    const parms = nl.bytesAsValue(T, data);
    fromTcGen(if (T == TcGen) parms else parms.gen, attrs);
    return parms;
}

fn parseTimestamp(data: []const u8) ?ActionTimestamp {
    if (data.len < @sizeOf(Tcf)) return null;
    const tm = nl.bytesAsValue(Tcf, data);
    return .{
        .installed = tm.install,
        .last_used = tm.lastuse,
        .expires = tm.expires,
        .first_used = tm.firstuse,
    };
}

fn parseStatsBasic(data: []const u8) ?GnetStatsBasic {
    if (data.len < 12) return null;
    return .{ .bytes = readU64(data), .packets = nl.readUint32(data[8..]) };
}

fn parseActionStats(data: []const u8) ActionStatistics {
    var stats = ActionStatistics{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            TCA_STATS_BASIC => stats.basic = parseStatsBasic(d) orelse continue,
            TCA_STATS_BASIC_HW => stats.basic_hw = parseStatsBasic(d) orelse continue,
            TCA_STATS_QUEUE => {
                if (d.len < 20) continue;
                stats.queue = .{
                    .qlen = nl.readUint32(d),
                    .backlog = nl.readUint32(d[4..]),
                    .drops = nl.readUint32(d[8..]),
                    .requeues = nl.readUint32(d[12..]),
                    .overlimits = nl.readUint32(d[16..]),
                };
            },
            TCA_STATS_RATE_EST => {
                if (d.len < 8) continue;
                stats.rate_est = .{ .bps = nl.readUint32(d), .pps = nl.readUint32(d[4..]) };
            },
            else => {},
        }
    }
    return stats;
}

fn parsePoliceAttr(attr: nl.ParsedAttr, attrs: *ActionAttrs, police: *PoliceAction, clock: *ClockSource) void {
    const d = attr.data;
    switch (attr.type_) {
        TCA_POLICE_RESULT => {
            if (d.len >= 4) police.not_exceed_action = nl.readInt32(d);
        },
        TCA_POLICE_AVRATE => {
            if (d.len >= 4) police.av_rate = nl.readUint32(d);
        },
        TCA_POLICE_TBF => {
            if (d.len < @sizeOf(TcPolice)) return;
            const p = nl.bytesAsValue(TcPolice, d);
            attrs.index = p.index;
            attrs.bindcnt = p.bindcnt;
            attrs.capab = p.capab;
            attrs.refcnt = p.refcnt;
            police.exceed_action = p.action;
            police.rate = p.rate.rate;
            police.peak_rate = p.peakrate.rate;
            police.burst = if (p.rate.rate != 0) xmitSize(clock.get(), p.rate.rate, p.burst) else 0;
            police.mtu = p.mtu;
            police.link_layer = p.rate.linklayer & TC_LINKLAYER_MASK;
            police.overhead = p.rate.overhead;
        },
        TCA_POLICE_TM => attrs.timestamp = parseTimestamp(d) orelse return,
        else => {},
    }
}

fn parseDirectPolice(data: []const u8, clock: *ClockSource) DirectPolice {
    var p = DirectPolice{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| parsePoliceAttr(attr, &p.attrs, &p.police, clock);
    return p;
}

// The pedit keys of a dumped action, matched up with their header types.
const ParsedPedit = struct {
    keys: [max_pedit_keys]TcPeditKey = @splat(.{}),
    keys_len: usize = 0,
    htypes: [max_pedit_keys]u16 = @splat(0),
    htypes_len: usize = 0,
    // Set when the action has more keys than this library ever writes, or
    // adds to a field instead of setting it.
    unsupported: bool = false,

    fn apply(self: *const ParsedPedit, action: *PeditAction) void {
        if (self.unsupported or self.keys_len == 0 or self.keys_len != self.htypes_len) return;

        var src_mac: [6]u8 = undefined;
        var dst_mac: [6]u8 = undefined;
        // One bit per MAC half seen.
        var src_parts: u2 = 0;
        var dst_parts: u2 = 0;
        var ip6: [max_pedit_keys]TcPeditKey = undefined;
        var ip6_len: usize = 0;

        for (self.keys[0..self.keys_len], self.htypes[0..self.keys_len]) |key, htype| {
            const val = std.mem.toBytes(key.val);
            const mask = std.mem.toBytes(key.mask);
            switch (htype) {
                TCA_PEDIT_KEY_EX_HDR_TYPE_ETH => switch (key.off) {
                    0 => {
                        dst_mac[0..4].* = val;
                        dst_parts |= 1;
                    },
                    4 => if (std.mem.eql(u8, &mask, &keep_high_half)) {
                        dst_mac[4..6].* = val[0..2].*;
                        dst_parts |= 2;
                    } else if (std.mem.eql(u8, &mask, &keep_low_half)) {
                        src_mac[0..2].* = val[2..4].*;
                        src_parts |= 1;
                    },
                    8 => {
                        src_mac[2..6].* = val;
                        src_parts |= 2;
                    },
                    else => {},
                },
                TCA_PEDIT_KEY_EX_HDR_TYPE_IP4 => switch (key.off) {
                    12 => action.src_ip = .{ .v4 = val },
                    16 => action.dst_ip = .{ .v4 = val },
                    else => {},
                },
                TCA_PEDIT_KEY_EX_HDR_TYPE_IP6 => {
                    ip6[ip6_len] = key;
                    ip6_len += 1;
                },
                TCA_PEDIT_KEY_EX_HDR_TYPE_TCP, TCA_PEDIT_KEY_EX_HDR_TYPE_UDP => {
                    var port: u16 = 0;
                    if (std.mem.eql(u8, &mask, &keep_high_half)) {
                        port = readU16BE(val[0..2]);
                        if (port > 0) action.src_port = port;
                    } else if (std.mem.eql(u8, &mask, &keep_low_half)) {
                        port = readU16BE(val[2..4]);
                        if (port > 0) action.dst_port = port;
                    }
                    if (port > 0) {
                        action.proto = if (htype == TCA_PEDIT_KEY_EX_HDR_TYPE_TCP) IPPROTO_TCP else IPPROTO_UDP;
                    }
                },
                else => {},
            }
        }
        if (src_parts == 3) action.src_mac = src_mac;
        if (dst_parts == 3) action.dst_mac = dst_mac;

        // An IPv6 address is four consecutive keys starting at its offset.
        for (ip6[0..ip6_len], 0..) |first, i| {
            if (first.off != 8 and first.off != 24) continue;
            if (i + 4 > ip6_len) continue;
            var addr: [16]u8 = undefined;
            const complete = for (ip6[i..][0..4], 0..) |key, j| {
                if (key.off != first.off + j * 4) break false;
                addr[j * 4 ..][0..4].* = std.mem.toBytes(key.val);
            } else true;
            if (!complete) continue;
            if (first.off == 8) action.src_ip = .{ .v6 = addr } else action.dst_ip = .{ .v6 = addr };
        }
    }
};

fn parseActionKind(name: []const u8) ?ActionKind {
    inline for (comptime std.meta.fieldNames(ActionKind)) |field_name| {
        if (std.mem.eql(u8, name, field_name)) return @unionInit(ActionKind, field_name, .{});
    }
    return null;
}

// Decode the options of one action into `action`.
fn parseActionOptions(action: *Action, options: []const u8, clock: *ClockSource) void {
    const attrs = &action.attrs;
    var pedit = ParsedPedit{};
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (action.kind) {
            .gact => |*g| switch (attr.type_) {
                TCA_GACT_PARMS => {
                    const gen = parseParms(TcGen, d, attrs) orelse continue;
                    if (isGotoChain(gen.action)) g.chain = @intCast(gen.action & TC_ACT_EXT_VAL_MASK);
                },
                TCA_GACT_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .mirred => |*m| switch (attr.type_) {
                TCA_MIRRED_PARMS => {
                    const parms = parseParms(TcMirred, d, attrs) orelse continue;
                    m.mirred_action = parms.eaction;
                    m.ifindex = @bitCast(parms.ifindex);
                },
                TCA_MIRRED_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .bpf => |*b| switch (attr.type_) {
                TCA_ACT_BPF_PARMS => _ = parseParms(TcGen, d, attrs),
                TCA_ACT_BPF_FD => {
                    if (d.len >= 4) b.fd = @bitCast(nl.readUint32(d));
                },
                TCA_ACT_BPF_NAME => b.name = Name.fromAttr(d),
                TCA_ACT_BPF_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .police => |*p| parsePoliceAttr(attr, attrs, p, clock),
            .skbedit => |*s| switch (attr.type_) {
                TCA_SKBEDIT_PARMS => _ = parseParms(TcGen, d, attrs),
                TCA_SKBEDIT_MARK => {
                    if (d.len >= 4) s.mark = nl.readUint32(d);
                },
                TCA_SKBEDIT_MASK => {
                    if (d.len >= 4) s.mask = nl.readUint32(d);
                },
                TCA_SKBEDIT_PRIORITY => {
                    if (d.len >= 4) s.priority = nl.readUint32(d);
                },
                TCA_SKBEDIT_PTYPE => {
                    if (d.len >= 2) s.ptype = nl.readUint16(d);
                },
                TCA_SKBEDIT_QUEUE_MAPPING => {
                    if (d.len >= 2) s.queue_mapping = nl.readUint16(d);
                },
                TCA_SKBEDIT_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .tunnel_key => |*t| switch (attr.type_) {
                TCA_TUNNEL_KEY_PARMS => {
                    const parms = parseParms(TcTunnelKey, d, attrs) orelse continue;
                    t.action = parms.t_action;
                },
                TCA_TUNNEL_KEY_ENC_KEY_ID => {
                    if (d.len >= 4) t.key_id = readU32BE(d);
                },
                TCA_TUNNEL_KEY_ENC_IPV4_SRC, TCA_TUNNEL_KEY_ENC_IPV6_SRC => t.src_addr = parseAddress(d),
                TCA_TUNNEL_KEY_ENC_IPV4_DST, TCA_TUNNEL_KEY_ENC_IPV6_DST => t.dst_addr = parseAddress(d),
                TCA_TUNNEL_KEY_ENC_DST_PORT => {
                    if (d.len >= 2) t.dest_port = readU16BE(d);
                },
                TCA_TUNNEL_KEY_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .connmark => |*c| switch (attr.type_) {
                TCA_CONNMARK_PARMS => {
                    const parms = parseParms(TcConnmark, d, attrs) orelse continue;
                    c.zone = parms.zone;
                },
                TCA_CONNMARK_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .csum => |*c| switch (attr.type_) {
                TCA_CSUM_PARMS => {
                    const parms = parseParms(TcCsum, d, attrs) orelse continue;
                    c.update_flags = parms.update_flags;
                },
                TCA_CSUM_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .vlan => |*v| switch (attr.type_) {
                TCA_VLAN_PARMS => {
                    const parms = parseParms(TcVlan, d, attrs) orelse continue;
                    v.action = parms.v_action;
                },
                TCA_VLAN_PUSH_VLAN_ID => {
                    if (d.len >= 2) v.vlan_id = nl.readUint16(d);
                },
                TCA_VLAN_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .pedit => switch (attr.type_) {
                TCA_PEDIT_PARMS, TCA_PEDIT_PARMS_EX => {
                    const sel = parseParms(TcPeditSel, d, attrs) orelse continue;
                    var rest = d[@sizeOf(TcPeditSel)..];
                    pedit.keys_len = 0;
                    if (sel.nkeys > max_pedit_keys) pedit.unsupported = true;
                    while (pedit.keys_len < sel.nkeys and pedit.keys_len < max_pedit_keys and rest.len >= @sizeOf(TcPeditKey)) {
                        pedit.keys[pedit.keys_len] = nl.bytesAsValue(TcPeditKey, rest);
                        pedit.keys_len += 1;
                        rest = rest[@sizeOf(TcPeditKey)..];
                    }
                },
                TCA_PEDIT_KEYS_EX => {
                    pedit.htypes_len = 0;
                    var keys = nl.parseAttrs(d);
                    while (keys.next()) |key| {
                        if (pedit.htypes_len >= max_pedit_keys) {
                            pedit.unsupported = true;
                            break;
                        }
                        var htype: u16 = 0;
                        if (findAttr(key.data, TCA_PEDIT_KEY_EX_HTYPE)) |value| {
                            if (value.len >= 2) htype = nl.readUint16(value);
                        }
                        if (findAttr(key.data, TCA_PEDIT_KEY_EX_CMD)) |value| {
                            if (value.len >= 2 and nl.readUint16(value) != TCA_PEDIT_KEY_EX_CMD_SET) pedit.unsupported = true;
                        }
                        pedit.htypes[pedit.htypes_len] = htype;
                        pedit.htypes_len += 1;
                    }
                },
                TCA_PEDIT_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
            .sample => |*s| switch (attr.type_) {
                TCA_SAMPLE_PARMS => _ = parseParms(TcGen, d, attrs),
                TCA_SAMPLE_RATE => {
                    if (d.len >= 4) s.rate = nl.readUint32(d);
                },
                TCA_SAMPLE_PSAMPLE_GROUP => {
                    if (d.len >= 4) s.group = nl.readUint32(d);
                },
                TCA_SAMPLE_TRUNC_SIZE => {
                    if (d.len >= 4) s.trunc_size = nl.readUint32(d);
                },
                TCA_SAMPLE_TM => attrs.timestamp = parseTimestamp(d),
                else => {},
            },
        }
    }
    if (action.kind == .pedit) pedit.apply(&action.kind.pedit);
}

// Decode an action table (the payload of TCA_*_ACT).
fn parseActions(data: []const u8, clock: *ClockSource) ActionList {
    var list = ActionList{};
    var tables = nl.parseAttrs(data);
    while (tables.next()) |table| {
        const kind_attr = findAttr(table.data, TCA_ACT_KIND) orelse continue;
        const name = kind_attr[0 .. std.mem.indexOfScalar(u8, kind_attr, 0) orelse kind_attr.len];
        var action = Action{ .kind = parseActionKind(name) orelse {
            list.incomplete = true;
            continue;
        } };

        if (findAttr(table.data, TCA_ACT_OPTIONS)) |options| parseActionOptions(&action, options, clock);
        if (findAttr(table.data, TCA_ACT_STATS)) |stats| action.attrs.statistics = parseActionStats(stats);
        list.append(action) catch {
            list.incomplete = true;
            break;
        };
    }
    return list;
}
