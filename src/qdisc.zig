const std = @import("std");
const nl = @import("nl.zig");
const linux = std.os.linux;
const native_endian = @import("builtin").target.cpu.arch.endian();

pub const TcError = error{
    NetlinkError,
    SendFailed,
    RecvFailed,
    ShortRead,
    WrongSenderPid,
    InvalidMessage,
    OutOfMemory,
    DumpInterrupted,
    // The qdisc cannot be expressed as a valid request: an ingress qdisc
    // whose parent is not HANDLE_INGRESS, or an empty kind name.
    InvalidQdisc,
    // The class cannot be expressed as a valid request: an empty kind name.
    InvalidClass,
    // The request does not fit the fixed request buffer.
    RequestTooLarge,
};

pub const BuildError = error{ InvalidQdisc, InvalidClass, RequestTooLarge };

// =============================================================================
// Handles
// =============================================================================

pub const HANDLE_NONE: u32 = 0;
pub const HANDLE_INGRESS: u32 = 0xFFFFFFF1;
pub const HANDLE_CLSACT: u32 = HANDLE_INGRESS;
pub const HANDLE_ROOT: u32 = 0xFFFFFFFF;
// Parents of the two filter hooks of a clsact qdisc.
pub const HANDLE_MIN_INGRESS: u32 = 0xFFFFFFF2;
pub const HANDLE_MIN_EGRESS: u32 = 0xFFFFFFF3;

pub const TC_H_MAJ_MASK: u32 = 0xFFFF0000;
pub const TC_H_MIN_MASK: u32 = 0x0000FFFF;
pub const TC_H_UNSPEC: u32 = 0;
pub const TC_H_ROOT: u32 = 0xFFFFFFFF;
pub const TC_H_INGRESS: u32 = 0xFFFFFFF1;
pub const TC_H_CLSACT: u32 = TC_H_INGRESS;
pub const TC_H_MIN_PRIORITY: u32 = 0xFFE0;
pub const TC_H_MIN_INGRESS: u32 = 0xFFF2;
pub const TC_H_MIN_EGRESS: u32 = 0xFFF3;

pub fn makeHandle(major: u16, minor: u16) u32 {
    return (@as(u32, major) << 16) | minor;
}

pub const MajorMinor = struct { major: u16, minor: u16 };

pub fn majorMinor(handle: u32) MajorMinor {
    return .{ .major = @truncate(handle >> 16), .minor = @truncate(handle) };
}

// A handle that prints as "none", "ingress", "root" or "major:minor" in hex
// when formatted with `{f}`.
pub const HandleFmt = struct {
    handle: u32,

    pub fn format(self: HandleFmt, writer: anytype) !void {
        switch (self.handle) {
            HANDLE_NONE => try writer.writeAll("none"),
            HANDLE_INGRESS => try writer.writeAll("ingress"),
            HANDLE_ROOT => try writer.writeAll("root"),
            else => {
                const mm = majorMinor(self.handle);
                try writer.print("{x}:{x}", .{ mm.major, mm.minor });
            },
        }
    }
};

pub fn fmtHandle(handle: u32) HandleFmt {
    return .{ .handle = handle };
}

// =============================================================================
// Kernel constants (linux/rtnetlink.h, linux/pkt_sched.h, linux/gen_stats.h)
// =============================================================================

pub const TCA_UNSPEC: u16 = 0;
pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;
pub const TCA_STATS: u16 = 3;
pub const TCA_XSTATS: u16 = 4;
pub const TCA_RATE: u16 = 5;
pub const TCA_FCNT: u16 = 6;
pub const TCA_STATS2: u16 = 7;
pub const TCA_STAB: u16 = 8;
pub const TCA_PAD: u16 = 9;
pub const TCA_DUMP_INVISIBLE: u16 = 10;
pub const TCA_CHAIN: u16 = 11;
pub const TCA_HW_OFFLOAD: u16 = 12;
pub const TCA_INGRESS_BLOCK: u16 = 13;
pub const TCA_EGRESS_BLOCK: u16 = 14;
pub const TCA_DUMP_FLAGS: u16 = 15;
pub const TCA_EXT_WARN_MSG: u16 = 16;

pub const TCA_STATS_UNSPEC: u16 = 0;
pub const TCA_STATS_BASIC: u16 = 1;
pub const TCA_STATS_RATE_EST: u16 = 2;
pub const TCA_STATS_QUEUE: u16 = 3;
pub const TCA_STATS_APP: u16 = 4;
pub const TCA_STATS_RATE_EST64: u16 = 5;
pub const TCA_STATS_PAD: u16 = 6;
pub const TCA_STATS_BASIC_HW: u16 = 7;
pub const TCA_STATS_PKT64: u16 = 8;

pub const TC_PRIO_MAX: usize = 15;
pub const PRIORITY_MAP_LEN: usize = TC_PRIO_MAX + 1;

pub const TC_LINKLAYER_UNAWARE: u8 = 0;
pub const TC_LINKLAYER_ETHERNET: u8 = 1;
pub const TC_LINKLAYER_ATM: u8 = 2;
pub const TC_LINKLAYER_MASK: u8 = 0x0F;
pub const LINKLAYER_UNSPEC: u8 = TC_LINKLAYER_UNAWARE;
pub const LINKLAYER_ETHERNET: u8 = TC_LINKLAYER_ETHERNET;
pub const LINKLAYER_ATM: u8 = TC_LINKLAYER_ATM;
pub const ATM_CELL_PAYLOAD: u32 = 48;
pub const ATM_CELL_SIZE: u32 = 53;

// Size in bytes of a rate table attribute (256 native u32 entries).
pub const TC_RTAB_SIZE: usize = 1024;
pub const RTAB_ENTRIES: usize = 256;

pub const TCA_TBF_UNSPEC: u16 = 0;
pub const TCA_TBF_PARMS: u16 = 1;
pub const TCA_TBF_RTAB: u16 = 2;
pub const TCA_TBF_PTAB: u16 = 3;
pub const TCA_TBF_RATE64: u16 = 4;
pub const TCA_TBF_PRATE64: u16 = 5;
pub const TCA_TBF_BURST: u16 = 6;
pub const TCA_TBF_PBURST: u16 = 7;
pub const TCA_TBF_PAD: u16 = 8;

pub const TC_HTB_PROTOVER: u32 = 3;
pub const TCA_HTB_UNSPEC: u16 = 0;
pub const TCA_HTB_PARMS: u16 = 1;
pub const TCA_HTB_INIT: u16 = 2;
pub const TCA_HTB_CTAB: u16 = 3;
pub const TCA_HTB_RTAB: u16 = 4;
pub const TCA_HTB_DIRECT_QLEN: u16 = 5;
pub const TCA_HTB_RATE64: u16 = 6;
pub const TCA_HTB_CEIL64: u16 = 7;
pub const TCA_HTB_PAD: u16 = 8;
pub const TCA_HTB_OFFLOAD: u16 = 9;

pub const TCA_HFSC_UNSPEC: u16 = 0;
pub const TCA_HFSC_RSC: u16 = 1;
pub const TCA_HFSC_FSC: u16 = 2;
pub const TCA_HFSC_USC: u16 = 3;

pub const TCA_NETEM_UNSPEC: u16 = 0;
pub const TCA_NETEM_CORR: u16 = 1;
pub const TCA_NETEM_DELAY_DIST: u16 = 2;
pub const TCA_NETEM_REORDER: u16 = 3;
pub const TCA_NETEM_CORRUPT: u16 = 4;
pub const TCA_NETEM_LOSS: u16 = 5;
pub const TCA_NETEM_RATE: u16 = 6;
pub const TCA_NETEM_ECN: u16 = 7;
pub const TCA_NETEM_RATE64: u16 = 8;
pub const TCA_NETEM_PAD: u16 = 9;
pub const TCA_NETEM_LATENCY64: u16 = 10;
pub const TCA_NETEM_JITTER64: u16 = 11;
pub const TCA_NETEM_SLOT: u16 = 12;
pub const TCA_NETEM_SLOT_DIST: u16 = 13;
pub const TCA_NETEM_PRNG_SEED: u16 = 14;

pub const TCA_FQ_UNSPEC: u16 = 0;
pub const TCA_FQ_PLIMIT: u16 = 1;
pub const TCA_FQ_FLOW_PLIMIT: u16 = 2;
pub const TCA_FQ_QUANTUM: u16 = 3;
pub const TCA_FQ_INITIAL_QUANTUM: u16 = 4;
pub const TCA_FQ_RATE_ENABLE: u16 = 5;
pub const TCA_FQ_FLOW_DEFAULT_RATE: u16 = 6;
pub const TCA_FQ_FLOW_MAX_RATE: u16 = 7;
pub const TCA_FQ_BUCKETS_LOG: u16 = 8;
pub const TCA_FQ_FLOW_REFILL_DELAY: u16 = 9;
pub const TCA_FQ_ORPHAN_MASK: u16 = 10;
pub const TCA_FQ_LOW_RATE_THRESHOLD: u16 = 11;
pub const TCA_FQ_CE_THRESHOLD: u16 = 12;
pub const TCA_FQ_TIMER_SLACK: u16 = 13;
pub const TCA_FQ_HORIZON: u16 = 14;
pub const TCA_FQ_HORIZON_DROP: u16 = 15;
pub const TCA_FQ_PRIOMAP: u16 = 16;
pub const TCA_FQ_WEIGHTS: u16 = 17;
pub const TCA_FQ_OFFLOAD_HORIZON: u16 = 18;

pub const HORIZON_DROP_POLICY_CAP: u8 = 0;
pub const HORIZON_DROP_POLICY_DROP: u8 = 1;
// Not a kernel value: leaves the kernel's own policy untouched.
pub const HORIZON_DROP_POLICY_DEFAULT: u8 = 255;

pub const TCA_FQ_CODEL_UNSPEC: u16 = 0;
pub const TCA_FQ_CODEL_TARGET: u16 = 1;
pub const TCA_FQ_CODEL_LIMIT: u16 = 2;
pub const TCA_FQ_CODEL_INTERVAL: u16 = 3;
pub const TCA_FQ_CODEL_ECN: u16 = 4;
pub const TCA_FQ_CODEL_FLOWS: u16 = 5;
pub const TCA_FQ_CODEL_QUANTUM: u16 = 6;
pub const TCA_FQ_CODEL_CE_THRESHOLD: u16 = 7;
pub const TCA_FQ_CODEL_DROP_BATCH_SIZE: u16 = 8;
pub const TCA_FQ_CODEL_MEMORY_LIMIT: u16 = 9;
pub const TCA_FQ_CODEL_CE_THRESHOLD_SELECTOR: u16 = 10;
pub const TCA_FQ_CODEL_CE_THRESHOLD_MASK: u16 = 11;

// =============================================================================
// Kernel structs
// =============================================================================

// struct tc_ratespec
pub const TcRateSpec = extern struct {
    cell_log: u8 = 0,
    linklayer: u8 = 0,
    overhead: u16 = 0,
    cell_align: i16 = 0,
    mpu: u16 = 0,
    rate: u32 = 0,
};

// struct tc_fifo_qopt
pub const TcFifoQopt = extern struct {
    limit: u32 = 0,
};

// struct tc_prio_qopt
pub const TcPrioQopt = extern struct {
    bands: i32 = 0,
    priomap: [PRIORITY_MAP_LEN]u8 = @splat(0),
};

// struct tc_tbf_qopt
pub const TcTbfQopt = extern struct {
    rate: TcRateSpec = .{},
    peakrate: TcRateSpec = .{},
    limit: u32 = 0,
    buffer: u32 = 0,
    mtu: u32 = 0,
};

// struct tc_htb_opt
pub const TcHtbOpt = extern struct {
    rate: TcRateSpec = .{},
    ceil: TcRateSpec = .{},
    buffer: u32 = 0,
    cbuffer: u32 = 0,
    quantum: u32 = 0,
    level: u32 = 0,
    prio: u32 = 0,
};

// struct tc_htb_glob
pub const TcHtbGlob = extern struct {
    version: u32 = 0,
    rate2quantum: u32 = 0,
    defcls: u32 = 0,
    debug: u32 = 0,
    direct_pkts: u32 = 0,
};

// struct tc_hfsc_qopt
pub const TcHfscQopt = extern struct {
    defcls: u16 = 0,
};

// struct tc_service_curve
pub const TcServiceCurve = extern struct {
    m1: u32 = 0,
    d: u32 = 0,
    m2: u32 = 0,
};

// struct tc_netem_qopt
pub const TcNetemQopt = extern struct {
    latency: u32 = 0,
    limit: u32 = 0,
    loss: u32 = 0,
    gap: u32 = 0,
    duplicate: u32 = 0,
    jitter: u32 = 0,
};

// struct tc_netem_corr
pub const TcNetemCorr = extern struct {
    delay_corr: u32 = 0,
    loss_corr: u32 = 0,
    dup_corr: u32 = 0,
};

// struct tc_netem_reorder
pub const TcNetemReorder = extern struct {
    probability: u32 = 0,
    correlation: u32 = 0,
};

// struct tc_netem_corrupt
pub const TcNetemCorrupt = extern struct {
    probability: u32 = 0,
    correlation: u32 = 0,
};

// struct tc_netem_rate
pub const TcNetemRate = extern struct {
    rate: u32 = 0,
    packet_overhead: i32 = 0,
    cell_size: u32 = 0,
    cell_overhead: i32 = 0,
};

// struct tc_sfq_qopt
pub const TcSfqQopt = extern struct {
    quantum: u32 = 0,
    perturb_period: i32 = 0,
    limit: u32 = 0,
    divisor: u32 = 0,
    flows: u32 = 0,
};

// struct tc_sfqred_stats
pub const TcSfqRedStats = extern struct {
    prob_drop: u32 = 0,
    forced_drop: u32 = 0,
    prob_mark: u32 = 0,
    forced_mark: u32 = 0,
    prob_mark_head: u32 = 0,
    forced_mark_head: u32 = 0,
};

// struct tc_sfq_qopt_v1
pub const TcSfqQoptV1 = extern struct {
    v0: TcSfqQopt = .{},
    depth: u32 = 0,
    headdrop: u32 = 0,
    limit: u32 = 0,
    qth_min: u32 = 0,
    qth_max: u32 = 0,
    wlog: u8 = 0,
    plog: u8 = 0,
    scell_log: u8 = 0,
    flags: u8 = 0,
    max_p: u32 = 0,
    stats: TcSfqRedStats = .{},
};

// struct tc_stats. The last 4 bytes are padding.
pub const TcStats = extern struct {
    bytes: u64 = 0,
    packets: u32 = 0,
    drops: u32 = 0,
    overlimits: u32 = 0,
    bps: u32 = 0,
    pps: u32 = 0,
    qlen: u32 = 0,
    backlog: u32 = 0,
};

// struct gnet_stats_basic. The last 4 bytes are padding.
pub const GnetStatsBasic = extern struct {
    bytes: u64 = 0,
    packets: u32 = 0,
};

// struct gnet_stats_rate_est
pub const GnetStatsRateEst = extern struct {
    bps: u32 = 0,
    pps: u32 = 0,
};

// struct gnet_stats_queue
pub const GnetStatsQueue = extern struct {
    qlen: u32 = 0,
    backlog: u32 = 0,
    drops: u32 = 0,
    requeues: u32 = 0,
    overlimits: u32 = 0,
};

// =============================================================================
// Clock and unit conversions
// =============================================================================

pub const TIME_UNITS_PER_SEC: f64 = 1000000;

// The kernel's packet scheduler clock, as published in /proc/net/psched.
pub const Clock = struct {
    // Scheduler ticks per microsecond.
    tick_in_usec: f64,
    // Kernel clock units per microsecond.
    clock_factor: f64,
    hz: f64,

    // What every kernel with high-resolution timers reports; used when
    // /proc/net/psched cannot be read.
    pub const default: Clock = .{ .tick_in_usec = 15.625, .clock_factor = 1, .hz = 1000000000 };

    pub fn timeToTick(self: Clock, time_usec: u32) u32 {
        return floatToU32(@as(f64, @floatFromInt(time_usec)) * self.tick_in_usec);
    }

    pub fn tickToTime(self: Clock, tick: u32) u32 {
        // timeToTick drops a fraction of a tick, so round to the nearest
        // microsecond to get the original time back.
        return floatToU32(@round(@as(f64, @floatFromInt(tick)) / self.tick_in_usec));
    }

    pub fn timeToKtime(self: Clock, time_usec: u32) u32 {
        return floatToU32(@as(f64, @floatFromInt(time_usec)) * self.clock_factor);
    }

    pub fn ktimeToTime(self: Clock, ktime: u32) u32 {
        return floatToU32(@as(f64, @floatFromInt(ktime)) / self.clock_factor);
    }

    // Bytes that a buffer of `buffer` ticks holds at `rate` bytes per second.
    pub fn burst(self: Clock, rate: u64, buffer: u32) u32 {
        return self.xmitSize(rate, buffer);
    }

    // Microseconds a packet can wait in a tbf with the given settings.
    pub fn latency(self: Clock, rate: u64, limit: u32, buffer: u32) f64 {
        const queue_time = TIME_UNITS_PER_SEC * (@as(f64, @floatFromInt(limit)) / @as(f64, @floatFromInt(rate)));
        return queue_time - @as(f64, @floatFromInt(buffer)) / self.tick_in_usec;
    }

    // Ticks needed to send `size` bytes at `rate` bytes per second, rounded
    // up so that a bucket of that many ticks always holds `size` bytes.
    pub fn xmitTime(self: Clock, rate: u64, size: u32) u32 {
        if (size == 0) return 0;
        const ticks_per_sec = TIME_UNITS_PER_SEC * self.tick_in_usec;
        return floatToU32(@ceil(@as(f64, @floatFromInt(size)) * ticks_per_sec / @as(f64, @floatFromInt(rate))));
    }

    // Whole bytes sent in `ticks` at `rate` bytes per second.
    pub fn xmitSize(self: Clock, rate: u64, ticks: u32) u32 {
        return floatToU32(self.xmitBytes(rate, ticks));
    }

    fn xmitBytes(self: Clock, rate: u64, ticks: u32) f64 {
        const ticks_per_sec = TIME_UNITS_PER_SEC * self.tick_in_usec;
        return @as(f64, @floatFromInt(rate)) * @as(f64, @floatFromInt(ticks)) / ticks_per_sec;
    }
};

// Truncate toward zero, saturating at the u32 range; NaN becomes 0.
fn floatToU32(x: f64) u32 {
    if (!(x > 0)) return 0;
    if (x >= 4294967295.0) return std.math.maxInt(u32);
    return @intFromFloat(x);
}

// Parse the contents of /proc/net/psched: four hexadecimal words
// (t2us, us2t, clock resolution, hz). Returns null if malformed.
pub fn parsePsched(text: []const u8) ?Clock {
    var vals: [4]u32 = undefined;
    var iter = std.mem.tokenizeAny(u8, text, " \t\r\n");
    for (&vals) |*val| {
        const word = iter.next() orelse return null;
        val.* = std.fmt.parseInt(u32, word, 16) catch return null;
    }
    // A zero here would make every conversion divide by zero.
    if (vals[1] == 0 or vals[2] == 0) return null;
    // Kernels with a nanosecond clock report t2us/us2t that only make sense
    // as a ratio of one.
    if (vals[2] == 1000000000) vals[0] = vals[1];
    if (vals[0] == 0) return null;

    const clock_factor = @as(f64, @floatFromInt(vals[2])) / TIME_UNITS_PER_SEC;
    return .{
        .clock_factor = clock_factor,
        .tick_in_usec = @as(f64, @floatFromInt(vals[0])) / @as(f64, @floatFromInt(vals[1])) * clock_factor,
        .hz = if (vals[2] == 1000000) @floatFromInt(vals[3]) else 100,
    };
}

fn readPsched() ?Clock {
    const open_rc = linux.open("/proc/net/psched", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(open_rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(open_rc);
    defer _ = linux.close(fd);

    var buf: [128]u8 = undefined;
    var len: usize = 0;
    while (len < buf.len) {
        const rc = linux.read(fd, buf[len..].ptr, buf.len - len);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return null,
        }
        if (rc == 0) break;
        len += rc;
    }
    return parsePsched(buf[0..len]);
}

const clock_unset: u8 = 0;
const clock_busy: u8 = 1;
const clock_ready: u8 = 2;
var clock_state = std.atomic.Value(u8).init(clock_unset);
var cached_clock: Clock = Clock.default;

// The scheduler clock of this kernel, read once from /proc/net/psched and
// cached. If the file cannot be read, Clock.default is returned and the read
// is retried on the next call.
pub fn clock() Clock {
    if (lockClock() == clock_ready) {
        const c = cached_clock;
        clock_state.store(clock_ready, .release);
        return c;
    }
    if (readPsched()) |c| {
        cached_clock = c;
        clock_state.store(clock_ready, .release);
        return c;
    }
    clock_state.store(clock_unset, .release);
    return Clock.default;
}

// Replace the cached clock, e.g. to get reproducible conversions in tests.
pub fn setClock(c: Clock) void {
    _ = lockClock();
    cached_clock = c;
    clock_state.store(clock_ready, .release);
}

// Forget the cached clock so the next use reads /proc/net/psched again.
pub fn resetClock() void {
    _ = lockClock();
    clock_state.store(clock_unset, .release);
}

// Take exclusive access to cached_clock and return the state it was in.
// Storing clock_unset or clock_ready releases it.
fn lockClock() u8 {
    while (true) {
        const state = clock_state.load(.monotonic);
        if (state != clock_busy and
            clock_state.cmpxchgStrong(state, clock_busy, .acquire, .monotonic) == null) return state;
        std.atomic.spinLoopHint();
    }
}

pub fn tickInUsec() f64 {
    return clock().tick_in_usec;
}

pub fn clockFactor() f64 {
    return clock().clock_factor;
}

pub fn hz() f64 {
    return clock().hz;
}

pub fn timeToTick(time_usec: u32) u32 {
    return clock().timeToTick(time_usec);
}

pub fn tickToTime(tick: u32) u32 {
    return clock().tickToTime(tick);
}

pub fn timeToKtime(time_usec: u32) u32 {
    return clock().timeToKtime(time_usec);
}

pub fn ktimeToTime(ktime: u32) u32 {
    return clock().ktimeToTime(ktime);
}

pub fn burst(rate: u64, buffer: u32) u32 {
    return clock().burst(rate, buffer);
}

pub fn latency(rate: u64, limit: u32, buffer: u32) f64 {
    return clock().latency(rate, limit, buffer);
}

pub fn xmitTime(rate: u64, size: u32) u32 {
    return clock().xmitTime(rate, size);
}

pub fn xmitSize(rate: u64, ticks: u32) u32 {
    return clock().xmitSize(rate, ticks);
}

// Convert a percentage (0-100) to the kernel's probability scale, where
// maxInt(u32) is 100%.
pub fn percentageToU32(percentage: f32) u32 {
    if (percentage >= 100) return std.math.maxInt(u32);
    if (!(percentage > 0)) return 0;
    return floatToU32(@as(f64, percentage) * 4294967295.0 / 100.0);
}

// Inverse of percentageToU32. Only maxInt(u32) maps to exactly 100.
pub fn u32ToPercentage(value: u32) f32 {
    const percentage: f32 = @floatCast(@as(f64, @floatFromInt(value)) * 100.0 / 4294967295.0);
    if (value < std.math.maxInt(u32) and percentage == 100) {
        return std.math.nextAfter(f32, 100, 0);
    }
    return percentage;
}

pub fn alignToAtm(size: u32) u32 {
    var cells = size / ATM_CELL_PAYLOAD;
    if (size % ATM_CELL_PAYLOAD > 0) cells += 1;
    return cells *| ATM_CELL_SIZE;
}

pub fn adjustSize(size: u32, mpu: u32, linklayer: u8) u32 {
    const sz = @max(size, mpu);
    return if (linklayer == LINKLAYER_ATM) alignToAtm(sz) else sz;
}

// Fill `rtab` with the transmit time, in ticks, of 256 packet sizes at
// `rate.rate` bytes per second, and complete the cell fields of `rate`.
// A null `cell_log` picks the smallest one that covers `mtu` (0 means 2047).
// Returns the cell log used.
pub fn calcRtable(c: Clock, rate: *TcRateSpec, rtab: *[RTAB_ENTRIES]u32, cell_log: ?u8, mtu: u32, linklayer: u8) u8 {
    const effective_mtu: u32 = if (mtu == 0) 2047 else mtu;
    const log: u8 = cell_log orelse blk: {
        var l: u8 = 0;
        while ((effective_mtu >> @intCast(l)) > 255) l += 1;
        break :blk l;
    };
    for (rtab, 0..) |*entry, i| {
        // Sizes of 4 GiB and above saturate.
        const size = std.math.lossyCast(u32, std.math.shl(u64, i + 1, @min(log, 32)));
        entry.* = c.xmitTime(rate.rate, adjustSize(size, rate.mpu, linklayer));
    }
    rate.cell_align = -1;
    rate.cell_log = log;
    rate.linklayer = linklayer & TC_LINKLAYER_MASK;
    return log;
}

pub fn serializeRtab(rtab: *const [RTAB_ENTRIES]u32) [TC_RTAB_SIZE]u8 {
    var out: [TC_RTAB_SIZE]u8 = undefined;
    @memcpy(&out, std.mem.sliceAsBytes(rtab));
    return out;
}

pub fn deserializeRtab(data: []const u8) [RTAB_ENTRIES]u32 {
    var rtab: [RTAB_ENTRIES]u32 = @splat(0);
    const n = @min(data.len, TC_RTAB_SIZE);
    @memcpy(std.mem.sliceAsBytes(&rtab)[0..n], data[0..n]);
    return rtab;
}

// =============================================================================
// Statistics
// =============================================================================

pub const StatsBasic = struct {
    bytes: u64 = 0,
    packets: u32 = 0,
};

pub const StatsRateEst = struct {
    bps: u32 = 0,
    pps: u32 = 0,
};

pub const StatsQueue = struct {
    qlen: u32 = 0,
    backlog: u32 = 0,
    drops: u32 = 0,
    requeues: u32 = 0,
    overlimits: u32 = 0,
};

// Counters of a qdisc or class.
pub const Statistics = struct {
    basic: StatsBasic = .{},
    queue: StatsQueue = .{},
    rate_est: StatsRateEst = .{},
    // Packets handled by offloading hardware.
    basic_hw: StatsBasic = .{},
};

pub const QdiscStatistics = Statistics;
pub const ClassStatistics = Statistics;

// =============================================================================
// Qdisc types
// =============================================================================

// A qdisc belongs to a link and has a handle and a parent. The root qdisc of
// a device has parent HANDLE_ROOT.
pub const QdiscAttrs = struct {
    link_index: i32 = 0,
    handle: u32 = HANDLE_NONE,
    parent: u32 = HANDLE_NONE,
    // Read only.
    refcnt: u32 = 0,
    ingress_block: ?u32 = null,
    // Read only.
    statistics: ?Statistics = null,

    pub fn format(self: QdiscAttrs, writer: anytype) !void {
        try writer.print("{{LinkIndex: {d}, Handle: {f}, Parent: {f}, Refcnt: {d}}}", .{
            self.link_index, fmtHandle(self.handle), fmtHandle(self.parent), self.refcnt,
        });
    }
};

// Name of a qdisc or class kind this library has no dedicated type for.
pub const KindName = struct {
    // The kernel limits kind names to IFNAMSIZ including the terminator.
    pub const max_len = 15;

    buf: [max_len]u8 = @splat(0),
    len: u8 = 0,

    // Longer names are truncated.
    pub fn init(name: []const u8) KindName {
        var k = KindName{};
        k.len = @intCast(@min(name.len, max_len));
        @memcpy(k.buf[0..k.len], name[0..k.len]);
        return k;
    }

    pub fn get(self: *const KindName) []const u8 {
        return self.buf[0..self.len];
    }
};

// pfifo and bfifo: a plain FIFO limited in packets or in bytes.
pub const Fifo = struct {
    // Null leaves the limit to the kernel (the device's tx queue length).
    limit: ?u32 = null,
};

// The default qdisc of single-queue devices. Its settings are read only.
pub const PfifoFast = struct {
    bands: u8 = 0,
    priority_map: [PRIORITY_MAP_LEN]u8 = @splat(0),
};

pub const Prio = struct {
    bands: u8 = 3,
    priority_map: [PRIORITY_MAP_LEN]u8 = .{ 1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1 },
};

// Token bucket filter. Rates are in bytes per second; `buffer` is in
// scheduler ticks (see xmitTime).
pub const Tbf = struct {
    rate: u64 = 0,
    limit: u32 = 0,
    buffer: u32 = 0,
    peakrate: u64 = 0,
    // Bucket size of the peak rate in bytes; needed with a peakrate.
    minburst: u32 = 0,
};

pub const Htb = struct {
    version: u32 = TC_HTB_PROTOVER,
    rate2quantum: u32 = 10,
    defcls: u32 = 0,
    debug: u32 = 0,
    direct_pkts: u32 = 0,
    direct_qlen: ?u32 = null,
};

// Netem settings in human units: times in microseconds, probabilities and
// correlations in percent.
pub const NetemQdiscAttrs = struct {
    latency: u32 = 0,
    delay_corr: f32 = 0,
    limit: u32 = 0,
    loss: f32 = 0,
    loss_corr: f32 = 0,
    gap: u32 = 0,
    duplicate: f32 = 0,
    duplicate_corr: f32 = 0,
    jitter: u32 = 0,
    reorder_prob: f32 = 0,
    reorder_corr: f32 = 0,
    corrupt_prob: f32 = 0,
    corrupt_corr: f32 = 0,
    // Bytes per second.
    rate64: u64 = 0,
};

// Netem settings in kernel units: times in scheduler ticks, probabilities
// and correlations scaled so that maxInt(u32) is 100%. Build one from human
// units with newNetem and convert back with toAttrs.
pub const Netem = struct {
    latency: u32 = 0,
    delay_corr: u32 = 0,
    // Queue length in packets. The kernel drops every packet if it is 0.
    limit: u32 = 1000,
    loss: u32 = 0,
    loss_corr: u32 = 0,
    gap: u32 = 0,
    duplicate: u32 = 0,
    duplicate_corr: u32 = 0,
    jitter: u32 = 0,
    reorder_prob: u32 = 0,
    reorder_corr: u32 = 0,
    corrupt_prob: u32 = 0,
    corrupt_corr: u32 = 0,
    rate64: u64 = 0,

    pub fn fromAttrs(c: Clock, nattrs: NetemQdiscAttrs) Netem {
        const loss = percentageToU32(nattrs.loss);
        const duplicate = percentageToU32(nattrs.duplicate);
        const reorder_prob = percentageToU32(nattrs.reorder_prob);

        return .{
            .latency = c.timeToTick(nattrs.latency),
            // A delay correlation needs both a delay and a jitter.
            .delay_corr = if (nattrs.latency > 0 and nattrs.jitter > 0) percentageToU32(nattrs.delay_corr) else 0,
            .limit = if (nattrs.limit != 0) nattrs.limit else 1000,
            .loss = loss,
            .loss_corr = if (loss > 0) percentageToU32(nattrs.loss_corr) else 0,
            // Reordering needs a gap of at least one packet.
            .gap = if (reorder_prob > 0 and nattrs.gap == 0) 1 else nattrs.gap,
            .duplicate = duplicate,
            .duplicate_corr = if (duplicate > 0) percentageToU32(nattrs.duplicate_corr) else 0,
            .jitter = c.timeToTick(nattrs.jitter),
            .reorder_prob = reorder_prob,
            .reorder_corr = percentageToU32(nattrs.reorder_corr),
            .corrupt_prob = percentageToU32(nattrs.corrupt_prob),
            .corrupt_corr = percentageToU32(nattrs.corrupt_corr),
            .rate64 = nattrs.rate64,
        };
    }

    pub fn toAttrsWithClock(self: Netem, c: Clock) NetemQdiscAttrs {
        return .{
            .latency = c.tickToTime(self.latency),
            .delay_corr = u32ToPercentage(self.delay_corr),
            .limit = self.limit,
            .loss = u32ToPercentage(self.loss),
            .loss_corr = u32ToPercentage(self.loss_corr),
            .gap = self.gap,
            .duplicate = u32ToPercentage(self.duplicate),
            .duplicate_corr = u32ToPercentage(self.duplicate_corr),
            .jitter = c.tickToTime(self.jitter),
            .reorder_prob = u32ToPercentage(self.reorder_prob),
            .reorder_corr = u32ToPercentage(self.reorder_corr),
            .corrupt_prob = u32ToPercentage(self.corrupt_prob),
            .corrupt_corr = u32ToPercentage(self.corrupt_corr),
            .rate64 = self.rate64,
        };
    }

    // Convert back to human units, e.g. for a qdisc read from the kernel.
    pub fn toAttrs(self: Netem) NetemQdiscAttrs {
        return self.toAttrsWithClock(clock());
    }
};

// Build a netem qdisc from settings in human units.
pub fn newNetem(attrs: QdiscAttrs, nattrs: NetemQdiscAttrs) Qdisc {
    return .{ .attrs = attrs, .kind = .{ .netem = Netem.fromAttrs(clock(), nattrs) } };
}

// Fair queue with pacing, for locally generated traffic.
pub const Fq = struct {
    packet_limit: u32 = 0,
    flow_packet_limit: u32 = 0,
    // In bytes.
    quantum: u32 = 0,
    initial_quantum: u32 = 0,
    // TCA_FQ_RATE_ENABLE: 1 enables pacing.
    pacing: u32 = 1,
    flow_default_rate: u32 = 0,
    flow_max_rate: u32 = 0,
    // TCA_FQ_BUCKETS_LOG: log2 of the number of buckets.
    buckets: u32 = 0,
    flow_refill_delay: u32 = 0,
    low_rate_threshold: u32 = 0,
    horizon: u32 = 0,
    horizon_drop_policy: u8 = HORIZON_DROP_POLICY_DEFAULT,
};

pub const FqCodel = struct {
    target: u32 = 0,
    limit: u32 = 0,
    interval: u32 = 0,
    ecn: u32 = 1,
    // Fixed when the qdisc is added: the kernel refuses a qdiscChange that
    // carries it, so set it back to 0 in a qdisc taken from qdiscList.
    flows: u32 = 0,
    quantum: u32 = 0,
    ce_threshold: u32 = 0,
    drop_batch_size: u32 = 0,
    memory_limit: u32 = 0,
};

// Only the basic SFQ options are handled.
pub const Sfq = struct {
    quantum: u32 = 0,
    perturb: i32 = 0,
    limit: u32 = 0,
    divisor: u32 = 0,
};

pub const Hfsc = struct {
    defcls: u16 = 1,
};

pub const QdiscKind = union(enum) {
    pfifo: Fifo,
    bfifo: Fifo,
    pfifo_fast: PfifoFast,
    prio: Prio,
    tbf: Tbf,
    htb: Htb,
    netem: Netem,
    // Parent must be HANDLE_INGRESS.
    ingress,
    clsact,
    fq: Fq,
    fq_codel: FqCodel,
    sfq: Sfq,
    hfsc: Hfsc,
    // Any other kind. It can be added, but without options.
    generic: KindName,
};

pub const Qdisc = struct {
    attrs: QdiscAttrs = .{},
    kind: QdiscKind,

    // The kernel's name of this qdisc kind, e.g. "fq_codel".
    pub fn kindName(self: *const Qdisc) []const u8 {
        return switch (self.kind) {
            .generic => |*name| name.get(),
            else => @tagName(self.kind),
        };
    }
};

// =============================================================================
// Class types
// =============================================================================

pub const ClassAttrs = struct {
    link_index: i32 = 0,
    handle: u32 = HANDLE_NONE,
    parent: u32 = HANDLE_NONE,
    // Read only: handle of the qdisc attached to this class, if any.
    leaf: u32 = 0,
    // Read only.
    statistics: ?Statistics = null,

    pub fn format(self: ClassAttrs, writer: anytype) !void {
        try writer.print("{{LinkIndex: {d}, Handle: {f}, Parent: {f}, Leaf: {d}}}", .{
            self.link_index, fmtHandle(self.handle), fmtHandle(self.parent), self.leaf,
        });
    }
};

// HTB class settings in human units: rates in bits per second, buffers in
// bytes (0 picks a default).
pub const HtbClassAttrs = struct {
    rate: u64 = 0,
    ceil: u64 = 0,
    buffer: u32 = 0,
    cbuffer: u32 = 0,
    quantum: u32 = 0,
    level: u32 = 0,
    prio: u32 = 0,
};

// HTB class settings in kernel units: rates in bytes per second, buffers in
// scheduler ticks. Build one from human units with newHtbClass.
pub const HtbClass = struct {
    rate: u64 = 0,
    ceil: u64 = 0,
    buffer: u32 = 0,
    cbuffer: u32 = 0,
    quantum: u32 = 0,
    // Read only.
    level: u32 = 0,
    prio: u32 = 0,

    pub fn fromAttrs(c: Clock, cattrs: HtbClassAttrs) HtbClass {
        const mtu: f64 = 1600;
        const rate = cattrs.rate / 8;
        const ceil = if (cattrs.ceil / 8 == 0) rate else cattrs.ceil / 8;

        var buffer = cattrs.buffer;
        if (buffer == 0) buffer = floatToU32(@as(f64, @floatFromInt(rate)) / c.hz + mtu);
        var cbuffer = cattrs.cbuffer;
        if (cbuffer == 0) cbuffer = floatToU32(@as(f64, @floatFromInt(ceil)) / c.hz + mtu);

        return .{
            .rate = rate,
            .ceil = ceil,
            .buffer = c.xmitTime(rate, buffer),
            .cbuffer = c.xmitTime(ceil, cbuffer),
            .quantum = cattrs.quantum,
            .level = 0,
            .prio = cattrs.prio,
        };
    }
};

// Build an HTB class from settings in human units.
pub fn newHtbClass(attrs: ClassAttrs, cattrs: HtbClassAttrs) Class {
    return .{ .attrs = attrs, .kind = .{ .htb = HtbClass.fromAttrs(clock(), cattrs) } };
}

// A two-segment service curve: slope `m1` for the first `d` microseconds,
// then slope `m2`. Slopes are in bits per second.
pub const ServiceCurve = struct {
    m1: u32 = 0,
    d: u32 = 0,
    m2: u32 = 0,

    pub fn burst(self: ServiceCurve) u32 {
        return self.m1;
    }

    pub fn delay(self: ServiceCurve) u32 {
        return self.d;
    }

    pub fn rate(self: ServiceCurve) u32 {
        return self.m2;
    }
};

pub const HfscClass = struct {
    // Real-time, link-share and upper-limit curves.
    rsc: ServiceCurve = .{},
    fsc: ServiceCurve = .{},
    usc: ServiceCurve = .{},

    pub fn setRsc(self: *HfscClass, m1: u32, d: u32, m2: u32) void {
        self.rsc = .{ .m1 = m1, .d = d, .m2 = m2 };
    }

    pub fn setFsc(self: *HfscClass, m1: u32, d: u32, m2: u32) void {
        self.fsc = .{ .m1 = m1, .d = d, .m2 = m2 };
    }

    pub fn setUsc(self: *HfscClass, m1: u32, d: u32, m2: u32) void {
        self.usc = .{ .m1 = m1, .d = d, .m2 = m2 };
    }

    // `tc ... sc`: both the real-time and the link-share curve.
    pub fn setSC(self: *HfscClass, m1: u32, d: u32, m2: u32) void {
        self.setRsc(m1, d, m2);
        self.setFsc(m1, d, m2);
    }

    // `tc ... ul`
    pub fn setUL(self: *HfscClass, m1: u32, d: u32, m2: u32) void {
        self.setUsc(m1, d, m2);
    }

    // `tc ... ls`
    pub fn setLS(self: *HfscClass, m1: u32, d: u32, m2: u32) void {
        self.setFsc(m1, d, m2);
    }
};

pub const ClassKind = union(enum) {
    htb: HtbClass,
    hfsc: HfscClass,
    // Any other kind. It can be added, but without options.
    generic: KindName,
};

pub const Class = struct {
    attrs: ClassAttrs = .{},
    kind: ClassKind,

    // The kernel's name of this class kind, e.g. "htb".
    pub fn kindName(self: *const Class) []const u8 {
        return switch (self.kind) {
            .generic => |*name| name.get(),
            else => @tagName(self.kind),
        };
    }
};

// =============================================================================
// Qdisc operations
// =============================================================================

// qdiscAdd adds a qdisc.
// Equivalent to: `tc qdisc add $qdisc`
pub fn qdiscAdd(sock: *nl.NetlinkSocket, qdisc: *const Qdisc) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildQdiscRequest(&req, qdisc);
    return execute(sock, &req);
}

// qdiscReplace adds a qdisc or replaces the one at the same parent. To
// replace, the handle must differ from the existing qdisc's.
// Equivalent to: `tc qdisc replace $qdisc`
pub fn qdiscReplace(sock: *nl.NetlinkSocket, qdisc: *const Qdisc) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, nl.NLM_F_CREATE | nl.NLM_F_REPLACE | nl.NLM_F_ACK);
    try buildQdiscRequest(&req, qdisc);
    return execute(sock, &req);
}

// qdiscChange changes the settings of an existing qdisc in place. The parent
// and handle must be those of the existing qdisc. Settings that are only sent
// when nonzero (such as the netem rate, correlations and corruption, and the
// fq and fq_codel limits) keep their current value when they are 0.
// Equivalent to: `tc qdisc change $qdisc`
pub fn qdiscChange(sock: *nl.NetlinkSocket, qdisc: *const Qdisc) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, nl.NLM_F_ACK);
    try buildQdiscRequest(&req, qdisc);
    return execute(sock, &req);
}

// qdiscDel deletes a qdisc, identified by link, handle and parent.
// Equivalent to: `tc qdisc del $qdisc`
pub fn qdiscDel(sock: *nl.NetlinkSocket, qdisc: *const Qdisc) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELQDISC, nl.NLM_F_ACK);
    buildQdiscDelRequest(&req, qdisc);
    return execute(sock, &req);
}

// qdiscList gets the qdiscs of one link, or of all links if `link_index` is
// 0. The caller frees the returned slice.
// Equivalent to: `tc qdisc show`
pub fn qdiscList(sock: *nl.NetlinkSocket, link_index: i32, allocator: std.mem.Allocator) TcError![]Qdisc {
    var req = nl.NetlinkRequest.init(nl.RTM_GETQDISC, nl.NLM_F_DUMP);
    var msg = nl.TcMsg{ .family = nl.FAMILY_ALL, .ifindex = link_index };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var qdiscs: std.ArrayList(Qdisc) = .empty;
    errdefer qdiscs.deinit(allocator);

    for (msgs) |data| {
        const qdisc = parseQdiscMsg(data) orelse continue;
        // The kernel dumps every device regardless of the requested index.
        if (link_index != 0 and qdisc.attrs.link_index != link_index) continue;
        try qdiscs.append(allocator, qdisc);
    }

    return try qdiscs.toOwnedSlice(allocator);
}

// =============================================================================
// Class operations
// =============================================================================

// classAdd adds a class.
// Equivalent to: `tc class add $class`
pub fn classAdd(sock: *nl.NetlinkSocket, class: *const Class) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTCLASS, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildClassRequest(&req, class);
    return execute(sock, &req);
}

// classReplace changes the class with this parent and handle, or creates it
// if there is none.
// Equivalent to: `tc class replace $class`
pub fn classReplace(sock: *nl.NetlinkSocket, class: *const Class) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTCLASS, nl.NLM_F_CREATE | nl.NLM_F_ACK);
    try buildClassRequest(&req, class);
    return execute(sock, &req);
}

// classChange changes an existing class in place. The parent and handle must
// be those of the existing class.
// Equivalent to: `tc class change $class`
pub fn classChange(sock: *nl.NetlinkSocket, class: *const Class) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTCLASS, nl.NLM_F_ACK);
    try buildClassRequest(&req, class);
    return execute(sock, &req);
}

// classDel deletes a class, identified by link, handle and parent.
// Equivalent to: `tc class del $class`
pub fn classDel(sock: *nl.NetlinkSocket, class: *const Class) TcError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELTCLASS, nl.NLM_F_ACK);
    buildClassDelRequest(&req, class);
    return execute(sock, &req);
}

// classList gets the classes of a link below `parent` (0 for all of them).
// The kernel returns nothing without a link index. The caller frees the
// returned slice.
// Equivalent to: `tc class show`
pub fn classList(sock: *nl.NetlinkSocket, link_index: i32, parent: u32, allocator: std.mem.Allocator) TcError![]Class {
    var req = nl.NetlinkRequest.init(nl.RTM_GETTCLASS, nl.NLM_F_DUMP);
    var msg = nl.TcMsg{ .family = nl.FAMILY_ALL, .ifindex = link_index, .parent = parent };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var classes: std.ArrayList(Class) = .empty;
    errdefer classes.deinit(allocator);

    for (msgs) |data| {
        const class = parseClassMsg(data) orelse continue;
        try classes.append(allocator, class);
    }

    return try classes.toOwnedSlice(allocator);
}

fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) TcError!void {
    const result = try req.executeAlloc(sock, std.heap.page_allocator);
    for (result) |item| std.heap.page_allocator.free(item);
    std.heap.page_allocator.free(result);
}

// =============================================================================
// Request encoding
// =============================================================================

// Appends netlink attributes to a fixed buffer, failing instead of
// overflowing.
const AttrWriter = struct {
    buf: []u8,
    len: usize = 0,

    // Append bytes as they are, e.g. the fixed struct some qdiscs put in
    // front of their attributes.
    fn raw(self: *AttrWriter, data: []const u8) error{RequestTooLarge}!void {
        if (data.len > self.buf.len - self.len) return error.RequestTooLarge;
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    // Append one attribute, padded to the attribute alignment.
    fn put(self: *AttrWriter, attr_type: u16, data: []const u8) error{RequestTooLarge}!void {
        const start = nl.rtaAlign(self.len);
        const total = @sizeOf(nl.RtAttrHdr) + data.len;
        if (total > std.math.maxInt(u16)) return error.RequestTooLarge;
        const aligned = nl.rtaAlign(total);
        if (start > self.buf.len or aligned > self.buf.len - start) return error.RequestTooLarge;

        @memset(self.buf[self.len..start], 0);
        const out = self.buf[start..][0..aligned];
        std.mem.writeInt(u16, out[0..2], @intCast(total), native_endian);
        std.mem.writeInt(u16, out[2..4], attr_type, native_endian);
        @memcpy(out[4..][0..data.len], data);
        @memset(out[total..], 0);
        self.len = start + aligned;
    }

    fn putU32(self: *AttrWriter, attr_type: u16, value: u32) error{RequestTooLarge}!void {
        return self.put(attr_type, &nl.uint32Attr(value));
    }

    fn putU64(self: *AttrWriter, attr_type: u16, value: u64) error{RequestTooLarge}!void {
        return self.put(attr_type, std.mem.asBytes(&value));
    }

    fn written(self: *const AttrWriter) []const u8 {
        return self.buf[0..self.len];
    }
};

fn reqPut(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) error{RequestTooLarge}!void {
    var w = AttrWriter{ .buf = &req.data_buf, .len = req.data_len };
    try w.put(attr_type, data);
    req.data_len = @intCast(w.len);
}

fn reqPutKind(req: *nl.NetlinkRequest, name: []const u8) error{RequestTooLarge}!void {
    var buf: [KindName.max_len + 1]u8 = @splat(0);
    const len = @min(name.len, KindName.max_len);
    @memcpy(buf[0..len], name[0..len]);
    return reqPut(req, TCA_KIND, buf[0 .. len + 1]);
}

// The 32-bit rate field cannot hold rates of 4 GiB/s and above: those travel
// in a separate 64-bit attribute and the field is saturated, as iproute2
// does.
fn rate32(rate: u64) u32 {
    return std.math.cast(u32, rate) orelse std.math.maxInt(u32);
}

fn needsRate64(rate: u64) bool {
    return rate > std.math.maxInt(u32);
}

// Large enough for the biggest options payload, an HTB class with its two
// rate tables.
const options_buf_len = 2304;

// Fill `req` with the tcmsg and attributes of an RTM_NEWQDISC request.
pub fn buildQdiscRequest(req: *nl.NetlinkRequest, qdisc: *const Qdisc) BuildError!void {
    const name = qdisc.kindName();
    if (name.len == 0) return error.InvalidQdisc;
    // Filters attach to an ingress qdisc through this fixed parent.
    if (qdisc.kind == .ingress and qdisc.attrs.parent != HANDLE_INGRESS) return error.InvalidQdisc;

    buildQdiscDelRequest(req, qdisc);
    try reqPutKind(req, name);
    if (qdisc.attrs.ingress_block) |block| {
        try reqPut(req, TCA_INGRESS_BLOCK, &nl.uint32Attr(block));
    }

    var buf: [options_buf_len]u8 = undefined;
    var opts = AttrWriter{ .buf = &buf };
    // Whether a TCA_OPTIONS attribute is sent at all.
    var has_options = true;

    switch (qdisc.kind) {
        .pfifo, .bfifo => |fifo| {
            if (fifo.limit) |limit| {
                try opts.raw(std.mem.asBytes(&TcFifoQopt{ .limit = limit }));
            } else {
                has_options = false;
            }
        },
        .prio => |prio| {
            try opts.raw(std.mem.asBytes(&TcPrioQopt{ .bands = prio.bands, .priomap = prio.priority_map }));
        },
        .tbf => |tbf| {
            var opt = TcTbfQopt{ .limit = tbf.limit, .buffer = tbf.buffer };
            opt.rate.rate = rate32(tbf.rate);
            opt.peakrate.rate = rate32(tbf.peakrate);
            try opts.put(TCA_TBF_PARMS, std.mem.asBytes(&opt));
            if (needsRate64(tbf.rate)) try opts.putU64(TCA_TBF_RATE64, tbf.rate);
            if (needsRate64(tbf.peakrate)) try opts.putU64(TCA_TBF_PRATE64, tbf.peakrate);
            if (tbf.peakrate > 0) try opts.putU32(TCA_TBF_PBURST, tbf.minburst);
        },
        .htb => |htb| {
            const glob = TcHtbGlob{
                .version = htb.version,
                .rate2quantum = htb.rate2quantum,
                .defcls = htb.defcls,
                .debug = htb.debug,
                .direct_pkts = htb.direct_pkts,
            };
            try opts.put(TCA_HTB_INIT, std.mem.asBytes(&glob));
            if (htb.direct_qlen) |qlen| try opts.putU32(TCA_HTB_DIRECT_QLEN, qlen);
        },
        .hfsc => |hfsc| {
            try opts.raw(std.mem.asBytes(&TcHfscQopt{ .defcls = hfsc.defcls }));
        },
        .netem => |netem| {
            // The fixed struct comes first, the attributes follow it.
            const qopt = TcNetemQopt{
                .latency = netem.latency,
                .limit = netem.limit,
                .loss = netem.loss,
                .gap = netem.gap,
                .duplicate = netem.duplicate,
                .jitter = netem.jitter,
            };
            try opts.raw(std.mem.asBytes(&qopt));

            if (netem.delay_corr > 0 or netem.loss_corr > 0 or netem.duplicate_corr > 0) {
                const corr = TcNetemCorr{
                    .delay_corr = netem.delay_corr,
                    .loss_corr = netem.loss_corr,
                    .dup_corr = netem.duplicate_corr,
                };
                try opts.put(TCA_NETEM_CORR, std.mem.asBytes(&corr));
            }
            if (netem.corrupt_prob > 0) {
                const corrupt = TcNetemCorrupt{ .probability = netem.corrupt_prob, .correlation = netem.corrupt_corr };
                try opts.put(TCA_NETEM_CORRUPT, std.mem.asBytes(&corrupt));
            }
            if (netem.reorder_prob > 0) {
                const reorder = TcNetemReorder{ .probability = netem.reorder_prob, .correlation = netem.reorder_corr };
                try opts.put(TCA_NETEM_REORDER, std.mem.asBytes(&reorder));
            }
            if (netem.rate64 > 0) {
                if (needsRate64(netem.rate64)) try opts.putU64(TCA_NETEM_RATE64, netem.rate64);
                try opts.put(TCA_NETEM_RATE, std.mem.asBytes(&TcNetemRate{ .rate = rate32(netem.rate64) }));
            }
        },
        .fq_codel => |fq_codel| {
            try opts.putU32(TCA_FQ_CODEL_ECN, fq_codel.ecn);
            if (fq_codel.target > 0) try opts.putU32(TCA_FQ_CODEL_TARGET, fq_codel.target);
            if (fq_codel.limit > 0) try opts.putU32(TCA_FQ_CODEL_LIMIT, fq_codel.limit);
            if (fq_codel.interval > 0) try opts.putU32(TCA_FQ_CODEL_INTERVAL, fq_codel.interval);
            if (fq_codel.flows > 0) try opts.putU32(TCA_FQ_CODEL_FLOWS, fq_codel.flows);
            if (fq_codel.quantum > 0) try opts.putU32(TCA_FQ_CODEL_QUANTUM, fq_codel.quantum);
            if (fq_codel.ce_threshold > 0) try opts.putU32(TCA_FQ_CODEL_CE_THRESHOLD, fq_codel.ce_threshold);
            if (fq_codel.drop_batch_size > 0) try opts.putU32(TCA_FQ_CODEL_DROP_BATCH_SIZE, fq_codel.drop_batch_size);
            if (fq_codel.memory_limit > 0) try opts.putU32(TCA_FQ_CODEL_MEMORY_LIMIT, fq_codel.memory_limit);
        },
        .fq => |fq| {
            try opts.putU32(TCA_FQ_RATE_ENABLE, fq.pacing);
            if (fq.buckets > 0) try opts.putU32(TCA_FQ_BUCKETS_LOG, fq.buckets);
            if (fq.packet_limit > 0) try opts.putU32(TCA_FQ_PLIMIT, fq.packet_limit);
            if (fq.low_rate_threshold > 0) try opts.putU32(TCA_FQ_LOW_RATE_THRESHOLD, fq.low_rate_threshold);
            if (fq.quantum > 0) try opts.putU32(TCA_FQ_QUANTUM, fq.quantum);
            if (fq.initial_quantum > 0) try opts.putU32(TCA_FQ_INITIAL_QUANTUM, fq.initial_quantum);
            if (fq.flow_refill_delay > 0) try opts.putU32(TCA_FQ_FLOW_REFILL_DELAY, fq.flow_refill_delay);
            if (fq.flow_packet_limit > 0) try opts.putU32(TCA_FQ_FLOW_PLIMIT, fq.flow_packet_limit);
            if (fq.flow_max_rate > 0) try opts.putU32(TCA_FQ_FLOW_MAX_RATE, fq.flow_max_rate);
            if (fq.flow_default_rate > 0) try opts.putU32(TCA_FQ_FLOW_DEFAULT_RATE, fq.flow_default_rate);
            if (fq.horizon > 0) try opts.putU32(TCA_FQ_HORIZON, fq.horizon);
            if (fq.horizon_drop_policy != HORIZON_DROP_POLICY_DEFAULT) {
                try opts.put(TCA_FQ_HORIZON_DROP, &nl.uint8Attr(fq.horizon_drop_policy));
            }
        },
        .sfq => |sfq| {
            const opt = TcSfqQopt{
                .quantum = sfq.quantum,
                .perturb_period = sfq.perturb,
                .limit = sfq.limit,
                .divisor = sfq.divisor,
            };
            try opts.raw(std.mem.asBytes(&opt));
        },
        // An ingress qdisc takes no options; an empty attribute is sent.
        .ingress => {},
        .clsact, .pfifo_fast, .generic => has_options = false,
    }

    if (has_options) try reqPut(req, TCA_OPTIONS, opts.written());
}

// Fill `req` with the tcmsg of an RTM_DELQDISC request.
pub fn buildQdiscDelRequest(req: *nl.NetlinkRequest, qdisc: *const Qdisc) void {
    var msg = nl.TcMsg{
        .family = nl.FAMILY_ALL,
        .ifindex = qdisc.attrs.link_index,
        .handle = qdisc.attrs.handle,
        .parent = qdisc.attrs.parent,
    };
    req.addData(std.mem.asBytes(&msg));
}

// Fill `req` with the tcmsg and attributes of an RTM_NEWTCLASS request.
// An HTB class uses the scheduler clock (see clock) for its rate tables.
pub fn buildClassRequest(req: *nl.NetlinkRequest, class: *const Class) BuildError!void {
    const name = class.kindName();
    if (name.len == 0) return error.InvalidClass;

    buildClassDelRequest(req, class);
    try reqPutKind(req, name);

    var buf: [options_buf_len]u8 = undefined;
    var opts = AttrWriter{ .buf = &buf };

    switch (class.kind) {
        .htb => |htb| {
            const c = clock();
            const mtu = 1600;
            var opt = TcHtbOpt{
                .buffer = htb.buffer,
                .cbuffer = htb.cbuffer,
                .quantum = htb.quantum,
                .level = htb.level,
                .prio = htb.prio,
            };
            var rtab: [RTAB_ENTRIES]u32 = undefined;
            var ctab: [RTAB_ENTRIES]u32 = undefined;
            opt.rate.rate = rate32(htb.rate);
            _ = calcRtable(c, &opt.rate, &rtab, null, mtu, LINKLAYER_ETHERNET);
            opt.ceil.rate = rate32(htb.ceil);
            _ = calcRtable(c, &opt.ceil, &ctab, null, mtu, LINKLAYER_ETHERNET);

            try opts.put(TCA_HTB_PARMS, std.mem.asBytes(&opt));
            try opts.put(TCA_HTB_RTAB, &serializeRtab(&rtab));
            try opts.put(TCA_HTB_CTAB, &serializeRtab(&ctab));
            if (needsRate64(htb.rate)) try opts.putU64(TCA_HTB_RATE64, htb.rate);
            if (needsRate64(htb.ceil)) try opts.putU64(TCA_HTB_CEIL64, htb.ceil);
        },
        .hfsc => |hfsc| {
            try opts.put(TCA_HFSC_RSC, std.mem.asBytes(&curveToKernel(hfsc.rsc)));
            try opts.put(TCA_HFSC_FSC, std.mem.asBytes(&curveToKernel(hfsc.fsc)));
            try opts.put(TCA_HFSC_USC, std.mem.asBytes(&curveToKernel(hfsc.usc)));
        },
        .generic => {},
    }

    try reqPut(req, TCA_OPTIONS, opts.written());
}

// Fill `req` with the tcmsg of an RTM_DELTCLASS request.
pub fn buildClassDelRequest(req: *nl.NetlinkRequest, class: *const Class) void {
    var msg = nl.TcMsg{
        .family = nl.FAMILY_ALL,
        .ifindex = class.attrs.link_index,
        .handle = class.attrs.handle,
        .parent = class.attrs.parent,
    };
    req.addData(std.mem.asBytes(&msg));
}

// The kernel takes service curve slopes in bytes per second.
fn curveToKernel(curve: ServiceCurve) TcServiceCurve {
    return .{ .m1 = curve.m1 / 8, .d = curve.d, .m2 = curve.m2 / 8 };
}

fn curveFromKernel(curve: TcServiceCurve) ServiceCurve {
    return .{ .m1 = curve.m1 *| 8, .d = curve.d, .m2 = curve.m2 *| 8 };
}

// =============================================================================
// Message decoding
// =============================================================================

// Copy a kernel struct out of an attribute payload. Returns null if fewer
// than `min_len` bytes are present; bytes beyond the payload read as zero.
fn readStruct(comptime T: type, data: []const u8, comptime min_len: usize) ?T {
    if (data.len < min_len) return null;
    var val = std.mem.zeroes(T);
    const n = @min(data.len, @sizeOf(T));
    @memcpy(std.mem.asBytes(&val)[0..n], data[0..n]);
    return val;
}

fn readU32(data: []const u8) ?u32 {
    return if (data.len >= 4) nl.readUint32(data) else null;
}

fn readU64(data: []const u8) ?u64 {
    return if (data.len >= 8) std.mem.readInt(u64, data[0..8], native_endian) else null;
}

fn kindFromAttr(data: []const u8) []const u8 {
    return data[0 .. std.mem.indexOfScalar(u8, data, 0) orelse data.len];
}

const TcAttrs = struct {
    kind: ?[]const u8 = null,
    options: ?[]const u8 = null,
    ingress_block: ?u32 = null,
    stats: ?[]const u8 = null,
    stats2: ?[]const u8 = null,

    fn parse(data: []const u8) TcAttrs {
        var out = TcAttrs{};
        var iter = nl.parseAttrs(data);
        while (iter.next()) |attr| {
            switch (attr.type_) {
                TCA_KIND => out.kind = kindFromAttr(attr.data),
                TCA_OPTIONS => out.options = attr.data,
                TCA_INGRESS_BLOCK => out.ingress_block = readU32(attr.data),
                TCA_STATS => out.stats = attr.data,
                TCA_STATS2 => out.stats2 = attr.data,
                else => {},
            }
        }
        return out;
    }

    // TCA_STATS2 is preferred; TCA_STATS is the legacy subset of it.
    fn statistics(self: *const TcAttrs) ?Statistics {
        if (self.stats2) |data| return parseTcStats2(data);
        if (self.stats) |data| return parseTcStats(data);
        return null;
    }
};

// Decode a legacy TCA_STATS payload (struct tc_stats).
pub fn parseTcStats(data: []const u8) ?Statistics {
    const s = readStruct(TcStats, data, @offsetOf(TcStats, "backlog") + 4) orelse return null;
    return .{
        .basic = .{ .bytes = s.bytes, .packets = s.packets },
        .queue = .{ .qlen = s.qlen, .backlog = s.backlog, .drops = s.drops, .overlimits = s.overlimits },
        .rate_est = .{ .bps = s.bps, .pps = s.pps },
    };
}

fn basicFromAttr(data: []const u8) ?StatsBasic {
    const b = readStruct(GnetStatsBasic, data, @offsetOf(GnetStatsBasic, "packets") + 4) orelse return null;
    return .{ .bytes = b.bytes, .packets = b.packets };
}

// Decode a TCA_STATS2 payload (nested TCA_STATS_* attributes). Malformed
// members are left at zero.
pub fn parseTcStats2(data: []const u8) Statistics {
    var stats = Statistics{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_STATS_BASIC => {
                if (basicFromAttr(attr.data)) |b| stats.basic = b;
            },
            TCA_STATS_BASIC_HW => {
                if (basicFromAttr(attr.data)) |b| stats.basic_hw = b;
            },
            TCA_STATS_QUEUE => {
                if (readStruct(GnetStatsQueue, attr.data, @sizeOf(GnetStatsQueue))) |q| {
                    stats.queue = .{
                        .qlen = q.qlen,
                        .backlog = q.backlog,
                        .drops = q.drops,
                        .requeues = q.requeues,
                        .overlimits = q.overlimits,
                    };
                }
            },
            TCA_STATS_RATE_EST => {
                if (readStruct(GnetStatsRateEst, attr.data, @sizeOf(GnetStatsRateEst))) |r| {
                    stats.rate_est = .{ .bps = r.bps, .pps = r.pps };
                }
            },
            else => {},
        }
    }
    return stats;
}

const KindTag = @typeInfo(QdiscKind).@"union".tag_type.?;

// Decode an RTM_NEWQDISC payload (tcmsg followed by attributes). Returns
// null for a message too short to hold the header or without a kind.
pub fn parseQdiscMsg(data: []const u8) ?Qdisc {
    if (data.len < @sizeOf(nl.TcMsg)) return null;
    const msg = nl.bytesAsValue(nl.TcMsg, data);
    const attrs = TcAttrs.parse(data[@sizeOf(nl.TcMsg)..]);
    const kind_name = attrs.kind orelse return null;
    const options = attrs.options orelse &.{};

    const tag = std.meta.stringToEnum(KindTag, kind_name) orelse .generic;
    const kind: QdiscKind = switch (tag) {
        .pfifo => .{ .pfifo = parseFifo(options) },
        .bfifo => .{ .bfifo = parseFifo(options) },
        .pfifo_fast => blk: {
            const map = readStruct(TcPrioQopt, options, @sizeOf(TcPrioQopt)) orelse TcPrioQopt{};
            break :blk .{ .pfifo_fast = .{ .bands = @truncate(@as(u32, @bitCast(map.bands))), .priority_map = map.priomap } };
        },
        .prio => blk: {
            const map = readStruct(TcPrioQopt, options, @sizeOf(TcPrioQopt)) orelse TcPrioQopt{};
            break :blk .{ .prio = .{ .bands = @truncate(@as(u32, @bitCast(map.bands))), .priority_map = map.priomap } };
        },
        .tbf => .{ .tbf = parseTbf(options) },
        .htb => .{ .htb = parseHtb(options) },
        .netem => .{ .netem = parseNetem(options) },
        .ingress => .ingress,
        .clsact => .clsact,
        .fq => .{ .fq = parseFq(options) },
        .fq_codel => .{ .fq_codel = parseFqCodel(options) },
        .sfq => blk: {
            // The kernel sends tc_sfq_qopt_v1, which starts with tc_sfq_qopt.
            const opt = readStruct(TcSfqQopt, options, @sizeOf(TcSfqQopt)) orelse TcSfqQopt{};
            break :blk .{ .sfq = .{
                .quantum = opt.quantum,
                .perturb = opt.perturb_period,
                .limit = opt.limit,
                .divisor = opt.divisor,
            } };
        },
        .hfsc => .{ .hfsc = .{ .defcls = if (options.len >= 2) nl.readUint16(options) else 0 } },
        .generic => .{ .generic = KindName.init(kind_name) },
    };

    return .{
        .attrs = .{
            .link_index = msg.ifindex,
            .handle = msg.handle,
            .parent = msg.parent,
            .refcnt = msg.info,
            .ingress_block = attrs.ingress_block,
            .statistics = attrs.statistics(),
        },
        .kind = kind,
    };
}

fn parseFifo(options: []const u8) Fifo {
    return .{ .limit = readU32(options) };
}

fn parseTbf(options: []const u8) Tbf {
    var tbf = Tbf{};
    var rate64: ?u64 = null;
    var prate64: ?u64 = null;
    var minburst: ?u32 = null;
    var peak_ticks: u32 = 0;
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_TBF_PARMS => {
                const opt = readStruct(TcTbfQopt, attr.data, @sizeOf(TcTbfQopt)) orelse continue;
                tbf.rate = opt.rate.rate;
                tbf.peakrate = opt.peakrate.rate;
                tbf.limit = opt.limit;
                tbf.buffer = opt.buffer;
                peak_ticks = opt.mtu;
            },
            TCA_TBF_RATE64 => rate64 = readU64(attr.data),
            TCA_TBF_PRATE64 => prate64 = readU64(attr.data),
            TCA_TBF_PBURST => minburst = readU32(attr.data),
            else => {},
        }
    }
    if (rate64) |r| tbf.rate = r;
    if (prate64) |r| tbf.peakrate = r;
    // The kernel reports the peak bucket only as a time, rounded down to
    // whole ticks.
    if (minburst) |size| {
        tbf.minburst = size;
    } else if (tbf.peakrate > 0 and peak_ticks > 0) {
        tbf.minburst = floatToU32(@ceil(clock().xmitBytes(tbf.peakrate, peak_ticks)));
    }
    return tbf;
}

fn parseHtb(options: []const u8) Htb {
    var htb = Htb{ .version = 0, .rate2quantum = 0 };
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_HTB_INIT => {
                const glob = readStruct(TcHtbGlob, attr.data, @sizeOf(TcHtbGlob)) orelse continue;
                htb.version = glob.version;
                htb.rate2quantum = glob.rate2quantum;
                htb.defcls = glob.defcls;
                htb.debug = glob.debug;
                htb.direct_pkts = glob.direct_pkts;
            },
            TCA_HTB_DIRECT_QLEN => htb.direct_qlen = readU32(attr.data),
            else => {},
        }
    }
    return htb;
}

fn parseNetem(options: []const u8) Netem {
    const qopt = readStruct(TcNetemQopt, options, @sizeOf(TcNetemQopt)) orelse return .{ .limit = 0 };
    var netem = Netem{
        .latency = qopt.latency,
        .limit = qopt.limit,
        .loss = qopt.loss,
        .gap = qopt.gap,
        .duplicate = qopt.duplicate,
        .jitter = qopt.jitter,
    };

    var rate: ?u32 = null;
    var rate64: u64 = 0;
    var iter = nl.parseAttrs(options[@sizeOf(TcNetemQopt)..]);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_NETEM_CORR => {
                const corr = readStruct(TcNetemCorr, attr.data, @sizeOf(TcNetemCorr)) orelse continue;
                netem.delay_corr = corr.delay_corr;
                netem.loss_corr = corr.loss_corr;
                netem.duplicate_corr = corr.dup_corr;
            },
            TCA_NETEM_CORRUPT => {
                const corrupt = readStruct(TcNetemCorrupt, attr.data, @sizeOf(TcNetemCorrupt)) orelse continue;
                netem.corrupt_prob = corrupt.probability;
                netem.corrupt_corr = corrupt.correlation;
            },
            TCA_NETEM_REORDER => {
                const reorder = readStruct(TcNetemReorder, attr.data, @sizeOf(TcNetemReorder)) orelse continue;
                netem.reorder_prob = reorder.probability;
                netem.reorder_corr = reorder.correlation;
            },
            TCA_NETEM_RATE => rate = readU32(attr.data),
            TCA_NETEM_RATE64 => rate64 = readU64(attr.data) orelse 0,
            else => {},
        }
    }
    // The 64-bit rate, when present, replaces the saturated 32-bit one.
    if (rate) |r| netem.rate64 = if (rate64 > 0) rate64 else r;
    return netem;
}

fn parseFq(options: []const u8) Fq {
    var fq = Fq{ .pacing = 0 };
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        if (attr.type_ == TCA_FQ_HORIZON_DROP) {
            if (attr.data.len >= 1) fq.horizon_drop_policy = attr.data[0];
            continue;
        }
        const value = readU32(attr.data) orelse continue;
        switch (attr.type_) {
            TCA_FQ_BUCKETS_LOG => fq.buckets = value,
            TCA_FQ_LOW_RATE_THRESHOLD => fq.low_rate_threshold = value,
            TCA_FQ_QUANTUM => fq.quantum = value,
            TCA_FQ_RATE_ENABLE => fq.pacing = value,
            TCA_FQ_INITIAL_QUANTUM => fq.initial_quantum = value,
            TCA_FQ_FLOW_REFILL_DELAY => fq.flow_refill_delay = value,
            TCA_FQ_FLOW_PLIMIT => fq.flow_packet_limit = value,
            TCA_FQ_PLIMIT => fq.packet_limit = value,
            TCA_FQ_FLOW_MAX_RATE => fq.flow_max_rate = value,
            TCA_FQ_FLOW_DEFAULT_RATE => fq.flow_default_rate = value,
            TCA_FQ_HORIZON => fq.horizon = value,
            else => {},
        }
    }
    return fq;
}

fn parseFqCodel(options: []const u8) FqCodel {
    var fq_codel = FqCodel{ .ecn = 0 };
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        const value = readU32(attr.data) orelse continue;
        switch (attr.type_) {
            TCA_FQ_CODEL_TARGET => fq_codel.target = value,
            TCA_FQ_CODEL_LIMIT => fq_codel.limit = value,
            TCA_FQ_CODEL_INTERVAL => fq_codel.interval = value,
            TCA_FQ_CODEL_ECN => fq_codel.ecn = value,
            TCA_FQ_CODEL_FLOWS => fq_codel.flows = value,
            TCA_FQ_CODEL_QUANTUM => fq_codel.quantum = value,
            TCA_FQ_CODEL_CE_THRESHOLD => fq_codel.ce_threshold = value,
            TCA_FQ_CODEL_DROP_BATCH_SIZE => fq_codel.drop_batch_size = value,
            TCA_FQ_CODEL_MEMORY_LIMIT => fq_codel.memory_limit = value,
            else => {},
        }
    }
    return fq_codel;
}

const ClassTag = @typeInfo(ClassKind).@"union".tag_type.?;

// Decode an RTM_NEWTCLASS payload (tcmsg followed by attributes). Returns
// null for a message too short to hold the header or without a kind.
pub fn parseClassMsg(data: []const u8) ?Class {
    if (data.len < @sizeOf(nl.TcMsg)) return null;
    const msg = nl.bytesAsValue(nl.TcMsg, data);
    const attrs = TcAttrs.parse(data[@sizeOf(nl.TcMsg)..]);
    const kind_name = attrs.kind orelse return null;
    const options = attrs.options orelse &.{};

    const tag = std.meta.stringToEnum(ClassTag, kind_name) orelse .generic;
    const kind: ClassKind = switch (tag) {
        .htb => .{ .htb = parseHtbClass(options) },
        .hfsc => .{ .hfsc = parseHfscClass(options) },
        .generic => .{ .generic = KindName.init(kind_name) },
    };

    return .{
        .attrs = .{
            .link_index = msg.ifindex,
            .handle = msg.handle,
            .parent = msg.parent,
            // For a class, tcm_info carries the handle of its leaf qdisc.
            .leaf = msg.info,
            .statistics = attrs.statistics(),
        },
        .kind = kind,
    };
}

fn parseHtbClass(options: []const u8) HtbClass {
    var htb = HtbClass{};
    var rate64: ?u64 = null;
    var ceil64: ?u64 = null;
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            TCA_HTB_PARMS => {
                const opt = readStruct(TcHtbOpt, attr.data, @sizeOf(TcHtbOpt)) orelse continue;
                htb.rate = opt.rate.rate;
                htb.ceil = opt.ceil.rate;
                htb.buffer = opt.buffer;
                htb.cbuffer = opt.cbuffer;
                htb.quantum = opt.quantum;
                htb.level = opt.level;
                htb.prio = opt.prio;
            },
            TCA_HTB_RATE64 => rate64 = readU64(attr.data),
            TCA_HTB_CEIL64 => ceil64 = readU64(attr.data),
            else => {},
        }
    }
    if (rate64) |r| htb.rate = r;
    if (ceil64) |r| htb.ceil = r;
    return htb;
}

fn parseHfscClass(options: []const u8) HfscClass {
    var hfsc = HfscClass{};
    var iter = nl.parseAttrs(options);
    while (iter.next()) |attr| {
        const curve = readStruct(TcServiceCurve, attr.data, @sizeOf(TcServiceCurve)) orelse continue;
        switch (attr.type_) {
            TCA_HFSC_RSC => hfsc.rsc = curveFromKernel(curve),
            TCA_HFSC_FSC => hfsc.fsc = curveFromKernel(curve),
            TCA_HFSC_USC => hfsc.usc = curveFromKernel(curve),
            else => {},
        }
    }
    return hfsc;
}
