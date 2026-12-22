const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const qdisc = @import("qdisc.zig");
const nl = @import("nl.zig");
const link = @import("link.zig");
const types = @import("types.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

// The clock every current kernel reports: 15.625 ticks per microsecond.
const test_clock: qdisc.Clock = .{ .tick_in_usec = 15.625, .clock_factor = 1, .hz = 1000000000 };

const max_u32 = std.math.maxInt(u32);

// The payload of the first attribute of the given type, or null.
fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

fn countAttrs(data: []const u8) usize {
    var iter = nl.parseAttrs(data);
    var n: usize = 0;
    while (iter.next()) |_| n += 1;
    return n;
}

fn built(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[0..req.data_len];
}

// The attributes following the tcmsg of a built request.
fn requestAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.TcMsg)..req.data_len];
}

fn requestOptions(req: *const nl.NetlinkRequest) ?[]const u8 {
    return findAttr(requestAttrs(req), qdisc.TCA_OPTIONS);
}

fn buildQdisc(q: *const qdisc.Qdisc) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try qdisc.buildQdiscRequest(&req, q);
    return req;
}

fn buildClass(c: *const qdisc.Class) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTCLASS, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try qdisc.buildClassRequest(&req, c);
    return req;
}

// Build the request for `q` and decode it again, as if the kernel echoed it.
fn roundTrip(q: *const qdisc.Qdisc) !qdisc.Qdisc {
    const req = try buildQdisc(q);
    return qdisc.parseQdiscMsg(built(&req)).?;
}

fn u32Bytes(v: u32) [4]u8 {
    return nl.uint32Attr(v);
}

fn u64Bytes(v: u64) [8]u8 {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, v, native_endian);
    return buf;
}

// Hand-builds a netlink message: a fixed header followed by attributes.
const MsgBuilder = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn raw(self: *MsgBuilder, data: []const u8) void {
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
        while (self.len % 4 != 0) : (self.len += 1) self.buf[self.len] = 0;
    }

    fn attr(self: *MsgBuilder, attr_type: u16, data: []const u8) void {
        const header = nl.uint16Attr(@intCast(4 + data.len)) ++ nl.uint16Attr(attr_type);
        self.raw(&header);
        self.raw(data);
    }

    fn bytes(self: *const MsgBuilder) []const u8 {
        return self.buf[0..self.len];
    }
};

fn tcMsgWithKind(ifindex: i32, handle: u32, parent: u32, info: u32, kind: []const u8) MsgBuilder {
    var b = MsgBuilder{};
    const msg = nl.TcMsg{ .ifindex = ifindex, .handle = handle, .parent = parent, .info = info };
    b.raw(std.mem.asBytes(&msg));
    var name: [16]u8 = @splat(0);
    @memcpy(name[0..kind.len], kind);
    b.attr(qdisc.TCA_KIND, name[0 .. kind.len + 1]);
    return b;
}

// =============================================================================
// Struct layouts and constants
// =============================================================================

test "kernel struct sizes for traffic control" {
    try testing.expectEqual(@as(usize, 20), @sizeOf(nl.TcMsg));
    try testing.expectEqual(@as(usize, 12), @sizeOf(qdisc.TcRateSpec));
    try testing.expectEqual(@as(usize, 4), @sizeOf(qdisc.TcFifoQopt));
    try testing.expectEqual(@as(usize, 20), @sizeOf(qdisc.TcPrioQopt));
    try testing.expectEqual(@as(usize, 36), @sizeOf(qdisc.TcTbfQopt));
    try testing.expectEqual(@as(usize, 44), @sizeOf(qdisc.TcHtbOpt));
    try testing.expectEqual(@as(usize, 20), @sizeOf(qdisc.TcHtbGlob));
    try testing.expectEqual(@as(usize, 2), @sizeOf(qdisc.TcHfscQopt));
    try testing.expectEqual(@as(usize, 12), @sizeOf(qdisc.TcServiceCurve));
    try testing.expectEqual(@as(usize, 24), @sizeOf(qdisc.TcNetemQopt));
    try testing.expectEqual(@as(usize, 12), @sizeOf(qdisc.TcNetemCorr));
    try testing.expectEqual(@as(usize, 8), @sizeOf(qdisc.TcNetemReorder));
    try testing.expectEqual(@as(usize, 8), @sizeOf(qdisc.TcNetemCorrupt));
    try testing.expectEqual(@as(usize, 16), @sizeOf(qdisc.TcNetemRate));
    try testing.expectEqual(@as(usize, 20), @sizeOf(qdisc.TcSfqQopt));
    try testing.expectEqual(@as(usize, 24), @sizeOf(qdisc.TcSfqRedStats));
    try testing.expectEqual(@as(usize, 72), @sizeOf(qdisc.TcSfqQoptV1));
    try testing.expectEqual(std.mem.alignForward(usize, 36, @alignOf(u64)), @sizeOf(qdisc.TcStats));
    try testing.expectEqual(std.mem.alignForward(usize, 12, @alignOf(u64)), @sizeOf(qdisc.GnetStatsBasic));
    try testing.expectEqual(@as(usize, 8), @sizeOf(qdisc.GnetStatsRateEst));
    try testing.expectEqual(@as(usize, 20), @sizeOf(qdisc.GnetStatsQueue));
}

test "kernel struct field offsets" {
    try testing.expectEqual(@as(usize, 8), @offsetOf(qdisc.TcRateSpec, "rate"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(qdisc.TcRateSpec, "cell_align"));
    try testing.expectEqual(@as(usize, 24), @offsetOf(qdisc.TcTbfQopt, "limit"));
    try testing.expectEqual(@as(usize, 24), @offsetOf(qdisc.TcHtbOpt, "buffer"));
    try testing.expectEqual(@as(usize, 40), @offsetOf(qdisc.TcHtbOpt, "prio"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(qdisc.TcPrioQopt, "priomap"));
    try testing.expectEqual(@as(usize, 43), @offsetOf(qdisc.TcSfqQoptV1, "flags"));
    try testing.expectEqual(@as(usize, 48), @offsetOf(qdisc.TcSfqQoptV1, "stats"));
    try testing.expectEqual(@as(usize, 32), @offsetOf(qdisc.TcStats, "backlog"));
}

test "handle constants match the kernel" {
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), qdisc.HANDLE_ROOT);
    try testing.expectEqual(@as(u32, 0xFFFFFFF1), qdisc.HANDLE_INGRESS);
    try testing.expectEqual(qdisc.HANDLE_INGRESS, qdisc.HANDLE_CLSACT);
    // TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS / TC_H_MIN_EGRESS)
    try testing.expectEqual((qdisc.TC_H_CLSACT & qdisc.TC_H_MAJ_MASK) | qdisc.TC_H_MIN_INGRESS, qdisc.HANDLE_MIN_INGRESS);
    try testing.expectEqual((qdisc.TC_H_CLSACT & qdisc.TC_H_MAJ_MASK) | qdisc.TC_H_MIN_EGRESS, qdisc.HANDLE_MIN_EGRESS);
    try testing.expectEqual(@as(u16, 7), qdisc.TCA_STATS2);
    try testing.expectEqual(@as(u16, 13), qdisc.TCA_INGRESS_BLOCK);
    try testing.expectEqual(@as(u16, 8), qdisc.TCA_NETEM_RATE64);
    try testing.expectEqual(@as(u16, 15), qdisc.TCA_FQ_HORIZON_DROP);
    try testing.expectEqual(@as(u16, 9), qdisc.TCA_FQ_CODEL_MEMORY_LIMIT);
    try testing.expectEqual(@as(u16, 7), qdisc.TCA_HTB_CEIL64);
    try testing.expectEqual(@as(u16, 7), qdisc.TCA_TBF_PBURST);
}

// =============================================================================
// Handles and unit conversions
// =============================================================================

test "makeHandle and majorMinor" {
    try testing.expectEqual(@as(u32, 0x00010000), qdisc.makeHandle(1, 0));
    try testing.expectEqual(@as(u32, 0xFFFF0002), qdisc.makeHandle(0xffff, 2));
    try testing.expectEqual(@as(u32, 0), qdisc.makeHandle(0, 0));
    try testing.expectEqual(qdisc.HANDLE_ROOT, qdisc.makeHandle(0xffff, 0xffff));

    const mm = qdisc.majorMinor(0x1234ABCD);
    try testing.expectEqual(@as(u16, 0x1234), mm.major);
    try testing.expectEqual(@as(u16, 0xABCD), mm.minor);
    const root = qdisc.majorMinor(qdisc.HANDLE_ROOT);
    try testing.expectEqual(@as(u16, 0xffff), root.major);
    try testing.expectEqual(@as(u16, 0xffff), root.minor);
}

test "handles and attrs format like upstream" {
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("none", try std.fmt.bufPrint(&buf, "{f}", .{qdisc.fmtHandle(qdisc.HANDLE_NONE)}));
    try testing.expectEqualStrings("root", try std.fmt.bufPrint(&buf, "{f}", .{qdisc.fmtHandle(qdisc.HANDLE_ROOT)}));
    try testing.expectEqualStrings("ingress", try std.fmt.bufPrint(&buf, "{f}", .{qdisc.fmtHandle(qdisc.HANDLE_CLSACT)}));
    try testing.expectEqualStrings("ffff:2", try std.fmt.bufPrint(&buf, "{f}", .{qdisc.fmtHandle(qdisc.makeHandle(0xffff, 2))}));
    try testing.expectEqualStrings("1:0", try std.fmt.bufPrint(&buf, "{f}", .{qdisc.fmtHandle(qdisc.makeHandle(1, 0))}));

    const qattrs = qdisc.QdiscAttrs{ .link_index = 3, .handle = qdisc.makeHandle(1, 0), .parent = qdisc.HANDLE_ROOT, .refcnt = 2 };
    try testing.expectEqualStrings(
        "{LinkIndex: 3, Handle: 1:0, Parent: root, Refcnt: 2}",
        try std.fmt.bufPrint(&buf, "{f}", .{qattrs}),
    );
    const cattrs = qdisc.ClassAttrs{ .link_index = 3, .handle = qdisc.makeHandle(1, 0xa), .parent = qdisc.makeHandle(1, 0) };
    try testing.expectEqualStrings(
        "{LinkIndex: 3, Handle: 1:a, Parent: 1:0, Leaf: 0}",
        try std.fmt.bufPrint(&buf, "{f}", .{cattrs}),
    );
}

test "percentageToU32 clamps and scales" {
    try testing.expectEqual(@as(u32, 0), qdisc.percentageToU32(0));
    try testing.expectEqual(@as(u32, 0), qdisc.percentageToU32(-5));
    try testing.expectEqual(@as(u32, 0), qdisc.percentageToU32(std.math.nan(f32)));
    try testing.expectEqual(@as(u32, max_u32), qdisc.percentageToU32(100));
    try testing.expectEqual(@as(u32, max_u32), qdisc.percentageToU32(250));
    try testing.expectEqual(@as(u32, 2147483647), qdisc.percentageToU32(50));
    try testing.expectEqual(@as(u32, 214748364), qdisc.percentageToU32(5));
}

test "u32ToPercentage is below 100 for anything but the maximum" {
    try testing.expectEqual(@as(f32, 0), qdisc.u32ToPercentage(0));
    try testing.expectEqual(@as(f32, 100), qdisc.u32ToPercentage(max_u32));
    try testing.expect(qdisc.u32ToPercentage(max_u32 - 1) < 100);
    try testing.expect(qdisc.u32ToPercentage(max_u32 - 1) > 99.99);
    try testing.expectApproxEqAbs(@as(f32, 50), qdisc.u32ToPercentage(2147483647), 0.0001);
}

test "parsePsched reads the four hexadecimal words" {
    // Current kernels.
    const modern = qdisc.parsePsched("000003e8 00000040 000f4240 3b9aca00\n").?;
    try testing.expectEqual(@as(f64, 15.625), modern.tick_in_usec);
    try testing.expectEqual(@as(f64, 1), modern.clock_factor);
    try testing.expectEqual(@as(f64, 1000000000), modern.hz);

    // Jiffies-based clock: one tick per microsecond, real HZ.
    const jiffies = qdisc.parsePsched("000f4240 000f4240 000f4240 00000064").?;
    try testing.expectEqual(@as(f64, 1), jiffies.tick_in_usec);
    try testing.expectEqual(@as(f64, 100), jiffies.hz);

    // Nanosecond clock resolution: t2us and us2t are ignored.
    const nanos = qdisc.parsePsched("000003e8 00000040 3b9aca00 000003e8").?;
    try testing.expectEqual(@as(f64, 1000), nanos.clock_factor);
    try testing.expectEqual(@as(f64, 1000), nanos.tick_in_usec);
    try testing.expectEqual(@as(f64, 100), nanos.hz);

    try testing.expect(qdisc.parsePsched("") == null);
    try testing.expect(qdisc.parsePsched("000003e8 00000040 000f4240") == null);
    try testing.expect(qdisc.parsePsched("000003e8 zz 000f4240 3b9aca00") == null);
    try testing.expect(qdisc.parsePsched("000003e8 00000000 000f4240 3b9aca00") == null);
    // A zero would end up in a division.
    try testing.expect(qdisc.parsePsched("00000000 00000040 000f4240 3b9aca00") == null);
    try testing.expect(qdisc.parsePsched("000003e8 00000040 00000000 3b9aca00") == null);
    try testing.expect(qdisc.parsePsched("1000003e8 00000040 000f4240 3b9aca00") == null);
}

test "clock conversions round and saturate" {
    const c = test_clock;
    try testing.expectEqual(@as(u32, 78125), c.timeToTick(5000));
    try testing.expectEqual(@as(u32, 5000), c.tickToTime(78125));
    try testing.expectEqual(@as(u32, 15), c.timeToTick(1));
    // The fraction of a tick lost above does not change the time read back.
    for (0..2000) |usec| try testing.expectEqual(@as(u32, @intCast(usec)), c.tickToTime(c.timeToTick(@intCast(usec))));
    try testing.expectEqual(@as(u32, 0), c.timeToTick(0));
    // 2^32 microseconds do not fit in 32 bits of ticks.
    try testing.expectEqual(@as(u32, max_u32), c.timeToTick(max_u32));
    try testing.expectEqual(@as(u32, 274877907), c.tickToTime(max_u32));
    try testing.expectEqual(@as(u32, 1234), c.timeToKtime(1234));
    try testing.expectEqual(@as(u32, 1234), c.ktimeToTime(1234));

    // 1600 bytes at 154250 B/s take 10372.77 us or 162074.6 ticks.
    try testing.expectEqual(@as(u32, 162075), c.xmitTime(154250, 1600));
    // A zero rate takes forever.
    try testing.expectEqual(@as(u32, max_u32), c.xmitTime(0, 1600));
    try testing.expectEqual(@as(u32, 0), c.xmitTime(154250, 0));
    try testing.expectEqual(@as(u32, 0), c.xmitTime(0, 0));
    try testing.expectEqual(@as(u32, 1600), c.xmitSize(154250, 162075));
    try testing.expectEqual(@as(u32, 1600), c.burst(154250, 162075));
    try testing.expectEqual(@as(u32, max_u32), c.xmitSize(std.math.maxInt(u64), max_u32));
    // 1 MB queued at 1 MB/s is one second, minus a 1000 us bucket.
    try testing.expectEqual(@as(f64, 999000), c.latency(1000000, 1000000, 15625));
}

test "bursts survive high rates" {
    const c = test_clock;
    // At 100 Gbit/s an MTU takes a fraction of a microsecond. The bucket must
    // still hold it, and converting back and forth must be stable.
    for ([_]u64{ 1, 154250, 125000000, 1250000000, 12500000000, 50000000000 }) |rate| {
        for ([_]u32{ 64, 1514, 1600, 9000, 65536 }) |size| {
            const ticks = c.xmitTime(rate, size);
            try testing.expect(ticks > 0);
            if (ticks == max_u32) continue;
            const back = c.xmitSize(rate, ticks);
            try testing.expect(back >= size);
            // One tick is 64 ns.
            try testing.expect(back - size <= rate / 15625000 + 1);
            try testing.expectEqual(ticks, c.xmitTime(rate, back));
        }
    }
    const htb = qdisc.HtbClass.fromAttrs(c, .{ .rate = 100_000_000_000 });
    try testing.expect(c.xmitSize(htb.rate, htb.buffer) >= 1600);
    try testing.expect(c.xmitSize(htb.ceil, htb.cbuffer) >= 1600);
}

test "the global clock is never seen half written" {
    const a = qdisc.Clock{ .tick_in_usec = 1, .clock_factor = 1, .hz = 1 };
    const b = qdisc.Clock{ .tick_in_usec = 2, .clock_factor = 2, .hz = 2 };
    qdisc.setClock(a);
    defer qdisc.resetClock();
    const Writer = struct {
        fn run(done: *std.atomic.Value(bool)) void {
            for (0..200000) |i| qdisc.setClock(if (i % 2 == 0) b else a);
            done.store(true, .release);
        }
    };
    var done = std.atomic.Value(bool).init(false);
    var torn: usize = 0;
    const thread = try std.Thread.spawn(.{}, Writer.run, .{&done});
    while (!done.load(.acquire)) {
        const c = qdisc.clock();
        if (c.tick_in_usec != c.clock_factor or c.clock_factor != c.hz) torn += 1;
    }
    thread.join();
    try testing.expectEqual(@as(usize, 0), torn);
}

test "the global clock can be overridden and reset" {
    defer qdisc.resetClock();
    qdisc.setClock(.{ .tick_in_usec = 2, .clock_factor = 4, .hz = 250 });
    try testing.expectEqual(@as(f64, 2), qdisc.tickInUsec());
    try testing.expectEqual(@as(f64, 4), qdisc.clockFactor());
    try testing.expectEqual(@as(f64, 250), qdisc.hz());
    try testing.expectEqual(@as(u32, 200), qdisc.timeToTick(100));
    try testing.expectEqual(@as(u32, 50), qdisc.tickToTime(100));
    try testing.expectEqual(@as(u32, 400), qdisc.timeToKtime(100));
    try testing.expectEqual(@as(u32, 25), qdisc.ktimeToTime(100));

    // After a reset the clock comes from /proc/net/psched (or the default)
    // again, and is sane either way.
    qdisc.resetClock();
    const c = qdisc.clock();
    try testing.expect(c.tick_in_usec > 0);
    try testing.expect(c.clock_factor > 0);
    try testing.expect(c.hz > 0);
}

test "alignToAtm and adjustSize" {
    try testing.expectEqual(@as(u32, 0), qdisc.alignToAtm(0));
    try testing.expectEqual(@as(u32, 53), qdisc.alignToAtm(1));
    try testing.expectEqual(@as(u32, 53), qdisc.alignToAtm(48));
    try testing.expectEqual(@as(u32, 106), qdisc.alignToAtm(49));
    try testing.expectEqual(@as(u32, 100), qdisc.adjustSize(100, 0, qdisc.LINKLAYER_ETHERNET));
    try testing.expectEqual(@as(u32, 200), qdisc.adjustSize(100, 200, qdisc.LINKLAYER_ETHERNET));
    try testing.expectEqual(@as(u32, 159), qdisc.adjustSize(100, 0, qdisc.LINKLAYER_ATM));
}

test "calcRtable fills the table and the rate spec" {
    var spec = qdisc.TcRateSpec{ .rate = 154250 };
    var rtab: [qdisc.RTAB_ENTRIES]u32 = undefined;
    // An MTU of 1600 needs 8-byte cells to fit 256 slots.
    try testing.expectEqual(@as(u8, 3), qdisc.calcRtable(test_clock, &spec, &rtab, null, 1600, qdisc.LINKLAYER_ETHERNET));
    try testing.expectEqual(@as(u8, 3), spec.cell_log);
    try testing.expectEqual(@as(i16, -1), spec.cell_align);
    try testing.expectEqual(qdisc.LINKLAYER_ETHERNET, spec.linklayer);
    // 8 bytes take 810.4 ticks, 2048 bytes take 207455.4.
    try testing.expectEqual(@as(u32, 811), rtab[0]);
    try testing.expectEqual(@as(u32, 207456), rtab[255]);
    for (rtab[0..255], rtab[1..]) |a, b| try testing.expect(a <= b);

    // MTU 0 means 2047, which also needs 8-byte cells; 255 fits as is.
    try testing.expectEqual(@as(u8, 3), qdisc.calcRtable(test_clock, &spec, &rtab, null, 0, qdisc.LINKLAYER_ETHERNET));
    try testing.expectEqual(@as(u8, 0), qdisc.calcRtable(test_clock, &spec, &rtab, null, 255, qdisc.LINKLAYER_ETHERNET));
    try testing.expectEqual(@as(u8, 1), qdisc.calcRtable(test_clock, &spec, &rtab, null, 256, qdisc.LINKLAYER_ETHERNET));
    // An explicit cell log is used as given.
    try testing.expectEqual(@as(u8, 5), qdisc.calcRtable(test_clock, &spec, &rtab, 5, 1600, qdisc.LINKLAYER_ETHERNET));
    try testing.expectEqual(test_clock.xmitTime(154250, 32), rtab[0]);

    // Sizes below the minimum packet unit are charged as the minimum.
    spec = .{ .rate = 154250, .mpu = 64 };
    _ = qdisc.calcRtable(test_clock, &spec, &rtab, null, 1600, qdisc.LINKLAYER_ATM);
    try testing.expectEqual(test_clock.xmitTime(154250, 106), rtab[0]);
    try testing.expectEqual(qdisc.LINKLAYER_ATM, spec.linklayer);

    // Sizes past 32 bits saturate instead of wrapping to a free packet.
    spec = .{ .rate = max_u32 };
    try testing.expectEqual(@as(u8, 24), qdisc.calcRtable(test_clock, &spec, &rtab, null, max_u32, qdisc.LINKLAYER_ETHERNET));
    try testing.expect(rtab[255] >= rtab[254]);
    _ = qdisc.calcRtable(test_clock, &spec, &rtab, 200, 0, qdisc.LINKLAYER_ETHERNET);
    try testing.expectEqual(test_clock.xmitTime(max_u32, max_u32), rtab[0]);
}

test "rate tables serialize as 256 native words" {
    var rtab: [qdisc.RTAB_ENTRIES]u32 = undefined;
    for (&rtab, 0..) |*e, i| e.* = @intCast(i * 0x01010101 % 0xFFFFFFFB);
    const wire = qdisc.serializeRtab(&rtab);
    try testing.expectEqual(@as(usize, 1024), wire.len);
    try testing.expectEqualSlices(u8, &u32Bytes(rtab[1]), wire[4..8]);
    try testing.expectEqualSlices(u8, &u32Bytes(rtab[255]), wire[1020..1024]);
    try testing.expectEqualSlices(u32, &rtab, &qdisc.deserializeRtab(&wire));
    // A short table is zero-filled.
    const short = qdisc.deserializeRtab(wire[0..8]);
    try testing.expectEqual(rtab[1], short[1]);
    try testing.expectEqual(@as(u32, 0), short[2]);
}

// =============================================================================
// Netem attribute conversions (upstream issue #480)
// =============================================================================

test "netem attributes round trip between human and kernel units" {
    qdisc.setClock(test_clock);
    defer qdisc.resetClock();

    const nattrs = qdisc.NetemQdiscAttrs{
        .latency = 5000,
        .delay_corr = 12.5,
        .limit = 2048,
        .loss = 5.0,
        .loss_corr = 9.5,
        .gap = 3,
        .duplicate = 4.0,
        .duplicate_corr = 7.0,
        .jitter = 1300,
        .reorder_prob = 10.0,
        .reorder_corr = 11.0,
        .corrupt_prob = 3.0,
        .corrupt_corr = 2.0,
        .rate64 = 123456789,
    };

    const q = qdisc.newNetem(.{}, nattrs);
    const netem = q.kind.netem;
    try testing.expectEqual(@as(u32, 78125), netem.latency);
    try testing.expectEqual(@as(u32, 20312), netem.jitter);
    try testing.expectEqual(qdisc.percentageToU32(12.5), netem.delay_corr);
    try testing.expectEqual(@as(u32, 2048), netem.limit);
    try testing.expectEqual(qdisc.percentageToU32(5.0), netem.loss);
    try testing.expectEqual(qdisc.percentageToU32(9.5), netem.loss_corr);
    try testing.expectEqual(@as(u32, 3), netem.gap);
    try testing.expectEqual(qdisc.percentageToU32(4.0), netem.duplicate);
    try testing.expectEqual(qdisc.percentageToU32(7.0), netem.duplicate_corr);
    try testing.expectEqual(qdisc.percentageToU32(10.0), netem.reorder_prob);
    try testing.expectEqual(qdisc.percentageToU32(11.0), netem.reorder_corr);
    try testing.expectEqual(qdisc.percentageToU32(3.0), netem.corrupt_prob);
    try testing.expectEqual(qdisc.percentageToU32(2.0), netem.corrupt_corr);
    try testing.expectEqual(@as(u64, 123456789), netem.rate64);

    const human = netem.toAttrs();
    try testing.expectEqual(@as(u32, 5000), human.latency);
    // 1300 us is 20312.5 ticks; the lost half tick is less than 1 us.
    try testing.expectEqual(nattrs.jitter, human.jitter);
    try testing.expectEqual(nattrs.limit, human.limit);
    try testing.expectEqual(nattrs.gap, human.gap);
    try testing.expectEqual(nattrs.rate64, human.rate64);
    try testing.expectApproxEqAbs(nattrs.delay_corr, human.delay_corr, 0.0001);
    try testing.expectApproxEqAbs(nattrs.loss, human.loss, 0.0001);
    try testing.expectApproxEqAbs(nattrs.loss_corr, human.loss_corr, 0.0001);
    try testing.expectApproxEqAbs(nattrs.duplicate, human.duplicate, 0.0001);
    try testing.expectApproxEqAbs(nattrs.duplicate_corr, human.duplicate_corr, 0.0001);
    try testing.expectApproxEqAbs(nattrs.reorder_prob, human.reorder_prob, 0.0001);
    try testing.expectApproxEqAbs(nattrs.reorder_corr, human.reorder_corr, 0.0001);
    try testing.expectApproxEqAbs(nattrs.corrupt_prob, human.corrupt_prob, 0.0001);
    try testing.expectApproxEqAbs(nattrs.corrupt_corr, human.corrupt_corr, 0.0001);
}

test "netem defaults and dependent fields" {
    // Nothing set: only the default queue limit.
    const empty = qdisc.Netem.fromAttrs(test_clock, .{});
    try testing.expectEqual(qdisc.Netem{ .limit = 1000 }, empty);

    // Correlations are dropped when the thing they correlate is absent.
    const lone_corr = qdisc.Netem.fromAttrs(test_clock, .{
        .delay_corr = 10,
        .loss_corr = 10,
        .duplicate_corr = 10,
        .latency = 1000,
    });
    try testing.expectEqual(@as(u32, 0), lone_corr.delay_corr);
    try testing.expectEqual(@as(u32, 0), lone_corr.loss_corr);
    try testing.expectEqual(@as(u32, 0), lone_corr.duplicate_corr);

    // Reordering implies a gap of one unless one is given.
    try testing.expectEqual(@as(u32, 1), qdisc.Netem.fromAttrs(test_clock, .{ .reorder_prob = 25 }).gap);
    try testing.expectEqual(@as(u32, 5), qdisc.Netem.fromAttrs(test_clock, .{ .reorder_prob = 25, .gap = 5 }).gap);
    try testing.expectEqual(@as(u32, 0), qdisc.Netem.fromAttrs(test_clock, .{}).gap);

    // A jitter is in microseconds with or without a delay.
    const jitter_only = qdisc.Netem.fromAttrs(test_clock, .{ .jitter = 5000 });
    try testing.expectEqual(@as(u32, 78125), jitter_only.jitter);
    try testing.expectEqual(@as(u32, 5000), jitter_only.toAttrsWithClock(test_clock).jitter);

    // A queue limit of 0 would drop every packet; it is not a default.
    try testing.expectEqual(@as(u32, 1000), (qdisc.Netem{}).limit);

    // Percentages are clamped to 0..100.
    const clamped = qdisc.Netem.fromAttrs(test_clock, .{ .loss = 150, .duplicate = -3 });
    try testing.expectEqual(@as(u32, max_u32), clamped.loss);
    try testing.expectEqual(@as(u32, 0), clamped.duplicate);
    try testing.expectEqual(@as(f32, 100), clamped.toAttrsWithClock(test_clock).loss);
}

// =============================================================================
// Qdisc requests
// =============================================================================

test "tbf add request has the exact wire bytes" {
    if (native_endian != .little) return error.SkipZigTest;

    const q = qdisc.Qdisc{
        .attrs = .{ .link_index = 5, .handle = qdisc.makeHandle(1, 0), .parent = qdisc.HANDLE_ROOT },
        .kind = .{ .tbf = .{ .rate = 131072, .limit = 1220703, .buffer = 16793 } },
    };
    const req = try buildQdisc(&q);
    try testing.expectEqual(nl.RTM_NEWQDISC, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK, req.hdr.flags);

    const expected = [_]u8{
        // tcmsg: family and pad, ifindex 5, handle 1:0, parent root, info
        0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0xff, 0xff, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
        // TCA_KIND "tbf"
        0x08, 0x00, 0x01, 0x00,
        't',  'b',  'f',  0x00,
        // TCA_OPTIONS { TCA_TBF_PARMS }
        0x2c, 0x00, 0x02, 0x00,
        0x28, 0x00, 0x01, 0x00,
        // rate: ratespec with rate 131072
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00,
        // peakrate: none
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        // limit 1220703, buffer 16793, mtu 0
        0x5f, 0xa0, 0x12, 0x00,
        0x99, 0x41, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    try testing.expectEqualSlices(u8, &expected, built(&req));
}

test "qdisc request header carries link, handle and parent" {
    const q = qdisc.Qdisc{
        .attrs = .{ .link_index = 42, .handle = qdisc.makeHandle(0x8001, 0), .parent = qdisc.makeHandle(1, 0x10), .refcnt = 9 },
        .kind = .{ .prio = .{} },
    };
    const req = try buildQdisc(&q);
    const msg = nl.bytesAsValue(nl.TcMsg, built(&req));
    try testing.expectEqual(nl.FAMILY_ALL, msg.family);
    try testing.expectEqual(@as(i32, 42), msg.ifindex);
    try testing.expectEqual(@as(u32, 0x80010000), msg.handle);
    try testing.expectEqual(@as(u32, 0x00010010), msg.parent);
    // The reference count is read only and never sent.
    try testing.expectEqual(@as(u32, 0), msg.info);
    try testing.expectEqualSlices(u8, "prio\x00", findAttr(requestAttrs(&req), qdisc.TCA_KIND).?);
}

test "qdisc delete request is only the tcmsg" {
    const q = qdisc.Qdisc{
        .attrs = .{ .link_index = 7, .handle = qdisc.makeHandle(1, 0), .parent = qdisc.HANDLE_ROOT },
        .kind = .{ .htb = .{} },
    };
    var req = nl.NetlinkRequest.init(nl.RTM_DELQDISC, nl.NLM_F_ACK);
    qdisc.buildQdiscDelRequest(&req, &q);
    try testing.expectEqual(@as(u32, @sizeOf(nl.TcMsg)), req.data_len);
    const msg = nl.bytesAsValue(nl.TcMsg, built(&req));
    try testing.expectEqual(@as(i32, 7), msg.ifindex);
    try testing.expectEqual(qdisc.makeHandle(1, 0), msg.handle);
    try testing.expectEqual(qdisc.HANDLE_ROOT, msg.parent);
}

test "kindName for every qdisc kind" {
    const kinds = [_]struct { qdisc.QdiscKind, []const u8 }{
        .{ .{ .pfifo = .{} }, "pfifo" },
        .{ .{ .bfifo = .{} }, "bfifo" },
        .{ .{ .pfifo_fast = .{} }, "pfifo_fast" },
        .{ .{ .prio = .{} }, "prio" },
        .{ .{ .tbf = .{} }, "tbf" },
        .{ .{ .htb = .{} }, "htb" },
        .{ .{ .netem = .{} }, "netem" },
        .{ .ingress, "ingress" },
        .{ .clsact, "clsact" },
        .{ .{ .fq = .{} }, "fq" },
        .{ .{ .fq_codel = .{} }, "fq_codel" },
        .{ .{ .sfq = .{} }, "sfq" },
        .{ .{ .hfsc = .{} }, "hfsc" },
        .{ .{ .generic = qdisc.KindName.init("cake") }, "cake" },
    };
    for (kinds) |entry| {
        const q = qdisc.Qdisc{ .attrs = .{ .parent = qdisc.HANDLE_INGRESS }, .kind = entry[0] };
        try testing.expectEqualStrings(entry[1], q.kindName());
        // The kind attribute is the NUL-terminated name.
        const req = try buildQdisc(&q);
        const kind = findAttr(requestAttrs(&req), qdisc.TCA_KIND).?;
        try testing.expectEqualStrings(entry[1], kind[0 .. kind.len - 1]);
        try testing.expectEqual(@as(u8, 0), kind[kind.len - 1]);
        // And the request decodes to the same kind.
        try testing.expectEqual(std.meta.activeTag(entry[0]), std.meta.activeTag(qdisc.parseQdiscMsg(built(&req)).?.kind));
    }
}

test "pfifo and bfifo send the limit only when set" {
    var q = qdisc.Qdisc{ .kind = .{ .pfifo = .{} } };
    var req = try buildQdisc(&q);
    try testing.expect(requestOptions(&req) == null);
    try testing.expect((try roundTrip(&q)).kind.pfifo.limit == null);

    q.kind = .{ .pfifo = .{ .limit = 0 } };
    req = try buildQdisc(&q);
    try testing.expectEqualSlices(u8, &u32Bytes(0), requestOptions(&req).?);
    try testing.expectEqual(@as(?u32, 0), (try roundTrip(&q)).kind.pfifo.limit);

    q.kind = .{ .bfifo = .{ .limit = max_u32 } };
    req = try buildQdisc(&q);
    try testing.expectEqualSlices(u8, "bfifo\x00", findAttr(requestAttrs(&req), qdisc.TCA_KIND).?);
    try testing.expectEqualSlices(u8, &u32Bytes(max_u32), requestOptions(&req).?);
    try testing.expectEqual(@as(?u32, max_u32), (try roundTrip(&q)).kind.bfifo.limit);
}

test "prio sends the band count and priority map as a bare struct" {
    const q = qdisc.Qdisc{ .kind = .{ .prio = .{} } };
    const req = try buildQdisc(&q);
    const opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 20), opts.len);
    try testing.expectEqualSlices(u8, &u32Bytes(3), opts[0..4]);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1 }, opts[4..20]);

    const custom = qdisc.Qdisc{ .kind = .{ .prio = .{ .bands = 16, .priority_map = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 } } } };
    const parsed = try roundTrip(&custom);
    try testing.expectEqual(custom.kind.prio, parsed.kind.prio);
}

test "pfifo_fast is read only: no options sent, map decoded" {
    const q = qdisc.Qdisc{ .kind = .{ .pfifo_fast = .{ .bands = 3 } } };
    const req = try buildQdisc(&q);
    try testing.expect(requestOptions(&req) == null);

    var b = tcMsgWithKind(2, 0, qdisc.HANDLE_ROOT, 2, "pfifo_fast");
    const map = qdisc.TcPrioQopt{ .bands = 3, .priomap = .{ 1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1 } };
    b.attr(qdisc.TCA_OPTIONS, std.mem.asBytes(&map));
    const parsed = qdisc.parseQdiscMsg(b.bytes()).?;
    try testing.expectEqual(@as(u8, 3), parsed.kind.pfifo_fast.bands);
    try testing.expectEqualSlices(u8, &map.priomap, &parsed.kind.pfifo_fast.priority_map);
    try testing.expectEqual(@as(i32, 2), parsed.attrs.link_index);
    try testing.expectEqual(qdisc.HANDLE_ROOT, parsed.attrs.parent);
    try testing.expectEqual(@as(u32, 2), parsed.attrs.refcnt);
}

test "tbf uses 64-bit attributes only for rates above 32 bits" {
    var q = qdisc.Qdisc{ .kind = .{ .tbf = .{ .rate = max_u32, .limit = 10, .buffer = 20 } } };
    var req = try buildQdisc(&q);
    var opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(opts));
    var parms = nl.bytesAsValue(qdisc.TcTbfQopt, findAttr(opts, qdisc.TCA_TBF_PARMS).?);
    try testing.expectEqual(@as(u32, max_u32), parms.rate.rate);
    try testing.expectEqual(@as(u32, 0), parms.peakrate.rate);
    try testing.expectEqual(q.kind.tbf, (try roundTrip(&q)).kind.tbf);

    // Above 32 bits the struct field saturates and the real rate follows.
    q.kind.tbf.rate = (1 << 32);
    q.kind.tbf.peakrate = (1 << 33) + 5;
    q.kind.tbf.minburst = 1514;
    req = try buildQdisc(&q);
    opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 4), countAttrs(opts));
    parms = nl.bytesAsValue(qdisc.TcTbfQopt, findAttr(opts, qdisc.TCA_TBF_PARMS).?);
    try testing.expectEqual(@as(u32, max_u32), parms.rate.rate);
    try testing.expectEqual(@as(u32, max_u32), parms.peakrate.rate);
    try testing.expectEqual(@as(u32, 10), parms.limit);
    try testing.expectEqual(@as(u32, 20), parms.buffer);
    try testing.expectEqualSlices(u8, &u64Bytes(1 << 32), findAttr(opts, qdisc.TCA_TBF_RATE64).?);
    try testing.expectEqualSlices(u8, &u64Bytes((1 << 33) + 5), findAttr(opts, qdisc.TCA_TBF_PRATE64).?);
    try testing.expectEqualSlices(u8, &u32Bytes(1514), findAttr(opts, qdisc.TCA_TBF_PBURST).?);
    try testing.expectEqual(q.kind.tbf, (try roundTrip(&q)).kind.tbf);

    // A peak rate that fits 32 bits still sends its burst.
    q.kind.tbf = .{ .rate = 1000, .peakrate = 2000, .minburst = 0 };
    req = try buildQdisc(&q);
    opts = requestOptions(&req).?;
    try testing.expect(findAttr(opts, qdisc.TCA_TBF_PRATE64) == null);
    try testing.expectEqualSlices(u8, &u32Bytes(0), findAttr(opts, qdisc.TCA_TBF_PBURST).?);
}

test "tbf peak burst is recovered from its duration" {
    qdisc.setClock(test_clock);
    defer qdisc.resetClock();
    // The kernel reports no TCA_TBF_PBURST, only the time of the bucket:
    // 1540 bytes at 3000000 B/s are 8020.8 ticks, rounded down.
    var parms = qdisc.TcTbfQopt{ .limit = 7, .buffer = 8, .mtu = 8020 };
    parms.rate.rate = 1000000;
    parms.peakrate.rate = 3000000;
    var b = tcMsgWithKind(1, qdisc.makeHandle(1, 0), qdisc.HANDLE_ROOT, 1, "tbf");
    var nested = MsgBuilder{};
    nested.attr(qdisc.TCA_TBF_PARMS, std.mem.asBytes(&parms));
    b.attr(qdisc.TCA_OPTIONS, nested.bytes());
    try testing.expectEqual(@as(u32, 1540), qdisc.parseQdiscMsg(b.bytes()).?.kind.tbf.minburst);
}

test "tbf decoding does not depend on attribute order" {
    var b = tcMsgWithKind(1, qdisc.makeHandle(1, 0), qdisc.HANDLE_ROOT, 1, "tbf");
    var nested = MsgBuilder{};
    nested.attr(qdisc.TCA_TBF_RATE64, &u64Bytes(1 << 40));
    var parms = qdisc.TcTbfQopt{ .limit = 7, .buffer = 8 };
    parms.rate.rate = max_u32;
    nested.attr(qdisc.TCA_TBF_PARMS, std.mem.asBytes(&parms));
    b.attr(qdisc.TCA_OPTIONS, nested.bytes());
    const tbf = qdisc.parseQdiscMsg(b.bytes()).?.kind.tbf;
    try testing.expectEqual(@as(u64, 1 << 40), tbf.rate);
    try testing.expectEqual(@as(u32, 7), tbf.limit);
    try testing.expectEqual(@as(u32, 8), tbf.buffer);
}

test "htb sends its globals and an optional direct queue length" {
    var q = qdisc.Qdisc{ .kind = .{ .htb = .{ .rate2quantum = 5, .defcls = 0x20 } } };
    var req = try buildQdisc(&q);
    var opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(opts));
    const glob = nl.bytesAsValue(qdisc.TcHtbGlob, findAttr(opts, qdisc.TCA_HTB_INIT).?);
    try testing.expectEqual(@as(u32, 3), glob.version);
    try testing.expectEqual(@as(u32, 5), glob.rate2quantum);
    try testing.expectEqual(@as(u32, 0x20), glob.defcls);
    try testing.expectEqual(@as(u32, 0), glob.debug);
    try testing.expectEqual(@as(u32, 0), glob.direct_pkts);
    try testing.expect((try roundTrip(&q)).kind.htb.direct_qlen == null);

    // Zero is a value, not "unset".
    q.kind.htb.direct_qlen = 0;
    req = try buildQdisc(&q);
    opts = requestOptions(&req).?;
    try testing.expectEqualSlices(u8, &u32Bytes(0), findAttr(opts, qdisc.TCA_HTB_DIRECT_QLEN).?);

    q.kind.htb.direct_qlen = 10;
    try testing.expectEqual(q.kind.htb, (try roundTrip(&q)).kind.htb);
}

test "hfsc qdisc sends the default class as a bare u16" {
    const q = qdisc.Qdisc{ .kind = .{ .hfsc = .{ .defcls = 0xBEEF } } };
    const req = try buildQdisc(&q);
    try testing.expectEqualSlices(u8, &nl.uint16Attr(0xBEEF), requestOptions(&req).?);
    try testing.expectEqual(@as(u16, 0xBEEF), (try roundTrip(&q)).kind.hfsc.defcls);
    try testing.expectEqual(@as(u16, 1), (qdisc.Hfsc{}).defcls);
}

test "netem sends the base struct alone when nothing else is set" {
    const q = qdisc.Qdisc{ .kind = .{ .netem = .{ .latency = 100, .limit = 1000, .jitter = 7 } } };
    const req = try buildQdisc(&q);
    const opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 24), opts.len);
    const qopt = nl.bytesAsValue(qdisc.TcNetemQopt, opts);
    try testing.expectEqual(@as(u32, 100), qopt.latency);
    try testing.expectEqual(@as(u32, 1000), qopt.limit);
    try testing.expectEqual(@as(u32, 7), qopt.jitter);
    try testing.expectEqual(q.kind.netem, (try roundTrip(&q)).kind.netem);
}

test "netem appends correlation, corruption, reorder and rate attributes" {
    const netem = qdisc.Netem{
        .latency = 312500,
        .delay_corr = 11,
        .limit = 2048,
        .loss = 22,
        .loss_corr = 33,
        .gap = 3,
        .duplicate = 44,
        .duplicate_corr = 55,
        .jitter = 15625,
        .reorder_prob = 66,
        .reorder_corr = 77,
        .corrupt_prob = 88,
        .corrupt_corr = 99,
        .rate64 = 10 * 1024 * 1024,
    };
    const q = qdisc.Qdisc{ .kind = .{ .netem = netem } };
    const req = try buildQdisc(&q);
    const opts = requestOptions(&req).?;

    const qopt = nl.bytesAsValue(qdisc.TcNetemQopt, opts);
    try testing.expectEqual(qdisc.TcNetemQopt{ .latency = 312500, .limit = 2048, .loss = 22, .gap = 3, .duplicate = 44, .jitter = 15625 }, qopt);

    const nested = opts[24..];
    try testing.expectEqual(@as(usize, 4), countAttrs(nested));
    try testing.expectEqual(
        qdisc.TcNetemCorr{ .delay_corr = 11, .loss_corr = 33, .dup_corr = 55 },
        nl.bytesAsValue(qdisc.TcNetemCorr, findAttr(nested, qdisc.TCA_NETEM_CORR).?),
    );
    try testing.expectEqual(
        qdisc.TcNetemCorrupt{ .probability = 88, .correlation = 99 },
        nl.bytesAsValue(qdisc.TcNetemCorrupt, findAttr(nested, qdisc.TCA_NETEM_CORRUPT).?),
    );
    try testing.expectEqual(
        qdisc.TcNetemReorder{ .probability = 66, .correlation = 77 },
        nl.bytesAsValue(qdisc.TcNetemReorder, findAttr(nested, qdisc.TCA_NETEM_REORDER).?),
    );
    const rate = findAttr(nested, qdisc.TCA_NETEM_RATE).?;
    try testing.expectEqual(@as(usize, 16), rate.len);
    try testing.expectEqual(qdisc.TcNetemRate{ .rate = 10 * 1024 * 1024 }, nl.bytesAsValue(qdisc.TcNetemRate, rate));
    try testing.expect(findAttr(nested, qdisc.TCA_NETEM_RATE64) == null);

    try testing.expectEqual(netem, (try roundTrip(&q)).kind.netem);
}

test "netem optional attributes follow their probabilities" {
    // Correlations without a probability are not sent for corrupt/reorder.
    var q = qdisc.Qdisc{ .kind = .{ .netem = .{ .corrupt_corr = 5, .reorder_corr = 5 } } };
    var req = try buildQdisc(&q);
    try testing.expectEqual(@as(usize, 24), requestOptions(&req).?.len);

    // Any single correlation sends the whole correlation struct.
    q.kind.netem = .{ .loss = 1, .loss_corr = 9 };
    req = try buildQdisc(&q);
    const nested = requestOptions(&req).?[24..];
    try testing.expectEqual(@as(usize, 1), countAttrs(nested));
    try testing.expectEqual(
        qdisc.TcNetemCorr{ .loss_corr = 9 },
        nl.bytesAsValue(qdisc.TcNetemCorr, findAttr(nested, qdisc.TCA_NETEM_CORR).?),
    );
}

test "netem rate above 32 bits saturates the struct and adds the 64-bit attribute" {
    var q = qdisc.Qdisc{ .kind = .{ .netem = .{ .rate64 = (1 << 32) } } };
    var req = try buildQdisc(&q);
    var nested = requestOptions(&req).?[24..];
    try testing.expectEqualSlices(u8, &u64Bytes(1 << 32), findAttr(nested, qdisc.TCA_NETEM_RATE64).?);
    try testing.expectEqual(@as(u32, max_u32), nl.bytesAsValue(qdisc.TcNetemRate, findAttr(nested, qdisc.TCA_NETEM_RATE).?).rate);
    try testing.expectEqual(@as(u64, 1 << 32), (try roundTrip(&q)).kind.netem.rate64);

    // The largest 32-bit rate needs no 64-bit attribute.
    q.kind.netem.rate64 = max_u32;
    req = try buildQdisc(&q);
    nested = requestOptions(&req).?[24..];
    try testing.expect(findAttr(nested, qdisc.TCA_NETEM_RATE64) == null);
    try testing.expectEqual(@as(u64, max_u32), (try roundTrip(&q)).kind.netem.rate64);

    q.kind.netem.rate64 = std.math.maxInt(u64);
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), (try roundTrip(&q)).kind.netem.rate64);
}

test "netem built from human units survives the wire" {
    const nattrs = qdisc.NetemQdiscAttrs{
        .latency = 20000,
        .loss = 23.4,
        .duplicate = 14.3,
        .loss_corr = 8.34,
        .jitter = 1000,
        .delay_corr = 12.3,
        .reorder_prob = 23.4,
        .corrupt_prob = 10.0,
        .corrupt_corr = 10,
        .rate64 = 10 * 1024 * 1024,
    };
    const q = qdisc.Qdisc{
        .attrs = .{ .link_index = 3, .handle = qdisc.makeHandle(2, 0), .parent = qdisc.makeHandle(0xffff, 2) },
        .kind = .{ .netem = qdisc.Netem.fromAttrs(test_clock, nattrs) },
    };
    try testing.expectEqual(@as(u32, 312500), q.kind.netem.latency);
    try testing.expectEqual(@as(u32, 15625), q.kind.netem.jitter);
    try testing.expectEqual(@as(u32, 1000), q.kind.netem.limit);
    try testing.expectEqual(@as(u32, 1), q.kind.netem.gap);

    const parsed = try roundTrip(&q);
    try testing.expectEqual(q.kind.netem, parsed.kind.netem);
    try testing.expectEqual(q.attrs.handle, parsed.attrs.handle);
    try testing.expectEqual(q.attrs.parent, parsed.attrs.parent);
    const human = parsed.kind.netem.toAttrsWithClock(test_clock);
    try testing.expectEqual(@as(u32, 20000), human.latency);
    try testing.expectEqual(@as(u32, 1000), human.jitter);
    try testing.expectApproxEqAbs(@as(f32, 23.4), human.loss, 0.0001);
}

test "ingress requires the ingress parent and sends empty options" {
    var q = qdisc.Qdisc{ .attrs = .{ .link_index = 4, .parent = qdisc.HANDLE_ROOT }, .kind = .ingress };
    var req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, nl.NLM_F_ACK);
    try testing.expectError(error.InvalidQdisc, qdisc.buildQdiscRequest(&req, &q));
    // Nothing was written for the rejected qdisc.
    try testing.expectEqual(@as(u32, 0), req.data_len);

    q.attrs.parent = qdisc.HANDLE_INGRESS;
    req = try buildQdisc(&q);
    try testing.expectEqual(@as(usize, 0), requestOptions(&req).?.len);
    try testing.expect(findAttr(requestAttrs(&req), qdisc.TCA_INGRESS_BLOCK) == null);
    try testing.expect((try roundTrip(&q)).attrs.ingress_block == null);

    q.attrs.ingress_block = 8;
    req = try buildQdisc(&q);
    try testing.expectEqualSlices(u8, &u32Bytes(8), findAttr(requestAttrs(&req), qdisc.TCA_INGRESS_BLOCK).?);
    const parsed = try roundTrip(&q);
    try testing.expect(parsed.kind == .ingress);
    try testing.expectEqual(@as(?u32, 8), parsed.attrs.ingress_block);
    try testing.expectEqual(qdisc.HANDLE_INGRESS, parsed.attrs.parent);
}

test "clsact and generic qdiscs send no options" {
    const clsact = qdisc.Qdisc{ .attrs = .{ .link_index = 4, .handle = qdisc.makeHandle(0xffff, 0), .parent = qdisc.HANDLE_CLSACT }, .kind = .clsact };
    var req = try buildQdisc(&clsact);
    try testing.expectEqual(@as(usize, 1), countAttrs(requestAttrs(&req)));
    try testing.expect((try roundTrip(&clsact)).kind == .clsact);

    const generic = qdisc.Qdisc{ .kind = .{ .generic = qdisc.KindName.init("noqueue") } };
    req = try buildQdisc(&generic);
    try testing.expectEqual(@as(usize, 1), countAttrs(requestAttrs(&req)));
    try testing.expectEqualSlices(u8, "noqueue\x00", findAttr(requestAttrs(&req), qdisc.TCA_KIND).?);
    try testing.expectEqualStrings("noqueue", (try roundTrip(&generic)).kind.generic.get());

    const unnamed = qdisc.Qdisc{ .kind = .{ .generic = .{} } };
    req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, 0);
    try testing.expectError(error.InvalidQdisc, qdisc.buildQdiscRequest(&req, &unnamed));
}

test "KindName truncates to what the kernel accepts" {
    try testing.expectEqualStrings("", (qdisc.KindName{}).get());
    try testing.expectEqualStrings("fq_pie", qdisc.KindName.init("fq_pie").get());
    try testing.expectEqualStrings("0123456789abcde", qdisc.KindName.init("0123456789abcdefgh").get());
}

test "fq with defaults only enables pacing" {
    const q = qdisc.Qdisc{ .kind = .{ .fq = .{} } };
    const req = try buildQdisc(&q);
    const opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(opts));
    try testing.expectEqualSlices(u8, &u32Bytes(1), findAttr(opts, qdisc.TCA_FQ_RATE_ENABLE).?);
    try testing.expectEqual(q.kind.fq, (try roundTrip(&q)).kind.fq);

    // Pacing off is sent explicitly.
    const off = qdisc.Qdisc{ .kind = .{ .fq = .{ .pacing = 0, .flow_packet_limit = 123 } } };
    const off_req = try buildQdisc(&off);
    const off_opts = requestOptions(&off_req).?;
    try testing.expectEqual(@as(usize, 2), countAttrs(off_opts));
    try testing.expectEqualSlices(u8, &u32Bytes(0), findAttr(off_opts, qdisc.TCA_FQ_RATE_ENABLE).?);
    try testing.expectEqualSlices(u8, &u32Bytes(123), findAttr(off_opts, qdisc.TCA_FQ_FLOW_PLIMIT).?);
}

test "fq sends every set field under its own attribute" {
    const fq = qdisc.Fq{
        .packet_limit = 1,
        .flow_packet_limit = 2,
        .quantum = 3,
        .initial_quantum = 4,
        .pacing = 5,
        .flow_default_rate = 6,
        .flow_max_rate = 7,
        .buckets = 8,
        .flow_refill_delay = 9,
        .low_rate_threshold = 10,
        .horizon = 11,
        .horizon_drop_policy = qdisc.HORIZON_DROP_POLICY_CAP,
    };
    const q = qdisc.Qdisc{ .kind = .{ .fq = fq } };
    const req = try buildQdisc(&q);
    const opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 12), countAttrs(opts));
    const expected = [_]struct { u16, u32 }{
        .{ qdisc.TCA_FQ_PLIMIT, 1 },
        .{ qdisc.TCA_FQ_FLOW_PLIMIT, 2 },
        .{ qdisc.TCA_FQ_QUANTUM, 3 },
        .{ qdisc.TCA_FQ_INITIAL_QUANTUM, 4 },
        .{ qdisc.TCA_FQ_RATE_ENABLE, 5 },
        .{ qdisc.TCA_FQ_FLOW_DEFAULT_RATE, 6 },
        .{ qdisc.TCA_FQ_FLOW_MAX_RATE, 7 },
        .{ qdisc.TCA_FQ_BUCKETS_LOG, 8 },
        .{ qdisc.TCA_FQ_FLOW_REFILL_DELAY, 9 },
        .{ qdisc.TCA_FQ_LOW_RATE_THRESHOLD, 10 },
        .{ qdisc.TCA_FQ_HORIZON, 11 },
    };
    for (expected) |e| try testing.expectEqualSlices(u8, &u32Bytes(e[1]), findAttr(opts, e[0]).?);
    // The drop policy is a single byte; "cap" is zero and still sent.
    try testing.expectEqualSlices(u8, &.{0}, findAttr(opts, qdisc.TCA_FQ_HORIZON_DROP).?);
    try testing.expectEqual(fq, (try roundTrip(&q)).kind.fq);

    const drop = qdisc.Qdisc{ .kind = .{ .fq = .{ .horizon_drop_policy = qdisc.HORIZON_DROP_POLICY_DROP } } };
    try testing.expectEqual(qdisc.HORIZON_DROP_POLICY_DROP, (try roundTrip(&drop)).kind.fq.horizon_drop_policy);
}

test "fq_codel always sends ECN and only the set limits" {
    var q = qdisc.Qdisc{ .kind = .{ .fq_codel = .{} } };
    var req = try buildQdisc(&q);
    var opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 1), countAttrs(opts));
    try testing.expectEqualSlices(u8, &u32Bytes(1), findAttr(opts, qdisc.TCA_FQ_CODEL_ECN).?);

    const fq_codel = qdisc.FqCodel{
        .target = 5,
        .limit = 1200,
        .interval = 100000,
        .ecn = 0,
        .flows = 65535,
        .quantum = 9000,
        .ce_threshold = 7,
        .drop_batch_size = 64,
        .memory_limit = 1 << 25,
    };
    q.kind = .{ .fq_codel = fq_codel };
    req = try buildQdisc(&q);
    opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 9), countAttrs(opts));
    const expected = [_]struct { u16, u32 }{
        .{ qdisc.TCA_FQ_CODEL_TARGET, 5 },
        .{ qdisc.TCA_FQ_CODEL_LIMIT, 1200 },
        .{ qdisc.TCA_FQ_CODEL_INTERVAL, 100000 },
        .{ qdisc.TCA_FQ_CODEL_ECN, 0 },
        .{ qdisc.TCA_FQ_CODEL_FLOWS, 65535 },
        .{ qdisc.TCA_FQ_CODEL_QUANTUM, 9000 },
        .{ qdisc.TCA_FQ_CODEL_CE_THRESHOLD, 7 },
        .{ qdisc.TCA_FQ_CODEL_DROP_BATCH_SIZE, 64 },
        .{ qdisc.TCA_FQ_CODEL_MEMORY_LIMIT, 1 << 25 },
    };
    for (expected) |e| try testing.expectEqualSlices(u8, &u32Bytes(e[1]), findAttr(opts, e[0]).?);
    try testing.expectEqual(fq_codel, (try roundTrip(&q)).kind.fq_codel);
}

test "sfq sends the basic option struct and reads the extended one" {
    const sfq = qdisc.Sfq{ .quantum = 1000, .perturb = -11, .limit = 123, .divisor = 4 };
    const q = qdisc.Qdisc{ .kind = .{ .sfq = sfq } };
    const req = try buildQdisc(&q);
    const opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 20), opts.len);
    try testing.expectEqual(
        qdisc.TcSfqQopt{ .quantum = 1000, .perturb_period = -11, .limit = 123, .divisor = 4 },
        nl.bytesAsValue(qdisc.TcSfqQopt, opts),
    );
    try testing.expectEqual(sfq, (try roundTrip(&q)).kind.sfq);

    // The kernel answers with the 72-byte v1 struct.
    var b = tcMsgWithKind(1, qdisc.makeHandle(1, 0), qdisc.HANDLE_ROOT, 1, "sfq");
    const v1 = qdisc.TcSfqQoptV1{
        .v0 = .{ .quantum = 1514, .perturb_period = 10, .limit = 127, .divisor = 1024, .flows = 127 },
        .depth = 127,
        .headdrop = 1,
    };
    b.attr(qdisc.TCA_OPTIONS, std.mem.asBytes(&v1));
    try testing.expectEqual(
        qdisc.Sfq{ .quantum = 1514, .perturb = 10, .limit = 127, .divisor = 1024 },
        qdisc.parseQdiscMsg(b.bytes()).?.kind.sfq,
    );
}

test "a request that would overflow the buffer is rejected" {
    const q = qdisc.Qdisc{ .kind = .{ .fq = .{} } };
    var req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, 0);
    // Room for the tcmsg and the kind, but not for the options.
    req.data_len = @intCast(req.data_buf.len - @sizeOf(nl.TcMsg) - 8 - 4);
    try testing.expectError(error.RequestTooLarge, qdisc.buildQdiscRequest(&req, &q));
    try testing.expect(req.data_len <= req.data_buf.len);

    // Not even room for the kind.
    req.data_len = @intCast(req.data_buf.len - @sizeOf(nl.TcMsg) - 4);
    try testing.expectError(error.RequestTooLarge, qdisc.buildQdiscRequest(&req, &q));

    // An exact fit is fine.
    req.data_len = @intCast(req.data_buf.len - @sizeOf(nl.TcMsg) - 8 - 12);
    try qdisc.buildQdiscRequest(&req, &q);
    try testing.expectEqual(@as(u32, @intCast(req.data_buf.len)), req.data_len);

    const class = qdisc.Class{ .kind = .{ .htb = .{ .rate = 1000, .ceil = 1000 } } };
    var class_req = nl.NetlinkRequest.init(nl.RTM_NEWTCLASS, 0);
    class_req.data_len = 2048;
    try testing.expectError(error.RequestTooLarge, qdisc.buildClassRequest(&class_req, &class));
}

// =============================================================================
// Qdisc decoding
// =============================================================================

test "parseQdiscMsg rejects messages without a header or a kind" {
    try testing.expect(qdisc.parseQdiscMsg(&.{}) == null);
    const short: [19]u8 = @splat(0);
    try testing.expect(qdisc.parseQdiscMsg(&short) == null);
    const header_only: [20]u8 = @splat(0);
    try testing.expect(qdisc.parseQdiscMsg(&header_only) == null);
    try testing.expect(qdisc.parseClassMsg(&short) == null);
    try testing.expect(qdisc.parseClassMsg(&header_only) == null);
}

test "truncated or missing options decode to zero values" {
    const kinds = [_][]const u8{ "pfifo", "bfifo", "pfifo_fast", "prio", "tbf", "htb", "netem", "ingress", "clsact", "fq", "fq_codel", "sfq", "hfsc", "mq" };
    for (kinds) |kind| {
        // No TCA_OPTIONS at all.
        const bare = tcMsgWithKind(1, 0, 0, 0, kind);
        try testing.expectEqualStrings(kind, qdisc.parseQdiscMsg(bare.bytes()).?.kindName());

        // A one-byte payload, too short for any option struct or attribute.
        var b = tcMsgWithKind(1, 0, 0, 0, kind);
        b.attr(qdisc.TCA_OPTIONS, &.{0xff});
        try testing.expectEqualStrings(kind, qdisc.parseQdiscMsg(b.bytes()).?.kindName());

        // Nested attributes with empty payloads.
        var c = tcMsgWithKind(1, 0, 0, 0, kind);
        var nested = MsgBuilder{};
        // Netem expects its base struct before the attributes.
        if (std.mem.eql(u8, kind, "netem")) nested.raw(std.mem.asBytes(&qdisc.TcNetemQopt{}));
        var t: u16 = 1;
        while (t <= 18) : (t += 1) nested.attr(t, &.{});
        c.attr(qdisc.TCA_OPTIONS, nested.bytes());
        try testing.expectEqualStrings(kind, qdisc.parseQdiscMsg(c.bytes()).?.kindName());
    }

    const bare_prio = tcMsgWithKind(1, 0, 0, 0, "prio");
    try testing.expectEqual(qdisc.Prio{ .bands = 0, .priority_map = @splat(0) }, qdisc.parseQdiscMsg(bare_prio.bytes()).?.kind.prio);
    const bare_htb = tcMsgWithKind(1, 0, 0, 0, "htb");
    try testing.expectEqual(qdisc.Htb{ .version = 0, .rate2quantum = 0 }, qdisc.parseQdiscMsg(bare_htb.bytes()).?.kind.htb);
    const bare_fq = tcMsgWithKind(1, 0, 0, 0, "fq");
    try testing.expectEqual(@as(u32, 0), qdisc.parseQdiscMsg(bare_fq.bytes()).?.kind.fq.pacing);
    try testing.expectEqual(qdisc.HORIZON_DROP_POLICY_DEFAULT, qdisc.parseQdiscMsg(bare_fq.bytes()).?.kind.fq.horizon_drop_policy);
    const bare_fq_codel = tcMsgWithKind(1, 0, 0, 0, "fq_codel");
    try testing.expectEqual(@as(u32, 0), qdisc.parseQdiscMsg(bare_fq_codel.bytes()).?.kind.fq_codel.ecn);
}

test "unknown qdisc kinds decode as generic" {
    var b = tcMsgWithKind(9, qdisc.makeHandle(0x8002, 0), qdisc.HANDLE_ROOT, 1, "cake");
    b.attr(qdisc.TCA_OPTIONS, &.{ 1, 2, 3, 4 });
    const parsed = qdisc.parseQdiscMsg(b.bytes()).?;
    try testing.expect(parsed.kind == .generic);
    try testing.expectEqualStrings("cake", parsed.kindName());
    try testing.expectEqual(@as(i32, 9), parsed.attrs.link_index);
    try testing.expectEqual(qdisc.makeHandle(0x8002, 0), parsed.attrs.handle);
    try testing.expect(parsed.attrs.statistics == null);

    // "generic" itself is not a kernel kind and must not hit the union tag.
    const odd = tcMsgWithKind(1, 0, 0, 0, "generic");
    try testing.expectEqualStrings("generic", qdisc.parseQdiscMsg(odd.bytes()).?.kind.generic.get());

    // A kind attribute without terminator is taken whole.
    var raw = MsgBuilder{};
    raw.raw(std.mem.asBytes(&nl.TcMsg{}));
    raw.attr(qdisc.TCA_KIND, "htb");
    try testing.expect(qdisc.parseQdiscMsg(raw.bytes()).?.kind == .htb);
}

test "statistics: TCA_STATS2 members are decoded" {
    var b = tcMsgWithKind(1, 0, qdisc.HANDLE_ROOT, 1, "ingress");
    var nested = MsgBuilder{};
    nested.attr(qdisc.TCA_STATS_BASIC, std.mem.asBytes(&qdisc.GnetStatsBasic{ .bytes = 1 << 40, .packets = 77 }));
    nested.attr(qdisc.TCA_STATS_QUEUE, std.mem.asBytes(&qdisc.GnetStatsQueue{ .qlen = 1, .backlog = 2, .drops = 3, .requeues = 4, .overlimits = 5 }));
    nested.attr(qdisc.TCA_STATS_RATE_EST, std.mem.asBytes(&qdisc.GnetStatsRateEst{ .bps = 6, .pps = 7 }));
    nested.attr(qdisc.TCA_STATS_BASIC_HW, std.mem.asBytes(&qdisc.GnetStatsBasic{ .bytes = 8, .packets = 9 }));
    nested.attr(qdisc.TCA_STATS_PKT64, &u64Bytes(77));
    b.attr(qdisc.TCA_STATS2, nested.bytes());

    const stats = qdisc.parseQdiscMsg(b.bytes()).?.attrs.statistics.?;
    try testing.expectEqual(qdisc.Statistics{
        .basic = .{ .bytes = 1 << 40, .packets = 77 },
        .queue = .{ .qlen = 1, .backlog = 2, .drops = 3, .requeues = 4, .overlimits = 5 },
        .rate_est = .{ .bps = 6, .pps = 7 },
        .basic_hw = .{ .bytes = 8, .packets = 9 },
    }, stats);
}

test "statistics: legacy TCA_STATS is used alone and ignored next to TCA_STATS2" {
    const legacy = qdisc.TcStats{ .bytes = 1000, .packets = 10, .drops = 1, .overlimits = 2, .bps = 3, .pps = 4, .qlen = 5, .backlog = 6 };
    const from_legacy = qdisc.Statistics{
        .basic = .{ .bytes = 1000, .packets = 10 },
        .queue = .{ .qlen = 5, .backlog = 6, .drops = 1, .overlimits = 2 },
        .rate_est = .{ .bps = 3, .pps = 4 },
    };

    var b = tcMsgWithKind(1, 0, qdisc.HANDLE_ROOT, 1, "htb");
    b.attr(qdisc.TCA_STATS, std.mem.asBytes(&legacy));
    try testing.expectEqual(from_legacy, qdisc.parseQdiscMsg(b.bytes()).?.attrs.statistics.?);

    // Without the struct's trailing padding (36 bytes) it still decodes.
    var unpadded = tcMsgWithKind(1, 0, qdisc.HANDLE_ROOT, 1, "htb");
    unpadded.attr(qdisc.TCA_STATS, std.mem.asBytes(&legacy)[0..36]);
    try testing.expectEqual(from_legacy, qdisc.parseQdiscMsg(unpadded.bytes()).?.attrs.statistics.?);

    // Too short: no statistics rather than garbage.
    var short = tcMsgWithKind(1, 0, qdisc.HANDLE_ROOT, 1, "htb");
    short.attr(qdisc.TCA_STATS, std.mem.asBytes(&legacy)[0..35]);
    try testing.expect(qdisc.parseQdiscMsg(short.bytes()).?.attrs.statistics == null);

    // The kernel sends both, legacy last; the richer one wins.
    var both = tcMsgWithKind(1, 0, qdisc.HANDLE_ROOT, 1, "htb");
    var nested = MsgBuilder{};
    nested.attr(qdisc.TCA_STATS_QUEUE, std.mem.asBytes(&qdisc.GnetStatsQueue{ .requeues = 42 }));
    both.attr(qdisc.TCA_STATS2, nested.bytes());
    both.attr(qdisc.TCA_STATS, std.mem.asBytes(&legacy));
    const stats = qdisc.parseQdiscMsg(both.bytes()).?.attrs.statistics.?;
    try testing.expectEqual(@as(u32, 42), stats.queue.requeues);
    try testing.expectEqual(@as(u64, 0), stats.basic.bytes);
}

test "statistics: short members are skipped, unpadded basic is accepted" {
    var nested = MsgBuilder{};
    const basic = qdisc.GnetStatsBasic{ .bytes = 5, .packets = 6 };
    nested.attr(qdisc.TCA_STATS_BASIC, std.mem.asBytes(&basic)[0..12]);
    nested.attr(qdisc.TCA_STATS_BASIC_HW, std.mem.asBytes(&basic)[0..11]);
    nested.attr(qdisc.TCA_STATS_QUEUE, std.mem.asBytes(&qdisc.GnetStatsQueue{ .qlen = 9 })[0..19]);
    nested.attr(qdisc.TCA_STATS_RATE_EST, &.{ 1, 2, 3 });
    const stats = qdisc.parseTcStats2(nested.bytes());
    try testing.expectEqual(qdisc.Statistics{ .basic = .{ .bytes = 5, .packets = 6 } }, stats);
    try testing.expectEqual(qdisc.Statistics{}, qdisc.parseTcStats2(&.{}));
    try testing.expect(qdisc.parseTcStats(&.{}) == null);
}

// =============================================================================
// Classes
// =============================================================================

test "newHtbClass converts bits to bytes and sizes to ticks" {
    qdisc.setClock(test_clock);
    defer qdisc.resetClock();

    const attrs = qdisc.ClassAttrs{ .link_index = 3, .parent = qdisc.makeHandle(0xffff, 0), .handle = qdisc.makeHandle(0xffff, 2) };
    const class = qdisc.newHtbClass(attrs, .{ .rate = 1234000, .cbuffer = 1690, .prio = 2, .quantum = 1000 });
    try testing.expectEqual(attrs, class.attrs);
    try testing.expectEqualStrings("htb", class.kindName());
    const htb = class.kind.htb;
    try testing.expectEqual(@as(u64, 154250), htb.rate);
    // The ceiling defaults to the rate.
    try testing.expectEqual(@as(u64, 154250), htb.ceil);
    // Default buffer: rate / HZ + MTU = 1600 bytes.
    try testing.expectEqual(@as(u32, 162075), htb.buffer);
    // 1690 bytes take 171191.2 ticks.
    try testing.expectEqual(@as(u32, 171192), htb.cbuffer);
    try testing.expectEqual(@as(u32, 2), htb.prio);
    try testing.expectEqual(@as(u32, 1000), htb.quantum);
    try testing.expectEqual(@as(u32, 0), htb.level);

    // The level given in the attributes is read only and not copied.
    const big = qdisc.HtbClass.fromAttrs(test_clock, .{ .rate = (1 << 35) + 80, .ceil = (1 << 35) + 160, .level = 5 });
    try testing.expectEqual(@as(u64, (1 << 32) + 10), big.rate);
    try testing.expectEqual(@as(u64, (1 << 32) + 20), big.ceil);
    try testing.expectEqual(@as(u32, 0), big.level);

    // A HZ of 100 gives room for a tick's worth of data on top of the MTU.
    const slow = qdisc.HtbClass.fromAttrs(.{ .tick_in_usec = 1, .clock_factor = 1, .hz = 100 }, .{ .rate = 8000000 });
    // 1000000 B/s / 100 + 1600 = 11600 bytes = 11600 us = 11600 ticks.
    try testing.expectEqual(@as(u32, 11600), slow.buffer);
}

test "htb class request carries parameters and both rate tables" {
    qdisc.setClock(test_clock);
    defer qdisc.resetClock();

    const class = qdisc.newHtbClass(
        .{ .link_index = 3, .parent = qdisc.makeHandle(0xffff, 0), .handle = qdisc.makeHandle(0xffff, 2) },
        .{ .rate = 1234000, .ceil = 2468000, .cbuffer = 1690, .prio = 2, .quantum = 1000 },
    );
    const req = try buildClass(&class);
    try testing.expectEqual(nl.RTM_NEWTCLASS, req.hdr.type_);

    const msg = nl.bytesAsValue(nl.TcMsg, built(&req));
    try testing.expectEqual(@as(i32, 3), msg.ifindex);
    try testing.expectEqual(@as(u32, 0xFFFF0002), msg.handle);
    try testing.expectEqual(@as(u32, 0xFFFF0000), msg.parent);
    try testing.expectEqual(@as(u32, 0), msg.info);
    try testing.expectEqualSlices(u8, "htb\x00", findAttr(requestAttrs(&req), qdisc.TCA_KIND).?);

    const opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 3), countAttrs(opts));
    const parms = nl.bytesAsValue(qdisc.TcHtbOpt, findAttr(opts, qdisc.TCA_HTB_PARMS).?);
    try testing.expectEqual(@as(u32, 154250), parms.rate.rate);
    try testing.expectEqual(@as(u32, 308500), parms.ceil.rate);
    try testing.expectEqual(@as(u8, 3), parms.rate.cell_log);
    try testing.expectEqual(@as(i16, -1), parms.rate.cell_align);
    try testing.expectEqual(qdisc.LINKLAYER_ETHERNET, parms.rate.linklayer);
    try testing.expectEqual(@as(u8, 3), parms.ceil.cell_log);
    try testing.expectEqual(@as(i16, -1), parms.ceil.cell_align);
    try testing.expectEqual(class.kind.htb.buffer, parms.buffer);
    try testing.expectEqual(class.kind.htb.cbuffer, parms.cbuffer);
    try testing.expectEqual(@as(u32, 1000), parms.quantum);
    try testing.expectEqual(@as(u32, 2), parms.prio);

    const rtab = findAttr(opts, qdisc.TCA_HTB_RTAB).?;
    const ctab = findAttr(opts, qdisc.TCA_HTB_CTAB).?;
    try testing.expectEqual(@as(usize, 1024), rtab.len);
    try testing.expectEqual(@as(usize, 1024), ctab.len);
    try testing.expectEqualSlices(u8, &u32Bytes(811), rtab[0..4]);
    try testing.expectEqualSlices(u8, &u32Bytes(207456), rtab[1020..1024]);
    // Twice the rate: 8 bytes take 405.2 ticks.
    try testing.expectEqualSlices(u8, &u32Bytes(406), ctab[0..4]);

    const parsed = qdisc.parseClassMsg(built(&req)).?;
    try testing.expectEqual(class.kind.htb, parsed.kind.htb);
    try testing.expectEqual(class.attrs.handle, parsed.attrs.handle);
    try testing.expectEqual(class.attrs.parent, parsed.attrs.parent);
    try testing.expectEqual(@as(i32, 3), parsed.attrs.link_index);
}

test "htb class rates above 32 bits use the 64-bit attributes" {
    qdisc.setClock(test_clock);
    defer qdisc.resetClock();

    var class = qdisc.Class{ .kind = .{ .htb = .{ .rate = (1 << 32) + 10, .ceil = (1 << 32) + 20, .buffer = 5, .cbuffer = 6 } } };
    var req = try buildClass(&class);
    var opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 5), countAttrs(opts));
    const parms = nl.bytesAsValue(qdisc.TcHtbOpt, findAttr(opts, qdisc.TCA_HTB_PARMS).?);
    try testing.expectEqual(@as(u32, max_u32), parms.rate.rate);
    try testing.expectEqual(@as(u32, max_u32), parms.ceil.rate);
    try testing.expectEqualSlices(u8, &u64Bytes((1 << 32) + 10), findAttr(opts, qdisc.TCA_HTB_RATE64).?);
    try testing.expectEqualSlices(u8, &u64Bytes((1 << 32) + 20), findAttr(opts, qdisc.TCA_HTB_CEIL64).?);
    try testing.expectEqual(class.kind.htb, qdisc.parseClassMsg(built(&req)).?.kind.htb);

    // Only the ceiling is large.
    class.kind.htb.rate = max_u32;
    req = try buildClass(&class);
    opts = requestOptions(&req).?;
    try testing.expect(findAttr(opts, qdisc.TCA_HTB_RATE64) == null);
    try testing.expect(findAttr(opts, qdisc.TCA_HTB_CEIL64) != null);
    try testing.expectEqual(class.kind.htb, qdisc.parseClassMsg(built(&req)).?.kind.htb);
}

test "hfsc class sends three curves with slopes in bytes" {
    var hfsc = qdisc.HfscClass{};
    hfsc.setSC(5000000, 100, 1000000);
    hfsc.setUL(6000000, 50, 2000000);
    try testing.expectEqual(hfsc.rsc, hfsc.fsc);
    try testing.expectEqual(@as(u32, 5000000), hfsc.rsc.burst());
    try testing.expectEqual(@as(u32, 100), hfsc.rsc.delay());
    try testing.expectEqual(@as(u32, 1000000), hfsc.rsc.rate());

    const class = qdisc.Class{
        .attrs = .{ .link_index = 2, .parent = qdisc.makeHandle(1, 0), .handle = qdisc.makeHandle(1, 2) },
        .kind = .{ .hfsc = hfsc },
    };
    const req = try buildClass(&class);
    try testing.expectEqualSlices(u8, "hfsc\x00", findAttr(requestAttrs(&req), qdisc.TCA_KIND).?);
    const opts = requestOptions(&req).?;
    try testing.expectEqual(@as(usize, 3), countAttrs(opts));
    try testing.expectEqual(
        qdisc.TcServiceCurve{ .m1 = 625000, .d = 100, .m2 = 125000 },
        nl.bytesAsValue(qdisc.TcServiceCurve, findAttr(opts, qdisc.TCA_HFSC_RSC).?),
    );
    try testing.expectEqual(
        qdisc.TcServiceCurve{ .m1 = 625000, .d = 100, .m2 = 125000 },
        nl.bytesAsValue(qdisc.TcServiceCurve, findAttr(opts, qdisc.TCA_HFSC_FSC).?),
    );
    try testing.expectEqual(
        qdisc.TcServiceCurve{ .m1 = 750000, .d = 50, .m2 = 250000 },
        nl.bytesAsValue(qdisc.TcServiceCurve, findAttr(opts, qdisc.TCA_HFSC_USC).?),
    );
    try testing.expectEqual(hfsc, qdisc.parseClassMsg(built(&req)).?.kind.hfsc);

    // Unset curves are sent as zeros.
    var ls_only = qdisc.HfscClass{};
    ls_only.setLS(5000000, 10, 5000000);
    try testing.expectEqual(qdisc.ServiceCurve{}, ls_only.rsc);
    const ls_req = try buildClass(&.{ .kind = .{ .hfsc = ls_only } });
    const ls_opts = requestOptions(&ls_req).?;
    try testing.expectEqual(qdisc.TcServiceCurve{}, nl.bytesAsValue(qdisc.TcServiceCurve, findAttr(ls_opts, qdisc.TCA_HFSC_RSC).?));
    try testing.expectEqual(qdisc.TcServiceCurve{}, nl.bytesAsValue(qdisc.TcServiceCurve, findAttr(ls_opts, qdisc.TCA_HFSC_USC).?));

    // Slopes the kernel reports near the top of the range saturate.
    var b = tcMsgWithKind(1, 0, 0, 0, "hfsc");
    var nested = MsgBuilder{};
    nested.attr(qdisc.TCA_HFSC_FSC, std.mem.asBytes(&qdisc.TcServiceCurve{ .m1 = max_u32, .d = 1, .m2 = 2 }));
    b.attr(qdisc.TCA_OPTIONS, nested.bytes());
    try testing.expectEqual(
        qdisc.ServiceCurve{ .m1 = max_u32, .d = 1, .m2 = 16 },
        qdisc.parseClassMsg(b.bytes()).?.kind.hfsc.fsc,
    );
}

test "class delete request, generic classes and leaf handle" {
    const class = qdisc.Class{
        .attrs = .{ .link_index = 7, .handle = qdisc.makeHandle(1, 5), .parent = qdisc.makeHandle(1, 0) },
        .kind = .{ .htb = .{} },
    };
    var del = nl.NetlinkRequest.init(nl.RTM_DELTCLASS, nl.NLM_F_ACK);
    qdisc.buildClassDelRequest(&del, &class);
    try testing.expectEqual(@as(u32, @sizeOf(nl.TcMsg)), del.data_len);
    const msg = nl.bytesAsValue(nl.TcMsg, built(&del));
    try testing.expectEqual(@as(i32, 7), msg.ifindex);
    try testing.expectEqual(qdisc.makeHandle(1, 5), msg.handle);
    try testing.expectEqual(qdisc.makeHandle(1, 0), msg.parent);

    // Unknown kinds are sent with empty options, as upstream does.
    const generic = qdisc.Class{ .kind = .{ .generic = qdisc.KindName.init("drr") } };
    const req = try buildClass(&generic);
    try testing.expectEqual(@as(usize, 0), requestOptions(&req).?.len);
    try testing.expectEqualStrings("drr", qdisc.parseClassMsg(built(&req)).?.kindName());
    var bad = nl.NetlinkRequest.init(nl.RTM_NEWTCLASS, 0);
    try testing.expectError(error.InvalidClass, qdisc.buildClassRequest(&bad, &.{ .kind = .{ .generic = .{} } }));

    // tcm_info of a class is the handle of its leaf qdisc.
    var b = tcMsgWithKind(4, qdisc.makeHandle(0xffff, 2), qdisc.makeHandle(0xffff, 0), qdisc.makeHandle(2, 0), "htb");
    b.attr(qdisc.TCA_STATS, std.mem.asBytes(&qdisc.TcStats{}));
    const parsed = qdisc.parseClassMsg(b.bytes()).?;
    try testing.expectEqual(qdisc.makeHandle(2, 0), parsed.attrs.leaf);
    try testing.expectEqual(@as(i32, 4), parsed.attrs.link_index);
    try testing.expectEqual(qdisc.Statistics{}, parsed.attrs.statistics.?);
    try testing.expectEqual(qdisc.HtbClass{}, parsed.kind.htb);
}

// =============================================================================
// Integration tests (need root)
// =============================================================================

const ENOENT = 2;
const EOPNOTSUPP = 95;

const TestLink = struct {
    sock: nl.NetlinkSocket,
    index: i32,

    // Create a dummy link, bring it up and open a socket to configure it.
    fn init(name: []const u8) !TestLink {
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
        errdefer sock.close();

        var link_attrs = types.LinkAttrs{};
        link_attrs.setName(name);
        link_attrs.link_type = .dummy;
        try link.linkAdd(&sock, &link_attrs);
        const created = try link.linkByName(&sock, name);
        errdefer link.linkDel(&sock, created.index) catch {};
        try link.linkSetUp(&sock, created.index);

        return .{ .sock = sock, .index = created.index };
    }

    fn deinit(self: *TestLink) void {
        link.linkDel(&self.sock, self.index) catch {};
        self.sock.close();
    }

    fn attrs(self: *const TestLink, handle: u32, parent: u32) qdisc.QdiscAttrs {
        return .{ .link_index = self.index, .handle = handle, .parent = parent };
    }

    // Add a qdisc; skip the test if the kernel lacks its module.
    fn add(self: *TestLink, q: *const qdisc.Qdisc) !void {
        qdisc.qdiscAdd(&self.sock, q) catch |err| {
            if (err == error.NetlinkError and (self.sock.last_errno == ENOENT or self.sock.last_errno == EOPNOTSUPP)) {
                return error.SkipZigTest;
            }
            return err;
        };
    }

    // The link's qdiscs without the default one the kernel puts back when a
    // custom root qdisc is deleted.
    fn qdiscs(self: *TestLink) ![]qdisc.Qdisc {
        const all = try qdisc.qdiscList(&self.sock, self.index, testing.allocator);
        defer testing.allocator.free(all);
        var kept: std.ArrayList(qdisc.Qdisc) = .empty;
        errdefer kept.deinit(testing.allocator);
        for (all) |q| {
            if (q.attrs.handle == qdisc.HANDLE_NONE and q.attrs.parent == qdisc.HANDLE_ROOT) continue;
            try kept.append(testing.allocator, q);
        }
        return kept.toOwnedSlice(testing.allocator);
    }

    fn expectQdiscCount(self: *TestLink, expected: usize) !void {
        const list = try self.qdiscs();
        defer testing.allocator.free(list);
        try testing.expectEqual(expected, list.len);
    }

    // The single qdisc on the link.
    fn onlyQdisc(self: *TestLink) !qdisc.Qdisc {
        const list = try self.qdiscs();
        defer testing.allocator.free(list);
        try testing.expectEqual(@as(usize, 1), list.len);
        return list[0];
    }

    // The link's classes below `parent`, each handle once.
    fn classes(self: *TestLink, parent: u32) ![]qdisc.Class {
        const all = try qdisc.classList(&self.sock, self.index, parent, testing.allocator);
        defer testing.allocator.free(all);
        var kept: std.ArrayList(qdisc.Class) = .empty;
        errdefer kept.deinit(testing.allocator);
        for (all, 0..) |c, i| {
            const repeated = for (all[i + 1 ..]) |later| {
                if (later.attrs.handle == c.attrs.handle) break true;
            } else false;
            if (!repeated) try kept.append(testing.allocator, c);
        }
        return kept.toOwnedSlice(testing.allocator);
    }

    fn expectClassCount(self: *TestLink, parent: u32, expected: usize) !void {
        const list = try self.classes(parent);
        defer testing.allocator.free(list);
        try testing.expectEqual(expected, list.len);
    }
};

const root_handle = qdisc.makeHandle(1, 0);

test "tbf add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_tbf0");
    defer env.deinit();

    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .tbf = .{ .rate = 131072, .limit = 1220703, .buffer = 16793 } },
    };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .tbf);
    try testing.expectEqual(q.kind.tbf.rate, got.kind.tbf.rate);
    try testing.expectEqual(q.kind.tbf.limit, got.kind.tbf.limit);
    try testing.expectEqual(q.kind.tbf.buffer, got.kind.tbf.buffer);
    try testing.expectEqual(root_handle, got.attrs.handle);
    try testing.expectEqual(qdisc.HANDLE_ROOT, got.attrs.parent);
    try testing.expectEqual(env.index, got.attrs.link_index);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "tbf with a peak rate can be listed and added again (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_tbfpk");
    defer env.deinit();

    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .tbf = .{ .rate = 1000000, .limit = 100000, .buffer = qdisc.xmitTime(1000000, 10000), .peakrate = 3000000, .minburst = 1540 } },
    };
    try env.add(&q);
    const got = try env.onlyQdisc();
    try testing.expectEqual(q.kind.tbf, got.kind.tbf);

    try qdisc.qdiscDel(&env.sock, &q);
    try qdisc.qdiscAdd(&env.sock, &got);
    try testing.expectEqual(q.kind.tbf, (try env.onlyQdisc()).kind.tbf);
}

test "tbf with a 64-bit rate (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_tbf64");
    defer env.deinit();

    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .tbf = .{ .rate = (1 << 33) + 7, .limit = 1220703, .buffer = 16793 } },
    };
    try env.add(&q);
    const got = try env.onlyQdisc();
    try testing.expectEqual(q.kind.tbf.rate, got.kind.tbf.rate);
    try qdisc.qdiscDel(&env.sock, &q);
}

test "htb add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_htb0");
    defer env.deinit();

    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .htb = .{ .rate2quantum = 5, .direct_qlen = 10 } },
    };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .htb);
    try testing.expectEqual(q.kind.htb.defcls, got.kind.htb.defcls);
    try testing.expectEqual(q.kind.htb.rate2quantum, got.kind.htb.rate2quantum);
    try testing.expectEqual(q.kind.htb.debug, got.kind.htb.debug);
    try testing.expectEqual(@as(?u32, 10), got.kind.htb.direct_qlen);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "sfq add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_sfq0");
    defer env.deinit();

    // Kernels raise a quantum below 256 bytes to 256, so stay above that.
    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .sfq = .{ .quantum = 1000, .perturb = 11, .limit = 123, .divisor = 4 } },
    };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .sfq);
    try testing.expectEqual(q.kind.sfq, got.kind.sfq);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "prio add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_prio0");
    defer env.deinit();

    const q = qdisc.Qdisc{ .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT), .kind = .{ .prio = .{} } };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .prio);
    try testing.expectEqual(q.kind.prio, got.kind.prio);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "pfifo and bfifo add, change and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_fifo0");
    defer env.deinit();

    var q = qdisc.Qdisc{ .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT), .kind = .{ .pfifo = .{ .limit = 321 } } };
    try env.add(&q);
    var got = try env.onlyQdisc();
    try testing.expect(got.kind == .pfifo);
    try testing.expectEqual(@as(?u32, 321), got.kind.pfifo.limit);

    q.kind.pfifo.limit = 99;
    try qdisc.qdiscChange(&env.sock, &q);
    got = try env.onlyQdisc();
    try testing.expectEqual(@as(?u32, 99), got.kind.pfifo.limit);
    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);

    q.kind = .{ .bfifo = .{ .limit = 64000 } };
    try env.add(&q);
    got = try env.onlyQdisc();
    try testing.expect(got.kind == .bfifo);
    try testing.expectEqual(@as(?u32, 64000), got.kind.bfifo.limit);
    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "tbf add, htb replace, delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_repl0");
    defer env.deinit();

    const tbf = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .tbf = .{ .rate = 131072, .limit = 1220703, .buffer = 16793 } },
    };
    try env.add(&tbf);
    var got = try env.onlyQdisc();
    try testing.expect(got.kind == .tbf);
    try testing.expectEqual(tbf.kind.tbf.rate, got.kind.tbf.rate);

    // To replace, the handle must differ from the running qdisc's.
    const htb = qdisc.Qdisc{
        .attrs = env.attrs(qdisc.makeHandle(2, 0), qdisc.HANDLE_ROOT),
        .kind = .{ .htb = .{ .rate2quantum = 5 } },
    };
    qdisc.qdiscReplace(&env.sock, &htb) catch |err| {
        if (env.sock.last_errno == ENOENT) return error.SkipZigTest;
        return err;
    };
    got = try env.onlyQdisc();
    try testing.expect(got.kind == .htb);
    try testing.expectEqual(qdisc.makeHandle(2, 0), got.attrs.handle);
    try testing.expectEqual(@as(u32, 5), got.kind.htb.rate2quantum);
    try testing.expectEqual(@as(u32, 0), got.kind.htb.defcls);

    try qdisc.qdiscDel(&env.sock, &htb);
    try env.expectQdiscCount(0);
}

test "tbf add, change, delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_chg0");
    defer env.deinit();

    var q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .tbf = .{ .rate = 131072, .limit = 1220703, .buffer = 16793 } },
    };
    try env.add(&q);
    var got = try env.onlyQdisc();
    try testing.expectEqual(@as(u64, 131072), got.kind.tbf.rate);

    // To change, the handle must stay the same.
    q.kind.tbf.rate = 23456;
    try qdisc.qdiscChange(&env.sock, &q);
    got = try env.onlyQdisc();
    try testing.expect(got.kind == .tbf);
    try testing.expectEqual(@as(u64, 23456), got.kind.tbf.rate);
    try testing.expectEqual(q.kind.tbf.limit, got.kind.tbf.limit);
    try testing.expectEqual(q.kind.tbf.buffer, got.kind.tbf.buffer);

    // Changing a qdisc that is not there fails.
    var missing = q;
    missing.attrs.handle = qdisc.makeHandle(5, 0);
    try testing.expectError(error.NetlinkError, qdisc.qdiscChange(&env.sock, &missing));

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
    try testing.expectError(error.NetlinkError, qdisc.qdiscDel(&env.sock, &q));
}

test "fq add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_fq0");
    defer env.deinit();

    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .fq = .{ .flow_packet_limit = 123, .pacing = 0 } },
    };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .fq);
    try testing.expectEqual(@as(u32, 123), got.kind.fq.flow_packet_limit);
    try testing.expectEqual(@as(u32, 0), got.kind.fq.pacing);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "fq horizon (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_fqh0");
    defer env.deinit();

    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .fq = .{ .pacing = 0, .horizon = 1000, .horizon_drop_policy = qdisc.HORIZON_DROP_POLICY_CAP } },
    };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .fq);
    try testing.expectEqual(@as(u32, 1000), got.kind.fq.horizon);
    try testing.expectEqual(qdisc.HORIZON_DROP_POLICY_CAP, got.kind.fq.horizon_drop_policy);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "fq_codel add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_fqc0");
    defer env.deinit();

    const q = qdisc.Qdisc{
        .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT),
        .kind = .{ .fq_codel = .{ .ecn = 1, .quantum = 9000 } },
    };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .fq_codel);
    try testing.expectEqual(@as(u32, 9000), got.kind.fq_codel.quantum);
    try testing.expectEqual(@as(u32, 1), got.kind.fq_codel.ecn);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "ingress add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_ing0");
    defer env.deinit();

    var q = qdisc.Qdisc{ .attrs = env.attrs(qdisc.HANDLE_NONE, qdisc.HANDLE_INGRESS), .kind = .ingress };
    q.attrs.ingress_block = 8;
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .ingress);
    try testing.expectEqual(@as(?u32, 8), got.attrs.ingress_block);
    const stats = got.attrs.statistics orelse return error.TestExpectedStatistics;
    try testing.expectEqual(@as(u64, 0), stats.basic.bytes);
    try testing.expectEqual(@as(u32, 0), stats.basic.packets);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "clsact add and delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_cls0");
    defer env.deinit();

    const q = qdisc.Qdisc{ .attrs = env.attrs(qdisc.makeHandle(0xffff, 0), qdisc.HANDLE_CLSACT), .kind = .clsact };
    try env.add(&q);

    const got = try env.onlyQdisc();
    try testing.expect(got.kind == .clsact);
    try testing.expectEqual(qdisc.makeHandle(0xffff, 0), got.attrs.handle);
    try testing.expectEqual(qdisc.HANDLE_CLSACT, got.attrs.parent);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

const netem_test_attrs = qdisc.NetemQdiscAttrs{
    .latency = 20000,
    .loss = 23.4,
    .duplicate = 14.3,
    .loss_corr = 8.34,
    .jitter = 1000,
    .delay_corr = 12.3,
    .reorder_prob = 23.4,
    .corrupt_prob = 10.0,
    .corrupt_corr = 10,
    .rate64 = 10 * 1024 * 1024,
};

fn expectNetemEqual(want: qdisc.Netem, got: qdisc.Netem) !void {
    try testing.expectEqual(want.loss, got.loss);
    try testing.expectEqual(want.latency, got.latency);
    try testing.expectEqual(want.corrupt_prob, got.corrupt_prob);
    try testing.expectEqual(want.corrupt_corr, got.corrupt_corr);
    try testing.expectEqual(want.jitter, got.jitter);
    try testing.expectEqual(want.loss_corr, got.loss_corr);
    try testing.expectEqual(want.duplicate_corr, got.duplicate_corr);
    try testing.expectEqual(want.reorder_prob, got.reorder_prob);
    try testing.expectEqual(want.rate64, got.rate64);
}

test "what a change request leaves alone (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_change");
    defer env.deinit();

    // A netem rate that is not sent stays as it was.
    var q = qdisc.newNetem(env.attrs(root_handle, qdisc.HANDLE_ROOT), .{ .jitter = 5000, .rate64 = 1000000 });
    try env.add(&q);
    try testing.expectEqual(@as(u32, 5000), (try env.onlyQdisc()).kind.netem.toAttrs().jitter);
    q.kind.netem.rate64 = 0;
    try qdisc.qdiscChange(&env.sock, &q);
    try testing.expectEqual(@as(u64, 1000000), (try env.onlyQdisc()).kind.netem.rate64);
    try qdisc.qdiscDel(&env.sock, &q);

    // The number of fq_codel flows cannot be changed, not even to itself.
    q.kind = .{ .fq_codel = .{} };
    try env.add(&q);
    var listed = try env.onlyQdisc();
    try testing.expect(listed.kind.fq_codel.flows > 0);
    try testing.expectError(error.NetlinkError, qdisc.qdiscChange(&env.sock, &listed));
    listed.kind.fq_codel.flows = 0;
    listed.kind.fq_codel.limit = 500;
    try qdisc.qdiscChange(&env.sock, &listed);
    try testing.expectEqual(@as(u32, 500), (try env.onlyQdisc()).kind.fq_codel.limit);
}

test "netem as root qdisc, with a 64-bit rate change (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_netem0");
    defer env.deinit();

    var q = qdisc.newNetem(env.attrs(root_handle, qdisc.HANDLE_ROOT), netem_test_attrs);
    try env.add(&q);
    var got = try env.onlyQdisc();
    try testing.expect(got.kind == .netem);
    try expectNetemEqual(q.kind.netem, got.kind.netem);
    try testing.expectEqual(@as(u32, 1000), got.kind.netem.limit);
    try testing.expectEqual(@as(u32, 20000), got.kind.netem.toAttrs().latency);

    q.kind.netem.rate64 = (1 << 34) + 3;
    try qdisc.qdiscChange(&env.sock, &q);
    got = try env.onlyQdisc();
    try testing.expectEqual(@as(u64, (1 << 34) + 3), got.kind.netem.rate64);

    try qdisc.qdiscDel(&env.sock, &q);
    try env.expectQdiscCount(0);
}

test "htb class add and delete with a netem leaf (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_class0");
    defer env.deinit();

    const htb_handle = qdisc.makeHandle(0xffff, 0);
    const htb = qdisc.Qdisc{ .attrs = env.attrs(htb_handle, qdisc.HANDLE_ROOT), .kind = .{ .htb = .{} } };
    try env.add(&htb);
    try testing.expect((try env.onlyQdisc()).kind == .htb);

    const class = qdisc.newHtbClass(
        .{ .link_index = env.index, .parent = htb_handle, .handle = qdisc.makeHandle(0xffff, 2) },
        .{ .rate = 1234000, .cbuffer = 1690, .prio = 2, .quantum = 1000 },
    );
    try qdisc.classAdd(&env.sock, &class);

    {
        const classes = try env.classes(htb_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 1), classes.len);
        try testing.expect(classes[0].kind == .htb);
        const got = classes[0].kind.htb;
        try testing.expectEqual(class.kind.htb.rate, got.rate);
        try testing.expectEqual(class.kind.htb.ceil, got.ceil);
        try testing.expectEqual(class.kind.htb.buffer, got.buffer);
        try testing.expectEqual(class.kind.htb.cbuffer, got.cbuffer);
        try testing.expectEqual(class.kind.htb.prio, got.prio);
        try testing.expectEqual(class.kind.htb.quantum, got.quantum);
        try testing.expectEqual(class.attrs.handle, classes[0].attrs.handle);
        try testing.expectEqual(qdisc.Statistics{}, classes[0].attrs.statistics.?);
    }

    const netem = qdisc.newNetem(env.attrs(qdisc.makeHandle(2, 0), qdisc.makeHandle(0xffff, 2)), netem_test_attrs);
    try env.add(&netem);
    {
        const qdiscs = try env.qdiscs();
        defer testing.allocator.free(qdiscs);
        try testing.expectEqual(@as(usize, 2), qdiscs.len);
        try testing.expect(qdiscs[0].kind == .htb);
        try testing.expect(qdiscs[1].kind == .netem);
        try expectNetemEqual(netem.kind.netem, qdiscs[1].kind.netem);
    }
    {
        // The class now reports the netem qdisc as its leaf.
        const classes = try env.classes(htb_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 1), classes.len);
        try testing.expectEqual(qdisc.makeHandle(2, 0), classes[0].attrs.leaf);
    }

    // Deleting the class takes its netem qdisc along.
    try qdisc.classDel(&env.sock, &class);
    try env.expectClassCount(htb_handle, 0);
    try qdisc.qdiscDel(&env.sock, &htb);
    try env.expectQdiscCount(0);
}

test "htb class add, change, replace, delete (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_class1");
    defer env.deinit();

    const htb_handle = qdisc.makeHandle(0xffff, 0);
    const htb = qdisc.Qdisc{ .attrs = env.attrs(htb_handle, qdisc.HANDLE_ROOT), .kind = .{ .htb = .{} } };
    try env.add(&htb);

    var class_attrs = qdisc.ClassAttrs{ .link_index = env.index, .parent = htb_handle, .handle = qdisc.makeHandle(0xffff, 2) };
    // Rates above 32 bits, given in bits per second.
    var htb_attrs = qdisc.HtbClassAttrs{ .rate = ((1 << 32) + 10) * 8, .ceil = ((1 << 32) + 20) * 8, .cbuffer = 1690 };
    var class = qdisc.newHtbClass(class_attrs, htb_attrs);
    try qdisc.classAdd(&env.sock, &class);
    {
        const classes = try env.classes(0);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 1), classes.len);
        try testing.expect(classes[0].kind == .htb);
        try testing.expectEqual(@as(u64, (1 << 32) + 10), classes[0].kind.htb.rate);
        try testing.expectEqual(@as(u64, (1 << 32) + 20), classes[0].kind.htb.ceil);
        try testing.expectEqual(qdisc.Statistics{}, classes[0].attrs.statistics.?);
    }

    var nattrs = netem_test_attrs;
    nattrs.rate64 = 0;
    const netem = qdisc.newNetem(env.attrs(qdisc.makeHandle(2, 0), qdisc.makeHandle(0xffff, 2)), nattrs);
    try env.add(&netem);
    try env.expectQdiscCount(2);

    // Change needs an existing handle.
    const old_handle = class_attrs.handle;
    class_attrs.handle = qdisc.makeHandle(0xffff, 3);
    class = qdisc.newHtbClass(class_attrs, htb_attrs);
    try testing.expectError(error.NetlinkError, qdisc.classChange(&env.sock, &class));

    class_attrs.handle = old_handle;
    htb_attrs.rate = 4321000;
    class = qdisc.newHtbClass(class_attrs, htb_attrs);
    try qdisc.classChange(&env.sock, &class);
    {
        const classes = try env.classes(htb_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 1), classes.len);
        try testing.expectEqual(class.kind.htb.rate, classes[0].kind.htb.rate);
    }
    {
        // The netem child is still attached.
        const qdiscs = try env.qdiscs();
        defer testing.allocator.free(qdiscs);
        try testing.expectEqual(@as(usize, 2), qdiscs.len);
        try testing.expect(qdiscs[0].kind == .htb);
        try testing.expect(qdiscs[1].kind == .netem);
    }

    // Replace with the same handle changes the class.
    htb_attrs.rate = 5678000;
    class = qdisc.newHtbClass(class_attrs, htb_attrs);
    try qdisc.classReplace(&env.sock, &class);
    {
        const classes = try env.classes(htb_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 1), classes.len);
        try testing.expectEqual(class.kind.htb.rate, classes[0].kind.htb.rate);
    }

    // Replace with a new handle creates a second class.
    class_attrs.handle = qdisc.makeHandle(0xffff, 3);
    class = qdisc.newHtbClass(class_attrs, htb_attrs);
    try qdisc.classReplace(&env.sock, &class);
    {
        const classes = try env.classes(htb_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 2), classes.len);
        try testing.expectEqual(class.kind.htb.rate, classes[1].kind.htb.rate);
        for (classes) |c| try qdisc.classDel(&env.sock, &c);
    }

    try env.expectClassCount(htb_handle, 0);
    try qdisc.qdiscDel(&env.sock, &htb);
    try env.expectQdiscCount(0);
}

fn findClass(classes: []const qdisc.Class, handle: u32) ?qdisc.Class {
    for (classes) |c| {
        if (c.attrs.handle == handle) return c;
    }
    return null;
}

test "hfsc qdisc and classes (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_hfsc0");
    defer env.deinit();

    const hfsc_qdisc = qdisc.Qdisc{ .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT), .kind = .{ .hfsc = .{ .defcls = 2 } } };
    try env.add(&hfsc_qdisc);
    {
        const got = try env.onlyQdisc();
        try testing.expect(got.kind == .hfsc);
        try testing.expectEqual(@as(u16, 2), got.kind.hfsc.defcls);
    }

    var class1 = qdisc.Class{
        .attrs = .{ .link_index = env.index, .parent = root_handle, .handle = qdisc.makeHandle(1, 1) },
        .kind = .{ .hfsc = .{} },
    };
    class1.kind.hfsc.setLS(5000000, 10, 5000000);
    try qdisc.classAdd(&env.sock, &class1);

    var class2 = qdisc.Class{
        .attrs = .{ .link_index = env.index, .parent = qdisc.makeHandle(1, 1), .handle = qdisc.makeHandle(1, 2) },
        .kind = .{ .hfsc = .{} },
    };
    class2.kind.hfsc.setRsc(0, 0, 2000000);
    try qdisc.classAdd(&env.sock, &class2);

    // A class needs at least one curve.
    var class3 = class2;
    class3.attrs.handle = qdisc.makeHandle(1, 3);
    try qdisc.classAdd(&env.sock, &class3);

    {
        // The three classes plus the root class the kernel creates.
        const classes = try env.classes(root_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 4), classes.len);
        for (classes) |c| try testing.expect(c.kind == .hfsc);
        try testing.expectEqual(class1.kind.hfsc, findClass(classes, class1.attrs.handle).?.kind.hfsc);
        try testing.expectEqual(class2.kind.hfsc, findClass(classes, class2.attrs.handle).?.kind.hfsc);
        try testing.expectEqual(class3.kind.hfsc, findClass(classes, class3.attrs.handle).?.kind.hfsc);
    }

    // Terminate the leaves with fq_codel qdiscs.
    var leaf = qdisc.Qdisc{
        .attrs = env.attrs(qdisc.makeHandle(2, 0), qdisc.makeHandle(1, 2)),
        .kind = .{ .fq_codel = .{ .ecn = 0, .limit = 1200, .flows = 65535, .target = 5 } },
    };
    try env.add(&leaf);
    leaf.attrs = env.attrs(qdisc.makeHandle(3, 0), qdisc.makeHandle(1, 3));
    try env.add(&leaf);
    {
        const qdiscs = try env.qdiscs();
        defer testing.allocator.free(qdiscs);
        try testing.expectEqual(@as(usize, 3), qdiscs.len);
        for (qdiscs[1..]) |q| {
            try testing.expect(q.kind == .fq_codel);
            try testing.expectEqual(@as(u32, 1200), q.kind.fq_codel.limit);
            try testing.expectEqual(@as(u32, 65535), q.kind.fq_codel.flows);
            try testing.expectEqual(@as(u32, 0), q.kind.fq_codel.ecn);
            // The kernel stores the target in ~1 us units, so 5 us may come
            // back as 4.
            try testing.expect(q.kind.fq_codel.target >= 4 and q.kind.fq_codel.target <= 5);
        }
    }

    // Deleting a class removes its leaf qdisc.
    try qdisc.classDel(&env.sock, &class3);
    try env.expectClassCount(root_handle, 3);
    try env.expectQdiscCount(2);

    // Change needs an existing handle.
    class2.kind.hfsc.setRsc(0, 0, 0);
    class2.kind.hfsc.setSC(5000000, 100, 1000000);
    class2.kind.hfsc.setUL(6000000, 50, 2000000);
    class2.attrs.handle = qdisc.makeHandle(1, 8);
    try testing.expectError(error.NetlinkError, qdisc.classChange(&env.sock, &class2));
    class2.attrs.handle = qdisc.makeHandle(1, 2);
    try qdisc.classChange(&env.sock, &class2);
    {
        const classes = try env.classes(root_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(class2.kind.hfsc, findClass(classes, class2.attrs.handle).?.kind.hfsc);
    }

    // Replace creates the class if the handle does not exist...
    class2.kind.hfsc.setSC(6000000, 100, 2000000);
    class2.kind.hfsc.setUL(8000000, 500, 4000000);
    class2.attrs.handle = qdisc.makeHandle(1, 8);
    try qdisc.classReplace(&env.sock, &class2);
    try env.expectClassCount(root_handle, 4);

    // ...and an existing class is changed in place.
    class1.kind.hfsc.setLS(5000000, 200, 1000000);
    try qdisc.classChange(&env.sock, &class1);
    {
        const classes = try env.classes(root_handle);
        defer testing.allocator.free(classes);
        try testing.expectEqual(@as(usize, 4), classes.len);
        try testing.expectEqual(class1.kind.hfsc, findClass(classes, class1.attrs.handle).?.kind.hfsc);
        try testing.expectEqual(class2.kind.hfsc, findClass(classes, class2.attrs.handle).?.kind.hfsc);
    }

    try qdisc.qdiscDel(&env.sock, &hfsc_qdisc);
    try env.expectQdiscCount(0);
}

test "qdiscList without a link lists every device (integration)" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try TestLink.init("zt_list0");
    defer env.deinit();

    const q = qdisc.Qdisc{ .attrs = env.attrs(root_handle, qdisc.HANDLE_ROOT), .kind = .{ .prio = .{} } };
    try env.add(&q);

    const all = try qdisc.qdiscList(&env.sock, 0, testing.allocator);
    defer testing.allocator.free(all);
    var found = false;
    for (all) |item| {
        if (item.attrs.link_index == env.index and item.attrs.handle == root_handle) found = true;
    }
    try testing.expect(found);

    // The three bands of a prio qdisc are classes without a dedicated type.
    const classes = try env.classes(0);
    defer testing.allocator.free(classes);
    try testing.expectEqual(@as(usize, 3), classes.len);
    for (classes) |c| {
        try testing.expect(c.kind == .generic);
        try testing.expectEqualStrings("prio", c.kindName());
        try testing.expectEqual(root_handle, c.attrs.handle & qdisc.TC_H_MAJ_MASK);
    }
}
