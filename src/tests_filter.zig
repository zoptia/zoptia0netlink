const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const filter = @import("filter.zig");
const qdisc = @import("qdisc.zig");
const nl = @import("nl.zig");
const link = @import("link.zig");
const types = @import("types.zig");

const native_endian = @import("builtin").target.cpu.arch.endian();

const Filter = filter.Filter;
const Action = filter.Action;

// The clock of every kernel with high-resolution timers.
const test_clock = filter.PschedClock{ .tick_in_usec = 15.625, .clock_factor = 1 };

const ingress_parent = filter.makeHandle(0xffff, 0);

// =============================================================================
// Helpers
// =============================================================================

// The payload of the first attribute of the given type, or null.
fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

fn countAttrs(data: []const u8) usize {
    var n: usize = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |_| n += 1;
    return n;
}

fn build(f: *const Filter) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTFILTER, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try filter.buildFilterRequestClock(&req, f, test_clock);
    return req;
}

fn payload(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[0..req.data_len];
}

// The TCA_OPTIONS payload of a built filter request.
fn options(req: *const nl.NetlinkRequest) []const u8 {
    return findAttr(payload(req)[@sizeOf(nl.TcMsg)..], filter.TCA_OPTIONS).?;
}

// The options (TCA_ACT_OPTIONS payload) of the action at 1-based `index`
// inside an action table, after checking its kind.
fn actionOptions(table: []const u8, index: u16, kind: []const u8) ![]const u8 {
    const entry = findAttr(table, index) orelse return error.ActionMissing;
    const name = findAttr(entry, filter.TCA_ACT_KIND) orelse return error.KindMissing;
    try testing.expectEqualStrings(kind, name[0 .. name.len - 1]);
    try testing.expectEqual(@as(u8, 0), name[name.len - 1]);
    return findAttr(entry, filter.TCA_ACT_OPTIONS) orelse return error.OptionsMissing;
}

// Build the filter and decode the request again.
fn roundTrip(f: *const Filter) !Filter {
    var req = try build(f);
    return filter.parseFilterMsgClock(payload(&req), test_clock) orelse error.NotParsed;
}

// A matchall filter carrying the given actions, the simplest container to
// exercise action encoding.
fn matchallWith(actions: []const Action) !Filter {
    var f = Filter{
        .attrs = .{ .link_index = 3, .parent = ingress_parent, .priority = 1, .protocol = filter.ETH_P_ALL },
        .kind = .{ .matchall = .{} },
    };
    for (actions) |a| try f.kind.matchall.actions.append(a);
    return f;
}

// Options of the single action of a matchall filter built from `action`.
const BuiltAction = struct {
    req: nl.NetlinkRequest,

    fn init(action: Action) !BuiltAction {
        const f = try matchallWith(&.{action});
        return .{ .req = try build(&f) };
    }

    fn opts(self: *const BuiltAction, kind: []const u8) ![]const u8 {
        const table = findAttr(options(&self.req), filter.TCA_MATCHALL_ACT).?;
        return actionOptions(table, 1, kind);
    }
};

// Build a matchall filter with `action`, decode it and return the action.
fn roundTripAction(action: Action) !Action {
    const f = try matchallWith(&.{action});
    const parsed = try roundTrip(&f);
    const actions = parsed.kind.matchall.actions.slice();
    try testing.expectEqual(@as(usize, 1), actions.len);
    return actions[0];
}

// Writes netlink attributes by hand, to decode messages the builders in
// filter.zig would never produce.
const Msg = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn raw(self: *Msg, data: []const u8) void {
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn put(self: *Msg, attr_type: u16, data: []const u8) void {
        const start = self.begin(attr_type);
        self.raw(data);
        self.end(start);
    }

    fn putStr(self: *Msg, attr_type: u16, s: []const u8) void {
        const start = self.begin(attr_type);
        self.raw(s);
        self.raw(&.{0});
        self.end(start);
    }

    fn begin(self: *Msg, attr_type: u16) usize {
        const start = self.len;
        self.raw(&nl.uint16Attr(0));
        self.raw(&nl.uint16Attr(attr_type));
        return start;
    }

    fn end(self: *Msg, start: usize) void {
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(self.len - start), native_endian);
        while (self.len % 4 != 0) {
            self.buf[self.len] = 0;
            self.len += 1;
        }
    }

    // Start an RTM_NEWTFILTER payload for the given kind.
    fn filterHeader(self: *Msg, kind: []const u8) void {
        const msg = nl.TcMsg{
            .ifindex = 7,
            .handle = 0x800,
            .parent = ingress_parent,
            .info = filter.makeHandle(5, std.mem.nativeToBig(u16, filter.ETH_P_IP)),
        };
        self.raw(std.mem.asBytes(&msg));
        self.putStr(filter.TCA_KIND, kind);
    }

    fn bytes(self: *const Msg) []const u8 {
        return self.buf[0..self.len];
    }
};

// =============================================================================
// Struct sizes, handles and the clock
// =============================================================================

test "kernel struct sizes for tc filters and actions" {
    try testing.expectEqual(@as(usize, 20), @sizeOf(filter.TcGen));
    try testing.expectEqual(@as(usize, 28), @sizeOf(filter.TcMirred));
    try testing.expectEqual(@as(usize, 24), @sizeOf(filter.TcConnmark));
    try testing.expectEqual(@as(usize, 24), @sizeOf(filter.TcCsum));
    try testing.expectEqual(@as(usize, 24), @sizeOf(filter.TcVlan));
    try testing.expectEqual(@as(usize, 24), @sizeOf(filter.TcTunnelKey));
    try testing.expectEqual(@as(usize, 12), @sizeOf(filter.TcRateSpec));
    try testing.expectEqual(@as(usize, 56), @sizeOf(filter.TcPolice));
    try testing.expectEqual(@as(usize, 16), @sizeOf(filter.TcU32SelHdr));
    try testing.expectEqual(@as(usize, 16), @sizeOf(filter.TcU32Key));
    try testing.expectEqual(@as(usize, 24), @sizeOf(filter.TcPeditKey));
    try testing.expectEqual(@as(usize, 24), @sizeOf(filter.TcPeditSel));
    try testing.expectEqual(@as(usize, 32), @sizeOf(filter.Tcf));
    try testing.expectEqual(@as(usize, 20), @sizeOf(nl.TcMsg));

    try testing.expectEqual(@as(usize, 4), @offsetOf(filter.TcU32SelHdr, "offmask"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(filter.TcU32SelHdr, "hmask"));
    try testing.expectEqual(@as(usize, 20), @offsetOf(filter.TcPolice, "rate"));
    try testing.expectEqual(@as(usize, 44), @offsetOf(filter.TcPolice, "refcnt"));
    try testing.expectEqual(@as(usize, 20), @offsetOf(filter.TcConnmark, "zone"));
    try testing.expectEqual(@as(usize, 20), @offsetOf(filter.TcPeditSel, "nkeys"));
}

test "handles and extended verdicts" {
    try testing.expectEqual(@as(u32, 0xffff0000), filter.makeHandle(0xffff, 0));
    try testing.expectEqual(@as(u32, 0x00010002), filter.makeHandle(1, 2));
    const mm = filter.majorMinor(0x12345678);
    try testing.expectEqual(@as(u16, 0x1234), mm.major);
    try testing.expectEqual(@as(u16, 0x5678), mm.minor);
    try testing.expectEqual(@as(u32, 0xfffffff1), filter.HANDLE_CLSACT);

    try testing.expectEqual(@as(i32, 0x20000014), filter.gotoChain(20));
    try testing.expect(filter.isGotoChain(filter.gotoChain(0)));
    try testing.expect(!filter.isGotoChain(filter.TC_ACT_JUMP | 3));
    try testing.expect(!filter.isGotoChain(filter.TC_ACT_SHOT));
    try testing.expect(!filter.isGotoChain(filter.TC_ACT_UNSPEC));
}

test "parsePsched" {
    const modern = filter.parsePsched("000003e8 00000040 000f4240 3b9aca00\n").?;
    try testing.expectEqual(@as(f64, 15.625), modern.tick_in_usec);
    try testing.expectEqual(@as(f64, 1), modern.clock_factor);

    // A nanosecond clock makes the first word meaningless.
    const nsec = filter.parsePsched("00000001 00000001 3b9aca00 000003e8").?;
    try testing.expectEqual(@as(f64, 1000), nsec.clock_factor);
    try testing.expectEqual(@as(f64, 1000), nsec.tick_in_usec);

    try testing.expect(filter.parsePsched("") == null);
    try testing.expect(filter.parsePsched("3e8 40 f4240") == null);
    try testing.expect(filter.parsePsched("3e8 zz f4240 3b9aca00") == null);
    try testing.expect(filter.parsePsched("3e8 0 f4240 3b9aca00") == null);
    try testing.expect(filter.parsePsched("0 40 f4240 3b9aca00") == null);
    try testing.expect(filter.parsePsched("3e8 40 0 3b9aca00") == null);

    // Both modules share one clock.
    qdisc.setClock(.{ .tick_in_usec = 2, .clock_factor = 4, .hz = 250 });
    defer qdisc.resetClock();
    try testing.expectEqual(filter.PschedClock{ .tick_in_usec = 2, .clock_factor = 4 }, filter.pschedClock());
}

test "xmitTime and xmitSize convert between bytes and ticks" {
    // 1600 bytes at 12500 B/s take 128 ms, which is 2,000,000 ticks.
    try testing.expectEqual(@as(u32, 2000000), filter.xmitTime(test_clock, 12500, 1600));
    try testing.expectEqual(@as(u32, 1600), filter.xmitSize(test_clock, 12500, 2000000));
    // 1600 bytes at 40 Gbit/s take 5 ticks, less than a microsecond.
    try testing.expectEqual(@as(u32, 5), filter.xmitTime(test_clock, 5000000000, 1600));
    try testing.expectEqual(@as(u32, 1600), filter.xmitSize(test_clock, 5000000000, 5));
    // Results that do not fit saturate instead of overflowing.
    try testing.expectEqual(@as(u32, 0xffffffff), filter.xmitTime(test_clock, 1, 0xffffffff));
}

test "calcRtable derives the cell size from the MTU" {
    var spec = filter.TcRateSpec{ .rate = 12500 };
    var rtab: [256]u32 = undefined;
    try testing.expectEqual(@as(u8, 3), try filter.calcRtable(test_clock, &spec, &rtab, -1, 0, filter.TC_LINKLAYER_ETHERNET));
    try testing.expectEqual(@as(u8, 3), spec.cell_log);
    try testing.expectEqual(@as(i16, -1), spec.cell_align);
    try testing.expectEqual(filter.TC_LINKLAYER_ETHERNET, spec.linklayer);
    // Entry i is the time to send (i+1) << cell_log bytes.
    try testing.expectEqual(@as(u32, 10000), rtab[0]);
    try testing.expectEqual(@as(u32, 2560000), rtab[255]);

    // An explicit cell log is used as is; packets below the MPU cost the MPU.
    spec = .{ .rate = 12500, .mpu = 64 };
    try testing.expectEqual(@as(u8, 0), try filter.calcRtable(test_clock, &spec, &rtab, 0, 1500, filter.TC_LINKLAYER_ETHERNET));
    try testing.expectEqual(rtab[63], rtab[0]);
    try testing.expect(rtab[64] > rtab[63]);

    // ATM rounds up to whole 53-byte cells carrying 48 bytes each.
    spec = .{ .rate = 1000000 };
    _ = try filter.calcRtable(test_clock, &spec, &rtab, 0, 255, filter.TC_LINKLAYER_ATM);
    try testing.expectEqual(filter.xmitTime(test_clock, 1000000, 53), rtab[47]);
    try testing.expectEqual(filter.xmitTime(test_clock, 1000000, 106), rtab[48]);

    try testing.expectError(error.InvalidCellLog, filter.calcRtable(test_clock, &spec, &rtab, 32, 0, 1));
}

test "Name stores short strings and rejects long ones" {
    var name = try filter.Name.init("prog");
    try testing.expectEqualStrings("prog", name.get());
    try name.set("x");
    try testing.expectEqualStrings("x", name.get());
    const longest: [filter.max_name_len]u8 = @splat('a');
    try name.set(&longest);
    try testing.expectEqual(@as(usize, filter.max_name_len), name.get().len);
    const too_long: [filter.max_name_len + 1]u8 = @splat('a');
    try testing.expectError(error.NameTooLong, name.set(&too_long));
}

test "ActionList and U32Sel report overflow" {
    var list = filter.ActionList{};
    for (0..filter.max_actions) |_| try list.append(Action.generic(filter.TC_ACT_OK));
    try testing.expectEqual(@as(usize, filter.max_actions), list.slice().len);
    try testing.expectError(error.TooManyActions, list.append(Action.generic(filter.TC_ACT_OK)));

    var sel = filter.U32Sel{};
    for (0..filter.max_u32_keys) |_| try sel.addKey(.{});
    try testing.expectEqual(@as(usize, filter.max_u32_keys), sel.getKeys().len);
    try testing.expectError(error.TooManyKeys, sel.addKey(.{}));
}

// =============================================================================
// u32
// =============================================================================

test "u32 without selector encodes a match-all key: exact request bytes" {
    const f = Filter{
        .attrs = .{ .link_index = 3, .parent = ingress_parent, .priority = 1, .protocol = filter.ETH_P_IP },
        .kind = .{ .u32 = .{} },
    };
    var req = try build(&f);

    var want = Msg{};
    const msg = nl.TcMsg{
        .ifindex = 3,
        .parent = 0xffff0000,
        // Priority 1 above the protocol in network byte order.
        .info = (1 << 16) | @as(u32, std.mem.nativeToBig(u16, 0x0800)),
    };
    want.raw(std.mem.asBytes(&msg));
    want.putStr(filter.TCA_KIND, "u32");
    const opts = want.begin(filter.TCA_OPTIONS);
    // flags=TERMINAL, offshift=0, nkeys=1, then one zero key.
    want.put(filter.TCA_U32_SEL, &([_]u8{ 1, 0, 1 } ++ @as([29]u8, @splat(0))));
    want.put(filter.TCA_U32_ACT, &.{});
    want.end(opts);

    try testing.expectEqualSlices(u8, want.bytes(), payload(&req));
    try testing.expectEqual(@as(usize, 72), req.data_len);
}

test "u32 selector keys and masks are big-endian on the wire" {
    var sel = filter.U32Sel{
        .flags = filter.TC_U32_TERMINAL | filter.TC_U32_VAROFFSET,
        .offshift = 8,
        .offmask = 0x0f00,
        .off = 4,
        .offoff = -2,
        .hoff = 6,
        .hmask = 0x0000ff00,
    };
    try sel.addKey(.{ .mask = 0xffffff00, .val = 0x0a000100, .off = 12, .offmask = 0 });
    try sel.addKey(.{ .mask = 0x0000ffff, .val = 0x00000050, .off = 20, .offmask = -1 });

    var f = Filter{
        .attrs = .{ .link_index = 3, .handle = 1, .parent = ingress_parent, .priority = 200, .protocol = filter.ETH_P_ALL, .chain = 20 },
        .kind = .{ .u32 = .{ .class_id = filter.makeHandle(1, 1), .divisor = 8, .hash = 0x00a00000, .link = 0x00b00000, .sel = sel } },
    };
    var req = try build(&f);

    // TCA_CHAIN sits between the header and the kind.
    const attrs = payload(&req)[@sizeOf(nl.TcMsg)..];
    try testing.expectEqualSlices(u8, &nl.uint32Attr(20), findAttr(attrs, filter.TCA_CHAIN).?);

    const opts = options(&req);
    const wire = findAttr(opts, filter.TCA_U32_SEL).?;
    try testing.expectEqual(@as(usize, 16 + 2 * 16), wire.len);
    try testing.expectEqualSlices(u8, &.{ 5, 8, 2, 0 }, wire[0..4]);
    try testing.expectEqualSlices(u8, &.{ 0x0f, 0x00 }, wire[4..6]);
    try testing.expectEqualSlices(u8, &nl.uint16Attr(4), wire[6..8]);
    try testing.expectEqualSlices(u8, &nl.uint16Attr(@bitCast(@as(i16, -2))), wire[8..10]);
    try testing.expectEqualSlices(u8, &nl.uint16Attr(6), wire[10..12]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0xff, 0 }, wire[12..16]);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 0xff, 0 }, wire[16..20]);
    try testing.expectEqualSlices(u8, &.{ 10, 0, 1, 0 }, wire[20..24]);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(12), wire[24..28]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0xff, 0xff }, wire[32..36]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0x50 }, wire[36..40]);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xffffffff), wire[44..48]);

    try testing.expectEqualSlices(u8, &nl.uint32Attr(0x00010001), findAttr(opts, filter.TCA_U32_CLASSID).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(8), findAttr(opts, filter.TCA_U32_DIVISOR).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0x00a00000), findAttr(opts, filter.TCA_U32_HASH).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0x00b00000), findAttr(opts, filter.TCA_U32_LINK).?);
    try testing.expect(findAttr(opts, filter.TCA_U32_POLICE) == null);

    const parsed = try roundTrip(&f);
    try testing.expectEqualDeep(f, parsed);

    // The header fields decode too.
    try testing.expectEqual(@as(u16, 200), parsed.attrs.priority);
    try testing.expectEqual(filter.ETH_P_ALL, parsed.attrs.protocol);
    try testing.expectEqual(@as(?u32, 20), parsed.attrs.chain);
    try testing.expectEqualStrings("u32", parsed.kindName());

    // Optional attributes are absent when unset.
    f.kind.u32 = .{};
    f.attrs.chain = null;
    req = try build(&f);
    try testing.expect(findAttr(payload(&req)[@sizeOf(nl.TcMsg)..], filter.TCA_CHAIN) == null);
    try testing.expectEqual(@as(usize, 2), countAttrs(options(&req)));
    try testing.expectEqual(@as(?u32, null), (try roundTrip(&f)).attrs.chain);
}

test "u32 divisor must be a power of two" {
    var f = Filter{ .kind = .{ .u32 = .{ .divisor = 6 } } };
    var req = nl.NetlinkRequest.init(nl.RTM_NEWTFILTER, 0);
    try testing.expectError(error.InvalidFilter, filter.buildFilterRequestClock(&req, &f, test_clock));
    // A failed build leaves the request untouched.
    try testing.expectEqual(@as(u32, 0), req.data_len);

    f.kind.u32.divisor = 256;
    _ = try build(&f);
}

test "u32 redir_index becomes a leading mirred action" {
    var f = Filter{
        .attrs = .{ .link_index = 3, .parent = ingress_parent, .priority = 1, .protocol = filter.ETH_P_IP },
        .kind = .{ .u32 = .{ .redir_index = 9, .class_id = filter.makeHandle(1, 1) } },
    };
    try f.kind.u32.actions.append(Action.generic(filter.TC_ACT_SHOT));
    var req = try build(&f);

    const table = findAttr(options(&req), filter.TCA_U32_ACT).?;
    try testing.expectEqual(@as(usize, 2), countAttrs(table));

    const mirred_opts = try actionOptions(table, 1, "mirred");
    const mirred = nl.bytesAsValue(filter.TcMirred, findAttr(mirred_opts, filter.TCA_MIRRED_PARMS).?);
    try testing.expectEqual(filter.TC_ACT_STOLEN, mirred.gen.action);
    try testing.expectEqual(filter.TCA_EGRESS_REDIR, mirred.eaction);
    try testing.expectEqual(@as(u32, 9), mirred.ifindex);

    const gact_opts = try actionOptions(table, 2, "gact");
    const gen = nl.bytesAsValue(filter.TcGen, findAttr(gact_opts, filter.TCA_GACT_PARMS).?);
    try testing.expectEqual(filter.TC_ACT_SHOT, gen.action);

    // Decoding reports the redirect both as an action and as redir_index.
    const parsed = (try roundTrip(&f)).kind.u32;
    try testing.expectEqual(@as(i32, 9), parsed.redir_index);
    try testing.expectEqual(@as(usize, 2), parsed.actions.slice().len);
    try testing.expectEqual(@as(i32, 9), parsed.actions.items[0].kind.mirred.ifindex);
    try testing.expect(parsed.actions.items[1].kind == .gact);
    // The implied match-all selector comes back explicitly.
    try testing.expectEqual(filter.TC_U32_TERMINAL, parsed.sel.?.flags);
    try testing.expectEqual(@as(usize, 1), parsed.sel.?.getKeys().len);
    try testing.expectEqual(filter.U32Key{}, parsed.sel.?.getKeys()[0]);
}

test "a listed u32 redirect or mirror is not sent twice" {
    var f = Filter{ .kind = .{ .u32 = .{} } };
    try f.kind.u32.actions.append(Action{
        .attrs = .{ .action = filter.TC_ACT_PIPE },
        .kind = .{ .mirred = .{ .mirred_action = filter.TCA_EGRESS_MIRROR, .ifindex = 9 } },
    });
    // Decoding sets redir_index next to the action.
    const listed = try roundTrip(&f);
    try testing.expectEqual(@as(i32, 9), listed.kind.u32.redir_index);
    const again = (try roundTrip(&listed)).kind.u32.actions;
    try testing.expectEqual(@as(usize, 1), again.slice().len);
    try testing.expectEqual(filter.TCA_EGRESS_MIRROR, again.items[0].kind.mirred.mirred_action);
}

test "u32 with the maximum number of keys; extra keys in a dump are dropped" {
    var sel = filter.U32Sel{};
    for (0..filter.max_u32_keys) |i| try sel.addKey(.{ .mask = 0xffffffff, .val = @intCast(i), .off = @intCast(i * 4) });
    const f = Filter{ .kind = .{ .u32 = .{ .sel = sel } } };
    var req = try build(&f);
    const wire = findAttr(options(&req), filter.TCA_U32_SEL).?;
    try testing.expectEqual(@as(usize, 16 + 32 * 16), wire.len);
    try testing.expectEqual(@as(u8, 32), wire[2]);
    try testing.expectEqualDeep(f.kind.u32.sel, (try roundTrip(&f)).kind.u32.sel);

    var msg = Msg{};
    msg.filterHeader("u32");
    const opts = msg.begin(filter.TCA_OPTIONS);
    const sel_attr = msg.begin(filter.TCA_U32_SEL);
    msg.raw(std.mem.asBytes(&filter.TcU32SelHdr{ .nkeys = 40 }));
    for (0..40) |i| msg.raw(std.mem.asBytes(&filter.TcU32Key{ .off = @intCast(i) }));
    msg.end(sel_attr);
    msg.end(opts);
    const parsed = filter.parseFilterMsg(msg.bytes()).?.kind.u32.sel.?;
    try testing.expectEqual(@as(usize, 32), parsed.getKeys().len);
    try testing.expectEqual(@as(i32, 31), parsed.getKeys()[31].off);
    // Sent back, it would match more than the original.
    try testing.expect(parsed.incomplete);
    try testing.expectError(error.InvalidFilter, build(&.{ .kind = .{ .u32 = .{ .sel = parsed } } }));

    // A key count larger than the attribute holds does not read past it.
    msg = .{};
    msg.filterHeader("u32");
    const opts2 = msg.begin(filter.TCA_OPTIONS);
    const sel2 = msg.begin(filter.TCA_U32_SEL);
    msg.raw(std.mem.asBytes(&filter.TcU32SelHdr{ .nkeys = 5 }));
    msg.raw(std.mem.asBytes(&filter.TcU32Key{ .off = 1 }));
    msg.raw(&.{ 1, 2, 3 });
    msg.end(sel2);
    msg.end(opts2);
    try testing.expectEqual(@as(usize, 1), filter.parseFilterMsg(msg.bytes()).?.kind.u32.sel.?.getKeys().len);
}

test "u32 entries without a selector are not filters" {
    // The kernel lists the hash tables of a u32 filter as entries of their own.
    var msg = Msg{};
    msg.filterHeader("u32");
    const opts = msg.begin(filter.TCA_OPTIONS);
    msg.put(filter.TCA_U32_DIVISOR, &nl.uint32Attr(1));
    msg.end(opts);
    try testing.expect(filter.parseFilterMsg(msg.bytes()) == null);

    // Neither is an entry without options, or a truncated message.
    msg = .{};
    msg.filterHeader("u32");
    try testing.expect(filter.parseFilterMsg(msg.bytes()) == null);
    try testing.expect(filter.parseFilterMsg(msg.bytes()[0..19]) == null);
    try testing.expect(filter.parseFilterMsg(&.{}) == null);
}

test "u32 with a direct police" {
    var f = Filter{
        .attrs = .{ .link_index = 3, .parent = ingress_parent, .priority = 1, .protocol = filter.ETH_P_IP },
        .kind = .{ .u32 = .{ .police = .{ .police = .{ .rate = 12500, .burst = 1600, .exceed_action = filter.TC_POLICE_SHOT } } } },
    };
    var req = try build(&f);
    const police = findAttr(options(&req), filter.TCA_U32_POLICE).?;
    const tbf = nl.bytesAsValue(filter.TcPolice, findAttr(police, filter.TCA_POLICE_TBF).?);
    try testing.expectEqual(@as(u32, 12500), tbf.rate.rate);
    try testing.expectEqual(filter.TC_POLICE_SHOT, tbf.action);
    try testing.expectEqual(filter.TC_RTAB_SIZE, findAttr(police, filter.TCA_POLICE_RATE).?.len);

    const parsed = (try roundTrip(&f)).kind.u32.police.?;
    try testing.expectEqualDeep(f.kind.u32.police.?, parsed);

    // A police that cannot be encoded invalidates the filter.
    f.kind.u32.police.?.police.rcell_log = 40;
    try testing.expectError(error.InvalidFilter, build(&f));

    // The kernel ignores actions next to a police, so they are refused.
    f.kind.u32.police = .{ .police = .{ .rate = 12500, .burst = 1600 } };
    f.kind.u32.redir_index = 4;
    try testing.expectError(error.InvalidFilter, build(&f));
    f.kind.u32.redir_index = 0;
    try f.kind.u32.actions.append(Action.generic(filter.TC_ACT_SHOT));
    try testing.expectError(error.InvalidFilter, build(&f));
}

// =============================================================================
// fw, matchall, bpf, generic
// =============================================================================

test "fw filter attributes and round trip" {
    var f = Filter{
        .attrs = .{ .link_index = 3, .handle = 10, .parent = filter.makeHandle(0xffff, 0), .priority = 2, .protocol = filter.ETH_P_IP },
        .kind = .{ .fw = .{
            .class_id = filter.makeHandle(0xffff, 2),
            .mask = 0x000000ff,
            .in_dev = try filter.Name.init("eth7"),
            .police = .{ .police = .{ .rate = 12500, .peak_rate = 25000, .burst = 1600, .mtu = 1500, .av_rate = 1234, .not_exceed_action = filter.TC_POLICE_PIPE } },
        } },
    };
    var req = try build(&f);

    const hdr = nl.bytesAsValue(nl.TcMsg, payload(&req));
    try testing.expectEqual(@as(u32, 10), hdr.handle);

    const opts = options(&req);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xff), findAttr(opts, filter.TCA_FW_MASK).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xffff0002), findAttr(opts, filter.TCA_FW_CLASSID).?);
    try testing.expectEqualSlices(u8, "eth7\x00", findAttr(opts, filter.TCA_FW_INDEV).?);

    const police = findAttr(opts, filter.TCA_FW_POLICE).?;
    const tbf = nl.bytesAsValue(filter.TcPolice, findAttr(police, filter.TCA_POLICE_TBF).?);
    try testing.expectEqual(@as(u32, 25000), tbf.peakrate.rate);
    try testing.expectEqual(@as(u32, 1500), tbf.mtu);
    try testing.expectEqual(filter.TC_RTAB_SIZE, findAttr(police, filter.TCA_POLICE_PEAKRATE).?.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(1234), findAttr(police, filter.TCA_POLICE_AVRATE).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(3), findAttr(police, filter.TCA_POLICE_RESULT).?);

    try testing.expectEqualDeep(f, try roundTrip(&f));

    // The kernel ignores actions next to a police, so they are refused.
    try f.kind.fw.actions.append(Action.redirect(4));
    try testing.expectError(error.InvalidFilter, build(&f));
    f.kind.fw.police = null;
    req = try build(&f);
    _ = try actionOptions(findAttr(options(&req), filter.TCA_FW_ACT).?, 1, "mirred");
    try testing.expectEqualDeep(f, try roundTrip(&f));

    // Unset fields send nothing but the (empty) action table.
    f.kind.fw = .{};
    req = try build(&f);
    try testing.expectEqual(@as(usize, 1), countAttrs(options(&req)));
    try testing.expectEqual(@as(usize, 0), findAttr(options(&req), filter.TCA_FW_ACT).?.len);

    // The kernel cannot hold a device name of IFNAMSIZ or more bytes.
    f.kind.fw.in_dev = try filter.Name.init("a_sixteen_chars_");
    try testing.expectError(error.InvalidFilter, build(&f));
    f.kind.fw.in_dev = try filter.Name.init("fifteen_chars__");
    _ = try build(&f);
}

test "a fw filter listed without options is kept" {
    var msg = Msg{};
    msg.filterHeader("fw");
    const f = filter.parseFilterMsg(msg.bytes()) orelse return error.FilterMissing;
    try testing.expectEqual(@as(u32, 0x800), f.attrs.handle);
    try testing.expectEqualDeep(filter.Fw{}, f.kind.fw);

    // The entry of the priority itself has no handle.
    var hdr = nl.bytesAsValue(nl.TcMsg, msg.bytes());
    hdr.handle = 0;
    @memcpy(msg.buf[0..@sizeOf(nl.TcMsg)], std.mem.asBytes(&hdr));
    try testing.expect(filter.parseFilterMsg(msg.bytes()) == null);
}

test "matchall filter attributes and round trip" {
    var f = try matchallWith(&.{Action.redirect(4)});
    f.kind.matchall.class_id = filter.makeHandle(1, 5);
    var req = try build(&f);
    const opts = options(&req);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0x00010005), findAttr(opts, filter.TCA_MATCHALL_CLASSID).?);
    _ = try actionOptions(findAttr(opts, filter.TCA_MATCHALL_ACT).?, 1, "mirred");

    const hdr = nl.bytesAsValue(nl.TcMsg, payload(&req));
    try testing.expectEqual(@as(i32, 3), hdr.ifindex);
    try testing.expectEqual(@as(u8, 0), hdr.family);
    try testing.expectEqualSlices(u8, "matchall\x00", findAttr(payload(&req)[@sizeOf(nl.TcMsg)..], filter.TCA_KIND).?);

    try testing.expectEqualDeep(f, try roundTrip(&f));

    f.kind.matchall.class_id = 0;
    req = try build(&f);
    try testing.expect(findAttr(options(&req), filter.TCA_MATCHALL_CLASSID) == null);
}

test "bpf filter attaches a program by fd" {
    var f = Filter{
        .attrs = .{ .link_index = 3, .parent = filter.HANDLE_MIN_INGRESS, .handle = 1, .priority = 1, .protocol = filter.ETH_P_ALL },
        .kind = .{ .bpf = .{ .class_id = filter.makeHandle(1, 1), .fd = 11, .name = try filter.Name.init("simple"), .direct_action = true } },
    };
    var req = try build(&f);
    const hdr = nl.bytesAsValue(nl.TcMsg, payload(&req));
    try testing.expectEqual(@as(u32, 0xfffffff2), hdr.parent);

    var opts = options(&req);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(11), findAttr(opts, filter.TCA_BPF_FD).?);
    try testing.expectEqualSlices(u8, "simple\x00", findAttr(opts, filter.TCA_BPF_NAME).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(1), findAttr(opts, filter.TCA_BPF_FLAGS).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0x00010001), findAttr(opts, filter.TCA_BPF_CLASSID).?);
    try testing.expectEqualDeep(f, try roundTrip(&f));

    // Defaults: no fd, no name, no class, flags zero but present.
    f.kind.bpf = .{};
    req = try build(&f);
    opts = options(&req);
    try testing.expectEqual(@as(usize, 1), countAttrs(opts));
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), findAttr(opts, filter.TCA_BPF_FLAGS).?);
    try testing.expect(!(try roundTrip(&f)).kind.bpf.direct_action);

    // fd 0 is a valid descriptor and is sent.
    f.kind.bpf.fd = 0;
    req = try build(&f);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), findAttr(options(&req), filter.TCA_BPF_FD).?);
}

test "bpf filter dump carries program id and tag" {
    var msg = Msg{};
    msg.filterHeader("bpf");
    const opts = msg.begin(filter.TCA_OPTIONS);
    msg.putStr(filter.TCA_BPF_NAME, "cls.o:[classifier]");
    msg.put(filter.TCA_BPF_FLAGS, &nl.uint32Attr(filter.TCA_BPF_FLAG_ACT_DIRECT));
    msg.put(filter.TCA_BPF_FLAGS_GEN, &nl.uint32Attr(filter.TCA_CLS_FLAGS_NOT_IN_HW));
    msg.put(filter.TCA_BPF_ID, &nl.uint32Attr(77));
    msg.put(filter.TCA_BPF_TAG, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    msg.end(opts);

    const f = filter.parseFilterMsg(msg.bytes()).?;
    try testing.expectEqual(@as(i32, 7), f.attrs.link_index);
    try testing.expectEqual(@as(u32, 0x800), f.attrs.handle);
    try testing.expectEqual(ingress_parent, f.attrs.parent);
    try testing.expectEqual(@as(u16, 5), f.attrs.priority);
    try testing.expectEqual(filter.ETH_P_IP, f.attrs.protocol);
    const bpf = f.kind.bpf;
    try testing.expectEqualStrings("cls.o:[classifier]", bpf.name.get());
    try testing.expect(bpf.direct_action);
    try testing.expectEqual(@as(u32, 77), bpf.id);
    try testing.expectEqual(@as(?[8]u8, .{ 1, 2, 3, 4, 5, 6, 7, 8 }), bpf.tag);
    try testing.expectEqual(@as(i32, -1), bpf.fd);
}

test "unknown filter kinds decode as generic and encode with empty options" {
    var msg = Msg{};
    msg.filterHeader("cgroup");
    msg.put(filter.TCA_OPTIONS, &.{});
    const f = filter.parseFilterMsg(msg.bytes()).?;
    try testing.expect(f.kind == .generic);
    try testing.expectEqualStrings("cgroup", f.kindName());

    var req = try build(&f);
    try testing.expectEqualSlices(u8, "cgroup\x00", findAttr(payload(&req)[@sizeOf(nl.TcMsg)..], filter.TCA_KIND).?);
    try testing.expectEqual(@as(usize, 0), options(&req).len);

    // A generic filter needs a kind name.
    const nameless = Filter{ .kind = .{ .generic = .{} } };
    try testing.expectError(error.InvalidFilter, build(&nameless));
}

// =============================================================================
// flower
// =============================================================================

fn flowerFilter(fl: filter.Flower) Filter {
    return .{
        .attrs = .{ .link_index = 3, .parent = ingress_parent, .priority = 1, .protocol = filter.ETH_P_ALL },
        .kind = .{ .flower = fl },
    };
}

test "flower IPv4 keys with explicit and default masks" {
    var f = flowerFilter(.{
        .eth_type = filter.ETH_P_IP,
        .dest_ip = .{ .v4 = .{ 1, 0, 0, 1 } },
        .dest_ip_mask = .{ .v4 = .{ 255, 255, 255, 0 } },
        .src_ip = .{ .v4 = .{ 2, 0, 0, 1 } },
        .enc_src_ip = .{ .v4 = .{ 3, 0, 0, 1 } },
        .enc_src_ip_mask = .{ .v4 = .{ 255, 255, 0, 0 } },
        .enc_dest_ip = .{ .v4 = .{ 4, 0, 0, 1 } },
        .enc_dest_port = 8472,
        .enc_key_id = 1234,
        .src_mac = .{ 2, 0, 0, 0, 0, 1 },
        .dest_mac = .{ 2, 0, 0, 0, 0, 2 },
        .class_id = filter.makeHandle(0xffff, 1),
    });
    try f.kind.flower.actions.append(Action.redirect(4));
    var req = try build(&f);
    const opts = options(&req);

    try testing.expectEqualSlices(u8, &.{ 0x08, 0x00 }, findAttr(opts, filter.TCA_FLOWER_KEY_ETH_TYPE).?);
    try testing.expectEqualSlices(u8, &.{ 1, 0, 0, 1 }, findAttr(opts, filter.TCA_FLOWER_KEY_IPV4_DST).?);
    try testing.expectEqualSlices(u8, &.{ 255, 255, 255, 0 }, findAttr(opts, filter.TCA_FLOWER_KEY_IPV4_DST_MASK).?);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 1 }, findAttr(opts, filter.TCA_FLOWER_KEY_IPV4_SRC).?);
    // No mask given: match the address exactly.
    try testing.expectEqualSlices(u8, &.{ 255, 255, 255, 255 }, findAttr(opts, filter.TCA_FLOWER_KEY_IPV4_SRC_MASK).?);
    try testing.expectEqualSlices(u8, &.{ 3, 0, 0, 1 }, findAttr(opts, filter.TCA_FLOWER_KEY_ENC_IPV4_SRC).?);
    try testing.expectEqualSlices(u8, &.{ 255, 255, 0, 0 }, findAttr(opts, filter.TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK).?);
    try testing.expectEqualSlices(u8, &.{ 4, 0, 0, 1 }, findAttr(opts, filter.TCA_FLOWER_KEY_ENC_IPV4_DST).?);
    try testing.expectEqualSlices(u8, &.{ 0x21, 0x18 }, findAttr(opts, filter.TCA_FLOWER_KEY_ENC_UDP_DST_PORT).?);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0x04, 0xd2 }, findAttr(opts, filter.TCA_FLOWER_KEY_ENC_KEY_ID).?);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0, 0, 1 }, findAttr(opts, filter.TCA_FLOWER_KEY_ETH_SRC).?);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0, 0, 2 }, findAttr(opts, filter.TCA_FLOWER_KEY_ETH_DST).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xffff0001), findAttr(opts, filter.TCA_FLOWER_CLASSID).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), findAttr(opts, filter.TCA_FLOWER_FLAGS).?);
    try testing.expect(findAttr(opts, filter.TCA_FLOWER_KEY_IPV6_DST) == null);
    try testing.expect(findAttr(opts, filter.TCA_FLOWER_KEY_IP_PROTO) == null);
    try testing.expect(findAttr(opts, filter.TCA_FLOWER_KEY_VLAN_ID) == null);
    _ = try actionOptions(findAttr(opts, filter.TCA_FLOWER_ACT).?, 1, "mirred");

    // Decoding reports the masks the kernel was given, defaults included.
    var want = f;
    want.kind.flower.src_ip_mask = .{ .v4 = @splat(255) };
    want.kind.flower.enc_dest_ip_mask = .{ .v4 = @splat(255) };
    try testing.expectEqualDeep(want, try roundTrip(&f));
}

test "flower encodes EncDestIP with EncDestIPMask (upstream 3fdd742)" {
    // The bug sent the source mask with the destination address.
    var f = flowerFilter(.{
        .enc_src_ip = .{ .v4 = .{ 10, 0, 0, 1 } },
        .enc_src_ip_mask = .{ .v4 = .{ 255, 0, 0, 0 } },
        .enc_dest_ip = .{ .v4 = .{ 10, 9, 0, 1 } },
        .enc_dest_ip_mask = .{ .v4 = .{ 255, 255, 255, 0 } },
    });
    var req = try build(&f);
    try testing.expectEqualSlices(u8, &.{ 255, 0, 0, 0 }, findAttr(options(&req), filter.TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK).?);
    try testing.expectEqualSlices(u8, &.{ 255, 255, 255, 0 }, findAttr(options(&req), filter.TCA_FLOWER_KEY_ENC_IPV4_DST_MASK).?);

    // With only a source mask, the destination still matches exactly.
    f.kind.flower.enc_dest_ip_mask = null;
    req = try build(&f);
    try testing.expectEqualSlices(u8, &.{ 255, 255, 255, 255 }, findAttr(options(&req), filter.TCA_FLOWER_KEY_ENC_IPV4_DST_MASK).?);

    // And the same for IPv6 tunnel endpoints.
    const src6 = try types.parseIP("2001:db8::1");
    const dst6 = try types.parseIP("2001:db8:1::1");
    const mask48 = try types.parseIP("ffff:ffff:ffff::");
    const mask64 = try types.parseIP("ffff:ffff:ffff:ffff::");
    f = flowerFilter(.{ .enc_src_ip = src6, .enc_src_ip_mask = mask64, .enc_dest_ip = dst6, .enc_dest_ip_mask = mask48 });
    req = try build(&f);
    try testing.expectEqualSlices(u8, mask64.toBytes(), findAttr(options(&req), filter.TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK).?);
    try testing.expectEqualSlices(u8, mask48.toBytes(), findAttr(options(&req), filter.TCA_FLOWER_KEY_ENC_IPV6_DST_MASK).?);
    try testing.expectEqualSlices(u8, dst6.toBytes(), findAttr(options(&req), filter.TCA_FLOWER_KEY_ENC_IPV6_DST).?);
    try testing.expectEqualDeep(f, try roundTrip(&f));
}

test "flower decodes TCA_FLOWER_FLAGS with the classifier flag bits (upstream d450941)" {
    const cases = [_]struct { flags: u32, skip_hw: bool, skip_sw: bool }{
        .{ .flags = 0, .skip_hw = false, .skip_sw = false },
        .{ .flags = filter.TCA_CLS_FLAGS_SKIP_HW, .skip_hw = true, .skip_sw = false },
        .{ .flags = filter.TCA_CLS_FLAGS_SKIP_SW, .skip_hw = false, .skip_sw = true },
        .{ .flags = filter.TCA_CLS_FLAGS_SKIP_HW | filter.TCA_CLS_FLAGS_SKIP_SW, .skip_hw = true, .skip_sw = true },
        // What the kernel reports for a software-only filter.
        .{ .flags = filter.TCA_CLS_FLAGS_SKIP_HW | filter.TCA_CLS_FLAGS_NOT_IN_HW, .skip_hw = true, .skip_sw = false },
        // The in-hardware status bits are not the skip bits.
        .{ .flags = filter.TCA_CLS_FLAGS_IN_HW, .skip_hw = false, .skip_sw = false },
        .{ .flags = filter.TCA_CLS_FLAGS_NOT_IN_HW | filter.TCA_CLS_FLAGS_VERBOSE, .skip_hw = false, .skip_sw = false },
        .{ .flags = filter.TCA_CLS_FLAGS_SKIP_SW | filter.TCA_CLS_FLAGS_IN_HW, .skip_hw = false, .skip_sw = true },
    };
    for (cases) |case| {
        var msg = Msg{};
        msg.filterHeader("flower");
        const opts = msg.begin(filter.TCA_OPTIONS);
        msg.put(filter.TCA_FLOWER_FLAGS, &nl.uint32Attr(case.flags));
        msg.end(opts);
        const fl = filter.parseFilterMsg(msg.bytes()).?.kind.flower;
        try testing.expectEqual(case.skip_hw, fl.skip_hw);
        try testing.expectEqual(case.skip_sw, fl.skip_sw);
    }
    try testing.expectEqual(@as(u32, 1), filter.TCA_CLS_FLAGS_SKIP_HW);
    try testing.expectEqual(@as(u32, 2), filter.TCA_CLS_FLAGS_SKIP_SW);

    // The flags survive a round trip in each combination.
    for ([_][2]bool{ .{ true, false }, .{ false, true }, .{ true, true } }) |pair| {
        const f = flowerFilter(.{ .skip_hw = pair[0], .skip_sw = pair[1] });
        var req = try build(&f);
        const want: u32 = (if (pair[0]) @as(u32, 1) else 0) | (if (pair[1]) @as(u32, 2) else 0);
        try testing.expectEqualSlices(u8, &nl.uint32Attr(want), findAttr(options(&req), filter.TCA_FLOWER_FLAGS).?);
        const parsed = (try roundTrip(&f)).kind.flower;
        try testing.expectEqual(pair[0], parsed.skip_hw);
        try testing.expectEqual(pair[1], parsed.skip_sw);
    }
}

test "flower IPv6 keys" {
    const src = try types.parseIP("2001:db8::1");
    const dst = try types.parseIP("2001:db8::2");
    const mask = try types.parseIP("ffff:ffff:ffff:ffff::");
    const f = flowerFilter(.{ .eth_type = filter.ETH_P_IPV6, .src_ip = src, .dest_ip = dst, .dest_ip_mask = mask });
    var req = try build(&f);
    const opts = options(&req);
    try testing.expectEqualSlices(u8, &.{ 0x86, 0xdd }, findAttr(opts, filter.TCA_FLOWER_KEY_ETH_TYPE).?);
    try testing.expectEqualSlices(u8, src.toBytes(), findAttr(opts, filter.TCA_FLOWER_KEY_IPV6_SRC).?);
    try testing.expectEqualSlices(u8, &@as([16]u8, @splat(0xff)), findAttr(opts, filter.TCA_FLOWER_KEY_IPV6_SRC_MASK).?);
    try testing.expectEqualSlices(u8, dst.toBytes(), findAttr(opts, filter.TCA_FLOWER_KEY_IPV6_DST).?);
    try testing.expectEqualSlices(u8, mask.toBytes(), findAttr(opts, filter.TCA_FLOWER_KEY_IPV6_DST_MASK).?);
    try testing.expect(findAttr(opts, filter.TCA_FLOWER_KEY_IPV4_SRC) == null);
    try testing.expect(findAttr(opts, filter.TCA_FLOWER_KEY_IPV4_DST) == null);

    const parsed = (try roundTrip(&f)).kind.flower;
    try testing.expect(parsed.src_ip.?.eql(src));
    try testing.expect(parsed.dest_ip.?.eql(dst));
    try testing.expect(parsed.dest_ip_mask.?.eql(mask));
    try testing.expectEqual(filter.ETH_P_IPV6, parsed.eth_type);
}

test "flower address and mask families must agree; v4-mapped addresses are IPv4" {
    var f = flowerFilter(.{ .src_ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .src_ip_mask = try types.parseIP("ffff::") });
    try testing.expectError(error.InvalidFilter, build(&f));
    f = flowerFilter(.{ .dest_ip = try types.parseIP("2001:db8::1"), .dest_ip_mask = .{ .v4 = .{ 255, 0, 0, 0 } } });
    try testing.expectError(error.InvalidFilter, build(&f));

    f = flowerFilter(.{ .dest_ip = (nl.Address{ .v4 = .{ 10, 0, 0, 1 } }).toV4Mapped() });
    var req = try build(&f);
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 1 }, findAttr(options(&req), filter.TCA_FLOWER_KEY_IPV4_DST).?);
    try testing.expect(findAttr(options(&req), filter.TCA_FLOWER_KEY_IPV6_DST) == null);
}

test "flower ports follow the IP protocol" {
    const protos = [_]struct { proto: u8, src: u16, dst: u16 }{
        .{ .proto = filter.IPPROTO_TCP, .src = filter.TCA_FLOWER_KEY_TCP_SRC, .dst = filter.TCA_FLOWER_KEY_TCP_DST },
        .{ .proto = filter.IPPROTO_UDP, .src = filter.TCA_FLOWER_KEY_UDP_SRC, .dst = filter.TCA_FLOWER_KEY_UDP_DST },
        .{ .proto = filter.IPPROTO_SCTP, .src = filter.TCA_FLOWER_KEY_SCTP_SRC, .dst = filter.TCA_FLOWER_KEY_SCTP_DST },
    };
    for (protos) |p| {
        const f = flowerFilter(.{ .eth_type = filter.ETH_P_IP, .ip_proto = p.proto, .src_port = 1111, .dest_port = 8080 });
        var req = try build(&f);
        const opts = options(&req);
        try testing.expectEqualSlices(u8, &.{p.proto}, findAttr(opts, filter.TCA_FLOWER_KEY_IP_PROTO).?);
        try testing.expectEqualSlices(u8, &.{ 0x04, 0x57 }, findAttr(opts, p.src).?);
        try testing.expectEqualSlices(u8, &.{ 0x1f, 0x90 }, findAttr(opts, p.dst).?);
        // Only this protocol's port attributes are present.
        for (protos) |other| {
            if (other.proto == p.proto) continue;
            try testing.expect(findAttr(opts, other.src) == null);
            try testing.expect(findAttr(opts, other.dst) == null);
        }
        try testing.expectEqualDeep(f, try roundTrip(&f));
    }

    // Ports the kernel would ignore are refused: ICMP has none, and without
    // a protocol they mean nothing.
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .eth_type = filter.ETH_P_IP, .ip_proto = filter.IPPROTO_ICMP, .src_port = 1 })));
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .eth_type = filter.ETH_P_IP, .dest_port = 2 })));
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .eth_type = filter.ETH_P_IP, .dst_port_range_min = 1, .dst_port_range_max = 2 })));
}

test "flower ip_proto needs an IP Ethernet type" {
    // The kernel ignores ip_proto, and with it the ports, for anything else.
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .ip_proto = filter.IPPROTO_TCP })));
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .eth_type = 0x0806, .ip_proto = filter.IPPROTO_TCP })));
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .vlan_id = 5, .ip_proto = filter.IPPROTO_TCP })));

    // Unset, it is taken from the protocol of the filter.
    var f = flowerFilter(.{ .ip_proto = filter.IPPROTO_TCP, .dest_port = 80 });
    f.attrs.protocol = filter.ETH_P_IPV6;
    var req = try build(&f);
    try testing.expectEqualSlices(u8, &.{ 0x86, 0xdd }, findAttr(options(&req), filter.TCA_FLOWER_KEY_ETH_TYPE).?);
}

test "flower port ranges; vlan id implies 802.1Q" {
    var f = flowerFilter(.{
        .eth_type = filter.ETH_P_IP,
        .ip_proto = filter.IPPROTO_TCP,
        .src_port_range_min = 1000,
        .src_port_range_max = 2000,
    });
    var req = try build(&f);
    var opts = options(&req);
    try testing.expectEqualSlices(u8, &.{ 0x03, 0xe8 }, findAttr(opts, filter.TCA_FLOWER_KEY_PORT_SRC_MIN).?);
    try testing.expectEqualSlices(u8, &.{ 0x07, 0xd0 }, findAttr(opts, filter.TCA_FLOWER_KEY_PORT_SRC_MAX).?);
    try testing.expect(findAttr(opts, filter.TCA_FLOWER_KEY_PORT_DST_MIN) == null);
    try testing.expect(findAttr(opts, filter.TCA_FLOWER_KEY_PORT_DST_MAX) == null);

    // A range may start at port 0.
    f.kind.flower.dst_port_range_max = 4000;
    req = try build(&f);
    opts = options(&req);
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, findAttr(opts, filter.TCA_FLOWER_KEY_PORT_DST_MIN).?);
    try testing.expectEqualSlices(u8, &.{ 0x0f, 0xa0 }, findAttr(opts, filter.TCA_FLOWER_KEY_PORT_DST_MAX).?);
    try testing.expectEqualDeep(f, try roundTrip(&f));

    f = flowerFilter(.{ .vlan_id = 100 });
    req = try build(&f);
    // The VLAN id is in host byte order, unlike the ports. The kernel only
    // looks at it for a VLAN Ethernet type.
    try testing.expectEqualSlices(u8, &nl.uint16Attr(100), findAttr(options(&req), filter.TCA_FLOWER_KEY_VLAN_ID).?);
    try testing.expectEqualSlices(u8, &.{ 0x81, 0x00 }, findAttr(options(&req), filter.TCA_FLOWER_KEY_ETH_TYPE).?);
    const parsed = (try roundTrip(&f)).kind.flower;
    try testing.expectEqual(@as(u16, 100), parsed.vlan_id);
    try testing.expectEqual(filter.ETH_P_8021Q, parsed.eth_type);
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .vlan_id = 100, .eth_type = filter.ETH_P_IP })));
    try testing.expectError(error.InvalidFilter, build(&flowerFilter(.{ .vlan_id = 4096 })));
}

test "flower with nothing set sends only flags and an empty action table" {
    const f = flowerFilter(.{});
    var req = try build(&f);
    const opts = options(&req);
    try testing.expectEqual(@as(usize, 2), countAttrs(opts));
    try testing.expectEqual(@as(usize, 0), findAttr(opts, filter.TCA_FLOWER_ACT).?.len);
    try testing.expectEqualDeep(f, try roundTrip(&f));
}

// =============================================================================
// Actions
// =============================================================================

test "action constructors pick the customary verdict" {
    try testing.expectEqual(filter.TC_ACT_STOLEN, Action.init(.{ .mirred = .{} }).attrs.action);
    try testing.expectEqual(filter.TC_ACT_OK, Action.init(.{ .gact = .{} }).attrs.action);
    try testing.expectEqual(filter.TC_ACT_OK, Action.init(.{ .bpf = .{} }).attrs.action);
    try testing.expectEqual(filter.TC_ACT_PIPE, Action.init(.{ .connmark = .{} }).attrs.action);
    try testing.expectEqual(filter.TC_ACT_PIPE, Action.init(.{ .pedit = .{} }).attrs.action);
    try testing.expectEqual(filter.TC_ACT_SHOT, Action.generic(filter.TC_ACT_SHOT).attrs.action);
    const redirect = Action.redirect(5);
    try testing.expectEqual(@as(i32, 5), redirect.kind.mirred.ifindex);
    try testing.expectEqual(filter.TCA_EGRESS_REDIR, redirect.kind.mirred.mirred_action);
}

test "action table entries are numbered from one, in order" {
    const f = try matchallWith(&.{
        Action.init(.{ .connmark = .{ .zone = 1 } }),
        Action.init(.{ .csum = .{ .update_flags = 1 } }),
        Action.redirect(4),
    });
    var req = try build(&f);
    const table = findAttr(options(&req), filter.TCA_MATCHALL_ACT).?;
    try testing.expectEqual(@as(usize, 3), countAttrs(table));
    try testing.expect(findAttr(table, 0) == null);
    _ = try actionOptions(table, 1, "connmark");
    _ = try actionOptions(table, 2, "csum");
    _ = try actionOptions(table, 3, "mirred");

    const parsed = (try roundTrip(&f)).kind.matchall.actions;
    try testing.expectEqual(@as(usize, 3), parsed.slice().len);
    try testing.expect(parsed.items[0].kind == .connmark);
    try testing.expect(parsed.items[1].kind == .csum);
    try testing.expect(parsed.items[2].kind == .mirred);
}

test "gact action carries the common tc_gen fields" {
    var action = Action.generic(filter.TC_ACT_SHOT);
    action.attrs.index = 7;
    action.attrs.capab = 2;
    action.attrs.refcnt = 3;
    action.attrs.bindcnt = 4;
    const built = try BuiltAction.init(action);
    const opts = try built.opts("gact");
    try testing.expectEqual(@as(usize, 1), countAttrs(opts));
    const parms = findAttr(opts, filter.TCA_GACT_PARMS).?;
    try testing.expectEqual(@as(usize, 20), parms.len);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(7) ++ nl.uint32Attr(2) ++ nl.uint32Attr(2) ++ nl.uint32Attr(3) ++ nl.uint32Attr(4)), parms);
    try testing.expectEqualDeep(action, try roundTripAction(action));
}

test "gact goto chain" {
    const action = Action.generic(filter.gotoChain(20));
    const built = try BuiltAction.init(action);
    const gen = nl.bytesAsValue(filter.TcGen, findAttr(try built.opts("gact"), filter.TCA_GACT_PARMS).?);
    try testing.expectEqual(@as(i32, 0x20000014), gen.action);

    const parsed = try roundTripAction(action);
    try testing.expectEqual(@as(u32, 20), parsed.kind.gact.chain);
    try testing.expect(filter.isGotoChain(parsed.attrs.action));
    // Other verdicts leave the chain alone.
    try testing.expectEqual(@as(u32, 0), (try roundTripAction(Action.generic(filter.TC_ACT_JUMP | 5))).kind.gact.chain);
    try testing.expectEqual(filter.TC_ACT_UNSPEC, (try roundTripAction(Action.generic(filter.TC_ACT_UNSPEC))).attrs.action);
}

test "mirred action" {
    var action = Action.init(.{ .mirred = .{ .mirred_action = filter.TCA_INGRESS_MIRROR, .ifindex = 12 } });
    action.attrs.action = filter.TC_ACT_PIPE;
    const built = try BuiltAction.init(action);
    const parms = findAttr(try built.opts("mirred"), filter.TCA_MIRRED_PARMS).?;
    try testing.expectEqual(@as(usize, 28), parms.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(3), parms[8..12]);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(4), parms[20..24]);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(12), parms[24..28]);
    try testing.expectEqualDeep(action, try roundTripAction(action));

    action.kind.mirred.ifindex = -1;
    try testing.expectError(error.InvalidAction, BuiltAction.init(action));
}

test "bpf action" {
    const action = Action.init(.{ .bpf = .{ .fd = 9, .name = try filter.Name.init("act") } });
    const built = try BuiltAction.init(action);
    const opts = try built.opts("bpf");
    try testing.expectEqual(@as(usize, 20), findAttr(opts, filter.TCA_ACT_BPF_PARMS).?.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(9), findAttr(opts, filter.TCA_ACT_BPF_FD).?);
    try testing.expectEqualSlices(u8, "act\x00", findAttr(opts, filter.TCA_ACT_BPF_NAME).?);
    try testing.expectEqualDeep(action, try roundTripAction(action));

    // An unnamed program still sends an (empty) name; a program is required.
    const unnamed = try BuiltAction.init(Action.init(.{ .bpf = .{ .fd = 0 } }));
    try testing.expectEqualSlices(u8, "\x00", findAttr(try unnamed.opts("bpf"), filter.TCA_ACT_BPF_NAME).?);
    try testing.expectError(error.InvalidAction, BuiltAction.init(Action.init(.{ .bpf = .{} })));
}

test "police action" {
    var action = Action.init(.{ .police = .{
        .rate = 12500,
        .burst = 1600,
        .mtu = 1500,
        .mpu = 64,
        .overhead = 4,
        .exceed_action = filter.TC_POLICE_SHOT,
    } });
    action.attrs.index = 3;
    const built = try BuiltAction.init(action);
    const opts = try built.opts("police");

    const tbf = nl.bytesAsValue(filter.TcPolice, findAttr(opts, filter.TCA_POLICE_TBF).?);
    try testing.expectEqual(@as(usize, 56), findAttr(opts, filter.TCA_POLICE_TBF).?.len);
    try testing.expectEqual(@as(u32, 3), tbf.index);
    try testing.expectEqual(filter.TC_POLICE_SHOT, tbf.action);
    // The burst is sent as the time it takes at the given rate.
    try testing.expectEqual(@as(u32, 2000000), tbf.burst);
    try testing.expectEqual(@as(u32, 1500), tbf.mtu);
    try testing.expectEqual(@as(u32, 12500), tbf.rate.rate);
    try testing.expectEqual(@as(u16, 64), tbf.rate.mpu);
    try testing.expectEqual(@as(u16, 4), tbf.rate.overhead);
    try testing.expectEqual(@as(u8, 3), tbf.rate.cell_log);
    try testing.expectEqual(@as(i16, -1), tbf.rate.cell_align);
    try testing.expectEqual(filter.TC_LINKLAYER_ETHERNET, tbf.rate.linklayer);
    try testing.expectEqual(@as(u32, 0), tbf.peakrate.rate);
    try testing.expectEqual(@as(u8, 0), tbf.peakrate.cell_log);

    const rtab = findAttr(opts, filter.TCA_POLICE_RATE).?;
    try testing.expectEqual(@as(usize, 1024), rtab.len);
    // 8 bytes are below the MPU of 64: 5120 usec, 80000 ticks.
    try testing.expectEqualSlices(u8, &nl.uint32Attr(80000), rtab[0..4]);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(filter.xmitTime(test_clock, 12500, 2048)), rtab[1020..1024]);

    try testing.expect(findAttr(opts, filter.TCA_POLICE_PEAKRATE) == null);
    try testing.expect(findAttr(opts, filter.TCA_POLICE_AVRATE) == null);
    // TC_POLICE_OK is the kernel's default result and is not sent.
    try testing.expect(findAttr(opts, filter.TCA_POLICE_RESULT) == null);

    // The kernel does not report the MPU or cell logs back.
    var want = action;
    want.kind.police.mpu = 0;
    try testing.expectEqualDeep(want, try roundTripAction(action));

    // Peak rate, average rate and a non-default result.
    action.kind.police.peak_rate = 25000;
    action.kind.police.av_rate = 999;
    action.kind.police.not_exceed_action = filter.TC_POLICE_UNSPEC;
    const full = try BuiltAction.init(action);
    const full_opts = try full.opts("police");
    try testing.expectEqual(@as(usize, 1024), findAttr(full_opts, filter.TCA_POLICE_PEAKRATE).?.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(999), findAttr(full_opts, filter.TCA_POLICE_AVRATE).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xffffffff), findAttr(full_opts, filter.TCA_POLICE_RESULT).?);
    const parsed = (try roundTripAction(action)).kind.police;
    try testing.expectEqual(@as(u32, 25000), parsed.peak_rate);
    try testing.expectEqual(@as(u32, 999), parsed.av_rate);
    try testing.expectEqual(filter.TC_POLICE_UNSPEC, parsed.not_exceed_action);
    try testing.expectEqual(@as(u32, 1600), parsed.burst);

    // Without a rate no table is sent and the burst stays zero.
    const idle = try BuiltAction.init(Action.init(.{ .police = .{ .burst = 1600 } }));
    const idle_opts = try idle.opts("police");
    try testing.expectEqual(@as(usize, 1), countAttrs(idle_opts));
    try testing.expectEqual(@as(u32, 0), nl.bytesAsValue(filter.TcPolice, findAttr(idle_opts, filter.TCA_POLICE_TBF).?).burst);

    // The kernel refuses a cell log of 0, which a small MTU would derive.
    const small = try BuiltAction.init(Action.init(.{ .police = .{ .rate = 12500, .peak_rate = 25000, .burst = 1600, .mtu = 200 } }));
    const small_tbf = nl.bytesAsValue(filter.TcPolice, findAttr(try small.opts("police"), filter.TCA_POLICE_TBF).?);
    try testing.expectEqual(@as(u8, 1), small_tbf.rate.cell_log);
    try testing.expectEqual(@as(u8, 1), small_tbf.peakrate.cell_log);

    action.kind.police.pcell_log = 99;
    try testing.expectError(error.InvalidAction, BuiltAction.init(action));
}

test "skbedit action sends only the fields that are set" {
    const none = try BuiltAction.init(Action.init(.{ .skbedit = .{} }));
    try testing.expectEqual(@as(usize, 1), countAttrs(try none.opts("skbedit")));
    try testing.expectEqual(@as(usize, 20), findAttr(try none.opts("skbedit"), filter.TCA_SKBEDIT_PARMS).?.len);

    // Zero is a value, not "unset".
    const action = Action.init(.{ .skbedit = .{ .queue_mapping = 0, .ptype = 3, .priority = 0xfff10001, .mark = 0, .mask = 0xff } });
    const built = try BuiltAction.init(action);
    const opts = try built.opts("skbedit");
    try testing.expectEqualSlices(u8, &nl.uint16Attr(0), findAttr(opts, filter.TCA_SKBEDIT_QUEUE_MAPPING).?);
    try testing.expectEqualSlices(u8, &nl.uint16Attr(3), findAttr(opts, filter.TCA_SKBEDIT_PTYPE).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xfff10001), findAttr(opts, filter.TCA_SKBEDIT_PRIORITY).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), findAttr(opts, filter.TCA_SKBEDIT_MARK).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xff), findAttr(opts, filter.TCA_SKBEDIT_MASK).?);
    try testing.expectEqualDeep(action, try roundTripAction(action));

    const only_mark = Action.init(.{ .skbedit = .{ .mark = 5 } });
    const parsed = (try roundTripAction(only_mark)).kind.skbedit;
    try testing.expectEqual(@as(?u32, 5), parsed.mark);
    try testing.expectEqual(@as(?u32, null), parsed.mask);
    try testing.expectEqual(@as(?u16, null), parsed.queue_mapping);
}

test "tunnel_key action" {
    var action = Action.init(.{ .tunnel_key = .{
        .action = filter.TCA_TUNNEL_KEY_ACT_SET,
        .src_addr = .{ .v4 = .{ 10, 10, 10, 1 } },
        .dst_addr = .{ .v4 = .{ 10, 10, 10, 2 } },
        .key_id = 0x00123456,
        .dest_port = 8472,
    } });
    var built = try BuiltAction.init(action);
    var opts = try built.opts("tunnel_key");
    const parms = findAttr(opts, filter.TCA_TUNNEL_KEY_PARMS).?;
    try testing.expectEqual(@as(usize, 24), parms.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(1), parms[20..24]);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x12, 0x34, 0x56 }, findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_KEY_ID).?);
    try testing.expectEqualSlices(u8, &.{ 10, 10, 10, 1 }, findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_IPV4_SRC).?);
    try testing.expectEqualSlices(u8, &.{ 10, 10, 10, 2 }, findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_IPV4_DST).?);
    try testing.expectEqualSlices(u8, &.{ 0x21, 0x18 }, findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_DST_PORT).?);
    try testing.expect(findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_IPV6_SRC) == null);
    try testing.expectEqualDeep(action, try roundTripAction(action));

    // IPv6 endpoints, no port.
    action.kind.tunnel_key.src_addr = try types.parseIP("2001:db8::1");
    action.kind.tunnel_key.dst_addr = try types.parseIP("2001:db8::2");
    action.kind.tunnel_key.dest_port = 0;
    built = try BuiltAction.init(action);
    opts = try built.opts("tunnel_key");
    try testing.expectEqual(@as(usize, 16), findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_IPV6_SRC).?.len);
    try testing.expectEqualSlices(u8, action.kind.tunnel_key.dst_addr.?.toBytes(), findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_IPV6_DST).?);
    try testing.expect(findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_IPV4_SRC) == null);
    try testing.expect(findAttr(opts, filter.TCA_TUNNEL_KEY_ENC_DST_PORT) == null);
    try testing.expectEqualDeep(action, try roundTripAction(action));

    // Setting needs both endpoints.
    action.kind.tunnel_key.dst_addr = null;
    try testing.expectError(error.InvalidAction, BuiltAction.init(action));
    action.kind.tunnel_key.dst_addr = action.kind.tunnel_key.src_addr;
    action.kind.tunnel_key.src_addr = null;
    try testing.expectError(error.InvalidAction, BuiltAction.init(action));

    // Releasing sends the parameters only.
    const release = Action.init(.{ .tunnel_key = .{ .action = filter.TCA_TUNNEL_KEY_ACT_RELEASE } });
    built = try BuiltAction.init(release);
    try testing.expectEqual(@as(usize, 1), countAttrs(try built.opts("tunnel_key")));
    try testing.expectEqualDeep(release, try roundTripAction(release));
}

test "connmark and csum actions" {
    const connmark = Action.init(.{ .connmark = .{ .zone = 0x1234 } });
    var built = try BuiltAction.init(connmark);
    var parms = findAttr(try built.opts("connmark"), filter.TCA_CONNMARK_PARMS).?;
    try testing.expectEqual(@as(usize, 24), parms.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(3), parms[8..12]);
    try testing.expectEqualSlices(u8, &(nl.uint16Attr(0x1234) ++ [2]u8{ 0, 0 }), parms[20..24]);
    try testing.expectEqualDeep(connmark, try roundTripAction(connmark));

    const flags = filter.TCA_CSUM_UPDATE_FLAG_IPV4HDR | filter.TCA_CSUM_UPDATE_FLAG_TCP | filter.TCA_CSUM_UPDATE_FLAG_SCTP;
    const csum = Action.init(.{ .csum = .{ .update_flags = flags } });
    built = try BuiltAction.init(csum);
    parms = findAttr(try built.opts("csum"), filter.TCA_CSUM_PARMS).?;
    try testing.expectEqual(@as(usize, 24), parms.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(73), parms[20..24]);
    try testing.expectEqualDeep(csum, try roundTripAction(csum));
}

test "vlan action" {
    const push = Action.init(.{ .vlan = .{ .action = filter.TCA_VLAN_ACT_PUSH, .vlan_id = 4094 } });
    var built = try BuiltAction.init(push);
    var opts = try built.opts("vlan");
    try testing.expectEqualSlices(u8, &nl.uint32Attr(2), findAttr(opts, filter.TCA_VLAN_PARMS).?[20..24]);
    try testing.expectEqualSlices(u8, &nl.uint16Attr(4094), findAttr(opts, filter.TCA_VLAN_PUSH_VLAN_ID).?);
    try testing.expectEqualDeep(push, try roundTripAction(push));

    const pop = Action.init(.{ .vlan = .{ .action = filter.TCA_VLAN_ACT_POP } });
    built = try BuiltAction.init(pop);
    opts = try built.opts("vlan");
    try testing.expectEqual(@as(usize, 1), countAttrs(opts));
    try testing.expectEqualDeep(pop, try roundTripAction(pop));

    try testing.expectError(error.InvalidAction, BuiltAction.init(Action.init(.{ .vlan = .{ .action = filter.TCA_VLAN_ACT_PUSH } })));
}

// One pedit key as the kernel sees it: the bytes to keep, the bytes to xor
// in, and the offset of the 32-bit word within the header.
fn expectPeditKey(parms: []const u8, index: usize, mask: [4]u8, val: [4]u8, off: u32) !void {
    const key = parms[24 + index * 24 ..][0..24];
    try testing.expectEqualSlices(u8, &mask, key[0..4]);
    try testing.expectEqualSlices(u8, &val, key[4..8]);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(off), key[8..12]);
    try testing.expectEqualSlices(u8, &@as([12]u8, @splat(0)), key[12..24]);
}

// The header types listed in TCA_PEDIT_KEYS_EX, in order.
fn expectPeditHeaderTypes(opts: []const u8, want: []const u16) !void {
    const keys_ex = findAttr(opts, filter.TCA_PEDIT_KEYS_EX).?;
    var iter = nl.parseAttrs(keys_ex);
    var i: usize = 0;
    while (iter.next()) |key| : (i += 1) {
        try testing.expectEqual(filter.TCA_PEDIT_KEY_EX, key.type_);
        try testing.expect(i < want.len);
        try testing.expectEqualSlices(u8, &nl.uint16Attr(want[i]), findAttr(key.data, filter.TCA_PEDIT_KEY_EX_HTYPE).?);
        try testing.expectEqualSlices(u8, &nl.uint16Attr(filter.TCA_PEDIT_KEY_EX_CMD_SET), findAttr(key.data, filter.TCA_PEDIT_KEY_EX_CMD).?);
    }
    try testing.expectEqual(want.len, i);
}

test "pedit action rewrites MACs, IPv4 addresses and ports" {
    const action = Action.init(.{ .pedit = .{
        .proto = filter.IPPROTO_TCP,
        .src_mac = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .dst_mac = .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        .src_ip = .{ .v4 = .{ 172, 16, 0, 1 } },
        .dst_ip = .{ .v4 = .{ 172, 16, 0, 2 } },
        .src_port = 0x1234,
        .dst_port = 0x5678,
    } });
    const built = try BuiltAction.init(action);
    const opts = try built.opts("pedit");
    const parms = findAttr(opts, filter.TCA_PEDIT_PARMS_EX).?;
    try testing.expectEqual(@as(usize, 24 + 8 * 24), parms.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(3), parms[8..12]);
    try testing.expectEqualSlices(u8, &.{ 8, 0, 0, 0 }, parms[20..24]);

    // Source MAC: the last two bytes of the word at 4, then the word at 8.
    try expectPeditKey(parms, 0, .{ 0xff, 0xff, 0, 0 }, .{ 0, 0, 0x00, 0x11 }, 4);
    try expectPeditKey(parms, 1, .{ 0, 0, 0, 0 }, .{ 0x22, 0x33, 0x44, 0x55 }, 8);
    // Destination MAC: the word at 0, then the first two bytes of the word at 4.
    try expectPeditKey(parms, 2, .{ 0, 0, 0, 0 }, .{ 0x66, 0x77, 0x88, 0x99 }, 0);
    try expectPeditKey(parms, 3, .{ 0, 0, 0xff, 0xff }, .{ 0xaa, 0xbb, 0, 0 }, 4);
    try expectPeditKey(parms, 4, .{ 0, 0, 0, 0 }, .{ 172, 16, 0, 1 }, 12);
    try expectPeditKey(parms, 5, .{ 0, 0, 0, 0 }, .{ 172, 16, 0, 2 }, 16);
    // Ports share the first word of the TCP header.
    try expectPeditKey(parms, 6, .{ 0, 0, 0xff, 0xff }, .{ 0x12, 0x34, 0, 0 }, 0);
    try expectPeditKey(parms, 7, .{ 0xff, 0xff, 0, 0 }, .{ 0, 0, 0x56, 0x78 }, 0);

    const eth = filter.TCA_PEDIT_KEY_EX_HDR_TYPE_ETH;
    const ip4 = filter.TCA_PEDIT_KEY_EX_HDR_TYPE_IP4;
    const tcp = filter.TCA_PEDIT_KEY_EX_HDR_TYPE_TCP;
    try expectPeditHeaderTypes(opts, &.{ eth, eth, eth, eth, ip4, ip4, tcp, tcp });

    try testing.expectEqualDeep(action, try roundTripAction(action));
}

test "pedit action rewrites IPv6 addresses word by word" {
    const src = try types.parseIP("2001:db8::1");
    const dst = try types.parseIP("2001:db8:1:2:3:4:5:6");
    const action = Action.init(.{ .pedit = .{ .proto = filter.IPPROTO_UDP, .src_ip = src, .dst_ip = dst, .dst_port = 53 } });
    const built = try BuiltAction.init(action);
    const opts = try built.opts("pedit");
    const parms = findAttr(opts, filter.TCA_PEDIT_PARMS_EX).?;
    try testing.expectEqual(@as(usize, 24 + 9 * 24), parms.len);
    for (0..4) |i| {
        try expectPeditKey(parms, i, @splat(0), src.v6[i * 4 ..][0..4].*, @intCast(8 + i * 4));
        try expectPeditKey(parms, 4 + i, @splat(0), dst.v6[i * 4 ..][0..4].*, @intCast(24 + i * 4));
    }
    try expectPeditKey(parms, 8, .{ 0xff, 0xff, 0, 0 }, .{ 0, 0, 0, 53 }, 0);

    const ip6 = filter.TCA_PEDIT_KEY_EX_HDR_TYPE_IP6;
    try expectPeditHeaderTypes(opts, &.{ ip6, ip6, ip6, ip6, ip6, ip6, ip6, ip6, filter.TCA_PEDIT_KEY_EX_HDR_TYPE_UDP });

    try testing.expectEqualDeep(action, try roundTripAction(action));

    // Either address alone round-trips too.
    const only_dst = Action.init(.{ .pedit = .{ .dst_ip = dst } });
    try testing.expectEqualDeep(only_dst, try roundTripAction(only_dst));
    const only_src_mac = Action.init(.{ .pedit = .{ .src_mac = .{ 1, 2, 3, 4, 5, 6 } } });
    try testing.expectEqualDeep(only_src_mac, try roundTripAction(only_src_mac));
    const only_dst_mac = Action.init(.{ .pedit = .{ .dst_mac = .{ 1, 2, 3, 4, 5, 6 } } });
    try testing.expectEqualDeep(only_dst_mac, try roundTripAction(only_dst_mac));
}

test "pedit action rejects ports without TCP or UDP, and empty edits" {
    try testing.expectError(error.InvalidAction, BuiltAction.init(Action.init(.{ .pedit = .{ .src_port = 80 } })));
    try testing.expectError(error.InvalidAction, BuiltAction.init(Action.init(.{ .pedit = .{ .proto = filter.IPPROTO_SCTP, .dst_port = 80 } })));
    try testing.expectError(error.InvalidAction, BuiltAction.init(Action.init(.{ .pedit = .{} })));
    try testing.expectError(error.InvalidAction, BuiltAction.init(Action.init(.{ .pedit = .{ .proto = filter.IPPROTO_TCP } })));
}

test "pedit dump with mismatched key lists decodes the common fields only" {
    var msg = Msg{};
    msg.filterHeader("matchall");
    const opts = msg.begin(filter.TCA_OPTIONS);
    const table = msg.begin(filter.TCA_MATCHALL_ACT);
    const entry = msg.begin(1);
    msg.putStr(filter.TCA_ACT_KIND, "pedit");
    const act_opts = msg.begin(filter.TCA_ACT_OPTIONS);
    const parms = msg.begin(filter.TCA_PEDIT_PARMS);
    msg.raw(std.mem.asBytes(&filter.TcPeditSel{ .gen = .{ .index = 4, .action = filter.TC_ACT_PIPE }, .nkeys = 1 }));
    msg.raw(std.mem.asBytes(&filter.TcPeditKey{ .val = std.mem.readInt(u32, &.{ 10, 0, 0, 1 }, native_endian), .off = 12 }));
    msg.end(parms);
    msg.end(act_opts);
    msg.end(entry);
    msg.end(table);
    msg.end(opts);

    // Without TCA_PEDIT_KEYS_EX the header type of the key is unknown.
    const action = filter.parseFilterMsg(msg.bytes()).?.kind.matchall.actions.slice()[0];
    try testing.expectEqual(@as(u32, 4), action.attrs.index);
    try testing.expectEqual(filter.TC_ACT_PIPE, action.attrs.action);
    try testing.expectEqualDeep(filter.PeditAction{}, action.kind.pedit);
}

test "pedit dump that adds to a field is not decoded as setting it" {
    var f = try matchallWith(&.{Action.init(.{ .pedit = .{ .proto = filter.IPPROTO_TCP, .dst_port = 1 } })});
    var req = try build(&f);
    // Turn the only key's command into TCA_PEDIT_KEY_EX_CMD_ADD.
    const table = findAttr(options(&req), filter.TCA_MATCHALL_ACT).?;
    const keys_ex = findAttr(try actionOptions(table, 1, "pedit"), filter.TCA_PEDIT_KEYS_EX).?;
    const cmd = findAttr(findAttr(keys_ex, filter.TCA_PEDIT_KEY_EX).?, filter.TCA_PEDIT_KEY_EX_CMD).?;
    const off = @intFromPtr(cmd.ptr) - @intFromPtr(&req.data_buf);
    std.mem.writeInt(u16, req.data_buf[off..][0..2], filter.TCA_PEDIT_KEY_EX_CMD_ADD, native_endian);

    f = filter.parseFilterMsg(payload(&req)).?;
    try testing.expectEqualDeep(filter.PeditAction{}, f.kind.matchall.actions.items[0].kind.pedit);
}

test "sample action" {
    const action = Action.init(.{ .sample = .{ .group = 7, .rate = 100, .trunc_size = 200 } });
    var built = try BuiltAction.init(action);
    var opts = try built.opts("sample");
    try testing.expectEqual(@as(usize, 20), findAttr(opts, filter.TCA_SAMPLE_PARMS).?.len);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(100), findAttr(opts, filter.TCA_SAMPLE_RATE).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(7), findAttr(opts, filter.TCA_SAMPLE_PSAMPLE_GROUP).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(200), findAttr(opts, filter.TCA_SAMPLE_TRUNC_SIZE).?);
    try testing.expectEqualDeep(action, try roundTripAction(action));

    // No truncation unless asked for.
    built = try BuiltAction.init(Action.init(.{ .sample = .{ .group = 7, .rate = 100 } }));
    opts = try built.opts("sample");
    try testing.expect(findAttr(opts, filter.TCA_SAMPLE_TRUNC_SIZE) == null);
}

test "action statistics and timestamps decode; unknown actions are skipped" {
    var msg = Msg{};
    msg.filterHeader("matchall");
    const opts = msg.begin(filter.TCA_OPTIONS);
    const table = msg.begin(filter.TCA_MATCHALL_ACT);

    // An action kind this library does not know.
    var entry = msg.begin(1);
    msg.putStr(filter.TCA_ACT_KIND, "ct");
    msg.put(filter.TCA_ACT_OPTIONS, &.{});
    msg.end(entry);

    entry = msg.begin(2);
    msg.putStr(filter.TCA_ACT_KIND, "gact");
    const stats = msg.begin(filter.TCA_ACT_STATS);
    // struct gnet_stats_basic is padded to 16 bytes.
    var basic: [16]u8 = @splat(0);
    std.mem.writeInt(u64, basic[0..8], 0x1_0000_0002, native_endian);
    std.mem.writeInt(u32, basic[8..12], 42, native_endian);
    msg.put(filter.TCA_STATS_BASIC, &basic);
    msg.put(filter.TCA_STATS_QUEUE, &(nl.uint32Attr(1) ++ nl.uint32Attr(2) ++ nl.uint32Attr(3) ++ nl.uint32Attr(4) ++ nl.uint32Attr(5)));
    msg.put(filter.TCA_STATS_RATE_EST, &(nl.uint32Attr(600) ++ nl.uint32Attr(7)));
    std.mem.writeInt(u64, basic[0..8], 9, native_endian);
    std.mem.writeInt(u32, basic[8..12], 1, native_endian);
    msg.put(filter.TCA_STATS_BASIC_HW, &basic);
    // Too short to be a queue record: ignored.
    msg.put(filter.TCA_STATS_QUEUE, &.{ 1, 2, 3 });
    msg.end(stats);
    const act_opts = msg.begin(filter.TCA_ACT_OPTIONS);
    msg.put(filter.TCA_GACT_PARMS, std.mem.asBytes(&filter.TcGen{ .index = 1, .action = filter.TC_ACT_SHOT, .refcnt = 1, .bindcnt = 1 }));
    msg.put(filter.TCA_GACT_TM, std.mem.asBytes(&filter.Tcf{ .install = 100, .lastuse = 50, .expires = 0, .firstuse = 75 }));
    msg.end(act_opts);
    msg.end(entry);

    // An entry without a kind.
    entry = msg.begin(3);
    msg.put(filter.TCA_ACT_OPTIONS, &.{});
    msg.end(entry);

    msg.end(table);
    msg.end(opts);

    const actions = filter.parseFilterMsg(msg.bytes()).?.kind.matchall.actions;
    try testing.expectEqual(@as(usize, 1), actions.slice().len);
    // Without the action that was skipped it would be a different filter.
    try testing.expect(actions.incomplete);
    try testing.expectError(error.InvalidAction, build(&.{ .kind = .{ .matchall = .{ .actions = actions } } }));
    const action = actions.items[0];
    try testing.expectEqual(filter.TC_ACT_SHOT, action.attrs.action);
    try testing.expectEqual(@as(i32, 1), action.attrs.bindcnt);

    const s = action.attrs.statistics.?;
    try testing.expectEqual(@as(u64, 0x1_0000_0002), s.basic.bytes);
    try testing.expectEqual(@as(u32, 42), s.basic.packets);
    try testing.expectEqual(filter.GnetStatsQueue{ .qlen = 1, .backlog = 2, .drops = 3, .requeues = 4, .overlimits = 5 }, s.queue);
    try testing.expectEqual(filter.GnetStatsRateEst{ .bps = 600, .pps = 7 }, s.rate_est);
    try testing.expectEqual(filter.GnetStatsBasic{ .bytes = 9, .packets = 1 }, s.basic_hw);

    const tm = action.attrs.timestamp.?;
    try testing.expectEqual(filter.ActionTimestamp{ .installed = 100, .last_used = 50, .expires = 0, .first_used = 75 }, tm);

    // Requests never carry statistics or timestamps.
    const built = try BuiltAction.init(action);
    try testing.expectEqual(@as(usize, 1), countAttrs(try built.opts("gact")));
    const parsed = try roundTripAction(action);
    try testing.expect(parsed.attrs.statistics == null);
    try testing.expect(parsed.attrs.timestamp == null);
}

test "truncated action parameters are ignored, not read past" {
    var msg = Msg{};
    msg.filterHeader("matchall");
    const opts = msg.begin(filter.TCA_OPTIONS);
    const table = msg.begin(filter.TCA_MATCHALL_ACT);
    const kinds = [_]struct { name: []const u8, parms: u16 }{
        .{ .name = "mirred", .parms = filter.TCA_MIRRED_PARMS },
        .{ .name = "police", .parms = filter.TCA_POLICE_TBF },
        .{ .name = "pedit", .parms = filter.TCA_PEDIT_PARMS_EX },
        .{ .name = "connmark", .parms = filter.TCA_CONNMARK_PARMS },
        .{ .name = "tunnel_key", .parms = filter.TCA_TUNNEL_KEY_PARMS },
    };
    for (kinds, 1..) |kind, i| {
        const entry = msg.begin(@intCast(i));
        msg.putStr(filter.TCA_ACT_KIND, kind.name);
        const act_opts = msg.begin(filter.TCA_ACT_OPTIONS);
        msg.put(kind.parms, &@as([19]u8, @splat(0xff)));
        msg.put(filter.TCA_TUNNEL_KEY_ENC_KEY_ID, &.{1});
        msg.end(act_opts);
        msg.end(entry);
    }
    msg.end(table);
    msg.end(opts);

    const actions = filter.parseFilterMsgClock(msg.bytes(), test_clock).?.kind.matchall.actions;
    try testing.expectEqual(@as(usize, kinds.len), actions.slice().len);
    for (actions.slice()) |action| try testing.expectEqual(@as(u32, 0), action.attrs.index);
    try testing.expectEqual(@as(i32, 0), actions.items[0].kind.mirred.ifindex);
}

test "a dump with more actions than fit keeps the first max_actions" {
    var msg = Msg{};
    msg.filterHeader("matchall");
    const opts = msg.begin(filter.TCA_OPTIONS);
    const table = msg.begin(filter.TCA_MATCHALL_ACT);
    for (1..filter.max_actions + 4) |i| {
        const entry = msg.begin(@intCast(i));
        msg.putStr(filter.TCA_ACT_KIND, "gact");
        const act_opts = msg.begin(filter.TCA_ACT_OPTIONS);
        msg.put(filter.TCA_GACT_PARMS, std.mem.asBytes(&filter.TcGen{ .index = @intCast(i) }));
        msg.end(act_opts);
        msg.end(entry);
    }
    msg.end(table);
    msg.end(opts);

    const actions = filter.parseFilterMsg(msg.bytes()).?.kind.matchall.actions;
    try testing.expectEqual(@as(usize, filter.max_actions), actions.slice().len);
    try testing.expect(actions.incomplete);
    try testing.expectError(error.InvalidAction, build(&.{ .kind = .{ .matchall = .{ .actions = actions } } }));
    try testing.expectEqual(@as(u32, 1), actions.items[0].attrs.index);
    try testing.expectEqual(@as(u32, filter.max_actions), actions.items[filter.max_actions - 1].attrs.index);
}

test "a request that outgrows the buffer fails and leaves the request untouched" {
    // Each police with both rate tables takes more than 2 KiB.
    const big = Action.init(.{ .police = .{ .rate = 12500, .peak_rate = 25000, .burst = 1600 } });
    const one = try matchallWith(&.{big});
    var req = try build(&one);
    try testing.expect(req.data_len > 2048 and req.data_len < 4096);

    const two = try matchallWith(&.{ big, big });
    req = nl.NetlinkRequest.init(nl.RTM_NEWTFILTER, 0);
    try testing.expectError(error.RequestTooLarge, filter.buildFilterRequestClock(&req, &two, test_clock));
    try testing.expectEqual(@as(u32, 0), req.data_len);

    // A full action list of small actions fits comfortably.
    var full = try matchallWith(&.{});
    for (0..filter.max_actions) |_| try full.kind.matchall.actions.append(Action.init(.{ .pedit = .{ .src_ip = try types.parseIP("2001:db8::1"), .dst_ip = try types.parseIP("2001:db8::2") } }));
    req = try build(&full);
    try testing.expectEqualDeep(full, try roundTrip(&full));
}

test "delete requests identify the filter without its options" {
    var f = Filter{
        .attrs = .{ .link_index = 3, .handle = 0x80000800, .parent = ingress_parent, .priority = 1, .protocol = filter.ETH_P_IP, .chain = 7 },
        .kind = .{ .u32 = .{} },
    };
    const add = try build(&f);
    // The program of a listed bpf action is not known as a descriptor, so
    // this filter cannot be added; it can be deleted.
    try f.kind.u32.actions.append(Action.init(.{ .bpf = .{} }));
    try testing.expectError(error.InvalidAction, build(&f));
    var del = nl.NetlinkRequest.init(nl.RTM_DELTFILTER, nl.NLM_F_ACK);
    try filter.buildFilterDelRequest(&del, &f);

    try testing.expectEqualSlices(u8, payload(&add)[0..del.data_len], payload(&del));
    const attrs = payload(&del)[@sizeOf(nl.TcMsg)..];
    try testing.expectEqual(@as(usize, 2), countAttrs(attrs));
    try testing.expectEqualSlices(u8, "u32\x00", findAttr(attrs, filter.TCA_KIND).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(7), findAttr(attrs, filter.TCA_CHAIN).?);
}

// =============================================================================
// Chains
// =============================================================================

test "chain request and message" {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWCHAIN, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    filter.buildChainRequest(&req, 5, .{ .parent = filter.HANDLE_INGRESS, .chain = 20 });

    var want = Msg{};
    want.raw(std.mem.asBytes(&nl.TcMsg{ .ifindex = 5, .parent = 0xfffffff1 }));
    want.put(filter.TCA_CHAIN, &nl.uint32Attr(20));
    try testing.expectEqualSlices(u8, want.bytes(), payload(&req));
    try testing.expectEqual(@as(usize, 28), req.data_len);

    const parsed = filter.parseChainMsg(payload(&req)).?;
    try testing.expectEqual(@as(i32, 5), parsed.link_index);
    try testing.expectEqual(@as(u32, 0xfffffff1), parsed.parent);
    try testing.expectEqual(@as(u32, 20), parsed.chain);

    // Chain 0 is a chain like any other and is sent explicitly.
    req = nl.NetlinkRequest.init(nl.RTM_DELCHAIN, nl.NLM_F_ACK);
    filter.buildChainRequest(&req, 5, .{ .parent = ingress_parent });
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), findAttr(payload(&req)[@sizeOf(nl.TcMsg)..], filter.TCA_CHAIN).?);

    // A message without the attribute reports chain 0; a short one nothing.
    try testing.expectEqual(@as(u32, 0), filter.parseChainMsg(payload(&req)[0..20]).?.chain);
    try testing.expect(filter.parseChainMsg(payload(&req)[0..19]) == null);
}

// =============================================================================
// Integration tests (need root; mirror upstream filter_test.go/chain_test.go)
// =============================================================================

const ENOENT = 2;
const EOPNOTSUPP = 95;

// The kernel answers ENOENT or EOPNOTSUPP when a link type, qdisc,
// classifier or action is not built in and its module cannot be loaded.
fn skipIfUnsupported(sock: *const nl.NetlinkSocket, err: anyerror) anyerror {
    if (sock.last_errno == ENOENT or sock.last_errno == EOPNOTSUPP) return error.SkipZigTest;
    return err;
}

fn addDummy(sock: *nl.NetlinkSocket, name: []const u8) !i32 {
    var attrs = types.LinkAttrs{};
    attrs.setName(name);
    attrs.link_type = .dummy;
    link.linkAdd(sock, &attrs) catch |err| return skipIfUnsupported(sock, err);
    const added = try link.linkByName(sock, name);
    errdefer link.linkDel(sock, added.index) catch {};
    try link.linkSetUp(sock, added.index);
    return added.index;
}

// Attach an ingress or clsact qdisc (handle ffff:) to the link.
fn addQdisc(sock: *nl.NetlinkSocket, link_index: i32, kind: []const u8) !void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWQDISC, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    var msg = nl.TcMsg{
        .family = nl.FAMILY_ALL,
        .ifindex = link_index,
        .handle = filter.makeHandle(0xffff, 0),
        .parent = filter.HANDLE_INGRESS,
    };
    req.addData(std.mem.asBytes(&msg));
    var kind_buf: [16]u8 = @splat(0);
    @memcpy(kind_buf[0..kind.len], kind);
    var attr = nl.RtAttr.init(testing.allocator, filter.TCA_KIND, kind_buf[0 .. kind.len + 1]);
    defer attr.deinit();
    req.addRtAttr(&attr);

    const result = req.executeAlloc(sock, testing.allocator) catch |err| return skipIfUnsupported(sock, err);
    for (result) |item| testing.allocator.free(item);
    testing.allocator.free(result);
}

fn addFilter(sock: *nl.NetlinkSocket, f: *const Filter) !void {
    filter.filterAdd(sock, f) catch |err| return skipIfUnsupported(sock, err);
}

// A dummy link with an ingress qdisc, plus a second dummy to redirect to.
const Fixture = struct {
    sock: nl.NetlinkSocket,
    index: i32,
    redir: i32,

    fn init(comptime tag: []const u8, qdisc_kind: []const u8) !Fixture {
        var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
        errdefer sock.close();
        const index = try addDummy(&sock, "zt_f" ++ tag ++ "a");
        errdefer link.linkDel(&sock, index) catch {};
        const redir = try addDummy(&sock, "zt_f" ++ tag ++ "b");
        errdefer link.linkDel(&sock, redir) catch {};
        try addQdisc(&sock, index, qdisc_kind);
        return .{ .sock = sock, .index = index, .redir = redir };
    }

    // Deleting the link removes its qdisc and filters with it.
    fn deinit(self: *Fixture) void {
        link.linkDel(&self.sock, self.index) catch {};
        link.linkDel(&self.sock, self.redir) catch {};
        self.sock.close();
    }

    fn attrs(self: *const Fixture, priority: u16, protocol: u16) filter.FilterAttrs {
        return .{ .link_index = self.index, .parent = ingress_parent, .priority = priority, .protocol = protocol };
    }

    fn list(self: *Fixture) ![]Filter {
        return filter.filterList(&self.sock, self.index, ingress_parent, testing.allocator);
    }

    fn expectCount(self: *Fixture, want: usize) !void {
        const filters = try self.list();
        defer testing.allocator.free(filters);
        try testing.expectEqual(want, filters.len);
    }

    // Add a u32 filter with one action, check that it is listed with that
    // action, delete it again and return the action as listed.
    fn u32ActionRoundTrip(self: *Fixture, action: Action) !Action {
        var f = Filter{ .attrs = self.attrs(1, filter.ETH_P_ALL), .kind = .{ .u32 = .{ .class_id = filter.makeHandle(1, 1) } } };
        try f.kind.u32.actions.append(action);
        try addFilter(&self.sock, &f);

        const filters = try self.list();
        defer testing.allocator.free(filters);
        try testing.expectEqual(@as(usize, 1), filters.len);
        try testing.expect(filters[0].kind == .u32);
        const actions = filters[0].kind.u32.actions.slice();
        try testing.expectEqual(@as(usize, 1), actions.len);
        try testing.expectEqual(std.meta.activeTag(action.kind), std.meta.activeTag(actions[0].kind));
        try testing.expectEqual(action.attrs.action, actions[0].attrs.action);
        const listed = actions[0];

        try filter.filterDel(&self.sock, &f);
        try self.expectCount(0);
        return listed;
    }
};

// Load a two-instruction BPF program ("return 0") of the given type.
fn loadBpfProgram(prog_type: u32) !i32 {
    const BPF_PROG_LOAD = 5;
    // mov64 r0, 0; exit
    const insns align(8) = [16]u8{ 0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0 };
    const license = "GPL";
    const Attr = extern struct {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        rest: [13]u64 = @splat(0),
    };
    var attr = Attr{
        .prog_type = prog_type,
        .insn_cnt = 2,
        .insns = @intFromPtr(&insns),
        .license = @intFromPtr(license.ptr),
    };
    const rc = linux.syscall3(.bpf, BPF_PROG_LOAD, @intFromPtr(&attr), @sizeOf(Attr));
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    return @intCast(rc);
}

const BPF_PROG_TYPE_SCHED_CLS = 3;
const BPF_PROG_TYPE_SCHED_ACT = 4;

test "integration: u32 filter add, list and delete" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("0", "ingress");
    defer fx.deinit();

    const class_id = filter.makeHandle(1, 1);
    const f = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_IP),
        .kind = .{ .u32 = .{ .redir_index = fx.redir, .class_id = class_id } },
    };
    try addFilter(&fx.sock, &f);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try testing.expect(filters[0].kind == .u32);
    const listed = filters[0].kind.u32;
    try testing.expectEqual(class_id, listed.class_id);
    try testing.expectEqual(fx.redir, listed.redir_index);
    try testing.expectEqual(fx.index, filters[0].attrs.link_index);
    try testing.expectEqual(@as(u16, 1), filters[0].attrs.priority);
    try testing.expectEqual(filter.ETH_P_IP, filters[0].attrs.protocol);
    try testing.expectEqual(@as(usize, 1), listed.actions.slice().len);
    const mirred = listed.actions.items[0];
    try testing.expectEqual(filter.TC_ACT_STOLEN, mirred.attrs.action);
    try testing.expectEqual(filter.TCA_EGRESS_REDIR, mirred.kind.mirred.mirred_action);
    try testing.expectEqual(fx.redir, mirred.kind.mirred.ifindex);

    // Adding the same filter again is refused only when a handle pins it;
    // without one the kernel allocates a second filter.
    try filter.filterDel(&fx.sock, &f);
    try fx.expectCount(0);
}

test "integration: u32 filter replace" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("1", "ingress");
    defer fx.deinit();

    var f = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_IP),
        .kind = .{ .u32 = .{ .redir_index = fx.redir, .class_id = filter.makeHandle(1, 1) } },
    };
    filter.filterReplace(&fx.sock, &f) catch |err| return skipIfUnsupported(&fx.sock, err);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);

    // Replacing by handle changes the filter in place.
    f.attrs.handle = filters[0].attrs.handle;
    f.kind.u32.class_id = filter.makeHandle(1, 2);
    try filter.filterReplace(&fx.sock, &f);
    const replaced = try fx.list();
    defer testing.allocator.free(replaced);
    try testing.expectEqual(@as(usize, 1), replaced.len);
    try testing.expectEqual(filter.makeHandle(1, 2), replaced[0].kind.u32.class_id);
}

test "integration: u32 filter with selector keys" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("2", "ingress");
    defer fx.deinit();

    var sel = filter.U32Sel{ .flags = filter.TC_U32_TERMINAL };
    try sel.addKey(.{ .mask = 0x0000ff00, .val = 0x00001200, .off = 0, .offmask = 0 });
    try sel.addKey(.{ .mask = 0xffffffff, .val = 0x0a000001, .off = 12, .offmask = 0 });
    var f = Filter{
        .attrs = fx.attrs(40000, filter.ETH_P_IP),
        .kind = .{ .u32 = .{ .sel = sel, .class_id = filter.makeHandle(1, 1) } },
    };
    f.attrs.handle = filter.makeHandle(0x0000, 1);
    try f.kind.u32.actions.append(Action.generic(filter.TC_ACT_SHOT));
    try addFilter(&fx.sock, &f);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    const listed = filters[0].kind.u32;
    const listed_sel = listed.sel.?;
    try testing.expectEqual(@as(usize, 2), listed_sel.getKeys().len);
    try testing.expectEqual(sel.flags, listed_sel.flags & filter.TC_U32_TERMINAL);
    for (sel.getKeys(), listed_sel.getKeys()) |want, got| try testing.expectEqual(want, got);
    try testing.expectEqual(@as(u16, 40000), filters[0].attrs.priority);
    try testing.expectEqual(@as(usize, 1), listed.actions.slice().len);
    try testing.expectEqual(filter.TC_ACT_SHOT, listed.actions.items[0].attrs.action);
    try testing.expect(listed.actions.items[0].attrs.statistics != null);

    try filter.filterDel(&fx.sock, &filters[0]);
    try fx.expectCount(0);
}

test "integration: u32 hash table and link option" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("3", "ingress");
    defer fx.deinit();

    const htid: u32 = 10;
    var table = Filter{ .attrs = fx.attrs(200, filter.ETH_P_ALL), .kind = .{ .u32 = .{ .divisor = 8 } } };
    table.attrs.handle = htid << 20;
    try addFilter(&fx.sock, &table);

    var f = Filter{
        .attrs = fx.attrs(200, filter.ETH_P_ALL),
        .kind = .{ .u32 = .{
            .link = htid << 20,
            .sel = .{ .flags = filter.TC_U32_TERMINAL | filter.TC_U32_VAROFFSET, .hmask = 0x0000ff00, .offshift = 8, .keys_len = 1 },
        } },
    };
    f.attrs.handle = 1;
    try filter.filterAdd(&fx.sock, &f);

    // The hash tables themselves are not listed as filters.
    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try testing.expectEqual(fx.index, filters[0].attrs.link_index);
    try testing.expectEqual(htid << 20, filters[0].kind.u32.link);
    try testing.expectEqual(@as(u16, 200), filters[0].attrs.priority);
    try testing.expectEqual(@as(u32, 0x0000ff00), filters[0].kind.u32.sel.?.hmask);

    try filter.filterDel(&fx.sock, &filters[0]);
    try fx.expectCount(0);
}

test "integration: fw filter with direct police" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("4", "ingress");
    defer fx.deinit();

    var f = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_IP),
        .kind = .{ .fw = .{
            .class_id = filter.makeHandle(0xffff, 1),
            .mask = 0xff,
            .police = .{ .police = .{ .rate = 125000, .peak_rate = 250000, .burst = 12800, .mtu = 2000, .exceed_action = filter.TC_POLICE_SHOT } },
        } },
    };
    f.attrs.handle = 10;
    try addFilter(&fx.sock, &f);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try testing.expect(filters[0].kind == .fw);
    const fw = filters[0].kind.fw;
    try testing.expectEqual(@as(u32, 10), filters[0].attrs.handle);
    try testing.expectEqual(@as(u32, 0xff), fw.mask);
    try testing.expectEqual(filter.makeHandle(0xffff, 1), fw.class_id);
    const police = fw.police.?.police;
    try testing.expectEqual(@as(u32, 125000), police.rate);
    try testing.expectEqual(@as(u32, 250000), police.peak_rate);
    try testing.expectEqual(@as(u32, 2000), police.mtu);
    try testing.expectEqual(filter.TC_POLICE_SHOT, police.exceed_action);
    try testing.expectEqual(filter.TC_LINKLAYER_ETHERNET, police.link_layer);
    // The burst goes through a tick conversion; allow for rounding.
    try testing.expect(police.burst > 12700 and police.burst <= 12800);

    try filter.filterDel(&fx.sock, &f);
    try fx.expectCount(0);
}

test "integration: fw filter with actions" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("5", "ingress");
    defer fx.deinit();

    var f = Filter{ .attrs = fx.attrs(1, filter.ETH_P_ALL), .kind = .{ .fw = .{ .mask = 0xffffffff } } };
    f.attrs.handle = 10;
    try f.kind.fw.actions.append(Action.init(.{ .connmark = .{ .zone = 5 } }));
    try f.kind.fw.actions.append(Action.redirect(fx.redir));
    try addFilter(&fx.sock, &f);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    const actions = filters[0].kind.fw.actions.slice();
    try testing.expectEqual(@as(usize, 2), actions.len);
    try testing.expectEqual(@as(u16, 5), actions[0].kind.connmark.zone);
    try testing.expectEqual(filter.TC_ACT_PIPE, actions[0].attrs.action);
    try testing.expectEqual(fx.redir, actions[1].kind.mirred.ifindex);
    try testing.expect(actions[1].attrs.timestamp != null);

    try filter.filterDel(&fx.sock, &f);
    try fx.expectCount(0);
}

test "integration: matchall filter" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("6", "clsact");
    defer fx.deinit();

    var f = Filter{
        .attrs = .{
            .link_index = fx.index,
            .parent = filter.HANDLE_MIN_INGRESS,
            .priority = 32000,
            .protocol = filter.ETH_P_ALL,
        },
        .kind = .{ .matchall = .{ .class_id = filter.makeHandle(0xffff, 1) } },
    };
    try f.kind.matchall.actions.append(Action.redirect(fx.redir));
    try addFilter(&fx.sock, &f);

    const filters = try filter.filterList(&fx.sock, fx.index, f.attrs.parent, testing.allocator);
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try testing.expect(filters[0].kind == .matchall);
    try testing.expectEqual(filter.makeHandle(0xffff, 1), filters[0].kind.matchall.class_id);
    try testing.expectEqual(@as(u16, 32000), filters[0].attrs.priority);
    try testing.expectEqual(fx.redir, filters[0].kind.matchall.actions.slice()[0].kind.mirred.ifindex);

    try filter.filterDel(&fx.sock, &f);
    const after = try filter.filterList(&fx.sock, fx.index, f.attrs.parent, testing.allocator);
    defer testing.allocator.free(after);
    try testing.expectEqual(@as(usize, 0), after.len);
}

test "integration: bpf classifier on clsact" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("7", "clsact");
    defer fx.deinit();

    const fd = try loadBpfProgram(BPF_PROG_TYPE_SCHED_CLS);
    defer _ = linux.close(fd);

    const f = Filter{
        .attrs = .{
            .link_index = fx.index,
            .parent = filter.HANDLE_MIN_EGRESS,
            .handle = 1,
            .priority = 1,
            .protocol = filter.ETH_P_ALL,
        },
        .kind = .{ .bpf = .{ .class_id = filter.makeHandle(1, 1), .fd = fd, .name = try filter.Name.init("simple"), .direct_action = true } },
    };
    try addFilter(&fx.sock, &f);

    const filters = try filter.filterList(&fx.sock, fx.index, f.attrs.parent, testing.allocator);
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try testing.expect(filters[0].kind == .bpf);
    const bpf = filters[0].kind.bpf;
    try testing.expectEqualStrings("simple", bpf.name.get());
    try testing.expect(bpf.direct_action);
    try testing.expectEqual(filter.makeHandle(1, 1), bpf.class_id);
    try testing.expect(bpf.id != 0);
    try testing.expect(bpf.tag != null);

    try filter.filterDel(&fx.sock, &f);
    const after = try filter.filterList(&fx.sock, fx.index, f.attrs.parent, testing.allocator);
    defer testing.allocator.free(after);
    try testing.expectEqual(@as(usize, 0), after.len);
}

test "integration: u32 with bpf action" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("8", "ingress");
    defer fx.deinit();

    const fd = try loadBpfProgram(BPF_PROG_TYPE_SCHED_ACT);
    defer _ = linux.close(fd);
    const listed = try fx.u32ActionRoundTrip(Action.init(.{ .bpf = .{ .fd = fd, .name = try filter.Name.init("simple") } }));
    try testing.expectEqualStrings("simple", listed.kind.bpf.name.get());
}

test "integration: u32 with connmark and csum actions" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("9", "ingress");
    defer fx.deinit();

    const connmark = try fx.u32ActionRoundTrip(Action.init(.{ .connmark = .{ .zone = 100 } }));
    try testing.expectEqual(@as(u16, 100), connmark.kind.connmark.zone);

    const flags = filter.TCA_CSUM_UPDATE_FLAG_TCP | filter.TCA_CSUM_UPDATE_FLAG_UDP;
    const csum = try fx.u32ActionRoundTrip(Action.init(.{ .csum = .{ .update_flags = flags } }));
    try testing.expectEqual(flags, csum.kind.csum.update_flags);
}

test "integration: u32 with tunnel_key actions" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("10", "ingress");
    defer fx.deinit();

    const set = Action.init(.{ .tunnel_key = .{
        .action = filter.TCA_TUNNEL_KEY_ACT_SET,
        .src_addr = .{ .v4 = .{ 10, 10, 10, 1 } },
        .dst_addr = .{ .v4 = .{ 10, 10, 10, 2 } },
        .key_id = 0x00123456,
        .dest_port = 8472,
    } });
    const listed = (try fx.u32ActionRoundTrip(set)).kind.tunnel_key;
    try testing.expectEqualDeep(set.kind.tunnel_key, listed);

    var v6 = set;
    v6.kind.tunnel_key.src_addr = try types.parseIP("2001:db8::1");
    v6.kind.tunnel_key.dst_addr = try types.parseIP("2001:db8::2");
    try testing.expectEqualDeep(v6.kind.tunnel_key, (try fx.u32ActionRoundTrip(v6)).kind.tunnel_key);

    const release = Action.init(.{ .tunnel_key = .{ .action = filter.TCA_TUNNEL_KEY_ACT_RELEASE } });
    try testing.expectEqual(filter.TCA_TUNNEL_KEY_ACT_RELEASE, (try fx.u32ActionRoundTrip(release)).kind.tunnel_key.action);
}

test "integration: u32 with skbedit, vlan and sample actions" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("11", "ingress");
    defer fx.deinit();

    const skbedit = (try fx.u32ActionRoundTrip(Action.init(.{ .skbedit = .{ .queue_mapping = 2, .priority = 3, .mark = 0xabcd, .mask = 0xffff } }))).kind.skbedit;
    try testing.expectEqual(@as(?u16, 2), skbedit.queue_mapping);
    try testing.expectEqual(@as(?u32, 3), skbedit.priority);
    try testing.expectEqual(@as(?u32, 0xabcd), skbedit.mark);
    try testing.expectEqual(@as(?u32, 0xffff), skbedit.mask);
    try testing.expectEqual(@as(?u16, null), skbedit.ptype);

    const vlan = (try fx.u32ActionRoundTrip(Action.init(.{ .vlan = .{ .action = filter.TCA_VLAN_ACT_PUSH, .vlan_id = 1234 } }))).kind.vlan;
    try testing.expectEqual(filter.TCA_VLAN_ACT_PUSH, vlan.action);
    try testing.expectEqual(@as(u16, 1234), vlan.vlan_id);

    const sample = (try fx.u32ActionRoundTrip(Action.init(.{ .sample = .{ .group = 7, .rate = 1000, .trunc_size = 200 } }))).kind.sample;
    try testing.expectEqual(filter.SampleAction{ .group = 7, .rate = 1000, .trunc_size = 200 }, sample);
}

test "integration: u32 with police action" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("12", "ingress");
    defer fx.deinit();

    const police = Action.init(.{ .police = .{ .rate = 125000, .burst = 12800, .mtu = 2000, .exceed_action = filter.TC_POLICE_SHOT, .not_exceed_action = filter.TC_POLICE_PIPE } });
    const listed = (try fx.u32ActionRoundTrip(police)).kind.police;
    try testing.expectEqual(@as(u32, 125000), listed.rate);
    try testing.expectEqual(@as(u32, 2000), listed.mtu);
    try testing.expectEqual(filter.TC_POLICE_SHOT, listed.exceed_action);
    try testing.expectEqual(filter.TC_POLICE_PIPE, listed.not_exceed_action);
    try testing.expect(listed.burst > 12700 and listed.burst <= 12800);
}

test "integration: flower filter with actions" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("13", "ingress");
    defer fx.deinit();

    var f = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_ALL),
        .kind = .{ .flower = .{
            .eth_type = filter.ETH_P_IP,
            .dest_ip = .{ .v4 = .{ 1, 0, 0, 1 } },
            .dest_ip_mask = .{ .v4 = .{ 255, 255, 255, 0 } },
            .src_ip = .{ .v4 = .{ 2, 0, 0, 1 } },
            .src_ip_mask = .{ .v4 = .{ 255, 255, 255, 0 } },
            .enc_dest_ip = .{ .v4 = .{ 3, 0, 0, 1 } },
            .enc_dest_ip_mask = .{ .v4 = .{ 255, 255, 0, 0 } },
            .enc_src_ip = .{ .v4 = .{ 4, 0, 0, 1 } },
            .enc_src_ip_mask = .{ .v4 = .{ 255, 0, 0, 0 } },
            .enc_dest_port = 8472,
            .enc_key_id = 1234,
            .src_mac = .{ 2, 0, 0, 0, 0, 1 },
            .dest_mac = .{ 2, 0, 0, 0, 0, 2 },
            .ip_proto = filter.IPPROTO_TCP,
            .dest_port = 1111,
            .src_port = 2222,
            .skip_hw = true,
            .class_id = filter.makeHandle(0xffff, 1),
        } },
    };
    try f.kind.flower.actions.append(Action.init(.{ .tunnel_key = .{ .action = filter.TCA_TUNNEL_KEY_ACT_RELEASE } }));
    try f.kind.flower.actions.append(Action.init(.{ .skbedit = .{ .mark = 0x1234 } }));
    try f.kind.flower.actions.append(Action.redirect(fx.redir));
    try addFilter(&fx.sock, &f);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try testing.expect(filters[0].kind == .flower);
    const want = f.kind.flower;
    const got = filters[0].kind.flower;
    try testing.expectEqual(filter.ETH_P_IP, got.eth_type);
    try testing.expect(got.dest_ip.?.eql(want.dest_ip.?));
    try testing.expect(got.dest_ip_mask.?.eql(want.dest_ip_mask.?));
    try testing.expect(got.src_ip.?.eql(want.src_ip.?));
    try testing.expect(got.src_ip_mask.?.eql(want.src_ip_mask.?));
    try testing.expect(got.enc_dest_ip.?.eql(want.enc_dest_ip.?));
    try testing.expect(got.enc_dest_ip_mask.?.eql(want.enc_dest_ip_mask.?));
    try testing.expect(got.enc_src_ip.?.eql(want.enc_src_ip.?));
    try testing.expect(got.enc_src_ip_mask.?.eql(want.enc_src_ip_mask.?));
    try testing.expectEqual(@as(u16, 8472), got.enc_dest_port);
    try testing.expectEqual(@as(u32, 1234), got.enc_key_id);
    try testing.expectEqual(want.src_mac, got.src_mac);
    try testing.expectEqual(want.dest_mac, got.dest_mac);
    try testing.expectEqual(@as(?u8, filter.IPPROTO_TCP), got.ip_proto);
    try testing.expectEqual(@as(u16, 1111), got.dest_port);
    try testing.expectEqual(@as(u16, 2222), got.src_port);
    try testing.expect(got.skip_hw);
    try testing.expect(!got.skip_sw);
    try testing.expectEqual(want.class_id, got.class_id);

    const actions = got.actions.slice();
    try testing.expectEqual(@as(usize, 3), actions.len);
    try testing.expectEqual(filter.TCA_TUNNEL_KEY_ACT_RELEASE, actions[0].kind.tunnel_key.action);
    try testing.expectEqual(@as(?u32, 0x1234), actions[1].kind.skbedit.mark);
    try testing.expectEqual(fx.redir, actions[2].kind.mirred.ifindex);

    try filter.filterDel(&fx.sock, &f);
    try fx.expectCount(0);
}

test "integration: flower filter with port ranges" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("14", "ingress");
    defer fx.deinit();

    var f = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_IP),
        .kind = .{ .flower = .{
            .eth_type = filter.ETH_P_IP,
            .ip_proto = filter.IPPROTO_UDP,
            .src_port_range_min = 1000,
            .src_port_range_max = 2000,
            .dst_port_range_min = 3000,
            .dst_port_range_max = 4000,
        } },
    };
    try f.kind.flower.actions.append(Action.generic(filter.TC_ACT_SHOT));
    try addFilter(&fx.sock, &f);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    const got = filters[0].kind.flower;
    try testing.expectEqual(@as(u16, 1000), got.src_port_range_min);
    try testing.expectEqual(@as(u16, 2000), got.src_port_range_max);
    try testing.expectEqual(@as(u16, 3000), got.dst_port_range_min);
    try testing.expectEqual(@as(u16, 4000), got.dst_port_range_max);
    try testing.expectEqual(filter.TC_ACT_SHOT, got.actions.slice()[0].attrs.action);

    try filter.filterDel(&fx.sock, &f);
    try fx.expectCount(0);
}

test "integration: IPv6 flower filter with pedit action" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("15", "ingress");
    defer fx.deinit();

    const pedit = filter.PeditAction{
        .proto = filter.IPPROTO_TCP,
        .src_mac = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .dst_mac = .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        .src_ip = try types.parseIP("2001:db8::10"),
        .dst_ip = try types.parseIP("2001:db8::20"),
        .src_port = 1234,
        .dst_port = 4321,
    };
    var f = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_IPV6),
        .kind = .{ .flower = .{
            .eth_type = filter.ETH_P_IPV6,
            .dest_ip = try types.parseIP("ffff::fff1"),
            .src_ip = try types.parseIP("ffff::fff2"),
            .ip_proto = filter.IPPROTO_TCP,
            .dest_port = 6666,
            .src_port = 7777,
        } },
    };
    try f.kind.flower.actions.append(Action.init(.{ .pedit = pedit }));
    try f.kind.flower.actions.append(Action.init(.{ .csum = .{ .update_flags = filter.TCA_CSUM_UPDATE_FLAG_TCP } }));
    try f.kind.flower.actions.append(Action.redirect(fx.redir));
    try addFilter(&fx.sock, &f);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    const got = filters[0].kind.flower;
    try testing.expect(got.dest_ip.?.eql(f.kind.flower.dest_ip.?));
    try testing.expect(got.src_ip.?.eql(f.kind.flower.src_ip.?));
    try testing.expectEqual(@as(usize, 16), got.dest_ip_mask.?.toBytes().len);

    const actions = got.actions.slice();
    try testing.expectEqual(@as(usize, 3), actions.len);
    try testing.expectEqualDeep(pedit, actions[0].kind.pedit);
    try testing.expectEqual(filter.TC_ACT_PIPE, actions[0].attrs.action);
    try testing.expectEqual(filter.TCA_CSUM_UPDATE_FLAG_TCP, actions[1].kind.csum.update_flags);

    try filter.filterDel(&fx.sock, &f);
    try fx.expectCount(0);
}

test "integration: chain add, list and delete" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("16", "ingress");
    defer fx.deinit();

    const chain = filter.Chain{ .parent = filter.HANDLE_INGRESS, .chain = 20 };
    filter.chainAdd(&fx.sock, fx.index, chain) catch |err| return skipIfUnsupported(&fx.sock, err);

    const chains = try filter.chainList(&fx.sock, fx.index, filter.HANDLE_INGRESS, testing.allocator);
    defer testing.allocator.free(chains);
    try testing.expectEqual(@as(usize, 1), chains.len);
    try testing.expectEqual(@as(u32, 20), chains[0].chain);
    try testing.expectEqual(filter.HANDLE_INGRESS, chains[0].parent);

    // The chain exists already.
    try testing.expectError(error.NetlinkError, filter.chainAdd(&fx.sock, fx.index, chain));

    try filter.chainDel(&fx.sock, fx.index, chain);
    const after = try filter.chainList(&fx.sock, fx.index, filter.HANDLE_INGRESS, testing.allocator);
    defer testing.allocator.free(after);
    try testing.expectEqual(@as(usize, 0), after.len);
}

test "integration: filter in a chain, reached by a goto action" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("17", "ingress");
    defer fx.deinit();

    var in_chain = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_IP),
        .kind = .{ .u32 = .{ .redir_index = fx.redir, .class_id = filter.makeHandle(1, 1) } },
    };
    in_chain.attrs.chain = 20;
    try addFilter(&fx.sock, &in_chain);

    var jump = Filter{ .attrs = fx.attrs(2, filter.ETH_P_ALL), .kind = .{ .matchall = .{} } };
    try jump.kind.matchall.actions.append(Action.generic(filter.gotoChain(20)));
    try addFilter(&fx.sock, &jump);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 2), filters.len);
    var seen_chain = false;
    var seen_jump = false;
    for (filters) |f| switch (f.kind) {
        .u32 => {
            try testing.expectEqual(@as(?u32, 20), f.attrs.chain);
            seen_chain = true;
        },
        .matchall => |m| {
            const action = m.actions.slice()[0];
            try testing.expect(filter.isGotoChain(action.attrs.action));
            try testing.expectEqual(@as(u32, 20), action.kind.gact.chain);
            seen_jump = true;
        },
        else => return error.UnexpectedFilterKind,
    };
    try testing.expect(seen_chain and seen_jump);

    try filter.filterDel(&fx.sock, &jump);
    try filter.filterDel(&fx.sock, &in_chain);
    try fx.expectCount(0);
}

test "integration: a listed u32 mirror can be added again" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("20", "ingress");
    defer fx.deinit();

    var f = Filter{ .attrs = fx.attrs(1, filter.ETH_P_ALL), .kind = .{ .u32 = .{} } };
    try f.kind.u32.actions.append(Action{
        .attrs = .{ .action = filter.TC_ACT_PIPE },
        .kind = .{ .mirred = .{ .mirred_action = filter.TCA_EGRESS_MIRROR, .ifindex = fx.redir } },
    });
    try addFilter(&fx.sock, &f);
    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try filter.filterDel(&fx.sock, &filters[0]);
    try filter.filterAdd(&fx.sock, &filters[0]);

    const again = try fx.list();
    defer testing.allocator.free(again);
    try testing.expectEqual(@as(usize, 1), again.len);
    const actions = again[0].kind.u32.actions.slice();
    try testing.expectEqual(@as(usize, 1), actions.len);
    try testing.expectEqual(filter.TCA_EGRESS_MIRROR, actions[0].kind.mirred.mirred_action);
}

test "integration: a listed filter with a bpf action can be deleted" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("21", "ingress");
    defer fx.deinit();
    const fd = try loadBpfProgram(BPF_PROG_TYPE_SCHED_ACT);
    defer _ = linux.close(fd);

    var f = Filter{ .attrs = fx.attrs(1, filter.ETH_P_ALL), .kind = .{ .matchall = .{} } };
    try f.kind.matchall.actions.append(Action.init(.{ .bpf = .{ .fd = fd, .name = try filter.Name.init("act") } }));
    try addFilter(&fx.sock, &f);
    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try filter.filterDel(&fx.sock, &filters[0]);
    try fx.expectCount(0);
}

test "integration: a fw filter with neither class nor actions is listed" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("22", "ingress");
    defer fx.deinit();

    var f = Filter{ .attrs = fx.attrs(1, filter.ETH_P_IP), .kind = .{ .fw = .{} } };
    f.attrs.handle = 10;
    try addFilter(&fx.sock, &f);
    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 1), filters.len);
    try testing.expectEqual(@as(u32, 10), filters[0].attrs.handle);
    try testing.expect(filters[0].kind == .fw);
}

test "integration: police with a small MTU" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("23", "ingress");
    defer fx.deinit();
    const listed = try fx.u32ActionRoundTrip(Action.init(.{ .police = .{ .rate = 125000, .peak_rate = 250000, .burst = 12800, .mtu = 200, .exceed_action = filter.TC_POLICE_SHOT } }));
    try testing.expectEqual(@as(u32, 200), listed.kind.police.mtu);
    try testing.expectEqual(@as(u32, 12800), listed.kind.police.burst);
}

test "integration: flower takes the Ethernet type its matches need" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("24", "ingress");
    defer fx.deinit();

    const ports = Filter{
        .attrs = fx.attrs(1, filter.ETH_P_IP),
        .kind = .{ .flower = .{ .ip_proto = filter.IPPROTO_TCP, .dest_port = 80 } },
    };
    try addFilter(&fx.sock, &ports);
    const vlan = Filter{
        .attrs = fx.attrs(2, filter.ETH_P_ALL),
        .kind = .{ .flower = .{ .vlan_id = 100 } },
    };
    try addFilter(&fx.sock, &vlan);

    const filters = try fx.list();
    defer testing.allocator.free(filters);
    try testing.expectEqual(@as(usize, 2), filters.len);
    try testing.expectEqual(@as(?u8, filter.IPPROTO_TCP), filters[0].kind.flower.ip_proto);
    try testing.expectEqual(@as(u16, 80), filters[0].kind.flower.dest_port);
    try testing.expectEqual(@as(u16, 100), filters[1].kind.flower.vlan_id);
}

test "integration: an action index attaches the existing action" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var fx = try Fixture.init("25", "ingress");
    defer fx.deinit();

    var f = Filter{ .attrs = fx.attrs(1, filter.ETH_P_ALL), .kind = .{ .matchall = .{} } };
    try f.kind.matchall.actions.append(Action.generic(filter.TC_ACT_SHOT));
    try addFilter(&fx.sock, &f);
    const filters = try fx.list();
    defer testing.allocator.free(filters);

    // The verdict asked for here is ignored, as documented.
    f.attrs.priority = 2;
    f.kind.matchall.actions.items[0].attrs.index = filters[0].kind.matchall.actions.items[0].attrs.index;
    f.kind.matchall.actions.items[0].attrs.action = filter.TC_ACT_OK;
    try filter.filterAdd(&fx.sock, &f);
    const both = try fx.list();
    defer testing.allocator.free(both);
    try testing.expectEqual(@as(usize, 2), both.len);
    try testing.expectEqual(filter.TC_ACT_SHOT, both[1].kind.matchall.actions.items[0].attrs.action);
    try testing.expectEqual(@as(i32, 2), both[1].kind.matchall.actions.items[0].attrs.bindcnt);
}
