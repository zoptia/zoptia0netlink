const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const types = @import("types.zig");
const xfrm = @import("xfrm.zig");
const link = @import("link.zig");
const addr_mod = @import("addr.zig");

const XfrmState = xfrm.XfrmState;
const XfrmPolicy = xfrm.XfrmPolicy;

// =============================================================================
// Helpers
// =============================================================================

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

fn payload(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[0..req.data_len];
}

fn v4(a: u8, b: u8, c: u8, d: u8) nl.Address {
    return .{ .v4 = .{ a, b, c, d } };
}

fn ip(s: []const u8) nl.Address {
    return types.parseIP(s) catch unreachable;
}

fn net(s: []const u8) types.IPNet {
    return types.parseIPNet(s) catch unreachable;
}

// A message as the kernel would send it: a fixed header followed by
// attributes.
const Msg = struct {
    buf: [2048]u8 = @splat(0),
    len: usize = 0,

    fn add(self: *Msg, bytes: []const u8) void {
        @memcpy(self.buf[self.len..][0..bytes.len], bytes);
        self.len += nl.nlmsgAlign(bytes.len);
    }

    fn attr(self: *Msg, attr_type: u16, data: []const u8) void {
        const hdr = nl.RtAttrHdr{ .len = @intCast(@sizeOf(nl.RtAttrHdr) + data.len), .type_ = attr_type };
        self.add(std.mem.asBytes(&hdr));
        self.add(data);
    }

    fn slice(self: *const Msg) []const u8 {
        return self.buf[0..self.len];
    }
};

// An algorithm attribute payload: the fixed part of `Hdr` and the key.
fn algoPayload(comptime Hdr: type, hdr: Hdr, key: []const u8, out: []u8) []const u8 {
    @memcpy(out[0..@sizeOf(Hdr)], std.mem.asBytes(&hdr));
    @memcpy(out[@sizeOf(Hdr)..][0..key.len], key);
    return out[0 .. @sizeOf(Hdr) + key.len];
}

fn name64(s: []const u8) [64]u8 {
    var out: [64]u8 = @splat(0);
    @memcpy(out[0..s.len], s);
    return out;
}

const key32 = "abcdefghijklmnopqrstuvwzyzABCDEF";

fn baseState() XfrmState {
    return .{
        .src = v4(192, 0, 2, 1),
        .dst = v4(192, 0, 2, 2),
        .proto = .esp,
        .mode = .tunnel,
        .spi = 0x7a5c0001,
        .auth = xfrm.Algo.init("hmac(sha256)", key32) catch unreachable,
        .crypt = xfrm.Algo.init("cbc(aes)", key32) catch unreachable,
        .mark = .{ .value = 0x12340000, .mask = 0xffff0000 },
    };
}

fn buildNewSa(state: *const XfrmState) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWSA, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try xfrm.buildStateRequest(&req, state);
    try testing.expect(!req.overflowed);
    return req;
}

fn stateAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(xfrm.XfrmUsersaInfo)..req.data_len];
}

fn stateRoundTrip(state: *const XfrmState) !XfrmState {
    var req = try buildNewSa(state);
    return xfrm.parseStateMsg(payload(&req)).?;
}

fn basePolicy() XfrmPolicy {
    var policy = XfrmPolicy{
        .selector = .{
            .src = net("198.51.100.1/32"),
            .dst = net("198.51.100.2/32"),
            .proto = 17,
            .dst_port = 1234,
            .src_port = 5678,
        },
        .dir = .out,
        .mark = .{ .value = 0xabff22, .mask = 0xffffffff },
        .priority = 10,
    };
    policy.setTmpls(&.{.{
        .src = v4(192, 0, 2, 1),
        .dst = v4(192, 0, 2, 2),
        .proto = .esp,
        .mode = .tunnel,
        .spi = 0x1bcdef99,
    }}) catch unreachable;
    return policy;
}

fn buildNewPolicy(policy: *const XfrmPolicy) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWPOLICY, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try xfrm.buildPolicyRequest(&req, policy);
    try testing.expect(!req.overflowed);
    return req;
}

fn policyAttrs(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(xfrm.XfrmUserpolicyInfo)..req.data_len];
}

// =============================================================================
// Wire structures and constants
// =============================================================================

// x86 aligns the 64-bit fields to 4 bytes, which shortens the structures that
// hold them and end in padding elsewhere.
const compact = @alignOf(extern struct { v: u64 }) == 4;
const state_hdr_len = if (compact) 220 else 224;
const policy_hdr_len = if (compact) 164 else 168;

test "xfrm structures have the kernel's sizes" {
    try testing.expectEqual(24, @sizeOf(xfrm.XfrmId));
    try testing.expectEqual(56, @sizeOf(xfrm.XfrmSelector));
    try testing.expectEqual(64, @sizeOf(xfrm.XfrmLifetimeCfg));
    try testing.expectEqual(32, @sizeOf(xfrm.XfrmLifetimeCur));
    try testing.expectEqual(12, @sizeOf(xfrm.XfrmStats));
    try testing.expectEqual(8, @sizeOf(xfrm.XfrmMark));
    try testing.expectEqual(if (compact) @as(usize, 220) else 224, @sizeOf(xfrm.XfrmUsersaInfo));
    try testing.expectEqual(24, @sizeOf(xfrm.XfrmUsersaId));
    try testing.expectEqual(if (compact) @as(usize, 228) else 232, @sizeOf(xfrm.XfrmUserSpiInfo));
    try testing.expectEqual(1, @sizeOf(xfrm.XfrmUsersaFlush));
    try testing.expectEqual(68, @sizeOf(xfrm.XfrmAlgoHdr));
    try testing.expectEqual(72, @sizeOf(xfrm.XfrmAlgoAuthHdr));
    try testing.expectEqual(72, @sizeOf(xfrm.XfrmAlgoAeadHdr));
    try testing.expectEqual(24, @sizeOf(xfrm.XfrmEncapTmpl));
    try testing.expectEqual(12, @sizeOf(xfrm.XfrmReplayState));
    try testing.expectEqual(24, @sizeOf(xfrm.XfrmReplayStateEsn));
    try testing.expectEqual(8, @sizeOf(xfrm.XfrmUserOffload));
    try testing.expectEqual(if (compact) @as(usize, 164) else 168, @sizeOf(xfrm.XfrmUserpolicyInfo));
    try testing.expectEqual(64, @sizeOf(xfrm.XfrmUserpolicyId));
    try testing.expectEqual(64, @sizeOf(xfrm.XfrmUserTmpl));
    try testing.expectEqual(3, @sizeOf(xfrm.XfrmUserpolicyDefault));
    try testing.expectEqual(if (compact) @as(usize, 224) else 232, @sizeOf(xfrm.XfrmUserExpire));
    try testing.expectEqual(if (compact) @as(usize, 168) else 176, @sizeOf(xfrm.XfrmUserPolexpire));
    try testing.expectEqual(if (compact) @as(usize, 276) else 280, @sizeOf(xfrm.XfrmUserAcquire));
}

test "xfrm structures have the kernel's field offsets" {
    try testing.expectEqual(16, @offsetOf(xfrm.XfrmId, "spi"));
    try testing.expectEqual(20, @offsetOf(xfrm.XfrmId, "proto"));

    try testing.expectEqual(16, @offsetOf(xfrm.XfrmSelector, "saddr"));
    try testing.expectEqual(32, @offsetOf(xfrm.XfrmSelector, "dport"));
    try testing.expectEqual(34, @offsetOf(xfrm.XfrmSelector, "dport_mask"));
    try testing.expectEqual(36, @offsetOf(xfrm.XfrmSelector, "sport"));
    try testing.expectEqual(38, @offsetOf(xfrm.XfrmSelector, "sport_mask"));
    try testing.expectEqual(40, @offsetOf(xfrm.XfrmSelector, "family"));
    try testing.expectEqual(42, @offsetOf(xfrm.XfrmSelector, "prefixlen_d"));
    try testing.expectEqual(43, @offsetOf(xfrm.XfrmSelector, "prefixlen_s"));
    try testing.expectEqual(44, @offsetOf(xfrm.XfrmSelector, "proto"));
    try testing.expectEqual(48, @offsetOf(xfrm.XfrmSelector, "ifindex"));
    try testing.expectEqual(52, @offsetOf(xfrm.XfrmSelector, "user"));

    try testing.expectEqual(56, @offsetOf(xfrm.XfrmUsersaInfo, "id"));
    try testing.expectEqual(80, @offsetOf(xfrm.XfrmUsersaInfo, "saddr"));
    try testing.expectEqual(96, @offsetOf(xfrm.XfrmUsersaInfo, "lft"));
    try testing.expectEqual(160, @offsetOf(xfrm.XfrmUsersaInfo, "curlft"));
    try testing.expectEqual(192, @offsetOf(xfrm.XfrmUsersaInfo, "stats"));
    try testing.expectEqual(204, @offsetOf(xfrm.XfrmUsersaInfo, "seq"));
    try testing.expectEqual(208, @offsetOf(xfrm.XfrmUsersaInfo, "reqid"));
    try testing.expectEqual(212, @offsetOf(xfrm.XfrmUsersaInfo, "family"));
    try testing.expectEqual(214, @offsetOf(xfrm.XfrmUsersaInfo, "mode"));
    try testing.expectEqual(215, @offsetOf(xfrm.XfrmUsersaInfo, "replay_window"));
    try testing.expectEqual(216, @offsetOf(xfrm.XfrmUsersaInfo, "flags"));

    try testing.expectEqual(16, @offsetOf(xfrm.XfrmUsersaId, "spi"));
    try testing.expectEqual(20, @offsetOf(xfrm.XfrmUsersaId, "family"));
    try testing.expectEqual(22, @offsetOf(xfrm.XfrmUsersaId, "proto"));

    try testing.expectEqual(if (compact) @as(usize, 220) else 224, @offsetOf(xfrm.XfrmUserSpiInfo, "min"));
    try testing.expectEqual(if (compact) @as(usize, 224) else 228, @offsetOf(xfrm.XfrmUserSpiInfo, "max"));

    try testing.expectEqual(64, @offsetOf(xfrm.XfrmAlgoHdr, "alg_key_len"));
    try testing.expectEqual(68, @offsetOf(xfrm.XfrmAlgoAuthHdr, "alg_trunc_len"));
    try testing.expectEqual(68, @offsetOf(xfrm.XfrmAlgoAeadHdr, "alg_icv_len"));

    try testing.expectEqual(2, @offsetOf(xfrm.XfrmEncapTmpl, "encap_sport"));
    try testing.expectEqual(4, @offsetOf(xfrm.XfrmEncapTmpl, "encap_dport"));
    try testing.expectEqual(8, @offsetOf(xfrm.XfrmEncapTmpl, "encap_oa"));

    try testing.expectEqual(20, @offsetOf(xfrm.XfrmReplayStateEsn, "replay_window"));
    try testing.expectEqual(4, @offsetOf(xfrm.XfrmUserOffload, "flags"));

    try testing.expectEqual(56, @offsetOf(xfrm.XfrmUserpolicyInfo, "lft"));
    try testing.expectEqual(120, @offsetOf(xfrm.XfrmUserpolicyInfo, "curlft"));
    try testing.expectEqual(152, @offsetOf(xfrm.XfrmUserpolicyInfo, "priority"));
    try testing.expectEqual(156, @offsetOf(xfrm.XfrmUserpolicyInfo, "index"));
    try testing.expectEqual(160, @offsetOf(xfrm.XfrmUserpolicyInfo, "dir"));
    try testing.expectEqual(161, @offsetOf(xfrm.XfrmUserpolicyInfo, "action"));
    try testing.expectEqual(162, @offsetOf(xfrm.XfrmUserpolicyInfo, "flags"));
    try testing.expectEqual(163, @offsetOf(xfrm.XfrmUserpolicyInfo, "share"));

    try testing.expectEqual(56, @offsetOf(xfrm.XfrmUserpolicyId, "index"));
    try testing.expectEqual(60, @offsetOf(xfrm.XfrmUserpolicyId, "dir"));

    try testing.expectEqual(24, @offsetOf(xfrm.XfrmUserTmpl, "family"));
    try testing.expectEqual(28, @offsetOf(xfrm.XfrmUserTmpl, "saddr"));
    try testing.expectEqual(44, @offsetOf(xfrm.XfrmUserTmpl, "reqid"));
    try testing.expectEqual(48, @offsetOf(xfrm.XfrmUserTmpl, "mode"));
    try testing.expectEqual(49, @offsetOf(xfrm.XfrmUserTmpl, "share"));
    try testing.expectEqual(50, @offsetOf(xfrm.XfrmUserTmpl, "optional"));
    try testing.expectEqual(52, @offsetOf(xfrm.XfrmUserTmpl, "aalgos"));
    try testing.expectEqual(56, @offsetOf(xfrm.XfrmUserTmpl, "ealgos"));
    try testing.expectEqual(60, @offsetOf(xfrm.XfrmUserTmpl, "calgos"));

    try testing.expectEqual(1, @offsetOf(xfrm.XfrmUserpolicyDefault, "fwd"));
    try testing.expectEqual(2, @offsetOf(xfrm.XfrmUserpolicyDefault, "out"));

    try testing.expectEqual(if (compact) @as(usize, 220) else 224, @offsetOf(xfrm.XfrmUserExpire, "hard"));
    try testing.expectEqual(if (compact) @as(usize, 164) else 168, @offsetOf(xfrm.XfrmUserPolexpire, "hard"));

    try testing.expectEqual(24, @offsetOf(xfrm.XfrmUserAcquire, "saddr"));
    try testing.expectEqual(40, @offsetOf(xfrm.XfrmUserAcquire, "sel"));
    try testing.expectEqual(96, @offsetOf(xfrm.XfrmUserAcquire, "policy"));
    try testing.expectEqual(if (compact) @as(usize, 260) else 264, @offsetOf(xfrm.XfrmUserAcquire, "aalgos"));
    try testing.expectEqual(if (compact) @as(usize, 272) else 276, @offsetOf(xfrm.XfrmUserAcquire, "seq"));
}

test "xfrm constants match the kernel headers" {
    try testing.expectEqual(26, xfrm.XFRM_MSG_UPDSA);
    try testing.expectEqual(27, xfrm.XFRM_MSG_POLEXPIRE);
    try testing.expectEqual(29, xfrm.XFRM_MSG_FLUSHPOLICY);
    try testing.expectEqual(38, xfrm.XFRM_MSG_MAPPING);
    try testing.expectEqual(39, xfrm.XFRM_MSG_SETDEFAULT);
    try testing.expectEqual(40, xfrm.XFRM_MSG_GETDEFAULT);

    try testing.expectEqual(5, xfrm.XFRMA_TMPL);
    try testing.expectEqual(6, xfrm.XFRMA_SA);
    try testing.expectEqual(7, xfrm.XFRMA_POLICY);
    try testing.expectEqual(10, xfrm.XFRMA_REPLAY_VAL);
    try testing.expectEqual(13, xfrm.XFRMA_SRCADDR);
    try testing.expectEqual(18, xfrm.XFRMA_ALG_AEAD);
    try testing.expectEqual(20, xfrm.XFRMA_ALG_AUTH_TRUNC);
    try testing.expectEqual(21, xfrm.XFRMA_MARK);
    try testing.expectEqual(23, xfrm.XFRMA_REPLAY_ESN_VAL);
    try testing.expectEqual(24, xfrm.XFRMA_SA_EXTRA_FLAGS);
    try testing.expectEqual(28, xfrm.XFRMA_OFFLOAD_DEV);
    try testing.expectEqual(29, xfrm.XFRMA_SET_MARK);
    try testing.expectEqual(30, xfrm.XFRMA_SET_MARK_MASK);
    try testing.expectEqual(31, xfrm.XFRMA_IF_ID);
    try testing.expectEqual(33, xfrm.XFRMA_SA_DIR);
    try testing.expectEqual(35, xfrm.XFRMA_SA_PCPU);

    try testing.expectEqual(2, xfrm.XFRMNLGRP_EXPIRE);
    try testing.expectEqual(8, xfrm.XFRMNLGRP_MAPPING);

    try testing.expectEqual(@as(u8, 50), @backingInt(xfrm.Proto.esp));
    try testing.expectEqual(@as(u8, 51), @backingInt(xfrm.Proto.ah));
    try testing.expectEqual(@as(u8, 108), @backingInt(xfrm.Proto.comp));
    try testing.expectEqual(@as(u8, 4), @backingInt(xfrm.Mode.beet));
    try testing.expectEqual(@as(u8, 5), @backingInt(xfrm.Dir.socket_fwd));
    try testing.expectEqual(@as(u16, 2), @backingInt(xfrm.EncapType.espinudp));
    try testing.expectEqual(@as(u8, 2), @backingInt(xfrm.DefaultAction.accept));
}

test "enum names" {
    try testing.expectEqualStrings("esp", xfrm.Proto.esp.toString());
    try testing.expectEqualStrings("ipsec-any", xfrm.Proto.ipsec_any.toString());
    try testing.expectEqualStrings("unknown", (@as(xfrm.Proto, @fromBackingInt(17))).toString());
    try testing.expectEqualStrings("tunnel", xfrm.Mode.tunnel.toString());
    try testing.expectEqualStrings("ro", xfrm.Mode.route_optimization.toString());
    try testing.expectEqualStrings("dir fwd", xfrm.Dir.fwd.toString());
    try testing.expectEqualStrings("socket out", xfrm.Dir.socket_out.toString());
    try testing.expectEqualStrings("block", xfrm.PolicyAction.block.toString());
    try testing.expectEqualStrings("espinudp-non-ike", xfrm.EncapType.espinudp_non_ike.toString());
}

// =============================================================================
// Shared conversions
// =============================================================================

test "addresses convert to and from the wire form" {
    const zero: xfrm.XfrmAddress = @splat(0);
    try testing.expectEqualSlices(u8, &zero, &xfrm.addressToWire(null));

    // IPv4 occupies the first four bytes.
    const a4 = xfrm.addressToWire(v4(192, 0, 2, 9));
    try testing.expectEqualSlices(u8, &(.{ 192, 0, 2, 9 } ++ @as([12]u8, @splat(0))), &a4);
    // A v4-mapped address is sent as IPv4.
    try testing.expectEqualSlices(u8, &a4, &xfrm.addressToWire(v4(192, 0, 2, 9).toV4Mapped()));

    const a6 = xfrm.addressToWire(ip("2001:db8::1"));
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, &a6);

    try testing.expect(xfrm.addressFromWire(a4, nl.FAMILY_V4).?.eql(v4(192, 0, 2, 9)));
    try testing.expect(xfrm.addressFromWire(a6, nl.FAMILY_V6).?.eql(ip("2001:db8::1")));
    // The family decides, not the bytes: an IPv6 address with a zero tail
    // stays IPv6.
    try testing.expect(xfrm.addressFromWire(xfrm.addressToWire(ip("2001:db8::")), nl.FAMILY_V6).?.eql(ip("2001:db8::")));
    try testing.expect(xfrm.addressFromWire(zero, nl.FAMILY_V6).?.eql(ip("::")));
    try testing.expect(xfrm.addressFromWire(a4, 0) == null);
    try testing.expect(xfrm.addressFromWire(a4, 28) == null);
}

test "commonFamily derives and checks the family" {
    try testing.expectEqual(nl.FAMILY_V4, try xfrm.commonFamily(0, &.{ null, null }, nl.FAMILY_V4));
    try testing.expectEqual(nl.FAMILY_V6, try xfrm.commonFamily(0, &.{ null, null }, nl.FAMILY_V6));
    try testing.expectEqual(nl.FAMILY_V6, try xfrm.commonFamily(0, &.{ null, ip("2001:db8::1") }, nl.FAMILY_V4));
    try testing.expectEqual(nl.FAMILY_V6, try xfrm.commonFamily(nl.FAMILY_V6, &.{ null, null }, nl.FAMILY_V4));
    try testing.expectEqual(nl.FAMILY_V4, try xfrm.commonFamily(0, &.{v4(192, 0, 2, 1).toV4Mapped()}, nl.FAMILY_V6));
    try testing.expectError(error.FamilyMismatch, xfrm.commonFamily(0, &.{ v4(192, 0, 2, 1), ip("2001:db8::1") }, nl.FAMILY_V4));
    try testing.expectError(error.FamilyMismatch, xfrm.commonFamily(nl.FAMILY_V6, &.{v4(192, 0, 2, 1)}, nl.FAMILY_V4));
}

test "selector is encoded byte for byte" {
    const sel = xfrm.Selector{
        .dst = net("198.51.100.0/24"),
        .src = net("192.0.2.7/32"),
        .proto = 17,
        .dst_port = 1234,
        .src_port = 5678,
        .ifindex = 3,
    };
    const raw = try xfrm.selectorToWire(&sel);

    var want: [56]u8 = @splat(0);
    @memcpy(want[0..4], &[_]u8{ 198, 51, 100, 0 });
    @memcpy(want[16..20], &[_]u8{ 192, 0, 2, 7 });
    // Ports and their masks are big-endian; a set port is matched exactly.
    @memcpy(want[32..40], &[_]u8{ 0x04, 0xd2, 0xff, 0xff, 0x16, 0x2e, 0xff, 0xff });
    @memcpy(want[40..42], &nl.uint16Attr(nl.FAMILY_V4));
    want[42] = 24;
    want[43] = 32;
    want[44] = 17;
    @memcpy(want[48..52], &nl.uint32Attr(3));
    try testing.expectEqualSlices(u8, &want, std.mem.asBytes(&raw));

    const back = xfrm.selectorFromWire(&raw);
    try testing.expectEqual(nl.FAMILY_V4, back.family);
    try testing.expect(back.dst.?.eql(&sel.dst.?));
    try testing.expect(back.src.?.eql(&sel.src.?));
    try testing.expectEqual(@as(u8, 17), back.proto);
    try testing.expectEqual(@as(u16, 1234), back.dst_port);
    try testing.expectEqual(@as(u16, 5678), back.src_port);
    try testing.expectEqual(@as(i32, 3), back.ifindex);
    try testing.expect(back.eql(&sel));
}

test "selector family and wildcards" {
    // Nothing set: an IPv4 selector that matches everything.
    const empty = try xfrm.selectorToWire(&.{});
    try testing.expectEqual(@as(u16, nl.FAMILY_V4), empty.family);
    try testing.expectEqual(@as(u16, 0), empty.dport_mask);
    try testing.expectEqual(@as(u16, 0), empty.sport_mask);

    // The family follows whichever network is set.
    const src_only = try xfrm.selectorToWire(&.{ .src = net("2001:db8:1::/48") });
    try testing.expectEqual(@as(u16, nl.FAMILY_V6), src_only.family);
    try testing.expectEqual(@as(u8, 48), src_only.prefixlen_s);
    try testing.expectEqual(@as(u8, 0x20), src_only.saddr[0]);

    const explicit = try xfrm.selectorToWire(&.{ .family = nl.FAMILY_V6 });
    try testing.expectEqual(@as(u16, nl.FAMILY_V6), explicit.family);

    // The prefix length of a v4-mapped network counts from the IPv6 start.
    const mapped = try xfrm.selectorToWire(&.{
        .src = net("::ffff:192.0.2.0/120"),
        .dst = types.newIPNet(v4(192, 0, 2, 1).toV4Mapped()),
    });
    try testing.expectEqual(@as(u16, nl.FAMILY_V4), mapped.family);
    try testing.expectEqual(@as(u8, 24), mapped.prefixlen_s);
    try testing.expectEqual(@as(u8, 32), mapped.prefixlen_d);

    try testing.expectError(error.FamilyMismatch, xfrm.selectorToWire(&.{
        .src = net("192.0.2.0/24"),
        .dst = net("2001:db8::/32"),
    }));

    // The kernel's wildcard comes back as the zero network of the family.
    const back = xfrm.selectorFromWire(&explicit);
    try testing.expect(back.dst.?.eql(&net("::/0")));
    try testing.expect(back.src.?.eql(&net("::/0")));
    try testing.expect(back.eql(&.{ .family = nl.FAMILY_V6 }));
    try testing.expect(!back.eql(&.{}));

    // No family, no networks.
    const none = xfrm.selectorFromWire(&.{});
    try testing.expect(none.dst == null and none.src == null);
    try testing.expectEqual(@as(u8, 0), none.family);
}

test "mark mask defaults to all ones" {
    try testing.expectEqual(xfrm.XfrmMark{ .v = 7, .m = 0xffffffff }, xfrm.markToWire(.{ .value = 7 }));
    try testing.expectEqual(xfrm.XfrmMark{ .v = 7, .m = 0xf0 }, xfrm.markToWire(.{ .value = 7, .mask = 0xf0 }));
    try testing.expect((xfrm.Mark{ .value = 7 }).eql(.{ .value = 7, .mask = 0xffffffff }));
    try testing.expect(!(xfrm.Mark{ .value = 7 }).eql(.{ .value = 7, .mask = 0xff }));
    try testing.expect(!(xfrm.Mark{ .value = 7 }).eql(.{ .value = 8 }));
}

test "kernel errors map to xfrm errors" {
    var sock = nl.NetlinkSocket{ .fd = -1, .sa = .{ .pid = 0, .groups = 0 } };
    sock.last_errno = 3; // ESRCH
    try testing.expectEqual(xfrm.XfrmError.NotFound, xfrm.mapError(&sock, error.NetlinkError));
    sock.last_errno = 2; // ENOENT
    try testing.expectEqual(xfrm.XfrmError.NotFound, xfrm.mapError(&sock, error.NetlinkError));
    sock.last_errno = 17; // EEXIST
    try testing.expectEqual(xfrm.XfrmError.AlreadyExists, xfrm.mapError(&sock, error.NetlinkError));
    sock.last_errno = 22; // EINVAL
    try testing.expectEqual(xfrm.XfrmError.NetlinkError, xfrm.mapError(&sock, error.NetlinkError));
    // ENOSYS, EPROTONOSUPPORT, EOPNOTSUPP, EAFNOSUPPORT
    for ([_]u32{ 38, 93, 95, 97 }) |errno| {
        sock.last_errno = errno;
        try testing.expectEqual(xfrm.XfrmError.Unsupported, xfrm.mapError(&sock, error.NetlinkError));
    }
    // Only a kernel rejection consults the errno.
    sock.last_errno = 3;
    try testing.expectEqual(xfrm.XfrmError.RecvFailed, xfrm.mapError(&sock, error.RecvFailed));
    try testing.expectEqual(xfrm.XfrmError.DumpInterrupted, xfrm.mapError(&sock, error.DumpInterrupted));
    try testing.expectEqual(xfrm.XfrmError.RequestTooLarge, xfrm.mapError(&sock, error.RequestTooLarge));
    try testing.expectEqual(xfrm.XfrmError.Unexpected, xfrm.mapError(&sock, error.SomethingElse));
}

// =============================================================================
// States: requests
// =============================================================================

test "Algo.init checks the lengths" {
    const algo = try xfrm.Algo.init("cbc(aes)", "0123456789abcdef");
    try testing.expectEqualStrings("cbc(aes)", algo.getName());
    try testing.expectEqualStrings("0123456789abcdef", algo.getKey());

    const long_name: [64]u8 = @splat('a');
    try testing.expectError(error.NameTooLong, xfrm.Algo.init(&long_name, ""));
    _ = try xfrm.Algo.init(long_name[0..63], "");

    const long_key: [xfrm.max_algo_key_len + 1]u8 = @splat(1);
    try testing.expectError(error.KeyTooLong, xfrm.Algo.init("x", &long_key));
    _ = try xfrm.Algo.init("x", long_key[0..xfrm.max_algo_key_len]);
}

test "Algo.eql ignores an unset ICV length" {
    var a = try xfrm.Algo.init("hmac(sha256)", key32);
    var b = a;
    try testing.expect(a.eql(&b));
    b.truncate_len = 96;
    try testing.expect(a.eql(&b));
    a.truncate_len = 128;
    try testing.expect(!a.eql(&b));
    b = try xfrm.Algo.init("hmac(sha256)", "another key");
    try testing.expect(!a.eql(&b));
    b = try xfrm.Algo.init("hmac(sha1)", key32);
    try testing.expect(!a.eql(&b));
}

test "state add request is encoded byte for byte" {
    const state = baseState();
    var req = try buildNewSa(&state);
    try testing.expectEqual(xfrm.XFRM_MSG_NEWSA, req.hdr.type_);
    try testing.expectEqual(nl.NLM_F_REQUEST | nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK, req.hdr.flags);

    var want: [state_hdr_len + 108 + 104 + 12]u8 = @splat(0);
    // xfrm_usersa_info: no selector, then the id.
    @memcpy(want[56..60], &[_]u8{ 192, 0, 2, 2 });
    @memcpy(want[72..76], &[_]u8{ 0x7a, 0x5c, 0x00, 0x01 });
    want[76] = 50;
    @memcpy(want[80..84], &[_]u8{ 192, 0, 2, 1 });
    // Byte and packet limits default to "no limit", time limits to 0.
    @memset(want[96..128], 0xff);
    @memcpy(want[212..214], &nl.uint16Attr(nl.FAMILY_V4));
    want[214] = 1;

    // XFRMA_ALG_AUTH_TRUNC: name, key bits, truncation bits, key.
    var off: usize = state_hdr_len;
    @memcpy(want[off..][0..4], &(nl.uint16Attr(108) ++ nl.uint16Attr(20)));
    @memcpy(want[off + 4 ..][0..12], "hmac(sha256)");
    @memcpy(want[off + 68 ..][0..4], &nl.uint32Attr(256));
    @memcpy(want[off + 76 ..][0..32], key32);
    // XFRMA_ALG_CRYPT: name, key bits, key.
    off += 108;
    @memcpy(want[off..][0..4], &(nl.uint16Attr(104) ++ nl.uint16Attr(2)));
    @memcpy(want[off + 4 ..][0..8], "cbc(aes)");
    @memcpy(want[off + 68 ..][0..4], &nl.uint32Attr(256));
    @memcpy(want[off + 72 ..][0..32], key32);
    // XFRMA_MARK: value, mask.
    off += 104;
    @memcpy(want[off..][0..4], &(nl.uint16Attr(12) ++ nl.uint16Attr(21)));
    @memcpy(want[off + 4 ..][0..8], &(nl.uint32Attr(0x12340000) ++ nl.uint32Attr(0xffff0000)));

    try testing.expectEqualSlices(u8, &want, payload(&req));
}

test "state add request needs an SPI" {
    var state = baseState();
    state.spi = 0;
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWSA, 0);
    try testing.expectError(error.MissingSpi, xfrm.buildStateRequest(&req, &state));
    try testing.expectEqual(@as(u32, 0), req.data_len);
}

test "state add request rejects mixed address families" {
    var state = baseState();
    state.src = ip("2001:db8::1");
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWSA, 0);
    try testing.expectError(error.FamilyMismatch, xfrm.buildStateRequest(&req, &state));

    state = baseState();
    state.family = nl.FAMILY_V6;
    try testing.expectError(error.FamilyMismatch, xfrm.buildStateRequest(&req, &state));

    state = baseState();
    state.selector = .{ .src = net("192.0.2.0/24"), .dst = net("2001:db8::/32") };
    try testing.expectError(error.FamilyMismatch, xfrm.buildStateRequest(&req, &state));
}

test "state header fields" {
    var state = XfrmState{
        .src = ip("2001:db8::1"),
        .dst = ip("2001:db8::2"),
        .proto = .ah,
        .mode = .beet,
        .spi = 0x01020304,
        .reqid = 0xdeadbeef,
        .replay_window = 32,
        .flags = xfrm.XFRM_STATE_NOECN | xfrm.XFRM_STATE_ESN,
        .selector = .{ .src = net("198.51.100.0/24"), .dst = net("198.51.100.128/25"), .proto = 6 },
    };
    var req = try buildNewSa(&state);
    const hdr = nl.bytesAsValue(xfrm.XfrmUsersaInfo, payload(&req));
    try testing.expectEqual(@as(u16, nl.FAMILY_V6), hdr.family);
    try testing.expectEqualSlices(u8, ip("2001:db8::2").toBytes(), &hdr.id.daddr);
    try testing.expectEqualSlices(u8, ip("2001:db8::1").toBytes(), &hdr.saddr);
    try testing.expectEqual(@as(u8, 51), hdr.id.proto);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, std.mem.asBytes(&hdr.id.spi));
    try testing.expectEqual(@as(u8, 4), hdr.mode);
    try testing.expectEqual(@as(u32, 0xdeadbeef), hdr.reqid);
    try testing.expectEqual(@as(u8, 32), hdr.replay_window);
    // The ESN bit only follows `esn`.
    try testing.expectEqual(xfrm.XFRM_STATE_NOECN, hdr.flags);
    // The selector may be of another family than the state.
    try testing.expectEqual(@as(u16, nl.FAMILY_V4), hdr.sel.family);
    try testing.expectEqual(@as(u8, 24), hdr.sel.prefixlen_s);
    try testing.expectEqual(@as(u8, 25), hdr.sel.prefixlen_d);
    try testing.expectEqual(@as(u8, 6), hdr.sel.proto);
    // Nothing optional was asked for.
    try testing.expectEqual(@as(usize, 0), countAttrs(stateAttrs(&req)));

    // A window too large for the one-byte field is capped.
    state.replay_window = 1000;
    req = try buildNewSa(&state);
    try testing.expectEqual(@as(u8, 255), nl.bytesAsValue(xfrm.XfrmUsersaInfo, payload(&req)).replay_window);
}

test "state limits" {
    var state = baseState();
    state.limits = .{
        .byte_soft = 50000,
        .byte_hard = 1000000,
        .packet_soft = 50,
        .packet_hard = 1000,
        .time_soft = 60,
        .time_hard = 3600,
        .time_use_soft = 1500,
        .time_use_hard = 3000,
    };
    var req = try buildNewSa(&state);
    const lft = nl.bytesAsValue(xfrm.XfrmUsersaInfo, payload(&req)).lft;
    try testing.expectEqual(xfrm.XfrmLifetimeCfg{
        .soft_byte_limit = 50000,
        .hard_byte_limit = 1000000,
        .soft_packet_limit = 50,
        .hard_packet_limit = 1000,
        .soft_add_expires_seconds = 60,
        .hard_add_expires_seconds = 3600,
        .soft_use_expires_seconds = 1500,
        .hard_use_expires_seconds = 3000,
    }, lft);

    // Unset byte and packet limits mean "no limit".
    state.limits = .{ .time_hard = 5 };
    req = try buildNewSa(&state);
    const open = nl.bytesAsValue(xfrm.XfrmUsersaInfo, payload(&req)).lft;
    try testing.expectEqual(xfrm.XFRM_INF, open.soft_byte_limit);
    try testing.expectEqual(xfrm.XFRM_INF, open.hard_byte_limit);
    try testing.expectEqual(xfrm.XFRM_INF, open.soft_packet_limit);
    try testing.expectEqual(xfrm.XFRM_INF, open.hard_packet_limit);
    try testing.expectEqual(@as(u64, 0), open.soft_add_expires_seconds);
    try testing.expectEqual(@as(u64, 5), open.hard_add_expires_seconds);
}

test "state algorithm attributes" {
    var state = XfrmState{ .dst = v4(192, 0, 2, 2), .proto = .esp, .spi = 9 };
    state.auth = try xfrm.Algo.init("hmac(sha1)", "0123456789abcdefghij");
    state.auth.?.truncate_len = 96;
    state.aead = try xfrm.Algo.init("rfc4106(gcm(aes))", "0123456789abcdefSALT");
    state.aead.?.icv_len = 128;
    state.comp = try xfrm.Algo.init("deflate", "");
    var req = try buildNewSa(&state);
    const attrs = stateAttrs(&req);

    const auth = findAttr(attrs, xfrm.XFRMA_ALG_AUTH_TRUNC).?;
    try testing.expectEqual(@as(usize, 72 + 20), auth.len);
    const auth_hdr = nl.bytesAsValue(xfrm.XfrmAlgoAuthHdr, auth);
    try testing.expectEqualSlices(u8, &name64("hmac(sha1)"), &auth_hdr.alg_name);
    try testing.expectEqual(@as(u32, 160), auth_hdr.alg_key_len);
    try testing.expectEqual(@as(u32, 96), auth_hdr.alg_trunc_len);
    try testing.expectEqualStrings("0123456789abcdefghij", auth[72..]);
    // The untruncated form is never sent.
    try testing.expect(findAttr(attrs, xfrm.XFRMA_ALG_AUTH) == null);

    const aead = findAttr(attrs, xfrm.XFRMA_ALG_AEAD).?;
    try testing.expectEqual(@as(usize, 72 + 20), aead.len);
    const aead_hdr = nl.bytesAsValue(xfrm.XfrmAlgoAeadHdr, aead);
    try testing.expectEqualSlices(u8, &name64("rfc4106(gcm(aes))"), &aead_hdr.alg_name);
    try testing.expectEqual(@as(u32, 160), aead_hdr.alg_key_len);
    try testing.expectEqual(@as(u32, 128), aead_hdr.alg_icv_len);
    try testing.expectEqualStrings("0123456789abcdefSALT", aead[72..]);

    // A compression algorithm has no key.
    const comp = findAttr(attrs, xfrm.XFRMA_ALG_COMP).?;
    try testing.expectEqual(@as(usize, 68), comp.len);
    try testing.expectEqualSlices(u8, &name64("deflate"), comp[0..64]);
    try testing.expectEqual(@as(u32, 0), nl.readUint32(comp[64..]));

    try testing.expect(findAttr(attrs, xfrm.XFRMA_ALG_CRYPT) == null);
    try testing.expectEqual(@as(usize, 3), countAttrs(attrs));
}

test "state encapsulation attribute" {
    var state = baseState();
    state.encap = .{ .type_ = .espinudp, .src_port = 4500, .dst_port = 4501, .original_address = v4(198, 51, 100, 9) };
    var req = try buildNewSa(&state);
    const encap = findAttr(stateAttrs(&req), xfrm.XFRMA_ENCAP).?;
    var want: [24]u8 = @splat(0);
    @memcpy(want[0..2], &nl.uint16Attr(2));
    // Ports are big-endian.
    @memcpy(want[2..6], &[_]u8{ 0x11, 0x94, 0x11, 0x95 });
    @memcpy(want[8..12], &[_]u8{ 198, 51, 100, 9 });
    try testing.expectEqualSlices(u8, &want, encap);
}

test "state ESN" {
    var state = baseState();
    state.esn = true;
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWSA, 0);
    try testing.expectError(error.EsnWithoutReplayWindow, xfrm.buildStateRequest(&req, &state));

    // The bitmap has one 32-bit word per started 32 packets of window.
    const cases = [_]struct { window: u32, words: u32 }{
        .{ .window = 1, .words = 1 },
        .{ .window = 32, .words = 1 },
        .{ .window = 33, .words = 2 },
        .{ .window = 64, .words = 2 },
        .{ .window = 1024, .words = 32 },
    };
    for (cases) |case| {
        state.replay_window = case.window;
        req = try buildNewSa(&state);
        const hdr = nl.bytesAsValue(xfrm.XfrmUsersaInfo, payload(&req));
        try testing.expectEqual(xfrm.XFRM_STATE_ESN, hdr.flags);
        // The window lives in the attribute, not the header.
        try testing.expectEqual(@as(u8, 0), hdr.replay_window);
        const esn = findAttr(stateAttrs(&req), xfrm.XFRMA_REPLAY_ESN_VAL).?;
        try testing.expectEqual(@as(usize, 24), esn.len);
        try testing.expectEqual(xfrm.XfrmReplayStateEsn{
            .bmp_len = case.words,
            .replay_window = case.window,
        }, nl.bytesAsValue(xfrm.XfrmReplayStateEsn, esn));
    }

    // An output state has no replay window.
    state.sa_dir = .out;
    state.replay_window = 0;
    req = try buildNewSa(&state);
    try testing.expectEqual(
        xfrm.XfrmReplayStateEsn{},
        nl.bytesAsValue(xfrm.XfrmReplayStateEsn, findAttr(stateAttrs(&req), xfrm.XFRMA_REPLAY_ESN_VAL).?),
    );

    // Without ESN the attribute is absent.
    state.esn = false;
    req = try buildNewSa(&state);
    try testing.expect(findAttr(stateAttrs(&req), xfrm.XFRMA_REPLAY_ESN_VAL) == null);
}

test "state optional attributes" {
    var state = baseState();
    state.mark = .{ .value = 0x2a };
    state.output_mark = .{ .value = 0xa, .mask = 0xf };
    state.dont_encap_dscp = true;
    state.oseq_may_wrap = true;
    state.replay = .{ .oseq = 1, .seq = 2, .bitmap = 3 };
    state.offload = .{ .ifindex = 7, .flags = xfrm.XFRM_OFFLOAD_INBOUND };
    state.sa_dir = .out;
    state.ifid = 54321;
    state.pcpu_num = 1;
    var req = try buildNewSa(&state);
    const attrs = stateAttrs(&req);

    // An unset mask is sent as all ones.
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(0x2a) ++ nl.uint32Attr(0xffffffff)), findAttr(attrs, xfrm.XFRMA_MARK).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xa), findAttr(attrs, xfrm.XFRMA_SET_MARK).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xf), findAttr(attrs, xfrm.XFRMA_SET_MARK_MASK).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(3), findAttr(attrs, xfrm.XFRMA_SA_EXTRA_FLAGS).?);
    try testing.expectEqualSlices(
        u8,
        &(nl.uint32Attr(1) ++ nl.uint32Attr(2) ++ nl.uint32Attr(3)),
        findAttr(attrs, xfrm.XFRMA_REPLAY_VAL).?,
    );
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(7) ++ [_]u8{ 2, 0, 0, 0 }), findAttr(attrs, xfrm.XFRMA_OFFLOAD_DEV).?);
    try testing.expectEqualSlices(u8, &.{2}, findAttr(attrs, xfrm.XFRMA_SA_DIR).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(54321), findAttr(attrs, xfrm.XFRMA_IF_ID).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(1), findAttr(attrs, xfrm.XFRMA_SA_PCPU).?);

    // Each extra flag has its own bit.
    state.oseq_may_wrap = false;
    req = try buildNewSa(&state);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(1), findAttr(stateAttrs(&req), xfrm.XFRMA_SA_EXTRA_FLAGS).?);
    state.oseq_may_wrap = true;
    state.dont_encap_dscp = false;
    req = try buildNewSa(&state);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(2), findAttr(stateAttrs(&req), xfrm.XFRMA_SA_EXTRA_FLAGS).?);

    // An output mark without mask sends no mask, and CPU 0 is still sent.
    state.output_mark = .{ .value = 0xa };
    state.pcpu_num = 0;
    req = try buildNewSa(&state);
    try testing.expect(findAttr(stateAttrs(&req), xfrm.XFRMA_SET_MARK_MASK) == null);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0xa), findAttr(stateAttrs(&req), xfrm.XFRMA_SET_MARK).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(0), findAttr(stateAttrs(&req), xfrm.XFRMA_SA_PCPU).?);
}

test "state optional attributes are omitted when unset" {
    const state = XfrmState{ .dst = v4(192, 0, 2, 2), .proto = .esp, .spi = 1 };
    const req = try buildNewSa(&state);
    try testing.expectEqual(@as(u32, @sizeOf(xfrm.XfrmUsersaInfo)), req.data_len);
}

test "state id request is encoded byte for byte" {
    var state = baseState();
    state.ifid = 9;
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETSA, 0);
    try xfrm.buildStateIdRequest(&req, &state);

    var want: [24 + 12 + 20 + 8]u8 = @splat(0);
    // xfrm_usersa_id
    @memcpy(want[0..4], &[_]u8{ 192, 0, 2, 2 });
    @memcpy(want[16..20], &[_]u8{ 0x7a, 0x5c, 0x00, 0x01 });
    @memcpy(want[20..22], &nl.uint16Attr(nl.FAMILY_V4));
    want[22] = 50;
    // XFRMA_MARK
    @memcpy(want[24..28], &(nl.uint16Attr(12) ++ nl.uint16Attr(21)));
    @memcpy(want[28..36], &(nl.uint32Attr(0x12340000) ++ nl.uint32Attr(0xffff0000)));
    // XFRMA_SRCADDR: an xfrm_address_t.
    @memcpy(want[36..40], &(nl.uint16Attr(20) ++ nl.uint16Attr(13)));
    @memcpy(want[40..44], &[_]u8{ 192, 0, 2, 1 });
    // XFRMA_IF_ID
    @memcpy(want[56..60], &(nl.uint16Attr(8) ++ nl.uint16Attr(31)));
    @memcpy(want[60..64], &nl.uint32Attr(9));
    try testing.expectEqualSlices(u8, &want, payload(&req));

    // Only the id is needed.
    var bare = nl.NetlinkRequest.init(xfrm.XFRM_MSG_DELSA, nl.NLM_F_ACK);
    try xfrm.buildStateIdRequest(&bare, &.{ .dst = ip("2001:db8::2"), .proto = .ah, .spi = 5 });
    try testing.expectEqual(@as(u32, 24), bare.data_len);
    const id = nl.bytesAsValue(xfrm.XfrmUsersaId, payload(&bare));
    try testing.expectEqual(@as(u16, nl.FAMILY_V6), id.family);
    try testing.expectEqual(@as(u8, 51), id.proto);

    try testing.expectError(error.FamilyMismatch, xfrm.buildStateIdRequest(&bare, &.{
        .dst = ip("2001:db8::2"),
        .src = v4(192, 0, 2, 1),
    }));
}

test "allocspi request" {
    var state = baseState();
    state.spi = 0;
    state.auth = null;
    state.crypt = null;
    state.reqid = 77;
    state.ifid = 4;
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_ALLOCSPI, 0);
    try xfrm.buildAllocSpiRequest(&req, &state, xfrm.default_spi_min, xfrm.default_spi_max);

    const fixed = @sizeOf(xfrm.XfrmUserSpiInfo);
    try testing.expectEqual(@as(u32, fixed + 12 + 8), req.data_len);
    const data = payload(&req);
    const info = nl.bytesAsValue(xfrm.XfrmUsersaInfo, data);
    try testing.expectEqual(@as(u32, 0), info.id.spi);
    try testing.expectEqual(@as(u8, 50), info.id.proto);
    try testing.expectEqual(@as(u8, 1), info.mode);
    try testing.expectEqual(@as(u32, 77), info.reqid);
    try testing.expectEqualSlices(u8, &.{ 192, 0, 2, 1 }, info.saddr[0..4]);
    // The range follows the state.
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(0x100) ++ nl.uint32Attr(0xffffffff)), data[fixed - 8 .. fixed]);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(0x12340000) ++ nl.uint32Attr(0xffff0000)), findAttr(data[fixed..], xfrm.XFRMA_MARK).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(4), findAttr(data[fixed..], xfrm.XFRMA_IF_ID).?);

    // The direction and CPU are part of the reservation.
    state.sa_dir = .out;
    state.pcpu_num = 3;
    var bound = nl.NetlinkRequest.init(xfrm.XFRM_MSG_ALLOCSPI, 0);
    try xfrm.buildAllocSpiRequest(&bound, &state, xfrm.default_spi_min, xfrm.default_spi_max);
    try testing.expectEqualSlices(u8, &.{2}, findAttr(payload(&bound)[fixed..], xfrm.XFRMA_SA_DIR).?);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(3), findAttr(payload(&bound)[fixed..], xfrm.XFRMA_SA_PCPU).?);

    var ranged = nl.NetlinkRequest.init(xfrm.XFRM_MSG_ALLOCSPI, 0);
    try xfrm.buildAllocSpiRequest(&ranged, &.{ .dst = v4(192, 0, 2, 2), .proto = .esp }, 0x1000, 0x1fff);
    try testing.expectEqual(@as(u32, fixed), ranged.data_len);
    try testing.expectEqualSlices(u8, &(nl.uint32Attr(0x1000) ++ nl.uint32Attr(0x1fff)), payload(&ranged)[fixed - 8 .. fixed]);
}

test "state flush request" {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_FLUSHSA, nl.NLM_F_ACK);
    xfrm.buildStateFlushRequest(&req, .ah);
    try testing.expectEqualSlices(u8, &.{ 51, 0, 0, 0 }, payload(&req));

    var all = nl.NetlinkRequest.init(xfrm.XFRM_MSG_FLUSHSA, nl.NLM_F_ACK);
    xfrm.buildStateFlushRequest(&all, .any);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, payload(&all));
}

test "a state request that does not fit is refused" {
    var state = baseState();
    state.auth = try xfrm.Algo.init("hmac(sha512)", &@as([xfrm.max_algo_key_len]u8, @splat(7)));
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWSA, nl.NLM_F_ACK);
    // Leave less room than the header and the attributes need.
    req.data_len = @intCast(req.data_buf.len - 400);
    try xfrm.buildStateRequest(&req, &state);
    try testing.expect(req.overflowed);

    // An overflowed request is refused before anything is sent.
    var sock = nl.NetlinkSocket{ .fd = -1, .sa = .{ .pid = 0, .groups = 0 } };
    try testing.expectError(error.RequestTooLarge, xfrm.execute(&sock, &req));
    try testing.expectEqual(@as(u32, 0), sock.seq);

    // The largest state fits an empty request.
    state.crypt = state.auth;
    state.aead = state.auth;
    state.comp = state.auth;
    var full = try buildNewSa(&state);
    try testing.expect(!full.overflowed);
    const back = xfrm.parseStateMsg(payload(&full)).?;
    try testing.expectEqual(@as(u16, xfrm.max_algo_key_len), back.comp.?.key_len);
}

// =============================================================================
// States: parsing
// =============================================================================

test "parseStateMsg decodes a kernel message" {
    var info = xfrm.XfrmUsersaInfo{
        .sel = .{ .family = nl.FAMILY_V6, .prefixlen_d = 64, .proto = 58, .ifindex = 2 },
        .id = .{ .spi = std.mem.nativeToBig(u32, 0xc0ffee01), .proto = 50 },
        .lft = .{
            .soft_byte_limit = xfrm.XFRM_INF,
            .hard_byte_limit = 1 << 40,
            .soft_packet_limit = 10,
            .hard_packet_limit = 20,
            .soft_add_expires_seconds = 30,
            .hard_add_expires_seconds = 40,
            .soft_use_expires_seconds = 50,
            .hard_use_expires_seconds = 60,
        },
        .curlft = .{ .bytes = 1000, .packets = 10, .add_time = 1700000000, .use_time = 1700000005 },
        .stats = .{ .replay_window = 1, .replay = 2, .integrity_failed = 3 },
        .reqid = 42,
        .family = nl.FAMILY_V6,
        .mode = 1,
        .replay_window = 0,
        .flags = xfrm.XFRM_STATE_ESN | xfrm.XFRM_STATE_AF_UNSPEC,
    };
    info.id.daddr = ip("2001:db8::2").v6;
    info.saddr = ip("2001:db8::1").v6;
    info.sel.daddr = ip("2001:db8:aa::").v6;

    var msg = Msg{};
    msg.add(std.mem.asBytes(&info));
    var buf: [128]u8 = undefined;
    // The kernel reports the authentication algorithm in both forms.
    msg.attr(xfrm.XFRMA_ALG_AUTH, algoPayload(xfrm.XfrmAlgoHdr, .{
        .alg_name = name64("hmac(sha256)"),
        .alg_key_len = 256,
    }, key32, &buf));
    msg.attr(xfrm.XFRMA_ALG_CRYPT, algoPayload(xfrm.XfrmAlgoHdr, .{
        .alg_name = name64("cbc(aes)"),
        .alg_key_len = 128,
    }, "0123456789abcdef", &buf));
    msg.attr(xfrm.XFRMA_ALG_AUTH_TRUNC, algoPayload(xfrm.XfrmAlgoAuthHdr, .{
        .alg_name = name64("hmac(sha256)"),
        .alg_key_len = 256,
        .alg_trunc_len = 128,
    }, key32, &buf));
    msg.attr(xfrm.XFRMA_ENCAP, std.mem.asBytes(&xfrm.XfrmEncapTmpl{
        .encap_type = 2,
        .encap_sport = std.mem.nativeToBig(u16, 4500),
        .encap_dport = std.mem.nativeToBig(u16, 4501),
        .encap_oa = ip("2001:db8::99").v6,
    }));
    msg.attr(xfrm.XFRMA_MARK, std.mem.asBytes(&xfrm.XfrmMark{ .v = 5, .m = 0xff }));
    msg.attr(xfrm.XFRMA_REPLAY_ESN_VAL, &(std.mem.toBytes(xfrm.XfrmReplayStateEsn{
        .bmp_len = 4,
        .oseq = 9,
        .replay_window = 128,
    }) ++ @as([16]u8, @splat(0))));
    msg.attr(xfrm.XFRMA_SA_EXTRA_FLAGS, &nl.uint32Attr(xfrm.XFRM_SA_XFLAG_OSEQ_MAY_WRAP));
    msg.attr(xfrm.XFRMA_SET_MARK, &nl.uint32Attr(0xa));
    msg.attr(xfrm.XFRMA_SET_MARK_MASK, &nl.uint32Attr(0xffffffff));
    msg.attr(xfrm.XFRMA_SA_DIR, &.{1});
    msg.attr(xfrm.XFRMA_IF_ID, &nl.uint32Attr(77));
    msg.attr(xfrm.XFRMA_SA_PCPU, &nl.uint32Attr(3));
    msg.attr(xfrm.XFRMA_REPLAY_VAL, std.mem.asBytes(&xfrm.XfrmReplayState{ .oseq = 7, .seq = 8, .bitmap = 9 }));
    msg.attr(xfrm.XFRMA_OFFLOAD_DEV, std.mem.asBytes(&xfrm.XfrmUserOffload{ .ifindex = 4, .flags = 1 }));
    // Attributes this library does not know are skipped.
    msg.attr(xfrm.XFRMA_LASTUSED, &@as([8]u8, @splat(1)));
    msg.attr(200, "whatever");

    const state = xfrm.parseStateMsg(msg.slice()).?;
    try testing.expectEqual(nl.FAMILY_V6, state.family);
    try testing.expect(state.dst.?.eql(ip("2001:db8::2")));
    try testing.expect(state.src.?.eql(ip("2001:db8::1")));
    try testing.expectEqual(xfrm.Proto.esp, state.proto);
    try testing.expectEqual(xfrm.Mode.tunnel, state.mode);
    try testing.expectEqual(@as(u32, 0xc0ffee01), state.spi);
    try testing.expectEqual(@as(u32, 42), state.reqid);
    try testing.expectEqual(xfrm.Limits{
        .byte_soft = xfrm.XFRM_INF,
        .byte_hard = 1 << 40,
        .packet_soft = 10,
        .packet_hard = 20,
        .time_soft = 30,
        .time_hard = 40,
        .time_use_soft = 50,
        .time_use_hard = 60,
    }, state.limits);
    try testing.expectEqual(xfrm.Stats{
        .replay_window = 1,
        .replay = 2,
        .failed = 3,
        .bytes = 1000,
        .packets = 10,
        .add_time = 1700000000,
        .use_time = 1700000005,
    }, state.statistics);

    try testing.expectEqualStrings("hmac(sha256)", state.auth.?.getName());
    try testing.expectEqualStrings(key32, state.auth.?.getKey());
    try testing.expectEqual(@as(u32, 128), state.auth.?.truncate_len);
    try testing.expectEqualStrings("cbc(aes)", state.crypt.?.getName());
    try testing.expectEqualStrings("0123456789abcdef", state.crypt.?.getKey());
    try testing.expect(state.aead == null);
    try testing.expect(state.comp == null);

    const encap = state.encap.?;
    try testing.expectEqual(xfrm.EncapType.espinudp, encap.type_);
    try testing.expectEqual(@as(u16, 4500), encap.src_port);
    try testing.expectEqual(@as(u16, 4501), encap.dst_port);
    try testing.expect(encap.original_address.?.eql(ip("2001:db8::99")));

    try testing.expectEqual(xfrm.Mark{ .value = 5, .mask = 0xff }, state.mark.?);
    // An all-ones output mask is the default and reads back as unset.
    try testing.expectEqual(xfrm.Mark{ .value = 0xa, .mask = 0 }, state.output_mark.?);
    try testing.expect(state.esn);
    // The ESN window comes from the attribute.
    try testing.expectEqual(@as(u32, 128), state.replay_window);
    try testing.expectEqual(xfrm.XFRM_STATE_AF_UNSPEC, state.flags);
    try testing.expect(state.oseq_may_wrap);
    try testing.expect(!state.dont_encap_dscp);
    try testing.expectEqual(xfrm.SaDir.in, state.sa_dir);
    try testing.expectEqual(@as(u32, 77), state.ifid);
    try testing.expectEqual(@as(?u32, 3), state.pcpu_num);
    try testing.expectEqual(xfrm.ReplayState{ .oseq = 7, .seq = 8, .bitmap = 9 }, state.replay.?);
    try testing.expectEqual(xfrm.Offload{ .ifindex = 4, .flags = 1 }, state.offload.?);

    const sel = state.selector.?;
    try testing.expectEqual(nl.FAMILY_V6, sel.family);
    try testing.expect(sel.dst.?.eql(&net("2001:db8:aa::/64")));
    try testing.expect(sel.src.?.eql(&net("::/0")));
    try testing.expectEqual(@as(u8, 58), sel.proto);
    try testing.expectEqual(@as(i32, 2), sel.ifindex);
}

test "parseStateMsg reads the authentication algorithm in either order" {
    var buf: [128]u8 = undefined;
    const info = xfrm.XfrmUsersaInfo{ .family = nl.FAMILY_V4 };

    // Truncated form first, plain form second: the truncation survives.
    var msg = Msg{};
    msg.add(std.mem.asBytes(&info));
    msg.attr(xfrm.XFRMA_ALG_AUTH_TRUNC, algoPayload(xfrm.XfrmAlgoAuthHdr, .{
        .alg_name = name64("hmac(sha1)"),
        .alg_key_len = 16,
        .alg_trunc_len = 96,
    }, "ab", &buf));
    msg.attr(xfrm.XFRMA_ALG_AUTH, algoPayload(xfrm.XfrmAlgoHdr, .{
        .alg_name = name64("hmac(sha1)"),
        .alg_key_len = 16,
    }, "ab", &buf));
    const state = xfrm.parseStateMsg(msg.slice()).?;
    try testing.expectEqual(@as(u32, 96), state.auth.?.truncate_len);
    try testing.expectEqualStrings("ab", state.auth.?.getKey());

    // The plain form alone is enough.
    var plain = Msg{};
    plain.add(std.mem.asBytes(&info));
    plain.attr(xfrm.XFRMA_ALG_AUTH, algoPayload(xfrm.XfrmAlgoHdr, .{
        .alg_name = name64("hmac(md5)"),
        .alg_key_len = 16,
    }, "cd", &buf));
    const plain_state = xfrm.parseStateMsg(plain.slice()).?;
    try testing.expectEqualStrings("hmac(md5)", plain_state.auth.?.getName());
    try testing.expectEqual(@as(u32, 0), plain_state.auth.?.truncate_len);
}

test "parseStateMsg rejects a truncated header" {
    const info = xfrm.XfrmUsersaInfo{ .family = nl.FAMILY_V4 };
    const bytes = std.mem.asBytes(&info);
    try testing.expect(xfrm.parseStateMsg(bytes[0..0]) == null);
    try testing.expect(xfrm.parseStateMsg(bytes[0 .. bytes.len - 1]) == null);
    try testing.expect(xfrm.parseStateMsg(bytes) != null);
    try testing.expect(xfrm.parseStateParts(bytes[0..100], &.{}) == null);
}

test "parseStateMsg skips malformed attributes" {
    var buf: [600]u8 = undefined;
    const info = xfrm.XfrmUsersaInfo{ .family = nl.FAMILY_V4 };
    var msg = Msg{};
    msg.add(std.mem.asBytes(&info));
    // Too short for the fixed part.
    msg.attr(xfrm.XFRMA_ALG_CRYPT, &@as([40]u8, @splat('a')));
    msg.attr(xfrm.XFRMA_ALG_AEAD, &@as([70]u8, @splat('a')));
    // The key length claims more than the attribute holds.
    msg.attr(xfrm.XFRMA_ALG_AUTH_TRUNC, algoPayload(xfrm.XfrmAlgoAuthHdr, .{
        .alg_name = name64("hmac(sha1)"),
        .alg_key_len = 0xffffffff,
    }, "ab", &buf));
    msg.attr(xfrm.XFRMA_ALG_COMP, algoPayload(xfrm.XfrmAlgoHdr, .{
        .alg_name = name64("deflate"),
        .alg_key_len = 24,
    }, "ab", &buf));
    msg.attr(xfrm.XFRMA_ENCAP, &@as([23]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_MARK, &@as([7]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_SA_EXTRA_FLAGS, &@as([3]u8, @splat(0xff)));
    msg.attr(xfrm.XFRMA_SET_MARK, &@as([3]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_SET_MARK_MASK, &@as([2]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_SA_DIR, &.{});
    msg.attr(xfrm.XFRMA_IF_ID, &@as([3]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_SA_PCPU, &@as([1]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_REPLAY_VAL, &@as([11]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_REPLAY_ESN_VAL, &@as([23]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_OFFLOAD_DEV, &@as([7]u8, @splat(1)));

    const state = xfrm.parseStateMsg(msg.slice()).?;
    try testing.expect(state.auth == null and state.crypt == null and state.aead == null and state.comp == null);
    try testing.expect(state.encap == null and state.mark == null and state.output_mark == null);
    try testing.expect(!state.dont_encap_dscp and !state.oseq_may_wrap);
    try testing.expectEqual(xfrm.SaDir.unspec, state.sa_dir);
    try testing.expectEqual(@as(u32, 0), state.ifid);
    try testing.expect(state.pcpu_num == null and state.replay == null and state.offload == null);
    try testing.expectEqual(@as(u32, 0), state.replay_window);

    // An attribute whose length runs past the message ends the walk.
    var cut = Msg{};
    cut.add(std.mem.asBytes(&info));
    cut.attr(xfrm.XFRMA_IF_ID, &nl.uint32Attr(5));
    cut.add(&(nl.uint16Attr(64) ++ nl.uint16Attr(xfrm.XFRMA_MARK) ++ nl.uint32Attr(1)));
    const cut_state = xfrm.parseStateMsg(cut.slice()).?;
    try testing.expectEqual(@as(u32, 5), cut_state.ifid);
    try testing.expect(cut_state.mark == null);
}

test "parseStateMsg handles odd keys and names" {
    var buf: [600]u8 = undefined;
    const info = xfrm.XfrmUsersaInfo{ .family = nl.FAMILY_V4 };
    var msg = Msg{};
    msg.add(std.mem.asBytes(&info));
    // A key length that is not a whole number of bytes rounds up.
    msg.attr(xfrm.XFRMA_ALG_CRYPT, algoPayload(xfrm.XfrmAlgoHdr, .{
        .alg_name = name64("x"),
        .alg_key_len = 17,
    }, "abc", &buf));
    // A key longer than an Algo holds is cut.
    const long_key: [300]u8 = @splat(0x5a);
    msg.attr(xfrm.XFRMA_ALG_AEAD, algoPayload(xfrm.XfrmAlgoAeadHdr, .{
        // A name without terminating NUL.
        .alg_name = @splat('n'),
        .alg_key_len = 2400,
        .alg_icv_len = 64,
    }, &long_key, &buf));

    const state = xfrm.parseStateMsg(msg.slice()).?;
    try testing.expectEqualStrings("abc", state.crypt.?.getKey());
    try testing.expectEqual(@as(u16, xfrm.max_algo_key_len), state.aead.?.key_len);
    try testing.expectEqualSlices(u8, long_key[0..xfrm.max_algo_key_len], state.aead.?.getKey());
    try testing.expectEqual(@as(usize, xfrm.max_algo_name_len), state.aead.?.getName().len);
    try testing.expectEqual(@as(u32, 64), state.aead.?.icv_len);
}

test "state round-trips through its request" {
    var state = baseState();
    state.reqid = 5;
    state.replay_window = 32;
    state.aead = try xfrm.Algo.init("rfc4106(gcm(aes))", "0123456789abcdefSALT");
    state.aead.?.icv_len = 64;
    state.comp = try xfrm.Algo.init("deflate", "");
    state.auth.?.truncate_len = 96;
    state.encap = .{ .type_ = .espinudp, .src_port = 4500, .dst_port = 4500, .original_address = v4(198, 51, 100, 1) };
    state.output_mark = .{ .value = 3, .mask = 0xff };
    state.dont_encap_dscp = true;
    state.replay = .{ .oseq = 10, .seq = 20, .bitmap = 0xf };
    state.offload = .{ .ifindex = 2, .flags = xfrm.XFRM_OFFLOAD_PACKET };
    state.sa_dir = .in;
    state.ifid = 99;
    state.pcpu_num = 2;
    state.flags = xfrm.XFRM_STATE_NOPMTUDISC;
    state.limits = .{ .byte_soft = 1, .byte_hard = 2, .packet_soft = 3, .packet_hard = 4, .time_soft = 5, .time_hard = 6, .time_use_soft = 7, .time_use_hard = 8 };
    state.selector = .{ .src = net("198.51.100.0/25"), .dst = net("198.51.100.128/25"), .proto = 6, .dst_port = 443, .ifindex = 4 };

    const back = try stateRoundTrip(&state);
    try testing.expectEqual(nl.FAMILY_V4, back.family);
    try testing.expect(back.dst.?.eql(state.dst.?));
    try testing.expect(back.src.?.eql(state.src.?));
    try testing.expectEqual(state.proto, back.proto);
    try testing.expectEqual(state.mode, back.mode);
    try testing.expectEqual(state.spi, back.spi);
    try testing.expectEqual(state.reqid, back.reqid);
    try testing.expectEqual(state.replay_window, back.replay_window);
    try testing.expectEqual(state.limits, back.limits);
    try testing.expectEqual(state.mark, back.mark);
    try testing.expectEqual(state.output_mark, back.output_mark);
    try testing.expectEqual(state.sa_dir, back.sa_dir);
    try testing.expectEqual(state.ifid, back.ifid);
    try testing.expectEqual(state.pcpu_num, back.pcpu_num);
    try testing.expect(back.auth.?.eql(&state.auth.?));
    try testing.expectEqual(@as(u32, 96), back.auth.?.truncate_len);
    try testing.expect(back.crypt.?.eql(&state.crypt.?));
    try testing.expect(back.aead.?.eql(&state.aead.?));
    try testing.expectEqual(@as(u32, 64), back.aead.?.icv_len);
    try testing.expect(back.comp.?.eql(&state.comp.?));
    try testing.expectEqual(state.encap.?.type_, back.encap.?.type_);
    try testing.expectEqual(state.encap.?.src_port, back.encap.?.src_port);
    try testing.expect(back.encap.?.original_address.?.eql(v4(198, 51, 100, 1)));
    try testing.expect(!back.esn);
    try testing.expect(back.dont_encap_dscp);
    try testing.expect(!back.oseq_may_wrap);
    try testing.expectEqual(state.flags, back.flags);
    try testing.expectEqual(state.replay, back.replay);
    try testing.expectEqual(state.offload, back.offload);
    try testing.expect(back.selector.?.eql(&state.selector.?));

    // ESN: the window travels in the attribute and is restored from it.
    var esn = baseState();
    esn.esn = true;
    esn.replay_window = 500;
    const esn_back = try stateRoundTrip(&esn);
    try testing.expect(esn_back.esn);
    try testing.expectEqual(@as(u32, 500), esn_back.replay_window);
    try testing.expectEqual(@as(u8, 0), esn_back.flags);

    // IPv6 with nothing optional.
    const v6_back = try stateRoundTrip(&.{ .dst = ip("2001:db8::2"), .proto = .ah, .spi = 1 });
    try testing.expectEqual(nl.FAMILY_V6, v6_back.family);
    try testing.expect(v6_back.dst.?.eql(ip("2001:db8::2")));
    try testing.expect(v6_back.src.?.eql(ip("::")));
    try testing.expect(v6_back.mark == null and v6_back.auth == null);
    // No selector was sent: none of a known family comes back.
    try testing.expect(v6_back.selector.?.dst == null);
}

// =============================================================================
// Policies
// =============================================================================

test "policy add request is encoded byte for byte" {
    const policy = basePolicy();
    var req = try buildNewPolicy(&policy);
    try testing.expectEqual(xfrm.XFRM_MSG_NEWPOLICY, req.hdr.type_);

    var want: [policy_hdr_len + 68 + 12]u8 = @splat(0);
    // Selector.
    @memcpy(want[0..4], &[_]u8{ 198, 51, 100, 2 });
    @memcpy(want[16..20], &[_]u8{ 198, 51, 100, 1 });
    @memcpy(want[32..40], &[_]u8{ 0x04, 0xd2, 0xff, 0xff, 0x16, 0x2e, 0xff, 0xff });
    @memcpy(want[40..42], &nl.uint16Attr(nl.FAMILY_V4));
    want[42] = 32;
    want[43] = 32;
    want[44] = 17;
    // Lifetime: no byte or packet limit, no expiry.
    @memset(want[56..88], 0xff);
    @memcpy(want[152..156], &nl.uint32Attr(10));
    want[160] = 1; // dir out
    // XFRMA_TMPL with one xfrm_user_tmpl.
    var off: usize = policy_hdr_len;
    @memcpy(want[off..][0..4], &(nl.uint16Attr(68) ++ nl.uint16Attr(5)));
    off += 4;
    @memcpy(want[off..][0..4], &[_]u8{ 192, 0, 2, 2 });
    @memcpy(want[off + 16 ..][0..4], &[_]u8{ 0x1b, 0xcd, 0xef, 0x99 });
    want[off + 20] = 50;
    @memcpy(want[off + 24 ..][0..2], &nl.uint16Attr(nl.FAMILY_V4));
    @memcpy(want[off + 28 ..][0..4], &[_]u8{ 192, 0, 2, 1 });
    want[off + 48] = 1; // tunnel
    @memset(want[off + 52 ..][0..12], 0xff);
    // XFRMA_MARK.
    off += 64;
    @memcpy(want[off..][0..4], &(nl.uint16Attr(12) ++ nl.uint16Attr(21)));
    @memcpy(want[off + 4 ..][0..8], &(nl.uint32Attr(0xabff22) ++ nl.uint32Attr(0xffffffff)));

    try testing.expectEqualSlices(u8, &want, payload(&req));
}

test "policy header fields and optional attributes" {
    var policy = XfrmPolicy{
        .selector = .{ .dst = net("2001:db8:2::/48"), .ifindex = 1 },
        .dir = .fwd,
        .priority = 0xfffffffe,
        .index = 0x1a2,
        .action = .block,
        .flags = xfrm.XFRM_POLICY_LOCALOK,
        .ifid = 54321,
    };
    var req = try buildNewPolicy(&policy);
    const hdr = nl.bytesAsValue(xfrm.XfrmUserpolicyInfo, payload(&req));
    try testing.expectEqual(@as(u16, nl.FAMILY_V6), hdr.sel.family);
    try testing.expectEqual(@as(i32, 1), hdr.sel.ifindex);
    try testing.expectEqual(@as(u32, 0xfffffffe), hdr.priority);
    try testing.expectEqual(@as(u32, 0x1a2), hdr.index);
    try testing.expectEqual(@as(u8, 2), hdr.dir);
    try testing.expectEqual(@as(u8, 1), hdr.action);
    try testing.expectEqual(@as(u8, 1), hdr.flags);
    try testing.expectEqual(@as(u8, 0), hdr.share);
    try testing.expectEqual(@as(u64, 0), hdr.lft.hard_add_expires_seconds);

    const attrs = policyAttrs(&req);
    try testing.expectEqualSlices(u8, &nl.uint32Attr(54321), findAttr(attrs, xfrm.XFRMA_IF_ID).?);
    // No templates, no mark.
    try testing.expectEqual(@as(usize, 1), countAttrs(attrs));

    policy.ifid = 0;
    req = try buildNewPolicy(&policy);
    try testing.expectEqual(@as(u32, policy_hdr_len), req.data_len);
}

test "policy templates" {
    var policy = XfrmPolicy{ .selector = .{ .family = nl.FAMILY_V6 }, .dir = .in };
    try policy.setTmpls(&.{
        // No addresses: the family follows the selector.
        .{ .proto = .esp, .mode = .transport, .reqid = 7, .optional = true },
        // A tunnel over the other family.
        .{ .src = v4(192, 0, 2, 1), .dst = v4(192, 0, 2, 2), .proto = .ah, .mode = .tunnel, .spi = 0x0a0b0c0d },
        .{ .family = nl.FAMILY_V4, .proto = .comp },
    });
    var req = try buildNewPolicy(&policy);
    const raw = findAttr(policyAttrs(&req), xfrm.XFRMA_TMPL).?;
    try testing.expectEqual(@as(usize, 3 * 64), raw.len);

    const t0 = nl.bytesAsValue(xfrm.XfrmUserTmpl, raw);
    try testing.expectEqual(@as(u16, nl.FAMILY_V6), t0.family);
    try testing.expectEqual(@as(u8, 50), t0.id.proto);
    try testing.expectEqual(@as(u8, 0), t0.mode);
    try testing.expectEqual(@as(u32, 7), t0.reqid);
    try testing.expectEqual(@as(u8, 1), t0.optional);
    try testing.expectEqual(@as(u32, 0xffffffff), t0.aalgos);
    try testing.expectEqual(@as(u32, 0xffffffff), t0.ealgos);
    try testing.expectEqual(@as(u32, 0xffffffff), t0.calgos);

    const t1 = nl.bytesAsValue(xfrm.XfrmUserTmpl, raw[64..]);
    try testing.expectEqual(@as(u16, nl.FAMILY_V4), t1.family);
    try testing.expectEqual(@as(u8, 51), t1.id.proto);
    try testing.expectEqual(@as(u8, 1), t1.mode);
    try testing.expectEqual(@as(u8, 0), t1.optional);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x0b, 0x0c, 0x0d }, std.mem.asBytes(&t1.id.spi));
    try testing.expectEqualSlices(u8, &.{ 192, 0, 2, 2 }, t1.id.daddr[0..4]);
    try testing.expectEqualSlices(u8, &.{ 192, 0, 2, 1 }, t1.saddr[0..4]);

    const t2 = nl.bytesAsValue(xfrm.XfrmUserTmpl, raw[128..]);
    try testing.expectEqual(@as(u16, nl.FAMILY_V4), t2.family);
    try testing.expectEqual(@as(u8, 108), t2.id.proto);

    // A template's addresses must agree with each other.
    try policy.setTmpls(&.{.{ .src = v4(192, 0, 2, 1), .dst = ip("2001:db8::2") }});
    var bad = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWPOLICY, 0);
    try testing.expectError(error.FamilyMismatch, xfrm.buildPolicyRequest(&bad, &policy));

    const too_many: [xfrm.max_policy_tmpls + 1]xfrm.XfrmPolicyTmpl = @splat(.{});
    try testing.expectError(error.TooManyTemplates, policy.setTmpls(&too_many));
    try policy.setTmpls(too_many[0..xfrm.max_policy_tmpls]);
    try testing.expectEqual(@as(usize, 6), policy.getTmpls().len);
    req = try buildNewPolicy(&policy);
    try testing.expectEqual(@as(usize, 6 * 64), findAttr(policyAttrs(&req), xfrm.XFRMA_TMPL).?.len);
}

test "policy id request is encoded byte for byte" {
    var policy = basePolicy();
    policy.index = 0x109;
    policy.ifid = 3;
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETPOLICY, 0);
    try xfrm.buildPolicyIdRequest(&req, &policy);

    var want: [64 + 12 + 8]u8 = @splat(0);
    @memcpy(want[0..4], &[_]u8{ 198, 51, 100, 2 });
    @memcpy(want[16..20], &[_]u8{ 198, 51, 100, 1 });
    @memcpy(want[32..40], &[_]u8{ 0x04, 0xd2, 0xff, 0xff, 0x16, 0x2e, 0xff, 0xff });
    @memcpy(want[40..42], &nl.uint16Attr(nl.FAMILY_V4));
    want[42] = 32;
    want[43] = 32;
    want[44] = 17;
    @memcpy(want[56..60], &nl.uint32Attr(0x109));
    want[60] = 1;
    @memcpy(want[64..68], &(nl.uint16Attr(12) ++ nl.uint16Attr(21)));
    @memcpy(want[68..76], &(nl.uint32Attr(0xabff22) ++ nl.uint32Attr(0xffffffff)));
    @memcpy(want[76..80], &(nl.uint16Attr(8) ++ nl.uint16Attr(31)));
    @memcpy(want[80..84], &nl.uint32Attr(3));
    // The templates play no part in identifying a policy.
    try testing.expectEqualSlices(u8, &want, payload(&req));

    var bad = nl.NetlinkRequest.init(xfrm.XFRM_MSG_DELPOLICY, 0);
    try testing.expectError(error.FamilyMismatch, xfrm.buildPolicyIdRequest(&bad, &.{
        .selector = .{ .src = net("192.0.2.0/24"), .dst = net("2001:db8::/32") },
    }));
}

test "default policy request and reply" {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_SETDEFAULT, nl.NLM_F_ACK);
    xfrm.buildDefaultPolicyRequest(&req, .{ .in = .block, .fwd = .accept });
    // in, fwd, out, and one byte of padding.
    try testing.expectEqualSlices(u8, &.{ 1, 2, 0, 0 }, payload(&req));

    const got = xfrm.parseDefaultPolicyMsg(&.{ 2, 1, 2 }).?;
    try testing.expectEqual(xfrm.DefaultPolicy{ .in = .accept, .fwd = .block, .out = .accept }, got);
    try testing.expect(xfrm.parseDefaultPolicyMsg(&.{ 2, 1 }) == null);
    try testing.expect(xfrm.parseDefaultPolicyMsg(&.{}) == null);
}

test "parsePolicyMsg decodes a kernel message" {
    var info = xfrm.XfrmUserpolicyInfo{
        .sel = .{
            .family = nl.FAMILY_V6,
            .prefixlen_d = 64,
            .prefixlen_s = 128,
            .proto = 6,
            .dport = std.mem.nativeToBig(u16, 443),
            .dport_mask = 0xffff,
            .ifindex = 9,
        },
        .priority = 1000,
        .index = 0x3e9,
        .dir = 1,
        .action = 1,
        .flags = xfrm.XFRM_POLICY_ICMP,
    };
    info.sel.daddr = ip("2001:db8:1::").v6;
    info.sel.saddr = ip("2001:db8:2::5").v6;

    var tmpls = [2]xfrm.XfrmUserTmpl{
        .{
            .id = .{ .spi = std.mem.nativeToBig(u32, 0x11223344), .proto = 50 },
            .family = nl.FAMILY_V4,
            .reqid = 12,
            .mode = 1,
            .optional = 1,
        },
        .{ .id = .{ .proto = 108 }, .family = nl.FAMILY_V6, .mode = 0 },
    };
    @memcpy(tmpls[0].id.daddr[0..4], &[_]u8{ 192, 0, 2, 2 });
    @memcpy(tmpls[0].saddr[0..4], &[_]u8{ 192, 0, 2, 1 });
    tmpls[1].id.daddr = ip("2001:db8::").v6;

    var msg = Msg{};
    msg.add(std.mem.asBytes(&info));
    msg.attr(xfrm.XFRMA_TMPL, std.mem.sliceAsBytes(&tmpls));
    msg.attr(xfrm.XFRMA_MARK, std.mem.asBytes(&xfrm.XfrmMark{ .v = 0x10, .m = 0xf0 }));
    msg.attr(xfrm.XFRMA_IF_ID, &nl.uint32Attr(321));
    msg.attr(xfrm.XFRMA_POLICY_TYPE, &.{ 0, 0, 0, 0, 0, 0 });

    const policy = xfrm.parsePolicyMsg(msg.slice()).?;
    try testing.expectEqual(nl.FAMILY_V6, policy.selector.family);
    try testing.expect(policy.selector.dst.?.eql(&net("2001:db8:1::/64")));
    try testing.expect(policy.selector.src.?.eql(&net("2001:db8:2::5/128")));
    try testing.expectEqual(@as(u8, 6), policy.selector.proto);
    try testing.expectEqual(@as(u16, 443), policy.selector.dst_port);
    try testing.expectEqual(@as(u16, 0), policy.selector.src_port);
    try testing.expectEqual(@as(i32, 9), policy.selector.ifindex);
    try testing.expectEqual(@as(u32, 1000), policy.priority);
    try testing.expectEqual(@as(u32, 0x3e9), policy.index);
    try testing.expectEqual(xfrm.Dir.out, policy.dir);
    try testing.expectEqual(xfrm.PolicyAction.block, policy.action);
    try testing.expectEqual(xfrm.XFRM_POLICY_ICMP, policy.flags);
    try testing.expectEqual(xfrm.Mark{ .value = 0x10, .mask = 0xf0 }, policy.mark.?);
    try testing.expectEqual(@as(u32, 321), policy.ifid);

    const got = policy.getTmpls();
    try testing.expectEqual(@as(usize, 2), got.len);
    try testing.expectEqual(nl.FAMILY_V4, got[0].family);
    try testing.expect(got[0].dst.?.eql(v4(192, 0, 2, 2)));
    try testing.expect(got[0].src.?.eql(v4(192, 0, 2, 1)));
    try testing.expectEqual(xfrm.Proto.esp, got[0].proto);
    try testing.expectEqual(xfrm.Mode.tunnel, got[0].mode);
    try testing.expectEqual(@as(u32, 0x11223344), got[0].spi);
    try testing.expectEqual(@as(u32, 12), got[0].reqid);
    try testing.expect(got[0].optional);
    // The family decides: an IPv6 address with a zero tail stays IPv6.
    try testing.expect(got[1].dst.?.eql(ip("2001:db8::")));
    try testing.expect(got[1].src.?.eql(ip("::")));
    try testing.expectEqual(xfrm.Proto.comp, got[1].proto);
    try testing.expect(!got[1].optional);
}

test "parsePolicyMsg handles truncated and malformed input" {
    const info = xfrm.XfrmUserpolicyInfo{ .sel = .{ .family = nl.FAMILY_V4 } };
    const bytes = std.mem.asBytes(&info);
    try testing.expect(xfrm.parsePolicyMsg(bytes[0..0]) == null);
    try testing.expect(xfrm.parsePolicyMsg(bytes[0 .. bytes.len - 1]) == null);
    try testing.expect(xfrm.parsePolicyMsg(bytes) != null);
    try testing.expect(xfrm.parsePolicyParts(bytes[0..64], &.{}) == null);

    // A trailing partial template is dropped; short attributes are skipped.
    var msg = Msg{};
    msg.add(bytes);
    var one_and_a_half: [96]u8 = @splat(0);
    one_and_a_half[20] = 50;
    @memcpy(one_and_a_half[24..26], &nl.uint16Attr(nl.FAMILY_V4));
    msg.attr(xfrm.XFRMA_TMPL, &one_and_a_half);
    msg.attr(xfrm.XFRMA_MARK, &@as([4]u8, @splat(1)));
    msg.attr(xfrm.XFRMA_IF_ID, &@as([2]u8, @splat(1)));
    const policy = xfrm.parsePolicyMsg(msg.slice()).?;
    try testing.expectEqual(@as(usize, 1), policy.getTmpls().len);
    try testing.expectEqual(xfrm.Proto.esp, policy.getTmpls()[0].proto);
    try testing.expect(policy.mark == null);
    try testing.expectEqual(@as(u32, 0), policy.ifid);

    // More templates than a policy holds: the rest is dropped.
    var many = Msg{};
    many.add(bytes);
    var eight: [8]xfrm.XfrmUserTmpl = undefined;
    for (&eight, 0..) |*t, i| t.* = .{ .family = nl.FAMILY_V4, .reqid = @intCast(i + 1) };
    many.attr(xfrm.XFRMA_TMPL, std.mem.sliceAsBytes(&eight));
    const capped = xfrm.parsePolicyMsg(many.slice()).?;
    try testing.expectEqual(@as(usize, xfrm.max_policy_tmpls), capped.getTmpls().len);
    try testing.expectEqual(@as(u32, 6), capped.getTmpls()[5].reqid);
}

test "policy round-trips through its request" {
    var policy = basePolicy();
    policy.ifid = 11;
    policy.action = .block;
    policy.flags = xfrm.XFRM_POLICY_LOCALOK;
    policy.selector.ifindex = 2;
    policy.tmpls[0].optional = true;
    policy.tmpls[0].reqid = 0x55;

    var req = try buildNewPolicy(&policy);
    const back = xfrm.parsePolicyMsg(payload(&req)).?;
    try testing.expect(back.selector.eql(&policy.selector));
    try testing.expectEqual(policy.dir, back.dir);
    try testing.expectEqual(policy.priority, back.priority);
    try testing.expectEqual(policy.action, back.action);
    try testing.expectEqual(policy.flags, back.flags);
    try testing.expectEqual(policy.ifid, back.ifid);
    try testing.expectEqual(policy.mark, back.mark);
    try testing.expectEqual(@as(usize, 1), back.getTmpls().len);
    try testing.expect(back.getTmpls()[0].eql(&policy.getTmpls()[0]));
    try testing.expectEqual(nl.FAMILY_V4, back.getTmpls()[0].family);

    var other = policy.getTmpls()[0];
    other.reqid += 1;
    try testing.expect(!back.getTmpls()[0].eql(&other));
}

test "a policy request that does not fit is refused" {
    var policy = basePolicy();
    const six: [6]xfrm.XfrmPolicyTmpl = @splat(.{ .proto = .esp });
    try policy.setTmpls(&six);
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWPOLICY, nl.NLM_F_ACK);
    req.data_len = @intCast(req.data_buf.len - 300);
    try xfrm.buildPolicyRequest(&req, &policy);
    try testing.expect(req.overflowed);

    var sock = nl.NetlinkSocket{ .fd = -1, .sa = .{ .pid = 0, .groups = 0 } };
    try testing.expectError(error.RequestTooLarge, xfrm.execute(&sock, &req));

    // The header alone does not fit either.
    var tight = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETPOLICY, 0);
    tight.data_len = @intCast(tight.data_buf.len - 10);
    try xfrm.buildPolicyIdRequest(&tight, &policy);
    try testing.expect(tight.overflowed);
}

// =============================================================================
// Monitor: decoding
// =============================================================================

test "parseXfrmEvent decodes state notifications" {
    var info = xfrm.XfrmUsersaInfo{
        .id = .{ .spi = std.mem.nativeToBig(u32, 0x7a5c0002), .proto = 50 },
        .family = nl.FAMILY_V4,
        .mode = 1,
    };
    @memcpy(info.id.daddr[0..4], &[_]u8{ 192, 0, 2, 2 });
    @memcpy(info.saddr[0..4], &[_]u8{ 192, 0, 2, 1 });

    var new = Msg{};
    new.add(std.mem.asBytes(&info));
    new.attr(xfrm.XFRMA_MARK, std.mem.asBytes(&xfrm.XfrmMark{ .v = 1, .m = 3 }));

    const added = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_NEWSA, new.slice()).?;
    try testing.expectEqual(@as(u32, 0x7a5c0002), added.new_state.spi);
    try testing.expectEqual(xfrm.Mark{ .value = 1, .mask = 3 }, added.new_state.mark.?);
    const updated = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_UPDSA, new.slice()).?;
    try testing.expect(updated.update_state.dst.?.eql(v4(192, 0, 2, 2)));

    // A deletion carries the id, the state in XFRMA_SA and the state's
    // attributes next to it.
    var id = xfrm.XfrmUsersaId{ .spi = info.id.spi, .family = nl.FAMILY_V4, .proto = 50 };
    id.daddr = info.id.daddr;
    var del = Msg{};
    del.add(std.mem.asBytes(&id));
    del.attr(xfrm.XFRMA_SA, std.mem.asBytes(&info));
    del.attr(xfrm.XFRMA_MARK, std.mem.asBytes(&xfrm.XfrmMark{ .v = 1, .m = 3 }));
    del.attr(xfrm.XFRMA_IF_ID, &nl.uint32Attr(8));
    const deleted = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_DELSA, del.slice()).?.del_state;
    try testing.expectEqual(@as(u32, 0x7a5c0002), deleted.spi);
    try testing.expectEqual(xfrm.Mode.tunnel, deleted.mode);
    try testing.expect(deleted.src.?.eql(v4(192, 0, 2, 1)));
    try testing.expectEqual(xfrm.Mark{ .value = 1, .mask = 3 }, deleted.mark.?);
    try testing.expectEqual(@as(u32, 8), deleted.ifid);

    // Without XFRMA_SA only the id is known.
    const bare = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_DELSA, std.mem.asBytes(&id)).?.del_state;
    try testing.expectEqual(@as(u32, 0x7a5c0002), bare.spi);
    try testing.expectEqual(xfrm.Proto.esp, bare.proto);
    try testing.expect(bare.dst.?.eql(v4(192, 0, 2, 2)));
    try testing.expect(bare.src == null);

    const flushed = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_FLUSHSA, &.{ 51, 0, 0, 0 }).?;
    try testing.expectEqual(xfrm.Proto.ah, flushed.flush_state);

    // Expiry: the state, the hard flag, then attributes.
    var exp = xfrm.XfrmUserExpire{ .state = info, .hard = 1 };
    var expire = Msg{};
    expire.add(std.mem.asBytes(&exp));
    expire.attr(xfrm.XFRMA_MARK, std.mem.asBytes(&xfrm.XfrmMark{ .v = 9, .m = 9 }));
    const hard = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_EXPIRE, expire.slice()).?.expire;
    try testing.expect(hard.hard);
    try testing.expectEqual(@as(u32, 0x7a5c0002), hard.state.spi);
    try testing.expectEqual(xfrm.Mark{ .value = 9, .mask = 9 }, hard.state.mark.?);
    exp.hard = 0;
    const soft = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_EXPIRE, std.mem.asBytes(&exp)).?.expire;
    try testing.expect(!soft.hard);
    try testing.expect(soft.state.mark == null);
}

test "parseXfrmEvent decodes policy notifications" {
    var info = xfrm.XfrmUserpolicyInfo{
        .sel = .{ .family = nl.FAMILY_V4, .prefixlen_d = 24, .proto = 17 },
        .priority = 5,
        .index = 0x29,
        .dir = 1,
    };
    @memcpy(info.sel.daddr[0..4], &[_]u8{ 198, 51, 100, 0 });
    const tmpl = xfrm.XfrmUserTmpl{ .id = .{ .proto = 50 }, .family = nl.FAMILY_V4, .reqid = 3 };

    var new = Msg{};
    new.add(std.mem.asBytes(&info));
    new.attr(xfrm.XFRMA_TMPL, std.mem.asBytes(&tmpl));
    const added = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_NEWPOLICY, new.slice()).?.new_policy;
    try testing.expectEqual(@as(u32, 0x29), added.index);
    try testing.expectEqual(@as(u32, 3), added.getTmpls()[0].reqid);
    const updated = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_UPDPOLICY, new.slice()).?.update_policy;
    try testing.expectEqual(@as(u32, 5), updated.priority);

    const id = xfrm.XfrmUserpolicyId{ .sel = info.sel, .index = 0x29, .dir = 1 };
    var del = Msg{};
    del.add(std.mem.asBytes(&id));
    del.attr(xfrm.XFRMA_POLICY, std.mem.asBytes(&info));
    del.attr(xfrm.XFRMA_TMPL, std.mem.asBytes(&tmpl));
    del.attr(xfrm.XFRMA_IF_ID, &nl.uint32Attr(4));
    const deleted = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_DELPOLICY, del.slice()).?.del_policy;
    try testing.expectEqual(@as(u32, 5), deleted.priority);
    try testing.expectEqual(@as(usize, 1), deleted.getTmpls().len);
    try testing.expectEqual(@as(u32, 4), deleted.ifid);

    // Without XFRMA_POLICY only the id is known.
    const bare = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_DELPOLICY, std.mem.asBytes(&id)).?.del_policy;
    try testing.expectEqual(@as(u32, 0x29), bare.index);
    try testing.expectEqual(xfrm.Dir.out, bare.dir);
    try testing.expectEqual(@as(u32, 0), bare.priority);
    try testing.expect(bare.selector.dst.?.eql(&net("198.51.100.0/24")));

    try testing.expect(xfrm.parseXfrmEvent(xfrm.XFRM_MSG_FLUSHPOLICY, &.{}).? == .flush_policy);

    var exp = Msg{};
    exp.add(std.mem.asBytes(&xfrm.XfrmUserPolexpire{ .pol = info, .hard = 1 }));
    exp.attr(xfrm.XFRMA_TMPL, std.mem.asBytes(&tmpl));
    const expired = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_POLEXPIRE, exp.slice()).?.policy_expire;
    try testing.expect(expired.hard);
    try testing.expectEqual(@as(u32, 0x29), expired.policy.index);
    try testing.expectEqual(@as(usize, 1), expired.policy.getTmpls().len);
}

test "parseXfrmEvent decodes an acquire" {
    var acq = xfrm.XfrmUserAcquire{
        .id = .{ .proto = 50 },
        .sel = .{ .family = nl.FAMILY_V6, .prefixlen_d = 128, .prefixlen_s = 128, .proto = 17 },
        .policy = .{ .sel = .{ .family = nl.FAMILY_V6 }, .index = 0x51, .dir = 1, .priority = 3 },
        .aalgos = 0xaaaa,
        .ealgos = 0xeeee,
        .calgos = 0xcccc,
        .seq = 12345,
    };
    // The state to negotiate is a tunnel over IPv4.
    @memcpy(acq.id.daddr[0..4], &[_]u8{ 192, 0, 2, 2 });
    @memcpy(acq.saddr[0..4], &[_]u8{ 192, 0, 2, 1 });
    acq.sel.daddr = ip("2001:db8::2").v6;
    acq.sel.saddr = ip("2001:db8::1").v6;
    var tmpl = xfrm.XfrmUserTmpl{ .id = .{ .proto = 50 }, .family = nl.FAMILY_V4, .mode = 1, .reqid = 6 };
    tmpl.id.daddr = acq.id.daddr;
    tmpl.saddr = acq.saddr;

    var msg = Msg{};
    msg.add(std.mem.asBytes(&acq));
    msg.attr(xfrm.XFRMA_TMPL, std.mem.asBytes(&tmpl));
    msg.attr(xfrm.XFRMA_MARK, std.mem.asBytes(&xfrm.XfrmMark{ .v = 2, .m = 2 }));

    const event = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_ACQUIRE, msg.slice()).?.acquire;
    try testing.expect(event.dst.?.eql(v4(192, 0, 2, 2)));
    try testing.expect(event.src.?.eql(v4(192, 0, 2, 1)));
    try testing.expectEqual(xfrm.Proto.esp, event.proto);
    try testing.expectEqual(@as(u32, 0), event.spi);
    try testing.expect(event.selector.dst.?.eql(&net("2001:db8::2/128")));
    try testing.expectEqual(@as(u8, 17), event.selector.proto);
    try testing.expectEqual(@as(u32, 0x51), event.policy.index);
    try testing.expectEqual(xfrm.Dir.out, event.policy.dir);
    try testing.expectEqual(@as(u32, 6), event.policy.getTmpls()[0].reqid);
    try testing.expectEqual(xfrm.Mark{ .value = 2, .mask = 2 }, event.policy.mark.?);
    try testing.expectEqual(@as(u32, 0xaaaa), event.aalgos);
    try testing.expectEqual(@as(u32, 0xeeee), event.ealgos);
    try testing.expectEqual(@as(u32, 0xcccc), event.calgos);
    try testing.expectEqual(@as(u32, 12345), event.seq);

    // Without templates the addresses are read in the selector's family.
    const bare = xfrm.parseXfrmEvent(xfrm.XFRM_MSG_ACQUIRE, std.mem.asBytes(&acq)).?.acquire;
    try testing.expect(bare.dst.? == .v6);
    try testing.expectEqual(@as(usize, 0), bare.policy.getTmpls().len);
}

test "parseXfrmEvent rejects short and unknown messages" {
    const zeros: [300]u8 = @splat(0);
    const cases = [_]struct { type_: u16, min: usize }{
        .{ .type_ = xfrm.XFRM_MSG_NEWSA, .min = state_hdr_len },
        .{ .type_ = xfrm.XFRM_MSG_UPDSA, .min = state_hdr_len },
        .{ .type_ = xfrm.XFRM_MSG_DELSA, .min = 24 },
        .{ .type_ = xfrm.XFRM_MSG_FLUSHSA, .min = 1 },
        .{ .type_ = xfrm.XFRM_MSG_NEWPOLICY, .min = policy_hdr_len },
        .{ .type_ = xfrm.XFRM_MSG_UPDPOLICY, .min = policy_hdr_len },
        .{ .type_ = xfrm.XFRM_MSG_DELPOLICY, .min = 64 },
        .{ .type_ = xfrm.XFRM_MSG_EXPIRE, .min = @sizeOf(xfrm.XfrmUserExpire) },
        .{ .type_ = xfrm.XFRM_MSG_POLEXPIRE, .min = @sizeOf(xfrm.XfrmUserPolexpire) },
        .{ .type_ = xfrm.XFRM_MSG_ACQUIRE, .min = @sizeOf(xfrm.XfrmUserAcquire) },
    };
    for (cases) |case| {
        try testing.expect(xfrm.parseXfrmEvent(case.type_, zeros[0 .. case.min - 1]) == null);
        try testing.expect(xfrm.parseXfrmEvent(case.type_, zeros[0..case.min]) != null);
    }
    // Message types that are not decoded.
    try testing.expect(xfrm.parseXfrmEvent(xfrm.XFRM_MSG_NEWAE, &zeros) == null);
    try testing.expect(xfrm.parseXfrmEvent(xfrm.XFRM_MSG_MAPPING, &zeros) == null);
    try testing.expect(xfrm.parseXfrmEvent(xfrm.XFRM_MSG_GETSA, &zeros) == null);
    try testing.expect(xfrm.parseXfrmEvent(0x30, &zeros) == null);

    // A deletion whose XFRMA_SA is too short falls back to the id.
    var del = Msg{};
    del.add(std.mem.asBytes(&xfrm.XfrmUsersaId{ .family = nl.FAMILY_V4, .proto = 51 }));
    del.attr(xfrm.XFRMA_SA, zeros[0..100]);
    try testing.expectEqual(xfrm.Proto.ah, xfrm.parseXfrmEvent(xfrm.XFRM_MSG_DELSA, del.slice()).?.del_state.proto);
}

test "a datagram of notifications is walked message by message" {
    const info = xfrm.XfrmUsersaInfo{ .id = .{ .spi = std.mem.nativeToBig(u32, 77), .proto = 50 }, .family = nl.FAMILY_V4 };
    var datagram = Msg{};
    datagram.add(std.mem.asBytes(&nl.NlMsgHdr{ .len = 16 + state_hdr_len, .type_ = xfrm.XFRM_MSG_NEWSA, .flags = 0, .seq = 1, .pid = 0 }));
    datagram.add(std.mem.asBytes(&info));
    datagram.add(std.mem.asBytes(&nl.NlMsgHdr{ .len = 16 + 1, .type_ = xfrm.XFRM_MSG_FLUSHSA, .flags = 0, .seq = 2, .pid = 0 }));
    datagram.add(&.{50});

    var iter = nl.messages(datagram.slice());
    const first = iter.next().?;
    try testing.expectEqual(@as(u32, 77), xfrm.parseXfrmEvent(first.type_, first.data).?.new_state.spi);
    const second = iter.next().?;
    try testing.expectEqual(xfrm.Proto.esp, xfrm.parseXfrmEvent(second.type_, second.data).?.flush_state);
    try testing.expect(iter.next() == null);
}

test "a monitor needs at least one group" {
    try testing.expectError(error.NoGroups, xfrm.XfrmMonitor.open(.{}));
}

// =============================================================================
// Integration tests (root only)
// =============================================================================

const CLONE_NEWNET: u32 = 0x40000000;

// An XFRM socket in a network namespace of its own, so that the tests never
// see or touch the IPsec configuration of the host. The calling thread
// stays in the namespace until `close`.
const Env = struct {
    orig_ns: linux.fd_t,
    sock: nl.NetlinkSocket,

    // Skips the test without namespaces or XFRM netlink support.
    fn open() !Env {
        const rc = linux.open("/proc/thread-self/ns/net", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
        const orig_ns: linux.fd_t = @intCast(rc);
        if (linux.errno(linux.unshare(CLONE_NEWNET)) != .SUCCESS) {
            _ = linux.close(orig_ns);
            return error.SkipZigTest;
        }
        var env = Env{ .orig_ns = orig_ns, .sock = undefined };
        env.sock = nl.NetlinkSocket.open(nl.NETLINK_XFRM) catch {
            env.leave();
            return error.SkipZigTest;
        };
        return env;
    }

    fn close(self: *Env) void {
        self.sock.close();
        self.leave();
    }

    fn leave(self: *Env) void {
        // Carrying on in the wrong namespace would corrupt later tests.
        if (linux.errno(linux.setns(self.orig_ns, CLONE_NEWNET)) != .SUCCESS) {
            @panic("cannot return to the original network namespace");
        }
        _ = linux.close(self.orig_ns);
    }
};

// Turns the error of a request the kernel cannot serve for lack of a
// protocol or algorithm module into a skipped test.
fn unsupported(err: anyerror) anyerror {
    return if (err == error.Unsupported) error.SkipZigTest else err;
}

fn addState(sock: *nl.NetlinkSocket, state: *const XfrmState) !void {
    xfrm.xfrmStateAdd(sock, state) catch |err| return unsupported(err);
}

fn optAlgoEql(a: ?xfrm.Algo, b: ?xfrm.Algo) bool {
    if (a == null or b == null) return a == null and b == null;
    return a.?.eql(&b.?);
}

fn optMarkEql(a: ?xfrm.Mark, b: ?xfrm.Mark) bool {
    if (a == null or b == null) return a == null and b == null;
    return a.?.eql(b.?);
}

// Checks that the kernel's state is the one that was asked for.
fn expectState(want: *const XfrmState, got: *const XfrmState) !void {
    try testing.expectEqualSlices(u8, &xfrm.addressToWire(want.dst), &xfrm.addressToWire(got.dst));
    try testing.expectEqualSlices(u8, &xfrm.addressToWire(want.src), &xfrm.addressToWire(got.src));
    try testing.expectEqual(want.proto, got.proto);
    try testing.expectEqual(want.mode, got.mode);
    try testing.expectEqual(want.spi, got.spi);
    try testing.expectEqual(want.reqid, got.reqid);
    try testing.expectEqual(want.ifid, got.ifid);
    try testing.expect(optAlgoEql(want.auth, got.auth));
    try testing.expect(optAlgoEql(want.crypt, got.crypt));
    try testing.expect(optAlgoEql(want.aead, got.aead));
    try testing.expect(optAlgoEql(want.comp, got.comp));
    try testing.expect(optMarkEql(want.mark, got.mark));
    try testing.expectEqual(want.output_mark, got.output_mark);
    if (want.selector) |*sel| try testing.expect(sel.eql(&got.selector.?));
}

fn expectPolicy(want: *const XfrmPolicy, got: *const XfrmPolicy) !void {
    try testing.expect(want.selector.eql(&got.selector));
    try testing.expectEqual(want.dir, got.dir);
    try testing.expectEqual(want.priority, got.priority);
    try testing.expectEqual(want.action, got.action);
    try testing.expectEqual(want.ifid, got.ifid);
    try testing.expect(optMarkEql(want.mark, got.mark));
    try testing.expectEqual(want.getTmpls().len, got.getTmpls().len);
    for (want.getTmpls(), got.getTmpls()) |*a, *b| try testing.expect(a.eql(b));
}

fn aeadState() XfrmState {
    var state = XfrmState{
        // v4-mapped addresses are IPv4 addresses.
        .src = v4(192, 0, 2, 1).toV4Mapped(),
        .dst = v4(192, 0, 2, 2).toV4Mapped(),
        .proto = .esp,
        .mode = .tunnel,
        .spi = 0x7a5c0002,
        // 128 key bits and 32 salt bits.
        .aead = xfrm.Algo.init("rfc4106(gcm(aes))", &.{
            0xd0, 0x56, 0x27, 0x76, 0xbf, 0x0e, 0x75, 0x83, 0x0b, 0xa3,
            0xf7, 0xf8, 0xeb, 0x6c, 0x09, 0xb5, 0x55, 0xaa, 0x11, 0x77,
        }) catch unreachable,
    };
    state.aead.?.icv_len = 64;
    return state;
}

fn testStateAddGetDel(state: *const XfrmState) !void {
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    try addState(sock, state);
    defer xfrm.xfrmStateDel(sock, state) catch {};

    const states = try xfrm.xfrmStateList(sock, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(states);
    try testing.expectEqual(@as(usize, 1), states.len);
    try expectState(state, &states[0]);

    // The list can be narrowed to the family of the state.
    const family = states[0].family;
    const other: u8 = if (family == nl.FAMILY_V4) nl.FAMILY_V6 else nl.FAMILY_V4;
    const same = try xfrm.xfrmStateList(sock, family, testing.allocator);
    defer testing.allocator.free(same);
    try testing.expectEqual(@as(usize, 1), same.len);
    const none = try xfrm.xfrmStateList(sock, other, testing.allocator);
    defer testing.allocator.free(none);
    try testing.expectEqual(@as(usize, 0), none.len);

    const got = try xfrm.xfrmStateGet(sock, state);
    try expectState(state, &got);
    try testing.expectEqual(family, got.family);

    try testing.expectError(error.AlreadyExists, xfrm.xfrmStateAdd(sock, state));

    try xfrm.xfrmStateDel(sock, state);
    const after = try xfrm.xfrmStateList(sock, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(after);
    try testing.expectEqual(@as(usize, 0), after.len);
    try testing.expectError(error.NotFound, xfrm.xfrmStateGet(sock, state));
    try testing.expectError(error.NotFound, xfrm.xfrmStateDel(sock, state));
}

test "integration: state add, list, get and delete" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try testStateAddGetDel(&baseState());
}

test "integration: AEAD state" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    try testStateAddGetDel(&aeadState());
}

test "integration: state carrying IPv6 over IPv4" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var state = baseState();
    state.selector = .{ .src = net("::/0"), .dst = net("::/0") };
    try testStateAddGetDel(&state);
}

test "integration: state carrying IPv4 over IPv6" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var state = baseState();
    state.src = ip("2001:db8:dead::1");
    state.dst = ip("2001:db8:beef::1");
    state.selector = .{ .src = net("0.0.0.0/0"), .dst = net("0.0.0.0/0") };
    try testStateAddGetDel(&state);
}

test "integration: state allocspi" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.spi = 0;
    state.auth = null;
    state.crypt = null;
    state.reqid = 0x7a5c;

    var got = xfrm.xfrmStateAllocSpi(sock, &state) catch |err| return unsupported(err);
    defer xfrm.xfrmStateDel(sock, &got) catch {};
    try testing.expect(got.spi >= xfrm.default_spi_min);
    var want = state;
    want.spi = got.spi;
    try expectState(&want, &got);

    // The reserved state can be looked up by its new SPI.
    const fetched = try xfrm.xfrmStateGet(sock, &got);
    try testing.expectEqual(got.spi, fetched.spi);

    // A one-value range leaves the kernel no choice.
    state.dst = v4(192, 0, 2, 3);
    var exact = try xfrm.xfrmStateAllocSpiRange(sock, &state, 0x7a5c0100, 0x7a5c0100);
    defer xfrm.xfrmStateDel(sock, &exact) catch {};
    try testing.expectEqual(@as(u32, 0x7a5c0100), exact.spi);
}

test "integration: state flush" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    const state1 = baseState();
    var state2 = baseState();
    state2.src = v4(198, 51, 100, 1);
    state2.dst = v4(198, 51, 100, 2);
    state2.proto = .ah;
    state2.spi = 0x7a5c0014;
    state2.mark = null;
    state2.crypt = null;

    try addState(sock, &state1);
    defer xfrm.xfrmStateDel(sock, &state1) catch {};
    try addState(sock, &state2);
    defer xfrm.xfrmStateDel(sock, &state2) catch {};

    // Flushing a protocol without states succeeds and removes nothing.
    try xfrm.xfrmStateFlush(sock, .comp);
    _ = try xfrm.xfrmStateGet(sock, &state2);

    try xfrm.xfrmStateFlush(sock, .ah);
    try testing.expectError(error.NotFound, xfrm.xfrmStateGet(sock, &state2));
    _ = try xfrm.xfrmStateGet(sock, &state1);

    try xfrm.xfrmStateAdd(sock, &state2);
    try xfrm.xfrmStateFlush(sock, .any);
    const states = try xfrm.xfrmStateList(sock, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(states);
    try testing.expectEqual(@as(usize, 0), states.len);
}

test "integration: state update changes the limits" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.limits = .{
        .time_hard = 3600,
        .time_soft = 60,
        .packet_hard = 1000,
        .packet_soft = 50,
        .byte_hard = 1000000,
        .byte_soft = 50000,
        .time_use_hard = 3000,
        .time_use_soft = 1500,
    };
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    var got = try xfrm.xfrmStateGet(sock, &state);
    try testing.expectEqual(state.limits, got.limits);

    state.limits = .{
        .time_hard = 1800,
        .time_soft = 30,
        .packet_hard = 500,
        .packet_soft = 25,
        .byte_hard = 500000,
        .byte_soft = 25000,
        .time_use_hard = 2000,
        .time_use_soft = 1000,
    };
    try xfrm.xfrmStateUpdate(sock, &state);
    got = try xfrm.xfrmStateGet(sock, &state);
    try testing.expectEqual(state.limits, got.limits);

    // Unset byte and packet limits are reported as "no limit".
    state.limits = .{};
    try xfrm.xfrmStateUpdate(sock, &state);
    got = try xfrm.xfrmStateGet(sock, &state);
    try testing.expectEqual(xfrm.Limits{
        .byte_soft = xfrm.XFRM_INF,
        .byte_hard = xfrm.XFRM_INF,
        .packet_soft = xfrm.XFRM_INF,
        .packet_hard = xfrm.XFRM_INF,
    }, got.limits);

    // Updating a state that does not exist fails.
    state.spi += 1;
    try testing.expectError(error.NotFound, xfrm.xfrmStateUpdate(sock, &state));
}

fn realtimeSeconds() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @intCast(ts.sec);
}

test "integration: state statistics" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    const state = baseState();
    const before = realtimeSeconds();
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};
    const after = realtimeSeconds();

    // A fresh state has seen no traffic and was installed just now.
    const got = try xfrm.xfrmStateGet(sock, &state);
    try testing.expectEqual(@as(u64, 0), got.statistics.bytes);
    try testing.expectEqual(@as(u64, 0), got.statistics.packets);
    try testing.expectEqual(@as(u64, 0), got.statistics.use_time);
    try testing.expectEqual(@as(u32, 0), got.statistics.failed);
    try testing.expect(got.statistics.add_time >= before and got.statistics.add_time <= after);
}

test "integration: state with ifid" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.ifid = 54321;
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    try testing.expectEqual(@as(u32, 54321), got.ifid);
    // The mark is part of the identity, the ifid is not.
    var other = state;
    other.ifid = 1;
    _ = try xfrm.xfrmStateGet(sock, &other);
    other.mark = .{ .value = 0x43210000, .mask = 0xffff0000 };
    try testing.expectError(error.NotFound, xfrm.xfrmStateGet(sock, &other));
    try xfrm.xfrmStateDel(sock, &got);
}

test "integration: state with direction" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.sa_dir = .in;
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    // Kernels before 6.10 ignore the attribute.
    if (got.sa_dir == .unspec) return error.SkipZigTest;
    try testing.expectEqual(xfrm.SaDir.in, got.sa_dir);
    try xfrm.xfrmStateDel(sock, &got);
}

test "integration: per-CPU state needs a direction" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.pcpu_num = 1;
    xfrm.xfrmStateAdd(sock, &state) catch |err| {
        // Kernels that know per-CPU states only take them with a direction.
        if (err != error.NetlinkError) return unsupported(err);
        try testing.expectEqual(@as(u32, 22), sock.last_errno);
        try testing.expectEqualStrings("SA_PCPU only supported with SA_DIR", sock.lastExtAck());
        return;
    };
    defer xfrm.xfrmStateDel(sock, &state) catch {};
    // Older kernels ignore the attribute.
    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
}

test "integration: per-CPU state with direction" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.sa_dir = .in;
    state.pcpu_num = 1;
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    // Kernels before 6.13 ignore the attribute.
    if (got.pcpu_num == null) return error.SkipZigTest;
    try testing.expectEqual(@as(?u32, 1), got.pcpu_num);
    try xfrm.xfrmStateDel(sock, &got);
}

test "integration: state with output mark" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.output_mark = .{ .value = 0xa };
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    var got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    try testing.expectEqual(xfrm.Mark{ .value = 0xa, .mask = 0 }, got.output_mark.?);
    try xfrm.xfrmStateDel(sock, &got);

    state.output_mark = .{ .value = 0xa, .mask = 0xf };
    try xfrm.xfrmStateAdd(sock, &state);
    got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    try testing.expectEqual(xfrm.Mark{ .value = 0xa, .mask = 0xf }, got.output_mark.?);
}

test "integration: output state with ESN" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.sa_dir = .out;
    state.esn = true;
    addState(sock, &state) catch |err| {
        // Kernels before 6.10 ignore the direction and want a window.
        if (err == error.NetlinkError and std.mem.indexOf(u8, sock.lastExtAck(), "must be > 0") != null) return error.SkipZigTest;
        return err;
    };
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    try testing.expect(got.esn);
    try testing.expectEqual(@as(u32, 0), got.replay_window);
    // The state as listed can be sent back.
    try xfrm.xfrmStateUpdate(sock, &got);
}

test "integration: selector without a family takes that of the state" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.src = ip("2001:db8:dead::1");
    state.dst = ip("2001:db8:beef::1");
    state.selector = .{ .proto = 6 };
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};
    var got = try xfrm.xfrmStateGet(sock, &state);
    try testing.expectEqual(nl.FAMILY_V6, got.selector.?.family);
    try testing.expectEqual(@as(u8, 6), got.selector.?.proto);
    try xfrm.xfrmStateDel(sock, &state);

    // A selector the kernel reports without a family is added back as such.
    state.selector = null;
    state.flags = xfrm.XFRM_STATE_AF_UNSPEC;
    try xfrm.xfrmStateAdd(sock, &state);
    got = try xfrm.xfrmStateGet(sock, &state);
    try testing.expectEqual(@as(u8, 0), got.selector.?.family);
    try xfrm.xfrmStateDel(sock, &got);
    try xfrm.xfrmStateAdd(sock, &got);
    got = try xfrm.xfrmStateGet(sock, &state);
    try testing.expectEqual(@as(u8, 0), got.selector.?.family);
}

test "integration: allocspi with a direction and CPU" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.spi = 0;
    state.sa_dir = .in;
    state.pcpu_num = 1;
    const reserved = xfrm.xfrmStateAllocSpi(sock, &state) catch |err| return unsupported(err);
    defer xfrm.xfrmStateDel(sock, &reserved) catch {};
    // Kernels before 6.10 ignore the direction, those before 6.13 the CPU.
    if (reserved.sa_dir == .unspec or reserved.pcpu_num == null) return error.SkipZigTest;
    try testing.expectEqual(xfrm.SaDir.in, reserved.sa_dir);
    try testing.expectEqual(@as(?u32, 1), reserved.pcpu_num);

    // The reserved state is completed by an update that names both.
    state.spi = reserved.spi;
    try xfrm.xfrmStateUpdate(sock, &state);
    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
}

test "integration: state with ESN, extra flags and selector" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.esn = true;
    state.replay_window = 100;
    state.reqid = 0x7a5c;
    state.dont_encap_dscp = true;
    state.flags = xfrm.XFRM_STATE_NOPMTUDISC;
    state.auth.?.truncate_len = 96;
    state.selector = .{
        .src = net("198.51.100.0/25"),
        .dst = net("198.51.100.128/25"),
        .proto = 17,
        .dst_port = 4433,
        .src_port = 4434,
    };
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    try testing.expect(got.esn);
    try testing.expectEqual(@as(u32, 100), got.replay_window);
    try testing.expect(got.dont_encap_dscp);
    try testing.expect(!got.oseq_may_wrap);
    try testing.expectEqual(xfrm.XFRM_STATE_NOPMTUDISC, got.flags);
    try testing.expectEqual(@as(u32, 96), got.auth.?.truncate_len);
    try testing.expectEqual(@as(u16, 4433), got.selector.?.dst_port);
    try testing.expectEqual(@as(u16, 4434), got.selector.?.src_port);
    try testing.expectEqual(@as(u8, 17), got.selector.?.proto);
}

test "integration: state with encapsulation and replay state" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var state = baseState();
    state.replay_window = 32;
    state.oseq_may_wrap = true;
    state.encap = .{ .type_ = .espinudp, .src_port = 4500, .dst_port = 4501, .original_address = v4(198, 51, 100, 7) };
    state.replay = .{ .oseq = 10, .seq = 20, .bitmap = 0x3 };
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    try testing.expect(!got.esn);
    try testing.expectEqual(@as(u32, 32), got.replay_window);
    try testing.expect(got.oseq_may_wrap);
    const encap = got.encap.?;
    try testing.expectEqual(xfrm.EncapType.espinudp, encap.type_);
    try testing.expectEqual(@as(u16, 4500), encap.src_port);
    try testing.expectEqual(@as(u16, 4501), encap.dst_port);
    try testing.expect(encap.original_address.?.eql(v4(198, 51, 100, 7)));
    try testing.expectEqual(xfrm.ReplayState{ .oseq = 10, .seq = 20, .bitmap = 0x3 }, got.replay.?);
}

test "integration: IPComp state" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    const state = XfrmState{
        .src = v4(192, 0, 2, 1),
        .dst = v4(192, 0, 2, 2),
        .proto = .comp,
        .mode = .transport,
        // A compression parameter index is 16 bits wide.
        .spi = 0x7a5c,
        .comp = try xfrm.Algo.init("deflate", ""),
    };
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    const got = try xfrm.xfrmStateGet(sock, &state);
    try expectState(&state, &got);
    try testing.expectEqualStrings("deflate", got.comp.?.getName());
}

test "integration: rejected states" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    // A name the kernel does not know at all (ENOSYS).
    var state = baseState();
    state.crypt = try xfrm.Algo.init("zt-no-such-cipher", key32);
    defer xfrm.xfrmStateDel(sock, &state) catch {};
    try testing.expectError(error.Unsupported, xfrm.xfrmStateAdd(sock, &state));
    try testing.expectEqual(@as(u32, 38), sock.last_errno);

    // Other rejections keep the kernel's errno and explanation.
    state = baseState();
    state.proto = @fromBackingInt(17);
    try testing.expectError(error.NetlinkError, xfrm.xfrmStateAdd(sock, &state));
    try testing.expectEqual(@as(u32, 22), sock.last_errno);
    try testing.expect(sock.lastExtAck().len > 0);
}

test "integration: policy add, update and delete" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var policy = basePolicy();
    try xfrm.xfrmPolicyAdd(sock, &policy);
    defer xfrm.xfrmPolicyDel(sock, &policy) catch {};

    {
        const policies = try xfrm.xfrmPolicyList(sock, nl.FAMILY_ALL, testing.allocator);
        defer testing.allocator.free(policies);
        try testing.expectEqual(@as(usize, 1), policies.len);
        try expectPolicy(&policy, &policies[0]);
        try testing.expectEqual(@as(i32, 0), policies[0].selector.ifindex);
        try testing.expectEqual(@as(u32, 0), policies[0].ifid);
        try testing.expectEqual(xfrm.PolicyAction.allow, policies[0].action);
        try testing.expect(policies[0].index != 0);

        // The list can be narrowed to the family of the selector.
        const v6_only = try xfrm.xfrmPolicyList(sock, nl.FAMILY_V6, testing.allocator);
        defer testing.allocator.free(v6_only);
        try testing.expectEqual(@as(usize, 0), v6_only.len);
        const v4_only = try xfrm.xfrmPolicyList(sock, nl.FAMILY_V4, testing.allocator);
        defer testing.allocator.free(v4_only);
        try testing.expectEqual(@as(usize, 1), v4_only.len);

        // A policy can be looked up by selector or by index.
        var got = try xfrm.xfrmPolicyGet(sock, &policy);
        try expectPolicy(&policy, &got);
        got = try xfrm.xfrmPolicyGet(sock, &.{ .index = policies[0].index, .dir = .out, .mark = policy.mark });
        try expectPolicy(&policy, &got);
    }

    try testing.expectError(error.AlreadyExists, xfrm.xfrmPolicyAdd(sock, &policy));

    policy.priority = 100;
    try xfrm.xfrmPolicyUpdate(sock, &policy);
    var got = try xfrm.xfrmPolicyGet(sock, &policy);
    try testing.expectEqual(@as(u32, 100), got.priority);

    try xfrm.xfrmPolicyDel(sock, &policy);
    {
        const policies = try xfrm.xfrmPolicyList(sock, nl.FAMILY_ALL, testing.allocator);
        defer testing.allocator.free(policies);
        try testing.expectEqual(@as(usize, 0), policies.len);
    }

    // Source and destination are optional.
    policy.selector.src = null;
    policy.selector.dst = null;
    try xfrm.xfrmPolicyAdd(sock, &policy);
    got = try xfrm.xfrmPolicyGet(sock, &policy);
    try expectPolicy(&policy, &got);
    try testing.expect(got.selector.dst.?.eql(&net("0.0.0.0/0")));
    try xfrm.xfrmPolicyDel(sock, &policy);
    try testing.expectError(error.NotFound, xfrm.xfrmPolicyGet(sock, &policy));
    try testing.expectError(error.NotFound, xfrm.xfrmPolicyDel(sock, &policy));
}

test "integration: policy flush" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    // Nothing to flush is not an error.
    try xfrm.xfrmPolicyFlush(sock);

    var policy = basePolicy();
    try xfrm.xfrmPolicyAdd(sock, &policy);
    policy.dir = .in;
    std.mem.swap(?types.IPNet, &policy.selector.src, &policy.selector.dst);
    try xfrm.xfrmPolicyAdd(sock, &policy);

    {
        const policies = try xfrm.xfrmPolicyList(sock, nl.FAMILY_ALL, testing.allocator);
        defer testing.allocator.free(policies);
        try testing.expectEqual(@as(usize, 2), policies.len);
    }
    try xfrm.xfrmPolicyFlush(sock);
    const policies = try xfrm.xfrmPolicyList(sock, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(policies);
    try testing.expectEqual(@as(usize, 0), policies.len);
}

test "integration: blocking policy bound to an interface" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var policy = basePolicy();
    policy.action = .block;
    policy.selector.ifindex = 1; // loopback
    try xfrm.xfrmPolicyAdd(sock, &policy);
    defer xfrm.xfrmPolicyDel(sock, &policy) catch {};

    const policies = try xfrm.xfrmPolicyList(sock, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(policies);
    try testing.expectEqual(@as(usize, 1), policies.len);
    try expectPolicy(&policy, &policies[0]);
    try testing.expectEqual(xfrm.PolicyAction.block, policies[0].action);
    try testing.expectEqual(@as(i32, 1), policies[0].selector.ifindex);
    try xfrm.xfrmPolicyDel(sock, &policy);
}

test "integration: policy with ifid" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var policy = basePolicy();
    policy.ifid = 54321;
    try xfrm.xfrmPolicyAdd(sock, &policy);
    defer xfrm.xfrmPolicyDel(sock, &policy) catch {};

    const policies = try xfrm.xfrmPolicyList(sock, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(policies);
    try testing.expectEqual(@as(usize, 1), policies.len);
    try expectPolicy(&policy, &policies[0]);
    try testing.expectEqual(@as(u32, 54321), policies[0].ifid);
    // A listed policy identifies itself.
    try xfrm.xfrmPolicyDel(sock, &policies[0]);
    try testing.expectError(error.NotFound, xfrm.xfrmPolicyGet(sock, &policy));
}

test "integration: policy with optional template" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var policy = basePolicy();
    policy.dir = .in;
    policy.tmpls[0].optional = true;
    try xfrm.xfrmPolicyAdd(sock, &policy);
    defer xfrm.xfrmPolicyDel(sock, &policy) catch {};

    const policies = try xfrm.xfrmPolicyList(sock, nl.FAMILY_ALL, testing.allocator);
    defer testing.allocator.free(policies);
    try testing.expectEqual(@as(usize, 1), policies.len);
    try expectPolicy(&policy, &policies[0]);
    try testing.expect(policies[0].getTmpls()[0].optional);
    try xfrm.xfrmPolicyDel(sock, &policies[0]);
}

test "integration: IPv6 policy with several templates" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var policy = XfrmPolicy{
        .selector = .{ .src = net("2001:db8:1::/48"), .dst = net("2001:db8:2::/48"), .proto = 6, .dst_port = 443 },
        .dir = .fwd,
        .priority = 7,
        .flags = xfrm.XFRM_POLICY_ICMP,
    };
    try policy.setTmpls(&.{
        // Transport mode without addresses: the family is the selector's.
        .{ .proto = .comp, .mode = .transport, .reqid = 1, .optional = true },
        .{ .src = ip("2001:db8::1"), .dst = ip("2001:db8::2"), .proto = .esp, .mode = .tunnel, .reqid = 2 },
    });
    try xfrm.xfrmPolicyAdd(sock, &policy);
    defer xfrm.xfrmPolicyDel(sock, &policy) catch {};

    const got = try xfrm.xfrmPolicyGet(sock, &policy);
    try expectPolicy(&policy, &got);
    try testing.expectEqual(nl.FAMILY_V6, got.selector.family);
    try testing.expectEqual(xfrm.XFRM_POLICY_ICMP, got.flags);
    try testing.expectEqual(nl.FAMILY_V6, got.getTmpls()[0].family);
    try testing.expectEqual(@as(u32, 2), got.getTmpls()[1].reqid);
    try testing.expect(got.mark == null);

    const v6_only = try xfrm.xfrmPolicyList(sock, nl.FAMILY_V6, testing.allocator);
    defer testing.allocator.free(v6_only);
    try testing.expectEqual(@as(usize, 1), v6_only.len);
    const v4_only = try xfrm.xfrmPolicyList(sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(v4_only);
    try testing.expectEqual(@as(usize, 0), v4_only.len);
}

test "integration: default policy" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    // Kernels before 5.15 do not know the message.
    const initial = xfrm.xfrmPolicyGetDefault(sock) catch |err| {
        if (err == error.NetlinkError and sock.last_errno == 22) return error.SkipZigTest;
        return unsupported(err);
    };
    // A new namespace accepts everything.
    try testing.expectEqual(xfrm.DefaultPolicy{ .in = .accept, .fwd = .accept, .out = .accept }, initial);
    defer xfrm.xfrmPolicySetDefault(sock, initial) catch {};

    try xfrm.xfrmPolicySetDefault(sock, .{ .fwd = .block });
    try testing.expectEqual(
        xfrm.DefaultPolicy{ .in = .accept, .fwd = .block, .out = .accept },
        try xfrm.xfrmPolicyGetDefault(sock),
    );

    // Unspecified directions stay as they are.
    try xfrm.xfrmPolicySetDefault(sock, .{ .in = .block, .out = .block });
    try testing.expectEqual(
        xfrm.DefaultPolicy{ .in = .block, .fwd = .block, .out = .block },
        try xfrm.xfrmPolicyGetDefault(sock),
    );

    try xfrm.xfrmPolicySetDefault(sock, .{ .in = .accept, .fwd = .accept, .out = .accept });
    try testing.expectEqual(initial, try xfrm.xfrmPolicyGetDefault(sock));
}

fn nextEvent(mon: *xfrm.XfrmMonitor, timeout_ms: u31) !xfrm.XfrmEvent {
    return (try mon.nextTimeout(timeout_ms)) orelse error.NoNotification;
}

test "integration: monitor reports soft and hard expiry" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var mon = try xfrm.XfrmMonitor.open(.{ .expire = true });
    defer mon.close();

    var state = baseState();
    state.limits.time_soft = 1;
    state.limits.time_hard = 2;
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};

    var soft_found = false;
    var hard_found = false;
    for (0..2) |_| {
        const event = try nextEvent(&mon, 10000);
        try testing.expect(event == .expire);
        try testing.expectEqual(state.spi, event.expire.state.spi);
        try testing.expect(event.expire.state.dst.?.eql(state.dst.?));
        try testing.expect(optMarkEql(state.mark, event.expire.state.mark));
        if (event.expire.hard) hard_found = true else soft_found = true;
    }
    try testing.expect(soft_found and hard_found);

    // The hard expiry removed the state.
    try testing.expectError(error.NotFound, xfrm.xfrmStateGet(sock, &state));
    // Nothing else is queued.
    try testing.expect((try mon.nextTimeout(0)) == null);
}

test "integration: monitor reports state and policy changes" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    var mon = try xfrm.XfrmMonitor.open(.{ .sa = true, .policy = true });
    defer mon.close();
    try testing.expect(mon.fd() >= 0);

    var state = baseState();
    state.ifid = 12;
    try addState(sock, &state);
    defer xfrm.xfrmStateDel(sock, &state) catch {};
    var event = try nextEvent(&mon, 2000);
    try expectState(&state, &event.new_state);

    state.limits.time_hard = 3600;
    try xfrm.xfrmStateUpdate(sock, &state);
    event = try nextEvent(&mon, 2000);
    try expectState(&state, &event.update_state);
    try testing.expectEqual(@as(u64, 3600), event.update_state.limits.time_hard);

    try xfrm.xfrmStateDel(sock, &state);
    event = try nextEvent(&mon, 2000);
    // The deleted state is described in full.
    try expectState(&state, &event.del_state);

    try xfrm.xfrmStateAdd(sock, &state);
    try testing.expect((try nextEvent(&mon, 2000)) == .new_state);
    try xfrm.xfrmStateFlush(sock, .esp);
    event = try nextEvent(&mon, 2000);
    try testing.expectEqual(xfrm.Proto.esp, event.flush_state);

    var policy = basePolicy();
    try xfrm.xfrmPolicyAdd(sock, &policy);
    defer xfrm.xfrmPolicyDel(sock, &policy) catch {};
    event = try nextEvent(&mon, 2000);
    try expectPolicy(&policy, &event.new_policy);

    policy.priority = 77;
    try xfrm.xfrmPolicyUpdate(sock, &policy);
    event = try nextEvent(&mon, 2000);
    try expectPolicy(&policy, &event.update_policy);

    try xfrm.xfrmPolicyDel(sock, &policy);
    event = try nextEvent(&mon, 2000);
    try expectPolicy(&policy, &event.del_policy);

    try xfrm.xfrmPolicyAdd(sock, &policy);
    try testing.expect((try nextEvent(&mon, 2000)) == .new_policy);
    try xfrm.xfrmPolicyFlush(sock);
    try testing.expect((try nextEvent(&mon, 2000)) == .flush_policy);

    try testing.expect((try mon.nextTimeout(0)) == null);
}

test "integration: monitor reports an acquire" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    var env = try Env.open();
    defer env.close();
    const sock = &env.sock;

    // Loopback traffic bypasses IPsec, so the packet needs another device.
    var route = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    defer route.close();
    var attrs = types.LinkAttrs{};
    attrs.setName("zt_xfrm0");
    attrs.link_type = .dummy;
    link.linkAdd(&route, &attrs) catch return error.SkipZigTest;
    const dev = try link.linkByName(&route, "zt_xfrm0");
    defer link.linkDel(&route, dev.index) catch {};
    try link.linkSetUp(&route, dev.index);
    try addr_mod.addrAdd(&route, dev.index, &.{ .ip = v4(192, 0, 2, 1), .prefix_len = 24 });

    var mon = try xfrm.XfrmMonitor.open(.{ .acquire = true });
    defer mon.close();

    // Outgoing UDP to 192.0.2.2:4444 must be protected by a state that does
    // not exist.
    var policy = XfrmPolicy{
        .selector = .{ .dst = net("192.0.2.2/32"), .proto = 17, .dst_port = 4444 },
        .dir = .out,
        .mark = null,
    };
    try policy.setTmpls(&.{.{
        .src = v4(192, 0, 2, 1),
        .dst = v4(192, 0, 2, 2),
        .proto = .esp,
        .mode = .transport,
        .reqid = 0x7a5c,
    }});
    try xfrm.xfrmPolicyAdd(sock, &policy);
    defer xfrm.xfrmPolicyDel(sock, &policy) catch {};
    const installed = try xfrm.xfrmPolicyGet(sock, &policy);

    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const udp: linux.fd_t = @intCast(rc);
    defer _ = linux.close(udp);
    const to = linux.sockaddr.in{
        .port = std.mem.nativeToBig(u16, 4444),
        .addr = @bitCast([4]u8{ 192, 0, 2, 2 }),
    };
    // The packet itself is dropped or fails; only the lookup matters.
    _ = linux.sendto(udp, "x", 1, 0, @ptrCast(&to), @sizeOf(linux.sockaddr.in));

    const event = try nextEvent(&mon, 3000);
    const acquire = event.acquire;
    try testing.expect(acquire.dst.?.eql(v4(192, 0, 2, 2)));
    try testing.expect(acquire.src.?.eql(v4(192, 0, 2, 1)));
    try testing.expectEqual(xfrm.Proto.esp, acquire.proto);
    try testing.expectEqual(@as(u8, 17), acquire.selector.proto);
    try testing.expectEqual(@as(u16, 4444), acquire.selector.dst_port);
    try testing.expect(acquire.selector.dst.?.ip.eql(v4(192, 0, 2, 2)));
    try testing.expectEqual(installed.index, acquire.policy.index);
    try testing.expectEqual(xfrm.Dir.out, acquire.policy.dir);
    try testing.expectEqual(@as(usize, 1), acquire.policy.getTmpls().len);
    try testing.expectEqual(@as(u32, 0x7a5c), acquire.policy.getTmpls()[0].reqid);
    try testing.expect(acquire.seq != 0);
}
