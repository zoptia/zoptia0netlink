const std = @import("std");
const testing = std.testing;
const nl = @import("nl.zig");
const types = @import("types.zig");
const rule = @import("rule.zig");
const Rule = rule.Rule;

fn findAttr(data: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

fn attrsOf(req: *const nl.NetlinkRequest) []const u8 {
    return req.data_buf[@sizeOf(nl.RtMsg)..req.data_len];
}

fn buildAdd(r: *const Rule) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWRULE, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try rule.buildRuleRequest(&req, r);
    return req;
}

fn buildDel(r: *const Rule) !nl.NetlinkRequest {
    var req = nl.NetlinkRequest.init(nl.RTM_DELRULE, nl.NLM_F_ACK);
    try rule.buildRuleRequest(&req, r);
    return req;
}

fn roundTrip(r: *const Rule) !Rule {
    var req = try buildAdd(r);
    return rule.parseRuleMsg(req.data_buf[0..req.data_len]).?;
}

test "empty rule sends only the header" {
    var req = try buildDel(&.{});
    try testing.expectEqual(@as(u32, @sizeOf(nl.RtMsg)), req.data_len);
    const hdr = nl.bytesAsValue(nl.RtMsg, &req.data_buf);
    try testing.expectEqual(nl.FAMILY_V4, hdr.family);
    try testing.expectEqual(rule.FR_ACT_UNSPEC, hdr.type_);
    try testing.expectEqual(@as(u32, 0), hdr.flags);
}

test "an unset action becomes a table lookup only when creating" {
    var add = try buildAdd(&.{ .table = 100 });
    try testing.expectEqual(rule.FR_ACT_TO_TBL, nl.bytesAsValue(nl.RtMsg, &add.data_buf).type_);

    var del = try buildDel(&.{ .table = 100 });
    try testing.expectEqual(rule.FR_ACT_UNSPEC, nl.bytesAsValue(nl.RtMsg, &del.data_buf).type_);

    var explicit = try buildAdd(&.{ .type_ = rule.FR_ACT_BLACKHOLE });
    try testing.expectEqual(rule.FR_ACT_BLACKHOLE, nl.bytesAsValue(nl.RtMsg, &explicit.data_buf).type_);
}

test "rule with selectors round-trips" {
    var r = Rule{
        .priority = 100,
        .family = nl.FAMILY_V4,
        .table = 254,
        .src = try types.parseIPNet("10.1.0.0/16"),
        .dst = try types.parseIPNet("10.2.0.0/24"),
        .mark = 0x10,
        .mask = 0xff,
        .tos = 0x08,
        .flow = 7,
        .tun_id = 0x0102030405,
        .invert = true,
        .ip_proto = 6,
        .dport = .{ .start = 80, .end = 443 },
        .sport = .{ .start = 1024, .end = 65535 },
        .uid_range = .{ .start = 1000, .end = 2000 },
        .protocol = 4,
        .suppress_prefixlen = 0,
        .suppress_ifgroup = 3,
    };
    try r.setIifName("eth0");
    try r.setOifName("eth1");

    var req = try buildAdd(&r);
    const hdr = nl.bytesAsValue(nl.RtMsg, &req.data_buf);
    try testing.expectEqual(nl.FAMILY_V4, hdr.family);
    try testing.expectEqual(@as(u8, 16), hdr.src_len);
    try testing.expectEqual(@as(u8, 24), hdr.dst_len);
    try testing.expectEqual(@as(u8, 254), hdr.table);
    try testing.expectEqual(@as(u8, 0x08), hdr.tos);
    try testing.expectEqual(rule.FIB_RULE_INVERT, hdr.flags);

    const attrs = attrsOf(&req);
    try testing.expectEqualSlices(u8, &.{ 10, 1, 0, 0 }, findAttr(attrs, rule.FRA_SRC).?);
    try testing.expectEqualSlices(u8, "eth0\x00", findAttr(attrs, rule.FRA_IIFNAME).?);
    // The tunnel id is 8 bytes, big-endian.
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 1, 2, 3, 4, 5 }, findAttr(attrs, rule.FRA_TUN_ID).?);
    // The IP protocol is a single byte.
    try testing.expectEqualSlices(u8, &.{6}, findAttr(attrs, rule.FRA_IP_PROTO).?);
    try testing.expectEqual(@as(usize, 4), findAttr(attrs, rule.FRA_DPORT_RANGE).?.len);
    try testing.expectEqual(@as(usize, 8), findAttr(attrs, rule.FRA_UID_RANGE).?.len);
    // A table below 256 lives in the header alone.
    try testing.expect(findAttr(attrs, rule.FRA_TABLE) == null);

    var parsed = rule.parseRuleMsg(req.data_buf[0..req.data_len]).?;
    try testing.expectEqualStrings("eth0", parsed.getIifName());
    try testing.expectEqualStrings("eth1", parsed.getOifName());
    try testing.expectEqual(@as(?u32, 0), parsed.suppress_prefixlen);
    try testing.expectEqual(@as(u64, 0x0102030405), parsed.tun_id);
    try testing.expectEqual(@as(u16, 443), parsed.dport.?.end);
    try testing.expectEqual(@as(u32, 2000), parsed.uid_range.?.end);
    // The round trip only differs in the action the create request filled in.
    try testing.expectEqual(rule.FR_ACT_TO_TBL, parsed.type_);
    try testing.expect(parsed.eql(&r));
    parsed.dport = .{ .start = 80, .end = 444 };
    try testing.expect(!parsed.eql(&r));
}

test "optional fields are omitted when unset" {
    var req = try buildAdd(&.{ .table = 10 });
    const attrs = attrsOf(&req);
    const absent = [_]u16{
        rule.FRA_PRIORITY,         rule.FRA_FWMARK,      rule.FRA_FWMASK,      rule.FRA_FLOW,
        rule.FRA_TUN_ID,           rule.FRA_IIFNAME,     rule.FRA_OIFNAME,     rule.FRA_GOTO,
        rule.FRA_IP_PROTO,         rule.FRA_DPORT_RANGE, rule.FRA_SPORT_RANGE, rule.FRA_UID_RANGE,
        rule.FRA_PROTOCOL,         rule.FRA_SRC,         rule.FRA_DST,         rule.FRA_SUPPRESS_PREFIXLEN,
        rule.FRA_SUPPRESS_IFGROUP,
    };
    for (absent) |t| try testing.expect(findAttr(attrs, t) == null);
    try testing.expectEqual(@as(usize, 0), attrs.len);
}

test "priority zero is sent, unlike an unset priority" {
    var req = try buildAdd(&.{ .priority = 0, .table = 10 });
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(attrsOf(&req), rule.FRA_PRIORITY).?));
}

test "a mask alone still sends a zero mark" {
    var req = try buildAdd(&.{ .mask = 0xff00, .table = 10 });
    const attrs = attrsOf(&req);
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(attrs, rule.FRA_FWMARK).?));
    try testing.expectEqual(@as(u32, 0xff00), nl.readUint32(findAttr(attrs, rule.FRA_FWMASK).?));

    req = try buildAdd(&.{ .mark = 5, .table = 10 });
    try testing.expect(findAttr(attrsOf(&req), rule.FRA_FWMASK) == null);
}

test "table above 255 moves into FRA_TABLE" {
    var req = try buildAdd(&.{ .table = 1000 });
    try testing.expectEqual(nl.RT_TABLE_UNSPEC, nl.bytesAsValue(nl.RtMsg, &req.data_buf).table);
    try testing.expectEqual(@as(u32, 1000), nl.readUint32(findAttr(attrsOf(&req), rule.FRA_TABLE).?));
    try testing.expectEqual(@as(u32, 1000), (try roundTrip(&.{ .table = 1000 })).table);
}

test "suppress settings are sent without a table" {
    var req = try buildDel(&.{ .suppress_prefixlen = 0, .suppress_ifgroup = 1 });
    try testing.expectEqual(@as(u32, 0), nl.readUint32(findAttr(attrsOf(&req), rule.FRA_SUPPRESS_PREFIXLEN).?));
    try testing.expectEqual(@as(u32, 1), nl.readUint32(findAttr(attrsOf(&req), rule.FRA_SUPPRESS_IFGROUP).?));
}

test "an l3mdev rule round-trips" {
    const r = Rule{ .priority = 1000, .l3mdev = true };
    var req = try buildAdd(&r);
    try testing.expectEqualSlices(u8, &.{1}, findAttr(attrsOf(&req), rule.FRA_L3MDEV).?);
    try testing.expect((try roundTrip(&r)).l3mdev);
    try testing.expect(!r.eql(&.{ .priority = 1000 }));
    try testing.expect(findAttr(attrsOf(&(try buildAdd(&.{ .priority = 1000 }))), rule.FRA_L3MDEV) == null);
}

test "a goto rule sets the goto action" {
    var req = try buildAdd(&.{ .priority = 10, .goto = 200 });
    try testing.expectEqual(rule.FR_ACT_GOTO, nl.bytesAsValue(nl.RtMsg, &req.data_buf).type_);
    try testing.expectEqual(@as(u32, 200), nl.readUint32(findAttr(attrsOf(&req), rule.FRA_GOTO).?));
    const parsed = try roundTrip(&.{ .priority = 10, .goto = 200 });
    try testing.expectEqual(@as(?u32, 200), parsed.goto);
    try testing.expectEqualStrings("goto", parsed.typeString());
}

test "IPv6 selectors set the family and reject a mixed pair" {
    var req = try buildAdd(&.{ .src = try types.parseIPNet("2001:db8::/32"), .table = 10 });
    try testing.expectEqual(nl.FAMILY_V6, nl.bytesAsValue(nl.RtMsg, &req.data_buf).family);
    try testing.expectEqual(@as(usize, 16), findAttr(attrsOf(&req), rule.FRA_SRC).?.len);

    try testing.expectError(error.FamilyMismatch, buildAdd(&.{
        .src = try types.parseIPNet("2001:db8::/32"),
        .dst = try types.parseIPNet("10.0.0.0/8"),
    }));

    // Without selectors the explicit family is used.
    req = try buildAdd(&.{ .family = nl.FAMILY_V6, .table = 10 });
    try testing.expectEqual(nl.FAMILY_V6, nl.bytesAsValue(nl.RtMsg, &req.data_buf).family);
}

test "interface names of 16 bytes or more are rejected" {
    var r = Rule{};
    try r.setIifName("fifteen_bytes_x");
    try testing.expectError(error.NameTooLong, r.setIifName("sixteen_bytes_xx"));
    try testing.expectError(error.NameTooLong, r.setOifName("sixteen_bytes_xx"));
    try testing.expectEqualStrings("fifteen_bytes_x", r.getIifName());
    try r.setIifName("lo");
    try testing.expectEqualStrings("lo", r.getIifName());
}

test "parseRuleMsg reports unset suppress values and the default priority" {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWRULE, 0);
    var hdr = nl.RtMsg{ .family = nl.FAMILY_V4, .table = 255, .type_ = rule.FR_ACT_TO_TBL };
    req.addData(std.mem.asBytes(&hdr));
    var a = nl.RtAttr.init(testing.allocator, rule.FRA_SUPPRESS_PREFIXLEN, &nl.uint32Attr(0xFFFFFFFF));
    defer a.deinit();
    req.addRtAttr(&a);
    var b = nl.RtAttr.init(testing.allocator, rule.FRA_TABLE, &nl.uint32Attr(255));
    defer b.deinit();
    req.addRtAttr(&b);

    const parsed = rule.parseRuleMsg(req.data_buf[0..req.data_len]).?;
    try testing.expect(parsed.suppress_prefixlen == null);
    try testing.expectEqual(@as(?u32, 0), parsed.priority);
    try testing.expectEqual(@as(u32, 255), parsed.table);
    try testing.expect(parsed.src == null);
}

test "parseRuleMsg rejects a truncated header" {
    try testing.expect(rule.parseRuleMsg(&.{ 2, 0, 0, 0 }) == null);
}

test "eql treats an unset mask as all ones for a non-zero mark" {
    const a = Rule{ .mark = 1, .table = 10 };
    const b = Rule{ .mark = 1, .mask = 0xFFFFFFFF, .table = 10 };
    const c = Rule{ .mark = 1, .mask = 0xFF, .table = 10 };
    try testing.expect(a.eql(&b));
    try testing.expect(b.eql(&a));
    try testing.expect(!a.eql(&c));

    // With a zero mark there is no default mask to fall back on.
    const d = Rule{ .table = 10 };
    const e = Rule{ .mask = 0xFFFFFFFF, .table = 10 };
    try testing.expect(!d.eql(&e));
    try testing.expect(d.eql(&d));
}

test "eql compares every identifying field" {
    const base = Rule{ .priority = 5, .table = 10, .src = try types.parseIPNet("10.0.0.0/8") };
    var other = base;
    try testing.expect(base.eql(&other));
    other.priority = 6;
    try testing.expect(!base.eql(&other));
    other = base;
    other.src = null;
    try testing.expect(!base.eql(&other));
    other = base;
    try other.setOifName("eth0");
    try testing.expect(!base.eql(&other));
    other = base;
    other.type_ = rule.FR_ACT_TO_TBL;
    try testing.expect(base.eql(&other));
    other.type_ = rule.FR_ACT_PROHIBIT;
    try testing.expect(!base.eql(&other));
}

test "ruleMatches treats a missing selector and a zero-length prefix as all" {
    const from_all = Rule{ .table = 254 };
    const zero_v4 = Rule{ .src = try types.parseIPNet("0.0.0.0/0") };
    const zero_other = Rule{ .src = try types.parseIPNet("1.2.3.4/0") };
    const specific = Rule{ .src = try types.parseIPNet("10.0.0.0/8") };

    try testing.expect(rule.ruleMatches(&from_all, &zero_v4, .{ .src = true }));
    try testing.expect(rule.ruleMatches(&from_all, &zero_other, .{ .src = true }));
    try testing.expect(rule.ruleMatches(&from_all, &.{}, .{ .src = true, .dst = true }));
    try testing.expect(!rule.ruleMatches(&from_all, &specific, .{ .src = true }));
    try testing.expect(!rule.ruleMatches(&specific, &zero_v4, .{ .src = true }));
    try testing.expect(rule.ruleMatches(&specific, &specific, .{ .src = true }));
    // An unselected field is not compared at all.
    try testing.expect(rule.ruleMatches(&from_all, &specific, .{}));
}

test "ruleMatches on table, priority, mark and mask" {
    const r = Rule{ .priority = 100, .table = 50, .mark = 7, .mask = 0xff, .tos = 4 };
    try testing.expect(rule.ruleMatches(&r, &.{ .table = 50 }, .{ .table = true }));
    try testing.expect(!rule.ruleMatches(&r, &.{ .table = 51 }, .{ .table = true }));
    // An unspecified table in the template matches any table.
    try testing.expect(rule.ruleMatches(&r, &.{ .table = 0 }, .{ .table = true }));
    try testing.expect(rule.ruleMatches(&r, &.{ .priority = 100 }, .{ .priority = true }));
    try testing.expect(!rule.ruleMatches(&r, &.{ .priority = 101 }, .{ .priority = true }));
    try testing.expect(!rule.ruleMatches(&r, &.{ .mark = 8 }, .{ .mark = true }));
    try testing.expect(rule.ruleMatches(&r, &.{ .mask = 0xff }, .{ .mask = true }));
    try testing.expect(!rule.ruleMatches(&r, &.{}, .{ .mask = true }));
    try testing.expect(!rule.ruleMatches(&r, &.{ .tos = 5 }, .{ .tos = true }));
}

test "format prints like ip rule" {
    var buf: [128]u8 = undefined;
    const plain = Rule{ .priority = 100, .table = 254, .src = try types.parseIPNet("10.0.0.0/8") };
    try testing.expectEqualStrings(
        "ip rule 100: from 10.0.0.0/8 to all table 254",
        try std.fmt.bufPrint(&buf, "{f}", .{plain}),
    );
    const drop = Rule{ .priority = 7, .type_ = rule.FR_ACT_BLACKHOLE };
    try testing.expectEqualStrings(
        "ip rule 7: from all to all table 0 blackhole",
        try std.fmt.bufPrint(&buf, "{f}", .{drop}),
    );
}

// The kernel always has the local, main and default rules for IPv4, and
// listing them needs no privileges.
test "ruleList returns the kernel's default IPv4 rules" {
    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const rules = try rule.ruleList(&sock, nl.FAMILY_V4, testing.allocator);
    defer testing.allocator.free(rules);

    var saw_local = false;
    for (rules) |r| {
        try testing.expectEqual(nl.FAMILY_V4, r.family);
        if (r.priority.? == 0 and r.table == nl.RT_TABLE_LOCAL) saw_local = true;
    }
    try testing.expect(saw_local);

    // Filtering on that table and priority finds exactly that rule.
    const filtered = try rule.ruleListFiltered(
        &sock,
        nl.FAMILY_V4,
        &.{ .priority = 0, .table = nl.RT_TABLE_LOCAL },
        .{ .priority = true, .table = true, .src = true, .dst = true },
        testing.allocator,
    );
    defer testing.allocator.free(filtered);
    try testing.expectEqual(@as(usize, 1), filtered.len);
}

fn expectListed(sock: *nl.NetlinkSocket, family: u8, wanted: *const Rule, present: bool) !void {
    const rules = try rule.ruleList(sock, family, testing.allocator);
    defer testing.allocator.free(rules);
    var found = false;
    for (rules) |r| {
        if (r.priority.? == wanted.priority.? and r.table == wanted.table) found = true;
    }
    try testing.expectEqual(present, found);
}

test "ruleAdd and ruleDel" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    var r = Rule{
        .priority = 31337,
        .table = 31337,
        .src = try types.parseIPNet("172.31.250.0/24"),
        .dst = try types.parseIPNet("172.31.251.0/24"),
        .mark = 0x20,
        .mask = 0xff,
        .ip_proto = 6,
        .dport = .{ .start = 8000, .end = 8080 },
        .uid_range = .{ .start = 1000, .end = 1001 },
        .invert = true,
    };
    try r.setIifName("lo");
    try rule.ruleAdd(&sock, &r);
    errdefer rule.ruleDel(&sock, &r) catch {};

    {
        const rules = try rule.ruleListFiltered(&sock, nl.FAMILY_V4, &r, .{ .priority = true, .table = true }, testing.allocator);
        defer testing.allocator.free(rules);
        try testing.expectEqual(@as(usize, 1), rules.len);
        const got = rules[0];
        try testing.expect(got.src.?.eql(&r.src.?));
        try testing.expect(got.dst.?.eql(&r.dst.?));
        try testing.expectEqual(@as(u32, 0x20), got.mark);
        try testing.expectEqual(@as(?u32, 0xff), got.mask);
        try testing.expectEqual(@as(u8, 6), got.ip_proto);
        try testing.expectEqual(@as(u16, 8080), got.dport.?.end);
        try testing.expectEqual(@as(u32, 1001), got.uid_range.?.end);
        try testing.expect(got.invert);
        try testing.expectEqualStrings("lo", got.getIifName());
    }

    try rule.ruleDel(&sock, &r);
    try expectListed(&sock, nl.FAMILY_V4, &r, false);
}

test "ruleListFiltered finds a from-all rule through a zero-length source" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const r = Rule{ .priority = 31338, .table = 31338 };
    try rule.ruleAdd(&sock, &r);
    defer rule.ruleDel(&sock, &r) catch {};

    const filter = Rule{ .table = 31338, .src = try types.parseIPNet("0.0.0.0/0") };
    const rules = try rule.ruleListFiltered(&sock, nl.FAMILY_V4, &filter, .{ .table = true, .src = true, .dst = true }, testing.allocator);
    defer testing.allocator.free(rules);
    try testing.expectEqual(@as(usize, 1), rules.len);
}

test "IPv6 rule with a tunnel id and a goto rule" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const v6 = Rule{
        .priority = 31339,
        .table = 31339,
        .src = try types.parseIPNet("2001:db8:1::/48"),
        .tun_id = 40,
    };
    try rule.ruleAdd(&sock, &v6);
    defer rule.ruleDel(&sock, &v6) catch {};
    {
        const rules = try rule.ruleListFiltered(&sock, nl.FAMILY_V6, &v6, .{ .priority = true }, testing.allocator);
        defer testing.allocator.free(rules);
        try testing.expectEqual(@as(usize, 1), rules.len);
        try testing.expectEqual(@as(u64, 40), rules[0].tun_id);
        try testing.expectEqual(nl.FAMILY_V6, rules[0].family);
    }

    const jump = Rule{ .priority = 31330, .goto = 31339, .family = nl.FAMILY_V6 };
    try rule.ruleAdd(&sock, &jump);
    defer rule.ruleDel(&sock, &jump) catch {};
    const rules = try rule.ruleListFiltered(&sock, nl.FAMILY_V6, &jump, .{ .priority = true }, testing.allocator);
    defer testing.allocator.free(rules);
    try testing.expectEqual(@as(usize, 1), rules.len);
    try testing.expectEqual(@as(?u32, 31339), rules[0].goto);
    try testing.expectEqual(rule.FR_ACT_GOTO, rules[0].type_);
}

test "a rule is not deleted through suppress settings it does not have" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const plain = Rule{ .priority = 31340, .table = 31340 };
    try rule.ruleAdd(&sock, &plain);
    var deleted = false;
    defer if (!deleted) rule.ruleDel(&sock, &plain) catch {};

    try testing.expectError(error.NetlinkError, rule.ruleDel(&sock, &.{ .priority = 31340, .suppress_prefixlen = 3 }));
    try testing.expectError(error.NetlinkError, rule.ruleDel(&sock, &.{ .priority = 31340, .suppress_ifgroup = 3 }));
    try expectListed(&sock, nl.FAMILY_V4, &plain, true);

    try rule.ruleDel(&sock, &plain);
    deleted = true;
    try expectListed(&sock, nl.FAMILY_V4, &plain, false);
}

test "a listed l3mdev rule can be deleted and added again" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;

    var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer sock.close();

    const wanted = Rule{ .priority = 31341, .l3mdev = true };
    rule.ruleAdd(&sock, &wanted) catch |err| {
        // The kernel may lack L3 master device support.
        if (sock.last_errno == 22 or sock.last_errno == 95) return error.SkipZigTest;
        return err;
    };
    defer rule.ruleDel(&sock, &wanted) catch {};

    for (0..2) |_| {
        const rules = try rule.ruleListFiltered(&sock, nl.FAMILY_V4, &wanted, .{ .priority = true }, testing.allocator);
        defer testing.allocator.free(rules);
        try testing.expectEqual(@as(usize, 1), rules.len);
        try testing.expect(rules[0].l3mdev);
        try testing.expectEqual(@as(u32, 0), rules[0].table);
        try rule.ruleDel(&sock, &rules[0]);
        try rule.ruleAdd(&sock, &rules[0]);
    }
}
